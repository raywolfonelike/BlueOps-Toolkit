# -*- coding: utf-8 -*-
"""
blueops.detect.attack —— 子模块1: 攻击痕迹检测
功能: 网络层 (全端口自扫描比对隐藏端口 / 监听端口业务标记 / 异常外联 / Shell 进程联网 / 挖矿端口)
      登录层 (SSH/RDP 暴力破解 / 爆破后成功登录 / 非工作时间登录 / 管理员登录与特权操作 / 日志清除)
      系统层 (UID0 克隆账号 / 空口令 / 近期新增用户 / 隐藏账号 / sudo 免密 / 管理组变更 / SUID 提权)
依赖: 标准库 (Windows 侧通过 PowerShell Get-NetTCPConnection / Get-WinEvent)
适配: Windows 10/11/Server 2016-2022, CentOS 7/Stream 8/9, Ubuntu 20.04/22.04/24.04
"""
from __future__ import annotations

import os
import re
import socket
import stat
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

from ..core import console
from ..core.findings import Severity as S
from ..core.runner import run, run_ps, ps_json, which
from . import common as cm
from .base import DetectModule

_TCP_STATE = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "06": "TIME_WAIT", "08": "CLOSE_WAIT",
              "0A": "LISTEN", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "07": "CLOSE", "09": "LAST_ACK", "0B": "CLOSING"}


# ------------------------------------------------------------------ 网络数据采集
def _hex_addr(h: str) -> tuple[str, int]:
    ip_hex, port_hex = h.split(":")
    port = int(port_hex, 16)
    raw = bytes.fromhex(ip_hex)
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, raw[::-1]), port
    words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    ip = socket.inet_ntop(socket.AF_INET6, words)
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    return ip, port


def _linux_inode_pid() -> dict[str, tuple[int, str, str]]:
    m: dict[str, tuple[int, str, str]] = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/comm") as fh:
                comm = fh.read().strip()
            exe = ""
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                pass
            for fd in os.listdir(f"/proc/{pid}/fd"):
                try:
                    link = os.readlink(f"/proc/{pid}/fd/{fd}")
                except OSError:
                    continue
                if link.startswith("socket:["):
                    m[link[8:-1]] = (int(pid), comm, exe)
        except (OSError, PermissionError):
            continue
    return m


def connections() -> list[dict]:
    """统一结构: proto, laddr, lport, raddr, rport, state, pid, proc, exe"""
    conns: list[dict] = []
    if cm.IS_WIN:
        tcp = ps_json("Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,"
                      "@{n='State';e={\"$($_.State)\"}},OwningProcess")
        udp = ps_json("Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort,OwningProcess")
        procs = {p.get("Id"): p for p in ps_json(
            "Get-CimInstance Win32_Process | Select-Object @{n='Id';e={$_.ProcessId}},Name,ExecutablePath,CommandLine")}
        for c in tcp:
            p = procs.get(c.get("OwningProcess"), {})
            st = str(c.get("State", "")).upper()
            conns.append({"proto": "tcp", "laddr": c.get("LocalAddress"), "lport": c.get("LocalPort"),
                          "raddr": c.get("RemoteAddress"), "rport": c.get("RemotePort"),
                          "state": "LISTEN" if st == "LISTEN" else st, "pid": c.get("OwningProcess"),
                          "proc": p.get("Name", ""), "exe": p.get("ExecutablePath") or "", "cmd": p.get("CommandLine") or ""})
        for c in udp:
            p = procs.get(c.get("OwningProcess"), {})
            conns.append({"proto": "udp", "laddr": c.get("LocalAddress"), "lport": c.get("LocalPort"), "raddr": "",
                          "rport": 0, "state": "LISTEN", "pid": c.get("OwningProcess"), "proc": p.get("Name", ""),
                          "exe": p.get("ExecutablePath") or "", "cmd": p.get("CommandLine") or ""})
        return conns
    inode_map = _linux_inode_pid()
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            with open(f"/proc/net/{proto}") as fh:
                lines = fh.readlines()[1:]
        except OSError:
            continue
        for ln in lines:
            p = ln.split()
            if len(p) < 10:
                continue
            try:
                la, lp = _hex_addr(p[1])
                ra, rp = _hex_addr(p[2])
            except Exception:
                continue
            state = _TCP_STATE.get(p[3], p[3]) if proto.startswith("tcp") else ("LISTEN" if rp == 0 else "ESTABLISHED")
            pid, comm, exe = inode_map.get(p[9], (0, "", ""))
            cmd = ""
            if pid:
                try:
                    with open(f"/proc/{pid}/cmdline", "rb") as fh:
                        cmd = fh.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
                except OSError:
                    pass
            conns.append({"proto": proto[:3], "laddr": la, "lport": lp, "raddr": ra, "rport": rp, "state": state,
                          "pid": pid, "proc": comm, "exe": exe, "cmd": cmd})
    return conns


def _scan_port(port: int) -> int | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.3)
    try:
        return port if s.connect_ex(("127.0.0.1", port)) == 0 else None
    except OSError:
        return None
    finally:
        s.close()


def local_port_scan(ports) -> set[int]:
    found: set[int] = set()
    ports = list(ports)
    prog = console.Progress(len(ports), "本机 TCP 全端口扫描")
    with ThreadPoolExecutor(max_workers=400) as ex:
        for i, r in enumerate(ex.map(_scan_port, ports, chunksize=256)):
            if r:
                found.add(r)
            if i % 512 == 0:
                prog.update(512)
    prog.done()
    return found


# ------------------------------------------------------------------ 模块
class AttackTraceModule(DetectModule):
    key = "attack"
    name = "攻击痕迹检测"
    desc = "网络层 / 登录层 / 系统层"

    def run(self):
        self.step("网络层: 端口与连接分析")
        self.network()
        self.step("登录层: 暴力破解与异常登录")
        (self.login_windows if self.ctx.is_win else self.login_linux)()
        self.step("系统层: 账号与权限变更")
        (self.system_windows if self.ctx.is_win else self.system_linux)()

    # ---------------- 网络层
    def network(self):
        rules = cm.ioc()
        conns = connections()
        with open(self.ctx.path("raw", "connections.tsv"), "w", encoding="utf-8") as fh:
            for c in conns:
                fh.write("\t".join(str(c.get(k, "")) for k in ("proto", "laddr", "lport", "raddr", "rport", "state", "pid", "proc", "exe", "cmd")) + "\n")
        console.info(f"采集网络连接 {len(conns)} 条")

        listen = [c for c in conns if c["state"] == "LISTEN"]
        listen_tcp = {int(c["lport"]) for c in listen if c["proto"] == "tcp"}
        biz = set(int(p) for p in self.s.business_ports)
        susp_ports = set(rules["suspicious_ports"]) | set(rules["mining_ports"])
        shells = {x.lower() for x in rules["shell_processes"] + rules["interpreters"]}
        hack = [x.lower() for x in rules["hack_tools"]]

        seen_ports = set()
        for c in listen:
            port = int(c["lport"] or 0)
            key = (c["proto"], port)
            if key in seen_ports:
                continue
            seen_ports.add(key)
            wildcard = str(c["laddr"]) in ("0.0.0.0", "::", "*", "")
            proc = (c["proc"] or "?").lower()
            ev = f"{c['proto']} {c['laddr']}:{port}  PID={c['pid']} {c['proc']}  {c['exe']}  {cm.short(c['cmd'], 200)}"
            if port in susp_ports:
                self.add("网络层", f"监听高危/后门常用端口 {port} ({c['proc']})", S.HIGH, "该端口常被远控/代理/挖矿使用", ev,
                         "确认进程合法性, 非业务立即结束进程并封禁端口", tags=["port"])
            elif proc.removesuffix(".exe") in shells:
                self.add("网络层", f"Shell/解释器进程监听端口 {port} ({c['proc']})", S.CRITICAL, "疑似正向后门 (bind shell)", ev,
                         "立即隔离主机, 保存进程内存后结束进程")
            elif port not in biz and wildcard and c["proto"] == "tcp" and port < 49152:
                self.add("网络层", f"非业务端口对外监听 {port} ({c['proc']})", S.LOW, "不在业务端口白名单 (设置中可配置)", ev,
                         "核实业务需求, 非必要端口关闭或仅监听 127.0.0.1")

        # 全端口自扫描: connect 成功但 /proc/net 或 NetTCPConnection 中不存在 → 被 rootkit 隐藏的监听
        if self.s.full_port_scan:
            opened = local_port_scan(range(1, 65536))
            hidden = sorted(opened - listen_tcp)
            if hidden and not self.ctx.is_win:
                self.add("网络层", f"发现 {len(hidden)} 个隐藏监听端口", S.CRITICAL,
                         "端口可连接但系统连接表中不可见, 强烈怀疑内核/用户态 rootkit 隐藏", ", ".join(map(str, hidden[:50])),
                         "使用可信介质启动排查, 运行 rkhunter/chkrootkit, 检查 /etc/ld.so.preload 与内核模块")
            console.info(f"本机开放 TCP 端口 {len(opened)} 个: {', '.join(map(str, sorted(opened)[:40]))}")
            self.ctx.store.extra["open_ports"] = sorted(opened)

        remote_ips = Counter()
        for c in conns:
            if c["state"] not in ("ESTABLISHED", "SYN_SENT") or not c["raddr"] or not cm.is_public_ip(str(c["raddr"])):
                continue
            rport, proc = int(c["rport"] or 0), (c["proc"] or "").lower()
            remote_ips[str(c["raddr"])] += 1
            ev = f"{c['laddr']}:{c['lport']} -> {c['raddr']}:{rport}  {c['state']}  PID={c['pid']} {c['proc']}  {cm.short(c['cmd'], 200)}"
            hits = cm.match_cmd(c["cmd"])
            if proc.removesuffix(".exe") in shells:
                self.add("网络层", f"Shell/解释器外联公网 {c['raddr']}:{rport}", S.CRITICAL, "疑似反弹 Shell", ev,
                         "立即阻断该 IP, 取证进程后结束, 溯源投递入口", tags=["ioc-ip"])
            elif rport in rules["mining_ports"] or any(h in proc for h in hack):
                self.add("网络层", f"疑似挖矿/黑客工具外联 {c['raddr']}:{rport} ({c['proc']})", S.CRITICAL, "", ev,
                         "结束进程, 删除样本与持久化项, 封禁矿池地址", tags=["ioc-ip"])
            elif hits:
                self.add("网络层", f"可疑命令行进程外联 {c['raddr']} ({hits[0][1]})", S.HIGH, "", ev, "核实进程来源")
            elif rport in rules["suspicious_ports"]:
                self.add("网络层", f"连接可疑端口 {c['raddr']}:{rport} ({c['proc']})", S.MEDIUM, "", ev, "核实对端身份", tags=["ioc-ip"])
            elif c["state"] == "SYN_SENT":
                self.add("网络层", f"持续尝试外连 {c['raddr']}:{rport} ({c['proc']})", S.LOW, "SYN_SENT 状态, C2 心跳特征之一", ev, "")
        if remote_ips:
            self.ctx.store.extra["remote_ips"] = remote_ips.most_common(100)
            self.add("网络层", f"当前外联公网 IP {len(remote_ips)} 个", S.INFO, "建议提交威胁情报平台研判",
                     "\n".join(f"{ip}  x{n}" for ip, n in remote_ips.most_common(50)))

    # ---------------- 登录层: Linux
    def _off_hours(self, ts: float) -> bool:
        t = time.localtime(ts)
        return t.tm_wday not in self.s.work_days or not (self.s.work_hour_start <= t.tm_hour < self.s.work_hour_end)

    def login_linux(self):
        since = time.time() - self.s.log_days * 86400
        base = "/var/log/secure" if os.path.exists("/var/log/secure") else "/var/log/auth.log"
        lines: list[tuple[float, str]] = []
        for p in cm.log_files(base):
            mt = os.path.getmtime(p)
            for ln in cm.read_text(p, max_bytes=self.s.log_max_mb * 1048576 // 4, tail=True).splitlines():
                ts = cm.parse_log_time(ln, mt)
                if ts and ts >= since:
                    lines.append((ts, ln))
        if not lines and which("journalctl"):
            r = run(["journalctl", "-q", "--no-pager", "-o", "short-iso", "_COMM=sshd", "--since", f"-{self.s.log_days}d"], 120)
            for ln in r.out.splitlines():
                ts = cm.parse_log_time(ln)
                if ts:
                    lines.append((ts, ln))
        console.info(f"认证日志 {len(lines)} 行 (近 {self.s.log_days} 天)")

        rx_fail = re.compile(r"(Failed password|authentication failure|Invalid user|Failed publickey).*?(?:from|rhost=)\s*([0-9a-fA-F:.]+)")
        rx_ok = re.compile(r"Accepted (\S+) for (\S+) from ([0-9a-fA-F:.]+)")
        rx_sudo = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+)\s*:.*COMMAND=(.*)")
        rx_user = re.compile(r"(useradd|groupadd|usermod|userdel|passwd)\[\d+\]:\s*(.*)")
        fails: dict[str, list[float]] = defaultdict(list)
        fail_users: dict[str, Counter] = defaultdict(Counter)
        for ts, ln in lines:
            m = rx_fail.search(ln)
            if m:
                ip = m.group(2)
                fails[ip].append(ts)
                um = re.search(r"(?:for (?:invalid user )?|Invalid user )(\S+)", ln)
                if um:
                    fail_users[ip][um.group(1)] += 1
                continue
            m = rx_ok.search(ln)
            if m:
                meth, user, ip = m.groups()
                tstr = cm.fmt_ts(ts)
                n_fail = len([t for t in fails.get(ip, []) if t < ts])
                if n_fail >= self.s.brute_threshold:
                    self.add("登录层", f"SSH 爆破成功: {ip} 失败 {n_fail} 次后以 {user} 登录", S.CRITICAL,
                             "暴力破解后成功登录, 主机极可能已失陷", ln, "立即修改该账号口令, 封禁来源 IP, 排查该会话后的全部操作",
                             tstr, ["brute", "ioc-ip"])
                elif user == "root" and cm.is_public_ip(ip):
                    self.add("登录层", f"root 账号从公网 {ip} 直接登录 ({meth})", S.HIGH, "", ln,
                             "禁止 root 远程登录 (PermitRootLogin no), 改用堡垒机", tstr, ["ioc-ip"])
                elif self._off_hours(ts):
                    self.add("登录层", f"非工作时间 SSH 登录: {user} 来自 {ip}", S.MEDIUM, "工作时间可在设置中调整", ln,
                             "与账号负责人核实", tstr)
                continue
            m = rx_sudo.search(ln)
            if m:
                hits = cm.match_cmd(m.group(2))
                if hits:
                    self.add("登录层", f"sudo 执行可疑命令 ({m.group(1)}): {hits[0][1]}", S.HIGH if hits[0][0] >= 3 else S.MEDIUM,
                             "", ln, "核实操作人与操作目的", cm.fmt_ts(ts))
                continue
            m = rx_user.search(ln)
            if m and any(k in m.group(2) for k in ("new user", "new group", "add '", "changed", "to group", "password changed")):
                self.add("登录层", f"账号管理操作: {cm.short(m.group(2), 120)}", S.MEDIUM, "", ln, "核实是否为授权变更",
                         cm.fmt_ts(ts), ["account"])
        for ip, ts_list in sorted(fails.items(), key=lambda x: -len(x[1])):
            if len(ts_list) >= self.s.brute_threshold:
                users = ", ".join(f"{u}({n})" for u, n in fail_users[ip].most_common(8))
                self.add("登录层", f"SSH 暴力破解: {ip} 失败 {len(ts_list)} 次", S.HIGH if cm.is_public_ip(ip) else S.MEDIUM,
                         f"首次 {cm.fmt_ts(min(ts_list))} 末次 {cm.fmt_ts(max(ts_list))}", f"尝试账号: {users}",
                         "封禁来源 IP, 部署 fail2ban, 关闭口令认证改用密钥", cm.fmt_ts(min(ts_list)), ["brute", "ioc-ip"])
        # lastb / last
        r = run(["lastb", "-n", "2000", "-i"], 30)
        if r.ok and r.out.strip():
            with open(self.ctx.path("raw", "lastb.txt"), "w", encoding="utf-8") as fh:
                fh.write(r.out)
        r = run(["last", "-n", "500", "-i", "-F"], 30)
        if r.ok:
            with open(self.ctx.path("raw", "last.txt"), "w", encoding="utf-8") as fh:
                fh.write(r.out)
        # 日志被清空/截断
        for p in (base, "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog"):
            try:
                if os.path.exists(p) and os.path.getsize(p) == 0:
                    self.add("登录层", f"日志文件被清空: {p}", S.HIGH, "攻击者清理痕迹特征", p, "从日志服务器/备份恢复")
            except OSError:
                pass

    # ---------------- 登录层: Windows
    def login_windows(self):
        days = self.s.log_days
        ev = ps_json(
            f"$st=(Get-Date).AddDays(-{days}); "
            "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4672,4720,4722,4724,4726,4728,4732,4738,4756,1102;StartTime=$st} "
            "-MaxEvents 60000 | ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; "
            "foreach($n in $x.Event.EventData.Data){ $d[$n.Name]=$n.'#text' }; "
            "[pscustomobject]@{Id=$_.Id; T=$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); "
            "User=$d.TargetUserName; Dom=$d.TargetDomainName; Sub=$d.SubjectUserName; Ip=$d.IpAddress; "
            "Type=$d.LogonType; Ws=$d.WorkstationName; Proc=$d.ProcessName; Member=$d.MemberName} }", timeout=600)
        console.info(f"安全日志事件 {len(ev)} 条 (近 {days} 天)")
        fails: dict[str, list[str]] = defaultdict(list)
        fail_users: dict[str, Counter] = defaultdict(Counter)
        for e in sorted(ev, key=lambda x: x.get("T") or ""):
            eid, t, user, ip = e.get("Id"), e.get("T", ""), e.get("User") or "", e.get("Ip") or "-"
            raw = f"[{eid}] {t} user={e.get('Dom')}\\{user} ip={ip} type={e.get('Type')} ws={e.get('Ws')} by={e.get('Sub')} proc={e.get('Proc')}"
            if eid == 4625:
                fails[ip].append(t)
                fail_users[ip][user] += 1
            elif eid == 4624 and str(e.get("Type")) in ("3", "10") and ip not in ("-", "127.0.0.1", "::1"):
                n_fail = len([x for x in fails.get(ip, []) if x < t])
                ts = time.mktime(time.strptime(t, "%Y-%m-%d %H:%M:%S"))
                kind = "RDP" if str(e.get("Type")) == "10" else "网络"
                if n_fail >= self.s.brute_threshold:
                    self.add("登录层", f"{kind}爆破成功: {ip} 失败 {n_fail} 次后以 {user} 登录", S.CRITICAL,
                             "暴力破解后登录成功", raw, "立即重置口令, 封禁 IP, 排查后续进程创建 (4688) 与持久化", t, ["brute", "ioc-ip"])
                elif str(e.get("Type")) == "10" and cm.is_public_ip(ip):
                    self.add("登录层", f"公网 RDP 登录: {user} 来自 {ip}", S.HIGH, "", raw, "RDP 不应直接暴露公网", t, ["ioc-ip"])
                elif str(e.get("Type")) == "10" and self._off_hours(ts):
                    self.add("登录层", f"非工作时间 RDP 登录: {user} 来自 {ip}", S.MEDIUM, "", raw, "与账号负责人核实", t)
            elif eid == 1102:
                self.add("登录层", "安全日志被清除 (1102)", S.CRITICAL, "攻击者清理痕迹的强特征", raw, "从 SIEM/日志转发恢复", t)
            elif eid == 4720:
                self.add("系统层", f"新建账号: {user} (操作者 {e.get('Sub')})", S.HIGH, "", raw, "核实是否授权", t, ["account"])
            elif eid in (4728, 4732, 4756):
                self.add("系统层", f"账号加入安全组: {e.get('Member') or user} → {user} (操作者 {e.get('Sub')})",
                         S.HIGH if "admin" in user.lower() or "管理员" in user else S.MEDIUM, "", raw, "核实权限变更", t, ["privilege"])
            elif eid in (4722, 4724, 4738, 4726):
                names = {4722: "启用账号", 4724: "重置口令", 4738: "修改账号属性", 4726: "删除账号"}
                self.add("系统层", f"{names[eid]}: {user} (操作者 {e.get('Sub')})", S.MEDIUM, "", raw, "核实是否授权", t, ["account"])
        for ip, ts in sorted(fails.items(), key=lambda x: -len(x[1])):
            if len(ts) >= self.s.brute_threshold:
                users = ", ".join(f"{u}({n})" for u, n in fail_users[ip].most_common(8))
                self.add("登录层", f"暴力破解: {ip} 失败 {len(ts)} 次 (4625)", S.HIGH if cm.is_public_ip(ip) else S.MEDIUM,
                         f"首次 {ts[0]} 末次 {ts[-1]}", f"尝试账号: {users}", "封禁 IP, 启用账户锁定策略, RDP 加 NLA 与网关",
                         ts[0], ["brute", "ioc-ip"])
        rdp = ps_json(f"Get-WinEvent -FilterHashtable @{{LogName='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational';"
                      f"Id=1149;StartTime=(Get-Date).AddDays(-{days})}} -MaxEvents 3000 | ForEach-Object {{ "
                      "[pscustomobject]@{T=$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); U=$_.Properties[0].Value; Ip=$_.Properties[2].Value} }")
        for e in rdp:
            if cm.is_public_ip(str(e.get("Ip", ""))):
                self.add("登录层", f"RDP 认证通过 (1149): {e.get('U')} 来自公网 {e.get('Ip')}", S.HIGH, "", str(e), "核实来源", e.get("T", ""), ["ioc-ip"])

    # ---------------- 系统层: Linux
    def system_linux(self):
        users = cm.linux_users()
        login_shells = ("/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/bash", "/usr/bin/zsh", "/bin/dash", "/usr/bin/sh")
        for u in users:
            if u["uid"] == 0 and u["name"] != "root":
                self.add("系统层", f"UID=0 克隆超级账号: {u['name']}", S.CRITICAL, "非 root 账号拥有 root 权限", str(u), "立即删除或锁定该账号")
            if 0 < u["uid"] < 1000 and u["shell"] in login_shells and u["name"] not in ("sync", "shutdown", "halt"):
                self.add("系统层", f"系统账号拥有登录 Shell: {u['name']} ({u['shell']})", S.MEDIUM, "可能为隐藏后门账号", str(u),
                         "将 shell 改为 /sbin/nologin")
        try:
            with open("/etc/shadow", encoding="utf-8", errors="ignore") as fh:
                for ln in fh:
                    p = ln.split(":")
                    if len(p) > 2 and p[1] == "":
                        self.add("系统层", f"空口令账号: {p[0]}", S.CRITICAL, "", p[0], "立即设置强口令或锁定")
        except OSError:
            pass
        for name, home in cm.linux_homes():
            try:
                ct = os.stat(home).st_ctime
            except OSError:
                continue
            if cm.recent(ct, self.s.file_recent_days) and home.startswith(("/home", "/root")):
                self.add("系统层", f"近期新增/变更用户目录: {name} ({cm.fmt_ts(ct)})", S.MEDIUM, "", home, "核实账号创建来源", cm.fmt_ts(ct), ["account"])
        for f in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers"):
            try:
                mt = os.path.getmtime(f)
                if cm.recent(mt, self.s.file_recent_days):
                    self.add("系统层", f"关键账号文件近期被修改: {f}", S.MEDIUM, "", f"mtime={cm.fmt_ts(mt)}", "比对备份 (如 /etc/passwd-) 确认差异", cm.fmt_ts(mt))
            except OSError:
                pass
        sudo_files = ["/etc/sudoers"] + [os.path.join("/etc/sudoers.d", f) for f in (os.listdir("/etc/sudoers.d") if os.path.isdir("/etc/sudoers.d") else [])]
        for f in sudo_files:
            for ln in cm.read_text(f).splitlines():
                s = ln.strip()
                if s and not s.startswith("#") and "NOPASSWD" in s and not s.startswith(("%sudo", "%wheel", "%admin")):
                    self.add("系统层", f"sudo 免密授权: {cm.short(s, 100)}", S.HIGH if "ALL" in s else S.MEDIUM, "", f"{f}: {s}", "移除不必要的 NOPASSWD")
        for ln in cm.read_text("/etc/group").splitlines():
            p = ln.split(":")
            if len(p) == 4 and p[0] in ("wheel", "sudo", "admin", "root", "docker") and p[3].strip():
                self.add("系统层", f"特权组 {p[0]} 成员: {p[3]}", S.LOW if p[0] != "root" else S.MEDIUM, "", ln, "核实成员是否必要")
        # SUID 提权文件
        gtfo = set(cm.ioc()["suid_gtfo"])
        r = run(["find", "/", "-xdev", "-perm", "-4000", "-type", "f"], 180)
        for path in r.out.splitlines():
            base = os.path.basename(path)
            if base in gtfo:
                self.add("系统层", f"可提权 SUID 文件: {path}", S.HIGH, "GTFOBins 可利用", path, f"chmod u-s {path}")
            elif cm.suspicious_path(path):
                self.add("系统层", f"可疑目录下的 SUID 文件: {path}", S.CRITICAL, "", path, "取证后删除")
        if which("getcap"):
            r = run(["getcap", "-r", "/usr", "/bin", "/sbin", "/opt", "/tmp"], 120)
            for ln in r.out.splitlines():
                if re.search(r"cap_(setuid|sys_admin|dac_override|sys_ptrace)", ln):
                    self.add("系统层", f"危险 Capabilities: {cm.short(ln, 120)}", S.HIGH, "", ln, "setcap -r <文件>")

    # ---------------- 系统层: Windows
    def system_windows(self):
        users = ps_json("Get-LocalUser | Select-Object Name,Enabled,@{n='LastLogon';e={\"$($_.LastLogon)\"}},"
                        "@{n='Created';e={\"$($_.PasswordLastSet)\"}},PasswordRequired,SID")
        admins = ps_json("Get-LocalGroupMember -SID S-1-5-32-544 | Select-Object Name,ObjectClass,PrincipalSource")
        reg_names = run_ps("Get-ChildItem 'HKLM:\\SAM\\SAM\\Domains\\Account\\Users\\Names' | ForEach-Object { $_.PSChildName }")
        wmi_names = {str(u.get("Name", "")).lower() for u in users}
        for name in reg_names.out.split():
            if name.lower() not in wmi_names:
                self.add("系统层", f"隐藏账号 (仅注册表 SAM 可见): {name}", S.CRITICAL, "常见影子账号手法", name,
                         "删除 SAM 中对应项并检查 F 值克隆 (RID 劫持)")
        if not reg_names.out.strip():
            console.dim("SAM 注册表需 SYSTEM 权限读取, 隐藏账号检测降级为 $ 后缀判定")
        for u in users:
            n = str(u.get("Name", ""))
            if n.endswith("$"):
                self.add("系统层", f"以 $ 结尾的可疑本地账号: {n}", S.CRITICAL, "", str(u), "删除该账号")
            if u.get("Enabled") and not u.get("PasswordRequired"):
                self.add("系统层", f"启用且无需口令的账号: {n}", S.HIGH, "", str(u), "net user <账号> /passwordreq:yes")
            if n.lower() in ("guest", "defaultaccount") and u.get("Enabled"):
                self.add("系统层", f"内置账号 {n} 处于启用状态", S.HIGH, "", str(u), f"net user {n} /active:no")
        with open(self.ctx.path("raw", "local_users.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(map(str, users)) + "\n\n[Administrators]\n" + "\n".join(map(str, admins)))
        if len(admins) > 2:
            self.add("系统层", f"本地管理员组成员 {len(admins)} 个", S.LOW, "", "\n".join(str(a.get("Name")) for a in admins), "清理非必要管理员")
        # 粘滞键/映像劫持类提权后门
        ifeo = ps_json("Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options' | "
                       "ForEach-Object { $d=(Get-ItemProperty $_.PSPath).Debugger; if($d){ [pscustomobject]@{K=$_.PSChildName;D=$d} } }")
        for e in ifeo:
            sev = S.CRITICAL if str(e.get("K", "")).lower() in ("sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe") else S.HIGH
            self.add("系统层", f"映像劫持 (IFEO Debugger): {e.get('K')}", sev, "粘滞键/辅助功能后门", f"{e.get('K')} -> {e.get('D')}", "删除 Debugger 值")
        for exe in ("sethc.exe", "utilman.exe", "osk.exe"):
            p = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", exe)
            sig = cm.win_signatures([p]).get(p.lower())
            if sig and not cm.is_ms_signed(sig):
                self.add("系统层", f"辅助功能程序被替换: {exe}", S.CRITICAL, "非微软签名", f"{p} {sig}", "sfc /scannow 恢复")
