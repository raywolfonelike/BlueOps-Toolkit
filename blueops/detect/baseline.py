# -*- coding: utf-8 -*-
"""
blueops.detect.baseline —— 子模块5: 系统基线核查 (对标 等保2.0 / GB/T 22239-2019 主机安全 三级要求)
功能: 身份鉴别 (口令复杂度/有效期/锁定/超时)、访问控制 (默认账号/权限/共享)、安全审计 (审计服务/策略/日志保留)、
      入侵防范 (多余服务/端口/补丁/SMBv1/WDigest)、恶意代码防范 (杀软/实时防护), 逐项输出 合规/不合规/需人工 与整改建议
依赖: 标准库 (Windows: secedit / auditpol / PowerShell; Linux: login.defs / pam / sshd_config / systemctl)
适配: Windows 10/11/Server 2016-2022, CentOS 7/Stream 8/9, Ubuntu 20.04/22.04/24.04
"""
from __future__ import annotations

import os
import re
import stat
import tempfile

from ..core import console
from ..core.findings import Severity as S
from ..core.runner import run, run_ps, ps_json, which
from . import common as cm
from .base import DetectModule

PASS, FAIL, MANUAL = "合规", "不合规", "需人工确认"


class BaselineModule(DetectModule):
    key = "baseline"
    name = "系统基线核查"
    desc = "对标 等保2.0 三级 主机安全要求"

    def check(self, clause: str, item: str, standard: str, current, ok: bool | None, sev: int = S.MEDIUM, fix: str = ""):
        status = MANUAL if ok is None else (PASS if ok else FAIL)
        row = {"clause": clause, "item": item, "standard": standard, "current": str(current)[:300], "status": status,
               "severity": sev if status == FAIL else S.INFO, "fix": fix}
        self.ctx.store.baseline.append(row)
        if status == FAIL:
            self.ctx.store.quiet = True
            self.add("基线不合规", f"[{clause}] {item}", sev, f"要求: {standard}", f"当前: {current}", fix, tags=["baseline"])
            self.ctx.store.quiet = False
            console.out(f"    ✗ {item}  当前: {cm.short(str(current), 60)}", "\033[33m")
        elif status == PASS:
            console.dim(f"    ✓ {item}")

    def run(self):
        self.ctx.store.baseline.clear()
        (self.win if self.ctx.is_win else self.linux)()
        rows = self.ctx.store.baseline
        n_fail = sum(1 for r in rows if r["status"] == FAIL)
        console.info(f"基线检查 {len(rows)} 项, 不合规 {n_fail} 项, 合规率 {100 * (len(rows) - n_fail) // max(1, len(rows))}%")

    # ================================================================= Linux
    def linux(self):
        defs = cm.read_text("/etc/login.defs")

        def ld(key, default=None):
            m = re.search(rf"^\s*{key}\s+(\S+)", defs, re.M)
            return m.group(1) if m else default

        pam_txt = "".join(cm.read_text(f) for f in ("/etc/pam.d/system-auth", "/etc/pam.d/password-auth",
                                                    "/etc/pam.d/common-password", "/etc/pam.d/common-auth"))
        pwq = cm.read_text("/etc/security/pwquality.conf")
        self.step("身份鉴别")
        v = int(ld("PASS_MAX_DAYS", 99999))
        self.check("8.1.4.1-a", "口令最长使用期限", "PASS_MAX_DAYS <= 90", v, v <= 90, S.MEDIUM, "sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 90/' /etc/login.defs")
        m = re.search(r"minlen\s*=\s*(\d+)", pam_txt + "\n" + pwq)
        minlen = int(m.group(1)) if m else int(ld("PASS_MIN_LEN", 5))
        self.check("8.1.4.1-a", "口令最小长度", ">= 8", minlen, minlen >= 8, S.MEDIUM, "pwquality.conf 设置 minlen = 8")
        cls = re.search(r"minclass\s*=\s*(\d+)", pam_txt + "\n" + pwq)
        credits = len(re.findall(r"[dulo]credit\s*=\s*-1", pam_txt + "\n" + pwq))
        self.check("8.1.4.1-a", "口令复杂度", "至少包含 3 类字符", f"minclass={cls.group(1) if cls else '未设'} credit项={credits}",
                   bool(cls and int(cls.group(1)) >= 3) or credits >= 3, S.MEDIUM, "pwquality.conf 设置 minclass = 3")
        lock = re.search(r"(pam_faillock|pam_tally2?)\.so.*deny\s*=\s*(\d+)", pam_txt) or re.search(r"deny\s*=\s*(\d+)", cm.read_text("/etc/security/faillock.conf"))
        self.check("8.1.4.1-b", "登录失败锁定", "连续失败 <= 5 次锁定", lock.group(0) if lock else "未配置",
                   bool(lock and int(lock.groups()[-1]) <= 5), S.HIGH, "配置 pam_faillock.so deny=5 unlock_time=900")
        tmout = re.search(r"TMOUT\s*=\s*(\d+)", "".join(cm.read_text(f) for f in ["/etc/profile", "/etc/bashrc", "/etc/bash.bashrc"] +
                                                         [os.path.join("/etc/profile.d", x) for x in (os.listdir("/etc/profile.d") if os.path.isdir("/etc/profile.d") else [])]))
        self.check("8.1.4.1-b", "会话超时自动退出", "TMOUT <= 600", tmout.group(1) if tmout else "未配置",
                   bool(tmout and 0 < int(tmout.group(1)) <= 600), S.LOW, "echo 'export TMOUT=600' >> /etc/profile")
        sshd = cm.read_text("/etc/ssh/sshd_config") + "".join(cm.read_text(f) for f in cm.iter_files(["/etc/ssh/sshd_config.d"], max_depth=1))

        def sv(key, default):
            m = re.search(rf"^\s*{key}\s+(\S+)", sshd, re.M | re.I)
            return m.group(1) if m else default

        self.check("8.1.4.1-c", "SSH 禁止 root 直接登录", "PermitRootLogin no", sv("PermitRootLogin", "yes(默认)"),
                   sv("PermitRootLogin", "yes").lower() in ("no", "prohibit-password", "without-password"), S.HIGH, "sshd_config: PermitRootLogin no")
        self.check("8.1.4.1-c", "SSH 禁止空口令", "PermitEmptyPasswords no", sv("PermitEmptyPasswords", "no"),
                   sv("PermitEmptyPasswords", "no").lower() == "no", S.HIGH, "sshd_config: PermitEmptyPasswords no")
        self.check("8.1.4.1-c", "SSH 最大认证尝试", "MaxAuthTries <= 5", sv("MaxAuthTries", "6(默认)"),
                   sv("MaxAuthTries", "6").isdigit() and int(sv("MaxAuthTries", "6")) <= 5, S.LOW, "sshd_config: MaxAuthTries 4")
        telnet = run(["sh", "-c", "systemctl is-active telnet.socket xinetd vsftpd rsh.socket rlogin.socket 2>/dev/null"], 20).out.split()
        self.check("8.1.4.1-c", "禁用明文远程管理协议", "telnet/rsh/ftp 未运行", " ".join(telnet), "active" not in telnet, S.HIGH, "systemctl disable --now telnet.socket vsftpd")

        self.step("访问控制")
        uid0 = [u["name"] for u in cm.linux_users() if u["uid"] == 0]
        self.check("8.1.4.2-b", "仅 root 拥有 UID 0", "UID=0 账号仅 root", ",".join(uid0), uid0 == ["root"], S.CRITICAL, "删除多余 UID 0 账号")
        empty = []
        for ln in cm.read_text("/etc/shadow").splitlines():
            p = ln.split(":")
            if len(p) > 1 and p[1] == "":
                empty.append(p[0])
        self.check("8.1.4.2-b", "不存在空口令账号", "无空口令", ",".join(empty) or "无", not empty, S.CRITICAL, "passwd -l <账号>")
        for f, mode in (("/etc/passwd", 0o644), ("/etc/shadow", 0o400), ("/etc/group", 0o644), ("/etc/gshadow", 0o400)):
            try:
                cur = stat.S_IMODE(os.stat(f).st_mode)
                self.check("8.1.4.2-c", f"{f} 权限", f"<= {oct(mode)}", oct(cur), cur & ~mode == 0, S.MEDIUM, f"chmod {oct(mode)[2:]} {f}")
            except OSError:
                pass
        um = re.search(r"^\s*UMASK\s+(\d+)", defs, re.M)
        self.check("8.1.4.2-c", "默认 umask", "027 或更严格", um.group(1) if um else "022", bool(um and int(um.group(1), 8) & 0o027 == 0o027), S.LOW,
                   "login.defs: UMASK 027")
        exports = [ln for ln in cm.read_text("/etc/exports").splitlines() if ln.strip() and not ln.startswith("#")]
        self.check("8.1.4.2-c", "NFS 共享", "无共享或已限定来源", "; ".join(exports) or "无",
                   not any("*" in e or "no_root_squash" in e for e in exports), S.MEDIUM, "限制 exports 来源并去除 no_root_squash")
        sel = run(["getenforce"], 10).out.strip() if which("getenforce") else ""
        aa = run(["aa-status", "--enabled"], 10).rc == 0 if which("aa-status") else False
        self.check("8.1.4.2-g", "强制访问控制 (SELinux/AppArmor)", "Enforcing / 已启用", sel or ("AppArmor 启用" if aa else "未启用"),
                   sel == "Enforcing" or aa, S.LOW, "setenforce 1 并修改 /etc/selinux/config")

        self.step("安全审计")
        active = lambda s: run(["systemctl", "is-active", s], 10).out.strip() == "active"
        self.check("8.1.4.3-a", "auditd 审计服务", "运行中", "active" if active("auditd") else "未运行", active("auditd"), S.MEDIUM, "yum/apt install auditd && systemctl enable --now auditd")
        self.check("8.1.4.3-a", "rsyslog 日志服务", "运行中", "active" if active("rsyslog") else "未运行", active("rsyslog") or active("syslog-ng"), S.MEDIUM, "systemctl enable --now rsyslog")
        rules = run(["auditctl", "-l"], 10).out if which("auditctl") else ""
        self.check("8.1.4.3-b", "审计规则覆盖关键文件", "监控 passwd/shadow/sudoers", f"{len(rules.splitlines())} 条规则",
                   all(k in rules for k in ("/etc/passwd", "/etc/shadow")), S.LOW, "auditctl -w /etc/passwd -p wa -k identity")
        rot = re.search(r"^\s*rotate\s+(\d+)", cm.read_text("/etc/logrotate.conf"), re.M)
        weekly = "weekly" in cm.read_text("/etc/logrotate.conf")
        weeks = int(rot.group(1)) if rot else 4
        days = weeks * (7 if weekly else 1)
        self.check("8.1.4.3-c", "日志保留时长", ">= 180 天 (网络安全法)", f"约 {days} 天", days >= 180, S.MEDIUM, "logrotate.conf: rotate 26 (weekly) 并配置日志外发")
        remote = re.search(r"^\s*[^#].*@@?\S+", cm.read_text("/etc/rsyslog.conf"), re.M)
        self.check("8.1.4.3-d", "日志外发集中存储", "配置远程 syslog", remote.group(0).strip() if remote else "未配置", bool(remote), S.LOW, "*.* @@<日志服务器>:514")

        self.step("入侵防范")
        fw = active("firewalld") or "Status: active" in run(["ufw", "status"], 10).out or bool(re.search(r"chain\s+\w+", run(["nft", "list", "ruleset"], 10).out))
        self.check("8.1.4.4-c", "主机防火墙", "已启用", "启用" if fw else "未启用", fw, S.MEDIUM, "systemctl enable --now firewalld / ufw enable")
        aslr = cm.read_text("/proc/sys/kernel/randomize_va_space").strip()
        self.check("8.1.4.4-a", "ASLR 地址随机化", "= 2", aslr, aslr == "2", S.LOW, "sysctl -w kernel.randomize_va_space=2")
        if which("yum") or which("dnf"):
            r = run([which("dnf") or "yum", "-q", "updateinfo", "list", "security"], 180)
            n = len([x for x in r.out.splitlines() if x.strip()]) if r.rc in (0, 100) else -1
        elif which("apt"):
            r = run(["sh", "-c", "apt list --upgradable 2>/dev/null | grep -i -c security"], 120)
            n = int(r.out.strip() or 0) if r.out.strip().isdigit() else -1
        else:
            n = -1
        self.check("8.1.4.4-e", "安全补丁", "无待安装安全更新", "无法获取 (离线?)" if n < 0 else f"{n} 个待更新", None if n < 0 else n == 0, S.MEDIUM,
                   "yum update --security / apt upgrade (先在测试环境验证)")
        kver = os.uname().release
        self.check("8.1.4.4-e", "内核版本", "非 EOL 且已修补", kver, None, S.INFO, "核对厂商安全公告")
        self.check("8.1.4.4-a", "Ctrl-Alt-Del 重启禁用", "已屏蔽", os.path.realpath("/etc/systemd/system/ctrl-alt-del.target"),
                   os.path.realpath("/etc/systemd/system/ctrl-alt-del.target") == "/dev/null", S.LOW, "systemctl mask ctrl-alt-del.target")

        self.step("恶意代码防范")
        av = [n for n in ("clamd", "clamav-daemon", "falcon-sensor", "edr", "sangfor", "qaxsafe", "hids", "YDService", "osqueryd", "wazuh-agent")
              if active(n) or run(["pgrep", "-x", n], 5).rc == 0]
        self.check("8.1.4.5-a", "主机防护软件 (AV/EDR/HIDS)", "已部署并运行", ",".join(av) or "未发现", True if av else None, S.MEDIUM, "部署主机安全 Agent")

    # ================================================================= Windows
    def win(self):
        fd, inf = tempfile.mkstemp(suffix=".inf")
        os.close(fd)
        run(["secedit", "/export", "/cfg", inf, "/areas", "SECURITYPOLICY", "USER_RIGHTS"], 60)
        txt = ""
        for enc in ("utf-16", "utf-8", "gbk"):
            try:
                with open(inf, encoding=enc) as fh:
                    txt = fh.read()
                break
            except Exception:
                continue
        try:
            os.remove(inf)
        except OSError:
            pass

        def sp(key, default=None):
            m = re.search(rf"^\s*{key}\s*=\s*(.+)$", txt, re.M)
            return m.group(1).strip() if m else default

        def num(key, default=-1):
            v = sp(key)
            try:
                return int(str(v).split(",")[-1].strip('"'))
            except (TypeError, ValueError):
                return default

        def reg(path, name):
            r = run_ps(f"(Get-ItemProperty -Path '{path}' -Name '{name}').'{name}'")
            return r.out.strip()

        self.step("身份鉴别")
        self.check("8.1.4.1-a", "密码复杂度要求", "已启用", num("PasswordComplexity"), num("PasswordComplexity") == 1, S.MEDIUM, "secpol.msc → 账户策略 → 密码必须符合复杂性要求: 启用")
        self.check("8.1.4.1-a", "密码长度最小值", ">= 8", num("MinimumPasswordLength"), num("MinimumPasswordLength") >= 8, S.MEDIUM, "net accounts /minpwlen:8")
        mx = num("MaximumPasswordAge")
        self.check("8.1.4.1-a", "密码最长使用期限", "<= 90 天", mx, 0 < mx <= 90, S.MEDIUM, "net accounts /maxpwage:90")
        self.check("8.1.4.1-a", "强制密码历史", ">= 5", num("PasswordHistorySize"), num("PasswordHistorySize") >= 5, S.LOW, "net accounts /uniquepw:5")
        lc = num("LockoutBadCount")
        self.check("8.1.4.1-b", "账户锁定阈值", "1-5 次", lc, 0 < lc <= 5, S.HIGH, "net accounts /lockoutthreshold:5 /lockoutduration:15")
        ss = reg(r"HKCU:\Control Panel\Desktop", "ScreenSaveTimeOut")
        self.check("8.1.4.1-b", "屏幕保护超时锁定", "<= 600 秒", ss or "未设置", bool(ss.isdigit() and 0 < int(ss) <= 600), S.LOW, "组策略 → 屏幕保护程序超时 600")
        nla = reg(r"HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication")
        self.check("8.1.4.1-c", "RDP 网络级身份验证 (NLA)", "启用", nla, nla == "1", S.MEDIUM, "系统属性 → 远程 → 仅允许使用网络级别身份验证")
        enc = reg(r"HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "MinEncryptionLevel")
        self.check("8.1.4.1-c", "RDP 加密级别", ">= 3 (高)", enc, enc.isdigit() and int(enc) >= 3, S.LOW, "组策略 → 远程桌面 → 设置客户端连接加密级别: 高")

        self.step("访问控制")
        users = {str(u.get("Name")).lower(): u for u in ps_json("Get-LocalUser | Select-Object Name,Enabled,SID")}
        guest = next((u for u in users.values() if str(u.get("SID", {}).get("Value", u.get("SID", ""))).endswith("-501")), users.get("guest"))
        self.check("8.1.4.2-b", "Guest 账号禁用", "已禁用", (guest or {}).get("Enabled"), not (guest or {}).get("Enabled"), S.HIGH, "net user guest /active:no")
        admin = next((u for u in users.values() if str(u.get("SID", {}).get("Value", u.get("SID", ""))).endswith("-500")), {})
        self.check("8.1.4.2-b", "内置 Administrator 重命名", "已重命名", admin.get("Name"), str(admin.get("Name", "")).lower() != "administrator", S.LOW, "secpol.msc → 重命名系统管理员账户")
        shares = ps_json("Get-SmbShare | Where-Object { $_.Name -notmatch '^(ADMIN|IPC|[A-Z])\\$$' } | Select-Object Name,Path")
        self.check("8.1.4.2-c", "非默认共享", "无多余共享", ", ".join(f"{s['Name']}={s.get('Path')}" for s in shares) or "无", not shares, S.MEDIUM, "Remove-SmbShare -Name <共享名>")
        auto = reg(r"HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "AutoShareServer") or reg(r"HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "AutoShareWks")
        self.check("8.1.4.2-c", "默认管理共享 (C$/ADMIN$)", "按需关闭", auto or "启用(默认)", None, S.INFO, "AutoShareServer=0 (评估对运维影响后执行)")
        ra = reg(r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa", "RestrictAnonymous")
        self.check("8.1.4.2-c", "限制匿名枚举 SAM", "RestrictAnonymous=1", ra or "0", ra in ("1", "2"), S.MEDIUM, "Lsa\\RestrictAnonymous = 1")
        uac = reg(r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
        self.check("8.1.4.2-d", "UAC 用户账户控制", "启用", uac, uac == "1", S.MEDIUM, "EnableLUA = 1")

        self.step("安全审计")
        ap = run(["auditpol", "/get", "/category:*", "/r"], 30).out
        need = {"0cce9215-69ae-11d9-bed3-505054503030": "登录", "0cce9217-69ae-11d9-bed3-505054503030": "账户锁定",
                "0cce9235-69ae-11d9-bed3-505054503030": "用户账户管理", "0cce922b-69ae-11d9-bed3-505054503030": "进程创建",
                "0cce9237-69ae-11d9-bed3-505054503030": "安全组管理", "0cce922f-69ae-11d9-bed3-505054503030": "审核策略更改"}
        for guid, label in need.items():
            line = next((ln for ln in ap.splitlines() if guid in ln.lower()), "")
            setting = line.split(",")[4] if line.count(",") >= 4 else "未知"
            ok = "success" in setting.lower() or "成功" in setting
            self.check("8.1.4.3-a", f"审核策略: {label}", "成功和失败", setting or "无审核", ok, S.MEDIUM if label != "进程创建" else S.LOW,
                       f"auditpol /set /subcategory:{{{guid}}} /success:enable /failure:enable")
        size = ps_json("Get-WinEvent -ListLog Security | Select-Object MaximumSizeInBytes")
        mb = (size[0].get("MaximumSizeInBytes", 0) // 1048576) if size else 0
        self.check("8.1.4.3-c", "安全日志容量", ">= 1024 MB 或外发", f"{mb} MB", mb >= 1024, S.MEDIUM, "wevtutil sl Security /ms:1073741824")
        cl = reg(r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa", "SCENoApplyLegacyAuditPolicy")
        self.check("8.1.4.3-b", "强制使用高级审核策略", "=1", cl or "未设置", cl == "1", S.LOW, "安全选项 → 强制审核策略子类别设置: 启用")
        ps_log = reg(r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging")
        self.check("8.1.4.3-a", "PowerShell 脚本块日志", "启用", ps_log or "未启用", ps_log == "1", S.LOW, "组策略启用 PowerShell 脚本块日志记录")

        self.step("入侵防范")
        fw = ps_json("Get-NetFirewallProfile | Select-Object Name,Enabled")
        off = [f["Name"] for f in fw if not f.get("Enabled")]
        self.check("8.1.4.4-c", "Windows 防火墙", "所有配置文件启用", "关闭: " + ",".join(off) if off else "全部启用", not off and bool(fw), S.MEDIUM, "Set-NetFirewallProfile -All -Enabled True")
        smb1 = run_ps("(Get-SmbServerConfiguration).EnableSMB1Protocol").out.strip()
        self.check("8.1.4.4-c", "SMBv1 协议", "禁用", smb1, smb1.lower() == "false", S.HIGH, "Set-SmbServerConfiguration -EnableSMB1Protocol $false")
        wd = reg(r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential")
        self.check("8.1.4.4-a", "WDigest 明文凭据缓存", "UseLogonCredential=0", wd or "未设置(0)", wd in ("", "0"), S.HIGH, "删除或设置 UseLogonCredential = 0")
        lm = reg(r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel")
        self.check("8.1.4.4-a", "LAN Manager 身份验证级别", ">= 3 (仅 NTLMv2)", lm or "未设置", lm.isdigit() and int(lm) >= 3, S.MEDIUM, "LmCompatibilityLevel = 5")
        runas = reg(r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL")
        self.check("8.1.4.4-a", "LSA 保护 (RunAsPPL)", "=1", runas or "未启用", runas in ("1", "2"), S.LOW, "Lsa\\RunAsPPL = 1 (重启生效)")
        nda = reg(r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun")
        self.check("8.1.4.4-a", "禁用自动播放", "NoDriveTypeAutoRun=255", nda or "未设置", nda == "255", S.LOW, "组策略 → 关闭自动播放: 所有驱动器")
        hf = ps_json("Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID,@{n='D';e={\"$($_.InstalledOn)\"}}")
        last = hf[0].get("D", "") if hf else ""
        days_ago = -1
        m = re.search(r"(\d{1,4})[/-](\d{1,2})[/-](\d{1,4})", last)
        if m:
            import datetime as _dt
            a, b, c = (int(x) for x in m.groups())
            y, mo, d = (a, b, c) if a > 1000 else (c, a, b)
            try:
                days_ago = (_dt.date.today() - _dt.date(y, mo, d)).days
            except ValueError:
                pass
        self.check("8.1.4.4-e", "系统补丁更新", "最近补丁 <= 60 天", f"{last} ({hf[0].get('HotFixID') if hf else '无'})", None if days_ago < 0 else days_ago <= 60,
                   S.MEDIUM, "Windows Update / WSUS 安装最新累积更新")
        svc = ps_json("Get-Service -Name TlntSvr,RemoteRegistry,SNMP,simptcp,FTPSVC,W3SVC,MSFTPSVC -ErrorAction SilentlyContinue | "
                      "Where-Object { $_.Status -eq 'Running' } | Select-Object Name")
        self.check("8.1.4.4-c", "多余高风险服务", "Telnet/RemoteRegistry/SNMP/FTP 停用", ",".join(s["Name"] for s in svc) or "无",
                   not any(s["Name"] in ("TlntSvr", "RemoteRegistry", "simptcp") for s in svc), S.MEDIUM, "Set-Service <名称> -StartupType Disabled")

        self.step("恶意代码防范")
        mp = ps_json("Get-MpComputerStatus | Select-Object AMServiceEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge")
        av3 = ps_json("Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName")
        names = ",".join(a.get("displayName", "") for a in av3)
        rt = bool(mp and mp[0].get("RealTimeProtectionEnabled"))
        self.check("8.1.4.5-a", "防病毒软件实时防护", "已安装并开启实时防护", f"{names or 'Defender'} 实时={rt}",
                   rt or bool(names.replace("Windows Defender", "").strip(", ")), S.HIGH, "开启 Defender 实时保护或部署企业 EDR")
        if mp:
            age = mp[0].get("AntivirusSignatureAge", 999)
            self.check("8.1.4.5-b", "病毒库更新", "<= 7 天", f"{age} 天", isinstance(age, int) and age <= 7, S.LOW, "Update-MpSignature")
