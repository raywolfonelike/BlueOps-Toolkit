# -*- coding: utf-8 -*-
"""
blueops.detect.persistence —— 子模块2: 后门与持久化探测
功能: Windows: 注册表全启动项 (Run/RunOnce/Winlogon/AppInit/IFEO/LSA/BootExecute/Active Setup) / 计划任务 /
               系统服务 (路径+签名) / 启动目录 / 驱动签名 (驱动级后门) / WMI 事件订阅 / SSH 公钥
      Linux:   crontab 全量 (用户/系统/anacron/at) / systemd unit / rc.local & init.d / bash 环境后门 /
               rootkit 特征 (ld.so.preload, 内核模块, 已知文件, 隐藏进程) / SSH authorized_keys / PAM / alias
依赖: 标准库
适配: Windows 10/11/Server 2016-2022, CentOS 7/Stream 8/9, Ubuntu 20.04/22.04/24.04
"""
from __future__ import annotations

import glob
import os
import re
import stat

from ..core import console
from ..core.findings import Severity as S
from ..core.runner import run, ps_json, which
from . import common as cm
from .base import DetectModule

_WIN_RUN_KEYS = [
    r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
    r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows",
]
_WIN_SPECIAL = {
    r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon": {"Userinit": r"c:\windows\system32\userinit.exe,", "Shell": "explorer.exe"},
    r"HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager": {"BootExecute": "autocheck autochk *"},
    r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows": {"AppInit_DLLs": ""},
    r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows": {"AppInit_DLLs": ""},
}
_LSA_DEFAULT = {"msv1_0", "kerberos", "wdigest", "tspkg", "pku2u", "schannel", "cloudap", "negoexts", "livessp", "scecli", ""}


class PersistenceModule(DetectModule):
    key = "persistence"
    name = "后门与持久化探测"
    desc = "启动项 / 计划任务 / 服务 / 驱动 / Rootkit / SSH 公钥"

    def run(self):
        if self.ctx.is_win:
            for title, fn in (("注册表启动项", self.win_registry), ("计划任务", self.win_tasks), ("系统服务", self.win_services),
                              ("启动目录", self.win_startup), ("驱动签名 (驱动级后门)", self.win_drivers),
                              ("WMI 事件订阅", self.win_wmi), ("SSH 公钥", self.ssh_keys)):
                self.step(title)
                fn()
        else:
            for title, fn in (("crontab 全量审计", self.lx_cron), ("systemd 服务", self.lx_systemd), ("rc.local / init.d", self.lx_rc),
                              ("bash 环境后门", self.lx_shell), ("Rootkit 特征", self.lx_rootkit), ("PAM / 动态链接劫持", self.lx_pam),
                              ("SSH authorized_keys", self.ssh_keys)):
                self.step(title)
                fn()

    # ------------------------------------------------------------- 通用
    def _judge_cmd(self, cat: str, where: str, cmd: str, sig_map: dict | None = None, base_sev: int = S.INFO):
        """根据命令特征 / 路径 / 签名对一条启动命令定级"""
        hits = cm.match_cmd(cmd)
        exe = cm.extract_exe(cmd)
        sev, reasons = base_sev, []
        if hits:
            sev = max(sev, hits[0][0])
            reasons.append("命中特征: " + "、".join(n for _, n in hits[:3]))
        if exe and cm.suspicious_path(exe):
            sev = max(sev, S.HIGH)
            reasons.append("位于临时/用户可写目录")
        if exe and not os.path.exists(exe) and not hits and cm.IS_WIN:
            sev = max(sev, S.LOW)
            reasons.append("目标文件不存在 (残留或被删除)")
        if sig_map is not None and exe:
            sig = sig_map.get(exe.lower())
            if sig and sig["status"] != "Valid" and os.path.exists(exe):
                sev = max(sev, S.MEDIUM)
                reasons.append(f"签名状态 {sig['status'] or '无签名'}")
        h = cm.file_hashes(exe) if exe and os.path.isfile(exe) and sev >= S.MEDIUM else {}
        bad = cm.ioc()["malicious_hashes"].get(h.get("sha256", ""))
        if bad:
            sev, reasons = S.CRITICAL, reasons + [f"命中恶意哈希: {bad}"]
        if sev >= S.LOW:
            self.add(cat, f"{where}: {cm.short(exe or cmd, 90)}", sev, "；".join(reasons),
                     f"{where}\n{cmd}\n{('SHA256=' + h['sha256']) if h else ''}", "确认来源, 非授权项删除并取证样本")
        return sev

    def ssh_keys(self):
        homes = [(os.path.basename(p), p) for p in cm.win_profiles()] if self.ctx.is_win else cm.linux_homes() + [("root", "/root")]
        files = []
        for user, h in homes:
            files += [(user, os.path.join(h, ".ssh", f)) for f in ("authorized_keys", "authorized_keys2")]
        if self.ctx.is_win:
            files.append(("Administrators", os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "ssh", "administrators_authorized_keys")))
        for user, f in dict.fromkeys(files):
            if not os.path.isfile(f):
                continue
            text = cm.read_text(f)
            keys = [k for k in text.splitlines() if k.strip() and not k.startswith("#")]
            mt = os.path.getmtime(f)
            recent = cm.recent(mt, self.s.file_recent_days)
            for k in keys:
                parts = k.split()
                comment = parts[-1] if len(parts) >= 3 else ""
                sev = S.MEDIUM if recent else S.LOW
                if re.search(r"command=|environment=", k):
                    sev = S.HIGH
                self.add("SSH 公钥", f"{user} 存在 SSH 公钥 {comment or parts[0] if parts else ''}{' (近期修改)' if recent else ''}",
                         sev, f"文件 {f} 修改时间 {cm.fmt_ts(mt)}", cm.short(k, 600), "逐条核对公钥归属, 删除未知公钥", cm.fmt_ts(mt), ["ssh"])

    # ------------------------------------------------------------- Windows
    def win_registry(self):
        keys = "','".join(_WIN_RUN_KEYS)
        rows = ps_json(
            f"foreach($k in @('{keys}')){{ if(Test-Path $k){{ $i=Get-ItemProperty $k; "
            "$i.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "
            "[pscustomobject]@{K=$k; N=$_.Name; V=\"$($_.Value)\"} } } }")
        # HKU 下其他用户的 Run
        rows += ps_json("Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.Name -match 'S-1-5-21-[\\d-]+$' } | ForEach-Object { "
                        "$k=\"Registry::$($_.Name)\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\"; if(Test-Path $k){ "
                        "(Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "
                        "[pscustomobject]@{K=$k; N=$_.Name; V=\"$($_.Value)\"} } } }")
        sigs = cm.win_signatures([cm.extract_exe(r.get("V", "")) for r in rows])
        for r in rows:
            if r.get("N") in ("load", "run") or r["K"].endswith("Run") or "Run" in r["K"]:
                if r["V"].strip():
                    self._judge_cmd("注册表启动项", f"{r['K']}\\{r['N']}", r["V"], sigs, S.INFO)
        for key, expect in _WIN_SPECIAL.items():
            vals = ps_json(f"$i=Get-ItemProperty '{key}'; [pscustomobject]@{{" + ";".join(f"{n}=\"$($i.{n})\"" for n in expect) + "}")
            for v in vals:
                for n, default in expect.items():
                    cur = str(v.get(n, "")).strip()
                    if cur.lower().rstrip(", ") != default.lower().rstrip(", ") and cur:
                        self.add("注册表启动项", f"{n} 被篡改", S.CRITICAL if n in ("Userinit", "Shell", "AppInit_DLLs") else S.HIGH,
                                 f"默认值 '{default}'", f"{key}\\{n} = {cur}", "恢复默认值并分析附加程序")
        lsa = ps_json("$i=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa'; "
                      "[pscustomobject]@{SP=($i.'Security Packages' -join ','); AP=($i.'Authentication Packages' -join ','); NP=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\NetworkProvider\\Order').ProviderOrder}")
        for v in lsa:
            for pkg in re.split(r"[,\s]+", f"{v.get('SP', '')},{v.get('AP', '')}".replace('"', "")):
                if pkg.lower() not in _LSA_DEFAULT:
                    self.add("注册表启动项", f"非默认 LSA 安全包: {pkg}", S.HIGH, "Mimikatz mimilib/SSP 注入可记录明文口令", str(v), "移除并重启")
            for np in str(v.get("NP", "")).split(","):
                if np and np.lower() not in ("rdpnp", "lanmanworkstation", "webclient", "p9np", "vmhgfs", "prl_np", "vboxsf"):
                    self.add("注册表启动项", f"非常见 NetworkProvider: {np}", S.MEDIUM, "NPPSpy 类口令窃取手法", str(v), "核实提供程序来源")
        setup = ps_json("Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Active Setup\\Installed Components' | ForEach-Object { "
                        "$s=(Get-ItemProperty $_.PSPath).StubPath; if($s){ [pscustomobject]@{K=$_.PSChildName; V=\"$s\"} } }")
        for r in setup:
            self._judge_cmd("注册表启动项", f"Active Setup {r['K']}", r["V"], None, S.INFO)

    def win_tasks(self):
        tasks = ps_json("Get-ScheduledTask | ForEach-Object { $t=$_; foreach($a in $t.Actions){ [pscustomobject]@{"
                        "P=$t.TaskPath; N=$t.TaskName; S=\"$($t.State)\"; A=\"$($t.Author)\"; U=\"$($t.Principal.UserId)\"; "
                        "E=\"$($a.Execute) $($a.Arguments)\"; D=\"$($t.Date)\"} } }", 300)
        console.info(f"计划任务 {len(tasks)} 条")
        sigs = cm.win_signatures([cm.extract_exe(t.get("E", "")) for t in tasks if not str(t.get("P", "")).startswith("\\Microsoft\\")])
        for t in tasks:
            cmd = str(t.get("E", "")).strip()
            if not cmd:
                continue
            ms = str(t.get("P", "")).startswith("\\Microsoft\\")
            sev = self._judge_cmd("计划任务", f"{t['P']}{t['N']} [{t.get('U')}]", cmd, None if ms else sigs, S.INFO if ms else S.LOW if not cm.match_cmd(cmd) else S.INFO)
            if ms and sev >= S.MEDIUM:
                self.add("计划任务", f"伪装在微软目录下的可疑任务: {t['N']}", S.HIGH, "", str(t), "删除任务")
        # 隐藏计划任务: 注册表存在但 SD 被删除 (Tarrask 手法)
        hidden = ps_json("Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree' -Recurse | "
                         "ForEach-Object { $p=Get-ItemProperty $_.PSPath; if($p.Id -and -not $p.SD){ [pscustomobject]@{N=$_.Name} } }")
        for h in hidden:
            self.add("计划任务", f"隐藏计划任务 (SD 值被删除): {h.get('N')}", S.CRITICAL, "HAFNIUM Tarrask 隐藏手法", str(h), "删除对应注册表项与 Tasks 目录文件")

    def win_services(self):
        svcs = ps_json("Get-CimInstance Win32_Service | Select-Object Name,DisplayName,PathName,StartMode,State,StartName", 180)
        console.info(f"系统服务 {len(svcs)} 个")
        exes = {s["Name"]: cm.extract_exe(s.get("PathName") or "") for s in svcs}
        sigs = cm.win_signatures(list(exes.values()))
        for s in svcs:
            path = s.get("PathName") or ""
            exe = exes[s["Name"]]
            sig = sigs.get(exe.lower()) if exe else None
            if s.get("StartMode") == "Disabled" or cm.is_ms_signed(sig):
                continue
            base = S.INFO
            if path and ("cmd" in path.lower() or "powershell" in path.lower()):
                base = S.HIGH
            if path and " " in path.split(".exe")[0] and not path.startswith('"') and ".exe" in path.lower():
                self.add("系统服务", f"服务路径未加引号 (提权风险): {s['Name']}", S.LOW, "", path, "为 ImagePath 添加引号")
            self._judge_cmd("系统服务", f"服务 {s['Name']} ({s.get('DisplayName')}) [{s.get('StartMode')}/{s.get('State')}]", path, sigs, base)

    def win_startup(self):
        dirs = [os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), r"Microsoft\Windows\Start Menu\Programs\StartUp")]
        dirs += [os.path.join(p, r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup") for p in cm.win_profiles()]
        files = [f for f in cm.iter_files(dirs, max_depth=2) if not f.lower().endswith("desktop.ini")]
        sigs = cm.win_signatures([f for f in files if cm.magic(f) == "PE"])
        for f in files:
            content = cm.read_text(f, 65536) if not f.lower().endswith((".exe", ".lnk")) else ""
            if f.lower().endswith(".lnk"):
                tgt = ps_json(f"$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{f}'); [pscustomobject]@{{T=$s.TargetPath; A=$s.Arguments}}")
                content = " ".join(f"{t.get('T', '')} {t.get('A', '')}" for t in tgt)
            self._judge_cmd("启动目录", f, content or f, sigs, S.LOW)

    def win_drivers(self):
        drv = ps_json("Get-CimInstance Win32_SystemDriver | Where-Object { $_.State -eq 'Running' } | Select-Object Name,PathName,DisplayName", 180)
        paths = [cm.expand_win(d.get("PathName") or "") for d in drv]
        sigs = cm.win_signatures(paths, 900)
        unsigned = 0
        for d, p in zip(drv, paths):
            sig = sigs.get(p.lower())
            if not sig:
                continue
            if sig["status"] != "Valid":
                unsigned += 1
                sev = S.CRITICAL if cm.suspicious_path(p) else S.HIGH
                self.add("驱动", f"未签名/签名无效的已加载驱动: {d['Name']}", sev, f"签名状态 {sig['status']}",
                         f"{p}\n{cm.file_hashes(p).get('sha256', '')}", "使用 PC Hunter/Autoruns 复核, 确认后禁用驱动服务")
        console.info(f"运行中驱动 {len(drv)} 个, 签名异常 {unsigned} 个")
        r = run(["bcdedit", "/enum", "{current}"], 20)
        if re.search(r"testsigning\s+Yes", r.out, re.I) or re.search(r"nointegritychecks\s+Yes", r.out, re.I):
            self.add("驱动", "系统开启测试签名/关闭驱动完整性校验", S.CRITICAL, "允许加载任意未签名驱动 (rootkit 前置条件)", r.out[:1500],
                     "bcdedit /set testsigning off; bcdedit /set nointegritychecks off")

    def win_wmi(self):
        subs = ps_json("Get-CimInstance -Namespace root\\subscription -ClassName __FilterToConsumerBinding | ForEach-Object { "
                       "[pscustomobject]@{F=\"$($_.Filter)\"; C=\"$($_.Consumer)\"} }")
        cons = ps_json("Get-CimInstance -Namespace root\\subscription -ClassName CommandLineEventConsumer | Select-Object Name,CommandLineTemplate,ExecutablePath")
        cons += ps_json("Get-CimInstance -Namespace root\\subscription -ClassName ActiveScriptEventConsumer | Select-Object Name,ScriptText,ScriptFileName")
        for c in cons:
            if str(c.get("Name")) in ("SCM Event Log Consumer", "BVTConsumer"):
                continue
            self.add("WMI 持久化", f"WMI 事件消费者: {c.get('Name')}", S.CRITICAL, "无文件持久化常用手法", str(c),
                     "Remove-CimInstance 删除 Filter/Consumer/Binding 三件套")
        for b in subs:
            if "SCM Event Log" not in str(b.get("C")) and "BVT" not in str(b.get("C")):
                self.add("WMI 持久化", "WMI FilterToConsumerBinding", S.HIGH, "", str(b), "核实并删除")

    # ------------------------------------------------------------- Linux
    def lx_cron(self):
        files = [p for p in ("/etc/crontab", "/etc/anacrontab") if os.path.isfile(p)]
        for d in ("/etc/cron.d", "/var/spool/cron", "/var/spool/cron/crontabs", "/etc/cron.hourly", "/etc/cron.daily",
                  "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/at", "/var/spool/cron/atjobs"):
            files += [p for p in glob.glob(os.path.join(d, "*")) if os.path.isfile(p)]
        total = 0
        for f in files:
            text = cm.read_text(f, 1 << 20)
            is_script_dir = any(f.startswith(x) for x in ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"))
            mt = os.path.getmtime(f)
            for ln in text.splitlines():
                s = ln.strip()
                if not s or s.startswith("#") or re.match(r"^[A-Z_]+=", s):
                    continue
                total += 1
                hits = cm.match_cmd(s)
                if hits:
                    self.add("crontab", f"可疑定时任务 ({hits[0][1]}): {os.path.basename(f)}", hits[0][0], f"文件 {f}", s,
                             "删除该任务并定位其调用的样本", cm.fmt_ts(mt), ["cron"])
                elif re.search(r"(/tmp/|/dev/shm/|/var/tmp/|\s\.\w+|curl|wget|base64)", s) and not is_script_dir:
                    self.add("crontab", f"定时任务引用可疑路径/下载: {os.path.basename(f)}", S.MEDIUM, f"文件 {f}", s, "核实任务用途", cm.fmt_ts(mt), ["cron"])
                if is_script_dir:
                    break
            if cm.recent(mt, self.s.file_recent_days) and f.startswith("/var/spool"):
                self.add("crontab", f"用户 crontab 近期被修改: {f}", S.MEDIUM, "", text[:1500], "核实修改人", cm.fmt_ts(mt), ["cron"])
        # 被 \r 隐藏的 cron 条目 (cat 显示时被覆盖)
        for f in files:
            if "\r" in cm.read_text(f, 1 << 20):
                self.add("crontab", f"crontab 含回车隐藏字符: {f}", S.HIGH, "利用 \\r 在 cat 时隐藏真实命令", repr(cm.read_text(f, 4000)), "cat -A 查看并清理")
        console.info(f"审计定时任务 {total} 条, 文件 {len(files)} 个")

    def lx_systemd(self):
        dirs = ["/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/system", "/etc/systemd/user"]
        dirs += [os.path.join(h, ".config/systemd/user") for _, h in cm.linux_homes()]
        pkg_owned = set()
        if which("rpm"):
            pkg_owned = set(run(["rpm", "-qal"], 120).out.splitlines())
        elif which("dpkg-query"):
            r = run(["sh", "-c", "cat /var/lib/dpkg/info/*.list"], 60)
            pkg_owned = set(r.out.splitlines())
        for f in cm.iter_files(dirs, exts=(".service", ".timer", ".socket", ".path"), max_depth=3):
            real = os.path.realpath(f)
            text = cm.read_text(real, 200000)
            execs = re.findall(r"^\s*Exec(?:Start|StartPre|StartPost|Reload|Stop)\s*=\s*[-@:+!]*(.+)$", text, re.M)
            owned = real in pkg_owned or f in pkg_owned
            mt = os.path.getmtime(real)
            for e in execs:
                hits = cm.match_cmd(e)
                exe = e.split()[0] if e.split() else ""
                if hits:
                    self.add("systemd", f"可疑服务 {os.path.basename(f)} ({hits[0][1]})", hits[0][0], real, e, "systemctl disable --now 并删除 unit", cm.fmt_ts(mt))
                elif cm.suspicious_path(exe):
                    self.add("systemd", f"服务执行可疑路径: {os.path.basename(f)}", S.HIGH, real, e, "核实并删除", cm.fmt_ts(mt))
                elif not owned and pkg_owned and f.startswith(("/etc/systemd", "/run/systemd")) and not os.path.islink(f):
                    sev = S.MEDIUM if cm.recent(mt, self.s.file_recent_days) else S.LOW
                    self.add("systemd", f"非软件包安装的服务: {os.path.basename(f)}", sev, f"修改时间 {cm.fmt_ts(mt)}", e, "核实服务来源", cm.fmt_ts(mt))

    def lx_rc(self):
        for f in ("/etc/rc.local", "/etc/rc.d/rc.local", "/etc/init.d/rc.local", "/etc/rc.d/init.d/functions"):
            if not os.path.isfile(f):
                continue
            for ln in cm.read_text(f).splitlines():
                s = ln.strip()
                if s and not s.startswith("#") and s not in ("exit 0", "touch /var/lock/subsys/local"):
                    hits = cm.match_cmd(s)
                    self.add("rc.local", f"{f} 存在自启命令", hits[0][0] if hits else S.LOW, hits[0][1] if hits else "", s, "核实命令用途")
        for f in cm.iter_files(["/etc/init.d", "/etc/rc.d/init.d"], max_depth=1):
            text = cm.read_text(f, 300000)
            hits = cm.match_cmd(text)
            if hits and hits[0][0] >= S.HIGH:
                self.add("init.d", f"init 脚本含可疑命令: {f} ({hits[0][1]})", hits[0][0], "", cm.short(text, 1500), "核实并删除")

    def lx_shell(self):
        files = ["/etc/profile", "/etc/bashrc", "/etc/bash.bashrc", "/etc/environment", "/etc/zshrc"]
        files += glob.glob("/etc/profile.d/*")
        for _, h in cm.linux_homes() + [("root", "/root")]:
            files += [os.path.join(h, n) for n in (".bashrc", ".bash_profile", ".profile", ".bash_logout", ".zshrc", ".bash_login")]
        for f in dict.fromkeys(files):
            if not os.path.isfile(f):
                continue
            text = cm.read_text(f, 500000)
            for ln in text.splitlines():
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                hits = cm.match_cmd(s)
                if hits and hits[0][0] >= S.MEDIUM:
                    self.add("bash 后门", f"Shell 环境文件可疑语句 ({hits[0][1]}): {f}", hits[0][0], "", s, "删除该语句")
                elif re.match(r"alias\s+(ls|ps|netstat|ss|top|cat|sudo|ssh|lsof|kill|crontab)=", s):
                    self.add("bash 后门", f"系统命令被 alias 劫持: {f}", S.HIGH, "", s, "删除 alias")
                elif re.search(r"\b(PROMPT_COMMAND|LD_PRELOAD|LD_LIBRARY_PATH)\s*=", s):
                    self.add("bash 后门", f"环境变量劫持 ({s.split('=')[0].split()[-1]}): {f}", S.HIGH, "", s, "删除该语句")
                elif re.search(r"(trap\s+.+\s+DEBUG|HISTFILE=/dev/null|unset\s+HISTFILE|HISTSIZE=0)", s):
                    self.add("bash 后门", f"历史记录被禁用/DEBUG trap: {f}", S.MEDIUM, "反取证手法", s, "删除该语句")

    def lx_rootkit(self):
        rules = cm.ioc()
        pre = "/etc/ld.so.preload"
        if os.path.isfile(pre) and cm.read_text(pre).strip():
            self.add("Rootkit", "存在 /etc/ld.so.preload 动态库预加载", S.CRITICAL, "用户态 rootkit (libprocesshider 等) 典型手法",
                     cm.read_text(pre), "确认 so 文件后清空该文件, 重启相关服务")
        for f in rules["rootkit_files"]:
            if f != pre and os.path.exists(f):
                self.add("Rootkit", f"命中已知 rootkit 文件: {f}", S.CRITICAL, "", f, "隔离取证, 建议重装系统")
        loaded = cm.read_text("/proc/modules").splitlines()
        names = {ln.split()[0] for ln in loaded if ln}
        for m in names:
            if any(k in m.lower() for k in rules["rootkit_modules"]):
                self.add("Rootkit", f"加载了已知 rootkit 内核模块: {m}", S.CRITICAL, "", m, "隔离主机, 使用可信内核启动取证")
        taint = cm.read_text("/proc/sys/kernel/tainted").strip()
        if taint and taint != "0":
            t = int(taint)
            if t & (1 << 12) or t & (1 << 13):  # OOT / unsigned module
                self.add("Rootkit", f"内核加载了树外/未签名模块 (tainted={taint})", S.MEDIUM, "", "\n".join(sorted(names)), "逐个核对 lsmod 模块")
        # 隐藏进程: /proc 可见但 ps 不可见, 或 kill -0 存在但 /proc 目录不可列举
        ps = run(["ps", "-eo", "pid="], 20)
        ps_pids = {int(x) for x in ps.out.split() if x.isdigit()}
        proc_pids = {int(x) for x in os.listdir("/proc") if x.isdigit()}
        hidden = sorted(p for p in proc_pids - ps_pids if os.path.exists(f"/proc/{p}") and p > 2)
        live = []
        for p in hidden:
            try:
                with open(f"/proc/{p}/status") as fh:
                    if "Tgid:\t%d" % p in fh.read():
                        live.append(p)
            except OSError:
                pass
        if live:
            self.add("Rootkit", f"ps 中被隐藏的进程 {len(live)} 个", S.CRITICAL, "ps 命令可能被替换或被 preload 劫持",
                     ", ".join(f"{p}:{cm.read_text(f'/proc/{p}/comm').strip()}" for p in live[:30]), "使用静态 busybox 复核")
        maxpid = int(cm.read_text("/proc/sys/kernel/pid_max").strip() or 32768)
        brute = [p for p in range(3, min(maxpid, 65536)) if p not in proc_pids and _pid_alive(p)]
        if brute:
            self.add("Rootkit", f"内核级隐藏进程 {len(brute)} 个 (kill -0 存活但 /proc 不可见)", S.CRITICAL, "LKM rootkit 特征",
                     ", ".join(map(str, brute[:50])), "隔离主机, 内存取证")
        # 关键命令被篡改
        if which("rpm"):
            r = run(["rpm", "-Vf", "/bin/ps", "/bin/ls", "/usr/bin/netstat", "/usr/sbin/ss", "/usr/bin/top", "/usr/sbin/sshd", "/usr/bin/ssh"], 120)
            for ln in r.out.splitlines():
                if re.match(r"^..5", ln):
                    self.add("Rootkit", f"系统命令哈希与软件包不一致: {ln.split()[-1]}", S.CRITICAL, "命令可能被木马替换", ln, "从安装介质恢复")
        elif which("dpkg"):
            r = run(["dpkg", "--verify", "procps", "coreutils", "openssh-server", "net-tools", "iproute2"], 120)
            for ln in r.out.splitlines():
                if re.match(r"^..5", ln):
                    self.add("Rootkit", f"系统命令哈希与软件包不一致: {ln.split()[-1]}", S.CRITICAL, "命令可能被木马替换", ln, "apt install --reinstall")

    def lx_pam(self):
        for f in cm.iter_files(["/etc/pam.d"], max_depth=1):
            for ln in cm.read_text(f).splitlines():
                m = re.search(r"(\S+\.so)", ln)
                if m and m.group(1).startswith("/") and not m.group(1).startswith(("/lib", "/usr/lib")):
                    self.add("PAM", f"PAM 加载非标准路径模块: {f}", S.CRITICAL, "PAM 后门可记录口令或万能密码", ln, "移除并重装 pam")
                if "pam_permit.so" in ln and re.match(r"^\s*auth\s+sufficient", ln):
                    self.add("PAM", f"PAM auth sufficient pam_permit (任意口令登录): {f}", S.CRITICAL, "", ln, "删除该行")
        for d in ("/lib/security", "/lib64/security", "/usr/lib64/security", "/usr/lib/x86_64-linux-gnu/security"):
            for f in cm.iter_files([d], exts=(".so",), max_depth=1):
                mt = os.path.getmtime(f)
                if cm.recent(mt, self.s.file_recent_days):
                    self.add("PAM", f"PAM 模块近期被修改: {f}", S.HIGH, f"mtime={cm.fmt_ts(mt)}", f, "rpm -V pam / dpkg --verify libpam-modules", cm.fmt_ts(mt))
        sshd = cm.read_text("/etc/ssh/sshd_config")
        if re.search(r"^\s*AuthorizedKeysCommand\s+", sshd, re.M):
            self.add("SSH 公钥", "sshd 配置了 AuthorizedKeysCommand", S.HIGH, "可被利用动态下发后门公钥", sshd[:1500], "核实命令")
        for path in ("/usr/sbin/sshd",):
            try:
                st = os.stat(path)
                if st.st_mode & stat.S_ISUID:
                    self.add("SSH 公钥", "sshd 设置了 SUID", S.HIGH, "", path, "chmod u-s")
            except OSError:
                pass


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
