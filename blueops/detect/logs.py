# -*- coding: utf-8 -*-
"""
blueops.detect.logs —— 子模块6: 日志采集归档 + Web 访问日志攻击特征初筛
功能: 自动采集 系统/安全/Web 访问与错误/数据库/中间件 日志 及 各用户命令历史, 统一归档到 <会话>/logs/<类别>/,
      生成 manifest 供 AI 批量溯源直接读取; 同时对 Web 访问日志做攻击特征初筛 (SQLi/XSS/RCE/扫描器/Webshell 访问)
依赖: 标准库 (Windows: wevtutil + Get-WinEvent 文本导出)
适配: Windows 10/11/Server 2016-2022, CentOS 7/Stream 8/9, Ubuntu 20.04/22.04/24.04
"""
from __future__ import annotations

import glob
import os
import re
import shutil
import time
from collections import Counter, defaultdict

from ..core import console
from ..core.findings import Severity as S
from ..core.runner import run, run_ps, which
from . import common as cm
from .base import DetectModule

_LX_SOURCES = {
    "system": ["/var/log/messages", "/var/log/syslog", "/var/log/kern.log", "/var/log/dmesg", "/var/log/boot.log", "/var/log/cron",
               "/var/log/yum.log", "/var/log/dnf.log", "/var/log/apt/history.log", "/var/log/dpkg.log"],
    "security": ["/var/log/secure", "/var/log/auth.log", "/var/log/audit/audit.log", "/var/log/faillog"],
    "web": ["/var/log/nginx/*", "/var/log/httpd/*", "/var/log/apache2/*", "/usr/local/nginx/logs/*", "/www/wwwlogs/*",
            "/usr/local/apache2/logs/*", "/home/wwwlogs/*"],
    "database": ["/var/log/mysql/*", "/var/log/mysqld.log", "/var/log/mariadb/*", "/var/lib/mysql/*.err", "/var/log/postgresql/*",
                 "/var/lib/pgsql/data/log/*", "/var/lib/pgsql/*/data/log/*", "/var/log/mongodb/*", "/var/log/redis/*"],
    "middleware": ["/opt/tomcat/logs/*", "/usr/local/tomcat/logs/*", "/var/log/tomcat*/*", "/usr/share/tomcat/logs/*",
                   "/opt/weblogic/**/servers/*/logs/*.log", "/opt/jboss/standalone/log/*", "/var/log/elasticsearch/*",
                   "/var/log/rabbitmq/*", "/var/log/kafka/*", "/var/log/docker*", "/var/log/containers/*"],
}
_WIN_EVTX = ["Security", "System", "Application", "Microsoft-Windows-PowerShell/Operational", "Windows PowerShell",
             "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
             "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "Microsoft-Windows-TaskScheduler/Operational",
             "Microsoft-Windows-WinRM/Operational", "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-SMBServer/Security",
             "Microsoft-Windows-Bits-Client/Operational", "Microsoft-Windows-WMI-Activity/Operational"]
_WIN_TEXT_EVENTS = {"Security": "4624,4625,4634,4648,4672,4688,4697,4698,4699,4702,4720,4722,4724,4728,4732,4738,4756,1102,5140,5145",
                    "System": "7045,7036,7040,104,6005,6006", "Microsoft-Windows-PowerShell/Operational": "4103,4104",
                    "Microsoft-Windows-Sysmon/Operational": "1,3,7,8,10,11,12,13,22",
                    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational": "21,22,23,24,25",
                    "Microsoft-Windows-TaskScheduler/Operational": "106,140,141,200,201"}
_WIN_FILES = {
    "web": [r"C:\inetpub\logs\LogFiles\**\*.log", r"C:\phpstudy_pro\Extensions\Nginx*\logs\*", r"C:\phpstudy_pro\Extensions\Apache*\logs\*",
            r"C:\xampp\apache\logs\*", r"C:\Windows\System32\LogFiles\HTTPERR\*"],
    "database": [r"C:\Program Files\Microsoft SQL Server\MSSQL*\MSSQL\Log\ERRORLOG*", r"C:\ProgramData\MySQL\MySQL Server*\Data\*.err",
                 r"C:\Program Files\MySQL\MySQL Server*\data\*.err", r"C:\phpstudy_pro\Extensions\MySQL*\data\*.err",
                 r"C:\Program Files\PostgreSQL\*\data\log\*", r"C:\Program Files\Redis\*.log"],
    "middleware": [r"C:\Program Files\Apache Software Foundation\Tomcat*\logs\*", r"C:\tomcat*\logs\*", r"D:\tomcat*\logs\*",
                   r"C:\Oracle\Middleware\**\servers\*\logs\*.log"],
    "system": [r"C:\Windows\System32\LogFiles\Firewall\*.log", r"C:\Windows\debug\*.log"],
}
_WEB_ATTACK = [
    (re.compile(r"(union(\s|%20|\+|/\*.*?\*/)+select|sleep\(\d|benchmark\(|extractvalue\(|updatexml\(|information_schema|or\s+1=1|'\s*or\s*'1'='1)", re.I), S.HIGH, "SQL 注入"),
    (re.compile(r"(<script|%3Cscript|javascript:|onerror=|onload=|alert\()", re.I), S.MEDIUM, "XSS"),
    (re.compile(r"(\.\./\.\./|%2e%2e%2f|/etc/passwd|win\.ini|boot\.ini)", re.I), S.HIGH, "目录遍历/文件读取"),
    (re.compile(r"(\$\{jndi:|\$\{\$\{|%24%7Bjndi)", re.I), S.CRITICAL, "Log4Shell JNDI 注入"),
    (re.compile(r"(cmd=|exec=|command=|;\s*(id|whoami|uname)|\|\s*(id|whoami)|`(id|whoami)`|%7C(id|whoami))", re.I), S.HIGH, "命令注入"),
    (re.compile(r"(class\.module\.classLoader|%{\(#|ognl|\.action\?.*(redirect|method):|/invoker/|/jmx-console)", re.I), S.CRITICAL, "Java 框架 RCE (Struts2/Spring/JBoss)"),
    (re.compile(r"(/wls-wsat/|/_async/|/console/css/%25|/uddiexplorer/|bea_wls_internal)", re.I), S.CRITICAL, "WebLogic 漏洞利用"),
    (re.compile(r"(phpinfo\(|php://input|data://text|expect://|allow_url_include|/vendor/phpunit/)", re.I), S.HIGH, "PHP 漏洞利用"),
    (re.compile(r"(sqlmap|nikto|nmap|masscan|acunetix|awvs|nessus|nuclei|xray|goby|dirsearch|gobuster|wfuzz|fscan|burp|zgrab|httpx)", re.I), S.MEDIUM, "扫描器 UA/特征"),
]
_PREFILTER = re.compile("|".join(f"(?:{rx.pattern})" for rx, _, _ in _WEB_ATTACK) + r'|"POST |\bPOST\b', re.I)
_ACCESS_RX = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')
_IIS_RX = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \S+ (\S+) (\S+) (\S+) \S+ \S+ (\S+) (\S+) \S+ (\d{3})")


class LogCollectModule(DetectModule):
    key = "logs"
    name = "日志采集归档"
    desc = "系统/安全/Web/数据库/中间件日志 + 命令历史"

    def run(self):
        self.root = self.ctx.path("logs", ".keep")[:-6]
        self.budget = self.s.log_max_mb * 1048576
        self.used = 0
        self.since = time.time() - self.s.log_days * 86400
        self.manifest: dict[str, list] = defaultdict(list)
        plan: list[tuple[str, str, str, bool]] = []  # (类别, 源文件, 目标名, 忽略时间窗)
        if self.ctx.is_win:
            self.step("导出 Windows 事件日志 (evtx + 文本)")
            self.win_events()
            for cat, pats in _WIN_FILES.items():
                for p in pats:
                    plan += [(cat, f, "", False) for f in glob.glob(p, recursive=True)]
            for prof in cm.win_profiles():
                plan.append(("history", os.path.join(prof, r"AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"),
                             f"{os.path.basename(prof)}_ps_history.txt", True))
        else:
            for cat, pats in _LX_SOURCES.items():
                for p in pats:
                    for f in glob.glob(p, recursive=True):
                        for rf in (cm.log_files(f) if os.path.isfile(f) and not glob.has_magic(os.path.basename(p)) else [f]):
                            plan.append((cat, rf, "", False))
            for user, home in cm.linux_homes() + [("root", "/root")]:
                for h in (".bash_history", ".zsh_history", ".sh_history", ".mysql_history", ".psql_history", ".python_history",
                          ".rediscli_history", ".viminfo", ".lesshst", ".wget-hsts"):
                    plan.append(("history", os.path.join(home, h), f"{user}{h}", True))
        # 自定义应用日志目录 (设置菜单 app_log_dirs / --app-log), 递归采集 *.log / *.out / *.txt 及轮转文件
        for d in self.s.app_log_dirs:
            for f in cm.iter_files([d], exts=None, max_depth=6, max_files=5000):
                if re.search(r"\.(log|out|txt|err)(\.\d+)?(\.gz)?$|\.log\.\d{4}-\d{2}-\d{2}", f, re.I):
                    plan.append(("application", f, "", False))
        self.collect(plan)
        if not self.ctx.is_win:
            self.step("journald / wtmp")
            if which("journalctl"):
                with console.Spinner(f"导出 journald 近 {self.s.log_days} 天日志"):
                    r = run(["journalctl", "-q", "--no-pager", "-o", "short-iso", "--since", f"-{self.s.log_days}d", "-p", "info"], 300)
                self.write("system", "journal.log", r.out)
            for cmd, name in ((["last", "-F", "-i", "-n", "5000"], "last.txt"), (["lastb", "-F", "-i", "-n", "5000"], "lastb.txt"),
                              (["lastlog"], "lastlog.txt")):
                self.write("security", name, run(cmd, 30).out)
        self.ctx.store.logs_manifest = dict(self.manifest)
        total = sum(len(v) for v in self.manifest.values())
        console.info(f"归档日志 {total} 个, 共 {self.used / 1048576:.1f} MB → {self.root}")
        self.step("Web 访问日志攻击特征初筛")
        self.web_access_scan()
        self.step("命令历史可疑操作")
        self.history_scan()

    # ---------------------------------------------------------------- 采集
    _CAP = 50 * 1048576  # 单个日志最多取尾部 50MB

    def collect(self, plan):
        """先枚举并按时间窗过滤, 再按字节总量显示进度条拷贝"""
        todo, seen = [], set()
        for cat, src, name, force in plan:
            try:
                if src in seen or not os.path.isfile(src):
                    continue
                st = os.stat(src)
            except OSError:
                continue
            seen.add(src)
            if force or st.st_mtime >= self.since:
                todo.append((cat, src, name, st))
        total = sum(min(st.st_size, self._CAP) for *_, st in todo)
        self.step(f"采集文件日志 {len(todo)} 个, 约 {total / 1048576:.1f} MB")
        prog = console.Progress(total, "", unit="B")
        skipped = 0
        for cat, src, name, st in todo:
            if self.used + min(st.st_size, self._CAP) > self.budget:
                skipped += 1
                prog.update(min(st.st_size, self._CAP))
                continue
            prog.label = os.path.basename(src)
            self.copy(cat, src, name, st, prog)
        prog.done()
        if skipped:
            console.warn(f"已达日志容量上限 {self.s.log_max_mb}MB, 跳过 {skipped} 个文件 (设置菜单可调大 单日志采集上限)")

    def copy(self, cat: str, src: str, name: str, st, prog=None):
        dst_dir = os.path.join(self.root, cat)
        os.makedirs(dst_dir, exist_ok=True)
        dst = os.path.join(dst_dir, name or (src.strip("/\\").replace("/", "_").replace("\\", "_").replace(":", "")))
        want = min(st.st_size, self._CAP)
        base = prog.n if prog else 0
        try:
            with open(src, "rb") as fi, open(dst, "wb") as fo:
                if st.st_size > self._CAP:
                    fi.seek(st.st_size - self._CAP)
                done = 0
                while done < want:
                    buf = fi.read(min(4 * 1048576, want - done))
                    if not buf:
                        break
                    fo.write(buf)
                    done += len(buf)
                    if prog:
                        prog.set(base + done)
            shutil.copystat(src, dst)
        except (OSError, PermissionError):
            if prog:
                prog.set(base + want)
            return
        size = os.path.getsize(dst)
        self.used += size
        self.manifest[cat].append({"src": src, "dst": dst, "size": size, "mtime": cm.fmt_ts(st.st_mtime)})

    def write(self, cat: str, name: str, text: str):
        if not text.strip():
            return
        d = os.path.join(self.root, cat)
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        self.used += os.path.getsize(p)
        self.manifest[cat].append({"src": f"<command:{name}>", "dst": p, "size": os.path.getsize(p), "mtime": cm.fmt_ts(time.time())})

    def win_events(self):
        evtx_dir = os.path.join(self.root, "evtx")
        os.makedirs(evtx_dir, exist_ok=True)
        n_ch = len(_WIN_EVTX) + len(_WIN_TEXT_EVENTS)
        for i, ch in enumerate(_WIN_EVTX, 1):
            dst = os.path.join(evtx_dir, ch.replace("/", "_").replace(" ", "_") + ".evtx")
            with console.Spinner(f"[{i}/{n_ch}] 导出 evtx: {ch}"):
                r = run(["wevtutil", "epl", ch, dst, f"/q:*[System[TimeCreated[timediff(@SystemTime) <= {self.s.log_days * 86400000}]]]", "/ow:true"], 300)
            if r.ok and os.path.exists(dst):
                self.used += os.path.getsize(dst)
                self.manifest["evtx"].append({"src": ch, "dst": dst, "size": os.path.getsize(dst), "mtime": cm.fmt_ts(time.time())})
        # 文本化关键事件 (AI 可直接读取)
        for i, (ch, ids) in enumerate(_WIN_TEXT_EVENTS.items(), len(_WIN_EVTX) + 1):
            cat = "security" if ch == "Security" else "system"
            with console.Spinner(f"[{i}/{n_ch}] 文本化关键事件: {ch}"):
                r = run_ps(f"Get-WinEvent -FilterHashtable @{{LogName='{ch}';Id={ids};StartTime=(Get-Date).AddDays(-{self.s.log_days})}} "
                       "-MaxEvents 20000 | Sort-Object TimeCreated | ForEach-Object { "
                       "\"$($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) [$($_.Id)] \" + (($_.Message -split \"`n\" | "
                       "Where-Object { $_ -match ':\\s*\\S' } | ForEach-Object { $_.Trim() }) -join ' | ') }", 600)
            self.write(cat, ch.replace("/", "_").replace(" ", "_") + ".txt", r.out)

    # ---------------------------------------------------------------- 初筛
    def web_access_scan(self):
        files = [e["dst"] for e in self.manifest.get("web", []) + self.manifest.get("middleware", [])
                 if re.search(r"(access|u_ex|localhost_access|_log)", os.path.basename(e["dst"]), re.I) and not e["dst"].endswith(".gz")]
        ip_hits: dict[str, Counter] = defaultdict(Counter)
        first_seen: dict[str, str] = {}
        samples: dict[tuple, str] = {}
        post_shell: Counter = Counter()
        lines_total = 0
        cap = 100 * 1048576
        prog = console.Progress(sum(cm.scan_size(f, cap) for f in files), "", unit="B")
        for f in files:
            prog.label = os.path.basename(f)
            for ln in cm.iter_lines(f, cap, prog):
                lines_total += 1
                # 绝大多数正常请求既不命中攻击特征也不是 POST, 先用合并正则快速跳过 (约 5-10 倍提速)
                if not _PREFILTER.search(ln):
                    continue
                m = _ACCESS_RX.match(ln)
                if m:
                    ip, ts, method, url, code, ua = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), m.group(8) or ""
                else:
                    m = _IIS_RX.match(ln)
                    if not m:
                        continue
                    ts, method, url, q, ip, ua, code = m.group(1), m.group(2), m.group(3) + "?" + m.group(4), "", m.group(5), m.group(6), m.group(7)
                target = url + " " + ua
                for rx, sev, name in _WEB_ATTACK:
                    if rx.search(target):
                        ip_hits[ip][(name, sev)] += 1
                        first_seen.setdefault(ip, ts)
                        samples.setdefault((ip, name), ln[:600])
                if method == "POST" and code == "200" and re.search(r"\.(php|jsp|jspx|asp|aspx|ashx)(\?|$)", url, re.I):
                    post_shell[(ip, url.split("?")[0])] += 1
        prog.done()
        console.info(f"分析 Web 访问日志 {len(files)} 个, {lines_total} 行, 攻击源 IP {len(ip_hits)} 个")
        for ip, c in sorted(ip_hits.items(), key=lambda x: -sum(x[1].values()))[:80]:
            top = max(c, key=lambda k: k[1])
            kinds = "、".join(f"{n}×{v}" for (n, _), v in c.most_common(6))
            self.add("Web 攻击", f"Web 攻击源 {ip}: {kinds}", top[1], f"首次出现 {first_seen.get(ip)}",
                     "\n".join(samples.get((ip, n), "") for (n, _) in list(c)[:4]), "封禁 IP; 结合返回码判断是否利用成功",
                     first_seen.get(ip, ""), ["web", "ioc-ip"])
        # 少量 IP 高频 POST 同一脚本: Webshell 管理工具通信特征
        for (ip, url), n in post_shell.most_common(30):
            if n >= 20:
                self.add("Web 攻击", f"疑似 Webshell 通信: {ip} POST {url} ×{n}", S.HIGH, "冰蝎/哥斯拉/蚁剑 典型行为", f"{ip} {url} {n} 次",
                         "立即检查该脚本文件内容", tags=["webshell", "ioc-ip"])

    def history_scan(self):
        for e in self.manifest.get("history", []):
            text = cm.read_text(e["dst"], 20 * 1048576)
            for i, ln in enumerate(text.splitlines()):
                hits = cm.match_cmd(ln)
                if hits and hits[0][0] >= S.MEDIUM:
                    self.add("命令历史", f"命令历史可疑操作 ({hits[0][1]}): {os.path.basename(e['dst'])}", hits[0][0],
                             f"第 {i + 1} 行", ln[:800], "结合登录日志定位执行时间与来源", tags=["history"])
            if e["size"] == 0 and e["src"].endswith((".bash_history", "ConsoleHost_history.txt")):
                self.add("命令历史", f"命令历史为空: {e['src']}", S.LOW, "可能被清除 (history -c / 链接到 /dev/null)", e["src"], "")
