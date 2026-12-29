# -*- coding: utf-8 -*-
"""
blueops.detect.chain —— 子模块7: 多源日志关联 · 攻击链还原 (纯本地, 不依赖 AI)
功能: 把 Web 访问/应用/中间件/系统/安全/auditd/数据库/命令历史/Windows 事件 日志统一解析为标准事件,
      再按 "枢纽" 跨源串联, 还原 "攻击 IP 从应用打进来 → RCE 落地系统 → 读取数据库配置 → 访问数据库" 的完整链条:
        枢纽1 同源 IP        Web 攻击 IP == SSH 登录 IP == 数据库连接来源 IP
        枢纽2 Web 服务账号   www-data/nginx/apache/tomcat/w3wp 执行系统命令 = Web 漏洞 RCE 落地
        枢纽3 窃取的凭据     读取 wp-config.php / application.yml 等 → 自动解析出其中的数据库账号 → 匹配随后的数据库登录
        枢纽4 新建/提权账号  链中 useradd/sudo/su 得到的账号的后续操作
        枢纽5 时间窗口       首次入侵后 N 小时内的本机回连数据库、持久化、痕迹清除
      输出: 攻击链 (按时间排序, 每一步注明来源日志 + 关联依据 + 原始证据) → 终端流程图 / HTML 报告 / AI 溯源先验
依赖: 标准库
适配: Windows 10/11/Server 2016-2022, CentOS 7/Stream 8/9, Ubuntu 20.04/22.04/24.04 (也可离线分析拷回的日志目录)
"""
from __future__ import annotations

import calendar
import os
import re
import time
from collections import Counter, OrderedDict, defaultdict

from ..core import console
from ..core.findings import Severity as S
from . import common as cm
from .base import DetectModule
from .logs import _ACCESS_RX, _IIS_RX, _WEB_ATTACK

# ============================================================ 攻击阶段 (Kill Chain)
STAGES = OrderedDict([
    ("recon", "侦察扫描"), ("exploit", "漏洞利用/初始入侵"), ("webshell", "Webshell/远程命令执行"), ("discovery", "主机信息收集"),
    ("cred", "凭据窃取"), ("privesc", "权限提升"), ("login", "远程登录"), ("db", "数据库访问"), ("persist", "持久化"),
    ("lateral", "横向移动"), ("exfil", "下载工具/数据外传"), ("cleanup", "痕迹清除"),
])
STAGE_IDX = {k: i for i, k in enumerate(STAGES)}
SRC_LABEL = {"web": "Web访问", "app": "应用日志", "security": "安全日志", "system": "系统日志", "audit": "auditd",
             "database": "数据库", "history": "命令历史", "windows": "Windows事件"}

WEB_USERS = {"www-data", "www", "nginx", "apache", "httpd", "tomcat", "tomcat7", "tomcat8", "tomcat9", "nobody", "daemon",
             "php-fpm", "jetty", "weblogic", "jboss", "wildfly", "iusr", "network service", "defaultapppool"}
WEB_PROCS = re.compile(r"(w3wp|php-cgi|php-fpm|httpd|nginx|java|javaw|tomcat\d*|sqlservr|node|python|uwsgi|gunicorn)(\.exe)?$", re.I)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "", "%"}

# ============================================================ 命令行为分类 (history / auditd / sudo / 4688 / PowerShell 共用)
CONF_FILES = (r"wp-config\.php|config\.inc\.php|database\.php|db\.php|conn(ect(ion)?)?\.php|config\.php|\.env\b|"
              r"application(-\w+)?\.(yml|yaml|properties)|bootstrap\.(yml|properties)|jdbc\.properties|db\.properties|datasource|"
              r"web\.config|appsettings\.json|settings\.py|my\.cnf|context\.xml|server\.xml|hibernate\.cfg\.xml|mongod\.conf|"
              r"redis\.conf|\.pgpass|nacos|druid")
CMD_RULES = [
    (re.compile(r"(bash\s+-i|/dev/tcp/|nc(at)?\s+(-e|.*\s-e\s)|socat\s.*exec|python\d?\s+-c\s.*socket|perl\s+-e\s.*socket|"
                r"powershell.*tcpclient|mkfifo)", re.I), "webshell", S.CRITICAL, "反弹 Shell"),
    (re.compile(r"(history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|rm\s+-\S*\s+\S*(\.bash_history|/var/log/)|"
                r">\s*/var/log/\S+|shred\s|wevtutil\s+cl|Clear-EventLog|Remove-Item.*\.evtx|echo\s*>\s*\S*\.log)", re.I), "cleanup", S.HIGH, "清除日志/历史"),
    (re.compile(rf"(cat|more|less|head|tail|vi|vim|nano|grep|type|strings|find|sed|awk|base64|cp|scp)\b.*({CONF_FILES}|/etc/shadow|id_rsa)", re.I),
     "cred", S.HIGH, "读取配置/凭据文件"),
    (re.compile(r"\b(mysqldump|pg_dump|pg_dumpall|mongodump|mongoexport)\b", re.I), "exfil", S.CRITICAL, "导出数据库"),
    (re.compile(r"\b(mysql|mariadb|psql|mongo|mongosh|redis-cli|sqlcmd|osql|sqlplus)\b(\s|$)", re.I), "db", S.HIGH, "命令行连接数据库"),
    (re.compile(r"(\bsudo\s|\bsu\s+(-|root)|chmod\s+(u\+s|[2467][0-7]{3}\s)|pkexec|/etc/sudoers|linpeas|les\.sh|"
                r"dirtypipe|dirtycow|CVE-\d{4}-\d+|polkit|net\s+localgroup\s+administrators\s+\S+\s+/add)", re.I), "privesc", S.HIGH, "提权操作"),
    (re.compile(r"(crontab\s|/etc/cron|systemctl\s+enable|authorized_keys|useradd|adduser|usermod|net\s+user\s+\S+\s+\S*\s*/add|"
                r"schtasks\s+/create|sc(\.exe)?\s+create|reg\s+add\s+.*\\Run|rc\.local|/etc/profile|\.bashrc|ld\.so\.preload)", re.I),
     "persist", S.HIGH, "持久化"),
    (re.compile(r"(\bssh\s+(-\S+\s+)*\S+@|\bscp\s|sshpass|psexec|wmic\s+/node|Invoke-Command|Enter-PSSession|\bfscan|\bnmap\s|"
                r"masscan|hydra|crackmapexec|netexec|net\s+use\s+\\\\|frpc|nps\b|ew\s+-s|chisel|proxychains)", re.I), "lateral", S.HIGH, "横向移动/内网探测"),
    (re.compile(r"(wget\s|curl\s.*(-o\s|-O\b|\|\s*(ba)?sh)|certutil.*-urlcache|bitsadmin\s+/transfer|DownloadString|DownloadFile|"
                r"Invoke-WebRequest|\biwr\s|tar\s+-?c\S*z|zip\s+-r|rar\s+a\s|7z\s+a\s|tftp\s)", re.I), "exfil", S.HIGH, "下载工具/打包外传"),
    (re.compile(r"^\s*(id|whoami|uname(\s+-a)?|hostname|ifconfig|ip\s+a(ddr)?|cat\s+/etc/(passwd|issue|os-release)|netstat|ss\s+-|"
                r"ps\s+(-ef|aux)|ipconfig|systeminfo|net\s+user|tasklist|w|last|env|pwd|ls(\s+-\S+)?\s*/?)\s*$", re.I), "discovery", S.MEDIUM, "信息收集"),
]


def classify_cmd(cmd: str):
    for rx, stage, sev, label in CMD_RULES:
        if rx.search(cmd):
            return stage, sev, label
    return None


SQL_RISK = re.compile(r"(into\s+(out|dump)file|load_file\s*\(|sys_exec|sys_eval|lib_mysqludf|create\s+function\s+.*soname|xp_cmdshell|"
                      r"sp_oacreate|copy\s+.*\s(from|to)\s+program|general_log_file|SQL_NO_CACHE|mysql\.user|pg_shadow|show\s+(databases|grants)|"
                      r"information_schema\.(tables|columns)|drop\s+(table|database)|grant\s+all|create\s+user|alter\s+user|"
                      r"select\s+.+\s+from\s+`?\w*`?\.?`?\w*(user|admin|member|account|customer|pay|card|password)\w*)", re.I)

# ============================================================ 时间解析
_MON = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
_T_ACCESS = re.compile(r"(\d{1,2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+([+-]\d{4}))?")
_T_ISO = re.compile(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,]\d+)?(Z|[+-]\d{2}:?\d{2})?")
_T_REDIS = re.compile(r"(\d{1,2}) ([A-Z][a-z]{2}) (\d{4}) (\d{2}):(\d{2}):(\d{2})")
_T_MYSQL_OLD = re.compile(r"^(\d{2})(\d{2})(\d{2})\s+(\d{1,2}):(\d{2}):(\d{2})")
_T_AUDIT = re.compile(r"audit\((\d{9,11})\.\d+:(\d+)\)")


def _tz(off: str | None) -> int | None:
    if not off:
        return None
    if off == "Z":
        return 0
    sign = -1 if off[0] == "-" else 1
    off = off[1:].replace(":", "")
    return sign * (int(off[:2]) * 3600 + int(off[2:4]) * 60)


def parse_ts(line: str, ref: float | None = None) -> float | None:
    m = _T_ISO.search(line[:80])
    if m:
        try:
            g = tuple(int(x) for x in m.groups()[:6])
            off = _tz(m.group(7))
            return calendar.timegm(g + (0, 0, 0)) - off if off is not None else time.mktime(g + (0, 0, -1))
        except (ValueError, OverflowError):
            return None
    m = _T_ACCESS.search(line[:200])
    if m and m.group(2) in _MON:
        g = (int(m.group(3)), _MON[m.group(2)], int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6)))
        off = _tz(m.group(7))
        # 带时区偏移 (nginx/apache 默认 +0800) 时换算为绝对时间, 与 MySQL ISO / audit epoch / history epoch 统一
        return calendar.timegm(g + (0, 0, 0)) - off if off is not None else time.mktime(g + (0, 0, -1))
    m = _T_AUDIT.search(line)
    if m:
        return float(m.group(1))
    m = _T_REDIS.search(line[:60])
    if m and m.group(2) in _MON:
        return time.mktime((int(m.group(3)), _MON[m.group(2)], int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6)), 0, 0, -1))
    m = _T_MYSQL_OLD.match(line)
    if m:
        y, mo, d, hh, mi, ss = (int(x) for x in m.groups())
        return time.mktime((2000 + y, mo, d, hh, mi, ss, 0, 0, -1))
    return cm.parse_log_time(line, ref)


def fmt(ts: float | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "无时间戳"


_IP = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")


# ============================================================ 标准事件
class Ev:
    __slots__ = ("ts", "src", "stage", "sev", "ip", "user", "summary", "raw", "file", "keys", "count", "ts_end", "tags")

    def __init__(self, ts, src, stage, sev, summary, raw="", ip="", user="", file="", keys=None, tags=None):
        self.ts, self.src, self.stage, self.sev, self.summary = ts, src, stage, sev, summary
        self.raw, self.ip, self.user, self.file = raw[:600], ip, (user or "").lower(), file
        self.keys = set(keys or ())
        self.tags = set(tags or ())
        self.count, self.ts_end = 1, ts


# ============================================================ 配置文件中的数据库账号提取 (凭据枢纽)
_DBUSER_RX = [
    re.compile(r"define\(\s*['\"]DB_USER['\"]\s*,\s*['\"]([^'\"]+)"),                                   # WordPress
    re.compile(r"(?:spring\.datasource\.)?(?:username|user)\s*[:=]\s*['\"]?([\w.@-]+)", re.I),            # Spring / properties / yml
    re.compile(r"(?:DB_USERNAME|DB_USER|MYSQL_USER|DATABASE_USER|PGUSER)\s*=\s*['\"]?([\w.@-]+)", re.I),  # .env
    re.compile(r"['\"](?:username|user|db_user)['\"]\s*(?:=>|:)\s*['\"]([^'\"]+)", re.I),                   # PHP 数组 / JSON
    re.compile(r"User\s*Id\s*=\s*([^;\"']+)", re.I),                                                       # web.config 连接串
    re.compile(r"jdbc:\w+://[^\s\"'?]+\?[^\s\"']*user=([\w.@-]+)", re.I),
]
_PATH_IN_CMD = re.compile(rf"(\S*(?:{CONF_FILES})\S*)", re.I)


def db_users_from_config(cmd: str, web_dirs: list[str]) -> set[str]:
    users = set()
    for m in _PATH_IN_CMD.finditer(cmd):
        p = m.group(1).strip("'\";|")
        cands = [p] if os.path.isabs(p) else [os.path.join(d, p) for d in web_dirs]
        for c in cands:
            text = cm.read_text(c, 256 * 1024) if os.path.isfile(c) else ""
            for rx in _DBUSER_RX:
                users.update(u for u in rx.findall(text) if u and len(u) < 64 and not u.startswith("$"))
    return {u.lower() for u in users if u.lower() not in ("root@localhost",)}


# ============================================================ 模块
class ChainModule(DetectModule):
    key = "chain"
    name = "多源关联攻击链"
    desc = "Web/应用/系统/数据库/命令历史 跨源串联还原攻击链"

    def run(self):
        manifest = self.ctx.store.logs_manifest
        ext = self.s.chain_dirs
        if not manifest and not ext:
            if console.STDIN_CLOSED or self.ctx.store.extra.get("noninteractive"):
                console.warn("未采集日志, 请先执行「日志采集归档」或使用 --chain-dir 指定离线日志目录")
                return
            console.warn("当前会话尚未采集日志")
            ch = console.ask("1 立即采集本机日志   2 指定离线日志目录 (从其他主机拷回)   0 取消", "1")
            if ch == "1":
                from .logs import LogCollectModule
                LogCollectModule(self.ctx).execute()
                manifest = self.ctx.store.logs_manifest
            elif ch == "2":
                ext = [p.strip().strip('"') for p in console.ask("日志目录 (; 分隔)").split(";") if p.strip()]
            else:
                return
        files = self.plan(manifest, ext)
        if not files:
            console.warn("没有可分析的日志文件")
            return
        self.server_ips = set(self.ctx.store.sysinfo.get("ips", [])) | LOCAL_HOSTS
        self.web_users = WEB_USERS | {u.lower() for u in self.s.web_users}
        self.webshell_names = self._known_webshells()
        self.events: list[Ev] = []
        self.parse_all(files)
        self.post_process()
        console.info(f"标准化事件 {len(self.events)} 条 (来自 {len(files)} 个日志文件)")
        self.step("跨源关联: 同源IP / Web服务账号 / 窃取凭据 / 新建账号 / 时间窗口")
        chains, scanners = self.correlate()
        self.ctx.store.extra["chains"] = chains
        self.ctx.store.extra["chain_scanners"] = scanners
        self.emit(chains, scanners)

    # ------------------------------------------------------------------ 输入
    def plan(self, manifest: dict, ext_dirs: list[str]) -> list[tuple[str, str]]:
        out = []
        for cat, items in manifest.items():
            if cat == "evtx":
                continue  # 二进制 evtx 已有文本化导出
            out += [(cat, x["dst"]) for x in items]
        for d in ext_dirs:
            for f in cm.iter_files([d], max_depth=8, max_files=20000):
                out.append((self._guess_cat(f), f))
        return [(c, f) for c, f in dict.fromkeys(out) if os.path.isfile(f) and not f.endswith((".evtx", ".keep"))]

    @staticmethod
    def _guess_cat(path: str) -> str:
        n = path.lower()
        rules = [(r"(access|u_ex\d|localhost_access|nginx|httpd|apache)", "web"), (r"(secure|auth\.log|audit|lastb?|security)", "security"),
                 (r"(mysql|mariadb|postgres|pgsql|redis|mongo|errorlog|mssql|oracle)", "database"),
                 (r"(history|psreadline|consolehost)", "history"), (r"(messages|syslog|journal|cron|kern|system)", "system")]
        for rx, cat in rules:
            if re.search(rx, n):
                return cat
        return "application"

    def _known_webshells(self) -> set[str]:
        names = set()
        for f in self.ctx.store.findings:
            if "webshell" in f.tags or f.category.lower().startswith("webshell"):
                for p in re.findall(r"[\w./\\-]+\.(?:php\d?|phtml|jspx?|aspx?|ashx|asmx|cer|asa)", f"{f.title} {f.evidence}", re.I):
                    names.add(os.path.basename(p.replace("\\", "/")).lower())
        return names

    # ------------------------------------------------------------------ 解析
    def parse_all(self, files):
        total = sum(cm.scan_size(f, self.s.chain_max_mb * 1048576) for _, f in files)
        self.step(f"解析并标准化日志 {len(files)} 个 ({total / 1048576:.1f} MB)")
        prog = console.Progress(total, "", unit="B")
        for cat, f in files:
            prog.label = os.path.basename(f)
            ref = os.path.getmtime(f)
            base = os.path.basename(f).lower()
            try:
                if cat == "history":
                    self.p_history(f, prog)
                elif "audit" in base:
                    self.p_audit(f, prog)
                elif cat == "database" or re.search(r"(mysql|mariadb|postgres|redis|mongo|errorlog)", base):
                    self.p_database(f, prog, ref)
                elif cat in ("security", "system") and base.endswith(".txt") and re.search(r"(security|system|powershell|sysmon|terminal|task)", base):
                    self.p_windows(f, prog)
                elif cat in ("security", "system"):
                    self.p_syslog(f, prog, ref)
                else:  # web / middleware / application
                    self.p_web_app(f, prog, ref)
            except Exception as e:  # 单个文件解析失败不影响整体
                console.dim(f"解析失败 {f}: {e}")
        prog.done()

    def ev(self, *a, **k):
        self.events.append(Ev(*a, **k))

    # ---- Web 访问 + 应用日志
    _APP_RCE = re.compile(r"(Runtime\.(getRuntime|exec)|ProcessBuilder|ProcessImpl|jndi:(ldap|rmi|dns)|JndiLookup|ognl|deserializ|"
                          r"InvokerTransformer|TemplatesImpl|ysoserial|SpelExpression|freemarker\.template\.utility\.Execute|"
                          r"shell_exec|passthru|proc_open|system\(|assert\(|eval\(|call_user_func|base64_decode\(|"
                          r"Fastjson|autoType|@type|ShiroException|rememberMe|Cipher.*decrypt|UnsupportedClassVersion)", re.I)
    _UPLOAD = re.compile(r"(upload|file|attach|import|editor|ueditor|kindeditor|fckeditor|ckeditor|plupload|webuploader)", re.I)
    _SCRIPT = re.compile(r"\.(php\d?|phtml|jspx?|aspx?|ashx|asmx|cer|asa)(\?|;|$)", re.I)
    _CMD_PARAM = re.compile(r"[?&](cmd|exec|command|shell|c|e|code|pass|pwd|z0|ant|x)=", re.I)

    def p_web_app(self, f, prog, ref):
        for ln in cm.iter_lines(f, self.s.chain_max_mb * 1048576, prog):
            m = _ACCESS_RX.match(ln)
            iis = False
            if m:
                ip, ts_s, method, url, code, ua = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), m.group(8) or ""
            else:
                m = _IIS_RX.match(ln)
                if m:
                    iis = True
                    ts_s, method, url, ip, ua, code = m.group(1), m.group(2), m.group(3) + "?" + m.group(4), m.group(5), m.group(6), m.group(7)
            if m:
                self._web_line(ln, ip, ts_s, method, url, code, ua, iis, f)
                continue
            if self._APP_RCE.search(ln):
                ip = next((x for x in _IP.findall(ln) if x not in self.server_ips), "")
                self.ev(parse_ts(ln, ref), "app", "exploit", S.HIGH, f"应用日志出现漏洞利用/代码执行特征: {cm.short(self._APP_RCE.search(ln).group(0), 40)}",
                        ln, ip=ip, file=f)

    def _web_line(self, ln, ip, ts_s, method, url, code, ua, iis, f):
        if iis:
            try:
                ts = calendar.timegm(time.strptime(ts_s, "%Y-%m-%d %H:%M:%S"))  # IIS 日志默认为 UTC
            except ValueError:
                ts = None
        else:
            ts = parse_ts("[" + ts_s + "]")
        path = url.split("?")[0]
        base = os.path.basename(path).lower()
        ok = code[:1] in ("2", "3")
        if base and base in self.webshell_names:
            self.ev(ts, "web", "webshell", S.CRITICAL, f"访问已检出的 Webshell {path} ({method} {code})", ln, ip=ip, file=f, keys={f"url:{path}"})
            return
        if method in ("PUT", "MOVE") and self._SCRIPT.search(url) and ok:
            self.ev(ts, "web", "webshell", S.CRITICAL, f"{method} 写入脚本文件 {path} ({code})", ln, ip=ip, file=f, keys={f"url:{path}"})
            return
        for rx, sev, name in _WEB_ATTACK:
            if rx.search(url + " " + ua):
                if name.startswith("扫描器"):
                    self.ev(ts, "web", "recon", S.LOW, f"扫描器访问 ({cm.short(ua, 30)})", ln, ip=ip, file=f, tags={"agg"})
                else:
                    succ = ok or code.startswith("5")
                    self.ev(ts, "web", "exploit", sev if succ else S.MEDIUM,
                            f"{name} {method} {cm.short(path, 60)} → {code}{' (疑似成功)' if succ else ''}", ln, ip=ip, file=f,
                            tags={"agg"} | ({"success"} if succ else set()))
                return
        if method == "POST" and ok and self._SCRIPT.search(url):
            stage = "webshell" if self._CMD_PARAM.search(url) else "post"
            self.ev(ts, "web", stage, S.HIGH if stage == "webshell" else S.INFO,
                    f"POST {path} ({code})" if stage == "post" else f"带命令参数访问脚本 {path}", ln, ip=ip, file=f,
                    keys={f"url:{path}"}, tags={"upload"} if self._UPLOAD.search(path) else None)
        elif code == "404":
            self.ev(ts, "web", "recon", S.INFO, "目录/文件探测 (404)", ln, ip=ip, file=f, tags={"agg", "404"})

    # ---- 命令历史
    def p_history(self, f, prog):
        name = os.path.basename(f)
        if not name.startswith("."):
            user = re.split(r"[._]", name, 1)[0]  # 归档命名: root_bash_history / www.bash_history
        else:  # 原始路径: /root/.bash_history, /home/<user>/.bash_history
            parent = os.path.basename(os.path.dirname(f))
            user = parent if parent and parent not in ("history", "logs", "") else "unknown"
        is_db_hist = re.search(r"(mysql|psql|rediscli)_history", name)
        ts = None
        for ln in cm.iter_lines(f, 0, prog):
            if ln.startswith("#") and ln[1:].strip().isdigit():
                ts = float(ln[1:].strip())  # HISTTIMEFORMAT 时间戳
                continue
            cmd = ln.strip()
            if not cmd:
                continue
            if is_db_hist:
                if SQL_RISK.search(cmd.replace("\\040", " ")):
                    self.ev(ts, "history", "db", S.HIGH, f"数据库客户端执行高危语句: {cm.short(cmd.replace(chr(92) + '040', ' '), 80)}",
                            cmd, user=user, file=f)
                continue
            c = classify_cmd(cmd)
            if c:
                self._cmd_event(ts, "history", user, cmd, c, f)

    def _cmd_event(self, ts, src, user, cmd, c, f, ip="", extra=""):
        stage, sev, label = c
        keys = set()
        if stage == "cred":
            keys |= {f"dbuser:{u}" for u in db_users_from_config(cmd, self.s.web_dirs)}
        if stage == "db":
            mu = re.search(r"(?:-u\s*|--user(?:name)?[= ])['\"]?([\w.@-]+)", cmd)
            if mu:
                keys.add(f"dbuser:{mu.group(1).lower()}")
        if stage == "persist":
            mu = re.search(r"(?:useradd|adduser|net\s+user)\s+(?:-\S+\s+\S+\s+)*([\w.$-]+)", cmd, re.I)
            if mu:
                keys.add(f"user:{mu.group(1).lower()}")
        web = user in self.web_users
        if web and stage == "discovery":
            stage, sev = "webshell", S.CRITICAL
            label = "Web 服务账号执行系统命令 (RCE 落地)"
        self.ev(ts, src, stage, max(sev, S.HIGH) if web else sev, f"{label}{extra}: {cm.short(cmd, 90)}", cmd, ip=ip, user=user, file=f,
                keys=keys, tags={"webuser"} if web else None)

    # ---- auditd (EXECVE + SYSCALL 按 serial 合并)
    _AU_KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')

    def p_audit(self, f, prog):
        uid_name = self._uid_map()
        syscalls: OrderedDict = OrderedDict()
        for ln in cm.iter_lines(f, self.s.chain_max_mb * 1048576, prog):
            if "type=SYSCALL" in ln:
                m = _T_AUDIT.search(ln)
                if m:
                    kv = {k: (q if q else v) for k, v, q in self._AU_KV.findall(ln)}
                    syscalls[m.group(2)] = kv
                    if len(syscalls) > 4000:
                        syscalls.popitem(last=False)
            elif "type=EXECVE" in ln:
                m = _T_AUDIT.search(ln)
                if not m:
                    continue
                args = []
                for k, v, q in self._AU_KV.findall(ln):
                    if re.fullmatch(r"a\d+", k):
                        val = q if q else v
                        if not q and re.fullmatch(r"[0-9A-Fa-f]+", val) and len(val) % 2 == 0 and len(val) > 2:
                            try:
                                val = bytes.fromhex(val).decode("utf-8", "replace")
                            except ValueError:
                                pass
                        args.append(val)
                cmd = " ".join(args)
                sc = syscalls.get(m.group(2), {})
                user = sc.get("UID") or uid_name.get(sc.get("uid", ""), sc.get("uid", ""))
                auser = sc.get("AUID") or uid_name.get(sc.get("auid", ""), "")
                c = classify_cmd(cmd)
                if not c and user.lower() in self.web_users and not re.match(r"^(/usr/sbin/)?(php-fpm|nginx|httpd|java)\b", cmd):
                    c = ("discovery", S.MEDIUM, "命令执行")
                if c:
                    self._cmd_event(float(m.group(1)), "audit", user, cmd, c, f,
                                    extra=f" (exe={os.path.basename(sc.get('exe', '?').strip(chr(34)))}, 登录账号={auser or '-'})")

    @staticmethod
    def _uid_map() -> dict:
        out = {}
        try:
            with open("/etc/passwd", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    p = ln.split(":")
                    if len(p) > 2:
                        out[p[2]] = p[0]
        except OSError:
            pass
        return out

    # ---- secure / auth.log / messages / journal
    _SL = [
        (re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)"), "recon", S.LOW, "SSH 登录失败 (爆破)", {"agg"}),
        (re.compile(r"Invalid user (\S+) from (\S+)"), "recon", S.LOW, "SSH 无效用户探测", {"agg"}),
        (re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+)"), "login", S.MEDIUM, "SSH 登录成功", None),
    ]
    _SL_SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+)\s+:.*COMMAND=(.*)$")
    _SL_SU = re.compile(r"su(?:\[\d+\])?:.*session opened for user (\S+?)(?:\(uid=\d+\))? by (\S+?)(?:\(uid=\d+\))?\s*$")
    _SL_USER = re.compile(r"(?:useradd|adduser)(?:\[\d+\])?:\s+new user: name=([\w.$-]+)")
    _SL_GRP = re.compile(r"usermod(?:\[\d+\])?:\s+add '([\w.$-]+)' to (?:shadow )?group '(wheel|sudo|root|admin)'")
    _SL_CRON = re.compile(r"crontab\[\d+\]:\s+\((\S+)\)\s+(REPLACE|BEGIN EDIT|END EDIT)")
    _SL_CRONCMD = re.compile(r"CRON[D]?\[\d+\]:\s+\((\S+)\)\s+CMD\s+\((.*)\)\s*$")
    _SL_SVC = re.compile(r"Created symlink .*?/([\w@.-]+\.service)")
    _SL_PRE = re.compile(r"(Failed|Accepted|Invalid user|sudo|session opened|new user|usermod|crontab\[|CMD \(|Created symlink)")

    def p_syslog(self, f, prog, ref):
        seen_cron = set()
        for ln in cm.iter_lines(f, self.s.chain_max_mb * 1048576, prog):
            if not self._SL_PRE.search(ln):
                continue
            ts = parse_ts(ln, ref)
            for rx, stage, sev, label, tags in self._SL:
                m = rx.search(ln)
                if m:
                    self.ev(ts, "security", stage, sev, f"{label}: {m.group(1)}@{m.group(2)}", ln, ip=m.group(2), user=m.group(1), file=f,
                            keys={f"user:{m.group(1).lower()}"}, tags=tags)
                    break
            else:
                m = self._SL_SUDO.search(ln)
                if m:
                    c = classify_cmd(m.group(2)) or ("privesc", S.MEDIUM, "sudo 执行")
                    self._cmd_event(ts, "security", m.group(1), m.group(2), ("privesc", max(c[1], S.MEDIUM), f"sudo 提权执行[{c[2]}]"), f)
                    continue
                m = self._SL_SU.search(ln)
                if m:
                    self.ev(ts, "security", "privesc", S.HIGH if m.group(2).lower() in self.web_users else S.MEDIUM,
                            f"su 切换到 {m.group(1)} (由 {m.group(2)})", ln, user=m.group(2), file=f, keys={f"user:{m.group(1).lower()}"})
                    continue
                m = self._SL_USER.search(ln)
                if m:
                    self.ev(ts, "security", "persist", S.HIGH, f"新建系统账号 {m.group(1)}", ln, file=f, keys={f"user:{m.group(1).lower()}"})
                    continue
                m = self._SL_GRP.search(ln)
                if m:
                    self.ev(ts, "security", "privesc", S.CRITICAL, f"账号 {m.group(1)} 被加入特权组 {m.group(2)}", ln, file=f,
                            keys={f"user:{m.group(1).lower()}"})
                    continue
                m = self._SL_CRON.search(ln)
                if m and m.group(2) != "END EDIT":
                    self.ev(ts, "system", "persist", S.HIGH, f"{m.group(1)} 修改了 crontab", ln, user=m.group(1), file=f)
                    continue
                m = self._SL_CRONCMD.search(ln)
                if m and m.group(2) not in seen_cron:
                    c = classify_cmd(m.group(2))
                    if c and c[0] in ("webshell", "exfil", "lateral"):
                        seen_cron.add(m.group(2))
                        self._cmd_event(ts, "system", m.group(1), m.group(2), ("persist", S.CRITICAL, f"计划任务执行恶意命令[{c[2]}]"), f)
                    continue
                m = self._SL_SVC.search(ln)
                if m:
                    self.ev(ts, "system", "persist", S.MEDIUM, f"新启用 systemd 服务 {m.group(1)}", ln, file=f)

    # ---- 数据库: MySQL general/error, PostgreSQL, Redis, MongoDB, MSSQL ERRORLOG
    _MY_GEN = re.compile(r"^(?:(\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d)?|\d{6}\s+\d{1,2}:\d\d:\d\d)\s+)?\s*(\d+)\s+(Connect|Query|Init DB|Execute|Quit)\s*(.*)$")
    _MY_CONN = re.compile(r"([\w.$-]*)@([\w.:%-]*) on (\S*)")
    _MY_DENY = re.compile(r"Access denied for user '([^']*)'@'([^']*)'")
    _PG_RECV = re.compile(r"connection received: host=([\w.:-]+)")
    _PG_AUTH = re.compile(r"connection authorized: user=(\S+) database=(\S+)")
    _PG_STMT = re.compile(r"(?:statement|execute \S+): (.*)$")
    _PG_FAIL = re.compile(r'password authentication failed for user "([^"]+)"')
    _RD_ACC = re.compile(r"Accepted ([\d.]+):\d+")
    _RD_RISK = re.compile(r"(CONFIG SET|MODULE LOAD|SLAVEOF|REPLICAOF|MASTER\s+\S+\s+\d+|DB saved on disk.*dir)", re.I)
    _MG_AUTH = re.compile(r'Successfully authenticated.*?"user":"([^"]+)".*?"remote":"([\d.]+):')
    _MS_OK = re.compile(r"Login succeeded for user '([^']+)'.*?\[CLIENT: ([\d.:a-f<>local machine]+)\]", re.I)
    _MS_FAIL = re.compile(r"Login failed for user '([^']+)'.*?\[CLIENT: ([\d.]+)\]", re.I)
    _MS_RISK = re.compile(r"(xp_cmdshell|Ole Automation|clr enabled).*changed from 0 to 1", re.I)

    def p_database(self, f, prog, ref):
        threads: dict[str, Ev] = {}
        last_ts = None
        pg_host = ""
        pairs: Counter = Counter()
        conns: list[Ev] = []
        for ln in cm.iter_lines(f, self.s.chain_max_mb * 1048576, prog):
            m = self._MY_GEN.match(ln)
            if m:
                if m.group(1):
                    last_ts = parse_ts(m.group(1)) or last_ts
                tid, kind, arg = m.group(2), m.group(3), m.group(4)
                if kind == "Connect":
                    mc = self._MY_CONN.search(arg)
                    if mc:
                        user, host = mc.group(1).lower(), mc.group(2).split(":")[0]
                        pairs[(user, host)] += 1
                        e = Ev(last_ts, "database", "db", S.MEDIUM, f"MySQL 登录 {user}@{host} 库={mc.group(3) or '-'}", ln, ip=host if host not in LOCAL_HOSTS else "",
                               user=user, file=f, keys={f"dbuser:{user}"}, tags={"local"} if host in LOCAL_HOSTS or host in self.server_ips else None)
                        threads[tid] = e
                        conns.append(e)
                elif kind in ("Query", "Execute") and SQL_RISK.search(arg):
                    c = threads.get(tid)
                    dump = "SQL_NO_CACHE" in arg
                    self.ev(last_ts, "database", "exfil" if dump else "db", S.CRITICAL if dump or re.search(r"outfile|dumpfile|sys_exec|soname|xp_cmd", arg, re.I) else S.HIGH,
                            f"{'疑似 mysqldump 拖库' if dump else '高危 SQL'} [{c.user + '@' + (c.ip or 'localhost') if c else 'thread ' + tid}]: {cm.short(arg, 90)}",
                            ln, ip=c.ip if c else "", user=c.user if c else "", file=f, keys=c.keys if c else None, tags=c.tags if c else None)
                    if c:
                        c.tags.add("risky")
                continue
            m = self._MY_DENY.search(ln)
            if m:
                self.ev(parse_ts(ln, ref), "database", "recon", S.LOW, f"数据库登录失败 {m.group(1)}@{m.group(2)}", ln,
                        ip=m.group(2) if m.group(2) not in LOCAL_HOSTS else "", user=m.group(1), file=f, tags={"agg"})
                continue
            m = self._PG_RECV.search(ln)
            if m:
                pg_host = m.group(1)
                continue
            m = self._PG_AUTH.search(ln)
            if m:
                user = m.group(1).lower()
                pairs[(user, pg_host)] += 1
                e = Ev(parse_ts(ln, ref), "database", "db", S.MEDIUM, f"PostgreSQL 登录 {user}@{pg_host} 库={m.group(2)}", ln,
                       ip=pg_host if pg_host not in LOCAL_HOSTS and pg_host != "[local]" else "", user=user, file=f, keys={f"dbuser:{user}"},
                       tags={"local"} if pg_host in LOCAL_HOSTS or pg_host in ("[local]",) or pg_host in self.server_ips else None)
                conns.append(e)
                continue
            m = self._PG_STMT.search(ln)
            if m and SQL_RISK.search(m.group(1)):
                self.ev(parse_ts(ln, ref), "database", "webshell" if "program" in m.group(1).lower() else "db", S.CRITICAL,
                        f"PostgreSQL 高危语句: {cm.short(m.group(1), 90)}", ln, file=f)
                continue
            m = self._PG_FAIL.search(ln)
            if m:
                self.ev(parse_ts(ln, ref), "database", "recon", S.LOW, f"PostgreSQL 认证失败 {m.group(1)}", ln, user=m.group(1), file=f, tags={"agg"})
                continue
            m = self._RD_ACC.search(ln)
            if m and m.group(1) not in self.server_ips:
                self.ev(parse_ts(ln, ref), "database", "db", S.MEDIUM, f"Redis 外部连接 {m.group(1)}", ln, ip=m.group(1), file=f, tags={"agg"})
                continue
            m = self._RD_RISK.search(ln)
            if m:
                self.ev(parse_ts(ln, ref), "database", "exploit", S.CRITICAL, f"Redis 高危操作 (未授权写文件/主从复制 RCE): {m.group(1)}", ln, file=f)
                continue
            m = self._MG_AUTH.search(ln)
            if m:
                ip = m.group(2)
                self.ev(parse_ts(ln, ref), "database", "db", S.MEDIUM, f"MongoDB 认证成功 {m.group(1)}@{ip}", ln, ip=ip if ip not in self.server_ips else "",
                        user=m.group(1), file=f, keys={f"dbuser:{m.group(1).lower()}"})
                continue
            for rx, stage, sev, label in ((self._MS_OK, "db", S.MEDIUM, "MSSQL 登录成功"), (self._MS_FAIL, "recon", S.LOW, "MSSQL 登录失败")):
                m = rx.search(ln)
                if m:
                    ip = m.group(2) if _IP.match(m.group(2)) else ""
                    self.ev(parse_ts(ln, ref), "database", stage, sev, f"{label} {m.group(1)}@{m.group(2)}", ln, ip=ip if ip not in self.server_ips else "",
                            user=m.group(1), file=f, keys={f"dbuser:{m.group(1).lower()}"}, tags={"agg"} if stage == "recon" else None)
                    break
            else:
                if self._MS_RISK.search(ln):
                    self.ev(parse_ts(ln, ref), "database", "webshell", S.CRITICAL, f"MSSQL 开启危险组件: {self._MS_RISK.search(ln).group(1)}", ln, file=f)
        # 罕见 (账号, 来源主机) 组合的登录才保留, 业务应用的海量正常连接不进入攻击链
        for e in conns:
            host = e.ip or "localhost"
            if pairs[(e.user, host if e.ip else next((h for (u, h) in pairs if u == e.user and (h in LOCAL_HOSTS or h in self.server_ips)), host))] <= 3 \
                    or "risky" in e.tags or (e.ip and cm.is_public_ip(e.ip)):
                e.sev = S.HIGH if (e.ip and cm.is_public_ip(e.ip)) or "risky" in e.tags else e.sev
                self.events.append(e)

    # ---- Windows 文本化事件 (logs 模块导出: "yyyy-MM-dd HH:mm:ss [ID] 字段 | 字段")
    _W_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \[(\d+)\] (.*)$")
    _W_F = {
        "ip": re.compile(r"(?:Source Network Address|源网络地址|Client Address|客户端地址)\s*:\s*([\d.:a-fA-F]+)"),
        "user": re.compile(r"(?:Account Name|帐户名称|账户名)\s*:\s*([^|\s][^|]*?)\s*\|"),
        "ltype": re.compile(r"(?:Logon Type|登录类型)\s*:\s*(\d+)"),
        "proc": re.compile(r"(?:New Process Name|新进程名称)\s*:\s*([^|]+?)\s*\|"),
        "parent": re.compile(r"(?:Creator Process Name|创建者进程名称|Parent Process Name)\s*:\s*([^|]+?)\s*\|"),
        "cmd": re.compile(r"(?:Process Command Line|进程命令行|CommandLine)\s*:\s*([^|]+)"),
        "svc": re.compile(r"(?:Service File Name|服务文件名)\s*:\s*([^|]+)"),
        "task": re.compile(r"(?:Task Name|任务名称)\s*:\s*([^|]+)"),
        "script": re.compile(r"(?:ScriptBlock Text|脚本块文本)\s*[:(]\s*(.+)"),
    }

    def p_windows(self, f, prog):
        def g(k, s):
            m = self._W_F[k].search(s + " |")
            return m.group(1).strip() if m else ""

        for ln in cm.iter_lines(f, 0, prog):
            m = self._W_LINE.match(ln)
            if not m:
                continue
            ts = parse_ts(m.group(1))
            eid, body = m.group(2), m.group(3)
            users = [u for u in self._W_F["user"].findall(body + " |") if u not in ("-", "SYSTEM") and not u.endswith("$")]
            user = (users[-1] if users else "").strip()
            ip = g("ip", body)
            ip = ip if ip and ip not in ("-", "::1", "127.0.0.1") else ""
            if eid == "4625":
                self.ev(ts, "windows", "recon", S.LOW, f"登录失败 (4625) {user}@{ip}", ln, ip=ip, user=user, file=f, tags={"agg"})
            elif eid == "4624" and g("ltype", body) in ("3", "10") and ip:
                self.ev(ts, "windows", "login", S.MEDIUM, f"{'RDP' if g('ltype', body) == '10' else '网络'}登录成功 (4624) {user}@{ip}", ln, ip=ip, user=user, file=f,
                        keys={f"user:{user.lower()}"})
            elif eid in ("4688", "1"):
                cmd = g("cmd", body) or g("proc", body)
                parent = os.path.basename(g("parent", body).replace("\\", "/"))
                c = classify_cmd(cmd)
                if WEB_PROCS.search(parent) and re.search(r"(cmd|powershell|pwsh|whoami|net1?|certutil|bitsadmin|rundll32|regsvr32|mshta|wscript|cscript)\.exe", cmd, re.I):
                    self.ev(ts, "windows", "webshell", S.CRITICAL, f"Web/数据库进程 {parent} 派生 Shell: {cm.short(cmd, 90)}", ln, user=user, file=f,
                            tags={"webuser"})
                elif c:
                    self._cmd_event(ts, "windows", user, cmd, c, f)
            elif eid in ("4720",):
                self.ev(ts, "windows", "persist", S.HIGH, f"新建账号 (4720) {user}", ln, file=f, keys={f"user:{user.lower()}"})
            elif eid in ("4732", "4728", "4756"):
                self.ev(ts, "windows", "privesc", S.CRITICAL, f"账号加入安全组 ({eid}) {cm.short(body, 80)}", ln, file=f, keys={f"user:{user.lower()}"})
            elif eid in ("7045", "4697"):
                self.ev(ts, "windows", "persist", S.HIGH, f"安装服务 ({eid}): {cm.short(g('svc', body), 80)}", ln, file=f)
            elif eid in ("4698", "106"):
                self.ev(ts, "windows", "persist", S.HIGH, f"创建计划任务 ({eid}): {cm.short(g('task', body), 80)}", ln, user=user, file=f)
            elif eid in ("1102", "104"):
                self.ev(ts, "windows", "cleanup", S.CRITICAL, f"清除事件日志 ({eid})", ln, user=user, file=f)
            elif eid == "4104":
                c = classify_cmd(g("script", body))
                if c:
                    self._cmd_event(ts, "windows", user, g("script", body), c, f, extra=" [PowerShell]")

    # ------------------------------------------------------------------ 归并
    def post_process(self):
        """同 IP 的高频 POST 同一脚本 → Webshell 通信; 扫描/爆破类按 (IP, 阶段) 聚合, 避免链条被海量请求淹没"""
        posts = Counter((e.ip, next(iter(e.keys), "")) for e in self.events if e.stage == "post")
        keep: list[Ev] = []
        agg: dict[tuple, Ev] = {}
        for e in self.events:
            if e.stage == "post":
                key = (e.ip, next(iter(e.keys), ""))
                upload = "upload" in e.tags
                if posts[key] >= 10 or upload:
                    e.stage, e.sev = ("webshell", S.CRITICAL) if posts[key] >= 10 else ("exploit", S.HIGH)
                    e.summary = (f"疑似 Webshell 通信 (同脚本高频 POST ×{posts[key]}): {key[1][4:]}" if posts[key] >= 10
                                 else f"文件上传请求 {key[1][4:]} (可能上传 Webshell)")
                    e.tags.add("agg")
                else:
                    continue
            if "agg" in e.tags:
                k = (e.ip, e.stage, e.src, e.summary if e.stage not in ("recon",) else e.summary.split(" ")[0])
                a = agg.get(k)
                if a:
                    a.count += 1
                    if e.ts and (not a.ts or e.ts < a.ts):
                        a.ts = e.ts
                    if e.ts and (not a.ts_end or e.ts > a.ts_end):
                        a.ts_end = e.ts
                    a.sev = max(a.sev, e.sev)
                    a.tags |= e.tags
                    continue
                agg[k] = e
            keep.append(e)
        self.events = sorted(keep, key=lambda e: (e.ts is None, e.ts or 0))

    # ------------------------------------------------------------------ 关联
    def correlate(self):
        win = self.s.chain_window_hours * 3600
        by_ip: dict[str, list[Ev]] = defaultdict(list)
        for e in self.events:
            if e.ip and e.ip not in self.server_ips:
                by_ip[e.ip].append(e)
        seeds, scanners = [], []
        for ip, evs in by_ip.items():
            stages = {e.stage for e in evs}
            strong = stages & {"exploit", "webshell", "login", "db", "exfil"}
            succ_login = "login" in stages and ("recon" in stages or cm.is_public_ip(ip))
            if (stages & {"webshell"}) or any("success" in e.tags for e in evs) or succ_login or ("db" in stages and cm.is_public_ip(ip)):
                seeds.append(ip)
            elif strong or stages & {"recon"}:
                scanners.append({"ip": ip, "count": sum(e.count for e in evs), "first": fmt(min((e.ts for e in evs if e.ts), default=None)),
                                 "kinds": "、".join(sorted({STAGES.get(e.stage, e.stage) for e in evs}))})
        chains = []
        claimed: set[int] = set()
        for ip in sorted(seeds, key=lambda i: min((e.ts or 9e12) for e in by_ip[i])):
            ch = self._build(ip, by_ip[ip], win, claimed)
            if ch:
                chains.append(ch)
        orphan = [e for e in self.events if id(e) not in claimed and e.stage in ("webshell",) and "webuser" in e.tags]
        if orphan:  # 无法定位入口 IP 的 RCE 落地 (如 Web 日志已被删除) 也单独成链
            ch = self._build("未知入口 (Web 日志缺失/已清除)", [], win, claimed, seed_events=orphan)
            if ch:
                chains.append(ch)
        chains.sort(key=lambda c: -c["score"])
        scanners.sort(key=lambda s: -s["count"])
        return chains, scanners[:100]

    def _build(self, ip, ip_events, win, claimed, seed_events=None):
        steps: list[tuple[Ev, str]] = [(e, "同源 IP") for e in ip_events]
        anchor = [e.ts for e in (seed_events or ip_events) if e.ts and e.stage in ("exploit", "webshell", "login", "db")]
        if not anchor:
            anchor = [e.ts for e in (seed_events or ip_events) if e.ts]
        if not anchor:
            return None
        t0 = min(anchor)
        t_end = max(e.ts_end or e.ts or t0 for e in (seed_events or ip_events) if e.ts) + win
        if seed_events:
            steps += [(e, "Web 服务账号执行系统命令") for e in seed_events]
        has_rce = any(e.stage == "webshell" or "success" in e.tags for e, _ in steps)
        users = {e.user for e, _ in steps if e.stage == "login" and e.user}
        keys = set().union(*(e.keys for e, _ in steps)) if steps else set()
        got = {id(e) for e, _ in steps}
        for _ in range(3):  # 迭代扩散: 新链接的事件带来新账号/新凭据
            added = False
            for e in self.events:
                if id(e) in got or (e.ip and e.ip != ip and e.ip not in self.server_ips):
                    continue
                in_win = e.ts is None or t0 - 300 <= e.ts <= t_end
                if not in_win:
                    continue
                why = ""
                if has_rce and "webuser" in e.tags:
                    why = f"Web 服务账号 {e.user or ''} 执行 (RCE 落地)"
                elif e.keys & keys:
                    k = next(iter(e.keys & keys))
                    why = (f"使用了窃取配置中的数据库账号 {k[7:]}" if k.startswith("dbuser:") and any(x.stage == "cred" for x, _ in steps)
                           else f"关联账号 {k.split(':', 1)[1]}")
                elif e.user and e.user in users and e.stage not in ("recon",):
                    why = f"同账号 {e.user} 后续操作"
                elif has_rce and e.src == "database" and "local" in e.tags and e.ts and any(x.stage in ("cred", "webshell") and x.ts and x.ts <= e.ts for x, _ in steps):
                    why = "入侵后时间窗口内本机回连数据库"
                elif has_rce and e.ts and e.stage in ("persist", "cleanup", "privesc") and e.sev >= S.HIGH:
                    why = f"入侵后 {self.s.chain_window_hours}h 时间窗口内"
                elif has_rce and e.ts and e.src in ("history", "audit") and e.stage != "recon" \
                        and (e.user in users or e.user in self.web_users or e.user in ("root", "0")):
                    why = f"入侵后时间窗口内 {e.user} 执行命令"
                elif has_rce and e.ts is None and e.src == "history" and e.stage in ("cred", "db", "exfil", "persist", "cleanup", "webshell") \
                        and (e.user in users or e.user in self.web_users or e.user == "root"):
                    why = "命令历史 (无时间戳, 位置按推断)"
                if why:
                    steps.append((e, why))
                    got.add(id(e))
                    keys |= e.keys
                    if e.stage in ("login", "privesc", "persist"):
                        users |= {e.user} | {k[5:] for k in e.keys if k.startswith("user:")}
                    users.discard("")
                    added = True
            if not added:
                break
        stages = {e.stage for e, _ in steps}
        if not (stages - {"recon"}):
            return None
        steps.sort(key=lambda x: (x[0].ts is None, x[0].ts or 0, STAGE_IDX.get(x[0].stage, 99)))
        claimed |= {id(e) for e, _ in steps}
        cov = [k for k in STAGES if k in stages]
        score = len(cov) * 10 + 15 * ("webshell" in stages) + 12 * ("cred" in stages) + 12 * ("db" in stages) + 8 * ("privesc" in stages) \
            + 8 * ("persist" in stages) + max(e.sev for e, _ in steps) * 5
        full = bool(stages & {"exploit", "webshell", "login"}) and bool(stages & {"cred", "db", "privesc", "persist", "exfil", "lateral"})
        first_ts = min((e.ts for e, _ in steps if e.ts and e.stage != "recon"), default=None)
        out_steps = [{"time": fmt(e.ts), "time_end": fmt(e.ts_end) if e.count > 1 and e.ts_end and e.ts_end != e.ts else "",
                      "stage": e.stage, "stage_cn": STAGES.get(e.stage, e.stage), "source": SRC_LABEL.get(e.src, e.src), "sev": e.sev,
                      "summary": e.summary + (f"  ×{e.count}" if e.count > 1 else ""), "link": why, "user": e.user, "ip": e.ip,
                      "evidence": e.raw, "file": e.file} for e, why in steps[:120]]
        return {"attacker": ip, "first": fmt(first_ts), "last": fmt(max((e.ts_end or e.ts for e, _ in steps if e.ts), default=None)),
                "stages": cov, "score": score, "complete": full, "severity": S.CRITICAL if full or "webshell" in stages else S.HIGH,
                "sources": sorted({SRC_LABEL.get(e.src, e.src) for e, _ in steps}), "steps": out_steps,
                "narrative": self._narrative(ip, steps)}

    @staticmethod
    def _narrative(ip, steps) -> str:
        """按阶段首次出现生成一句话攻击叙述"""
        seen, parts = set(), []
        for e, _ in steps:
            if e.stage in seen or e.stage == "recon" and len(steps) > 3 and seen:
                continue
            seen.add(e.stage)
            parts.append(f"{fmt(e.ts)[5:16] if e.ts else '时间未知'} {STAGES.get(e.stage, e.stage)}({SRC_LABEL.get(e.src, e.src)})")
        return f"攻击源 {ip}: " + " → ".join(parts)

    # ------------------------------------------------------------------ 输出
    def emit(self, chains, scanners):
        if scanners:
            console.dim(f"仅扫描/尝试未成功的来源 {len(scanners)} 个 (已归入报告「仅探测来源」, 不单独成链)")
        if not chains:
            console.ok("未关联出跨阶段攻击链")
            return
        for i, c in enumerate(chains[:10], 1):
            print_chain(c, i)
            self.add("攻击链", f"{'完整攻击链' if c['complete'] else '攻击链'} #{i}: {c['attacker']} ({len(c['stages'])} 个阶段, {len(c['steps'])} 步)",
                     c["severity"], f"覆盖阶段: {' → '.join(STAGES[s] for s in c['stages'])}; 涉及日志: {'、'.join(c['sources'])}",
                     c["narrative"] + "\n" + "\n".join(f"[{s['time']}] {s['stage_cn']} | {s['source']} | {s['summary']} | 依据: {s['link']}"
                                                         for s in c["steps"][:40]),
                     "按攻击链逐步处置: 封禁入口 IP → 清除 Webshell/后门 → 重置被窃取的数据库与系统凭据 → 清理持久化 → 评估数据泄露范围",
                     c["first"] if c["first"] != "无时间戳" else "", ["chain", "ioc-ip"])


def print_chain(c: dict, idx: int = 1):
    C = console.C
    console.out("")
    head = f"  ┏━ 攻击链 #{idx}  {c['attacker']}   {c['first']} ~ {c['last']}   {'【完整攻击链】' if c['complete'] else ''}"
    console.out(head, C.RED if c["severity"] >= S.CRITICAL else C.YELLOW, C.BOLD)
    strip = "  ┃  " + " ".join(console.paint(f"[{STAGES[k]}]", C.RED, C.BOLD) if k in c["stages"] else console.paint(STAGES[k], C.DIM) for k in STAGES)
    console.out(strip)
    prev_link = None
    for s in c["steps"][:60]:
        if s["link"] != prev_link:
            console.out(f"  ┃      ↓ {s['link']}", C.DIM)
            prev_link = s["link"]
        style = console.SEV_STYLE.get(s["sev"], ())
        t = s["time"] + (f" ~ {s['time_end'][11:]}" if s["time_end"] else "")
        console.out(f"  ┣ {t:<30} {console.paint(s['stage_cn']):<14} {s['source']:<8} {s['summary'][:110]}", *(style[:1] if s["sev"] >= S.HIGH else ()))
    if len(c["steps"]) > 60:
        console.dim(f"  ┃  …… 其余 {len(c['steps']) - 60} 步见 HTML 报告")
    console.out("  ┗━ " + c["narrative"][:200], C.BOLD, mark=True)
