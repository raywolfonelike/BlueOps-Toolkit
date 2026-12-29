# -*- coding: utf-8 -*-
"""
blueops.detect.webshell —— 子模块4: Webshell 专项扫描
功能: 自定义/自动发现 Web 目录, 按语言 (PHP/ASP/ASPX/JSP/Python/Perl) 分别匹配特征正则,
      检测一句话木马、变形/加密后门 (高熵/长 base64/字符拼接)、图片马、.htaccess/.user.ini/web.config 解析劫持,
      内存马线索 (Java Agent 注入、Tomcat work 目录异常类、.NET 临时程序集), 按高/中/低分级
依赖: 标准库
适配: Windows (IIS/phpStudy/Tomcat) / Linux (Nginx/Apache/Tomcat/WebLogic)
"""
from __future__ import annotations

import csv
import math
import os
import re
from collections import Counter
from functools import lru_cache

from ..core import console, resources
from ..core.findings import Severity as S
from ..core.runner import ps_json
from . import common as cm
from .base import DetectModule

_AUTO_WEB_LINUX = ["/var/www", "/usr/share/nginx/html", "/srv/www", "/home/wwwroot", "/www/wwwroot", "/data/www",
                   "/opt/tomcat/webapps", "/usr/local/tomcat/webapps", "/usr/share/tomcat/webapps", "/var/lib/tomcat9/webapps",
                   "/opt/apache-tomcat/webapps", "/usr/local/nginx/html", "/usr/local/apache2/htdocs", "/opt/lampp/htdocs"]
_AUTO_WEB_WIN = [r"C:\inetpub\wwwroot", r"C:\phpstudy_pro\WWW", r"C:\phpStudy\WWW", r"D:\phpstudy_pro\WWW", r"C:\xampp\htdocs",
                 r"C:\wamp64\www", r"C:\Program Files\Apache Software Foundation", r"D:\wwwroot", r"C:\wwwroot", r"D:\web"]
_LONG_B64 = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")
_CHR_CONCAT = re.compile(r"(chr\s*\(\s*\d+\s*\)\s*[.+&]\s*){8,}", re.I)


@lru_cache(maxsize=1)
def _rules():
    data = resources.get_json("rules/webshell.json")
    compiled = {lang: [(re.compile(r["re"]), r["level"], r["name"], r["id"]) for r in rs] for lang, rs in data["rules"].items()}
    ext_map = {e: lang for lang, exts in data["extensions"].items() for e in exts}
    cfg = [(r["file"].lower(), re.compile(r["re"]), r["level"], r["name"]) for r in data["config_backdoors"]]
    return compiled, ext_map, tuple(data["image_ext"]), cfg


def entropy(data: str) -> float:
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def web_roots(custom: list[str]) -> list[str]:
    roots = [d for d in custom if os.path.isdir(d)]
    if roots:
        return roots
    cands = _AUTO_WEB_WIN if cm.IS_WIN else _AUTO_WEB_LINUX
    roots = [d for d in cands if os.path.isdir(d)]
    if cm.IS_WIN:
        roots += [str(s.get("P")) for s in ps_json(
            "Import-Module WebAdministration; Get-Website | ForEach-Object { [pscustomobject]@{P=[Environment]::ExpandEnvironmentVariables($_.physicalPath)} }")
            if s.get("P") and os.path.isdir(str(s.get("P")))]
    else:
        for conf_dir in ("/etc/nginx", "/etc/httpd", "/etc/apache2", "/usr/local/nginx/conf"):
            for f in cm.iter_files([conf_dir], exts=(".conf",), max_depth=4):
                for m in re.finditer(r"^\s*(?:root|DocumentRoot)\s+\"?([^\s;\"]+)", cm.read_text(f), re.M):
                    if os.path.isdir(m.group(1)):
                        roots.append(m.group(1))
    out = []
    for r in sorted(set(roots), key=len):
        if not any(r.startswith(o.rstrip("\\/") + os.sep) for o in out):
            out.append(r)
    return out


def scan_file(path: str, max_bytes: int) -> tuple[int, list[str], int]:
    """返回 (风险等级, 命中规则, 中危命中数)"""
    compiled, ext_map, img_ext, cfg = _rules()
    low = path.lower()
    base = os.path.basename(low)
    ext = os.path.splitext(low)[1]
    text = cm.read_text(path, max_bytes)
    if not text:
        return 0, [], 0
    hits: list[tuple[int, str]] = []
    for fname, rx, lvl, name in cfg:
        if base == fname and rx.search(text):
            hits.append((lvl, name))
    if ext in img_ext:
        if re.search(r"<\?php|<%@?\s*(page|Page)|<%\s*(eval|execute)|<script\s+runat", text[:200000], re.I):
            hits.append((3, f"图片/文本扩展名内嵌服务端代码 ({ext})"))
    else:
        lang = ext_map.get(ext)
        if lang:
            for rx, lvl, name, _ in compiled.get(lang, []) + compiled.get("generic", []):
                if rx.search(text):
                    hits.append((lvl, name))
            sample = text[:300000]
            if _LONG_B64.search(sample):
                hits.append((2, "超长 Base64 编码串"))
            if _CHR_CONCAT.search(sample):
                hits.append((2, "chr() 字符拼接混淆"))
            lines = sample.splitlines() or [""]
            longest = max(len(x) for x in lines)
            if longest > 3000 and entropy(sample) > 5.5:
                hits.append((2, f"高熵长行 (熵 {entropy(sample):.2f}, 最长行 {longest})"))
    if not hits:
        return 0, [], 0
    hits = sorted(set(hits), reverse=True)
    n_mid = sum(1 for h in hits if h[0] == 2)
    level = max(h[0] for h in hits)
    if level < 3 and n_mid >= 3:
        level = 3
    return level, [n for _, n in hits], n_mid


class WebshellModule(DetectModule):
    key = "webshell"
    name = "Webshell 专项扫描"
    desc = "PHP/ASP/ASPX/JSP/Python 特征匹配 + 内存马线索"

    def run(self):
        roots = web_roots(self.s.web_dirs)
        if not roots:
            console.warn("未发现 Web 目录, 可在「设置 → Web 目录」中手动指定")
        else:
            console.info("扫描目录: " + " | ".join(roots))
        self.step("文件特征扫描")
        _, ext_map, img_ext, cfg = _rules()
        exts = tuple(ext_map) + img_ext + tuple(f for f, *_ in cfg if f.startswith("."))
        files = [f for f in cm.iter_files(roots, max_depth=20, max_files=self.s.max_scan_files,
                                          skip_dirs=[os.path.join(r, "node_modules") for r in roots])
                 if f.lower().endswith(exts) or os.path.basename(f).lower() in {c[0] for c in cfg}]
        prog = console.Progress(len(files), "Webshell 扫描")
        level_map = {3: S.HIGH, 2: S.MEDIUM, 1: S.LOW}
        n_hit = 0
        with open(self.ctx.path("raw", "webshell_scan.csv"), "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(["level", "path", "mtime", "size", "md5", "rules"])
            for f in files:
                prog.update(1)
                lvl, names, _ = scan_file(f, self.s.max_file_mb * 1048576)
                if not lvl:
                    continue
                n_hit += 1
                st = os.stat(f)
                h = cm.file_hashes(f)
                w.writerow([lvl, f, cm.fmt_ts(st.st_mtime), st.st_size, h.get("md5", ""), " | ".join(names)])
                snippet = self._snippet(f)
                sev = level_map.get(lvl, S.LOW)
                if lvl == 3 and cm.recent(st.st_mtime, self.s.file_recent_days):
                    sev = S.CRITICAL
                self.add("Webshell", f"[{['', '低', '中', '高'][lvl]}] {cm.short(f, 120)}", sev, "命中: " + "、".join(names[:6]),
                         f"{f}\n修改时间 {cm.fmt_ts(st.st_mtime)}  大小 {st.st_size}  MD5 {h.get('md5', '')}\n---\n{snippet}",
                         "备份样本后删除; 根据修改时间检索 Web 访问日志定位上传请求与攻击 IP", cm.fmt_ts(st.st_mtime), ["webshell"])
        prog.done()
        console.info(f"扫描文件 {len(files)} 个, 命中 {n_hit} 个")
        self.step("内存马线索")
        self.memory_shell(roots)

    def _snippet(self, path: str) -> str:
        text = cm.read_text(path, 200000)
        m = re.search(r"(eval|assert|exec|system|Runtime|ProcessBuilder|defineClass|base64_decode|Execute|Request)", text, re.I)
        if not m:
            return cm.short(text, 400)
        s = max(0, m.start() - 150)
        return cm.short(text[s:s + 500], 500)

    def memory_shell(self, roots: list[str]):
        if self.ctx.is_win:
            procs = ps_json("Get-CimInstance Win32_Process -Filter \"Name='java.exe' or Name='javaw.exe'\" | Select-Object ProcessId,CommandLine")
            tmp = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"Microsoft.NET\Framework64")
            for f in cm.iter_files([tmp], exts=(".dll",), max_depth=6, max_files=50000):
                if "Temporary ASP.NET Files" in f and cm.recent(os.path.getmtime(f), self.s.file_recent_days):
                    if re.search(r"App_Web_[a-z0-9]{8}\.dll$", f, re.I) is None:
                        self.add("内存马", f".NET 临时程序集近期生成: {os.path.basename(f)}", S.LOW,
                                 "ASP.NET 动态编译; 若对应页面不存在则可能为内存马/动态加载", f, "核对对应 aspx 源文件")
        else:
            procs = []
            for pid in os.listdir("/proc"):
                if pid.isdigit():
                    try:
                        with open(f"/proc/{pid}/cmdline", "rb") as fh:
                            c = fh.read().replace(b"\x00", b" ").decode("utf-8", "replace")
                        if "java" in c.split(" ")[0]:
                            procs.append({"ProcessId": int(pid), "CommandLine": c})
                    except OSError:
                        continue
        for p in procs:
            cmd = str(p.get("CommandLine") or "")
            for agent in re.findall(r"-javaagent:(\S+)", cmd):
                jar = agent.split("=")[0]
                sev = S.HIGH if cm.suspicious_path(jar) else S.LOW
                self.add("内存马", f"Java 进程加载 Agent: {os.path.basename(jar)} (PID {p['ProcessId']})", sev,
                         "Agent 型内存马可修改字节码 (如冰蝎/哥斯拉注入)", cm.short(cmd, 1500), "核实 Agent 来源 (APM/监控类可忽略)")
            if not cm.IS_WIN:
                maps = cm.read_text(f"/proc/{p['ProcessId']}/maps", 8 << 20)
                for lib in set(re.findall(r"(/tmp/\S+\.(?:so|jar)|/dev/shm/\S+)", maps)):
                    self.add("内存马", f"Java 进程映射可疑目录文件: {lib}", S.HIGH, "可能为 attach 注入残留", lib, "使用 arthas sc/jad 检查可疑类")
        work_dirs = [os.path.join(os.path.dirname(r.rstrip("\\/")), "work") for r in roots if r.rstrip("\\/").endswith("webapps")]
        for f in cm.iter_files(work_dirs, exts=(".class", ".java"), max_depth=12):
            if cm.recent(os.path.getmtime(f), self.s.file_recent_days):
                src = f.replace(os.sep + "work" + os.sep, os.sep + "webapps" + os.sep)
                self.add("内存马", f"Tomcat work 目录近期编译类: {os.path.basename(f)}", S.MEDIUM,
                         "JSP 被访问后编译产生; 若对应 JSP 已删除说明 Webshell 被清理但可能已注入内存马", f,
                         "检查对应 JSP 是否存在, 必要时重启中间件清除内存马")
        if procs:
            self.add("内存马", f"Java 进程 {len(procs)} 个, 建议使用 arthas/copagent 复核 Filter/Servlet/Listener 注入", S.INFO,
                     "", "\n".join(f"{p['ProcessId']}: {cm.short(str(p.get('CommandLine')), 200)}" for p in procs[:20]),
                     "java -jar arthas-boot.jar → sc *.Filter / sc *Servlet 比对可疑类")
