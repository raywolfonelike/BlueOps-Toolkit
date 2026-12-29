# -*- coding: utf-8 -*-
"""
blueops.tools.parsers —— 第三方工具输出解析器
功能: 将各工具原始输出解析为统一结构 [{severity, title, detail}] 并给出摘要, 供报告「第三方工具检测结果」章节与 AI 分析使用
      解析器以名称注册 (@parser), registry 中 ToolSpec.parser 指定使用哪个
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import csv
import io
import json
import os
import re

from ..core.findings import Severity as S
from ..detect import common as cm

PARSERS = {}


def parser(name):
    def deco(fn):
        PARSERS[name] = fn
        return fn
    return deco


def parse(name: str, out: str, out_dir: str) -> tuple[str, list[dict]]:
    fn = PARSERS.get(name, PARSERS["generic"])
    try:
        return fn(out, out_dir)
    except Exception as e:  # 解析失败不影响原始输出留存
        return f"解析失败 ({e}), 请查看原始输出", []


def F(sev: int, title: str, detail: str = "") -> dict:
    return {"severity": sev, "title": title[:200], "detail": detail[:2000]}


def _csv(text: str) -> list[dict]:
    text = text.lstrip("\ufeff")
    return list(csv.DictReader(io.StringIO(text)))


@parser("generic")
def generic(out: str, _):
    kw = [(re.compile(r"(infected|malware|trojan|backdoor|rootkit|webshell|木马|后门|病毒)", re.I), S.HIGH),
          (re.compile(r"(warning|suspicious|可疑|告警|\[!\]|\[warn)", re.I), S.MEDIUM)]
    fs = []
    for ln in out.splitlines():
        for rx, sev in kw:
            if rx.search(ln) and not re.search(r"not (found|infected)|no .*found|nothing found|0 (found|infected)", ln, re.I):
                fs.append(F(sev, ln.strip()))
                break
    return f"输出 {len(out.splitlines())} 行, 关键字命中 {len(fs)} 条", fs[:300]


@parser("raw")
def raw(out: str, _):
    return f"输出 {len(out.splitlines())} 行 (原始输出已归档, 不做分级)", []


@parser("ashro")
def ashro(out: str, out_dir: str):
    """Ashro: 优先读取其 JSON 结果, 否则按 [高危]/[中危]/HIGH/MEDIUM 行级标签解析"""
    fs = []
    for root, _, files in os.walk(out_dir):
        for f in files:
            if f.endswith(".json"):
                try:
                    data = json.load(open(os.path.join(root, f), encoding="utf-8"))
                except Exception:
                    continue
                items = data if isinstance(data, list) else data.get("results") or data.get("findings") or []
                for it in items if isinstance(items, list) else []:
                    if isinstance(it, dict):
                        fs.append(F(S.parse(it.get("level") or it.get("severity") or it.get("risk") or 2),
                                    str(it.get("title") or it.get("name") or it.get("type") or "Ashro 告警"),
                                    json.dumps(it, ensure_ascii=False)))
    if not fs:
        tag = re.compile(r"\[(严重|高危|中危|低危|CRITICAL|HIGH|MEDIUM|LOW|WARN(?:ING)?)\]\s*(.+)", re.I)
        for ln in out.splitlines():
            m = tag.search(ln)
            if m:
                lv = m.group(1).lower().replace("warning", "medium").replace("warn", "medium")
                fs.append(F(S.parse(lv), m.group(2).strip(), ln))
    if not fs:
        return generic(out, out_dir)
    return f"Ashro 告警 {len(fs)} 条", fs


@parser("autorunsc")
def autorunsc(out: str, _):
    rows = _csv(out)
    fs = []
    for r in rows:
        signer = r.get("Signer", "")
        path = r.get("Image Path", "")
        entry = f"{r.get('Category')} | {r.get('Entry Location')} | {r.get('Entry')}"
        if not r.get("Entry"):
            continue
        if signer.startswith("(Verified)") and "microsoft" in signer.lower():
            continue
        sev = S.LOW
        if "(Not verified)" in signer or not signer:
            sev = S.MEDIUM
        if path and cm.suspicious_path(path):
            sev = S.HIGH
        if r.get("VT detection", "").split("|")[0] not in ("", "0", "Unknown"):
            sev = S.CRITICAL
        if path.lower().endswith("file not found"):
            sev = S.LOW
        fs.append(F(sev, f"[{r.get('Category')}] {r.get('Entry')} → {path}",
                    f"{entry}\nLaunch: {r.get('Launch String')}\nSigner: {signer}\nSHA256: {r.get('SHA-256', '')}"))
    return f"启动项 {len(rows)} 条 (已过滤微软签名), 待核实 {len(fs)} 条", fs


@parser("sigcheck")
def sigcheck(out: str, _):
    rows = _csv(out)
    fs = [F(S.MEDIUM if cm.magic(r.get("Path", "")) else S.LOW, f"未签名文件: {r.get('Path')}",
            f"Publisher: {r.get('Publisher')}  MD5: {r.get('MD5')}") for r in rows if r.get("Path")]
    return f"未签名可执行文件 {len(fs)} 个", fs


@parser("tcpvcon")
def tcpvcon(out: str, _):
    fs = []
    n = 0
    for ln in out.splitlines():
        p = ln.split(",")
        if len(p) >= 6 and p[0] in ("TCP", "TCPV6", "UDP", "UDPV6"):
            n += 1
            proc, state, remote = p[1], p[3], p[5]
            ip = remote.rsplit(":", 1)[0].strip("[]")
            if state == "ESTABLISHED" and cm.is_public_ip(ip):
                sev = S.HIGH if proc.lower().removesuffix(".exe") in ("powershell", "cmd", "rundll32", "regsvr32", "mshta", "wscript", "cscript") else S.INFO
                fs.append(F(sev, f"{proc} → {remote}", ln))
    return f"连接 {n} 条, 公网外联 {len(fs)} 条", fs


@parser("listdlls")
def listdlls(out: str, _):
    fs, cur = [], ""
    for ln in out.splitlines():
        if re.match(r"^\S+ pid: \d+", ln):
            cur = ln.strip()
        m = re.search(r"0x[0-9a-f]+\s+0x[0-9a-f]+\s+(.+\.dll)", ln, re.I)
        if m:
            path = m.group(1).strip()
            fs.append(F(S.HIGH if cm.suspicious_path(path) else S.LOW, f"未签名 DLL: {path}", cur))
    return f"未签名 DLL {len(fs)} 个", fs


@parser("logparser")
def logparser(out: str, _):
    rows = _csv(out)
    fails: dict[str, int] = {}
    succ: dict[str, int] = {}
    for r in rows:
        ip = (r.get("SrcIP") or "").strip()
        if not ip or ip in ("-", "127.0.0.1", "::1"):
            continue
        bucket = fails if str(r.get("EventID", "")).strip() == "4625" else succ
        bucket[ip] = bucket.get(ip, 0) + 1
    fs = []
    for ip in set(fails) | set(succ):
        nf, ns = fails.get(ip, 0), succ.get(ip, 0)
        if nf >= 10 and ns:
            fs.append((nf + ns, F(S.HIGH, f"疑似爆破成功 {ip}: 失败 {nf} 次, 成功 {ns} 次")))
        elif nf >= 10:
            fs.append((nf, F(S.MEDIUM, f"疑似爆破 {ip}: 失败 {nf} 次")))
        else:
            fs.append((nf + ns, F(S.MEDIUM if cm.is_public_ip(ip) else S.LOW, f"登录来源 {ip}: 成功 {ns} / 失败 {nf}")))
    fs.sort(key=lambda x: (-x[1]["severity"], -x[0]))
    return (f"登录事件 {len(rows)} 条 (失败 {sum(fails.values())}), 来源 IP {len(set(fails) | set(succ))} 个",
            [f for _, f in fs[:50]])


@parser("rkhunter")
def rkhunter(out: str, _):
    fs = []
    for ln in out.splitlines():
        s = ln.strip()
        if not s:
            continue
        if re.search(r"rootkit", s, re.I) and re.search(r"warning|found", s, re.I):
            fs.append(F(S.CRITICAL, s))
        elif s.lower().startswith("warning") or "[ warning ]" in s.lower():
            fs.append(F(S.MEDIUM, s))
    log = cm.read_text("/var/log/rkhunter.log", 8 << 20)
    for ln in log.splitlines():
        if "Warning:" in ln and not any(ln.strip() in f["title"] for f in fs):
            fs.append(F(S.MEDIUM, ln.split("Warning:", 1)[1].strip()))
    return f"rkhunter 告警 {len(fs)} 条", fs[:300]


@parser("chkrootkit")
def chkrootkit(out: str, _):
    fs = []
    for ln in out.splitlines():
        s = ln.strip()
        if not s or re.search(r"not (found|infected|tested)|nothing found|no suspect", s, re.I):
            continue
        sev = S.CRITICAL if re.search(r"INFECTED|Possible .*(rootkit|LKM)", s, re.I) else S.MEDIUM
        fs.append(F(sev, s))
    return f"chkrootkit 输出可疑项 {len(fs)} 条", fs


@parser("lynis")
def lynis(out: str, out_dir: str):
    rep = cm.read_text(os.path.join(out_dir, "lynis-report.dat"))
    fs = []
    for ln in rep.splitlines():
        if ln.startswith("warning[]="):
            p = ln[10:].split("|")
            fs.append(F(S.MEDIUM, f"[{p[0]}] {p[1] if len(p) > 1 else ''}", ln))
        elif ln.startswith("suggestion[]="):
            p = ln[13:].split("|")
            fs.append(F(S.LOW, f"[{p[0]}] {p[1] if len(p) > 1 else ''}", ln))
    idx = re.search(r"hardening_index=(\d+)", rep)
    return f"Lynis 加固指数 {idx.group(1) if idx else '?'} / 100, 警告 {sum(1 for f in fs if f['severity'] == S.MEDIUM)} 条, 建议 {sum(1 for f in fs if f['severity'] == S.LOW)} 条", fs


@parser("uac")
def uac(out: str, out_dir: str):
    arch = [f for f in os.listdir(out_dir) if f.startswith("uac-")] if os.path.isdir(out_dir) else []
    return f"UAC 证据包: {', '.join(arch) or '未生成 (查看原始输出)'}", []


@parser("lsof")
def lsof(out: str, _):
    fs = []
    for ln in out.splitlines()[1:]:
        p = ln.split()
        if len(p) >= 9 and "->" in p[-2 if p[-1].startswith("(") else -1]:
            conn = p[-2] if p[-1].startswith("(") else p[-1]
            ip = conn.split("->")[1].rsplit(":", 1)[0].strip("[]")
            if cm.is_public_ip(ip):
                sev = S.HIGH if p[0] in ("bash", "sh", "python", "python3", "perl", "nc", "ncat", "socat") else S.INFO
                fs.append(F(sev, f"{p[0]}({p[1]}) {conn}", ln))
    return f"公网连接 {len(fs)} 条", fs


@parser("lsof_deleted")
def lsof_deleted(out: str, _):
    fs = []
    for ln in out.splitlines()[1:]:
        if "(deleted)" in ln and re.search(r"\s(txt|mem)\s", ln):
            fs.append(F(S.HIGH, f"已删除仍在运行/映射: {ln.split()[0]} PID {ln.split()[1]}", ln))
    return f"已删除仍在使用的可执行映射 {len(fs)} 个", fs


@parser("tcpdump")
def tcpdump(out: str, out_dir: str):
    p = os.path.join(out_dir, "capture.pcap")
    size = os.path.getsize(p) if os.path.exists(p) else 0
    return f"抓包文件 {p} ({size // 1024} KB), 请使用 Wireshark 分析", []


@parser("strace")
def strace(out: str, out_dir: str):
    log = cm.read_text(os.path.join(out_dir, "strace.log"), 50 << 20)
    fs = []
    for ln in log.splitlines():
        if re.search(r"(execve|connect\(.*sin_addr|openat\(.*(/etc/shadow|/etc/passwd|\.ssh))", ln):
            fs.append(F(S.MEDIUM, ln[:180], ln))
    return f"系统调用 {len(log.splitlines())} 行, 关键调用 {len(fs)} 条", fs[:300]
