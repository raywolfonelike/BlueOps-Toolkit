# -*- coding: utf-8 -*-
"""
blueops.detect.common —— 检测公共工具函数
功能: IOC 规则加载与命令行特征匹配、公网 IP 判定、安全读文件 (含 .gz)、受限目录遍历、
      哈希计算、ELF/PE 识别、Linux 账号枚举、Windows 路径提取/环境变量展开、
      Windows Authenticode 签名批量校验 (PowerShell)
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import gzip
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import time
from functools import lru_cache

from ..core import resources
from ..core.runner import IS_WIN, run_ps


@lru_cache(maxsize=1)
def ioc() -> dict:
    return resources.get_json("rules/ioc.json")


@lru_cache(maxsize=1)
def _cmd_rules():
    return [(re.compile(r["re"], re.I), r["level"], r["name"]) for r in ioc()["cmd_patterns"]]


def match_cmd(text: str) -> list[tuple[int, str]]:
    """返回 [(level, 规则名)], 按危险度降序"""
    if not text:
        return []
    hits = [(lvl, name) for rx, lvl, name in _cmd_rules() if rx.search(text)]
    return sorted(set(hits), reverse=True)


def is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        return a.is_global
    except ValueError:
        return False


def read_text(path: str, max_bytes: int = 5 * 1024 * 1024, tail: bool = False) -> str:
    try:
        if path.endswith(".gz"):
            with gzip.open(path, "rb") as fh:
                data = fh.read(max_bytes * 4)
        else:
            size = os.path.getsize(path)
            with open(path, "rb") as fh:
                if tail and size > max_bytes:
                    fh.seek(size - max_bytes)
                data = fh.read(max_bytes)
    except Exception:
        return ""
    for enc in ("utf-8", "gbk"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", "replace")


def iter_files(roots, exts=None, max_depth: int = 12, max_files: int = 200000, skip_dirs=(),
               follow_links: bool = False):
    exts = tuple(e.lower() for e in exts) if exts else None
    skip = tuple(os.path.normcase(s) for s in skip_dirs)
    count = 0
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        base_depth = root.rstrip("\\/").count(os.sep)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=follow_links):
            nd = os.path.normcase(dirpath)
            if skip and nd.startswith(skip):
                dirnames[:] = []
                continue
            if dirpath.count(os.sep) - base_depth >= max_depth:
                dirnames[:] = []
            for fn in filenames:
                if exts and not fn.lower().endswith(exts):
                    continue
                count += 1
                if count > max_files:
                    return
                yield os.path.join(dirpath, fn)


def file_hashes(path: str, max_mb: int = 100) -> dict:
    md5, sha = hashlib.md5(), hashlib.sha256()
    try:
        if os.path.getsize(path) > max_mb * 1048576:
            return {}
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                md5.update(chunk)
                sha.update(chunk)
    except Exception:
        return {}
    return {"md5": md5.hexdigest(), "sha256": sha.hexdigest()}


def magic(path: str) -> str:
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except Exception:
        return ""
    if head == b"\x7fELF":
        return "ELF"
    if head[:2] == b"MZ":
        return "PE"
    if head[:2] == b"#!":
        return "SCRIPT"
    return ""


def fmt_ts(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def recent(ts: float, days: int) -> bool:
    return time.time() - ts < days * 86400


def linux_users() -> list[dict]:
    users = []
    try:
        with open("/etc/passwd", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                p = line.rstrip("\n").split(":")
                if len(p) >= 7:
                    users.append({"name": p[0], "uid": int(p[2] or -1), "gid": p[3], "home": p[5], "shell": p[6]})
    except Exception:
        pass
    return users


def linux_homes() -> list[tuple[str, str]]:
    seen, out = set(), []
    for u in linux_users():
        h = u["home"]
        if h and h not in seen and os.path.isdir(h) and h != "/":
            seen.add(h)
            out.append((u["name"], h))
    return out


def win_profiles() -> list[str]:
    base = os.path.join(os.environ.get("SystemDrive", "C:") + "\\", "Users")
    try:
        return [os.path.join(base, d) for d in os.listdir(base)
                if os.path.isdir(os.path.join(base, d)) and d.lower() not in ("all users", "default user")]
    except Exception:
        return []


_ENV_RX = re.compile(r"%([^%]+)%")


def expand_win(path: str) -> str:
    p = _ENV_RX.sub(lambda m: os.environ.get(m.group(1), m.group(0)), path.strip())
    low = p.lower()
    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    if low.startswith("\\systemroot\\"):
        p = sysroot + p[11:]
    elif low.startswith("system32\\"):
        p = os.path.join(sysroot, p)
    elif low.startswith("\\??\\"):
        p = p[4:]
    return p


def extract_exe(cmdline: str) -> str:
    """从命令行/注册表值中提取可执行文件路径"""
    if not cmdline:
        return ""
    s = expand_win(cmdline) if IS_WIN else cmdline.strip()
    if s.startswith('"'):
        end = s.find('"', 1)
        return s[1:end] if end > 0 else s[1:]
    if IS_WIN:
        m = re.match(r"(?i)^(.+?\.(exe|dll|sys|bat|cmd|ps1|vbs|js|scr|com|cpl|ocx|hta|msi))\b", s)
        if m:
            path = m.group(1)
            if path.lower().endswith("rundll32.exe"):
                m2 = re.search(r"(?i)rundll32(\.exe)?\s+\"?([^,\"]+)", s)
                if m2:
                    return expand_win(m2.group(2).strip())
            return path
    return s.split()[0] if s.split() else s


def suspicious_path(path: str) -> bool:
    low = path.lower()
    if IS_WIN:
        return any(d in low for d in ioc()["suspicious_dirs_windows"])
    return any(low.startswith(d) for d in ioc()["suspicious_dirs_linux"]) or "/." in low


def win_signatures(paths: list[str], timeout: int = 600) -> dict[str, dict]:
    """批量校验 Authenticode 签名: {小写路径: {status, signer}}"""
    uniq = sorted({p for p in paths if p and os.path.isfile(p)}, key=str.lower)
    if not IS_WIN or not uniq:
        return {}
    fd, tmp = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(uniq, fh)
    script = (
        f"$p = Get-Content -Raw -Encoding UTF8 '{tmp}' | ConvertFrom-Json; "
        "$p | ForEach-Object { $s = Get-AuthenticodeSignature -LiteralPath $_; "
        "[pscustomobject]@{Path=$_; Status=\"$($s.Status)\"; "
        "Signer=$(if($s.SignerCertificate){$s.SignerCertificate.Subject -replace '^CN=([^,]+).*','$1'}else{''})} } "
        "| ConvertTo-Json -Compress"
    )
    r = run_ps(script, timeout=timeout)
    try:
        os.remove(tmp)
    except OSError:
        pass
    out: dict[str, dict] = {}
    try:
        data = json.loads(r.out.strip().lstrip("\ufeff") or "[]")
        for d in data if isinstance(data, list) else [data]:
            out[d["Path"].lower()] = {"status": d.get("Status", ""), "signer": d.get("Signer", "")}
    except Exception:
        pass
    return out


def is_ms_signed(sig: dict | None) -> bool:
    return bool(sig and sig.get("status") == "Valid" and "microsoft" in sig.get("signer", "").lower())


_MON = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
_SYSLOG_RX = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")
_ISO_RX = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})")


def parse_log_time(line: str, ref_mtime: float | None = None) -> float | None:
    """解析 传统 syslog (Mon DD HH:MM:SS, 无年份) 与 RFC3339 (Ubuntu 24.04 默认) 时间戳"""
    m = _ISO_RX.match(line)
    if m:
        try:
            return time.mktime(tuple(int(x) for x in m.groups()) + (0, 0, -1))
        except (OverflowError, ValueError):
            return None
    m = _SYSLOG_RX.match(line)
    if not m or m.group(1) not in _MON:
        return None
    ref = time.localtime(ref_mtime or time.time())
    year = ref.tm_year
    mon = _MON[m.group(1)]
    if mon > ref.tm_mon:  # 跨年日志: 12 月记录出现在 1 月的文件中
        year -= 1
    try:
        return time.mktime((year, mon, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), 0, 0, -1))
    except (OverflowError, ValueError):
        return None


def log_files(base: str) -> list[str]:
    """返回 base 及其轮转文件 (base.1 / base-20240101 / base.2.gz), 按时间从旧到新"""
    d, name = os.path.split(base)
    try:
        cands = [os.path.join(d, f) for f in os.listdir(d) if f == name or f.startswith(name + ".") or f.startswith(name + "-")]
    except OSError:
        return []
    return sorted((p for p in cands if os.path.isfile(p)), key=lambda p: os.path.getmtime(p))


def decode_line(b: bytes) -> str:
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return b.decode("gbk")
        except UnicodeDecodeError:
            return b.decode("latin-1", "replace")


def iter_lines(path: str, max_bytes: int = 0, prog=None, tail: bool = True):
    """流式逐行读取日志 (支持 .gz), 不一次性载入内存; prog 为 console.Progress(unit="B"), 按已读字节推进
    max_bytes>0 且 tail=True 时只读尾部 max_bytes (近期日志)"""
    try:
        raw = open(path, "rb")
    except OSError:
        return
    with raw:
        size = os.fstat(raw.fileno()).st_size
        start = 0
        if max_bytes and tail and size > max_bytes and not path.endswith(".gz"):
            start = size - max_bytes
            raw.seek(start)
        fh = gzip.GzipFile(fileobj=raw) if path.endswith(".gz") else raw
        base = prog.n if prog else 0
        first = start > 0
        n = 0
        try:
            for b in fh:
                if first:  # 从中间 seek 时丢弃残缺首行
                    first = False
                    continue
                n += 1
                if prog and n & 2047 == 0:
                    prog.set(base + raw.tell() - start)
                yield decode_line(b.rstrip(b"\r\n"))
        except (OSError, EOFError, gzip.BadGzipFile):
            pass
        if prog:
            prog.set(base + size - start)


def scan_size(path: str, max_bytes: int = 0) -> int:
    try:
        s = os.path.getsize(path)
    except OSError:
        return 0
    return min(s, max_bytes) if max_bytes and not path.endswith(".gz") else s


def short(text: str, n: int = 300) -> str:
    text = (text or "").replace("\x00", " ")
    return text if len(text) <= n else text[:n] + " …"
