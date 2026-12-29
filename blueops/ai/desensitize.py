# -*- coding: utf-8 -*-
"""
blueops.ai.desensitize —— 发送前数据脱敏 (可逆映射, 仅保存在本地内存/会话中)
功能: IP/邮箱/手机号/身份证/本机主机名/本地账号/域名 → 一致性占位符 (IP_1、USER_2...), 同一值始终映射为同一占位符,
      AI 仍可进行关联分析; 口令/Token/AK/JWT/私钥/连接串 → 不可逆打码; 收到结果后用映射表还原, 报告中呈现真实值
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import re
import socket

_IP = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
_IDCARD = re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|cn|net|org|gov|edu|io|local|lan|corp|internal|intra)\b", re.I)
_SECRETS = [
    re.compile(r"(?i)((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth)\s*[=:]\s*)(\"?)[^\s\"&,;]{3,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\b(?:AKIA|ASIA|LTAI|AKID)[A-Za-z0-9]{12,}\b"),
    re.compile(r"\b(?:sk|ak|pk)-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"(?i)(mysql|postgres(?:ql)?|mongodb|redis|jdbc:[a-z]+)://[^:\s/]+:[^@\s]+@"),
    re.compile(r"(?i)(Authorization:\s*(?:Bearer|Basic)\s+)\S+"),
]
_KEEP_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255"}


class Desensitizer:
    def __init__(self, extra_users: list[str] | None = None):
        self.fwd: dict[str, str] = {}
        self.rev: dict[str, str] = {}
        self.counters: dict[str, int] = {}
        host = socket.gethostname()
        self.literals: list[tuple[str, str]] = []
        if host:
            self.literals.append((host, "HOST"))
        for u in extra_users or []:
            if u and len(u) >= 3 and u.lower() not in ("root", "administrator", "admin", "system", "guest", "nobody", "www-data"):
                self.literals.append((u, "USER"))
        self.literals.sort(key=lambda x: -len(x[0]))

    def _token(self, kind: str, value: str) -> str:
        if value in self.fwd:
            return self.fwd[value]
        self.counters[kind] = self.counters.get(kind, 0) + 1
        tok = f"{kind}_{self.counters[kind]}"
        self.fwd[value] = tok
        self.rev[tok] = value
        return tok

    def mask(self, text: str) -> str:
        for rx in _SECRETS:
            text = rx.sub(lambda m: (m.group(1) if m.lastindex and m.group(1) and not m.group(0).startswith("-----") else "") + "***REDACTED***", text)
        for lit, kind in self.literals:
            if lit in text:
                text = re.sub(rf"(?<![\w-]){re.escape(lit)}(?![\w-])", lambda m: self._token(kind, m.group(0)), text)
        text = _EMAIL.sub(lambda m: self._token("EMAIL", m.group(0)), text)
        text = _IDCARD.sub("***IDCARD***", text)
        text = _PHONE.sub(lambda m: self._token("PHONE", m.group(0)), text)
        text = _IP.sub(lambda m: m.group(0) if m.group(0) in _KEEP_IPS else self._token("IP", m.group(0)), text)
        text = _DOMAIN.sub(lambda m: self._token("DOMAIN", m.group(0)), text)
        return text

    def restore(self, obj):
        if isinstance(obj, str):
            if not self.rev:
                return obj
            return re.sub(r"\b(?:IP|HOST|USER|EMAIL|PHONE|DOMAIN)_\d+\b", lambda m: self.rev.get(m.group(0), m.group(0)), obj)
        if isinstance(obj, list):
            return [self.restore(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.restore(v) for k, v in obj.items()}
        return obj


class Passthrough(Desensitizer):
    def __init__(self):
        super().__init__([])
        self.literals = []

    def mask(self, text: str) -> str:
        return text
