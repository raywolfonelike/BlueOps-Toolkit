# -*- coding: utf-8 -*-
"""
blueops.core.watermark —— 隐形身份水印
功能: 将 构建ID/操作者/主机/时间/会话ID 编码为不可见水印, 用于报告与终端输出外泄溯源
      - 终端: 行尾 空格/制表符 二进制编码 (任何终端都不可见, 复制粘贴可保留)
      - HTML: 零宽字符编码 + 加密注释载荷 + 透明 data 属性 (三重冗余)
      - 解码: python main.py --decode-watermark <文件>
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import base64
import getpass
import re
import socket
import time

from . import crypto, resources

ZW0, ZW1, ZW_MARK = "\u200b", "\u200c", "\u2060"
_identity_cache: str | None = None


def identity(session_id: str = "") -> str:
    global _identity_cache
    if _identity_cache is None:
        try:
            user = getpass.getuser()
        except Exception:
            user = "unknown"
        _identity_cache = "|".join([
            "BO", resources.build_id(), resources.build_owner(),
            f"{user}@{socket.gethostname()}", time.strftime("%Y%m%d%H%M%S"), session_id or "-",
        ])
    return _identity_cache


def _bits(text: str) -> str:
    return "".join(f"{b:08b}" for b in text.encode("utf-8"))


def _from_bits(bits: str) -> str:
    data = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - len(bits) % 8, 8))
    return data.decode("utf-8", "replace")


def zero_width(text: str) -> str:
    return ZW_MARK + "".join(ZW1 if c == "1" else ZW0 for c in _bits(text)) + ZW_MARK


def trailing_ws(text: str) -> str:
    """终端水印: 短载荷 (构建ID + 会话) 以行尾空白编码"""
    return "\t\t " + "".join("\t" if c == "1" else " " for c in _bits(text)) + " \t\t"


def encrypted_payload(text: str) -> str:
    return base64.b64encode(crypto.encrypt(text.encode(), resources.build_secret())).decode()


def html_marks(text: str) -> dict:
    return {
        "zw": zero_width(text),
        "comment": f"<!-- bo:{encrypted_payload(text)} -->",
        "attr": encrypted_payload(text)[:64],
    }


def decode_all(content: str) -> list[str]:
    found: list[str] = []
    for m in re.finditer(ZW_MARK + "([" + ZW0 + ZW1 + "]+)" + ZW_MARK, content):
        found.append("[零宽] " + _from_bits("".join("1" if c == ZW1 else "0" for c in m.group(1))))
    for m in re.finditer(r"<!-- bo:([A-Za-z0-9+/=]+) -->", content):
        try:
            found.append("[加密注释] " + crypto.decrypt(base64.b64decode(m.group(1)), resources.build_secret()).decode())
        except Exception:
            found.append("[加密注释] <非本构建密钥, 无法解密>")
    for m in re.finditer(r"\t\t ([ \t]{16,}) \t\t", content):
        try:
            found.append("[终端行尾] " + _from_bits("".join("1" if c == "\t" else "0" for c in m.group(1))))
        except Exception:
            pass
    return list(dict.fromkeys(found))
