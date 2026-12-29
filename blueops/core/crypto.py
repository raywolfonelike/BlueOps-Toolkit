# -*- coding: utf-8 -*-
"""
blueops.core.crypto —— 纯标准库认证加密
功能: PBKDF2-SHA256 派生密钥 + SHA256-CTR 流加密 + HMAC-SHA256 认证 (Encrypt-then-MAC)
      用于: 内嵌资源加密、AI 配置加密存储、报告水印载荷加密
依赖: hashlib / hmac / os (标准库)
适配: Windows / Linux
"""
from __future__ import annotations

import hashlib
import hmac
import os
from functools import lru_cache

MAGIC = b"BO1"
SALT_LEN = 16
NONCE_LEN = 16
TAG_LEN = 32
KDF_ROUNDS = 60_000


class CryptoError(Exception):
    pass


@lru_cache(maxsize=32)
def derive_key(secret: bytes, salt: bytes) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac("sha256", secret, salt, KDF_ROUNDS, dklen=64)
    return material[:32], material[32:]


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    base = hashlib.sha256(enc_key + nonce)
    blocks = []
    for counter in range((length + 31) // 32):
        h = base.copy()
        h.update(counter.to_bytes(8, "big"))
        blocks.append(h.digest())
    return b"".join(blocks)[:length]


def _xor(data: bytes, stream: bytes) -> bytes:
    if not data:
        return b""
    n = len(data)
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")).to_bytes(n, "big")


def encrypt(data: bytes, secret: bytes, salt: bytes | None = None) -> bytes:
    salt = salt or os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    enc_key, mac_key = derive_key(secret, salt)
    ct = _xor(data, _keystream(enc_key, nonce, len(data)))
    tag = hmac.new(mac_key, MAGIC + salt + nonce + ct, hashlib.sha256).digest()
    return MAGIC + salt + nonce + ct + tag


def decrypt(blob: bytes, secret: bytes) -> bytes:
    if len(blob) < len(MAGIC) + SALT_LEN + NONCE_LEN + TAG_LEN or not blob.startswith(MAGIC):
        raise CryptoError("密文格式无效")
    p = len(MAGIC)
    salt = blob[p:p + SALT_LEN]
    nonce = blob[p + SALT_LEN:p + SALT_LEN + NONCE_LEN]
    ct = blob[p + SALT_LEN + NONCE_LEN:-TAG_LEN]
    tag = blob[-TAG_LEN:]
    enc_key, mac_key = derive_key(secret, salt)
    expect = hmac.new(mac_key, blob[:-TAG_LEN], hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise CryptoError("密文校验失败 (密钥错误或数据被篡改)")
    return _xor(ct, _keystream(enc_key, nonce, len(ct)))
