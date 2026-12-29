# -*- coding: utf-8 -*-
"""
blueops.core.resources —— 内嵌资源加载器
功能: 1) 编译态: 从 blueops/_embedded.py (由 build/gen_embedded.py 生成, 编译进二进制) 内存解密加载
         检测规则 / HTML 模板 / 敏感字符串 / 内置工具
      2) 开发态: 直接读取项目 resources/ 目录
      3) 内置工具按需释放到随机临时目录, 进程退出 (含异常) 自动清理, 不残留
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import atexit
import base64
import json
import os
import shutil
import stat
import tempfile
import time
import zlib

from . import crypto

try:  # 构建产物, 开发态不存在
    from blueops import _embedded as _E  # type: ignore
except Exception:  # pragma: no cover
    _E = None

_DEV_SECRET = b"BlueOps-DEV-only-secret-change-at-build"
_DEV_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "resources"))
_cache: dict[str, bytes] = {}


def is_embedded() -> bool:
    return _E is not None


def build_secret() -> bytes:
    if _E is None:
        return _DEV_SECRET
    a = bytes.fromhex(_E.K1)
    b = bytes.fromhex(_E.K2)
    return bytes(x ^ y for x, y in zip(a, b))


def build_id() -> str:
    return getattr(_E, "BUILD_ID", "DEV-BUILD") if _E else "DEV-BUILD"


def build_owner() -> str:
    return getattr(_E, "OWNER", "dev") if _E else "dev"


def list_resources(prefix: str = "") -> list[str]:
    if _E is not None:
        return sorted(k for k in _E.BLOBS if k.startswith(prefix))
    out = []
    for root, _, files in os.walk(_DEV_ROOT):
        for f in files:
            rel = os.path.relpath(os.path.join(root, f), _DEV_ROOT).replace("\\", "/")
            if rel.startswith(prefix) and not f.startswith(".") and f != "README.md":
                out.append(rel)
    return sorted(out)


def get_bytes(name: str) -> bytes:
    name = name.replace("\\", "/")
    if name in _cache:
        return _cache[name]
    if _E is not None:
        blob = _E.BLOBS.get(name)
        if blob is None:
            raise FileNotFoundError(name)
        data = zlib.decompress(crypto.decrypt(base64.b85decode(blob), build_secret()))
    else:
        with open(os.path.join(_DEV_ROOT, name), "rb") as fh:
            data = fh.read()
    if len(data) < 2 * 1024 * 1024:
        _cache[name] = data
    return data


def get_text(name: str) -> str:
    return get_bytes(name).decode("utf-8")


def get_json(name: str):
    return json.loads(get_text(name))


_STRINGS: dict | None = None


def S(key: str, default: str = "") -> str:
    """敏感字符串表 (提示词/接口地址等), 编译态加密存放, 运行时按需解密"""
    global _STRINGS
    if _STRINGS is None:
        try:
            _STRINGS = get_json("strings.json")
        except Exception:
            _STRINGS = {}
    val = _STRINGS
    for part in key.split("."):
        if not isinstance(val, dict) or part not in val:
            return default
        val = val[part]
    return val if isinstance(val, str) else json.dumps(val, ensure_ascii=False)


class _TempRelease:
    """内置工具临时释放区"""

    def __init__(self):
        self._dir: str | None = None
        atexit.register(self.cleanup)

    @property
    def root(self) -> str:
        if self._dir is None:
            self._dir = tempfile.mkdtemp(prefix=".bo_")
        return self._dir

    def release(self, name: str) -> str:
        data = get_bytes(name)
        path = os.path.join(self.root, os.path.basename(name))
        with open(path, "wb") as fh:
            fh.write(data)
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IRUSR)
        return path

    def cleanup(self):
        if not self._dir:
            return
        for _ in range(5):
            try:
                shutil.rmtree(self._dir)
                break
            except FileNotFoundError:
                break
            except Exception:
                time.sleep(0.6)  # Windows 下进程刚退出时文件句柄可能未释放
        self._dir = None


temp_release = _TempRelease()
