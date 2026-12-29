# -*- coding: utf-8 -*-
"""
blueops.ai.config —— AI 接入配置 (加密存储)
功能: 保存 协议类型/base_url/api_key/model/温度/脱敏开关 等, 使用 构建密钥 + 当前主机名 派生密钥加密落盘
      (配置文件被拷走到其他主机无法解密; 工具本身不做机器绑定, 任何主机均可重新配置)
      存储位置: Windows %APPDATA%\\BlueOps\\ai.dat / Linux ~/.config/blueops/ai.dat
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import json
import os
import socket
from dataclasses import asdict, dataclass

from ..config import user_conf_dir
from ..core import crypto, resources


@dataclass
class AIConfig:
    provider: str = "openai"
    protocol: str = "openai"          # openai | anthropic | dashscope | zhipu
    base_url: str = "https://api.openai.com/v1"
    api_key: str = ""
    model: str = "gpt-4o"
    temperature: float = 0.2
    max_tokens: int = 8192
    timeout: int = 180
    desensitize: bool = True
    verify_ssl: bool = True
    chunk_chars: int = 24000
    max_chunks: int = 40

    @staticmethod
    def _path() -> str:
        return os.path.join(user_conf_dir(), "ai.dat")

    @staticmethod
    def _secret() -> bytes:
        return resources.build_secret() + b"|ai|" + socket.gethostname().encode()

    @classmethod
    def load(cls) -> "AIConfig":
        c = cls()
        try:
            with open(cls._path(), "rb") as fh:
                data = json.loads(crypto.decrypt(fh.read(), cls._secret()))
            for k, v in data.items():
                if hasattr(c, k):
                    setattr(c, k, v)
        except FileNotFoundError:
            pass
        except Exception:
            pass  # 密钥不匹配 / 文件损坏: 回落为默认配置
        return c

    def save(self):
        blob = crypto.encrypt(json.dumps(asdict(self), ensure_ascii=False).encode(), self._secret())
        p = self._path()
        with open(p, "wb") as fh:
            fh.write(blob)
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass

    @property
    def ready(self) -> bool:
        return bool(self.base_url and self.api_key and self.model)

    def masked_key(self) -> str:
        k = self.api_key
        return (k[:4] + "*" * 8 + k[-4:]) if len(k) > 10 else ("*" * len(k) if k else "(未设置)")
