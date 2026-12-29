# -*- coding: utf-8 -*-
"""
blueops.core.runner —— 静默命令执行
功能: 统一子进程执行 (超时/无窗口/编码自适应 UTF-8→GBK→latin-1)、PowerShell 脚本执行
      (-EncodedCommand 规避转义, 强制 UTF-8 输出)、PowerShell JSON 结果解析
依赖: 标准库
适配: Windows (cmd/PowerShell 5.1) / Linux (bash/sh)
"""
from __future__ import annotations

import base64
import json
import locale
import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass

IS_WIN = os.name == "nt"
_NO_WINDOW = 0x08000000 if IS_WIN else 0
_NEW_GROUP = 0x00000200 if IS_WIN else 0  # CREATE_NEW_PROCESS_GROUP


@dataclass
class Result:
    rc: int
    out: str
    err: str
    timeout: bool = False
    interrupted: bool = False

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.timeout


def decode(data: bytes) -> str:
    if not data:
        return ""
    for enc in ("utf-8", locale.getpreferredencoding(False) or "utf-8", "gbk"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("latin-1", "replace")


class Interrupted(KeyboardInterrupt):
    """Ctrl+C 中断子进程; 携带已采集到的部分输出, 未捕获时行为与 KeyboardInterrupt 一致"""

    def __init__(self, result: "Result"):
        super().__init__()
        self.result = result


def _kill_tree(p: subprocess.Popen):
    # 仅 kill 直接子进程时, .sh/.bat 启动器派生的孙进程仍持有管道, 会导致输出丢失或继续卡住
    try:
        if IS_WIN:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, creationflags=_NO_WINDOW, timeout=15)
        else:
            os.killpg(p.pid, signal.SIGKILL)
    except Exception:
        pass
    try:
        p.kill()
    except OSError:
        pass


def _reap(p: subprocess.Popen, rc: int, **flags) -> Result:
    _kill_tree(p)
    try:
        out, err = p.communicate(timeout=5)
    except Exception:
        out, err = b"", b""
    return Result(rc, decode(out or b""), decode(err or b""), **flags)


def run(cmd, timeout: int = 60, input_data: bytes | None = None, cwd: str | None = None,
        env: dict | None = None, shell: bool = False) -> Result:
    env_full = None
    if env or not IS_WIN:
        env_full = dict(os.environ)
        if not IS_WIN:
            # 统一英文输出便于解析; CentOS 7 无 C.UTF-8, 故使用 C
            env_full["LC_ALL"] = "C"
            env_full["LANG"] = "C"
        env_full.update(env or {})
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd, env=env_full,
                             shell=shell, creationflags=_NO_WINDOW | _NEW_GROUP, start_new_session=not IS_WIN)
    except FileNotFoundError as e:
        return Result(127, "", str(e))
    except Exception as e:
        return Result(-2, "", f"{type(e).__name__}: {e}")
    deadline = time.monotonic() + timeout
    pending = input_data
    # 以短间隔轮询 communicate: Windows 上无超时的锁等待无法被 Ctrl+C 打断
    while True:
        try:
            out, err = p.communicate(input=pending, timeout=0.5)
            return Result(p.returncode, decode(out), decode(err))
        except subprocess.TimeoutExpired:
            pending = None
            if time.monotonic() >= deadline:
                return _reap(p, -1, timeout=True)
        except KeyboardInterrupt:
            raise Interrupted(_reap(p, -3, interrupted=True)) from None


def which(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    if not IS_WIN:
        for d in ("/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/local/bin"):
            p = os.path.join(d, name)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
    return None


def run_ps(script: str, timeout: int = 120) -> Result:
    prelude = ("$ProgressPreference='SilentlyContinue';$ErrorActionPreference='SilentlyContinue';"
               "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;")
    encoded = base64.b64encode((prelude + script).encode("utf-16-le")).decode()
    return run(["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-EncodedCommand", encoded], timeout=timeout)


def ps_json(script: str, timeout: int = 180) -> list:
    r = run_ps(f"$__r = & {{ {script} }}; if($__r){{ $__r | ConvertTo-Json -Depth 4 -Compress }}", timeout)
    text = r.out.strip().lstrip("\ufeff")
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("[") if text.find("[") != -1 else text.find("{")
        try:
            data = json.loads(text[start:])
        except Exception:
            return []
    if isinstance(data, dict):
        return [data]
    return data if isinstance(data, list) else []
