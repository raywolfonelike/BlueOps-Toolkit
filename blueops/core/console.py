# -*- coding: utf-8 -*-
"""
blueops.core.console —— 终端输出层
功能: ANSI 彩色输出 (Windows 自动开启 VT 模式与 UTF-8 代码页)、进度条、高危实时高亮告警、
      交互输入、终端隐形水印注入
依赖: 标准库 (Windows 下使用 ctypes 调用 kernel32)
适配: Windows 10+/Server 2016+ 控制台、Linux 终端
"""
from __future__ import annotations

import os
import sys
import threading
import time

_lock = threading.Lock()
_color = True
_wm_tail = ""


class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BG_RED = "\033[41m"
    BG_YELLOW = "\033[43m"


def init(watermark_tail: str = ""):
    global _color, _wm_tail
    _wm_tail = watermark_tail
    if os.name == "nt":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            k32.SetConsoleOutputCP(65001)
            k32.SetConsoleCP(65001)
            handle = k32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if k32.GetConsoleMode(handle, ctypes.byref(mode)):
                k32.SetConsoleMode(handle, mode.value | 0x0004)
            else:
                _color = False
        except Exception:
            _color = False
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        _color = False


def paint(text: str, *styles: str) -> str:
    if not _color or not styles:
        return text
    return "".join(styles) + text + C.RESET


def out(text: str = "", *styles: str, mark: bool = False):
    with _lock:
        sys.stdout.write("\r" + paint(text, *styles) + (_wm_tail if mark else "") + "\n")
        sys.stdout.flush()


def info(msg: str):
    out(f"[*] {msg}", C.CYAN)


def ok(msg: str):
    out(f"[+] {msg}", C.GREEN)


def warn(msg: str):
    out(f"[!] {msg}", C.YELLOW)


def err(msg: str):
    out(f"[x] {msg}", C.RED)


def dim(msg: str):
    out(f"    {msg}", C.DIM)


def section(title: str):
    line = "═" * 64
    out("")
    out(line, C.BLUE)
    out(f"  {title}", C.BOLD, C.WHITE)
    out(line, C.BLUE)


def step(title: str):
    out(f"  ── {title}", C.MAGENTA, C.BOLD)


SEV_STYLE = {
    4: (C.BG_RED, C.WHITE, C.BOLD),
    3: (C.RED, C.BOLD),
    2: (C.YELLOW,),
    1: (C.CYAN,),
    0: (C.DIM,),
}


def alert(sev: int, label: str, title: str, module: str = ""):
    """高危风险实时高亮提示"""
    tag = f" {label} "
    prefix = paint(tag, *SEV_STYLE.get(sev, ()))
    with _lock:
        sys.stdout.write(f"\r    {prefix} {paint(title, C.BOLD) if sev >= 3 else title}"
                         f"{paint('  [' + module + ']', C.DIM) if module else ''}\n")
        sys.stdout.flush()


def _human(n: float, unit: str) -> str:
    if unit != "B":
        return f"{int(n)}"
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f}{u}" if u == "B" else f"{n:.1f}{u}"
        n /= 1024
    return f"{n:.1f}GB"


def _eta(sec: float) -> str:
    if sec <= 0 or sec > 86400:
        return "--:--"
    m, s = divmod(int(sec), 60)
    return f"{m // 60}:{m % 60:02d}:{s:02d}" if m >= 60 else f"{m:02d}:{s:02d}"


class Progress:
    """进度条: 百分比 / 已处理量 / 速率 / 剩余时间; unit="B" 时按字节显示 (日志扫描)"""

    def __init__(self, total: int, label: str = "", unit: str = ""):
        self.total = max(total, 1)
        self.label = label
        self.unit = unit
        self.n = 0
        self.t0 = time.time()
        self._last = 0.0
        self._tty = sys.stdout.isatty()
        self._decile = -1

    def set(self, n: int, label: str | None = None):
        self.update(n - self.n, label)

    def update(self, n: int = 1, label: str | None = None):
        self.n += n
        if label is not None:
            self.label = label
        now = time.time()
        if now - self._last < 0.1 and self.n < self.total:
            return
        self._last = now
        pct = min(self.n / self.total, 1.0)
        el = max(now - self.t0, 1e-6)
        rate = self.n / el
        eta = (self.total - self.n) / rate if rate > 0 else 0
        bar = "█" * int(pct * 24) + "░" * (24 - int(pct * 24))
        text = (f"    {bar} {pct * 100:5.1f}%  {_human(self.n, self.unit)}/{_human(self.total, self.unit)}"
                f"  {_human(rate, self.unit)}/s  剩余 {_eta(eta)}  {self.label[:40]}")
        with _lock:
            if self._tty:
                sys.stdout.write("\r" + paint(text, C.CYAN) + "\033[K" * _color + " " * (0 if _color else 6))
            else:  # 输出被重定向到文件/管道: 每 10% 输出一行, 不写 \r
                d = int(pct * 10)
                if d == self._decile:
                    return
                self._decile = d
                sys.stdout.write(text + "\n")
            sys.stdout.flush()

    def done(self):
        with _lock:
            if self._tty:
                sys.stdout.write("\r" + " " * 120 + "\r")
            sys.stdout.flush()


class Spinner:
    """阻塞型命令 (journalctl / wevtutil / Get-WinEvent) 无法得知进度时的旋转指示 + 计时"""
    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, label: str):
        self.label = label
        self._stop = threading.Event()
        self._th = threading.Thread(target=self._spin, daemon=True)

    def _spin(self):
        t0, i = time.time(), 0
        while not self._stop.wait(0.12):
            with _lock:
                sys.stdout.write("\r" + paint(f"    {self.FRAMES[i % 10]} {self.label}  已用时 {_eta(time.time() - t0)}", C.CYAN) + "   ")
                sys.stdout.flush()
            i += 1

    def __enter__(self):
        if sys.stdout.isatty():
            self._th.start()
        return self

    def __exit__(self, *a):
        self._stop.set()
        if self._th.is_alive():
            self._th.join(1)
            with _lock:
                sys.stdout.write("\r" + " " * 120 + "\r")
                sys.stdout.flush()


STDIN_CLOSED = False


def ask(prompt: str, default: str = "") -> str:
    global STDIN_CLOSED
    hint = f" [{default}]" if default else ""
    try:
        val = input(paint(f"  ➤ {prompt}{hint}: ", C.BOLD, C.WHITE)).strip()
    except EOFError:
        STDIN_CLOSED = True  # 管道/重定向输入耗尽, 菜单据此退出, 避免死循环
        return default
    return val or default


def confirm(prompt: str, default: bool = True) -> bool:
    val = ask(prompt + (" (Y/n)" if default else " (y/N)")).lower()
    if not val:
        return default
    return val in ("y", "yes", "是")


def pause():
    try:
        input(paint("\n  按回车键返回菜单...", C.DIM))
    except EOFError:
        pass


def clear():
    os.system("cls" if os.name == "nt" else "clear")
