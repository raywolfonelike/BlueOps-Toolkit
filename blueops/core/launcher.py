# -*- coding: utf-8 -*-
"""
blueops.core.launcher —— 独立控制台窗口启动器
功能: Windows 双击 exe 时, 程序在自己的控制台窗口中运行:
      设置窗口标题 / UTF-8 代码页 / 窗口缓冲区; 若窗口是本程序独占 (双击或 UAC 提权后新开), 退出前暂停, 防止窗口闪退看不到结果
      Linux 下为空操作
依赖: 标准库 (Windows: ctypes kernel32)
适配: Windows 10/11/Server 2016-2022; Linux 无操作
"""
from __future__ import annotations

import os
import sys

_OWNED = False


def _k32():
    import ctypes
    return ctypes.windll.kernel32


def owns_console() -> bool:
    """控制台中只有本进程 (含 Nuitka onefile 引导进程) 时, 说明窗口是为本程序新开的"""
    if os.name != "nt":
        return False
    try:
        import ctypes
        buf = (ctypes.c_uint * 8)()
        return _k32().GetConsoleProcessList(buf, 8) <= 2
    except Exception:
        return False


def setup_console_window(title: str = "BlueOps-Toolkit 蓝队应急工具箱"):
    global _OWNED
    if os.name != "nt":
        return
    try:
        k = _k32()
        if not k.GetConsoleWindow():
            k.AllocConsole()  # 被以无控制台方式启动时, 主动创建窗口
            sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace")
            sys.stderr = sys.stdout
            sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")
        k.SetConsoleTitleW(title)
        k.SetConsoleOutputCP(65001)
        k.SetConsoleCP(65001)
        _OWNED = owns_console()
        if _OWNED:
            os.system("mode con cols=160 lines=45 >nul 2>&1")
            os.system("powershell -NoProfile -Command \"$h=(Get-Host).UI.RawUI;$b=$h.BufferSize;$b.Height=9999;$h.BufferSize=$b\" >nul 2>&1")
    except Exception:
        pass


def pause_if_owned_console():
    if not _OWNED:
        return
    try:
        input("\n  按 Enter 键关闭窗口 ...")
    except (EOFError, KeyboardInterrupt):
        pass
