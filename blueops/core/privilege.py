# -*- coding: utf-8 -*-
"""
blueops.core.privilege —— 强制权限校验
功能: 启动第一时间校验运行权限; Windows 必须管理员 (含 UAC 提权后令牌), Linux 必须 root (euid=0)
      权限不足输出醒目提示并以退出码 2 终止, 不执行任何检测功能
依赖: 标准库 (Windows: ctypes shell32)
适配: Windows / Linux
"""
from __future__ import annotations

import os
import sys

from . import console
from .console import C


def is_admin() -> bool:
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _self_command(args: list[str]) -> tuple[str, str]:
    """返回 (可执行文件, 参数串): 编译后的 exe 直接重启自身; 源码运行时重启 python main.py"""
    import subprocess
    exe0 = os.path.abspath(sys.argv[0])
    if exe0.lower().endswith(".exe"):
        return exe0, subprocess.list2cmdline(args + ["--no-elevate"])
    return sys.executable, subprocess.list2cmdline([exe0] + args + ["--no-elevate"])


def relaunch_elevated_if_needed(args: list[str]):
    """Windows 非管理员: 弹出 UAC, 同意后在新的管理员控制台窗口重新运行自身, 当前进程退出;
       拒绝 UAC 则返回, 由 enforce() 输出权限不足并终止。Linux 不做自动提权 (需显式 sudo)"""
    if os.name != "nt" or is_admin():
        return
    try:
        import ctypes
        exe, params = _self_command(args)
        console.out("  当前非管理员, 正在请求 UAC 提权并在新窗口中启动 ...", C.YELLOW, C.BOLD)
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, os.getcwd(), 1)
        if rc > 32:
            sys.exit(0)
        console.out("  UAC 提权被拒绝或失败", C.RED, C.BOLD)
    except Exception as e:
        console.out(f"  UAC 提权失败: {e}", C.RED)


def enforce():
    if is_admin():
        return
    if os.name == "nt":
        need = "管理员 (Administrator)"
        how = "右键 BlueOps-Toolkit.exe → 以管理员身份运行；或在管理员 PowerShell/CMD 中执行"
    else:
        need = "root"
        how = "sudo ./BlueOps-Toolkit  或  su - root 后执行"
    box = [
        "",
        "  ╔══════════════════════════════════════════════════════════════╗",
        "  ║                  权 限 不 足  ·  拒 绝 运 行                 ║",
        "  ╚══════════════════════════════════════════════════════════════╝",
        f"   当前权限不是 {need}，检测结果将严重不完整（安全日志、进程、",
        "   注册表/系统服务、其他用户文件均无法读取），程序已终止。",
        f"   处理方式: {how}",
        "",
    ]
    for i, line in enumerate(box):
        console.out(line, *((C.BG_RED, C.WHITE, C.BOLD) if 1 <= i <= 3 else (C.RED, C.BOLD)))
    sys.exit(2)
