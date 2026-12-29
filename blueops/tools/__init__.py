# -*- coding: utf-8 -*-
"""
blueops.tools —— 第三方工具调度中心
包含: registry (工具声明) / parsers (输出解析) / dispatcher (发现/执行/菜单)
依赖: 标准库
适配: Windows / Linux
"""
from .dispatcher import discover, menu, run_all_cli, run_tool

__all__ = ["discover", "menu", "run_all_cli", "run_tool"]
