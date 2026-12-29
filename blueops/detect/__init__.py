# -*- coding: utf-8 -*-
"""
blueops.detect —— 本地安全检测引擎 模块注册表
功能: 统一注册 6 个检测子模块, 菜单与一键全量检测按此顺序执行; 新增模块继承 DetectModule 后追加到 MODULES 即可
依赖: 标准库
适配: Windows / Linux
"""
from .attack import AttackTraceModule
from .baseline import BaselineModule
from .chain import ChainModule
from .logs import LogCollectModule
from .malware import MalwareModule
from .persistence import PersistenceModule
from .webshell import WebshellModule
from .base import Context, DetectModule

MODULES: list[type[DetectModule]] = [
    AttackTraceModule,
    PersistenceModule,
    MalwareModule,
    WebshellModule,
    BaselineModule,
    LogCollectModule,
    ChainModule,  # 依赖日志采集结果, 必须排在 LogCollectModule 之后
]

__all__ = ["MODULES", "Context", "DetectModule"]
