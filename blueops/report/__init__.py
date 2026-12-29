# -*- coding: utf-8 -*-
"""
blueops.report —— 报告输出
功能: HTML 应急排查报告 + 会话 JSON 快照
依赖: 标准库
适配: Windows / Linux
"""
from .html import ReportBuilder, generate

__all__ = ["ReportBuilder", "generate"]
