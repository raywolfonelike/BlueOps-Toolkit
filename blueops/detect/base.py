# -*- coding: utf-8 -*-
"""
blueops.detect.base —— 检测模块基类与执行上下文
功能: Context (会话结果仓/配置/输出目录), DetectModule 抽象基类 (统一 add/step/计时/异常隔离),
      新增检测模块只需继承 DetectModule 并在 detect/__init__.py 注册
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import os
import time
import traceback
from dataclasses import dataclass

from ..config import Settings
from ..core import console
from ..core.findings import Finding, Store
from ..core.platform_info import IS_WIN


@dataclass
class Context:
    store: Store
    settings: Settings
    out_dir: str

    @property
    def is_win(self) -> bool:
        return IS_WIN

    def path(self, *parts: str) -> str:
        p = os.path.join(self.out_dir, *parts)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        return p


class DetectModule:
    key = "base"
    name = "基类"
    desc = ""

    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.s = ctx.settings

    def add(self, category: str, title: str, severity: int, detail: str = "", evidence: str = "",
            suggestion: str = "", event_time: str = "", tags=None) -> Finding:
        return self.ctx.store.add(Finding(self.name, category, title, severity, detail,
                                          str(evidence)[:4000], suggestion, event_time, tags or []))

    def step(self, title: str):
        console.step(title)

    def run(self):  # pragma: no cover
        raise NotImplementedError

    def execute(self) -> dict:
        console.section(f"{self.name}  ·  {self.desc}")
        before = len(self.ctx.store.findings)
        t0 = time.time()
        status = "完成"
        try:
            self.run()
        except KeyboardInterrupt:
            status = "用户中断"
            console.warn("已中断当前模块")
        except Exception as e:
            status = f"异常: {e}"
            console.err(f"模块执行异常: {e}")
            with open(self.ctx.path("errors.log"), "a", encoding="utf-8") as fh:
                fh.write(f"[{self.key}] {traceback.format_exc()}\n")
        meta = {"name": self.name, "status": status, "duration": round(time.time() - t0, 1),
                "count": len(self.ctx.store.findings) - before}
        self.ctx.store.modules[self.key] = meta
        console.ok(f"{self.name} 完成，新增 {meta['count']} 项，耗时 {meta['duration']}s")
        return meta
