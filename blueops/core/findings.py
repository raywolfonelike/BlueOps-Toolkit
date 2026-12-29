# -*- coding: utf-8 -*-
"""
blueops.core.findings —— 检测结果数据模型与会话存储
功能: Severity 风险分级、Finding 结构、Store 会话结果仓 (检测项/基线/工具结果/AI结论/日志清单),
      新增高危项时实时高亮输出, 会话可落盘为 session.json 供 AI 模块与报告复用
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import asdict, dataclass, field

from . import console


class Severity:
    INFO, LOW, MEDIUM, HIGH, CRITICAL = 0, 1, 2, 3, 4
    LABEL = {4: "严重", 3: "高危", 2: "中危", 1: "低危", 0: "信息"}
    KEY = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}

    @classmethod
    def parse(cls, v) -> int:
        if isinstance(v, int):
            return max(0, min(4, v))
        s = str(v).strip().lower()
        table = {"critical": 4, "严重": 4, "high": 3, "高": 3, "高危": 3, "medium": 2, "中": 2, "中危": 2,
                 "low": 1, "低": 1, "低危": 1, "info": 0, "信息": 0}
        return table.get(s, 2)


@dataclass
class Finding:
    module: str
    category: str
    title: str
    severity: int
    detail: str = ""
    evidence: str = ""
    suggestion: str = ""
    event_time: str = ""
    tags: list = field(default_factory=list)

    @property
    def label(self) -> str:
        return Severity.LABEL[self.severity]


class Store:
    def __init__(self):
        self.session_id = uuid.uuid4().hex[:12]
        self.started = time.strftime("%Y-%m-%d %H:%M:%S")
        self.sysinfo: dict = {}
        self.findings: list[Finding] = []
        self.modules: dict[str, dict] = {}
        self.baseline: list[dict] = []
        self.tools: list[dict] = []
        self.ai: dict = {"single": [], "batch": None}
        self.logs_manifest: dict = {}
        self.extra: dict = {}
        self.quiet = False

    def add(self, f: Finding) -> Finding:
        key = (f.module, f.category, f.title, f.evidence[:200])
        if any((x.module, x.category, x.title, x.evidence[:200]) == key for x in self.findings[-300:]):
            return f
        self.findings.append(f)
        if not self.quiet and f.severity >= Severity.MEDIUM:
            console.alert(f.severity, f.label, f.title, f.module)
        return f

    def stats(self) -> dict:
        s = {k: 0 for k in Severity.KEY.values()}
        for f in self.findings:
            s[Severity.KEY[f.severity]] += 1
        for t in self.tools:
            for tf in t.get("findings", []):
                s[Severity.KEY[Severity.parse(tf.get("severity", 1))]] += 1
        return s

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id, "started": self.started, "sysinfo": self.sysinfo,
            "findings": [asdict(f) for f in self.findings], "modules": self.modules,
            "baseline": self.baseline, "tools": self.tools, "ai": self.ai,
            "logs_manifest": self.logs_manifest, "extra": self.extra,
        }

    def save(self, path: str):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, ensure_ascii=False, indent=1, default=str)

    @classmethod
    def load(cls, path: str) -> "Store":
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        st = cls()
        st.session_id = d.get("session_id", st.session_id)
        st.started = d.get("started", st.started)
        st.sysinfo = d.get("sysinfo", {})
        st.findings = [Finding(**f) for f in d.get("findings", [])]
        st.modules = d.get("modules", {})
        st.baseline = d.get("baseline", [])
        st.tools = d.get("tools", [])
        st.ai = d.get("ai", {"single": [], "batch": None})
        st.logs_manifest = d.get("logs_manifest", {})
        st.extra = d.get("extra", {})
        return st
