# -*- coding: utf-8 -*-
"""
blueops.ai —— AI 智能溯源分析 菜单入口
功能: AI 配置 (协议/厂商预设/base_url/api_key/model/脱敏/SSL/分块) + 连通性测试 + 单条分析 + 批量溯源
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import getpass

from ..core import console, resources
from . import chat
from .analyzer import Analyzer, print_batch, print_single
from .client import AIError, LLMClient
from .config import AIConfig

PROTOCOLS = ["openai", "anthropic", "dashscope", "zhipu"]


def configure():
    cfg = AIConfig.load()
    providers = resources.get_json("strings.json")["providers"]
    while True:
        console.section("AI 配置")
        rows = [("厂商预设", cfg.provider), ("协议类型", cfg.protocol), ("base_url", cfg.base_url), ("api_key", cfg.masked_key()),
                ("model_name", cfg.model), ("脱敏模式", "开启" if cfg.desensitize else "关闭"), ("SSL 校验", "开启" if cfg.verify_ssl else "关闭(内网自签)"),
                ("分块大小/上限", f"{cfg.chunk_chars} 字符 / {cfg.max_chunks} 块"), ("温度/超时", f"{cfg.temperature} / {cfg.timeout}s")]
        for i, (k, v) in enumerate(rows, 1):
            console.out(f"   {i}. {k:<14} {v}")
        console.out("\n   T. 测试连接   S. 保存并返回   0. 放弃修改返回")
        ch = console.ask("选择").lower()
        if ch == "1":
            keys = list(providers)
            for i, k in enumerate(keys, 1):
                console.out(f"     {i}. {providers[k]['label']}")
            n = console.ask("选择预设")
            if n.isdigit() and 1 <= int(n) <= len(keys):
                pv = providers[keys[int(n) - 1]]
                cfg.provider, cfg.protocol, cfg.base_url, cfg.model = keys[int(n) - 1], pv["protocol"], pv["base_url"], pv["model"]
        elif ch == "2":
            n = console.ask("协议 1.openai 2.anthropic 3.dashscope 4.zhipu")
            if n in ("1", "2", "3", "4"):
                cfg.protocol = PROTOCOLS[int(n) - 1]
        elif ch == "3":
            cfg.base_url = console.ask("base_url", cfg.base_url)
        elif ch == "4":
            k = getpass.getpass("  ➤ api_key (输入不回显): ").strip()
            if k:
                cfg.api_key = k
        elif ch == "5":
            cfg.model = console.ask("model_name", cfg.model)
        elif ch == "6":
            cfg.desensitize = not cfg.desensitize
        elif ch == "7":
            cfg.verify_ssl = not cfg.verify_ssl
        elif ch == "8":
            a = console.ask("每块字符数", str(cfg.chunk_chars))
            b = console.ask("最大块数", str(cfg.max_chunks))
            cfg.chunk_chars = int(a) if a.isdigit() else cfg.chunk_chars
            cfg.max_chunks = int(b) if b.isdigit() else cfg.max_chunks
        elif ch == "9":
            t = console.ask("温度", str(cfg.temperature))
            o = console.ask("超时秒", str(cfg.timeout))
            try:
                cfg.temperature = float(t)
            except ValueError:
                pass
            cfg.timeout = int(o) if o.isdigit() else cfg.timeout
        elif ch == "t":
            try:
                console.ok("模型回复: " + LLMClient(cfg).test().strip()[:80])
            except AIError as e:
                console.err(f"连接失败: {e}")
        elif ch == "s":
            cfg.save()
            console.ok("配置已加密保存")
            return
        elif ch in ("0", "q"):
            return


def _read_multiline() -> str:
    console.dim("粘贴日志/告警内容, 单独一行输入 END 结束:")
    lines = []
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if ln.strip() == "END":
            break
        lines.append(ln)
    return "\n".join(lines).strip()


def menu(ctx):
    while True:
        cfg = AIConfig.load()
        console.section("AI 智能溯源分析")
        console.dim(f"当前: {cfg.protocol} / {cfg.model} @ {cfg.base_url}  脱敏 {'开' if cfg.desensitize else '关'}" if cfg.ready else "尚未配置 AI")
        console.out("   1. 单条快速分析\n   2. 批量溯源分析 (采集日志 + 工具输出)\n   3. 批量溯源分析 (导入外部日志文件/目录)\n"
                    "   4. AI 对话 (追问溯源结论 / 自由提问, 新建/删除/历史对话管理)\n   5. AI 配置\n   0. 返回")
        ch = console.ask("选择")
        if console.STDIN_CLOSED:
            return
        try:
            if ch == "1":
                text = _read_multiline()
                if text:
                    print_single(Analyzer(ctx, cfg).single(text))
            elif ch in ("2", "3"):
                extra = []
                if ch == "3":
                    extra = [p.strip().strip('"') for p in console.ask("路径 (多个用 ; 分隔)").split(";") if p.strip()]
                elif not ctx.store.logs_manifest:
                    console.warn("本会话尚未执行日志采集, 建议先运行「日志采集归档」模块")
                r = Analyzer(ctx, cfg).batch(extra)
                if r:
                    print_batch(r)
                    chat.followup_after_batch(ctx)
                    continue
            elif ch == "4":
                chat.menu(ctx)
                continue
            elif ch == "5":
                configure()
                continue
            elif ch in ("0", "q", ""):
                return
        except AIError as e:
            console.err(f"AI 调用失败: {e}")
        except KeyboardInterrupt:
            console.warn("已中断")
        console.pause()
