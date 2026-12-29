# -*- coding: utf-8 -*-
"""
blueops.ai.analyzer —— AI 智能溯源分析
功能: 1) 单条快速分析: 日志/告警 → 攻击类型/风险等级/ATT&CK/IOC/即时处置
      2) 批量溯源 (Map-Reduce):
         a. 语料: 日志归档 manifest + 第三方工具输出 + 用户导入的文件/目录
         b. 本地预筛: 仅保留命中攻击关键字/认证/进程/网络相关行 (大幅降低 Token 消耗), 按来源分段切块
         c. Map: 每块抽取可疑事件 JSON → 合并去重按时间排序
         d. Reduce: 本地告警摘要 + 工具结论 + 事件时间线 → 还原攻击链 (入口/首次入侵/提权/横向/操作/遗留风险/时间轴)
      3) 脱敏模式: 发送前可逆脱敏, 返回结果自动还原
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import json
import os
import re
import time

from ..core import console, resources
from ..core.findings import Severity as S
from ..detect import common as cm
from .client import AIError, LLMClient
from .config import AIConfig
from .desensitize import Desensitizer, Passthrough

_TEXT_EXT = (".log", ".txt", ".csv", ".json", ".out", ".err", ".dat", "")
_PREFILTER = re.compile(
    r"(fail|failed|invalid|denied|error|refused|accepted|session opened|sudo|su\[|useradd|usermod|passwd|groupadd|"
    r"crontab|systemctl|chmod|chattr|wget|curl|nc |ncat|bash -i|/dev/tcp|python|perl|base64|eval|exec|cmd\.exe|powershell|"
    r"whoami|net user|net localgroup|mimikatz|procdump|lsass|reg add|schtasks|sc create|wmic|psexec|rundll32|mshta|certutil|"
    r"bitsadmin|4624|4625|4648|4672|4688|4697|4698|4720|4732|7045|1102|\[1\]|\[3\]|union|select|<script|\.\./|jndi|"
    r"\.php|\.jsp|\.asp|POST |shell|webshell|upload|rootkit|warning|infected|suspicious|ssh|rdp|logon|login|kill|"
    r"history|iptables|firewall|xmrig|miner|stratum|tmp/|/dev/shm|\\temp\\|\\appdata\\|\\public\\)", re.I)


def _prompts() -> dict:
    return resources.get_json("strings.json")["prompts"]


def extract_json(text: str):
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip(), flags=re.M)
    for opener, closer in (("{", "}"), ("[", "]")):
        s, e = t.find(opener), t.rfind(closer)
        if s != -1 and e > s:
            try:
                return json.loads(t[s:e + 1])
            except json.JSONDecodeError:
                continue
    repaired = repair_truncated_json(t)
    if repaired is not None:
        return repaired
    raise AIError(f"模型未返回有效 JSON: {text[:300]}")


def _close_json(prefix: str) -> str | None:
    """为被截断的 JSON 前缀补齐未闭合的字符串与括号; 结构不完整时返回 None。"""
    stack, in_str, esc = [], False, False
    for ch in prefix:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "{[":
            stack.append("}" if ch == "{" else "]")
        elif ch in "}]":
            if not stack:
                return None
            stack.pop()
    out = prefix + ('"' if in_str else "")
    out = re.sub(r"[\s,:]+$", "", out)
    return out + "".join(reversed(stack))


def repair_truncated_json(text: str):
    """模型输出因 max_tokens 截断时, 尽量保留已生成的完整字段。"""
    starts = [i for i in (text.find("{"), text.find("[")) if i != -1]
    if not starts:
        return None
    body = text[min(starts):]
    cut = len(body)
    for _ in range(200):
        candidate = _close_json(body[:cut])
        if candidate:
            try:
                data = json.loads(candidate)
                if isinstance(data, dict):
                    data["_truncated"] = True
                return data
            except json.JSONDecodeError:
                pass
        cut = max(body.rfind(",", 0, cut - 1), body.rfind("{", 0, cut - 1) + 1, body.rfind("[", 0, cut - 1) + 1)
        if cut <= 1:
            return None
    return None


SELF_MARKERS = re.compile(r"blueops", re.I)


class Analyzer:
    def __init__(self, ctx, cfg: AIConfig | None = None):
        self.ctx = ctx
        self.cfg = cfg or AIConfig.load()
        self.client = LLMClient(self.cfg)
        users = [u["name"] for u in cm.linux_users()] if not ctx.is_win else []
        self.ds = Desensitizer(users) if self.cfg.desensitize else Passthrough()

    # ================================================================ 单条
    def single(self, text: str) -> dict:
        p = _prompts()
        masked = self.ds.mask(text)
        console.info("脱敏模式: " + ("开启" if self.cfg.desensitize else "关闭") + f"  模型: {self.cfg.model}")
        t0 = time.time()
        res = self.ds.restore(extract_json(self.client.chat(p["system"], p["single"] + masked)))
        res.update({"input": text[:4000], "time": time.strftime("%Y-%m-%d %H:%M:%S"), "elapsed": round(time.time() - t0, 1)})
        self.ctx.store.ai["single"].append(res)
        return res

    # ================================================================ 批量
    def collect_corpus(self, extra_paths: list[str]) -> list[tuple[str, str]]:
        files: list[tuple[str, str]] = []
        for cat, items in self.ctx.store.logs_manifest.items():
            if cat == "evtx":
                continue
            for e in items:
                files.append((f"{cat}:{e['src']}", e["dst"]))
        for t in self.ctx.store.tools:
            if os.path.exists(t.get("output_file", "")):
                files.append((f"tool:{t['name']}", t["output_file"]))
        for p in extra_paths:
            if os.path.isdir(p):
                for f in cm.iter_files([p], max_depth=6, max_files=5000):
                    files.append((f"import:{f}", f))
            elif os.path.isfile(p):
                files.append((f"import:{p}", p))
        corpus = []
        for label, path in files:
            if os.path.splitext(path)[1].lower() not in _TEXT_EXT or path.endswith((".gz", ".evtx", ".pcap")):
                continue
            text = cm.read_text(path, 30 * 1048576, tail=True)
            if not text:
                continue
            kept, prev = [], None
            for ln in text.splitlines():
                ln = ln.strip()
                if ln and ln != prev and (label.startswith(("history", "tool", "import")) or _PREFILTER.search(ln)):
                    kept.append(ln[:600])
                    prev = ln
            if kept:
                corpus.append((label, "\n".join(kept)))
        return corpus

    def chunks(self, corpus: list[tuple[str, str]]) -> list[str]:
        size = self.cfg.chunk_chars
        out, cur = [], ""
        for label, text in corpus:
            lines = text.splitlines()
            buf = f"### {label}\n"
            for ln in lines:
                if len(cur) + len(buf) + len(ln) > size:
                    out.append(cur + buf)
                    cur, buf = "", f"### {label} (续)\n"
                buf += ln + "\n"
            cur += buf
        if cur.strip():
            out.append(cur)
        return out

    def _sort_key(self, ev: dict):
        ts = cm.parse_log_time(str(ev.get("time", "")))
        return ts or 9e12

    def local_summary(self) -> str:
        top = sorted(self.ctx.store.findings, key=lambda f: -f.severity)[:120]
        lines = [f"[{f.label}][{f.module}/{f.category}] {f.event_time or ''} {f.title} | {cm.short(f.detail, 160)}" for f in top]
        return "\n".join(lines) or "(无)"

    def tool_summary(self) -> str:
        out = []
        for t in self.ctx.store.tools:
            out.append(f"- {t['name']}: {t['summary']}")
            for f in t.get("findings", [])[:15]:
                if f["severity"] >= S.MEDIUM:
                    out.append(f"    [{S.LABEL[f['severity']]}] {cm.short(f['title'], 200)}")
        return "\n".join(out) or "(未运行第三方工具)"

    def chain_summary(self) -> str:
        """本地多源关联攻击链 (规则引擎结果, 高置信度), 供 AI 在此基础上补全与校验"""
        out = []
        for i, c in enumerate((self.ctx.store.extra.get("chains") or [])[:8], 1):
            out.append(f"攻击链#{i} 攻击源={c['attacker']} {c['first']}~{c['last']} 完整={c['complete']}")
            for s in c["steps"][:60]:
                out.append(f"  {s['time']} | {s['stage_cn']} | {s['source']} | {cm.short(s['summary'], 160)} | 关联依据: {s['link']}")
        return "\n".join(out) or "(未运行多源关联模块或未发现攻击链)"

    def batch(self, extra_paths: list[str] | None = None, auto_confirm: bool = False) -> dict:
        p = _prompts()
        console.step("整理分析语料 (本地预筛)")
        corpus = self.collect_corpus(extra_paths or [])
        chunks = self.chunks(corpus)
        total_chars = sum(len(c) for c in chunks)
        console.info(f"语料来源 {len(corpus)} 个, 预筛后 {total_chars / 1024:.0f} KB, 切分 {len(chunks)} 块 (每块 ≤ {self.cfg.chunk_chars} 字符)")
        if len(chunks) > self.cfg.max_chunks:
            console.warn(f"分块数超过上限 {self.cfg.max_chunks}, 仅分析最近的 {self.cfg.max_chunks} 块 (可在 AI 配置中调整)")
            chunks = chunks[-self.cfg.max_chunks:]
        if not auto_confirm and chunks and not console.confirm(f"将向 {self.cfg.base_url} 发送 {len(chunks) + 1} 次请求, 继续?"):
            return {}
        events: list[dict] = []
        t0 = time.time()
        prog = console.Progress(len(chunks), "Map: 事件抽取")
        for i, ch in enumerate(chunks, 1):
            try:
                arr = extract_json(self.client.chat(p["system"], p["chunk"] + self.ds.mask(ch)))
                if isinstance(arr, dict):
                    arr = arr.get("events") or [arr]
                events += [e for e in arr if isinstance(e, dict)]
            except AIError as e:
                prog.done()
                console.warn(f"第 {i} 块分析失败: {cm.short(str(e), 160)}")
            prog.update(1, f"Map {i}/{len(chunks)}  事件 {len(events)}")
        prog.done()
        seen, uniq = set(), []
        for e in sorted(events, key=self._sort_key):
            k = (str(e.get("time")), str(e.get("action"))[:80])
            if k not in seen:
                seen.add(k)
                uniq.append(e)
        self_events = [e for e in uniq if SELF_MARKERS.search(f"{e.get('action')} {e.get('evidence')}")]
        analyst_actors = sorted({str(e.get("actor")) for e in self_events if e.get("actor")})
        uniq = [e for e in uniq if e not in self_events]
        console.info(f"抽取可疑事件 {len(events)} 条, 去重后 {len(uniq) + len(self_events)} 条"
                     f" (排除本工具自身操作 {len(self_events)} 条); 开始 Reduce 还原攻击链")
        analyst_note = ""
        if self_events:
            analyst_note = (f"\n\n(E) 应急人员自身操作 (勿判定为攻击): 检测期间运行了 BlueOps 工具"
                            f"{', 来源/账号 ' + ', '.join(analyst_actors) if analyst_actors else ''}。"
                            f"与之同源、同时段的 SSH 登录 / sudo / 运行 blueops 属于排查动作, 请从攻击链中剔除。")
        ev_text = "\n".join(f"{e.get('time')} | {e.get('phase')} | {e.get('actor')} | {e.get('action')} | {cm.short(str(e.get('evidence')), 200)}"
                            for e in uniq[-400:])
        reduce_input = (f"(A) 本地检测告警:\n{self.local_summary()}\n\n(B) 第三方工具结论:\n{self.tool_summary()}\n\n"
                        f"(C) 可疑事件 (按时间排序):\n{ev_text or '(无)'}\n\n"
                        f"(D) 本地多源关联攻击链 (规则引擎跨 Web/命令历史/数据库/安全日志 串联, 高置信度, 请以此为骨架补全并校验):\n"
                        f"{self.chain_summary()}\n\n主机信息: {json.dumps(self.ctx.store.sysinfo, ensure_ascii=False)[:1500]}"
                        f"{analyst_note}")
        compact = ("\n\n【输出长度限制】必须输出完整闭合的 JSON; timeline 最多 30 条, 每个字段不超过 80 字, "
                   "同类重复动作合并为一条; summary 不超过 200 字。\n\n")
        masked_input = self.ds.mask(reduce_input)
        text = self.client.chat(p["system"], p["reduce"] + compact + masked_input)
        try:
            result = extract_json(text)
        except AIError:
            result = None
        if result is None or (isinstance(result, dict) and result.get("_truncated")):
            console.warn("Reduce 输出被截断, 以更精简格式重试一次")
            tight = compact.replace("30 条", "15 条").replace("80 字", "50 字")
            try:
                retry = extract_json(self.client.chat(p["system"], p["reduce"] + tight + masked_input))
                if result is None or not retry.get("_truncated"):
                    result = retry
            except AIError:
                if result is None:
                    raise
        if not isinstance(result, dict):
            result = {"summary": str(result)}
        if result.pop("_truncated", False):
            console.warn("模型输出仍有截断, 已保留已生成的完整部分")
        result = self.ds.restore(result)
        uniq = self.ds.restore(uniq)
        if isinstance(result.get("timeline"), list):
            result["timeline"].sort(key=self._sort_key)
        result.update({"events": uniq, "model": f"{self.cfg.protocol}/{self.cfg.model}", "chunks": len(chunks),
                       "sources": len(corpus), "desensitized": self.cfg.desensitize, "elapsed": round(time.time() - t0, 1),
                       "time": time.strftime("%Y-%m-%d %H:%M:%S"), "usage": self.client.usage})
        self.ctx.store.ai["batch"] = result
        with open(self.ctx.path("ai", "batch_result.json"), "w", encoding="utf-8") as fh:
            json.dump(result, fh, ensure_ascii=False, indent=1)
        return result


# ==================================================================== 终端展示
def print_single(r: dict):
    sev = S.parse(r.get("risk_level", "中危"))
    console.alert(sev, S.LABEL[sev], f"{r.get('attack_type')}  (置信度 {r.get('confidence', '-')})", "AI")
    console.out(f"  ATT&CK : {', '.join(r.get('att_ck') or [])}")
    console.out(f"  研判   : {r.get('analysis', '')}")
    if r.get("ioc"):
        console.out(f"  IOC    : {', '.join(map(str, r['ioc']))}")
    console.out("  处置建议:")
    for i, a in enumerate(r.get("actions") or [], 1):
        console.out(f"    {i}. {a}", console.C.GREEN)


def print_batch(r: dict):
    console.section("AI 溯源结论")
    console.out(f"  定性: {r.get('summary', '')}", console.C.BOLD)
    console.out(f"  是否失陷: {r.get('compromised', '-')}")
    ep = r.get("entry_point") or {}
    console.out(f"  攻击入口: {ep.get('vector', '-')}  来源 {ep.get('source', '-')}")
    console.out(f"  首次入侵: {r.get('first_intrusion_time', '-')}")
    console.step("攻击时间轴")
    for t in r.get("timeline") or []:
        console.out(f"    {t.get('time', ''):<20} [{t.get('phase', '')}] {t.get('description', '')}")
    if r.get("residual_risks"):
        console.step("遗留风险")
        for x in r["residual_risks"]:
            sev = S.parse(x.get("severity", "高危"))
            console.alert(sev, S.LABEL[sev], f"{x.get('item')}  @ {x.get('location', '')}", "AI")
