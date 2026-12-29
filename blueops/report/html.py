# -*- coding: utf-8 -*-
"""
blueops.report.html —— HTML 应急排查报告生成
功能: 单文件 HTML (内联 CSS/JS, 无外部依赖, 离线可打开/可打印 PDF), 章节:
      1 检测概览  2 系统基础信息  3 风险分级统计  4 攻击时间线  5 各模块检测详情 (筛选/搜索)
      6 系统基线核查  7 第三方工具检测结果  8 AI 溯源结论  9 处置建议清单  10 日志归档清单
      嵌入三重隐形水印 (零宽字符 / 加密注释 / data 属性)
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import html
import os
import time
from collections import Counter, defaultdict

from .. import APP_CN, __version__
from ..core import resources, watermark
from ..core.findings import Severity as S
from ..detect import common as cm

CLS = {4: "crit", 3: "high", 2: "med", 1: "low", 0: "info"}
e = lambda x: html.escape(str(x if x is not None else ""))


def sev_tag(sev: int) -> str:
    return f'<span class="sev bg-{CLS[sev]}">{S.LABEL[sev]}</span>'


def _sec(no: int, sid: str, title: str, body: str) -> str:
    return f'<section id="{sid}"><h2><span class="no">{no}</span>{e(title)}</h2>{body}</section>'


def _kv(rows) -> str:
    return "<table>" + "".join(f'<tr><td class="k">{e(k)}</td><td>{v}</td></tr>' for k, v in rows) + "</table>"


class ReportBuilder:
    def __init__(self, store):
        self.s = store
        self.ai = store.ai.get("batch") or {}
        self.stats = store.stats()

    # ------------------------------------------------------------- 结论
    def overall(self) -> tuple[int, str]:
        st = self.stats
        comp = str(self.ai.get("compromised", ""))
        if st["critical"] or comp == "是":
            return 4, "主机已失陷 / 存在严重威胁, 需立即隔离处置"
        if st["high"] or comp == "疑似":
            return 3, "存在高危入侵痕迹, 需尽快核实处置"
        if st["medium"]:
            return 2, "存在可疑项与安全隐患, 建议排查加固"
        return 1, "未发现明显入侵痕迹, 建议持续监测"

    def overview(self) -> str:
        lvl, text = self.overall()
        st = self.stats
        total = sum(st.values()) or 1
        cards = "".join(f'<div class="card bt-{c}"><b>{st[k]}</b><span>{S.LABEL[n]}</span></div>'
                        for n, k, c in ((4, "critical", "crit"), (3, "high", "high"), (2, "medium", "med"), (1, "low", "low"), (0, "info", "info")))
        bar = "".join(f'<div class="bg-{c}" style="width:{st[k] * 100 / total:.2f}%" title="{S.LABEL[n]} {st[k]}"></div>'
                      for n, k, c in ((4, "critical", "crit"), (3, "high", "high"), (2, "medium", "med"), (1, "low", "low"), (0, "info", "info")))
        mods = "".join(f"<tr><td>{e(m)}</td><td>{e(v.get('status'))}</td><td>{v.get('count', 0)}</td><td>{v.get('duration', '')}s</td></tr>"
                       for m, v in self.s.modules.items())
        summary = self.ai.get("summary") or "未执行 AI 批量溯源; 结论基于本地检测引擎与第三方工具结果。"
        return (f'<div class="verdict"><div class="level bg-{CLS[lvl]}"><span>综合风险</span><b>{S.LABEL[lvl]}</b></div>'
                f'<div class="txt"><p><b>{e(text)}</b></p><p>{e(summary)}</p>'
                f'<p class="muted small">检测项 {len(self.s.findings)} 条 · 基线 {len(self.s.baseline)} 项 · 第三方工具 {len(self.s.tools)} 个</p></div></div>'
                f'<div class="cards">{cards}</div><div class="bar" role="img" aria-label="风险分布">{bar}</div>'
                + (f"<h3>模块执行情况</h3><table><tr><th>模块</th><th>状态</th><th>发现</th><th>耗时</th></tr>{mods}</table>" if mods else ""))

    def sysinfo(self) -> str:
        i = self.s.sysinfo
        rows = [("主机名", e(i.get("hostname"))), ("操作系统", e(i.get("os_name"))), ("内核/版本", e(i.get("kernel"))),
                ("架构", e(i.get("arch"))), ("IP 地址", e(", ".join(i.get("ips", [])))), ("CPU / 内存", f"{i.get('cpu_count')} 核 / {i.get('mem_total_mb')} MB"),
                ("开机时间", e(i.get("boot_time"))), ("时区", e(i.get("timezone"))), ("检测开始", e(self.s.started)), ("会话 ID", e(self.s.session_id))]
        return _kv(rows)

    def risk_stats(self) -> str:
        by_mod: dict[str, Counter] = defaultdict(Counter)
        by_cat: Counter = Counter()
        for f in self.s.findings:
            by_mod[f.module][f.severity] += 1
            if f.severity >= S.MEDIUM:
                by_cat[f.category] += 1
        rows = "".join(f"<tr><td>{e(m)}</td>" + "".join(f"<td>{c[n] or ''}</td>" for n in (4, 3, 2, 1, 0)) + f"<td><b>{sum(c.values())}</b></td></tr>"
                       for m, c in by_mod.items())
        for t in self.s.tools:
            c = Counter(f["severity"] for f in t.get("findings", []))
            rows += f"<tr><td>工具 · {e(t['name'])}</td>" + "".join(f"<td>{c[n] or ''}</td>" for n in (4, 3, 2, 1, 0)) + f"<td><b>{sum(c.values())}</b></td></tr>"
        cats = "".join(f"<tr><td>{e(k)}</td><td>{v}</td></tr>" for k, v in by_cat.most_common(15))
        return (f"<table><tr><th>来源</th>{''.join(f'<th>{S.LABEL[n]}</th>' for n in (4, 3, 2, 1, 0))}<th>合计</th></tr>{rows}</table>"
                + (f"<h3>中危及以上 TOP 分类</h3><table><tr><th>分类</th><th>数量</th></tr>{cats}</table>" if cats else ""))

    def timeline(self) -> str:
        items = []
        for t in self.ai.get("timeline") or []:
            items.append((cm.parse_log_time(str(t.get("time"))) or 9e12, str(t.get("time", "")), t.get("phase", ""), t.get("description", ""),
                          t.get("evidence", ""), 3, "AI"))
        for f in self.s.findings:
            if f.event_time and f.severity >= S.MEDIUM:
                items.append((cm.parse_log_time(f.event_time) or 9e12, f.event_time, f.category, f.title, cm.short(f.evidence, 300), f.severity, f.module))
        if not items:
            return '<p class="muted">无带时间戳的中高危事件。执行「日志采集」与「AI 批量溯源」可生成完整攻击时间轴。</p>'
        items.sort(key=lambda x: x[0])
        out = []
        for _, t, ph, desc, ev, sev, src in items[:400]:
            out.append(f'<div class="tl {CLS[sev]}"><span class="t mono">{e(t)}</span><span class="ph">[{e(ph)}]</span> '
                       f'<span class="muted small">{e(src)}</span><div>{e(desc)}</div>'
                       + (f'<div class="ev mono">{e(cm.short(str(ev), 300))}</div>' if ev else "") + "</div>")
        return f'<div class="timeline">{"".join(out)}</div>'

    _CHAIN_CSS = ("<style>.kc{display:flex;flex-wrap:wrap;gap:4px;margin:8px 0 14px}.kc span{font-size:12px;padding:3px 8px;border-radius:3px;"
                  "background:var(--wash);color:var(--muted);border:1px solid var(--line)}.kc span.on{background:var(--crit);color:var(--paper);"
                  "border-color:var(--crit);font-weight:600}.chain{border:1px solid var(--line);border-radius:6px;padding:14px 16px;margin:0 0 18px}"
                  ".chain h3{margin:0;display:flex;flex-wrap:wrap;gap:10px;align-items:center}.cs{position:relative;margin-left:10px;"
                  "padding:0 0 10px 20px;border-left:2px solid var(--line)}.cs:before{content:'';position:absolute;left:-6px;top:6px;width:10px;"
                  "height:10px;border-radius:50%;background:var(--sevc,var(--info))}.cs .lk{font-size:12px;color:var(--brand);margin:6px 0 2px}"
                  ".cs .row{display:flex;flex-wrap:wrap;gap:8px;align-items:baseline}.cs .src{font-size:12px;padding:1px 6px;border-radius:3px;"
                  "background:var(--wash);border:1px solid var(--line)}.cs.s4{--sevc:var(--crit)}.cs.s3{--sevc:var(--high)}.cs.s2{--sevc:var(--med)}"
                  ".cs.s1{--sevc:var(--low)}.nar{background:var(--wash);padding:8px 10px;border-radius:4px;font-size:13px;line-height:1.6}</style>")

    def chains(self) -> str:
        from ..detect.chain import STAGES
        chains = self.s.extra.get("chains") or []
        scanners = self.s.extra.get("chain_scanners") or []
        if not chains and not scanners:
            return '<p class="muted">未执行「多源关联攻击链」模块, 或未关联出跨阶段攻击。</p>'
        out = [self._CHAIN_CSS]
        for i, c in enumerate(chains[:20], 1):
            kc = "".join(f'<span class="{"on" if k in c["stages"] else ""}">{e(v)}</span>' for k, v in STAGES.items())
            steps, prev = [], None
            for s in c["steps"]:
                lk = f'<div class="lk">↳ 关联依据: {e(s["link"])}</div>' if s["link"] != prev else ""
                prev = s["link"]
                t = s["time"] + (f' ~ {s["time_end"][11:]}' if s["time_end"] else "")
                steps.append(f'<div class="cs s{s["sev"]}">{lk}<div class="row"><span class="mono small">{e(t)}</span>{sev_tag(s["sev"])}'
                             f'<b>{e(s["stage_cn"])}</b><span class="src">{e(s["source"])}</span><span>{e(s["summary"])}</span></div>'
                             f'<details><summary class="small muted">原始日志 · {e(os.path.basename(s["file"]))}</summary>'
                             f'<pre>{e(s["evidence"])}</pre></details></div>')
            out.append(f'<div class="chain"><h3>{sev_tag(c["severity"])}攻击链 #{i} · {e(c["attacker"])}'
                       f'<span class="small muted">{e(c["first"])} ~ {e(c["last"])} · {len(c["steps"])} 步 · 来源: {e("、".join(c["sources"]))}</span>'
                       + ('<b style="color:var(--crit)">完整攻击链</b>' if c["complete"] else "") + f'</h3><div class="kc">{kc}</div>'
                       f'<div class="nar">{e(c["narrative"])}</div><div style="margin-top:12px">{"".join(steps)}</div></div>')
        if scanners:
            rows = "".join(f'<tr><td class="mono">{e(x["ip"])}</td><td>{x["count"]}</td><td class="mono">{e(x["first"])}</td><td>{e(x["kinds"])}</td></tr>'
                           for x in scanners[:50])
            out.append(f'<h3>仅探测 / 尝试未成功的来源 ({len(scanners)})</h3><table><tr><th>IP</th><th>事件数</th><th>首次</th><th>行为</th></tr>{rows}</table>')
        return "".join(out)

    def details(self) -> str:
        fs = sorted(self.s.findings, key=lambda f: (-f.severity, f.module))
        if not fs:
            return '<p class="muted">无检测结果。</p>'
        btn = '<button data-sev="all" class="on">全部</button>' + "".join(f'<button data-sev="{n}">{S.LABEL[n]}</button>' for n in (4, 3, 2, 1, 0))
        rows = []
        for f in fs:
            rows.append(f'<details data-s="{f.severity}"><summary>{sev_tag(f.severity)}<span class="muted small">{e(f.module)} / {e(f.category)}</span>'
                        f'<span>{e(f.title)}</span></summary><div class="body">'
                        + (f"<p>{e(f.detail)}</p>" if f.detail else "") + (f"<pre>{e(f.evidence)}</pre>" if f.evidence else "")
                        + (f'<p class="small"><b>处置建议:</b> {e(f.suggestion)}</p>' if f.suggestion else "")
                        + (f'<p class="small muted">事件时间: {e(f.event_time)}</p>' if f.event_time else "") + "</div></details>")
        return (f'<div class="toolbar"><input id="fq" type="search" placeholder="搜索标题/证据/路径/IP" aria-label="搜索检测结果">{btn}'
                f'<button id="fexp">展开/收起</button></div><div id="flist">{"".join(rows)}</div>')

    def baseline(self) -> str:
        b = self.s.baseline
        if not b:
            return '<p class="muted">未执行基线核查。</p>'
        n_fail = sum(1 for r in b if r["status"] == "不合规")
        rows = "".join(f'<tr class="{"fail" if r["status"] == "不合规" else ""}"><td class="mono">{e(r["clause"])}</td><td>{e(r["item"])}</td>'
                       f'<td>{e(r["standard"])}</td><td class="mono small">{e(r["current"])}</td><td>{e(r["status"])}</td><td class="small">{e(r["fix"])}</td></tr>'
                       for r in sorted(b, key=lambda r: (r["status"] != "不合规", r["clause"])))
        return (f'<p>共 {len(b)} 项, 不合规 <b>{n_fail}</b> 项, 合规率 <b>{100 * (len(b) - n_fail) // len(b)}%</b> (对标 GB/T 22239-2019 第三级 安全计算环境)</p>'
                f"<table><tr><th>条款</th><th>检查项</th><th>要求</th><th>当前值</th><th>结果</th><th>整改建议</th></tr>{rows}</table>")

    def tools(self) -> str:
        if not self.s.tools:
            return '<p class="muted">未运行第三方工具。</p>'
        out = []
        for t in self.s.tools:
            fl = "".join(f"<tr><td>{sev_tag(f['severity'])}</td><td>{e(f['title'])}</td><td class='mono small'>{e(cm.short(f.get('detail', ''), 300))}</td></tr>"
                         for f in t.get("findings", [])[:200])
            out.append(f'<details {"open" if any(f["severity"] >= 3 for f in t.get("findings", [])) else ""}><summary><b>{e(t["name"])}</b>'
                       f'<span class="muted small">{e(t["status"])} · {t["duration"]}s · {e(t["source"])}</span><span>{e(t["summary"])}</span></summary>'
                       f'<div class="body"><p class="mono small">$ {e(t["cmd"])}</p><p class="small muted">原始输出: {e(t["output_file"])}</p>'
                       + (f"<table><tr><th>等级</th><th>结果</th><th>详情</th></tr>{fl}</table>" if fl else "") + "</div></details>")
        return "".join(out)

    def ai_section(self) -> str:
        a = self.ai
        parts = []
        if a:
            ep = a.get("entry_point") or {}
            parts.append(_kv([("事件定性", e(a.get("summary"))), ("是否失陷", e(a.get("compromised"))),
                              ("攻击入口", f"{e(ep.get('vector'))}<br><span class='muted small'>来源 {e(ep.get('source'))} · {e(ep.get('detail'))}</span>"),
                              ("首次入侵时间", e(a.get("first_intrusion_time"))),
                              ("分析模型", f"{e(a.get('model'))} · {a.get('chunks')} 块 / {a.get('sources')} 源 · 脱敏 {'开' if a.get('desensitized') else '关'} · {a.get('elapsed')}s")]))

            def tbl(title, key, cols):
                rows = a.get(key) or []
                if not rows:
                    return ""
                head = "".join(f"<th>{c[1]}</th>" for c in cols)
                body = "".join("<tr>" + "".join(f"<td>{e(r.get(c[0], '')) if isinstance(r, dict) else e(r)}</td>" for c in cols) + "</tr>" for r in rows)
                return f"<h3>{title}</h3><table><tr>{head}</tr>{body}</table>"

            parts.append(tbl("权限提升路径", "privilege_escalation", [("time", "时间"), ("method", "方式"), ("evidence", "证据")]))
            parts.append(tbl("横向移动轨迹", "lateral_movement", [("time", "时间"), ("from", "源"), ("to", "目标"), ("method", "方式"), ("evidence", "证据")]))
            parts.append(tbl("攻击者操作", "attacker_actions", [("time", "时间"), ("action", "操作"), ("evidence", "证据")]))
            parts.append(tbl("遗留风险点", "residual_risks", [("severity", "等级"), ("item", "风险项"), ("location", "位置")]))
        for r in self.s.ai.get("single", []):
            sev = S.parse(r.get("risk_level", "中危"))
            parts.append(f'<details><summary>{sev_tag(sev)}<b>单条分析</b><span>{e(r.get("attack_type"))}</span>'
                         f'<span class="muted small">{e(r.get("time"))}</span></summary><div class="body"><pre>{e(cm.short(r.get("input", ""), 1500))}</pre>'
                         f'<p>{e(r.get("analysis"))}</p><p class="small">ATT&amp;CK: {e(", ".join(r.get("att_ck") or []))} · IOC: {e(", ".join(map(str, r.get("ioc") or [])))}</p>'
                         f'<ol>{"".join(f"<li>{e(x)}</li>" for x in r.get("actions") or [])}</ol></div></details>')
        return "".join(parts) or '<p class="muted">未执行 AI 分析。</p>'

    def actions(self) -> str:
        items: list[tuple[int, str]] = []
        lvl, _ = self.overall()
        if lvl >= 3:
            items += [(5, "立即断网隔离受害主机 (保留电源, 避免重启导致内存证据丢失), 通知安全负责人启动应急预案"),
                      (5, "保全证据: 内存镜像、本报告会话目录 (含原始日志/工具输出)、可疑样本 (勿直接删除)")]
        for i, r in enumerate(self.ai.get("recommendations") or []):
            items.append((4, f"[AI] {r}"))
        seen = set()
        for f in sorted(self.s.findings, key=lambda f: -f.severity):
            if f.severity >= S.HIGH and f.suggestion:
                k = f.suggestion
                if k not in seen:
                    seen.add(k)
                    items.append((f.severity, f"{f.suggestion} —— {f.title}"))
            if len(seen) >= 40:
                break
        fails = [r for r in self.s.baseline if r["status"] == "不合规" and r["severity"] >= S.HIGH]
        for r in fails:
            items.append((2, f"[基线] {r['item']}: {r['fix']}"))
        items += [(1, "全量重置涉事账号密码与 SSH 密钥/API 凭据, 清理未知账号与公钥"),
                  (1, "处置完成后复测: 重新运行 BlueOps 全量检测比对结果; 持续监控攻击源 IP 与 IOC")]
        items.sort(key=lambda x: -x[0])
        return '<ol class="todo">' + "".join(f"<li>{sev_tag(min(p, 4))} {e(t)}</li>" for p, t in items) + "</ol>"

    def logs(self) -> str:
        m = self.s.logs_manifest
        if not m:
            return '<p class="muted">未执行日志采集。</p>'
        rows = "".join(f"<tr><td>{e(cat)}</td><td class='mono small'>{e(x['src'])}</td><td>{x['size'] // 1024} KB</td><td>{e(x['mtime'])}</td></tr>"
                       for cat, xs in m.items() for x in xs[:300])
        return f"<table><tr><th>类别</th><th>源路径</th><th>大小</th><th>修改时间</th></tr>{rows}</table>"

    # ------------------------------------------------------------- 组装
    def build(self) -> str:
        secs = [("overview", "检测概览", self.overview), ("sysinfo", "系统基础信息", self.sysinfo), ("stats", "风险分级统计", self.risk_stats),
                ("timeline", "攻击时间线", self.timeline), ("chains", "多源关联攻击链", self.chains), ("details", "各模块检测详情", self.details), ("baseline", "系统基线核查", self.baseline),
                ("tools", "第三方工具检测结果", self.tools), ("ai", "AI 溯源结论", self.ai_section), ("actions", "处置建议清单", self.actions),
                ("logs", "日志归档清单", self.logs)]
        body = "".join(_sec(i, sid, title, fn()) for i, (sid, title, fn) in enumerate(secs, 1))
        nav = "".join(f'<a href="#{sid}">{i}. {e(title)}</a>' for i, (sid, title, _) in enumerate(secs, 1))
        wm = watermark.html_marks(watermark.identity(self.s.session_id))
        i = self.s.sysinfo
        tpl = resources.get_bytes("templates/report.html").decode("utf-8")
        rep = {"{{TITLE}}": e(f"{i.get('hostname', '')} 应急排查报告"), "{{SUBTITLE}}": e(f"{APP_CN} · {i.get('os_name', '')} · {', '.join(i.get('ips', [])[:3])}"),
               "{{META}}": f"会话 {e(self.s.session_id)}<br>检测时间 {e(self.s.started)}", "{{NAV}}": nav, "{{BODY}}": body,
               "{{VERSION}}": __version__, "{{GENERATED}}": time.strftime("%Y-%m-%d %H:%M:%S"),
               "{{WM_COMMENT}}": wm["comment"], "{{WM_ATTR}}": wm["attr"], "{{WM_ZW}}": wm["zw"]}
        for k, v in rep.items():
            tpl = tpl.replace(k, v)
        return tpl


def generate(store, out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"BlueOps_Report_{store.sysinfo.get('hostname', 'host')}_{time.strftime('%Y%m%d_%H%M%S')}.html")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(ReportBuilder(store).build())
    return path
