# -*- coding: utf-8 -*-
"""
blueops.tools.dispatcher —— 第三方工具调度中心
功能: 1) 自动发现: 程序同目录 tools/ (及 tools/windows|linux 子目录, 递归 3 层) → 内置资源 → 系统 PATH
      2) 菜单列出可用工具, 数字选择 / 一键运行全部 CLI 工具
      3) CLI 工具静默执行 (无窗口), 原始输出归档, 调用解析器分级汇总写入会话 → HTML 报告
      4) GUI 工具独立进程启动供人工复核; 内置工具执行后立即删除释放文件
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import os
import subprocess
import time

from ..config import app_dir
from ..core import console, resources
from ..core.findings import Severity
from ..core.platform_info import OS
from ..core.runner import IS_WIN, Interrupted, run, which
from . import parsers
from .registry import ToolSpec, for_os


def _tool_dirs() -> list[str]:
    cands = [os.path.join(app_dir(), "tools"), os.path.join(app_dir(), "tools", OS), os.path.join(os.getcwd(), "tools")]
    return [d for d in dict.fromkeys(cands) if os.path.isdir(d)]


def _index_files() -> dict[str, str]:
    idx: dict[str, str] = {}
    for root in _tool_dirs():
        base = root.rstrip("\\/").count(os.sep)
        for dp, dns, fns in os.walk(root):
            if dp.count(os.sep) - base >= 3:
                dns[:] = []
            for f in fns:
                idx.setdefault(f.lower(), os.path.join(dp, f))
    return idx


def locate(spec: ToolSpec, idx: dict[str, str]) -> tuple[str, str]:
    """返回 (路径, 来源)  来源: 工具目录 | 内置 | 系统"""
    for name in spec.exes:
        p = idx.get(name.lower())
        if p:
            return p, "工具目录"
    if spec.embedded and spec.embedded in resources.list_resources("tools/"):
        return f"embedded:{spec.embedded}", "内置"
    for name in spec.exes:
        p = which(name)
        if p:
            return p, "系统"
    return "", ""


def discover() -> list[dict]:
    idx = _index_files()
    out = []
    for spec in for_os(OS):
        path, src = locate(spec, idx)
        out.append({"spec": spec, "path": path, "source": src})
    return out


def _render_args(spec: ToolSpec, out_dir: str, web_dirs: list[str], pid: str = "") -> list[str]:
    return [a.replace("{out}", out_dir).replace("{web}", web_dirs[0] if web_dirs else "").replace("{pid}", pid) for a in spec.args]


def _launcher(path: str) -> list[str]:
    ext = os.path.splitext(path)[1].lower()
    if ext == ".sh":
        return ["bash", path]
    if ext in (".bat", ".cmd"):
        return ["cmd.exe", "/c", path]
    if ext == ".ps1":
        return ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path]
    return [path]


def run_tool(item: dict, ctx, interactive: bool = True) -> dict | None:
    spec: ToolSpec = item["spec"]
    path = item["path"]
    if not path:
        console.warn(f"{spec.name} 未找到, 请按《第三方工具放置说明》放入 tools/{OS}/ 目录")
        return None
    released = ""
    if path.startswith("embedded:"):
        released = resources.temp_release.release(path[9:])
        path = released
        console.dim(f"已临时释放内置工具 → {path}")
    out_dir = ctx.path("tools", spec.key, ".keep")[:-6]
    pid = ""
    if "{pid}" in " ".join(spec.args):
        pid = console.ask("输入要跟踪的进程 PID") if interactive else ""
        if not pid.isdigit():
            console.warn("PID 无效, 跳过")
            return None
    args = _render_args(spec, out_dir, ctx.settings.web_dirs, pid)
    try:
        if spec.kind == "gui":
            if spec.needs_tty:
                subprocess.call([path] + args)
            else:
                flags = 0x00000008 if IS_WIN else 0  # DETACHED_PROCESS
                subprocess.Popen([path] + args, cwd=os.path.dirname(path), creationflags=flags,
                                 start_new_session=not IS_WIN, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                console.ok(f"已启动 {spec.name} (图形界面, 请人工复核)")
            return None
        console.info(f"执行 {spec.name}: {os.path.basename(path)} {' '.join(args)[:120]}")
        t0 = time.time()
        console.dim(f"{'采集时长' if spec.fixed else '超时上限'} {spec.timeout}s, Ctrl+C 可中断并保留已输出内容")
        try:
            with console.Spinner(f"{spec.name} 运行中"):
                r = run(_launcher(path) + args, timeout=spec.timeout, cwd=out_dir)
        except Interrupted as e:
            r = e.result
        if r.timeout and spec.fixed:
            r.timeout = False
        dur = round(time.time() - t0, 1)
        raw = r.out + ("\n[stderr]\n" + r.err if r.err.strip() else "")
        raw_file = os.path.join(out_dir, "stdout.txt")
        with open(raw_file, "w", encoding="utf-8") as fh:
            fh.write(raw)
        summary, findings = parsers.parse(spec.parser, r.out, out_dir)
        status = "已中断" if r.interrupted else "超时" if r.timeout else ("完成" if r.rc in (0, 1) or r.out else f"退出码 {r.rc}")
        rec = {"key": spec.key, "name": spec.name, "cmd": f"{os.path.basename(path)} {' '.join(args)}", "source": item["source"],
               "status": status, "duration": dur, "output_file": raw_file, "summary": summary,
               "findings": sorted(findings, key=lambda f: -f["severity"])}
        ctx.store.tools = [t for t in ctx.store.tools if t["key"] != spec.key] + [rec]
        high = [f for f in findings if f["severity"] >= Severity.HIGH]
        for f in high[:10]:
            console.alert(f["severity"], Severity.LABEL[f["severity"]], f["title"], spec.name)
        console.ok(f"{spec.name} {status} ({dur}s): {summary}")
        return rec
    finally:
        if released:
            try:
                os.remove(released)
            except OSError:
                pass


def menu(ctx):
    while True:
        items = discover()
        console.section("第三方工具调度中心")
        console.dim("工具目录: " + (" | ".join(_tool_dirs()) or f"{os.path.join(app_dir(), 'tools', OS)} (不存在)"))
        for i, it in enumerate(items, 1):
            sp = it["spec"]
            ok = bool(it["path"])
            tag = console.paint(f"[{it['source']}]", console.C.GREEN) if ok else console.paint("[未找到]", console.C.DIM)
            kind = "CLI" if sp.kind == "cli" else "GUI"
            console.out(f"   {i:>2}. {sp.name:<34} {kind:<4} {tag}  {console.paint(sp.desc, console.C.DIM)}")
        console.out("\n    A. 一键运行全部可用 CLI 工具    0. 返回")
        ch = console.ask("选择").strip().lower()
        if ch in ("0", "q", ""):
            return
        if ch == "a":
            todo = [it for it in items if it["path"] and it["spec"].kind == "cli" and "{pid}" not in " ".join(it["spec"].args)]
            for n, it in enumerate(todo, 1):
                console.step(f"[{n}/{len(todo)}] {it['spec'].name}")
                run_tool(it, ctx, interactive=False)
        elif ch.isdigit() and 1 <= int(ch) <= len(items):
            run_tool(items[int(ch) - 1], ctx)
        console.pause()


def run_all_cli(ctx):
    for it in discover():
        if it["path"] and it["spec"].kind == "cli" and "{pid}" not in " ".join(it["spec"].args) and it["spec"].key not in ("tcpdump", "uac"):
            console.step(it["spec"].name)
            run_tool(it, ctx, interactive=False)
