# -*- coding: utf-8 -*-
"""
blueops.app —— 主程序: 权限校验 → 初始化会话 → 交互式菜单 / 命令行批处理
功能: 菜单: 1 一键全量检测  2-7 单模块  8 第三方工具调度  9 AI 溯源  R 生成报告  S 设置  0 退出
      命令行: --all / --modules / --tools / --ai-batch / --web-dir / --out / --load / --decode-watermark
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import fields

from . import APP_CN, APP_NAME, __version__
from .config import Settings
from .core import console, launcher, platform_info, privilege, resources, watermark
from .core.findings import Finding, Store
from .detect import MODULES, Context

BANNER = r"""
  ____  _             ___
 | __ )| |_   _  ___ / _ \ _ __  ___
 |  _ \| | | | |/ _ \ | | | '_ \/ __|   {name} v{ver}
 | |_) | | |_| |  __/ |_| | |_) \__ \   {cn}
 |____/|_|\__,_|\___|\___/| .__/|___/   {os}
                          |_|           构建 {bid}
"""


class App:
    def __init__(self, settings: Settings, store: Store | None = None):
        self.settings = settings
        self.store = store or Store()
        if not self.store.sysinfo:
            self.store.sysinfo = platform_info.collect()
        self.out_dir = settings.session_dir(self.store.session_id)
        self.ctx = Context(self.store, settings, self.out_dir)

    # ------------------------------------------------------------- 动作
    def run_modules(self, keys: list[str] | None = None):
        mods = [m for m in MODULES if not keys or m.key in keys]
        t0 = time.time()
        for i, cls in enumerate(mods, 1):
            console.info(f"[{i}/{len(mods)}] {cls.name}")
            self.store.modules[cls.name] = cls(self.ctx).execute()
            self.snapshot()
        st = self.store.stats()
        console.section("检测完成")
        console.out(f"  耗时 {time.time() - t0:.0f}s   严重 {st['critical']}  高危 {st['high']}  中危 {st['medium']}  低危 {st['low']}  信息 {st['info']}",
                    console.C.BOLD, mark=True)

    def tools_menu(self):
        from .tools import menu
        menu(self.ctx)
        self.snapshot()

    def ai_menu(self):
        from .ai import menu
        menu(self.ctx)
        self.snapshot()

    def snapshot(self):
        try:
            self.store.save(os.path.join(self.out_dir, "session.json"))
        except Exception as e:
            console.dim(f"会话快照保存失败: {e}")

    def report(self, out_dir: str | None = None) -> str:
        from .report import generate
        self.snapshot()
        path = generate(self.store, out_dir or self.out_dir)
        console.ok(f"HTML 报告: {path}")
        return path

    def settings_menu(self):
        s = self.settings
        editable = [("web_dirs", "Web 目录 (; 分隔)"), ("extra_scan_dirs", "额外扫描目录 (; 分隔)"), ("output_root", "输出根目录"),
                    ("work_hour_start", "工作时间开始(时)"), ("work_hour_end", "工作时间结束(时)"), ("business_ports", "业务端口 (, 分隔)"),
                    ("brute_threshold", "爆破判定阈值(次)"), ("full_port_scan", "全端口扫描 (true/false)"), ("log_days", "日志采集天数"),
                    ("file_recent_days", "近期文件天数"), ("max_file_mb", "单文件扫描上限 MB"), ("log_max_mb", "单日志采集上限 MB"),
                    ("app_log_dirs", "应用日志目录 (; 分隔)"), ("chain_dirs", "攻击链离线日志目录"), ("web_users", "额外 Web 服务账号"),
                    ("chain_window_hours", "攻击链时间窗口(小时)"), ("chain_max_mb", "攻击链单日志上限 MB")]
        while True:
            console.section("设置")
            for i, (k, label) in enumerate(editable, 1):
                console.out(f"   {i:>2}. {label:<22} {getattr(s, k)}")
            console.out("    0. 保存并返回")
            ch = console.ask("选择")
            if not ch.isdigit() or ch == "0":
                s.save()
                console.ok("设置已保存")
                return
            idx = int(ch) - 1
            if not 0 <= idx < len(editable):
                continue
            k = editable[idx][0]
            cur = getattr(s, k)
            raw = console.ask(editable[idx][1], ";".join(map(str, cur)) if isinstance(cur, list) else str(cur))
            try:
                if isinstance(cur, bool):
                    setattr(s, k, raw.lower() in ("1", "true", "y", "yes", "是"))
                elif isinstance(cur, int):
                    setattr(s, k, int(raw))
                elif isinstance(cur, list):
                    parts = [p.strip().strip('"') for p in raw.replace(",", ";").split(";") if p.strip()]
                    setattr(s, k, [int(p) for p in parts] if k == "business_ports" else parts)
                else:
                    setattr(s, k, raw)
            except ValueError:
                console.err("格式错误")

    # ------------------------------------------------------------- 菜单
    def menu(self):
        actions = {"1": (f"一键全量检测 ({len(MODULES)} 个模块)", lambda: self.run_modules())}
        for i, m in enumerate(MODULES, 2):
            actions[str(i)] = (f"{m.name}  —  {m.desc}", lambda k=m.key: self.run_modules([k]))
        n = len(MODULES) + 2
        actions[str(n)] = ("第三方工具调度中心", self.tools_menu)
        actions[str(n + 1)] = ("AI 智能溯源分析", self.ai_menu)
        actions["r"] = ("生成 HTML 应急排查报告", self.report)
        actions["s"] = ("设置 (Web 目录/工作时间/业务端口...)", self.settings_menu)
        while True:
            st = self.store.stats()
            console.section(f"主菜单   会话 {self.store.session_id}   当前发现: 严重 {st['critical']} / 高危 {st['high']} / 中危 {st['medium']}")
            for k, (label, _) in actions.items():
                console.out(f"   {k.upper():>2}. {label}")
            console.out("    0. 退出 (自动生成报告并清理临时文件)")
            ch = console.ask("请选择").lower()
            if ch in ("0", "q", "exit") or console.STDIN_CLOSED:
                if self.store.findings or self.store.tools or self.store.ai.get("batch"):
                    self.report()
                return
            act = actions.get(ch)
            if not act:
                continue
            try:
                act[1]()
            except KeyboardInterrupt:
                console.warn("已中断, 返回主菜单")
            console.pause()


def load_store(path: str) -> Store:
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    s = Store()
    names = {f.name for f in fields(Finding)}
    for k in ("session_id", "started", "sysinfo", "modules", "baseline", "tools", "ai", "logs_manifest", "extra"):
        if k in d:
            setattr(s, k, d[k])
    s.quiet = True
    for f in d.get("findings", []):
        s.add(Finding(**{k: v for k, v in f.items() if k in names}))
    s.quiet = False
    return s


def parse_args(argv):
    p = argparse.ArgumentParser(prog=APP_NAME, description=f"{APP_CN} —— 不带参数运行进入交互式菜单")
    p.add_argument("--all", action="store_true", help="一键全量检测 + 生成报告 (非交互)")
    p.add_argument("--modules", help="仅执行指定模块, 逗号分隔: " + ",".join(m.key for m in MODULES))
    p.add_argument("--tools", action="store_true", help="非交互运行全部可用 CLI 第三方工具")
    p.add_argument("--ai-batch", action="store_true", help="检测完成后自动执行 AI 批量溯源 (需已配置 AI)")
    p.add_argument("--web-dir", action="append", default=[], help="Web 目录, 可多次指定")
    p.add_argument("--app-log", action="append", default=[], help="应用日志目录, 可多次指定 (日志采集时一并归档)")
    p.add_argument("--chain-dir", action="append", default=[], help="离线日志目录, 仅做多源关联攻击链分析 (可在分析机上运行, 无需 root)")
    p.add_argument("--no-elevate", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--out", help="输出根目录")
    p.add_argument("--load", help="加载既有 session.json 重新生成报告 / 继续分析 (可离线在分析机上执行)")
    p.add_argument("--decode-watermark", metavar="FILE", help="解码报告/终端输出文件中的隐形水印")
    p.add_argument("--version", action="version", version=f"{APP_NAME} {__version__} ({resources.build_id()})")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.decode_watermark:
        console.init()
        with open(args.decode_watermark, encoding="utf-8", errors="replace") as fh:
            marks = watermark.decode_all(fh.read())
        for m in marks or ["未发现水印"]:
            print(m)
        return 0

    settings = Settings.load()
    if args.out:
        settings.output_root = args.out
    if args.web_dir:
        settings.web_dirs = list(dict.fromkeys(settings.web_dirs + args.web_dir))
    if args.app_log:
        settings.app_log_dirs = list(dict.fromkeys(settings.app_log_dirs + args.app_log))
    offline = bool(args.load or args.chain_dir)
    if args.chain_dir:
        settings.chain_dirs = list(dict.fromkeys(settings.chain_dirs + args.chain_dir))

    # Windows: 非管理员时自动 UAC 提权并在新的管理员控制台窗口中重新启动自身; 拒绝提权则终止
    if not offline and not args.no_elevate:
        privilege.relaunch_elevated_if_needed(sys.argv[1:] if argv is None else list(argv))
    launcher.setup_console_window()

    store = load_store(args.load) if args.load else Store()
    console.init(watermark.trailing_ws(f"{resources.build_id()}|{store.session_id}"))
    print(console.paint(BANNER.format(name=APP_NAME, ver=__version__, cn=APP_CN, bid=resources.build_id(),
                                      os=f"{platform_info.OS}"), console.C.CYAN))
    if not offline:
        privilege.enforce()  # 权限不足直接终止 (离线分析已拷回的日志/会话不需要高权限)
    app = App(settings, store)
    info = store.sysinfo
    console.out(f"  主机 {info.get('hostname')}  |  {info.get('os_name')}  |  {', '.join(info.get('ips', [])[:3])}", mark=True)
    console.dim(f"  输出目录: {app.out_dir}")

    try:
        if args.chain_dir and not (args.all or args.modules):
            store.extra["noninteractive"] = True
            app.run_modules(["chain"])
            app.report()
        elif args.all or args.modules or args.tools or args.ai_batch:
            store.extra["noninteractive"] = True
            if args.all or args.modules:
                app.run_modules(args.modules.split(",") if args.modules else None)
            if args.all or args.tools:
                from .tools import run_all_cli
                run_all_cli(app.ctx)
            if args.ai_batch:
                from .ai.analyzer import Analyzer, print_batch
                from .ai.client import AIError
                try:
                    print_batch(Analyzer(app.ctx).batch(auto_confirm=True))
                except AIError as e:
                    console.err(f"AI 溯源失败: {e}")
            app.report()
        elif args.load:
            app.report()
            app.menu()
        else:
            app.menu()
    except KeyboardInterrupt:
        console.warn("用户中断, 正在保存会话与报告...")
        app.report()
    finally:
        resources.temp_release.cleanup()
        launcher.pause_if_owned_console()
    return 0
