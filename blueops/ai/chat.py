# -*- coding: utf-8 -*-
"""
blueops.ai.chat —— AI 多轮对话 (追问溯源结果 / 自由提问) + 对话管理
功能: 新建 / 打开历史 / 重命名 / 删除 / 清空 / 导出 Markdown; 对话可挂载上下文 (本次溯源结论、本地告警、任意日志/JSON 文件)
      每轮发送前对 上下文 + 全部历史 按固定顺序重新脱敏, 占位符在多轮间保持一致; 回复还原为真实值后加密落盘
      存储位置: Windows %APPDATA%\\BlueOps\\chats\\*.dat / Linux ~/.config/blueops/chats/*.dat (与 AI 配置同密钥加密)
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import json
import os
import time
import uuid

from ..config import user_conf_dir
from ..core import console, crypto
from .client import AIError, LLMClient
from .config import AIConfig
from .desensitize import Desensitizer, Passthrough

SYSTEM = (
    "你是资深蓝队应急响应专家, 精通 Windows/Linux 主机取证、Web 入侵溯源、日志分析、恶意代码研判与 ATT&CK 框架。"
    "用户正在一线处置安全事件, 回答务必具体、可执行: 给出可直接运行的命令 (注明 Windows/Linux)、需要检查的路径与日志字段、判断依据。"
    "如提供了「分析上下文」, 优先基于其中证据回答, 明确区分「证据显示」与「推测」, 不要编造上下文中不存在的事实。"
    "文本中的 IP_1、USER_2、HOST_1 等是脱敏占位符, 请原样引用。使用中文, 纯文本输出, 不要使用 Markdown 表格。"
)
HELP = (
    "  /help 帮助    /q 返回对话列表    /new 新建对话    /title 名称 重命名\n"
    "  /ctx 查看上下文    /attach 路径 追加文件到上下文    /undo 撤销上一轮    /clear 清空本对话消息\n"
    "  /export 导出 Markdown    多行输入: 单独一行 \"\"\" 开始, 再单独一行 \"\"\" 结束"
)


# ==================================================================== 存储
def _dir() -> str:
    p = os.path.join(user_conf_dir(), "chats")
    os.makedirs(p, exist_ok=True)
    return p


def _secret() -> bytes:
    return AIConfig._secret() + b"|chat"


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


class Conversation:
    def __init__(self, title: str = "新对话", context: str = "", context_label: str = ""):
        self.id = time.strftime("%Y%m%d%H%M%S") + "_" + uuid.uuid4().hex[:6]
        self.title = title
        self.created = self.updated = _now()
        self.context = context
        self.context_label = context_label
        self.messages: list[dict] = []
        self.model = ""

    @property
    def path(self) -> str:
        return os.path.join(_dir(), self.id + ".dat")

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in ("id", "title", "created", "updated", "context", "context_label", "messages", "model")}

    @classmethod
    def from_dict(cls, d: dict) -> "Conversation":
        c = cls()
        for k, v in d.items():
            if hasattr(c, k) and k != "path":
                setattr(c, k, v)
        return c

    def save(self):
        self.updated = _now()
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(crypto.encrypt(json.dumps(self.to_dict(), ensure_ascii=False).encode("utf-8"), _secret()))
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def delete(self):
        try:
            os.remove(self.path)
        except FileNotFoundError:
            pass

    @property
    def turns(self) -> int:
        return sum(1 for m in self.messages if m["role"] == "user")


def list_all() -> tuple[list[Conversation], int]:
    convs, broken = [], 0
    for name in os.listdir(_dir()):
        if not name.endswith(".dat"):
            continue
        try:
            with open(os.path.join(_dir(), name), "rb") as fh:
                convs.append(Conversation.from_dict(json.loads(crypto.decrypt(fh.read(), _secret()))))
        except Exception:
            broken += 1  # 其他主机拷来 / 损坏, 本机无法解密
    convs.sort(key=lambda c: c.updated, reverse=True)
    return convs, broken


# ==================================================================== 上下文
def _read_file(path: str, limit: int) -> str:
    path = path.strip().strip('"')
    if os.path.isdir(path):
        raise ValueError("请指定文件; 目录请使用「批量溯源分析 (导入外部日志)」")
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        if size > limit:
            fh.seek(size - limit)
        raw = fh.read()
    text = raw.decode("utf-8", "replace")
    if path.lower().endswith(".json"):
        try:
            text = json.dumps(json.loads(text), ensure_ascii=False, indent=1)
        except ValueError:
            pass
    head = f"===== 文件: {path} ({size} 字节{', 仅保留末尾 ' + str(limit) + ' 字节' if size > limit else ''}) =====\n"
    return head + text


def session_context(ctx) -> str:
    parts = []
    batch = (ctx.store.ai or {}).get("batch") if ctx else None
    if batch:
        slim = {k: v for k, v in batch.items() if k not in ("usage", "events")}
        parts.append("===== 本次 AI 溯源结论 =====\n" + json.dumps(slim, ensure_ascii=False, indent=1))
    findings = sorted(getattr(ctx.store, "findings", []) or [], key=lambda f: -f.severity)[:80] if ctx else []
    if findings:
        lines = []
        for f in findings:
            d = f.to_dict() if hasattr(f, "to_dict") else dict(f.__dict__)
            lines.append(f"[{d.get('severity')}] {d.get('module', '')} | {d.get('title', '')} | {str(d.get('detail', ''))[:300]}")
        parts.append("===== 本地检测告警 (按严重度前 80 条) =====\n" + "\n".join(lines))
    chains = (getattr(ctx.store, "extra", {}) or {}).get("chains") if ctx else None
    if chains:
        parts.append("===== 本地规则攻击链 =====\n" + json.dumps(chains[:8], ensure_ascii=False, indent=1)[:12000])
    sysinfo = getattr(ctx.store, "sysinfo", None) if ctx else None
    if sysinfo:
        parts.append("===== 主机信息 =====\n" + json.dumps(sysinfo, ensure_ascii=False)[:1500])
    return "\n\n".join(parts)


# ==================================================================== 对话引擎
class ChatEngine:
    def __init__(self, cfg: AIConfig, ctx=None):
        self.cfg = cfg
        self.ctx = ctx
        self.client = LLMClient(cfg)
        self.budget = max(cfg.chunk_chars * 2, 16000)

    def _desensitizer(self):
        if not self.cfg.desensitize:
            return Passthrough()
        users = []
        if self.ctx is not None and not getattr(self.ctx, "is_win", True):
            try:
                from ..detect import common as cm
                users = [u["name"] for u in cm.linux_users()]
            except Exception:
                users = []
        return Desensitizer(users)

    def _window(self, conv: Conversation) -> list[dict]:
        """从最新一轮往前保留历史, 控制总长度; 至少保留最后一条 user"""
        room = self.budget - min(len(conv.context), self.budget // 2)
        picked, used = [], 0
        for m in reversed(conv.messages):
            n = len(m["content"])
            if picked and used + n > room:
                break
            picked.append(m)
            used += n
        picked.reverse()
        while picked and picked[0]["role"] != "user":
            picked.pop(0)
        return picked

    def ask(self, conv: Conversation, question: str) -> str:
        conv.messages.append({"role": "user", "content": question, "time": _now()})
        ds = self._desensitizer()
        system = SYSTEM
        if conv.context:
            ctx_text = conv.context[-(self.budget // 2):]
            system += "\n\n【分析上下文】(来源: " + (conv.context_label or "用户提供") + ")\n" + ds.mask(ctx_text)
        window = self._window(conv)
        sent = [{"role": m["role"], "content": ds.mask(m["content"])} for m in window]
        try:
            reply = self.client.converse(system, sent)
        except BaseException:
            conv.messages.pop()
            raise
        reply = ds.restore(reply).strip()
        conv.messages.append({"role": "assistant", "content": reply, "time": _now()})
        conv.model = self.cfg.model
        if conv.title == "新对话" and conv.turns == 1:
            conv.title = question.replace("\n", " ")[:24]
        conv.save()
        return reply


# ==================================================================== 终端交互
def _read_input() -> str | None:
    try:
        line = input(console.paint("\n  你 ➤ ", console.C.BOLD, console.C.GREEN))
    except EOFError:
        return None
    if line.strip() != '"""':
        return line.strip()
    buf = []
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if ln.strip() == '"""':
            break
        buf.append(ln)
    return "\n".join(buf).strip()


def _print_msg(m: dict):
    if m["role"] == "user":
        console.out(f"\n  你 ({m.get('time', '')[11:16]})", console.C.BOLD, console.C.GREEN)
        for ln in m["content"].splitlines():
            console.out("    " + ln)
    else:
        console.out(f"\n  AI ({m.get('time', '')[11:16]})", console.C.BOLD, console.C.CYAN)
        for ln in m["content"].splitlines():
            console.out("    " + ln)


def _export(conv: Conversation, ctx) -> str:
    base = ctx.path("ai") if ctx is not None and hasattr(ctx, "path") else _dir()
    if not os.path.isdir(base):
        base = os.path.dirname(base)
    safe = "".join(ch for ch in conv.title if ch not in '\\/:*?"<>|').strip()[:40] or "对话"
    p = os.path.join(base, f"AI对话_{safe}_{conv.id}.md")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(f"# {conv.title}\n\n- 创建: {conv.created}\n- 更新: {conv.updated}\n- 模型: {conv.model}\n")
        if conv.context_label:
            fh.write(f"- 上下文: {conv.context_label} ({len(conv.context)} 字符)\n")
        for m in conv.messages:
            who = "你" if m["role"] == "user" else "AI"
            fh.write(f"\n## {who}  ({m.get('time', '')})\n\n{m['content']}\n")
    return p


def _pick_context(ctx) -> tuple[str, str] | None:
    has_session = bool(ctx is not None and (ctx.store.ai.get("batch") or ctx.store.findings))
    console.out("   1. 空白对话 (自由提问)")
    console.out("   2. 基于本次会话的溯源结论 + 本地告警" + ("" if has_session else "  (本次会话暂无结果)"),
                *(() if has_session else (console.C.DIM,)))
    console.out("   3. 挂载文件 (batch_result.json / session.json / 任意日志, 多个用 ; 分隔)")
    console.out("   0. 取消")
    ch = console.ask("上下文", "1")
    if ch == "1":
        return "", ""
    if ch == "2":
        if not has_session:
            console.warn("本次会话没有溯源结果或告警, 可先运行检测 / AI 批量溯源, 或选择 3 挂载导出的 batch_result.json")
            return None
        return session_context(ctx), "本次会话溯源结论"
    if ch == "3":
        paths = [p.strip() for p in console.ask("文件路径").split(";") if p.strip()]
        texts, names = [], []
        per = max(200_000 // max(len(paths), 1), 20_000)
        for p in paths:
            try:
                texts.append(_read_file(p, per))
                names.append(os.path.basename(p.strip().strip('"')))
            except (OSError, ValueError) as e:
                console.err(f"{p}: {e}")
        if not texts:
            return None
        return "\n\n".join(texts), "文件: " + ", ".join(names)
    return None


def chat_loop(conv: Conversation, ctx=None) -> str:
    """返回 'back' 回列表, 'new' 新建"""
    cfg = AIConfig.load()
    engine = ChatEngine(cfg, ctx)
    console.section(f"AI 对话: {conv.title}")
    console.dim(f"模型 {cfg.model}  脱敏 {'开' if cfg.desensitize else '关'}  上下文: {conv.context_label or '无'}"
                + (f" ({len(conv.context)} 字符)" if conv.context else ""))
    console.dim("输入 /help 查看命令, /q 返回列表, Ctrl+C 取消正在进行的请求")
    for m in conv.messages[-12:]:
        _print_msg(m)
    if len(conv.messages) > 12:
        console.dim(f"(仅显示最近 12 条, 共 {len(conv.messages)} 条; /export 可导出完整记录)")
    while True:
        try:
            text = _read_input()
        except KeyboardInterrupt:
            console.out("")
            return "back"
        if text is None:
            return "back"
        if not text:
            continue
        if text.startswith("/"):
            cmd, _, arg = text.partition(" ")
            cmd = cmd.lower()
            if cmd in ("/q", "/quit", "/exit", "/back"):
                return "back"
            if cmd == "/help":
                console.out(HELP, console.C.DIM)
            elif cmd == "/new":
                return "new"
            elif cmd == "/title":
                if arg.strip():
                    conv.title = arg.strip()[:60]
                    conv.save()
                    console.ok("已重命名")
                else:
                    console.warn("用法: /title 新名称")
            elif cmd == "/ctx":
                if conv.context:
                    console.dim(f"来源: {conv.context_label}, {len(conv.context)} 字符, 前 1500 字符预览:")
                    console.out(conv.context[:1500], console.C.DIM)
                else:
                    console.dim("本对话未挂载上下文")
            elif cmd == "/attach":
                try:
                    add = _read_file(arg, 200_000)
                    conv.context = (conv.context + "\n\n" + add).strip()
                    name = os.path.basename(arg.strip().strip('"'))
                    conv.context_label = (conv.context_label + ", " if conv.context_label else "文件: ") + name
                    conv.save()
                    console.ok(f"已追加到上下文, 当前 {len(conv.context)} 字符")
                except (OSError, ValueError) as e:
                    console.err(str(e))
            elif cmd == "/undo":
                while conv.messages and conv.messages[-1]["role"] == "assistant":
                    conv.messages.pop()
                if conv.messages and conv.messages[-1]["role"] == "user":
                    conv.messages.pop()
                conv.save()
                console.ok("已撤销上一轮")
            elif cmd == "/clear":
                if console.confirm("清空本对话全部消息 (保留上下文)?", False):
                    conv.messages = []
                    conv.save()
                    console.ok("已清空")
            elif cmd == "/export":
                try:
                    console.ok("已导出: " + _export(conv, ctx))
                except OSError as e:
                    console.err(f"导出失败: {e}")
            else:
                console.warn("未知命令, 输入 /help 查看")
            continue
        console.dim("AI 思考中... (Ctrl+C 取消)")
        t0 = time.time()
        try:
            reply = engine.ask(conv, text)
        except KeyboardInterrupt:
            console.warn("已取消本轮请求")
            continue
        except AIError as e:
            console.err(f"AI 调用失败: {e}")
            continue
        _print_msg(conv.messages[-1])
        console.dim(f"耗时 {time.time() - t0:.1f}s")


def new_conversation(ctx=None, context: tuple[str, str] | None = None) -> Conversation | None:
    if context is None:
        console.section("新建对话")
        context = _pick_context(ctx)
        if context is None:
            return None
    title = console.ask("对话名称 (回车自动用首个问题命名)", "")
    conv = Conversation(title or "新对话", context[0], context[1])
    conv.save()
    return conv


def menu(ctx=None):
    cfg = AIConfig.load()
    if not cfg.ready:
        console.warn("AI 尚未配置, 请先进入「AI 配置」填写 base_url / api_key / model")
        console.pause()
        return
    while True:
        convs, broken = list_all()
        console.section("AI 对话管理")
        if not convs:
            console.dim("暂无历史对话")
        for i, c in enumerate(convs[:30], 1):
            ctx_tag = f"  [{c.context_label[:18]}]" if c.context_label else ""
            console.out(f"   {i:>2}. {c.title[:30]:<30}  {c.turns:>3} 轮  {c.updated}{ctx_tag}")
        if len(convs) > 30:
            console.dim(f"(仅显示最近 30 个, 共 {len(convs)} 个)")
        if broken:
            console.dim(f"{broken} 个对话文件无法解密 (来自其他主机或已损坏), 已忽略")
        console.out("\n   编号 打开对话   N 新建   R 编号 重命名   D 编号 删除 (可 D 1,3,5)   X 清空全部   0 返回")
        raw = console.ask("选择")
        if console.STDIN_CLOSED:
            return
        cmd, _, arg = raw.strip().partition(" ")
        cmd = cmd.lower()
        if cmd in ("0", "q", ""):
            return
        if cmd.isdigit() and 1 <= int(cmd) <= len(convs):
            nxt = chat_loop(convs[int(cmd) - 1], ctx)
            while nxt == "new":
                conv = new_conversation(ctx)
                nxt = chat_loop(conv, ctx) if conv else "back"
        elif cmd == "n":
            conv = new_conversation(ctx)
            nxt = chat_loop(conv, ctx) if conv else "back"
            while nxt == "new":
                conv = new_conversation(ctx)
                nxt = chat_loop(conv, ctx) if conv else "back"
        elif cmd == "r":
            if arg.strip().isdigit() and 1 <= int(arg) <= len(convs):
                c = convs[int(arg) - 1]
                name = console.ask("新名称", c.title)
                c.title = name[:60]
                c.save()
                console.ok("已重命名")
            else:
                console.warn("用法: R 编号")
        elif cmd == "d":
            idx = [int(x) for x in arg.replace("，", ",").split(",") if x.strip().isdigit()]
            targets = [convs[i - 1] for i in idx if 1 <= i <= len(convs)]
            if not targets:
                console.warn("用法: D 编号 或 D 1,3,5")
                continue
            for c in targets:
                console.dim(f"- {c.title}")
            if console.confirm(f"确认删除以上 {len(targets)} 个对话?", False):
                for c in targets:
                    c.delete()
                console.ok("已删除")
        elif cmd == "x":
            if convs and console.confirm(f"确认删除全部 {len(convs)} 个对话? 不可恢复", False):
                for c in convs:
                    c.delete()
                console.ok("已全部删除")
        else:
            console.warn("无效选择")


def followup_after_batch(ctx):
    """批量溯源完成后直接带结论进入追问"""
    if not console.confirm("是否基于本次溯源结论继续向 AI 追问?", False):
        return
    conv = Conversation("溯源追问 " + time.strftime("%m-%d %H:%M"), session_context(ctx), "本次会话溯源结论")
    conv.save()
    nxt = chat_loop(conv, ctx)
    while nxt == "new":
        c = new_conversation(ctx)
        nxt = chat_loop(c, ctx) if c else "back"
