# -*- coding: utf-8 -*-
"""
blueops.ai.client —— 多协议大模型客户端 (纯标准库 urllib, 无第三方 SDK)
功能: openai    —— OpenAI Chat Completions 兼容 (OpenAI/DeepSeek/Kimi/混元/千帆v2/方舟/vLLM/Ollama/OneAPI)
      anthropic —— Anthropic Messages API (Claude)
      dashscope —— 阿里云通义千问 DashScope 原生协议
      zhipu     —— 智谱 GLM 官方协议 (支持 id.secret 形式 API Key 自动签发 JWT)
      统一接口 chat(system, user) -> str; 429/5xx 指数退避重试; 支持 HTTPS_PROXY 环境变量与内网自签证书 (verify_ssl=False)
依赖: 标准库
适配: Windows / Linux
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import ssl
import time
import urllib.error
import urllib.request

from .config import AIConfig


class AIError(Exception):
    pass


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def zhipu_token(api_key: str, ttl: int = 3600) -> str:
    if "." not in api_key:
        return api_key
    kid, secret = api_key.split(".", 1)
    now = int(time.time() * 1000)
    header = {"alg": "HS256", "sign_type": "SIGN"}
    payload = {"api_key": kid, "exp": now + ttl * 1000, "timestamp": now}
    seg = _b64url(json.dumps(header, separators=(",", ":")).encode()) + "." + _b64url(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret.encode(), seg.encode(), hashlib.sha256).digest()
    return seg + "." + _b64url(sig)


class LLMClient:
    def __init__(self, cfg: AIConfig):
        self.cfg = cfg
        self.ctx = ssl.create_default_context()
        if not cfg.verify_ssl:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self.usage = {"requests": 0, "prompt_chars": 0, "completion_chars": 0}

    # ---------------------------------------------------------------- 请求构造
    def _build(self, system: str, messages: list[dict]) -> tuple[str, dict, dict]:
        c = self.cfg
        base = c.base_url.rstrip("/")
        msgs = [{"role": m["role"], "content": m["content"]} for m in messages if m.get("role") in ("user", "assistant")]
        if c.protocol == "anthropic":
            url = base + ("/messages" if base.endswith("/v1") else "/v1/messages")
            headers = {"x-api-key": c.api_key, "anthropic-version": "2023-06-01"}
            body = {"model": c.model, "max_tokens": c.max_tokens, "temperature": c.temperature, "system": system, "messages": msgs}
        elif c.protocol == "dashscope":
            url = base + "/services/aigc/text-generation/generation"
            headers = {"Authorization": f"Bearer {c.api_key}"}
            body = {"model": c.model, "input": {"messages": [{"role": "system", "content": system}] + msgs},
                    "parameters": {"result_format": "message", "temperature": c.temperature, "max_tokens": c.max_tokens}}
        else:  # openai / zhipu (智谱 v4 与 OpenAI 结构一致, 仅鉴权不同)
            url = base if base.endswith("/chat/completions") else base + "/chat/completions"
            token = zhipu_token(c.api_key) if c.protocol == "zhipu" else c.api_key
            headers = {"Authorization": f"Bearer {token}"}
            body = {"model": c.model, "temperature": c.temperature, "max_tokens": c.max_tokens, "stream": False,
                    "messages": [{"role": "system", "content": system}] + msgs}
        headers.update({"Content-Type": "application/json", "User-Agent": "BlueOps/1.0"})
        return url, headers, body

    @staticmethod
    def _extract(protocol: str, data: dict) -> str:
        if protocol == "anthropic":
            return "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
        if protocol == "dashscope":
            out = data.get("output", {})
            if out.get("choices"):
                return out["choices"][0]["message"]["content"]
            return out.get("text", "")
        ch = data.get("choices") or []
        if not ch:
            raise AIError(f"响应缺少 choices: {json.dumps(data, ensure_ascii=False)[:300]}")
        msg = ch[0].get("message") or {}
        content = msg.get("content") or ""
        if content.strip():
            return content
        finish = ch[0].get("finish_reason")
        reasoning = msg.get("reasoning_content") or msg.get("reasoning") or ""
        if "{" in reasoning:
            return reasoning
        if finish == "length":
            raise AIError("模型输出被截断 (finish_reason=length): 推理模型的思考过程耗尽了 max_tokens。"
                          "请在 AI 配置中改用非推理模型 (如 deepseek-chat), 或调大 max_tokens")
        raise AIError(f"模型返回空内容 (finish_reason={finish})")

    @staticmethod
    def _finish_reason(protocol: str, data: dict) -> str:
        if protocol == "anthropic":
            return "length" if data.get("stop_reason") == "max_tokens" else str(data.get("stop_reason") or "")
        if protocol == "dashscope":
            ch = (data.get("output") or {}).get("choices") or [{}]
            return str(ch[0].get("finish_reason") or "")
        ch = data.get("choices") or [{}]
        return str(ch[0].get("finish_reason") or "")

    # ---------------------------------------------------------------- 调用
    def chat(self, system: str, user: str, retries: int = 3) -> str:
        return self.converse(system, [{"role": "user", "content": user}], retries)

    def converse(self, system: str, messages: list[dict], retries: int = 3) -> str:
        """多轮对话: messages 为 [{"role": "user"|"assistant", "content": str}, ...], 最后一条应为 user"""
        if not self.cfg.ready:
            raise AIError("AI 未配置, 请先在「AI 配置」中填写 base_url / api_key / model")
        url, headers, body = self._build(system, messages)
        user = "".join(m.get("content", "") for m in messages)
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        last = ""
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=raw, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.cfg.timeout, context=self.ctx) as resp:
                    data = json.loads(resp.read().decode("utf-8", "replace"))
                self.last_finish = self._finish_reason(self.cfg.protocol, data)
                text = self._extract(self.cfg.protocol, data)
                self.usage["requests"] += 1
                self.usage["prompt_chars"] += len(system) + len(user)
                self.usage["completion_chars"] += len(text)
                return text
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:500]
                last = f"HTTP {e.code}: {detail}"
                if e.code in (400, 401, 403, 404):
                    raise AIError(last) from None
            except (urllib.error.URLError, TimeoutError, ConnectionError, ssl.SSLError) as e:
                last = f"网络错误: {getattr(e, 'reason', e)}"
            except json.JSONDecodeError:
                last = "响应不是有效 JSON (检查 base_url 是否正确)"
            if attempt < retries:
                time.sleep(min(2 ** attempt * 3, 30))
        raise AIError(last)

    def test(self) -> str:
        return self.chat("你是连通性测试助手。", "只回复四个字: 连接成功", retries=0)
