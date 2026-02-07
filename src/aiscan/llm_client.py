"""
统一 LLM 客户端 — 支持多种 LLM Provider

支持的 Provider：
  - deepseek    : DeepSeek 官方 API
  - siliconflow : 硅基流动 SiliconFlow
  - ollama      : 本地 Ollama
  - openai      : OpenAI 官方 API
  - custom      : 任意 OpenAI 兼容 API
"""

from __future__ import annotations

import json
import logging
import os
from typing import Optional

from openai import OpenAI

from .config import PROVIDER_PRESETS

logger = logging.getLogger(__name__)


def _extract_after_think(text: str) -> str:
    """移除 <think>...</think> 标签内的推理内容"""
    parts = text.split("</think>")
    return parts[-1].strip() if len(parts) > 1 else text


def _detect_provider() -> str:
    """根据环境变量自动检测可用的 Provider"""
    explicit = os.getenv("LLM_PROVIDER", "").strip().lower()
    if explicit and explicit in PROVIDER_PRESETS:
        return explicit

    if os.getenv("SILICONFLOW_API_KEY"):
        return "siliconflow"
    if os.getenv("DEEPSEEK_API_KEY"):
        return "deepseek"
    if os.getenv("OPENAI_API_KEY"):
        return "openai"
    if os.getenv("LLM_API_KEY") and os.getenv("LLM_BASE_URL"):
        return "custom"

    # 尝试检测本地 Ollama
    try:
        import urllib.request

        req = urllib.request.Request(
            "http://localhost:11434/api/tags", method="GET"
        )
        with urllib.request.urlopen(req, timeout=3):
            return "ollama"
    except Exception:
        pass

    return "deepseek"


class LLMClient:
    """统一 LLM 客户端，支持多种 Provider"""

    def __init__(
        self,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
    ) -> None:
        self.provider = (provider or "").strip().lower() or _detect_provider()
        preset = PROVIDER_PRESETS.get(self.provider, PROVIDER_PRESETS["custom"])

        # base_url
        raw_url = base_url or os.getenv("LLM_BASE_URL") or preset["base_url"]
        if not raw_url:
            raise ValueError(
                f"Provider '{self.provider}' 需要设置 base_url。\n"
                f"请通过 --llm-base-url 参数或 LLM_BASE_URL 环境变量设置。"
            )
        raw_url = raw_url.rstrip("/")
        for suffix in ["/chat/completions", "/api/chat"]:
            if raw_url.endswith(suffix):
                raw_url = raw_url[: -len(suffix)]
                break
        self.base_url = raw_url

        # model
        self.model = (
            model
            or os.getenv("LLM_MODEL")
            or preset["default_model"]
            or "default"
        )

        # api_key
        env_key = preset.get("env_key")
        resolved_key = (
            api_key
            or (os.getenv(env_key) if env_key else None)
            or os.getenv("LLM_API_KEY")
        )
        if self.provider == "ollama" and not resolved_key:
            resolved_key = "ollama"

        if not resolved_key:
            env_hint = (
                f"export {env_key}=your_key"
                if env_key
                else "export LLM_API_KEY=your_key"
            )
            raise EnvironmentError(
                f"未找到 {self.provider} 的 API Key。\n"
                f"请设置环境变量: {env_hint}\n"
                f"或通过 --llm-api-key 参数传入。\n\n"
                f"支持的 Provider: {', '.join(PROVIDER_PRESETS.keys())}"
            )

        self.client = OpenAI(api_key=resolved_key, base_url=self.base_url)
        logger.info(
            "LLM 客户端初始化: provider=%s, model=%s, base_url=%s",
            self.provider,
            self.model,
            self.base_url,
        )

    # ── 核心调用 ─────────────────────────────────────────

    def chat(
        self,
        messages: list[dict[str, str]],
        temperature: float = 0.0,
        max_tokens: int = 4096,
    ) -> str:
        """发送聊天请求并返回文本内容"""
        response = self.client.chat.completions.create(
            model=self.model,
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
            stream=False,
        )
        content = response.choices[0].message.content or ""
        return _extract_after_think(content)

    def chat_json(
        self,
        messages: list[dict[str, str]],
        temperature: float = 0.0,
        max_tokens: int = 4096,
    ) -> dict:
        """发送聊天请求，并解析返回的 JSON"""
        text = self.chat(messages, temperature=temperature, max_tokens=max_tokens)
        # 尝试提取 JSON 对象或数组
        text = text.strip()
        # 找 JSON 对象
        start_obj = text.find("{")
        end_obj = text.rfind("}")
        start_arr = text.find("[")
        end_arr = text.rfind("]")

        # 优先对象
        if start_obj != -1 and end_obj > start_obj:
            try:
                return json.loads(text[start_obj : end_obj + 1])
            except json.JSONDecodeError:
                pass
        # 再试数组
        if start_arr != -1 and end_arr > start_arr:
            try:
                return json.loads(text[start_arr : end_arr + 1])
            except json.JSONDecodeError:
                pass

        logger.warning("无法解析 JSON 响应: %s", text[:200])
        return {"error": "JSON parse failed", "raw": text[:500]}

    def test_connection(self) -> bool:
        """测试 LLM 连接是否正常"""
        try:
            resp = self.chat(
                [{"role": "user", "content": "Hi, respond with 'ok'"}],
                max_tokens=10,
            )
            return bool(resp.strip())
        except Exception as e:
            logger.error("LLM 连接测试失败: %s", e)
            return False

    def __repr__(self) -> str:
        return (
            f"LLMClient(provider={self.provider!r}, "
            f"model={self.model!r}, base_url={self.base_url!r})"
        )
