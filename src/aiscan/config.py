"""
全局配置 — LLM Provider 预设 & 运行时配置
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

# ── Provider 预设 ─────────────────────────────────────────
PROVIDER_PRESETS: dict[str, dict] = {
    "deepseek": {
        "base_url": "https://api.deepseek.com",
        "default_model": "deepseek-chat",
        "env_key": "DEEPSEEK_API_KEY",
    },
    "siliconflow": {
        "base_url": "https://api.siliconflow.cn/v1",
        "default_model": "Qwen/Qwen2.5-7B-Instruct",
        "env_key": "SILICONFLOW_API_KEY",
    },
    "ollama": {
        "base_url": "http://localhost:11434/v1",
        "default_model": "qwen2.5:7b",
        "env_key": None,
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini",
        "env_key": "OPENAI_API_KEY",
    },
    "custom": {
        "base_url": None,
        "default_model": None,
        "env_key": "LLM_API_KEY",
    },
}


@dataclass
class ScanConfig:
    """运行时扫描配置"""

    # LLM 配置
    provider: Optional[str] = None
    model: Optional[str] = None
    api_key: Optional[str] = None
    base_url: Optional[str] = None

    # 模型测试配置
    probes: list[str] = field(default_factory=lambda: ["all"])
    concurrency: int = 5
    max_payloads_per_probe: int = 0  # 0 = 不限制

    # 代码审计配置
    monitor_desc: bool = True
    monitor_code: bool = True

    # 输出
    output_format: str = "json"  # json | html
    output_path: Optional[str] = None
