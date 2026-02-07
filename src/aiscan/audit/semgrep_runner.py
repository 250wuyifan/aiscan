"""
Semgrep 静态分析 — 执行 Semgrep 扫描并返回结果
"""

from __future__ import annotations

import json
import logging
import subprocess
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Semgrep 规则文件所在目录
_RULES_DIR = Path(__file__).resolve().parent / "rules"

# 语言文件扩展名
JS_EXTS = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}
PY_EXTS = {".py"}
JAVA_EXTS = {".java"}


def detect_primary_language(root: Path) -> str:
    """检测项目主要编程语言"""
    js_cnt = py_cnt = java_cnt = 0

    for f in root.rglob("*"):
        if not f.is_file():
            continue
        suffix = f.suffix
        if suffix in JS_EXTS:
            js_cnt += 1
        elif suffix in PY_EXTS:
            py_cnt += 1
        elif suffix in JAVA_EXTS:
            java_cnt += 1

    if java_cnt >= js_cnt and java_cnt >= py_cnt and java_cnt > 0:
        return "java"
    elif js_cnt >= py_cnt and js_cnt > 0:
        return "js"
    else:
        return "py"


def get_semgrep_config(lang: str) -> Path:
    """获取对应语言的 Semgrep 规则文件路径"""
    config_path = _RULES_DIR / f"semgrep-security-{lang}.yml"
    if not config_path.exists():
        logger.warning("未找到 %s 的 Semgrep 规则，回退到 Python", lang)
        config_path = _RULES_DIR / "semgrep-security-py.yml"
    return config_path


def run_semgrep(
    code_root: Path,
    config: Path | None = None,
    lang: str | None = None,
) -> list[dict[str, Any]]:
    """
    执行 Semgrep 扫描。

    Args:
        code_root: 目标代码目录
        config: Semgrep 规则文件路径（可选，自动按语言检测）
        lang: 语言（可选，自动检测）

    Returns:
        Semgrep findings 列表
    """
    if lang is None:
        lang = detect_primary_language(code_root)

    if config is None:
        config = get_semgrep_config(lang)

    results_file = Path(tempfile.mktemp(suffix=".json"))

    cmd = [
        "semgrep",
        "--config",
        str(config),
        "--json",
        "--output",
        str(results_file),
        str(code_root),
    ]

    logger.info("执行 Semgrep: %s", " ".join(cmd))

    try:
        completed = subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            timeout=300,
        )
        if completed.returncode not in (0, 1):
            logger.error("Semgrep 错误输出: %s", completed.stderr)
            raise RuntimeError(f"Semgrep 执行失败 (exit={completed.returncode})")

        if results_file.exists():
            data = json.loads(results_file.read_text())
            findings = data.get("results", [])
            logger.info("Semgrep 发现 %d 条命中", len(findings))
            return findings
        else:
            logger.warning("Semgrep 结果文件不存在")
            return []

    except FileNotFoundError:
        logger.error(
            "未找到 semgrep 命令。请安装: pip install semgrep"
        )
        raise RuntimeError(
            "semgrep 未安装。请运行: pip install semgrep"
        )
    finally:
        if results_file.exists():
            results_file.unlink()


def is_in_test_dir(rel_path: str | Path) -> bool:
    """判断路径是否在测试目录中"""
    parts = Path(rel_path).parts
    return any("test" in part.lower() for part in parts)
