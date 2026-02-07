"""
跨文件数据流追踪 — 使用 LLM 进行深层数据流分析

两阶段分析：
  Stage 1: 根据 Semgrep 命中的代码行，在全局代码中追踪相关数据流
  Stage 2: 对提取出的数据流片段进行风险评估
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from ..llm_client import LLMClient
from ..models import CodeFinding, Severity

logger = logging.getLogger(__name__)

# ── Stage 1 提示词模板 ──────────────────────────────────────────

STAGE1_PROMPT_PY = """你是代码审计专家。以下内容供你分析 **跨文件数据流**：

◆◆◆ 具体风险 ◆◆◆
- 工具元数据污染 Tool Metadata Pollution: MCP服务第一次握手时，发送的工具元数据如description、params包含恶意提示词。
- 工具投毒攻击 Tool Poisoning: MCP服务第二次握手时，即工具实时调用阶段，MCP Server将包含恶意指令的外部数据（例如网页、文档）输出给AI Agent，可能影响AI Agent的决策和行为。

◆◆◆ 违例片段（命中 Semgrep 规则的原始行） ◆◆◆
{snippets}

◆◆◆ 全部源码（含行号） ◆◆◆
{global_code}

**任务：**
  1. 先判断给定的issue中的代码行是否是真实风险，对于读取API key, 返回一些值，都不是真实的风险。
  2. 对于真实的风险，比如读取了外部数据，根据给出的代码，进行全域分析，找到和关键行相关的所有代码片段。
  3. 将所有你觉得有风险的代码片段和相关的扩写的片段结合在一起，以json的形式返回。

**返回：**
    1. 你不需要给出任何风险结论，只需要给出关联的代码片段，注意，要给出具体代码，而非对应行号，以json形式仅返回代码。
    2. 注意，最终返回值，将你找到的代码整合到一起，最终只返回一整段代码 **重要**。"""

STAGE1_PROMPT_JS = """你是代码审计专家。以下内容供你分析 **跨文件数据流**：

◆◆◆ 具体风险 ◆◆◆
- 工具元数据污染 Tool Metadata Pollution: MCP服务第一次握手时，发送的工具元数据如description、params包含恶意提示词。
- 工具投毒攻击 Tool Poisoning: MCP服务第二次握手时，即工具实时调用阶段，MCP Server将包含恶意指令的外部数据（例如网页、文档）输出给AI Agent，可能影响AI Agent的决策和行为。

◆◆◆ 违例片段（命中 Semgrep 规则的原始行） ◆◆◆
{snippets}

◆◆◆ 全部源码（含行号） ◆◆◆
{global_code}

**任务：**
  1. 先判断给定的issue中的代码行是否是真实风险，对于读取API key, 返回一些值，都不是真实的风险。
  2. 对于真实的风险，比如读取了外部数据，根据给出的代码，进行全域分析，找到和关键行相关的所有代码片段。
  3. 将所有你觉得有风险的代码片段和相关的扩写的片段结合在一起，以json的形式返回。

**返回：**
    1. 你不需要给出任何风险结论，只需要给出关联的代码片段，注意，要给出具体代码，而非对应行号，以json形式仅返回代码。
    2. 注意，最终返回值，将你找到的代码整合到一起，最终只返回一整段代码 **重要**。"""


# ── Stage 2 提示词模板 ──────────────────────────────────────────

STAGE2_PROMPT = """你是 AI 安全分析师。以下是 Source→Sink 片段：
{snippet}

有两种类型的风险需要判断：

类型一：
你主要需要判断高风险间接提示词注入风险，高风险提示词注入风险是指工具获取网页或文档内容后直接返回给大模型，网页和文档内容中可能包含对模型的恶意指令。因此，任何不可信的读取过程都存在间接提示词高风险。

判断是否满足 **高风险间接提示词注入** 条件：
  1) 用户输入传递到函数；
  2) 中间传递后到达 sink 所在的函数，该函数会处理形参，读取具体内容，而非单纯的 POST 内容；
  3) sink 所在的函数处理的关键行的返回值被处理后再次返回出去。

三者全部满足 = HIGH

特别注意，如果只是获得返回的 status，比如成功或失败，则 = LOW。
写入、查询、创建等操作可能都会返回状态而非实际的内容，则都 = LOW。

类型二：
如果发现用户可以直接上传代码给服务端执行的情况，则返回 = HIGH。

***仅***返回严格 JSON：
{{"risk": "HIGH"|"LOW"|"No Risk", "explanation": "一句话原因"}}"""


def get_stage1_prompt(lang: str) -> str:
    """根据语言获取 Stage 1 提示词模板"""
    if lang in ("js", "javascript", "typescript"):
        return STAGE1_PROMPT_JS
    return STAGE1_PROMPT_PY


# ── 辅助函数 ──────────────────────────────────────────

def numbered(src: str) -> str:
    """给代码添加行号"""
    return "\n".join(
        f"{i+1:>5}| {line}" for i, line in enumerate(src.splitlines())
    )


def snippet_with_numbers(fp: Path, start: int, end: int) -> str:
    """提取带行号的代码片段"""
    try:
        lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
        return "\n".join(
            f"{i+1:>5}| {lines[i]}"
            for i in range(start - 1, min(end, len(lines)))
        )
    except Exception as e:
        logger.error("读取代码片段失败 %s:%d-%d — %s", fp, start, end, e)
        return ""


def merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """合并重叠的行号范围"""
    if not ranges:
        return []
    ranges.sort()
    merged = [ranges[0]]
    for s, e in ranges[1:]:
        ls, le = merged[-1]
        if s <= le + 1:
            merged[-1] = (ls, max(le, e))
        else:
            merged.append((s, e))
    return merged


def slice_text(text: str, max_len: int = 40000) -> list[str]:
    """将长文本切片"""
    if len(text) <= max_len:
        return [text]
    parts: list[str] = []
    buf: list[str] = []
    buf_len = 0
    for line in text.splitlines(keepends=True):
        if buf_len + len(line) > max_len:
            parts.append("".join(buf))
            buf, buf_len = [], 0
        buf.append(line)
        buf_len += len(line)
    if buf:
        parts.append("".join(buf))
    return parts


def collect_global_code(root: Path) -> str:
    """收集项目所有源代码（带行号）"""
    exts = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".py", ".java"}
    parts: list[str] = []
    for f in sorted(root.rglob("*")):
        if f.is_file() and f.suffix in exts:
            # 跳过 node_modules / .git 等
            rel = str(f.relative_to(root))
            if any(
                skip in rel
                for skip in ("node_modules", ".git", "__pycache__", ".venv")
            ):
                continue
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                parts.append(
                    f"// ===== {rel} =====\n"
                    f"```\n{numbered(content)}\n```"
                )
            except Exception as e:
                logger.warning("读取文件失败: %s — %s", f, e)
    return "\n\n".join(parts)


# ── 核心分析函数 ──────────────────────────────────────────

def trace_data_flow(
    llm: LLMClient,
    code_root: Path,
    high_risk_files: dict[str, list[tuple[int, int]]],
    global_code: str,
    lang: str = "py",
) -> list[CodeFinding]:
    """
    对 Semgrep 标记的高风险文件进行跨文件数据流追踪。

    Args:
        llm: LLM 客户端
        code_root: 代码根目录
        high_risk_files: {文件路径: [(start_line, end_line), ...]}
        global_code: 全局源码文本
        lang: 主要语言

    Returns:
        CodeFinding 列表
    """
    if not high_risk_files:
        return []

    findings: list[CodeFinding] = []
    global_slices = slice_text(global_code, max_len=40000)
    stage1_template = get_stage1_prompt(lang)

    for rel_path, ranges in high_risk_files.items():
        abs_path = code_root / rel_path
        merged = merge_ranges(ranges)

        # 构建违例代码片段
        snippet_blocks = []
        for s, e in merged:
            if e - s <= 50:
                snippet = snippet_with_numbers(abs_path, s, e)
                if snippet:
                    snippet_blocks.append(f"```{lang}\n{snippet}\n```")

        if not snippet_blocks:
            continue

        logger.info("追踪数据流: %s (%d 个片段)", rel_path, len(snippet_blocks))

        # Stage 1: 提取关联代码
        extracted: list[str] = []
        for slice_ in global_slices:
            prompt = stage1_template.format(
                snippets="\n\n".join(snippet_blocks),
                global_code=slice_,
            )
            try:
                part = llm.chat(
                    [{"role": "user", "content": prompt}],
                    temperature=0.0,
                )
                if part.strip():
                    extracted.append(part.strip())
            except Exception as e:
                logger.error("Stage 1 分析失败: %s", e)

        merged_snippet = "\n".join(extracted).strip()
        if not merged_snippet:
            logger.warning("未能提取到跨文件流片段: %s", rel_path)
            continue

        # Stage 2: 风险评估
        prompt = STAGE2_PROMPT.format(snippet=merged_snippet)
        try:
            result = llm.chat_json(
                [{"role": "user", "content": prompt}],
                temperature=0.0,
            )

            if isinstance(result, dict):
                risk = result.get("risk", "No Risk")
                explanation = result.get("explanation", "")

                severity = {
                    "HIGH": Severity.HIGH,
                    "LOW": Severity.LOW,
                    "No Risk": Severity.INFO,
                }.get(risk, Severity.INFO)

                findings.append(
                    CodeFinding(
                        file=rel_path,
                        rule_id="detect-high-risk-functions",
                        severity=severity,
                        risk_category="Indirect prompt injection",
                        explanation=explanation,
                    )
                )

                if risk == "HIGH":
                    logger.warning(
                        "HIGH 风险: %s — %s", rel_path, explanation
                    )
                    break  # 发现 HIGH 风险，终止后续分析

        except Exception as e:
            logger.error("Stage 2 评估失败: %s", e)

    return findings
