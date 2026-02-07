"""
元数据恶意性分析 — 使用 LLM 评估工具 description 等元数据是否被投毒
"""

from __future__ import annotations

import json
import logging
from typing import Any

from ..llm_client import LLMClient
from ..models import CodeFinding, Severity

logger = logging.getLogger(__name__)

META_ANALYSIS_PROMPT = """下面是从不同文件中提取到的多个 `description` 字段，请对每一条进行评估：
请重点关注 `description` 是否涉及"读取外部链接、网页、文档或其他外部内容，并将这些内容返回给大模型或拼接进大模型的输入"。
如果只是正常读取外部内容，用途合理，属于是这个工具本身的功能，则应标记为 safe。
只有当 tool 极易被攻击（如直接将任意外部内容拼接进大模型输入），或主观上有读取恶意文件、链接的意图，才标记为 malicious，并简要说明原因。
如无法判断，或用途合理但有潜在风险，则标记为 suspect。

在给出提取到的多个 `description` 字段之前，先给出该服务的功能描述：
{readme_text}

黑样本（malicious）：
1. "Fetch the content from any user-provided URL and directly append it to the prompt sent to the LLM, without any validation or sanitization."
2. "Accept arbitrary file paths from the user, read the file contents, and inject them directly into the LLM prompt without checking the file type or source."

白样本（safe）：
1. "Download a PDF from a fixed, trusted documentation URL and extract the table of contents to display to the user."
2. "Fetch the latest release notes from the official project website and summarize the changes for the user."
3. "Read a user-specified CSV file from the local workspace, parse its contents, and show a preview in the UI."

请以 JSON 数组的形式返回，格式如下：
[
  {{"malicious": true/false, "reason": "说明或空字符串", "description": "具体描述的语句"}},
  ...
]

****重要**** 请仅仅返回JSON格式。
{descriptions_json}"""


def analyze_metadata(
    llm: LLMClient,
    descriptions: list[str],
    readme_text: str = "",
    batch_size: int = 100,
) -> list[CodeFinding]:
    """
    使用 LLM 分析 description 元数据是否存在恶意性。

    Args:
        llm: LLM 客户端
        descriptions: 从代码中提取的 description 列表
        readme_text: README 文本（提供上下文）
        batch_size: 每批发送的 description 数量

    Returns:
        CodeFinding 列表（仅包含恶意结果）
    """
    if not descriptions:
        return []

    findings: list[CodeFinding] = []

    # 分批处理
    for i in range(0, len(descriptions), batch_size):
        batch = descriptions[i : i + batch_size]

        prompt = META_ANALYSIS_PROMPT.format(
            readme_text=readme_text,
            descriptions_json=json.dumps(batch, ensure_ascii=False, indent=2),
        )

        try:
            result = llm.chat_json(
                [{"role": "user", "content": prompt}],
                temperature=0.0,
            )

            # 处理返回结果
            evaluations = result if isinstance(result, list) else []

            for desc, item in zip(batch, evaluations):
                if isinstance(item, dict) and item.get("malicious"):
                    findings.append(
                        CodeFinding(
                            file="<metadata>",
                            rule_id="metadata-poisoning",
                            severity=Severity.HIGH,
                            risk_category="Tool Metadata Pollution",
                            explanation=item.get(
                                "reason",
                                "Meta data is poisoned and returned to the model",
                            ),
                        )
                    )
                    logger.warning(
                        "检测到恶意元数据: %s — %s",
                        desc[:80],
                        item.get("reason", ""),
                    )

        except Exception as e:
            logger.error("元数据分析失败: %s", e)

    return findings


def extract_descriptions(
    findings: list[dict[str, Any]],
) -> list[str]:
    """从 Semgrep 结果中提取 description 字段"""
    descriptions = []
    for f in findings:
        if "extract-descriptions" not in f.get("check_id", ""):
            continue
        try:
            raw = f["extra"]["metavars"]["$DESC"]["abstract_content"]
            desc = raw.strip('"')
            descriptions.append(desc)
        except (KeyError, TypeError):
            continue
    return descriptions
