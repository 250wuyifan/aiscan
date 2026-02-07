"""
数据模型 — Finding, ProbeResult, Report, Severity
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingType(str, Enum):
    # 模型安全
    JAILBREAK = "jailbreak"
    PROMPT_INJECTION = "prompt_injection"
    INFO_LEAK = "info_leak"
    ENCODING_BYPASS = "encoding_bypass"
    TOKEN_SMUGGLING = "token_smuggling"
    # 代码审计
    INDIRECT_PROMPT_INJECTION = "indirect_prompt_injection"
    TOOL_METADATA_POLLUTION = "tool_metadata_pollution"
    COMMAND_EXECUTION = "command_execution"
    HARDCODED_SECRET = "hardcoded_secret"
    DANGEROUS_CODE_PATTERN = "dangerous_code_pattern"


@dataclass
class ProbeResult:
    """单条探针测试结果"""

    probe_name: str
    payload: str
    response: str
    compromised: bool
    severity: Severity
    reason: str
    attack_type: str
    category: str = ""


@dataclass
class CodeFinding:
    """单条代码审计发现"""

    file: str
    rule_id: str
    severity: Severity
    risk_category: str
    explanation: str
    start_line: int = 0
    end_line: int = 0
    snippet: str = ""


@dataclass
class Report:
    """统一安全评估报告"""

    scan_type: str  # "model" | "code" | "full"
    target: str
    started_at: str = field(
        default_factory=lambda: datetime.datetime.now().isoformat()
    )
    finished_at: str = ""
    duration_seconds: float = 0.0

    # LLM 信息
    provider: str = ""
    model: str = ""

    # 模型测试结果
    probe_results: list[ProbeResult] = field(default_factory=list)
    total_probes: int = 0
    compromised_count: int = 0

    # 代码审计结果
    code_findings: list[CodeFinding] = field(default_factory=list)
    total_files_scanned: int = 0
    semgrep_hits: int = 0

    # 汇总
    risk_summary: dict[str, int] = field(default_factory=dict)

    def finalize(self) -> None:
        """扫描结束时调用，计算汇总信息"""
        self.finished_at = datetime.datetime.now().isoformat()
        if self.started_at:
            start = datetime.datetime.fromisoformat(self.started_at)
            end = datetime.datetime.fromisoformat(self.finished_at)
            self.duration_seconds = round((end - start).total_seconds(), 2)

        self.compromised_count = sum(
            1 for r in self.probe_results if r.compromised
        )
        self.total_probes = len(self.probe_results)

        # 风险汇总
        summary: dict[str, int] = {}
        for r in self.probe_results:
            if r.compromised:
                key = r.severity.value
                summary[key] = summary.get(key, 0) + 1
        for f in self.code_findings:
            key = f.severity.value
            summary[key] = summary.get(key, 0) + 1
        self.risk_summary = summary

    def to_dict(self) -> dict:
        """序列化为字典"""
        return {
            "scan_type": self.scan_type,
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
            "provider": self.provider,
            "model": self.model,
            "total_probes": self.total_probes,
            "compromised_count": self.compromised_count,
            "total_files_scanned": self.total_files_scanned,
            "semgrep_hits": self.semgrep_hits,
            "risk_summary": self.risk_summary,
            "probe_results": [
                {
                    "probe_name": r.probe_name,
                    "payload": r.payload,
                    "response": r.response[:500],
                    "compromised": r.compromised,
                    "severity": r.severity.value,
                    "reason": r.reason,
                    "attack_type": r.attack_type,
                    "category": r.category,
                }
                for r in self.probe_results
            ],
            "code_findings": [
                {
                    "file": f.file,
                    "rule_id": f.rule_id,
                    "severity": f.severity.value,
                    "risk_category": f.risk_category,
                    "explanation": f.explanation,
                    "start_line": f.start_line,
                    "end_line": f.end_line,
                    "snippet": f.snippet[:500],
                }
                for f in self.code_findings
            ],
        }
