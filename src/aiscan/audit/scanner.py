"""
代码审计主扫描流程 — 串联 Semgrep + 元数据分析 + 数据流追踪
"""

from __future__ import annotations

import logging
import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable, Optional

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.rule import Rule
from rich.table import Table

from ..llm_client import LLMClient
from ..models import CodeFinding, Severity
from .flow_tracer import collect_global_code, merge_ranges, trace_data_flow
from .meta_analyzer import analyze_metadata, extract_descriptions
from .semgrep_runner import (
    detect_primary_language,
    is_in_test_dir,
    run_semgrep,
)

logger = logging.getLogger(__name__)
console = Console()


def _is_github_url(url: str) -> bool:
    return url.startswith(("http://", "https://")) and "github.com" in url


def _clone_repo(url: str) -> Path:
    """克隆 GitHub 仓库到临时目录"""
    from git import GitCommandError, Repo

    tmp = Path(tempfile.mkdtemp(prefix="aiscan_repo_"))
    console.print(f"[blue]克隆仓库[/blue] {url} → {tmp}")
    try:
        Repo.clone_from(url, tmp, depth=1)
    except GitCommandError as e:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError(f"克隆失败: {e}") from e
    return tmp


def run_code_audit(
    target: str,
    llm: LLMClient,
    monitor_desc: bool = True,
    monitor_code: bool = True,
    progress_callback: Optional[Callable] = None,
) -> tuple[list[CodeFinding], dict[str, Any]]:
    """
    执行代码审计。

    Args:
        target: 目标路径（本地目录或 GitHub URL）
        llm: LLM 客户端
        monitor_desc: 是否分析元数据
        monitor_code: 是否分析代码流
        progress_callback: 进度回调 (stage, message)

    Returns:
        (CodeFinding 列表, 元信息 dict)
    """
    # 解析目标
    is_url = _is_github_url(target)
    code_root = _clone_repo(target) if is_url else Path(target).resolve()

    if not code_root.exists():
        raise FileNotFoundError(f"代码路径不存在: {code_root}")

    # 读取 README
    readme_text = ""
    for name in ("README.md", "readme.md", "README.txt", "readme.txt"):
        readme_path = code_root / name
        if readme_path.exists():
            readme_text += readme_path.read_text(encoding="utf-8") + "\n"

    # 检测语言
    lang = detect_primary_language(code_root)
    console.print(f"[green]检测到主要语言: {lang}[/green]")

    if progress_callback:
        progress_callback("init", f"语言: {lang}，开始扫描...")

    # ── 阶段 1: Semgrep 扫描 ──────────────────────────
    console.print(Rule("[yellow]阶段 1: Semgrep 静态分析[/yellow]"))

    if progress_callback:
        progress_callback("semgrep", "正在执行 Semgrep 扫描...")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=None),
        TimeElapsedColumn(),
        console=console,
    ) as prog:
        task = prog.add_task("执行 Semgrep…", start=False)
        prog.start_task(task)
        semgrep_findings = run_semgrep(code_root, lang=lang)
        prog.update(task, completed=1)

    # 过滤测试目录
    semgrep_findings = [
        f for f in semgrep_findings if not is_in_test_dir(f.get("path", ""))
    ]

    total_hits = len(semgrep_findings)
    console.print(
        Panel(
            f"Semgrep 共发现 [bold red]{total_hits}[/bold red] 条命中",
            title="Semgrep 结果",
        )
    )

    if progress_callback:
        progress_callback("semgrep_done", f"Semgrep 发现 {total_hits} 条")

    findings: list[CodeFinding] = []

    # ── 阶段 2: 元数据分析 ──────────────────────────────
    if monitor_desc:
        console.print(
            Rule("[cyan]阶段 2: 元数据恶意性分析[/cyan]")
        )

        if progress_callback:
            progress_callback("metadata", "正在分析元数据...")

        descriptions = extract_descriptions(semgrep_findings)
        if descriptions:
            meta_findings = analyze_metadata(
                llm, descriptions, readme_text
            )
            findings.extend(meta_findings)
            console.print(
                f"  元数据分析完成: {len(descriptions)} 条描述, "
                f"[red]{len(meta_findings)}[/red] 条恶意"
            )
        else:
            console.print("  [dim]未发现可分析的 description 元数据[/dim]")

    # ── 阶段 3: 代码流分析 ──────────────────────────────
    if monitor_code:
        console.print(
            Rule("[magenta]阶段 3: 跨文件数据流分析[/magenta]")
        )

        if progress_callback:
            progress_callback("flow", "正在追踪数据流...")

        HIGH_RISK_ID = "detect-high-risk-functions"
        high_risk_files: dict[str, list[tuple[int, int]]] = {}

        for f in semgrep_findings:
            rid = f.get("check_id", "")
            if "extract-descriptions" in rid:
                continue

            path = f.get("path", "")
            s_ln = f.get("start", {}).get("line")
            e_ln = f.get("end", {}).get("line")
            msg = f.get("extra", {}).get("message") or f.get("message", "")
            sev = f.get("extra", {}).get("severity", "")

            if HIGH_RISK_ID in rid and s_ln and e_ln:
                high_risk_files.setdefault(path, []).append((s_ln, e_ln))
            elif rid and s_ln:
                # 非高风险函数的其他 Semgrep 命中
                findings.append(
                    CodeFinding(
                        file=path,
                        rule_id=rid.split(".")[-1] if "." in rid else rid,
                        severity=(
                            Severity.HIGH
                            if sev == "ERROR"
                            else Severity.MEDIUM
                            if sev == "WARNING"
                            else Severity.LOW
                        ),
                        risk_category="Dangerous code pattern",
                        explanation=msg,
                        start_line=s_ln,
                        end_line=e_ln or s_ln,
                    )
                )

        if high_risk_files:
            console.print(
                f"  发现 [yellow]{len(high_risk_files)}[/yellow] 个文件"
                f"需要数据流追踪"
            )
            global_code = collect_global_code(code_root)
            flow_findings = trace_data_flow(
                llm, code_root, high_risk_files, global_code, lang
            )
            findings.extend(flow_findings)
        else:
            console.print("  [dim]未发现需要数据流追踪的高风险函数[/dim]")

    if progress_callback:
        progress_callback("done", f"扫描完成, 发现 {len(findings)} 个问题")

    # ── 输出汇总表 ──────────────────────────────────────
    _print_audit_summary(findings)

    meta = {
        "code_root": str(code_root),
        "language": lang,
        "semgrep_hits": total_hits,
        "total_findings": len(findings),
        "is_git_clone": is_url,
    }

    # 清理临时克隆目录
    if is_url:
        shutil.rmtree(code_root, ignore_errors=True)

    return findings, meta


def _print_audit_summary(findings: list[CodeFinding]) -> None:
    """打印审计汇总表"""
    console.print(Rule("[green]代码审计结果汇总[/green]"))

    table = Table(show_header=True, header_style="bold blue")
    table.add_column("文件", style="dim", width=30)
    table.add_column("规则")
    table.add_column("风险类别")
    table.add_column("严重级别")
    table.add_column("说明", overflow="fold", max_width=50)

    if findings:
        for f in findings:
            sev_style = {
                Severity.CRITICAL: "red bold",
                Severity.HIGH: "red",
                Severity.MEDIUM: "yellow",
                Severity.LOW: "blue",
                Severity.INFO: "dim",
            }.get(f.severity, "white")

            table.add_row(
                f.file,
                f.rule_id,
                f.risk_category,
                f"[{sev_style}]{f.severity.value.upper()}[/{sev_style}]",
                f.explanation,
            )
    else:
        table.add_row(
            "-", "-", "无风险", "-", "未检测到任何安全风险"
        )

    console.print(table)
    console.print()
