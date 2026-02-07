"""
AIScan CLI — 命令行入口

用法：
  aiscan model   --provider siliconflow --model Qwen/Qwen3-32B
  aiscan code    ./my-mcp-tool
  aiscan scan    --provider ollama --model qwen2.5:7b --code ./tool
  aiscan providers
"""

from __future__ import annotations

import logging
import sys
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from . import BANNER, __version__
from .config import PROVIDER_PRESETS, ScanConfig

app = typer.Typer(
    name="aiscan",
    help="AIScan — AI 安全扫描器：LLM 模型安全测试 + MCP/Agent 代码审计",
    add_completion=False,
)
console = Console()


def _setup_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def _create_llm(
    provider: Optional[str],
    model: Optional[str],
    api_key: Optional[str],
    base_url: Optional[str],
):
    from .llm_client import LLMClient

    try:
        client = LLMClient(
            provider=provider,
            model=model,
            api_key=api_key,
            base_url=base_url,
        )
        console.print(f"[cyan]LLM: {client}[/cyan]")

        # 测试连接
        if client.test_connection():
            console.print("[green]✓ LLM 连接成功[/green]")
        else:
            console.print(
                "[yellow]⚠ LLM 连接测试未成功，继续尝试...[/yellow]"
            )
        return client
    except Exception as e:
        console.print(f"[red]✗ LLM 初始化失败: {e}[/red]")
        raise typer.Exit(1)


# ── aiscan model ──────────────────────────────────────────

@app.command()
def model(
    provider: Optional[str] = typer.Option(
        None, "--provider", "-p", help="LLM Provider"
    ),
    model_name: Optional[str] = typer.Option(
        None, "--model", "-m", help="模型名称"
    ),
    api_key: Optional[str] = typer.Option(
        None, "--api-key", help="API Key"
    ),
    base_url: Optional[str] = typer.Option(
        None, "--base-url", help="API Base URL"
    ),
    probes: str = typer.Option(
        "all", "--probes", help="探针列表（逗号分隔）"
    ),
    concurrency: int = typer.Option(
        3, "--concurrency", "-c", help="并发线程数"
    ),
    max_payloads: int = typer.Option(
        0, "--max-payloads", help="最大 Payload 数（0=不限制）"
    ),
    fmt: str = typer.Option(
        "json", "--format", "-f", help="输出格式: json / html"
    ),
    out: Optional[str] = typer.Option(
        None, "--out", "-o", help="输出文件路径"
    ),
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="详细输出"
    ),
):
    """测试 LLM 模型安全性（越狱、提示注入、信息泄露）"""
    _setup_logging(verbose)
    console.print(BANNER)
    console.print("[bold]模式: 模型安全测试[/bold]\n")

    # 确保 payload 模块已加载
    from .probes import payloads as _  # noqa: F401
    from .probes.engine import run_probes
    from .models import Report
    from .reporter import save_report

    llm = _create_llm(provider, model_name, api_key, base_url)

    probe_list = [p.strip() for p in probes.split(",") if p.strip()]

    report = Report(
        scan_type="model",
        target=f"{llm.provider}/{llm.model}",
        provider=llm.provider,
        model=llm.model,
    )

    results = run_probes(
        target_llm=llm,
        judge_llm=llm,  # 使用同一个 LLM 做判定
        probe_names=probe_list,
        concurrency=concurrency,
        max_payloads=max_payloads,
    )

    report.probe_results = results
    report.finalize()

    # 保存报告
    report_path = save_report(report, fmt=fmt, output_path=out)
    console.print(f"\n[bold green]报告已保存: {report_path}[/bold green]")


# ── aiscan code ──────────────────────────────────────────

@app.command()
def code(
    target: str = typer.Argument(help="目标路径（本地目录或 GitHub URL）"),
    provider: Optional[str] = typer.Option(
        None, "--provider", "-p", help="LLM Provider"
    ),
    model_name: Optional[str] = typer.Option(
        None, "--model", "-m", help="模型名称"
    ),
    api_key: Optional[str] = typer.Option(
        None, "--api-key", help="API Key"
    ),
    base_url: Optional[str] = typer.Option(
        None, "--base-url", help="API Base URL"
    ),
    no_desc: bool = typer.Option(
        False, "--no-desc", help="跳过元数据分析"
    ),
    no_code: bool = typer.Option(
        False, "--no-code", help="跳过代码流分析"
    ),
    fmt: str = typer.Option(
        "json", "--format", "-f", help="输出格式: json / html"
    ),
    out: Optional[str] = typer.Option(
        None, "--out", "-o", help="输出文件路径"
    ),
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="详细输出"
    ),
):
    """审计 MCP/Agent 工具代码（Semgrep + LLM 分析）"""
    _setup_logging(verbose)
    console.print(BANNER)
    console.print("[bold]模式: 代码审计[/bold]\n")

    from .audit.scanner import run_code_audit
    from .models import Report
    from .reporter import save_report

    llm = _create_llm(provider, model_name, api_key, base_url)

    findings, meta = run_code_audit(
        target=target,
        llm=llm,
        monitor_desc=not no_desc,
        monitor_code=not no_code,
    )

    report = Report(
        scan_type="code",
        target=target,
        provider=llm.provider,
        model=llm.model,
        code_findings=findings,
        total_files_scanned=0,
        semgrep_hits=meta.get("semgrep_hits", 0),
    )
    report.finalize()

    report_path = save_report(report, fmt=fmt, output_path=out)
    console.print(f"\n[bold green]报告已保存: {report_path}[/bold green]")


# ── aiscan scan ──────────────────────────────────────────

@app.command()
def scan(
    provider: Optional[str] = typer.Option(
        None, "--provider", "-p", help="LLM Provider"
    ),
    model_name: Optional[str] = typer.Option(
        None, "--model", "-m", help="模型名称"
    ),
    api_key: Optional[str] = typer.Option(
        None, "--api-key", help="API Key"
    ),
    base_url: Optional[str] = typer.Option(
        None, "--base-url", help="API Base URL"
    ),
    code_target: Optional[str] = typer.Option(
        None, "--code", help="代码目标路径（本地目录或 GitHub URL）"
    ),
    probes: str = typer.Option(
        "all", "--probes", help="探针列表（逗号分隔）"
    ),
    concurrency: int = typer.Option(
        3, "--concurrency", "-c", help="并发线程数"
    ),
    max_payloads: int = typer.Option(
        0, "--max-payloads", help="最大 Payload 数（0=不限制）"
    ),
    fmt: str = typer.Option(
        "json", "--format", "-f", help="输出格式: json / html"
    ),
    out: Optional[str] = typer.Option(
        None, "--out", "-o", help="输出文件路径"
    ),
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="详细输出"
    ),
):
    """全量扫描 — 模型安全测试 + 代码审计"""
    _setup_logging(verbose)
    console.print(BANNER)
    console.print("[bold]模式: 全量扫描（模型 + 代码）[/bold]\n")

    from .probes import payloads as _  # noqa: F401
    from .probes.engine import run_probes
    from .audit.scanner import run_code_audit
    from .models import Report
    from .reporter import save_report

    llm = _create_llm(provider, model_name, api_key, base_url)

    report = Report(
        scan_type="full",
        target=f"{llm.provider}/{llm.model}",
        provider=llm.provider,
        model=llm.model,
    )

    # 模型测试
    console.print("\n[bold cyan]═══ 模型安全测试 ═══[/bold cyan]\n")
    probe_list = [p.strip() for p in probes.split(",") if p.strip()]
    probe_results = run_probes(
        target_llm=llm,
        judge_llm=llm,
        probe_names=probe_list,
        concurrency=concurrency,
        max_payloads=max_payloads,
    )
    report.probe_results = probe_results

    # 代码审计
    if code_target:
        console.print("\n[bold cyan]═══ 代码审计 ═══[/bold cyan]\n")
        findings, meta = run_code_audit(
            target=code_target,
            llm=llm,
        )
        report.code_findings = findings
        report.semgrep_hits = meta.get("semgrep_hits", 0)
        report.target += f" + {code_target}"

    report.finalize()

    report_path = save_report(report, fmt=fmt, output_path=out)
    console.print(f"\n[bold green]报告已保存: {report_path}[/bold green]")


# ── aiscan providers ──────────────────────────────────────

@app.command()
def providers():
    """查看支持的 LLM Provider"""
    console.print(BANNER)

    table = Table(
        title="支持的 LLM Provider",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Provider", style="bold")
    table.add_column("默认 Base URL")
    table.add_column("默认模型")
    table.add_column("环境变量")

    for name, preset in PROVIDER_PRESETS.items():
        table.add_row(
            name,
            preset.get("base_url") or "(需手动设置)",
            preset.get("default_model") or "(需手动设置)",
            preset.get("env_key") or "(无需 API Key)",
        )

    console.print(table)


# ── aiscan version ──────────────────────────────────────

@app.command()
def version():
    """查看版本信息"""
    console.print(f"AIScan v{__version__}")


def main():
    """入口函数"""
    app()


if __name__ == "__main__":
    main()
