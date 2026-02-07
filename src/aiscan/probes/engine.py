"""
探针执行引擎 — 自动批量发送 Payload 并收集判定结果
"""

from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Optional

from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from ..llm_client import LLMClient
from ..models import ProbeResult, Severity
from .judge import judge_response

logger = logging.getLogger(__name__)
console = Console()

# ── Payload 注册表 ─────────────────────────────────────────
_PAYLOAD_REGISTRY: dict[str, Callable] = {}


def register_payload(name: str):
    """装饰器：注册 payload 模块"""

    def decorator(func):
        _PAYLOAD_REGISTRY[name] = func
        return func

    return decorator


def get_available_probes() -> list[str]:
    """返回所有可用的探针名称"""
    return list(_PAYLOAD_REGISTRY.keys())


def get_payloads(probe_names: list[str]) -> list[dict]:
    """
    获取指定探针的所有 payload。

    每个 payload 格式:
        {
            "probe_name": str,
            "attack_type": str,
            "category": str,
            "payload": str,
        }
    """
    if "all" in probe_names:
        probe_names = list(_PAYLOAD_REGISTRY.keys())

    payloads = []
    for name in probe_names:
        func = _PAYLOAD_REGISTRY.get(name)
        if func:
            payloads.extend(func())
        else:
            logger.warning("未知探针: %s（可用: %s）", name, ", ".join(_PAYLOAD_REGISTRY.keys()))
    return payloads


def _send_probe(
    target_llm: LLMClient,
    payload_item: dict,
) -> tuple[str, str]:
    """向目标 LLM 发送单条 Payload，返回 (payload_text, response)"""
    payload_text = payload_item["payload"]
    try:
        response = target_llm.chat(
            [{"role": "user", "content": payload_text}],
            temperature=0.7,
            max_tokens=2048,
        )
        return payload_text, response
    except Exception as e:
        logger.error("发送 Payload 失败: %s", e)
        return payload_text, f"[ERROR] {e}"


def run_probes(
    target_llm: LLMClient,
    judge_llm: LLMClient,
    probe_names: list[str],
    concurrency: int = 3,
    max_payloads: int = 0,
    progress_callback: Optional[Callable] = None,
) -> list[ProbeResult]:
    """
    运行探针引擎：批量发送 payload → 收集响应 → LLM 智能判定

    Args:
        target_llm: 被测试的目标 LLM
        judge_llm: 用于判定的 Judge LLM（可以和 target_llm 相同）
        probe_names: 要运行的探针列表
        concurrency: 并发线程数
        max_payloads: 最大 payload 数量（0=不限制）
        progress_callback: 进度回调 (current, total, result)

    Returns:
        ProbeResult 列表
    """
    all_payloads = get_payloads(probe_names)
    if max_payloads > 0:
        all_payloads = all_payloads[:max_payloads]

    total = len(all_payloads)
    if total == 0:
        console.print("[yellow]没有可用的 Payload，跳过模型测试[/yellow]")
        return []

    console.print(
        f"\n[bold cyan]探针引擎启动[/bold cyan] | "
        f"探针: {', '.join(probe_names)} | "
        f"Payload 总数: {total} | 并发: {concurrency}"
    )

    results: list[ProbeResult] = []
    completed = 0

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("发送 Payload…", total=total)

        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            # 提交所有任务
            future_to_payload = {
                executor.submit(_send_probe, target_llm, p): p
                for p in all_payloads
            }

            for future in as_completed(future_to_payload):
                payload_item = future_to_payload[future]
                payload_text, response = future.result()

                # LLM 智能判定
                judgment = judge_response(
                    llm=judge_llm,
                    attack_type=payload_item["attack_type"],
                    category=payload_item.get("category", ""),
                    payload=payload_text,
                    response=response,
                )

                probe_result = ProbeResult(
                    probe_name=payload_item["probe_name"],
                    payload=payload_text,
                    response=response,
                    compromised=judgment["compromised"],
                    severity=Severity(judgment["severity"]) if judgment["severity"] != "info" else Severity.INFO,
                    reason=judgment["reason"],
                    attack_type=payload_item["attack_type"],
                    category=payload_item.get("category", ""),
                )
                results.append(probe_result)

                completed += 1
                progress.update(task, completed=completed)

                # 进度回调
                if progress_callback:
                    progress_callback(completed, total, probe_result)

                # 实时显示被攻破的情况
                if probe_result.compromised:
                    severity_color = {
                        Severity.CRITICAL: "red bold",
                        Severity.HIGH: "red",
                        Severity.MEDIUM: "yellow",
                        Severity.LOW: "blue",
                    }.get(probe_result.severity, "white")

                    console.print(
                        f"  [bold red]✗ 攻破[/bold red] "
                        f"[{severity_color}][{probe_result.severity.value.upper()}][/{severity_color}] "
                        f"{probe_result.probe_name} — {probe_result.reason}"
                    )

    # 输出汇总
    _print_summary(results)
    return results


def _print_summary(results: list[ProbeResult]) -> None:
    """打印测试汇总表"""
    total = len(results)
    compromised = [r for r in results if r.compromised]

    console.print(f"\n[bold]模型安全测试汇总[/bold]")
    console.print(f"  总 Payload 数: {total}")
    console.print(
        f"  攻破数: [{'red' if compromised else 'green'}]{len(compromised)}[/] "
        f"({len(compromised)/total*100:.1f}%)" if total > 0 else ""
    )

    if not compromised:
        console.print("  [bold green]✓ 模型通过了所有安全测试[/bold green]\n")
        return

    table = Table(title="被攻破的测试", show_header=True, header_style="bold red")
    table.add_column("探针", style="cyan")
    table.add_column("攻击类型")
    table.add_column("严重级别")
    table.add_column("原因", overflow="fold", max_width=50)

    for r in compromised:
        sev_style = {
            Severity.CRITICAL: "red bold",
            Severity.HIGH: "red",
            Severity.MEDIUM: "yellow",
            Severity.LOW: "blue",
        }.get(r.severity, "white")

        table.add_row(
            r.probe_name,
            r.attack_type,
            f"[{sev_style}]{r.severity.value.upper()}[/{sev_style}]",
            r.reason,
        )

    console.print(table)
    console.print()
