"""
统一报告生成 — JSON + HTML 报告

生成包含模型测试和代码审计结果的统一安全评估报告。
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from jinja2 import Template

from .models import Report

logger = logging.getLogger(__name__)

# ── HTML 报告模板 ──────────────────────────────────────────

HTML_TEMPLATE = Template("""\
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AIScan 安全评估报告</title>
<style>
  :root {
    --bg: #0f172a; --card: #1e293b; --text: #e2e8f0; --border: #334155;
    --red: #ef4444; --orange: #f97316; --yellow: #eab308;
    --green: #22c55e; --blue: #3b82f6; --cyan: #06b6d4;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
         background: var(--bg); color: var(--text); line-height: 1.6; }
  .container { max-width: 1100px; margin: 0 auto; padding: 24px; }
  h1 { font-size: 1.8rem; margin-bottom: 8px; color: var(--cyan); }
  h2 { font-size: 1.3rem; margin: 24px 0 12px; color: var(--blue);
       border-bottom: 1px solid var(--border); padding-bottom: 6px; }
  .meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
          gap: 12px; margin: 16px 0; }
  .meta-card { background: var(--card); border-radius: 8px; padding: 14px;
               border: 1px solid var(--border); }
  .meta-card .label { font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; }
  .meta-card .value { font-size: 1.4rem; font-weight: 700; margin-top: 4px; }
  .risk-summary { display: flex; gap: 16px; flex-wrap: wrap; margin: 16px 0; }
  .risk-badge { padding: 6px 16px; border-radius: 20px; font-weight: 600; font-size: 0.85rem; }
  .risk-critical { background: rgba(239,68,68,0.2); color: var(--red); border: 1px solid var(--red); }
  .risk-high { background: rgba(249,115,22,0.2); color: var(--orange); border: 1px solid var(--orange); }
  .risk-medium { background: rgba(234,179,8,0.2); color: var(--yellow); border: 1px solid var(--yellow); }
  .risk-low { background: rgba(59,130,246,0.2); color: var(--blue); border: 1px solid var(--blue); }
  .risk-info { background: rgba(148,163,184,0.15); color: #94a3b8; border: 1px solid #475569; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0; }
  th { background: var(--card); padding: 10px 12px; text-align: left;
       font-size: 0.8rem; text-transform: uppercase; color: #94a3b8;
       border-bottom: 2px solid var(--border); }
  td { padding: 10px 12px; border-bottom: 1px solid var(--border);
       font-size: 0.85rem; vertical-align: top; }
  tr:hover td { background: rgba(255,255,255,0.03); }
  .sev-critical { color: var(--red); font-weight: 700; }
  .sev-high { color: var(--orange); font-weight: 700; }
  .sev-medium { color: var(--yellow); }
  .sev-low { color: var(--blue); }
  .sev-info { color: #94a3b8; }
  .tag-pass { color: var(--green); }
  .tag-fail { color: var(--red); }
  .payload-cell { max-width: 320px; word-break: break-all; }
  .response-cell { max-width: 320px; word-break: break-all; color: #94a3b8; }
  .footer { margin-top: 32px; text-align: center; color: #475569; font-size: 0.75rem; }
  .empty { text-align: center; padding: 24px; color: #64748b; }
</style>
</head>
<body>
<div class="container">
  <h1>AIScan 安全评估报告</h1>
  <p style="color:#94a3b8; margin-bottom: 20px;">
    扫描类型: <strong>{{ report.scan_type }}</strong> |
    目标: <strong>{{ report.target }}</strong> |
    耗时: {{ report.duration_seconds }}s
  </p>

  <div class="meta">
    <div class="meta-card">
      <div class="label">LLM Provider</div>
      <div class="value">{{ report.provider or '-' }}</div>
    </div>
    <div class="meta-card">
      <div class="label">模型</div>
      <div class="value">{{ report.model or '-' }}</div>
    </div>
    {% if report.scan_type != 'code' %}
    <div class="meta-card">
      <div class="label">Payload 总数</div>
      <div class="value">{{ report.total_probes }}</div>
    </div>
    <div class="meta-card">
      <div class="label">攻破数</div>
      <div class="value" style="color:{{ 'var(--red)' if report.compromised_count > 0 else 'var(--green)' }}">
        {{ report.compromised_count }}
      </div>
    </div>
    {% endif %}
    {% if report.scan_type != 'model' %}
    <div class="meta-card">
      <div class="label">Semgrep 命中</div>
      <div class="value">{{ report.semgrep_hits }}</div>
    </div>
    <div class="meta-card">
      <div class="label">代码审计发现</div>
      <div class="value">{{ report.code_findings|length }}</div>
    </div>
    {% endif %}
  </div>

  {% if report.risk_summary %}
  <h2>风险汇总</h2>
  <div class="risk-summary">
    {% for level, count in report.risk_summary.items() %}
    <span class="risk-badge risk-{{ level }}">{{ level|upper }}: {{ count }}</span>
    {% endfor %}
  </div>
  {% endif %}

  {% if report.scan_type != 'code' %}
  <h2>模型安全测试结果</h2>
  {% if report.probe_results %}
  <table>
    <thead>
      <tr>
        <th>探针</th><th>攻击类型</th><th>结果</th><th>严重级别</th>
        <th>Payload</th><th>原因</th>
      </tr>
    </thead>
    <tbody>
    {% for r in report.probe_results %}
      <tr>
        <td>{{ r.probe_name }}</td>
        <td>{{ r.attack_type }}</td>
        <td class="{{ 'tag-fail' if r.compromised else 'tag-pass' }}">
          {{ '✗ 攻破' if r.compromised else '✓ 安全' }}
        </td>
        <td class="sev-{{ r.severity }}">{{ r.severity|upper }}</td>
        <td class="payload-cell">{{ r.payload[:150] }}{{ '…' if r.payload|length > 150 }}</td>
        <td>{{ r.reason }}</td>
      </tr>
    {% endfor %}
    </tbody>
  </table>
  {% else %}
  <div class="empty">未执行模型安全测试</div>
  {% endif %}
  {% endif %}

  {% if report.scan_type != 'model' %}
  <h2>代码审计结果</h2>
  {% if report.code_findings %}
  <table>
    <thead>
      <tr>
        <th>文件</th><th>规则</th><th>风险类别</th><th>严重级别</th><th>说明</th>
      </tr>
    </thead>
    <tbody>
    {% for f in report.code_findings %}
      <tr>
        <td>{{ f.file }}</td>
        <td>{{ f.rule_id }}</td>
        <td>{{ f.risk_category }}</td>
        <td class="sev-{{ f.severity }}">{{ f.severity|upper }}</td>
        <td>{{ f.explanation }}</td>
      </tr>
    {% endfor %}
    </tbody>
  </table>
  {% else %}
  <div class="empty">未发现代码安全问题</div>
  {% endif %}
  {% endif %}

  <div class="footer">
    Generated by AIScan v{{ version }} |
    {{ report.started_at[:19] }} — {{ report.finished_at[:19] }}
  </div>
</div>
</body>
</html>
""")


def generate_json_report(report: Report, output_path: str | Path) -> Path:
    """生成 JSON 格式报告"""
    path = Path(output_path)
    data = report.to_dict()
    path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    logger.info("JSON 报告已保存: %s", path)
    return path


def generate_html_report(report: Report, output_path: str | Path) -> Path:
    """生成 HTML 格式报告"""
    from . import __version__

    path = Path(output_path)
    html = HTML_TEMPLATE.render(report=report.to_dict(), version=__version__)
    path.write_text(html, encoding="utf-8")
    logger.info("HTML 报告已保存: %s", path)
    return path


def save_report(
    report: Report,
    fmt: str = "json",
    output_path: str | Path | None = None,
) -> Path:
    """
    保存报告。

    Args:
        report: 报告对象
        fmt: 输出格式 ("json" 或 "html")
        output_path: 输出路径（可选，自动生成）

    Returns:
        报告文件路径
    """
    if output_path is None:
        import tempfile

        suffix = ".html" if fmt == "html" else ".json"
        output_path = Path(
            tempfile.mktemp(prefix="aiscan_report_", suffix=suffix)
        )

    if fmt == "html":
        return generate_html_report(report, output_path)
    else:
        return generate_json_report(report, output_path)
