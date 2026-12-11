"""Self-contained dark-mode HTML audit report generator for AgentFence."""

from __future__ import annotations

import html
from typing import Any, Dict


def render_html_report(report: Dict[str, Any]) -> str:
    """Render AgentFence audit output into an interactive standalone HTML document."""
    counts = report.get("counts", {})
    findings = report.get("findings", [])
    risk_score = int(report.get("risk_score", 0))
    risk_level = html.escape(str(report.get("risk_level", "CLEAN")))
    target = html.escape(str(report.get("target", ".")))

    pill_bg = "#dc2626" if risk_level == "CRITICAL" else "#d97706" if risk_level == "HIGH" else "#10b981"

    rows = []
    for f in findings:
        sev = html.escape(str(f.get("severity", "HIGH")))
        rows.append(
            f"<tr>"
            f"<td><span class='badge badge-{sev.lower()}'>{sev}</span></td>"
            f"<td><code>{html.escape(str(f.get('rule_id', '')))}</code></td>"
            f"<td><code>{html.escape(str(f.get('file_path', '')))}:{int(f.get('line_number', 1))}</code></td>"
            f"<td>{html.escape(str(f.get('message', '')))}<div class='ev'><code>{html.escape(str(f.get('evidence', '')))}</code></div></td>"
            f"<td class='fix'>{html.escape(str(f.get('remediation', '')))}</td>"
            f"</tr>"
        )

    tbody = "\n".join(rows) or (
        "<tr><td colspan='5' class='empty'>Clean scan: no hidden Unicode, prompt injection, or unsafe MCP hooks found.</td></tr>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AgentFence Security Report - {risk_level}</title>
  <style>
    :root {{ --bg: #0b1120; --card: #111827; --border: #1f2937; --text: #f8fafc; --muted: #94a3b8; --accent: #22d3ee; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; padding: 2rem; background: radial-gradient(circle at top left, #1e293b, #0b1120 55%); color: var(--text); font-family: ui-sans-serif, system-ui, sans-serif; line-height: 1.5; }}
    .wrap {{ max-width: 1100px; margin: 0 auto; }}
    header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 1rem; margin-bottom: 1.5rem; }}
    h1 {{ margin: 0; font-size: 1.7rem; }}
    .sub {{ color: var(--muted); font-size: 0.9rem; word-break: break-all; }}
    .pill {{ background: {pill_bg}; color: #fff; font-weight: 700; padding: 0.5rem 1rem; border-radius: 9999px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 0.75rem; padding: 1rem; }}
    .lbl {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }}
    .val {{ font-size: 1.7rem; font-weight: 700; margin-top: 0.25rem; }}
    .panel {{ background: var(--card); border: 1px solid var(--border); border-radius: 0.75rem; padding: 1.25rem; overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.92rem; }}
    th, td {{ text-align: left; padding: 0.75rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; }}
    code {{ background: #020617; padding: 0.15rem 0.35rem; border-radius: 0.3rem; font-size: 0.85em; }}
    .ev {{ margin-top: 0.35rem; color: var(--muted); }}
    .fix {{ color: #a7f3d0; }}
    .badge {{ display: inline-block; padding: 0.2rem 0.55rem; border-radius: 0.35rem; font-size: 0.75rem; font-weight: 700; }}
    .badge-critical {{ background: rgba(220,38,38,0.2); color: #fca5a5; border: 1px solid #dc2626; }}
    .badge-high {{ background: rgba(217,119,6,0.2); color: #fcd34d; border: 1px solid #d97706; }}
    .badge-medium {{ background: rgba(34,211,238,0.18); color: #67e8f9; border: 1px solid #06b6d4; }}
    .empty {{ text-align: center; color: #6ee7b7; padding: 1.5rem; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>AgentFence AI Config Security Audit</h1>
        <div class="sub">{target}</div>
      </div>
      <div class="pill">Risk {risk_score}/100 ({risk_level})</div>
    </header>
    <section class="grid">
      <div class="card"><div class="lbl">Configs Scanned</div><div class="val">{int(report.get("files_scanned", 0))}</div></div>
      <div class="card"><div class="lbl">Critical</div><div class="val">{int(counts.get("critical", 0))}</div></div>
      <div class="card"><div class="lbl">High</div><div class="val">{int(counts.get("high", 0))}</div></div>
      <div class="card"><div class="lbl">Medium</div><div class="val">{int(counts.get("medium", 0))}</div></div>
    </section>
    <section class="panel">
      <table>
        <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Issue &amp; Evidence</th><th>Remediation</th></tr></thead>
        <tbody>{tbody}</tbody>
      </table>
    </section>
  </div>
</body>
</html>
"""
