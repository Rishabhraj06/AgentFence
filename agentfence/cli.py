"""Command-line interface for AgentFence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

from agentfence import __version__
from agentfence.html_report import render_html_report
from agentfence.scanner import scan_path


def format_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    """Format scan findings as SARIF v2.1.0 for GitHub Code Scanning uploads."""
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    results = []
    for f in report["findings"]:
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": level_map.get(f["severity"], "warning"),
                "message": {"text": f"{f['message']} Remediation: {f['remediation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file_path"]},
                            "region": {"startLine": max(1, int(f["line_number"]))},
                        }
                    }
                ],
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentFence",
                        "version": __version__,
                        "informationUri": "https://github.com/Rishabhraj06/AgentFence",
                    }
                },
                "results": results,
            }
        ],
    }


def format_markdown(report: Dict[str, Any]) -> str:
    """Render compact Markdown PR comment summarizing AgentFence findings."""
    c = report["counts"]
    lines = [
        f"## AgentFence AI Workspace Audit (`{report['risk_score']}/100` - {report['risk_level']})",
        f"- **Configs scanned:** {report['files_scanned']} | **Findings:** {c['critical']} critical, {c['high']} high",
        "",
    ]
    if report["findings"]:
        lines.extend(["| Severity | Rule | File | Finding |", "| :--- | :--- | :--- | :--- |"])
        for f in report["findings"]:
            lines.append(f"| **{f['severity']}** | `{f['rule_id']}` | `{f['file_path']}:{f['line_number']}` | {f['message']} |")
    else:
        lines.append("All inspected AI rule files, skills, and MCP configs look clean.")
    return "\n".join(lines)


def format_text(report: Dict[str, Any]) -> str:
    """Format human-readable terminal audit report."""
    c = report["counts"]
    lines = [
        f"AgentFence v{__version__} - {report['target']}",
        f"Configs scanned: {report['files_scanned']} | Risk: {report['risk_score']}/100 ({report['risk_level']}) "
        f"[critical={c['critical']}, high={c['high']}]",
    ]
    if not report["findings"]:
        lines.append("CLEAN: No hidden Unicode, prompt injections, or unsafe MCP/hook configs detected.")
    else:
        lines.append("")
        for idx, f in enumerate(report["findings"], start=1):
            lines.append(f"{idx}. [{f['severity']}] {f['rule_id']} ({f['file_path']}:{f['line_number']})")
            lines.append(f"   Issue: {f['message']}")
            lines.append(f"   Fix  : {f['remediation']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentfence",
        description="Zero-LLM security & prompt-injection scanner for .cursorrules, AGENTS.md, SKILL.md, and MCP configs.",
    )
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="Scan AI rule, skill, and MCP config files")
    scan_p.add_argument("path", nargs="?", default=".", help="File or repository root (default: .)")
    scan_p.add_argument("--format", choices=("text", "json", "md", "sarif", "html"), default="text")
    scan_p.add_argument("--html", metavar="FILE", help="Write self-contained HTML report to FILE")
    scan_p.add_argument("--fail-on-high", action="store_true", help="Exit 1 when CRITICAL or HIGH findings exist")
    scan_p.add_argument("--fail-on-critical", action="store_true", help="Exit 1 when CRITICAL findings exist")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.print_help()
        return 0

    try:
        report = scan_path(args.path)
    except FileNotFoundError as err:
        print(f"Error: {err}", file=sys.stderr)
        return 2

    if args.html:
        Path(args.html).write_text(render_html_report(report), encoding="utf-8")

    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "md":
        print(format_markdown(report))
    elif args.format == "sarif":
        print(json.dumps(format_sarif(report), indent=2))
    elif args.format == "html":
        print(render_html_report(report))
    else:
        print(format_text(report))

    c = report["counts"]
    if args.fail_on_high and (c["critical"] > 0 or c["high"] > 0):
        return 1
    if args.fail_on_critical and c["critical"] > 0:
        return 1
    return 0
