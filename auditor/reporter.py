"""Markdown and JSON report rendering."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence

from .scanner import Finding


def report_data(findings: Sequence[Finding]) -> dict:
    counts = Counter(f.severity for f in findings)
    return {
        "summary": {
            "total": len(findings),
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
        },
        "findings": [f.as_dict() for f in findings],
    }


def render_json(findings: Sequence[Finding]) -> str:
    return json.dumps(report_data(findings), indent=2, ensure_ascii=False) + "\n"


def render_markdown(findings: Sequence[Finding]) -> str:
    data = report_data(findings)
    summary = data["summary"]
    lines = [
        "# Supabase RLS & Vibe-Code Security Audit",
        "",
        f"**Findings:** {summary['total']} · **Critical:** {summary['critical']} · **High:** {summary['high']}",
        "",
    ]
    if not findings:
        lines.extend(["No findings detected.", ""])
    for finding in findings:
        lines.extend([
            f"## {finding.rule_id} · {finding.severity} · {finding.title}",
            "",
            f"**Location:** `{finding.file}:{finding.line}`",
            "",
            "**Snippet:**",
            "",
            "```text",
            finding.snippet.replace("```", "` ` `"),
            "```",
            "",
            f"**Fix:** {finding.fix}",
            "",
        ])
    return "\n".join(lines)


def render(findings: Sequence[Finding], format: str = "md") -> str:
    if format == "md":
        return render_markdown(findings)
    if format == "json":
        return render_json(findings)
    raise ValueError(f"Unsupported format: {format}")
