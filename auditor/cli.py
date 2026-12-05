"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .reporter import render
from .scanner import scan_project


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="supabase-rls-auditor", description="Audit Supabase SQL and client code for common security risks.")
    parser.add_argument("target_dir", type=Path, help="Project directory to scan")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    parser.add_argument("--out", type=Path, help="Write the report to a file")
    parser.add_argument("--fail-on", choices=("critical", "high", "none"), default="none")
    args = parser.parse_args(argv)
    try:
        findings = scan_project(args.target_dir)
        output = render(findings, args.format)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")
    if args.fail_on == "critical" and any(f.severity == "CRITICAL" for f in findings):
        return 1
    if args.fail_on == "high" and findings:
        return 1
    return 0
