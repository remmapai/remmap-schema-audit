"""Command-line interface for remmap-schema-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .baseline import (
    filter_baseline,
    filter_ignores,
    git_changed_files,
    load_baseline,
    load_ignore_file,
    write_baseline,
)
from .engine import TargetResult, audit_path, audit_sitemap, audit_url
from .fetcher import SSRFBlockedError
from .mcp_server import run_stdio_server
from .report import format_html, format_json, format_markdown, format_sarif, format_text
from .rules import RULES
from .snapshot import build_snapshot, diff_snapshots, format_diff_text, load_snapshot, write_snapshot

_SEV_ORDER = {"none": 99, "error": 3, "warning": 2, "info": 1}


def _should_fail(findings, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = _SEV_ORDER[fail_on]
    return any(_SEV_ORDER.get(f.severity, 0) >= threshold for f in findings)


def _cmd_list_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        payload = [
            {
                "id": r.id,
                "severity": r.severity,
                "category": r.category,
                "title": r.title,
                "description": r.description,
                "remediation": r.remediation,
            }
            for r in RULES.values()
        ]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0
    if args.format == "markdown":
        sys.stdout.write("| Rule | Severity | Category | Title |\n| --- | --- | --- | --- |\n")
        for r in RULES.values():
            sys.stdout.write(f"| `{r.id}` | {r.severity.upper()} | {r.category} | {r.title} |\n")
        return 0
    for r in RULES.values():
        sys.stdout.write(f"{r.id}  {r.severity.upper():7s}  {r.category:12s}  {r.title}\n")
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    results: list[TargetResult] = []
    try:
        if args.url:
            results.append(audit_url(args.url, timeout=args.timeout))
        elif args.sitemap:
            results.extend(audit_sitemap(args.sitemap, max_pages=args.max_pages, timeout=args.timeout))
        elif args.path:
            only_files: set[Path] | None = None
            if args.changed_since:
                only_files = git_changed_files(args.changed_since)
            results.extend(audit_path(Path(args.path), only_files=only_files))
        else:
            sys.stderr.write("error: provide a PATH, --url, or --sitemap\n")
            return 2
    except SSRFBlockedError as exc:
        sys.stderr.write(f"error: SSRF guard blocked URL: {exc}\n")
        return 2
    except Exception as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    all_findings = [f for r in results for f in r.findings]
    suppressed = 0

    if args.write_baseline:
        write_baseline(Path(args.write_baseline), all_findings)

    if args.baseline:
        fps = load_baseline(Path(args.baseline))
        all_findings, n = filter_baseline(all_findings, fps)
        suppressed += n

    if args.ignore:
        directives = load_ignore_file(Path(args.ignore))
        all_findings, n = filter_ignores(all_findings, directives)
        suppressed += n

    diff: dict | None = None
    if args.diff:
        try:
            diff = diff_snapshots(load_snapshot(Path(args.diff)), build_snapshot(results))
        except Exception as exc:
            sys.stderr.write(f"error: cannot diff snapshot {args.diff}: {exc}\n")
            return 2

    if args.snapshot:
        try:
            write_snapshot(Path(args.snapshot), results)
        except OSError as exc:
            sys.stderr.write(f"error: cannot write snapshot {args.snapshot}: {exc}\n")
            return 2

    file_metas = [r.to_meta() for r in results]

    if args.format == "json":
        rendered = format_json(all_findings, files=file_metas, baseline_suppressed=suppressed)
    elif args.format == "markdown":
        rendered = format_markdown(all_findings, files=file_metas, baseline_suppressed=suppressed)
    elif args.format == "html":
        rendered = format_html(all_findings, files=file_metas, baseline_suppressed=suppressed)
    elif args.format == "sarif":
        rendered = format_sarif(all_findings)
    else:
        rendered = format_text(all_findings, files=file_metas, baseline_suppressed=suppressed)

    if diff is not None:
        if args.format == "json":
            payload = json.loads(rendered)
            payload["diff"] = diff
            rendered = json.dumps(payload, indent=2) + "\n"
        elif args.format in ("text", "markdown"):
            rendered = rendered.rstrip("\n") + "\n" + format_diff_text(diff)

    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if diff is not None and args.format in ("html", "sarif"):
        sys.stderr.write(format_diff_text(diff))

    return 1 if _should_fail(all_findings, args.fail_on) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-schema-audit",
        description="Structured-data, schema.org vocabulary, entity-graph, and visible-text alignment auditor.",
    )
    parser.add_argument("--version", action="version", version=f"remmap-schema-audit {__version__}")
    parser.add_argument("--mcp", action="store_true", help="Run as an offline stdio MCP server (JSON-RPC 2.0).")

    sub = parser.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="Audit HTML/JSON-LD files, directories, URLs, or sitemaps.")
    p_audit.add_argument("path", nargs="?", help="HTML file, JSON-LD file, or directory to audit.")
    p_audit.add_argument("--url", help="Audit a single public HTTP(S) URL (SSRF-protected).")
    p_audit.add_argument("--sitemap", help="Audit URLs from a public sitemap.xml (SSRF-protected).")
    p_audit.add_argument("--max-pages", type=int, default=25, help="Maximum pages to fetch in --sitemap mode (default: 25, max: 100).")
    p_audit.add_argument("--timeout", type=float, default=10.0, help="HTTP request timeout in seconds (default: 10).")
    p_audit.add_argument("--format", choices=["text", "json", "markdown", "html", "sarif"], default="text", help="Output report format.")
    p_audit.add_argument("--output", "-o", help="Write report to a file instead of stdout.")
    p_audit.add_argument("--fail-on", choices=["error", "warning", "info", "none"], default="error", help="Exit 1 if any finding has severity >= threshold.")
    p_audit.add_argument("--baseline", help="Suppress findings present in a baseline JSON file.")
    p_audit.add_argument("--write-baseline", help="Write current findings to a baseline JSON file.")
    p_audit.add_argument("--ignore", help="Path to an ignore file (plain text or JSON).")
    p_audit.add_argument("--changed-since", help="Only audit files changed since the given git ref.")
    p_audit.add_argument("--snapshot", help="Write a snapshot of structured-data entities and findings to this JSON file.")
    p_audit.add_argument("--diff", help="Compare this run against a previous --snapshot JSON file and report added, removed, and changed entities and new or resolved findings.")
    p_audit.set_defaults(func=_cmd_audit)

    p_rules = sub.add_parser("list-rules", help="List all SCH001-SCH029 validation rules.")
    p_rules.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p_rules.set_defaults(func=_cmd_list_rules)

    p_mcp = sub.add_parser("mcp", help="Run as a stdio MCP server (JSON-RPC 2.0).")
    p_mcp.set_defaults(func=lambda _a: run_stdio_server())

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.mcp:
        return run_stdio_server()
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    return int(args.func(args))
