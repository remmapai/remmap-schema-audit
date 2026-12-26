"""Text, JSON, Markdown, standalone HTML, and SARIF 2.1.0 report formatters."""

from __future__ import annotations

import html as html_mod
import json
from typing import Any

from . import __version__
from .model import Finding
from .rules import RULES

TOOL = "remmap-schema-audit"
SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {"total": len(findings), "error": 0, "warning": 0, "info": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    return counts


def format_text(
    findings: list[Finding],
    *,
    files: list[dict[str, Any]] | None = None,
    baseline_suppressed: int = 0,
) -> str:
    c = summarize(findings)
    header = (
        f"{TOOL} {__version__}: files={len(files or [])}, findings={c['total']}, "
        f"error={c['error']}, warning={c['warning']}, info={c['info']}"
    )
    if baseline_suppressed:
        header += f", baseline_suppressed={baseline_suppressed}"
    lines = [header]
    for fmeta in files or []:
        lines.append(
            f"  {fmeta['path']}: entities={fmeta['entities']} "
            f"(json-ld={fmeta['jsonld_blocks']}, microdata={fmeta['microdata_items']}, rdfa={fmeta['rdfa_items']}), "
            f"findings={fmeta['findings']}"
        )
    for f in findings:
        loc = f"{f.target}:{f.line}" if f.line is not None else f.target
        lines.append(f"{loc}: {f.severity.upper():7s} {f.rule_id} {f.message}")
    if not findings:
        lines.append("  No findings.")
    return "\n".join(lines) + "\n"


def format_json(
    findings: list[Finding],
    *,
    files: list[dict[str, Any]] | None = None,
    baseline_suppressed: int = 0,
) -> str:
    payload: dict[str, Any] = {
        "tool": TOOL,
        "version": __version__,
        "summary": summarize(findings),
        "files": files or [],
        "findings": [f.to_dict() for f in findings],
    }
    if baseline_suppressed:
        payload["baseline_suppressed"] = baseline_suppressed
    return json.dumps(payload, indent=2) + "\n"


def format_markdown(
    findings: list[Finding],
    *,
    files: list[dict[str, Any]] | None = None,
    baseline_suppressed: int = 0,
) -> str:
    c = summarize(findings)
    lines = [
        f"# {TOOL} v{__version__} Report",
        "",
        f"- **Files audited:** {len(files or [])}",
        f"- **Total findings:** {c['total']} (errors: {c['error']}, warnings: {c['warning']}, info: {c['info']})",
    ]
    if baseline_suppressed:
        lines.append(f"- **Baseline/ignore suppressed:** {baseline_suppressed}")
    lines.append("")

    if files:
        lines.extend(
            [
                "## Files",
                "",
                "| Source | Entities | JSON-LD Blocks | Microdata | RDFa | Findings |",
                "| --- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for fm in files:
            lines.append(
                f"| `{fm['path']}` | {fm['entities']} | {fm['jsonld_blocks']} | "
                f"{fm['microdata_items']} | {fm['rdfa_items']} | {fm['findings']} |"
            )
        lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not findings:
        lines.append("No findings.")
    else:
        lines.extend(
            [
                "| Severity | Rule | Location | Category | Message |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for f in findings:
            loc = f"{f.target}:{f.line}" if f.line is not None else f.target
            msg = f.message.replace("|", "\\|")
            lines.append(f"| {f.severity.upper()} | `{f.rule_id}` | `{loc}` | {f.category} | {msg} |")
    lines.append("")
    return "\n".join(lines)


def format_html(
    findings: list[Finding],
    *,
    files: list[dict[str, Any]] | None = None,
    baseline_suppressed: int = 0,
) -> str:
    c = summarize(findings)
    esc = html_mod.escape

    file_rows = []
    for fm in files or []:
        file_rows.append(
            "<tr>"
            f"<td><code>{esc(str(fm['path']))}</code></td>"
            f"<td>{fm['entities']}</td>"
            f"<td>{fm['jsonld_blocks']}</td>"
            f"<td>{fm['microdata_items']}</td>"
            f"<td>{fm['rdfa_items']}</td>"
            f"<td>{fm['findings']}</td>"
            "</tr>"
        )

    finding_rows = []
    for f in findings:
        loc = f"{f.target}:{f.line}" if f.line is not None else f.target
        finding_rows.append(
            "<tr>"
            f"<td><span class='badge badge-{esc(f.severity)}'>{esc(f.severity.upper())}</span></td>"
            f"<td><code>{esc(f.rule_id)}</code></td>"
            f"<td><code>{esc(loc)}</code></td>"
            f"<td>{esc(f.category)}</td>"
            f"<td>{esc(f.message)}<div class='rem'>{esc(f.remediation)}</div></td>"
            "</tr>"
        )

    suppressed_note = (
        f"<div class='card'><div class='num'>{baseline_suppressed}</div><div class='lbl'>Suppressed</div></div>"
        if baseline_suppressed
        else ""
    )

    findings_section = (
        "<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Category</th><th>Message</th></tr></thead>"
        f"<tbody>{''.join(finding_rows)}</tbody></table>"
        if finding_rows
        else "<p class='ok'>No findings detected.</p>"
    )

    files_section = (
        "<h2>Audited Sources</h2>"
        "<table><thead><tr><th>Source</th><th>Entities</th><th>JSON-LD</th><th>Microdata</th><th>RDFa</th><th>Findings</th></tr></thead>"
        f"<tbody>{''.join(file_rows)}</tbody></table>"
        if file_rows
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(TOOL)} v{esc(__version__)} Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem; color: #1f2937; background: #f9fafb; }}
  h1 {{ margin-top: 0; font-size: 1.5rem; }}
  h2 {{ margin-top: 2rem; font-size: 1.15rem; }}
  .cards {{ display: flex; gap: 1rem; flex-wrap: wrap; margin: 1rem 0 1.5rem; }}
  .card {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 0.9rem 1.2rem; min-width: 110px; }}
  .num {{ font-size: 1.6rem; font-weight: 700; }}
  .lbl {{ font-size: 0.8rem; color: #6b7280; text-transform: uppercase; letter-spacing: 0.04em; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 0.65rem 0.8rem; border-bottom: 1px solid #e5e7eb; vertical-align: top; font-size: 0.9rem; }}
  th {{ background: #f3f4f6; font-weight: 600; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85em; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 700; }}
  .badge-error {{ background: #fee2e2; color: #991b1b; }}
  .badge-warning {{ background: #fef3c7; color: #92400e; }}
  .badge-info {{ background: #dbeafe; color: #1e40af; }}
  .rem {{ color: #4b5563; font-size: 0.82rem; margin-top: 0.25rem; }}
  .ok {{ background: #ecfdf5; color: #065f46; border: 1px solid #a7f3d0; padding: 0.8rem 1rem; border-radius: 8px; }}
</style>
</head>
<body>
<h1>{esc(TOOL)} v{esc(__version__)} Report</h1>
<div class="cards">
  <div class="card"><div class="num">{len(files or [])}</div><div class="lbl">Sources</div></div>
  <div class="card"><div class="num">{c['total']}</div><div class="lbl">Findings</div></div>
  <div class="card"><div class="num">{c['error']}</div><div class="lbl">Errors</div></div>
  <div class="card"><div class="num">{c['warning']}</div><div class="lbl">Warnings</div></div>
  <div class="card"><div class="num">{c['info']}</div><div class="lbl">Info</div></div>
  {suppressed_note}
</div>
{files_section}
<h2>Findings</h2>
{findings_section}
</body>
</html>
"""


def format_sarif(findings: list[Finding]) -> str:
    used = sorted({f.rule_id for f in findings})
    sarif_rules = []
    for rid in used:
        rule = RULES.get(rid)
        if not rule:
            continue
        sarif_rules.append(
            {
                "id": rule.id,
                "name": rule.id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(rule.severity, "warning")},
                "properties": {"category": rule.category, "tags": ["structured-data", "schema-org", rule.category]},
            }
        )

    results = []
    for f in findings:
        uri = f.target.replace("\\", "/")
        start_line = f.line if f.line is not None and f.line >= 1 else 1
        res_entry: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": start_line},
                    }
                }
            ],
        }
        rule = RULES.get(f.rule_id)
        if rule and rule.remediation:
            res_entry["fixes"] = [
                {
                    "description": {"text": rule.remediation},
                    "artifactChanges": [
                        {
                            "artifactLocation": {"uri": uri},
                            "replacements": [
                                {
                                    "deletedRegion": {
                                        "startLine": start_line,
                                        "startColumn": 1,
                                        "endLine": start_line,
                                        "endColumn": 1,
                                    }
                                }
                            ],
                        }
                    ],
                }
            ]
        results.append(res_entry)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL,
                        "version": __version__,
                        "informationUri": "https://github.com/remmapai/remmap-schema-audit",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"
