"""Baselines, ignore files, and git PR diff filtering (--changed-since)."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

from . import __version__
from .model import Finding


def finding_fingerprint(f: Finding) -> str:
    """Stable fingerprint independent of line-number shifts."""
    norm_target = f.target.replace("\\", "/")
    raw = f"{f.rule_id}|{norm_target}|{f.message}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def write_baseline(path: Path, findings: list[Finding]) -> None:
    entries = []
    seen: set[str] = set()
    for f in findings:
        fp = finding_fingerprint(f)
        if fp in seen:
            continue
        seen.add(fp)
        entries.append(
            {
                "fingerprint": fp,
                "rule_id": f.rule_id,
                "target": f.target.replace("\\", "/"),
                "message": f.message,
            }
        )
    payload = {
        "tool": "remmap-schema-audit",
        "version": __version__,
        "count": len(entries),
        "entries": entries,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise ValueError(f"invalid baseline format in {path}")
    return {str(e["fingerprint"]) for e in data["entries"] if isinstance(e, dict) and "fingerprint" in e}


def filter_baseline(findings: list[Finding], baseline_fps: set[str]) -> tuple[list[Finding], int]:
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        if finding_fingerprint(f) in baseline_fps:
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed


def load_ignore_file(path: Path) -> list[dict[str, Any]]:
    """Load ignore directives from plain-text or JSON file.

    Text format (one per line, '#' comments allowed):
      SCH009                  -> ignore rule globally
      SCH009:about.html       -> ignore rule when target path contains substring
      SCH009:about.html:12    -> ignore rule at specific line in matching target
    """
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    entries: list[str] = []
    if stripped.startswith("{") or stripped.startswith("["):
        data = json.loads(text)
        raw_list = data.get("ignores", []) if isinstance(data, dict) else data
        entries = [str(x) for x in raw_list]
    else:
        for line in text.splitlines():
            clean = line.split("#", 1)[0].strip()
            if clean:
                entries.append(clean)

    directives: list[dict[str, Any]] = []
    for item in entries:
        parts = item.split(":")
        rule_id = parts[0].strip().upper()
        target_sub = parts[1].strip() if len(parts) >= 2 and parts[1].strip() else None
        line_no = int(parts[2].strip()) if len(parts) >= 3 and parts[2].strip().isdigit() else None
        if rule_id:
            directives.append({"rule_id": rule_id, "target": target_sub, "line": line_no})
    return directives


def filter_ignores(findings: list[Finding], directives: list[dict[str, Any]]) -> tuple[list[Finding], int]:
    if not directives:
        return findings, 0
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        norm_target = f.target.replace("\\", "/")
        matched = False
        for d in directives:
            if d["rule_id"] != f.rule_id:
                continue
            if d["target"] and d["target"] not in norm_target:
                continue
            if d["line"] is not None and f.line != d["line"]:
                continue
            matched = True
            break
        if matched:
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed


def git_changed_files(ref: str, *, cwd: Path | None = None) -> set[Path]:
    """Return paths of files modified since git ref (committed + unstaged + staged)."""
    base_dir = cwd or Path.cwd()
    top = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=str(base_dir),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    repo_root = Path(top)

    out = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMRTUXB", ref],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    changed: set[Path] = set()
    for line in out.splitlines():
        rel = line.strip()
        if rel:
            p = (repo_root / rel).resolve()
            if p.is_file():
                changed.add(p)
    return changed
