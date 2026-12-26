"""Structured-data snapshots and change tracking (--snapshot / --diff)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from . import __version__
from .baseline import finding_fingerprint
from .engine import TargetResult
from .model import Entity

SNAPSHOT_KIND = "remmap-schema-audit-snapshot"


def _canonical(value: Any) -> Any:
    if isinstance(value, Entity):
        return {
            "@id": value.entity_id,
            "@type": list(value.types),
            **{k: [_canonical(v) for v in vals] for k, vals in sorted(value.properties.items())},
        }
    if isinstance(value, dict):
        return {k: _canonical(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        return [_canonical(v) for v in value]
    return value


def _entity_record(ent: Entity) -> dict[str, Any]:
    props = _canonical({k: list(v) for k, v in ent.properties.items()})
    body = json.dumps({"types": sorted(ent.types), "properties": props}, sort_keys=True, ensure_ascii=False)
    name = None
    for key in ("name", "headline"):
        for v in ent.properties.get(key, []):
            if isinstance(v, str) and v.strip():
                name = v.strip()
                break
        if name:
            break
    return {
        "id": ent.entity_id,
        "types": list(ent.types),
        "name": name,
        "format": ent.format,
        "nested": ent.is_nested,
        "hash": hashlib.sha256(body.encode("utf-8")).hexdigest()[:16],
        "properties": props,
    }


def build_snapshot(results: list[TargetResult]) -> dict[str, Any]:
    sources: dict[str, Any] = {}
    for r in results:
        key = r.source.replace("\\", "/")
        findings = []
        seen: set[str] = set()
        for f in r.findings:
            fp = finding_fingerprint(f)
            if fp in seen:
                continue
            seen.add(fp)
            findings.append(
                {
                    "fingerprint": fp,
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "message": f.message,
                }
            )
        sources[key] = {
            "entities": [_entity_record(e) for e in r.extraction.entities],
            "findings": findings,
        }
    return {
        "tool": "remmap-schema-audit",
        "kind": SNAPSHOT_KIND,
        "version": __version__,
        "sources": sources,
    }


def write_snapshot(path: Path, results: list[TargetResult]) -> None:
    path.write_text(json.dumps(build_snapshot(results), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def load_snapshot(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("sources"), dict):
        raise ValueError(f"invalid snapshot format in {path}")
    return data


def _match_entities(prev: list[dict[str, Any]], curr: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[tuple[dict[str, Any], dict[str, Any]]]]:
    """Pair entities by @id, then by (types, name), then by identical content hash."""
    prev_left = list(enumerate(prev))
    curr_left = list(enumerate(curr))
    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []

    def key_id(e: dict[str, Any]) -> Any:
        return e.get("id") or None

    def key_tn(e: dict[str, Any]) -> Any:
        return (tuple(e.get("types") or []), e.get("name")) if (e.get("types") or e.get("name")) else None

    def key_hash(e: dict[str, Any]) -> Any:
        return e.get("hash")

    for keyfn in (key_id, key_tn, key_hash):
        used_prev: set[int] = set()
        used_curr: set[int] = set()
        for pi, pe in prev_left:
            k = keyfn(pe)
            if k is None:
                continue
            for ci, ce in curr_left:
                if ci in used_curr:
                    continue
                if keyfn(ce) == k:
                    pairs.append((pe, ce))
                    used_prev.add(pi)
                    used_curr.add(ci)
                    break
        prev_left = [(i, e) for i, e in prev_left if i not in used_prev]
        curr_left = [(i, e) for i, e in curr_left if i not in used_curr]
    return [e for _, e in curr_left], [e for _, e in prev_left], pairs


def _label(e: dict[str, Any]) -> str:
    t = "/".join(e.get("types") or []) or "Entity"
    if e.get("id"):
        return f"{t} ({e['id']})"
    if e.get("name"):
        return f"{t} '{e['name']}'"
    return t


def _changed_properties(a: dict[str, Any], b: dict[str, Any]) -> list[str]:
    pa = a.get("properties") or {}
    pb = b.get("properties") or {}
    keys = sorted(set(pa) | set(pb))
    changed = [k for k in keys if pa.get(k) != pb.get(k)]
    if sorted(a.get("types") or []) != sorted(b.get("types") or []):
        changed.insert(0, "@type")
    return changed


def diff_snapshots(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    prev_sources: dict[str, Any] = previous.get("sources", {})
    curr_sources: dict[str, Any] = current.get("sources", {})
    out: dict[str, Any] = {
        "sources_added": sorted(set(curr_sources) - set(prev_sources)),
        "sources_removed": sorted(set(prev_sources) - set(curr_sources)),
        "entities_added": [],
        "entities_removed": [],
        "entities_changed": [],
        "findings_new": [],
        "findings_resolved": [],
    }
    for src in sorted(set(prev_sources) | set(curr_sources)):
        p = prev_sources.get(src) or {"entities": [], "findings": []}
        c = curr_sources.get(src) or {"entities": [], "findings": []}
        added, removed, pairs = _match_entities(list(p.get("entities") or []), list(c.get("entities") or []))
        for e in added:
            out["entities_added"].append({"source": src, "entity": _label(e)})
        for e in removed:
            out["entities_removed"].append({"source": src, "entity": _label(e)})
        for pe, ce in pairs:
            if pe.get("hash") != ce.get("hash"):
                out["entities_changed"].append(
                    {"source": src, "entity": _label(ce), "changed_properties": _changed_properties(pe, ce)}
                )
        pf = {f.get("fingerprint"): f for f in p.get("findings") or []}
        cf = {f.get("fingerprint"): f for f in c.get("findings") or []}
        for fp, f in cf.items():
            if fp not in pf:
                out["findings_new"].append({"source": src, "rule_id": f.get("rule_id"), "severity": f.get("severity"), "message": f.get("message")})
        for fp, f in pf.items():
            if fp not in cf:
                out["findings_resolved"].append({"source": src, "rule_id": f.get("rule_id"), "severity": f.get("severity"), "message": f.get("message")})
    out["summary"] = {k: len(v) for k, v in out.items() if isinstance(v, list)}
    out["has_changes"] = any(out["summary"].values())
    return out


def format_diff_text(diff: dict[str, Any]) -> str:
    lines = ["", "Snapshot diff:"]
    s = diff["summary"]
    lines.append(
        "  sources +{sources_added}/-{sources_removed}, entities +{entities_added}/-{entities_removed}/~{entities_changed}, "
        "findings new {findings_new}, resolved {findings_resolved}".format(**s)
    )
    for src in diff["sources_added"]:
        lines.append(f"  + source {src}")
    for src in diff["sources_removed"]:
        lines.append(f"  - source {src}")
    for e in diff["entities_added"]:
        lines.append(f"  + entity {e['entity']} in {e['source']}")
    for e in diff["entities_removed"]:
        lines.append(f"  - entity {e['entity']} in {e['source']}")
    for e in diff["entities_changed"]:
        lines.append(f"  ~ entity {e['entity']} in {e['source']} (changed: {', '.join(e['changed_properties'])})")
    for f in diff["findings_new"]:
        lines.append(f"  + finding {f['rule_id']} [{str(f['severity']).upper()}] in {f['source']}: {f['message']}")
    for f in diff["findings_resolved"]:
        lines.append(f"  - finding {f['rule_id']} in {f['source']}: {f['message']}")
    return "\n".join(lines) + "\n"
