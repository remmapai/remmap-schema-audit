"""Audit orchestrator for HTML/JSON-LD strings, local files/directories, URLs, and sitemaps."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .extractor import extract_html, extract_jsonld_text
from .fetcher import fetch_sitemap_urls, fetch_url
from .model import Finding, PageExtraction
from .rules import validate_extraction

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({".html", ".htm", ".xhtml", ".jsonld"})
SKIP_DIRS: frozenset[str] = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"})


@dataclass
class TargetResult:
    source: str
    extraction: PageExtraction
    findings: list[Finding] = field(default_factory=list)

    def to_meta(self) -> dict[str, Any]:
        return {
            "path": self.source,
            "entities": len(self.extraction.entities),
            "jsonld_blocks": self.extraction.jsonld_blocks,
            "microdata_items": self.extraction.microdata_items,
            "rdfa_items": self.extraction.rdfa_items,
            "findings": len(self.findings),
        }


def audit_html_text(html: str, source: str = "<html-input>") -> TargetResult:
    extraction = extract_html(html, source)
    findings = validate_extraction(extraction)
    return TargetResult(source=source, extraction=extraction, findings=findings)


def audit_jsonld_text(text: str, source: str = "<jsonld-input>") -> TargetResult:
    extraction = extract_jsonld_text(text, source)
    findings = validate_extraction(extraction)
    return TargetResult(source=source, extraction=extraction, findings=findings)


def audit_file(path: Path) -> TargetResult:
    text = path.read_text(encoding="utf-8", errors="replace")
    source = str(path)
    if path.suffix.lower() in (".jsonld", ".json"):
        return audit_jsonld_text(text, source)
    return audit_html_text(text, source)


def discover_files(target: Path) -> list[Path]:
    """Discover auditable HTML and JSON-LD files from a file or directory path."""
    if target.is_file():
        return [target]
    if not target.is_dir():
        raise FileNotFoundError(f"path not found: {target}")
    found: list[Path] = []
    for p in sorted(target.rglob("*")):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() in SUPPORTED_EXTENSIONS:
            found.append(p)
    return found


def audit_path(target: Path, *, only_files: set[Path] | None = None) -> list[TargetResult]:
    files = discover_files(target)
    if only_files is not None:
        resolved_only = {p.resolve() for p in only_files}
        files = [f for f in files if f.resolve() in resolved_only]
    return [audit_file(f) for f in files]


def audit_url(url: str, *, timeout: float = 10.0) -> TargetResult:
    resp = fetch_url(url, timeout=timeout)
    ctype = resp.content_type.lower()
    if "application/ld+json" in ctype or resp.url.lower().endswith(".jsonld"):
        return audit_jsonld_text(resp.text, resp.url)
    return audit_html_text(resp.text, resp.url)


def audit_sitemap(sitemap_url: str, *, max_pages: int = 25, timeout: float = 10.0) -> list[TargetResult]:
    urls = fetch_sitemap_urls(sitemap_url, max_pages=max_pages, timeout=timeout)
    results: list[TargetResult] = []
    for u in urls:
        results.append(audit_url(u, timeout=timeout))
    return results


def summarize_entity_graph(extraction: PageExtraction) -> dict[str, Any]:
    """Return a structured summary of the entity graph for inspection and MCP tools."""
    defined_ids = {e.entity_id for e in extraction.entities if e.entity_id}
    edges: list[dict[str, str]] = []
    dangling: list[dict[str, str]] = []
    incoming: set[str] = set()
    outgoing: set[int] = set()

    for idx, ent in enumerate(extraction.entities):
        src_label = ent.entity_id or f"{ent.primary_type() or 'Entity'}@L{ent.line}"
        for prop, tgt in ent.referenced_ids:
            outgoing.add(idx)
            if tgt in defined_ids:
                incoming.add(tgt)
                edges.append({"from": src_label, "property": prop, "to": tgt})
            else:
                dangling.append({"from": src_label, "property": prop, "to": tgt})

    orphans = [
        e.to_summary_dict()
        for idx, e in enumerate(extraction.entities)
        if not e.is_nested
        and idx not in outgoing
        and not (e.entity_id and e.entity_id in incoming)
    ]

    return {
        "source": extraction.source,
        "entity_count": len(extraction.entities),
        "defined_ids": sorted(defined_ids),
        "edges": edges,
        "dangling_references": dangling,
        "orphan_top_level_entities": orphans,
        "entities": [e.to_summary_dict() for e in extraction.entities],
    }
