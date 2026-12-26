"""Core data models for structured-data extraction, entity graphs, and findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Entity:
    """A single structured-data entity extracted from JSON-LD, Microdata, or RDFa."""

    source: str
    format: str  # "json-ld" | "microdata" | "rdfa"
    line: int
    types: list[str] = field(default_factory=list)
    entity_id: str | None = None
    properties: dict[str, list[Any]] = field(default_factory=dict)
    context: Any | None = None
    is_nested: bool = False
    parent_id: str | None = None
    is_id_reference_only: bool = False
    referenced_ids: list[tuple[str, str]] = field(default_factory=list)  # (prop_name, target_id)
    block_index: int = 0

    def primary_type(self) -> str | None:
        return self.types[0] if self.types else None

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "id": self.entity_id,
            "types": list(self.types),
            "format": self.format,
            "source": self.source,
            "line": self.line,
            "is_nested": self.is_nested,
            "property_count": len(self.properties),
            "referenced_ids": [{"property": p, "target": t} for p, t in self.referenced_ids],
        }


@dataclass
class ParseIssue:
    """A syntax or extraction issue discovered during HTML/JSON-LD parsing."""

    code: str  # "MALFORMED_JSONLD" | "EMPTY_BLOCK"
    source: str
    line: int
    message: str


@dataclass
class HiddenSegment:
    """Text found inside a hidden DOM container (CSS/attribute/off-screen hiding)."""

    line: int
    text: str
    reason: str
    structured: bool = False  # container (or a descendant) carries Microdata/RDFa markup
    tag: str = ""


@dataclass
class RawJSONLDBlock:
    """Raw text of a <script type='application/ld+json'> block plus what follows its closing tag."""

    line: int
    raw: str
    following: str = ""
    closed: bool = True


@dataclass
class PageExtraction:
    """All structured-data entities, parse issues, and visible text from one document."""

    source: str
    entities: list[Entity] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)
    visible_text: str = ""
    page_title: str = ""
    canonical_url: str | None = None
    jsonld_blocks: int = 0
    microdata_items: int = 0
    rdfa_items: int = 0
    hidden_segments: list[HiddenSegment] = field(default_factory=list)
    raw_jsonld_blocks: list[RawJSONLDBlock] = field(default_factory=list)
    raw_text: str = ""


@dataclass(frozen=True)
class Rule:
    """Static metadata for an audit rule."""

    id: str
    severity: str  # "error" | "warning" | "info"
    category: str  # "syntax" | "vocabulary" | "completeness" | "format" | "graph" | "geo" | "alignment"
    title: str
    description: str
    remediation: str


@dataclass
class Finding:
    """A single validation finding against a document or entity."""

    rule_id: str
    severity: str
    category: str
    target: str
    line: int | None
    message: str
    entity_type: str | None = None
    entity_id: str | None = None
    property_name: str | None = None
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "target": self.target,
            "line": self.line,
            "message": self.message,
        }
        if self.entity_type:
            d["entity_type"] = self.entity_type
        if self.entity_id:
            d["entity_id"] = self.entity_id
        if self.property_name:
            d["property_name"] = self.property_name
        if self.remediation:
            d["remediation"] = self.remediation
        return d
