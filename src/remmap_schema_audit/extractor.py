"""Pure-stdlib multi-format structured-data (JSON-LD, Microdata, RDFa Lite) and visible-text extractor."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any

from .model import Entity, PageExtraction, ParseIssue
from .vocabulary import normalize_type_name

VOID_ELEMENTS: frozenset[str] = frozenset(
    {
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    }
)

INVISIBLE_TAGS: frozenset[str] = frozenset(
    {"head", "script", "style", "noscript", "template", "svg"}
)

_HIDDEN_STYLE_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden)", re.IGNORECASE
)


def _is_hidden_attrs(attrs: dict[str, str | None]) -> bool:
    if "hidden" in attrs:
        return True
    if (attrs.get("aria-hidden") or "").strip().lower() == "true":
        return True
    style = attrs.get("style") or ""
    if style and _HIDDEN_STYLE_RE.search(style):
        return True
    return False


def _clean_text(parts: list[str]) -> str:
    return re.sub(r"\s+", " ", "".join(parts)).strip()


def _extract_attr_value(tag: str, attrs: dict[str, str | None], text: str) -> str:
    """Extract Microdata/RDFa scalar value from element attributes or text."""
    if attrs.get("content") is not None:
        return (attrs.get("content") or "").strip()
    if tag in ("a", "area", "link") and attrs.get("href") is not None:
        return (attrs.get("href") or "").strip()
    if tag in ("audio", "embed", "iframe", "img", "source", "track", "video") and attrs.get("src") is not None:
        return (attrs.get("src") or "").strip()
    if tag == "object" and attrs.get("data") is not None:
        return (attrs.get("data") or "").strip()
    if tag in ("data", "meter") and attrs.get("value") is not None:
        return (attrs.get("value") or "").strip()
    if tag == "time" and attrs.get("datetime") is not None:
        return (attrs.get("datetime") or "").strip()
    if attrs.get("resource") is not None:
        return (attrs.get("resource") or "").strip()
    return text.strip()


def _parse_jsonld_node(
    node: Any,
    *,
    source: str,
    line: int,
    block_index: int,
    inherited_context: Any,
    is_nested: bool,
    parent_id: str | None,
    out_entities: list[Entity],
) -> Entity | str | None:
    """Recursively extract Entity objects from a parsed JSON-LD value."""
    if isinstance(node, list):
        for item in node:
            _parse_jsonld_node(
                item,
                source=source,
                line=line,
                block_index=block_index,
                inherited_context=inherited_context,
                is_nested=is_nested,
                parent_id=parent_id,
                out_entities=out_entities,
            )
        return None

    if not isinstance(node, dict):
        return None

    ctx = node.get("@context", inherited_context)

    # Handle @graph container
    if "@graph" in node and isinstance(node["@graph"], list):
        for gitem in node["@graph"]:
            _parse_jsonld_node(
                gitem,
                source=source,
                line=line,
                block_index=block_index,
                inherited_context=ctx,
                is_nested=False,
                parent_id=None,
                out_entities=out_entities,
            )
        # If the container itself also declares a @type, process it too; otherwise return.
        if "@type" not in node:
            return None

    non_keyword_keys = [k for k in node.keys() if not k.startswith("@")]
    raw_id = node.get("@id")
    entity_id = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else None

    # Pure @id reference object (e.g. {"@id": "https://example.com/#org"})
    if entity_id and "@type" not in node and not non_keyword_keys:
        return entity_id

    raw_types = node.get("@type")
    types: list[str] = []
    if isinstance(raw_types, str):
        types = [normalize_type_name(raw_types)]
    elif isinstance(raw_types, list):
        types = [normalize_type_name(str(t)) for t in raw_types if isinstance(t, str) and t.strip()]

    entity = Entity(
        source=source,
        format="json-ld",
        line=line,
        types=types,
        entity_id=entity_id,
        context=ctx,
        is_nested=is_nested,
        parent_id=parent_id,
        block_index=block_index,
    )
    out_entities.append(entity)

    for key, val in node.items():
        if key.startswith("@"):
            continue
        values_list = val if isinstance(val, list) else [val]
        normalized_vals: list[Any] = []
        for item in values_list:
            if isinstance(item, dict):
                sub = _parse_jsonld_node(
                    item,
                    source=source,
                    line=line,
                    block_index=block_index,
                    inherited_context=ctx,
                    is_nested=True,
                    parent_id=entity_id,
                    out_entities=out_entities,
                )
                if isinstance(sub, str):
                    # Pure @id reference
                    entity.referenced_ids.append((key, sub))
                    normalized_vals.append({"@id": sub})
                elif isinstance(sub, Entity):
                    if sub.entity_id:
                        entity.referenced_ids.append((key, sub.entity_id))
                    normalized_vals.append(sub)
                else:
                    normalized_vals.append(item)
            else:
                normalized_vals.append(item)
        entity.properties[key] = normalized_vals

    return entity


def extract_jsonld_text(text: str, source: str, *, start_line: int = 1, block_index: int = 0) -> PageExtraction:
    """Extract entities and syntax issues from standalone JSON-LD text."""
    result = PageExtraction(source=source, jsonld_blocks=1)
    stripped = text.strip()
    if not stripped:
        result.issues.append(
            ParseIssue(
                code="EMPTY_BLOCK",
                source=source,
                line=start_line,
                message="Empty JSON-LD block.",
            )
        )
        return result

    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        err_line = start_line + max(exc.lineno - 1, 0)
        result.issues.append(
            ParseIssue(
                code="MALFORMED_JSONLD",
                source=source,
                line=err_line,
                message=f"Malformed JSON-LD: {exc.msg} (column {exc.colno}).",
            )
        )
        return result

    if isinstance(parsed, dict) and not parsed:
        result.issues.append(
            ParseIssue(
                code="EMPTY_BLOCK",
                source=source,
                line=start_line,
                message="Empty JSON-LD object {}.",
            )
        )
        return result
    if isinstance(parsed, list) and not parsed:
        result.issues.append(
            ParseIssue(
                code="EMPTY_BLOCK",
                source=source,
                line=start_line,
                message="Empty JSON-LD array [].",
            )
        )
        return result

    _parse_jsonld_node(
        parsed,
        source=source,
        line=start_line,
        block_index=block_index,
        inherited_context=None,
        is_nested=False,
        parent_id=None,
        out_entities=result.entities,
    )
    return result


@dataclass
class _ElemFrame:
    tag: str
    attrs: dict[str, str | None]
    line: int
    hidden: bool
    invisible_tag: bool
    text_parts: list[str] = field(default_factory=list)
    microdata_entity: Entity | None = None
    microdata_props: list[str] = field(default_factory=list)
    microdata_parent: Entity | None = None
    rdfa_vocab: str | None = None
    rdfa_entity: Entity | None = None
    rdfa_props: list[str] = field(default_factory=list)
    rdfa_parent: Entity | None = None


class _StructuredHTMLParser(HTMLParser):
    """Single-pass HTML parser extracting JSON-LD, Microdata, RDFa Lite, and visible text."""

    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=True)
        self.source = source
        self.result = PageExtraction(source=source)
        self._stack: list[_ElemFrame] = []
        self._visible_parts: list[str] = []
        self._in_title = False
        self._title_parts: list[str] = []
        self._in_jsonld = False
        self._jsonld_start_line = 1
        self._jsonld_parts: list[str] = []
        self._jsonld_block_idx = 0
        # For microdata itemref resolution: id -> list of (prop_name, value)
        self._id_props: dict[str, list[tuple[str, Any]]] = {}
        self._pending_itemrefs: list[tuple[Entity, list[str]]] = []

    def _current_microdata_entity(self) -> Entity | None:
        for frame in reversed(self._stack):
            if frame.microdata_entity is not None:
                return frame.microdata_entity
        return None

    def _current_rdfa_entity(self) -> Entity | None:
        for frame in reversed(self._stack):
            if frame.rdfa_entity is not None:
                return frame.rdfa_entity
        return None

    def _current_rdfa_vocab(self) -> str | None:
        for frame in reversed(self._stack):
            if frame.rdfa_vocab is not None:
                return frame.rdfa_vocab
        return None

    def _is_currently_invisible(self) -> bool:
        for frame in self._stack:
            if frame.hidden or frame.invisible_tag:
                return True
        return False

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attrs: dict[str, str | None] = {k.lower(): v for k, v in attrs_list}
        line, _ = self.getpos()

        # Canonical link
        if tag_l == "link":
            rel = (attrs.get("rel") or "").lower().split()
            if "canonical" in rel and attrs.get("href"):
                self.result.canonical_url = (attrs.get("href") or "").strip()

        # Title
        if tag_l == "title":
            self._in_title = True

        # JSON-LD script block
        if tag_l == "script":
            stype = (attrs.get("type") or "").split(";")[0].strip().lower()
            if stype == "application/ld+json":
                self._in_jsonld = True
                self._jsonld_start_line = line
                self._jsonld_parts = []

        # Microdata
        parent_md = self._current_microdata_entity()
        md_props = [p for p in (attrs.get("itemprop") or "").split() if p]
        md_entity: Entity | None = None
        if "itemscope" in attrs:
            raw_types = [t for t in (attrs.get("itemtype") or "").split() if t]
            types = [normalize_type_name(t) for t in raw_types]
            itemid = (attrs.get("itemid") or "").strip() or None
            is_nested = parent_md is not None and bool(md_props)
            md_entity = Entity(
                source=self.source,
                format="microdata",
                line=line,
                types=types,
                entity_id=itemid,
                is_nested=is_nested,
                parent_id=parent_md.entity_id if (is_nested and parent_md) else None,
            )
            self.result.entities.append(md_entity)
            self.result.microdata_items += 1
            if is_nested and parent_md is not None:
                for p in md_props:
                    parent_md.properties.setdefault(p, []).append(md_entity)
                    if itemid:
                        parent_md.referenced_ids.append((p, itemid))
            itemref = [r for r in (attrs.get("itemref") or "").split() if r]
            if itemref:
                self._pending_itemrefs.append((md_entity, itemref))

        # RDFa Lite
        parent_rdfa = self._current_rdfa_entity()
        vocab = attrs.get("vocab")
        if vocab is not None:
            vocab = vocab.strip()
        effective_vocab = vocab if vocab is not None else self._current_rdfa_vocab()
        rdfa_props = [normalize_type_name(p) for p in (attrs.get("property") or "").split() if p]
        rdfa_entity: Entity | None = None
        if attrs.get("typeof") is not None:
            raw_typeof = [t for t in (attrs.get("typeof") or "").split() if t]
            types = [normalize_type_name(t) for t in raw_typeof]
            rdfa_id = (attrs.get("about") or attrs.get("resource") or "").strip() or None
            is_nested_rdfa = parent_rdfa is not None and bool(rdfa_props)
            rdfa_entity = Entity(
                source=self.source,
                format="rdfa",
                line=line,
                types=types,
                entity_id=rdfa_id,
                context=effective_vocab,
                is_nested=is_nested_rdfa,
                parent_id=parent_rdfa.entity_id if (is_nested_rdfa and parent_rdfa) else None,
            )
            self.result.entities.append(rdfa_entity)
            self.result.rdfa_items += 1
            if is_nested_rdfa and parent_rdfa is not None:
                for p in rdfa_props:
                    parent_rdfa.properties.setdefault(p, []).append(rdfa_entity)
                    if rdfa_id:
                        parent_rdfa.referenced_ids.append((p, rdfa_id))

        frame = _ElemFrame(
            tag=tag_l,
            attrs=attrs,
            line=line,
            hidden=_is_hidden_attrs(attrs),
            invisible_tag=tag_l in INVISIBLE_TAGS,
            microdata_entity=md_entity,
            microdata_props=md_props if md_entity is None else [],
            microdata_parent=parent_md,
            rdfa_vocab=vocab,
            rdfa_entity=rdfa_entity,
            rdfa_props=rdfa_props if rdfa_entity is None else [],
            rdfa_parent=parent_rdfa,
        )

        if tag_l in VOID_ELEMENTS:
            self._finalize_frame(frame)
        else:
            self._stack.append(frame)

    def handle_startendtag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        self.handle_starttag(tag, attrs_list)
        if tag_l not in VOID_ELEMENTS:
            self.handle_endtag(tag)

    def handle_data(self, data: str) -> None:
        if self._in_jsonld:
            self._jsonld_parts.append(data)
            return
        if self._in_title:
            self._title_parts.append(data)
        if not self._is_currently_invisible():
            self._visible_parts.append(data)
        for frame in self._stack:
            if frame.microdata_props or frame.rdfa_props or frame.attrs.get("id"):
                frame.text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "title":
            self._in_title = False
        if tag_l == "script" and self._in_jsonld:
            self._in_jsonld = False
            raw = "".join(self._jsonld_parts)
            self._jsonld_parts = []
            sub = extract_jsonld_text(
                raw,
                self.source,
                start_line=self._jsonld_start_line,
                block_index=self._jsonld_block_idx,
            )
            self._jsonld_block_idx += 1
            self.result.jsonld_blocks += 1
            self.result.entities.extend(sub.entities)
            self.result.issues.extend(sub.issues)

        if tag_l in VOID_ELEMENTS:
            return

        # Pop matching frame (tolerating unclosed HTML tags)
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx].tag == tag_l:
                for popped in reversed(self._stack[idx:]):
                    self._finalize_frame(popped)
                del self._stack[idx:]
                break

    def _finalize_frame(self, frame: _ElemFrame) -> None:
        text = _clean_text(frame.text_parts)
        elem_id = (frame.attrs.get("id") or "").strip()

        if frame.microdata_props:
            val = _extract_attr_value(frame.tag, frame.attrs, text)
            if frame.microdata_parent is not None:
                for p in frame.microdata_props:
                    frame.microdata_parent.properties.setdefault(p, []).append(val)
            if elem_id:
                for p in frame.microdata_props:
                    self._id_props.setdefault(elem_id, []).append((p, val))

        if frame.rdfa_props and frame.rdfa_parent is not None:
            val = _extract_attr_value(frame.tag, frame.attrs, text)
            for p in frame.rdfa_props:
                frame.rdfa_parent.properties.setdefault(p, []).append(val)

    def finalize(self) -> PageExtraction:
        # Flush any unclosed frames
        for frame in reversed(self._stack):
            self._finalize_frame(frame)
        self._stack.clear()

        # Resolve microdata itemref
        for entity, ref_ids in self._pending_itemrefs:
            for rid in ref_ids:
                for prop, val in self._id_props.get(rid, []):
                    entity.properties.setdefault(prop, []).append(val)

        self.result.visible_text = _clean_text(self._visible_parts)
        self.result.page_title = _clean_text(self._title_parts)
        return self.result


def extract_html(html: str, source: str) -> PageExtraction:
    """Extract JSON-LD, Microdata, RDFa Lite, and visible text from an HTML document."""
    parser = _StructuredHTMLParser(source)
    parser.feed(html)
    parser.close()
    return parser.finalize()
