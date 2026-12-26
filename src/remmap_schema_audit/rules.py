"""Rule catalog (SCH001-SCH029) and deterministic validation engine."""

from __future__ import annotations

import datetime
import re
import urllib.parse
from typing import Any

from .model import Entity, Finding, PageExtraction, Rule
from .security import (
    find_html_payload,
    find_impersonation,
    find_obfuscation,
    find_prompt_injection,
    find_script_breakouts,
    iter_strings,
)
from .vocabulary import (
    AUTHORITATIVE_SAMEAS_DOMAINS,
    CURRENCY_PROPERTIES,
    DATE_PROPERTIES,
    DEPRECATED_PROPERTIES,
    ISO_4217_CURRENCIES,
    PRICE_PROPERTIES,
    TYPE_SPECS,
    URL_PROPERTIES,
    allowed_properties_for,
    suggest_property,
    suggest_type,
)

RULES: dict[str, Rule] = {
    "SCH001": Rule(
        id="SCH001",
        severity="error",
        category="syntax",
        title="Malformed JSON-LD block",
        description="A <script type='application/ld+json'> block or .jsonld file failed JSON parsing and will be ignored by search engines and AI crawlers.",
        remediation="Fix the JSON syntax error (commas, quotes, or brackets) at the reported line.",
    ),
    "SCH002": Rule(
        id="SCH002",
        severity="error",
        category="syntax",
        title="Missing or invalid @context",
        description="Top-level JSON-LD entity is missing @context or does not reference schema.org.",
        remediation='Set "@context": "https://schema.org" on the root JSON-LD object.',
    ),
    "SCH003": Rule(
        id="SCH003",
        severity="warning",
        category="syntax",
        title="Non-HTTPS @context URL",
        description="JSON-LD @context uses http://schema.org instead of the canonical https://schema.org URI.",
        remediation='Update "@context" to "https://schema.org".',
    ),
    "SCH004": Rule(
        id="SCH004",
        severity="error",
        category="vocabulary",
        title="Missing @type on entity",
        description="A structured-data entity has no @type / itemtype / typeof declaration.",
        remediation="Add a valid schema.org @type (e.g., Article, Product, Organization, WebPage).",
    ),
    "SCH005": Rule(
        id="SCH005",
        severity="error",
        category="vocabulary",
        title="Unknown or misspelled schema.org @type",
        description="Entity @type is not recognized in the bundled schema.org core vocabulary.",
        remediation="Use a valid schema.org type name (check capitalization and spelling).",
    ),
    "SCH006": Rule(
        id="SCH006",
        severity="warning",
        category="vocabulary",
        title="Unknown or misspelled property for @type",
        description="Property is not defined on this schema.org type or its parent types.",
        remediation="Remove or rename the property to a valid schema.org property for this type.",
    ),
    "SCH007": Rule(
        id="SCH007",
        severity="warning",
        category="vocabulary",
        title="Deprecated schema.org property",
        description="Entity uses a deprecated schema.org property that has a modern replacement.",
        remediation="Replace the deprecated property with its current schema.org equivalent.",
    ),
    "SCH008": Rule(
        id="SCH008",
        severity="error",
        category="completeness",
        title="Missing required property",
        description="Entity is missing a required property for rich results and AI-search indexing.",
        remediation="Add the missing required property with an accurate value.",
    ),
    "SCH009": Rule(
        id="SCH009",
        severity="info",
        category="completeness",
        title="Missing recommended property",
        description="Entity is missing a recommended property that improves rich results and AI citation quality.",
        remediation="Populate the recommended property when the information is available on the page.",
    ),
    "SCH010": Rule(
        id="SCH010",
        severity="error",
        category="format",
        title="Invalid ISO-8601 date format",
        description="Date or datetime property value is not a valid ISO-8601 date (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ).",
        remediation="Format dates using ISO-8601 (e.g., 2026-12-26 or 2026-12-26T14:30:00Z).",
    ),
    "SCH011": Rule(
        id="SCH011",
        severity="warning",
        category="format",
        title="Invalid or non-HTTPS URL property",
        description="URL property value is malformed, relative, or uses insecure http:// instead of https://.",
        remediation="Use a valid absolute https:// URL.",
    ),
    "SCH012": Rule(
        id="SCH012",
        severity="error",
        category="format",
        title="Invalid price or ISO-4217 currency",
        description="Price contains non-numeric characters (such as currency symbols) or priceCurrency is not a valid 3-letter ISO-4217 code.",
        remediation="Use a plain numeric price (e.g., 29.99) and a 3-letter uppercase ISO-4217 currency code (e.g., USD, EUR).",
    ),
    "SCH013": Rule(
        id="SCH013",
        severity="error",
        category="format",
        title="Invalid rating value or bounds",
        description="Rating value is non-numeric, outside [worstRating, bestRating], or review/rating count is invalid.",
        remediation="Ensure ratingValue is numeric within [worstRating, bestRating] (default 1-5) and counts are non-negative integers.",
    ),
    "SCH014": Rule(
        id="SCH014",
        severity="error",
        category="graph",
        title="Duplicate conflicting @id definition",
        description="Multiple entities declare the same @id with conflicting @type or core identity properties.",
        remediation="Consolidate into one canonical @id definition and reference it via {'@id': '...'} elsewhere.",
    ),
    "SCH015": Rule(
        id="SCH015",
        severity="error",
        category="graph",
        title="Dangling @id reference",
        description="An entity references an @id node that is never defined anywhere in the document's entity graph.",
        remediation="Define the target entity with matching @id in @graph or inline the entity.",
    ),
    "SCH016": Rule(
        id="SCH016",
        severity="info",
        category="graph",
        title="Disconnected orphan top-level entity",
        description="Document contains multiple top-level entities that are not linked into a unified entity graph.",
        remediation="Connect entities with @id references (e.g., publisher, author, isPartOf, mainEntity).",
    ),
    "SCH017": Rule(
        id="SCH017",
        severity="warning",
        category="geo",
        title="Missing sameAs entity disambiguation",
        description="Organization or Person entity lacks sameAs links to authoritative profiles (Wikipedia, Wikidata, GitHub, official social profiles).",
        remediation="Add sameAs URLs pointing to authoritative external profiles for entity disambiguation.",
    ),
    "SCH018": Rule(
        id="SCH018",
        severity="warning",
        category="geo",
        title="Weak, non-HTTPS, or malformed sameAs URL",
        description="A sameAs link is malformed, non-HTTPS, or none of the sameAs URLs point to recognized authoritative entity profiles.",
        remediation="Use valid https:// URLs pointing to authoritative profiles (e.g., Wikipedia, Wikidata, GitHub, LinkedIn, X).",
    ),
    "SCH019": Rule(
        id="SCH019",
        severity="warning",
        category="alignment",
        title="Visible-text mismatch for headline or name",
        description="Structured-data headline or entity name does not appear in the visible page text.",
        remediation="Ensure structured-data headline/name matches the visible content rendered on the page.",
    ),
    "SCH020": Rule(
        id="SCH020",
        severity="warning",
        category="alignment",
        title="Visible-text mismatch for FAQPage question or answer",
        description="FAQPage Question name or Answer text does not appear in the visible page text.",
        remediation="Only mark up FAQ questions and answers that are visibly rendered to users on the page.",
    ),
    "SCH021": Rule(
        id="SCH021",
        severity="warning",
        category="alignment",
        title="Visible-text mismatch for Product price",
        description="Offer price in structured data was not found in the visible page text.",
        remediation="Keep Offer price synchronized with the price visibly displayed on the product page.",
    ),
    "SCH022": Rule(
        id="SCH022",
        severity="warning",
        category="syntax",
        title="Empty structured-data block or empty property value",
        description="A structured-data block is empty or a property contains an empty/whitespace-only string.",
        remediation="Remove empty structured-data blocks and populate or omit empty property values.",
    ),
    "SCH023": Rule(
        id="SCH023",
        severity="info",
        category="syntax",
        title="Duplicate entity type across mixed structured-data formats",
        description="The same entity type is declared in multiple formats (e.g., JSON-LD and Microdata) on the same page without a shared @id.",
        remediation="Standardize on one format (recommended: JSON-LD) or unify duplicate entities with a shared @id.",
    ),
    "SCH024": Rule(
        id="SCH024",
        severity="warning",
        category="geo",
        title="Entity URL conflicts with canonical link",
        description="WebPage or Article url / mainEntityOfPage does not match the HTML <link rel='canonical'> URL.",
        remediation="Align structured-data url and mainEntityOfPage with the page's canonical URL.",
    ),
    "SCH025": Rule(
        id="SCH025",
        severity="error",
        category="security",
        title="Prompt-injection directive in structured data",
        description="A JSON-LD, Microdata, or RDFa string value contains indirect prompt-injection or agent-hijacking text (instruction overrides, system-prompt references, exfiltration or tool-call directives, markdown-image exfiltration URLs) or invisible zero-width/bidirectional Unicode obfuscation.",
        remediation="Remove instruction-like or invisible-Unicode content from structured-data values and treat the page as potentially tampered with; AI crawlers and agents may ingest these fields verbatim.",
    ),
    "SCH026": Rule(
        id="SCH026",
        severity="error",
        category="security",
        title="Hidden DOM content with prompt injection or cloaked structured data",
        description="An element hidden from users (display:none, visibility:hidden, opacity:0, aria-hidden, hidden attribute, off-screen positioning, tiny font, or a hiding stylesheet rule) contains prompt-injection text, invisible Unicode obfuscation, or Microdata/RDFa text that does not appear in visible page text.",
        remediation="Remove hidden instruction text and ensure structured-data content hidden from users matches what visitors can see.",
    ),
    "SCH027": Rule(
        id="SCH027",
        severity="warning",
        category="security",
        title="Possible brand impersonation via cross-domain identity links",
        description="An Organization, Corporation, FinancialService, BankOrCreditUnion, WebSite, or related entity declares url, sameAs, logo, or publisher on a domain unrelated to the page host, which is a common pattern on phishing and brand-impersonation pages.",
        remediation="Verify the page legitimately represents the referenced organization; identity URLs, sameAs profiles, logos, and publishers should belong to the site owner or its known properties.",
    ),
    "SCH028": Rule(
        id="SCH028",
        severity="error",
        category="security",
        title="HTML or JavaScript payload in JSON-LD string",
        description="A JSON-LD string value contains raw HTML, inline event handlers, or javascript: URLs (for example <img onerror=...>, <svg onload=...>, or <script>), which can execute if the value is rendered unsafely.",
        remediation="Store plain text in JSON-LD string fields and HTML-escape structured-data values before inserting them into pages.",
    ),
    "SCH029": Rule(
        id="SCH029",
        severity="error",
        category="security",
        title="</script> breakout attempt in JSON-LD",
        description="A JSON-LD block contains a literal </script> sequence that terminates the embedding <script> element early, or a JSON-LD string value contains a </script> sequence that would break out if re-embedded without escaping.",
        remediation="Escape '</' as '<\\/' inside JSON-LD so the sequence cannot close the <script> element, and investigate the page for injected markup.",
    ),
}

_ISO_DATE_RE = re.compile(
    r"^(\d{4})(?:-(\d{2})(?:-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?)?)?$"
)
_PRICE_RE = re.compile(r"^\d+(?:\.\d+)?$")
_NORM_TEXT_RE = re.compile(r"[^a-z0-9]+")


def _norm_text(s: str) -> str:
    return _NORM_TEXT_RE.sub(" ", s.lower()).strip()


def _text_contains(haystack_norm: str, needle: str) -> bool:
    n = _norm_text(needle)
    if not n or len(n) < 2:
        return True
    if n in haystack_norm:
        return True
    # For long answers/headlines, check significant token overlap (>= 80%)
    tokens = [t for t in n.split() if len(t) >= 3]
    if len(tokens) >= 6:
        hits = sum(1 for t in tokens if t in haystack_norm)
        if hits / len(tokens) >= 0.8:
            return True
    return False


def _is_valid_iso8601(val: str) -> bool:
    s = val.strip()
    m = _ISO_DATE_RE.match(s)
    if not m:
        return False
    year = int(m.group(1))
    month = int(m.group(2)) if m.group(2) else 1
    day = int(m.group(3)) if m.group(3) else 1
    hour = int(m.group(4)) if m.group(4) else 0
    minute = int(m.group(5)) if m.group(5) else 0
    second = int(m.group(6)) if m.group(6) else 0
    try:
        datetime.date(year, month, day)
    except ValueError:
        return False
    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        return False
    return True


def _check_url(val: str) -> tuple[bool, bool]:
    """Return (is_valid_absolute_url, is_https)."""
    s = val.strip()
    parsed = urllib.parse.urlparse(s)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, False
    if not parsed.netloc or "." not in parsed.netloc.split(":")[0]:
        return False, False
    return True, parsed.scheme.lower() == "https"


def _normalize_url_for_compare(url: str) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path.rstrip("/") or "/"
    return f"{scheme}://{netloc}{path}"


def _classify_context(ctx: Any) -> str:
    """Return 'https', 'http', 'missing', or 'invalid'."""
    if ctx is None:
        return "missing"
    candidates: list[str] = []
    if isinstance(ctx, str):
        candidates.append(ctx.strip())
    elif isinstance(ctx, list):
        for item in ctx:
            if isinstance(item, str):
                candidates.append(item.strip())
            elif isinstance(item, dict):
                v = item.get("@vocab")
                if isinstance(v, str):
                    candidates.append(v.strip())
    elif isinstance(ctx, dict):
        v = ctx.get("@vocab")
        if isinstance(v, str):
            candidates.append(v.strip())

    has_http = False
    for c in candidates:
        low = c.lower().rstrip("/")
        if low in ("https://schema.org", "https://www.schema.org"):
            return "https"
        if low in ("http://schema.org", "http://www.schema.org"):
            has_http = True
    if has_http:
        return "http"
    return "invalid"


def _is_authoritative_sameas(url: str) -> bool:
    parsed = urllib.parse.urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    for domain in AUTHORITATIVE_SAMEAS_DOMAINS:
        if host == domain or host.endswith("." + domain):
            return True
    return False


def _first_scalar_str(entity: Entity, prop: str) -> str | None:
    for v in entity.properties.get(prop, []):
        if isinstance(v, str) and v.strip():
            return v.strip()
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return str(v)
    return None


def _make_finding(
    rule_id: str,
    target: str,
    line: int | None,
    message: str,
    *,
    entity: Entity | None = None,
    property_name: str | None = None,
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        category=rule.category,
        target=target,
        line=line,
        message=message,
        entity_type=entity.primary_type() if entity else None,
        entity_id=entity.entity_id if entity else None,
        property_name=property_name,
        remediation=rule.remediation,
    )


def validate_extraction(extraction: PageExtraction) -> list[Finding]:
    """Run all SCH001-SCH029 checks on a PageExtraction."""
    findings: list[Finding] = []
    source = extraction.source

    # 1. Parse issues (SCH001, SCH022)
    for issue in extraction.issues:
        if issue.code == "MALFORMED_JSONLD":
            findings.append(_make_finding("SCH001", source, issue.line, issue.message))
        elif issue.code == "EMPTY_BLOCK":
            findings.append(_make_finding("SCH022", source, issue.line, issue.message))

    # Security checks that do not require successfully parsed entities (SCH026, SCH029)
    _check_hidden_dom(extraction, findings)
    breakouts = find_script_breakouts(extraction)
    for line, msg in breakouts:
        findings.append(_make_finding("SCH029", source, line, msg))

    entities = extraction.entities
    if not entities:
        return findings

    # Build @id index for graph checks
    id_defs: dict[str, list[Entity]] = {}
    for ent in entities:
        if ent.entity_id:
            id_defs.setdefault(ent.entity_id, []).append(ent)

    # 2. Per-entity checks (SCH002 - SCH013, SCH017, SCH018, SCH022, SCH024)
    for ent in entities:
        # Context check on top-level JSON-LD entities
        if ent.format == "json-ld" and not ent.is_nested:
            ctx_state = _classify_context(ent.context)
            if ctx_state == "missing":
                findings.append(
                    _make_finding(
                        "SCH002",
                        source,
                        ent.line,
                        "JSON-LD entity is missing @context (expected 'https://schema.org').",
                        entity=ent,
                        property_name="@context",
                    )
                )
            elif ctx_state == "invalid":
                findings.append(
                    _make_finding(
                        "SCH002",
                        source,
                        ent.line,
                        f"Invalid JSON-LD @context {ent.context!r}; expected 'https://schema.org'.",
                        entity=ent,
                        property_name="@context",
                    )
                )
            elif ctx_state == "http":
                findings.append(
                    _make_finding(
                        "SCH003",
                        source,
                        ent.line,
                        "JSON-LD @context uses insecure 'http://schema.org'; prefer 'https://schema.org'.",
                        entity=ent,
                        property_name="@context",
                    )
                )

        # @type checks (SCH004, SCH005)
        if not ent.types:
            findings.append(
                _make_finding(
                    "SCH004",
                    source,
                    ent.line,
                    f"{ent.format} entity is missing @type declaration.",
                    entity=ent,
                    property_name="@type",
                )
            )
            known_types: list[str] = []
        else:
            known_types = []
            for t in ent.types:
                if t in TYPE_SPECS:
                    known_types.append(t)
                else:
                    suggestion = suggest_type(t)
                    hint = f" Did you mean '{suggestion}'?" if suggestion else ""
                    findings.append(
                        _make_finding(
                            "SCH005",
                            source,
                            ent.line,
                            f"Unknown schema.org @type '{t}'.{hint}",
                            entity=ent,
                            property_name="@type",
                        )
                    )

        # Allowed properties union across known types
        allowed_props: set[str] = set()
        for kt in known_types:
            allowed_props.update(allowed_properties_for(kt))

        # Property checks (SCH006, SCH007, SCH010, SCH011, SCH012, SCH022)
        for prop, vals in ent.properties.items():
            # Empty string values (SCH022)
            for v in vals:
                if isinstance(v, str) and not v.strip():
                    findings.append(
                        _make_finding(
                            "SCH022",
                            source,
                            ent.line,
                            f"Property '{prop}' on {ent.primary_type() or 'entity'} has an empty string value.",
                            entity=ent,
                            property_name=prop,
                        )
                    )

            # Deprecated properties (SCH007)
            if prop in DEPRECATED_PROPERTIES:
                findings.append(
                    _make_finding(
                        "SCH007",
                        source,
                        ent.line,
                        f"Property '{prop}' is deprecated. {DEPRECATED_PROPERTIES[prop]}",
                        entity=ent,
                        property_name=prop,
                    )
                )
            elif known_types and prop not in allowed_props:
                # Unknown property (SCH006)
                sugg = suggest_property(known_types[0], prop)
                hint = f" Did you mean '{sugg}'?" if sugg else ""
                findings.append(
                    _make_finding(
                        "SCH006",
                        source,
                        ent.line,
                        f"Unknown property '{prop}' for @type '{'/'.join(known_types)}'.{hint}",
                        entity=ent,
                        property_name=prop,
                    )
                )

            # Date format validation (SCH010)
            if prop in DATE_PROPERTIES:
                for v in vals:
                    if isinstance(v, str) and v.strip() and not _is_valid_iso8601(v):
                        findings.append(
                            _make_finding(
                                "SCH010",
                                source,
                                ent.line,
                                f"Property '{prop}' has invalid ISO-8601 date value {v!r}.",
                                entity=ent,
                                property_name=prop,
                            )
                        )

            # URL format validation (SCH011) - skip sameAs (handled in SCH018)
            if prop in URL_PROPERTIES and prop != "sameAs":
                for v in vals:
                    if isinstance(v, str) and v.strip():
                        ok, is_https = _check_url(v)
                        if not ok:
                            findings.append(
                                _make_finding(
                                    "SCH011",
                                    source,
                                    ent.line,
                                    f"Property '{prop}' has invalid or relative URL {v!r}.",
                                    entity=ent,
                                    property_name=prop,
                                )
                            )
                        elif not is_https:
                            findings.append(
                                _make_finding(
                                    "SCH011",
                                    source,
                                    ent.line,
                                    f"Property '{prop}' uses non-HTTPS URL {v!r}.",
                                    entity=ent,
                                    property_name=prop,
                                )
                            )

            # Price format validation (SCH012)
            if prop in PRICE_PROPERTIES:
                for v in vals:
                    if isinstance(v, bool):
                        findings.append(
                            _make_finding(
                                "SCH012",
                                source,
                                ent.line,
                                f"Property '{prop}' has boolean value instead of numeric price.",
                                entity=ent,
                                property_name=prop,
                            )
                        )
                    elif isinstance(v, (int, float)):
                        if v < 0:
                            findings.append(
                                _make_finding(
                                    "SCH012",
                                    source,
                                    ent.line,
                                    f"Property '{prop}' has negative price {v}.",
                                    entity=ent,
                                    property_name=prop,
                                )
                            )
                    elif isinstance(v, str) and v.strip():
                        if not _PRICE_RE.match(v.strip()):
                            findings.append(
                                _make_finding(
                                    "SCH012",
                                    source,
                                    ent.line,
                                    f"Property '{prop}' value {v!r} must be a plain numeric string without currency symbols.",
                                    entity=ent,
                                    property_name=prop,
                                )
                            )

            # Currency validation (SCH012)
            if prop in CURRENCY_PROPERTIES:
                for v in vals:
                    if isinstance(v, str) and v.strip():
                        code = v.strip()
                        if code not in ISO_4217_CURRENCIES:
                            findings.append(
                                _make_finding(
                                    "SCH012",
                                    source,
                                    ent.line,
                                    f"Property '{prop}' value {code!r} is not a recognized 3-letter uppercase ISO-4217 currency code.",
                                    entity=ent,
                                    property_name=prop,
                                )
                            )

        # Required & recommended properties (SCH008, SCH009)
        present_props = {
            k for k, vals in ent.properties.items()
            if any(not (isinstance(v, str) and not v.strip()) for v in vals)
        }
        for kt in known_types:
            spec = TYPE_SPECS[kt]
            for req in spec.required:
                if req in present_props:
                    continue
                # Nuances for valid schema.org alternatives
                if kt == "Offer" and req in ("price", "priceCurrency") and "priceSpecification" in present_props:
                    continue
                if kt == "ListItem" and req == "name" and "item" in present_props:
                    continue
                findings.append(
                    _make_finding(
                        "SCH008",
                        source,
                        ent.line,
                        f"@type '{kt}' is missing required property '{req}'.",
                        entity=ent,
                        property_name=req,
                    )
                )
            for rec in spec.recommended:
                if rec in present_props:
                    continue
                # Don't double-report sameAs as both SCH009 and SCH017 on Organization/Person
                if rec == "sameAs" and kt in ("Organization", "Corporation", "LocalBusiness", "Person"):
                    continue
                findings.append(
                    _make_finding(
                        "SCH009",
                        source,
                        ent.line,
                        f"@type '{kt}' is missing recommended property '{rec}'.",
                        entity=ent,
                        property_name=rec,
                    )
                )

        # Rating bounds check (SCH013)
        if any(t in ("Rating", "AggregateRating") for t in known_types):
            _check_rating_bounds(ent, source, findings)

        # sameAs disambiguation checks (SCH017, SCH018)
        if any(t in ("Organization", "Corporation", "LocalBusiness", "Person") for t in known_types):
            same_as_vals = [v for v in ent.properties.get("sameAs", []) if isinstance(v, str) and v.strip()]
            if not same_as_vals:
                if not ent.is_nested or ent.entity_id is not None:
                    findings.append(
                        _make_finding(
                            "SCH017",
                            source,
                            ent.line,
                            f"@type '{ent.primary_type()}' has no 'sameAs' entity disambiguation links.",
                            entity=ent,
                            property_name="sameAs",
                        )
                    )
            else:
                has_authoritative = False
                for u in same_as_vals:
                    ok, is_https = _check_url(u)
                    if not ok:
                        findings.append(
                            _make_finding(
                                "SCH018",
                                source,
                                ent.line,
                                f"Invalid 'sameAs' URL {u!r} on {ent.primary_type()}.",
                                entity=ent,
                                property_name="sameAs",
                            )
                        )
                    elif not is_https:
                        findings.append(
                            _make_finding(
                                "SCH018",
                                source,
                                ent.line,
                                f"Non-HTTPS 'sameAs' URL {u!r} on {ent.primary_type()}.",
                                entity=ent,
                                property_name="sameAs",
                            )
                        )
                    elif _is_authoritative_sameas(u):
                        has_authoritative = True
                if not has_authoritative and not any(f.rule_id == "SCH018" and f.entity_id == ent.entity_id and f.line == ent.line for f in findings):
                    findings.append(
                        _make_finding(
                            "SCH018",
                            source,
                            ent.line,
                            f"'sameAs' on {ent.primary_type()} contains no recognized authoritative entity profile (e.g., Wikipedia, Wikidata, GitHub, LinkedIn, X).",
                            entity=ent,
                            property_name="sameAs",
                        )
                    )

        # Canonical URL alignment (SCH024)
        if extraction.canonical_url and any(
            t in ("WebPage", "Article", "NewsArticle", "BlogPosting", "TechArticle") for t in known_types
        ):
            canon_norm = _normalize_url_for_compare(extraction.canonical_url)
            for uprop in ("url", "mainEntityOfPage"):
                for v in ent.properties.get(uprop, []):
                    u_str: str | None = None
                    if isinstance(v, str) and v.strip():
                        u_str = v.strip()
                    elif isinstance(v, dict) and isinstance(v.get("@id"), str):
                        u_str = v["@id"].strip()
                    if u_str and u_str.startswith(("http://", "https://")) and "#" not in u_str:
                        if _normalize_url_for_compare(u_str) != canon_norm:
                            findings.append(
                                _make_finding(
                                    "SCH024",
                                    source,
                                    ent.line,
                                    f"{ent.primary_type()}.{uprop} ({u_str}) conflicts with <link rel='canonical'> ({extraction.canonical_url}).",
                                    entity=ent,
                                    property_name=uprop,
                                )
                            )

    # 3. Entity-graph integrity checks (SCH014, SCH015, SCH016)
    _check_entity_graph(entities, id_defs, source, findings)

    # 4. Mixed-format duplicate entity check (SCH023)
    _check_mixed_formats(entities, source, findings)

    # 5. Visible-text alignment checks (SCH019, SCH020, SCH021)
    if extraction.visible_text:
        _check_visible_text_alignment(extraction, findings)

    # 6. Structured-data content security checks (SCH025, SCH027, SCH028)
    _check_structured_data_security(extraction, findings)

    return findings


def _check_hidden_dom(extraction: PageExtraction, findings: list[Finding]) -> None:
    source = extraction.source
    visible_src = extraction.visible_text or ""
    for hs in extraction.hidden_segments:
        # opacity:0 / off-screen / tiny-font text is still collected as "visible" by the
        # alignment extractor; remove hidden segments so cloaked text cannot match itself.
        if hs.text and hs.text in visible_src:
            visible_src = visible_src.replace(hs.text, " ")
    visible_norm = _norm_text(visible_src)
    for seg in extraction.hidden_segments:
        reasons: list[str] = []
        injections = find_prompt_injection(seg.text)
        if injections:
            reasons.append("prompt-injection content (" + "; ".join(injections) + ")")
        obf = find_obfuscation(seg.text)
        if obf and len(seg.text) >= 12:
            reasons.append("invisible " + " and ".join(obf))
        payloads = find_html_payload(seg.text)
        if payloads and ("<" in seg.text):
            reasons.append("HTML/JavaScript payload (" + "; ".join(payloads) + ")")
        if seg.structured and not injections:
            seg_norm = _norm_text(seg.text)
            if len(seg_norm) >= 20 and not _text_contains(visible_norm, seg.text):
                reasons.append("cloaked structured-data text not present in visible page text")
        if reasons:
            findings.append(
                _make_finding(
                    "SCH026",
                    source,
                    seg.line,
                    f"Hidden <{seg.tag or 'element'}> ({seg.reason}) contains " + "; ".join(reasons) + f": {_sec_snippet(seg.text)!r}.",
                )
            )


def _sec_snippet(text: str, limit: int = 90) -> str:
    s = re.sub(r"\s+", " ", text).strip()
    s = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in s)
    return s if len(s) <= limit else s[: limit - 3] + "..."


def _check_structured_data_security(extraction: PageExtraction, findings: list[Finding]) -> None:
    source = extraction.source
    seen: set[tuple[str, int, str, str]] = set()
    for ent in extraction.entities:
        for prop, vals in ent.properties.items():
            for v in vals:
                # Nested entities are separate entries in extraction.entities and are checked there.
                if isinstance(v, Entity):
                    continue
                for s in iter_strings(v):
                    injections = find_prompt_injection(s)
                    obf = find_obfuscation(s)
                    if injections or (obf and len(s) >= 12):
                        parts = []
                        if injections:
                            parts.append("; ".join(injections))
                        if obf:
                            parts.append("invisible " + " and ".join(obf))
                        key = ("SCH025", ent.line, prop, s)
                        if key not in seen:
                            seen.add(key)
                            findings.append(
                                _make_finding(
                                    "SCH025",
                                    source,
                                    ent.line,
                                    f"{ent.format} property '{prop}' contains " + "; ".join(parts) + f": {_sec_snippet(s)!r}.",
                                    entity=ent,
                                    property_name=prop,
                                )
                            )
                    if ent.format == "json-ld":
                        payloads = [p for p in find_html_payload(s)]
                        if payloads:
                            key = ("SCH028", ent.line, prop, s)
                            if key not in seen:
                                seen.add(key)
                                findings.append(
                                    _make_finding(
                                        "SCH028",
                                        source,
                                        ent.line,
                                        f"JSON-LD property '{prop}' contains " + "; ".join(payloads) + f": {_sec_snippet(s)!r}.",
                                        entity=ent,
                                        property_name=prop,
                                    )
                                )
    for ent, prop, _url, msg in find_impersonation(extraction):
        findings.append(_make_finding("SCH027", source, ent.line, msg, entity=ent, property_name=prop))


def _check_rating_bounds(ent: Entity, source: str, findings: list[Finding]) -> None:
    def _to_float(prop: str) -> float | None:
        raw = _first_scalar_str(ent, prop)
        if raw is None:
            return None
        try:
            return float(raw)
        except ValueError:
            findings.append(
                _make_finding(
                    "SCH013",
                    source,
                    ent.line,
                    f"Property '{prop}' on {ent.primary_type()} must be numeric, got {raw!r}.",
                    entity=ent,
                    property_name=prop,
                )
            )
            return None

    val = _to_float("ratingValue")
    best = _to_float("bestRating")
    worst = _to_float("worstRating")
    hi = best if best is not None else 5.0
    lo = worst if worst is not None else 1.0
    if val is not None and not (lo <= val <= hi):
        findings.append(
            _make_finding(
                "SCH013",
                source,
                ent.line,
                f"ratingValue {val} is outside allowed bounds [{lo}, {hi}].",
                entity=ent,
                property_name="ratingValue",
            )
        )
    for cprop in ("ratingCount", "reviewCount"):
        raw = _first_scalar_str(ent, cprop)
        if raw is not None:
            try:
                ival = int(raw)
                if ival < 0:
                    raise ValueError
            except ValueError:
                findings.append(
                    _make_finding(
                        "SCH013",
                        source,
                        ent.line,
                        f"Property '{cprop}' must be a non-negative integer, got {raw!r}.",
                        entity=ent,
                        property_name=cprop,
                    )
                )


def _check_entity_graph(
    entities: list[Entity],
    id_defs: dict[str, list[Entity]],
    source: str,
    findings: list[Finding],
) -> None:
    # SCH014: Duplicate conflicting @id definitions
    for eid, defs in id_defs.items():
        if len(defs) < 2:
            continue
        first = defs[0]
        first_types = set(first.types)
        first_name = _first_scalar_str(first, "name") or _first_scalar_str(first, "headline")
        for other in defs[1:]:
            other_types = set(other.types)
            other_name = _first_scalar_str(other, "name") or _first_scalar_str(other, "headline")
            type_conflict = bool(first_types and other_types and first_types.isdisjoint(other_types))
            name_conflict = bool(first_name and other_name and first_name.lower() != other_name.lower())
            if type_conflict or name_conflict:
                detail = (
                    f"conflicting @type ({sorted(first_types)} vs {sorted(other_types)})"
                    if type_conflict
                    else f"conflicting name ({first_name!r} vs {other_name!r})"
                )
                findings.append(
                    _make_finding(
                        "SCH014",
                        source,
                        other.line,
                        f"Duplicate @id '{eid}' with {detail}.",
                        entity=other,
                        property_name="@id",
                    )
                )

    # SCH015: Dangling @id references
    incoming_refs: set[str] = set()
    outgoing_refs: set[int] = set()
    for idx, ent in enumerate(entities):
        for prop, target_id in ent.referenced_ids:
            outgoing_refs.add(idx)
            if target_id in id_defs:
                incoming_refs.add(target_id)
            else:
                # mainEntityOfPage can legitimately point to a page URL rather than an internal @id node
                if prop == "mainEntityOfPage" and target_id.startswith(("http://", "https://")) and "#" not in target_id:
                    continue
                findings.append(
                    _make_finding(
                        "SCH015",
                        source,
                        ent.line,
                        f"Dangling @id reference '{target_id}' in property '{prop}' is not defined in this document's entity graph.",
                        entity=ent,
                        property_name=prop,
                    )
                )

    # SCH016: Disconnected orphan top-level entities (only when >= 2 top-level entities exist)
    top_level = [(idx, e) for idx, e in enumerate(entities) if not e.is_nested]
    if len(top_level) >= 2:
        for idx, ent in top_level:
            has_out = idx in outgoing_refs
            has_in = bool(ent.entity_id and ent.entity_id in incoming_refs)
            # BreadcrumbList is commonly standalone on pages; don't flag it as an orphan
            if not has_out and not has_in and ent.primary_type() != "BreadcrumbList":
                findings.append(
                    _make_finding(
                        "SCH016",
                        source,
                        ent.line,
                        f"Top-level {ent.primary_type() or 'entity'} is disconnected from the page's entity graph (no @id links in or out).",
                        entity=ent,
                    )
                )


def _check_mixed_formats(entities: list[Entity], source: str, findings: list[Finding]) -> None:
    type_formats: dict[str, set[str]] = {}
    type_first_ent: dict[str, Entity] = {}
    for ent in entities:
        if ent.is_nested or not ent.types:
            continue
        t = ent.types[0]
        type_formats.setdefault(t, set()).add(ent.format)
        type_first_ent.setdefault(t, ent)

    for t, fmts in type_formats.items():
        if len(fmts) > 1:
            # Check if they share an @id across formats
            ids = {e.entity_id for e in entities if not e.is_nested and e.primary_type() == t and e.entity_id}
            if len(ids) != 1:
                ent = type_first_ent[t]
                findings.append(
                    _make_finding(
                        "SCH023",
                        source,
                        ent.line,
                        f"Entity @type '{t}' is declared in multiple formats ({', '.join(sorted(fmts))}) without a shared @id.",
                        entity=ent,
                    )
                )


def _check_visible_text_alignment(extraction: PageExtraction, findings: list[Finding]) -> None:
    haystack_norm = _norm_text(extraction.visible_text + " " + extraction.page_title)
    raw_visible = extraction.visible_text
    source = extraction.source

    for ent in extraction.entities:
        t = ent.primary_type()
        if not t:
            continue

        # SCH019: Headline / Name alignment
        if t in ("Article", "NewsArticle", "BlogPosting", "TechArticle"):
            hl = _first_scalar_str(ent, "headline")
            if hl and not _text_contains(haystack_norm, hl):
                findings.append(
                    _make_finding(
                        "SCH019",
                        source,
                        ent.line,
                        f"{t}.headline {hl!r} does not appear in visible page text.",
                        entity=ent,
                        property_name="headline",
                    )
                )
        elif t in ("Product", "Event", "SoftwareApplication"):
            nm = _first_scalar_str(ent, "name")
            if nm and not _text_contains(haystack_norm, nm):
                findings.append(
                    _make_finding(
                        "SCH019",
                        source,
                        ent.line,
                        f"{t}.name {nm!r} does not appear in visible page text.",
                        entity=ent,
                        property_name="name",
                    )
                )

        # SCH020: FAQPage Question/Answer alignment
        if t == "Question":
            q = _first_scalar_str(ent, "name")
            if q and not _text_contains(haystack_norm, q):
                findings.append(
                    _make_finding(
                        "SCH020",
                        source,
                        ent.line,
                        f"FAQ Question {q!r} does not appear in visible page text.",
                        entity=ent,
                        property_name="name",
                    )
                )
        elif t == "Answer":
            ans = _first_scalar_str(ent, "text")
            if ans and not _text_contains(haystack_norm, ans):
                findings.append(
                    _make_finding(
                        "SCH020",
                        source,
                        ent.line,
                        f"FAQ Answer {ans[:80]!r} does not appear in visible page text.",
                        entity=ent,
                        property_name="text",
                    )
                )

        # SCH021: Product Offer price alignment
        if t in ("Offer", "AggregateOffer"):
            for pprop in ("price", "lowPrice"):
                raw_p = _first_scalar_str(ent, pprop)
                p = raw_p.lstrip("$€£¥ ").replace(",", "") if raw_p else None
                if p and _PRICE_RE.match(p):
                    candidates = {p}
                    if p.endswith(".00"):
                        candidates.add(p[:-3])
                    elif "." in p and p.endswith("0"):
                        candidates.add(p.rstrip("0").rstrip("."))
                    # Also handle thousands-formatted prices like 1,299.99
                    try:
                        fval = float(p)
                        if fval >= 1000:
                            candidates.add(f"{fval:,.2f}")
                            if fval.is_integer():
                                candidates.add(f"{int(fval):,}")
                    except ValueError:
                        pass
                    if not any(c in raw_visible for c in candidates):
                        findings.append(
                            _make_finding(
                                "SCH021",
                                source,
                                ent.line,
                                f"{t}.{pprop} ({p}) was not found in visible page text.",
                                entity=ent,
                                property_name=pprop,
                            )
                        )
