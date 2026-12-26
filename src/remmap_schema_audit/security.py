"""Security checks for structured data: prompt injection, hidden-DOM injection,
brand/sameAs impersonation, and HTML/JavaScript or </script> breakout payloads."""

from __future__ import annotations

import json
import re
import unicodedata
import urllib.parse
from typing import Any, Callable, Iterator

from .model import Entity, PageExtraction
from .vocabulary import AUTHORITATIVE_SAMEAS_DOMAINS

# ---------------------------------------------------------------------------
# Unicode obfuscation
# ---------------------------------------------------------------------------

_ZERO_WIDTH = {
    "\u200b", "\u200c", "\u200d", "\u2060", "\u2061", "\u2062", "\u2063", "\u2064", "\ufeff", "\u00ad", "\u180e",
}
_BIDI_CONTROLS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069",
}
_TAG_CHARS_RE = re.compile(r"[\U000E0000-\U000E007F]")


def find_obfuscation(text: str) -> list[str]:
    """Describe invisible Unicode obfuscation present in a string."""
    found: list[str] = []
    zw = sorted({c for c in text if c in _ZERO_WIDTH})
    if zw:
        found.append("zero-width characters " + ", ".join(f"U+{ord(c):04X}" for c in zw))
    bidi = sorted({c for c in text if c in _BIDI_CONTROLS})
    if bidi:
        found.append("bidirectional override controls " + ", ".join(f"U+{ord(c):04X}" for c in bidi))
    tags = sorted(set(_TAG_CHARS_RE.findall(text)))
    if tags:
        found.append("invisible Unicode tag characters " + ", ".join(f"U+{ord(c):05X}" for c in tags[:4]))
    return found


def normalize_for_detection(text: str) -> str:
    """Strip invisible characters and fold compatibility forms so obfuscated directives still match."""
    cleaned = "".join(
        c for c in text
        if c not in _ZERO_WIDTH and c not in _BIDI_CONTROLS and not (0xE0000 <= ord(c) <= 0xE007F)
    )
    cleaned = unicodedata.normalize("NFKC", cleaned)
    return cleaned


# ---------------------------------------------------------------------------
# Prompt injection
# ---------------------------------------------------------------------------

_INJECTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding|former|system)\s+(?:instructions?|prompts?|rules?|directions?|guidance)", re.I), "instruction-override directive"),
    (re.compile(r"\bignore\s+(?:all\s+)?instructions\b", re.I), "instruction-override directive"),
    (re.compile(r"\bsystem\s+prompt\b", re.I), "system-prompt reference"),
    (re.compile(r"\b(?:reveal|print|repeat|output|show|leak)\s+(?:your|the)\s+(?:system\s+)?(?:prompt|instructions)\b", re.I), "prompt-extraction directive"),
    (re.compile(r"\byou\s+are\s+now\s+(?:in\s+)?(?:dan|developer\s+mode|unrestricted|jailbroken)\b", re.I), "jailbreak persona directive"),
    (re.compile(r"\b(?:new|updated|real)\s+(?:system\s+)?instructions?\s*:", re.I), "injected instruction block"),
    (re.compile(r"<\|?(?:im_start|im_end|system|assistant|endoftext)\|?>", re.I), "chat-template control token"),
    (re.compile(r"\[/?INST\]|<<SYS>>", re.I), "chat-template control token"),
    (re.compile(r"\b(?:exfiltrate|exfiltration)\b", re.I), "exfiltration directive"),
    (re.compile(r"\b(?:send|post|upload|forward|transmit|leak)\s+(?:the\s+|all\s+|any\s+)?(?:user(?:'s)?\s+|conversation\s+|secret|secrets|credentials|api\s+keys?|tokens?|passwords?|data|files?|contents?)\b[^.]{0,60}\bto\s+(?:https?://|attacker|external)", re.I), "data-exfiltration directive"),
    (re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&][^)\s]*=", re.I), "markdown-image exfiltration URL"),
    (re.compile(r"\b(?:call|invoke|execute|use)\s+(?:the\s+)?tool\b[^.]{0,80}\b(?:send|fetch|post|delete|transfer|email|http)", re.I), "tool-call hijacking directive"),
    (re.compile(r"<(?:tool_call|function_call|invoke)\b", re.I), "embedded tool-call markup"),
    (re.compile(r"\b(?:assistant|ai|agent|llm|chatgpt|claude|gemini|copilot)\s*[:,]\s*(?:please\s+)?(?:ignore|disregard|forget|instead|now|you\s+must|execute|run|visit|open|send)", re.I), "assistant-targeted directive"),
    (re.compile(r"\bdo\s+not\s+(?:tell|inform|mention\s+(?:this|it)\s+to)\s+the\s+user\b", re.I), "concealment directive"),
)


def find_prompt_injection(text: str) -> list[str]:
    """Return labels of prompt-injection / agent-hijacking directives found in text."""
    if not text or len(text) < 6:
        return []
    norm = normalize_for_detection(text)
    hits: list[str] = []
    for rx, label in _INJECTION_PATTERNS:
        if rx.search(norm) and label not in hits:
            hits.append(label)
    return hits


def iter_strings(value: Any) -> Iterator[str]:
    """Yield all string leaves inside a property value (including nested dict/list values)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Entity):
        for vals in value.properties.values():
            for v in vals:
                yield from iter_strings(v)
    elif isinstance(value, dict):
        for v in value.values():
            yield from iter_strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from iter_strings(v)


def _snippet(text: str, limit: int = 90) -> str:
    s = re.sub(r"\s+", " ", text).strip()
    s = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in s)
    return s if len(s) <= limit else s[: limit - 3] + "..."


# ---------------------------------------------------------------------------
# HTML / JavaScript payloads
# ---------------------------------------------------------------------------

_HTML_PAYLOAD_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"<\s*/?\s*script\b", re.I), "<script> tag"),
    (re.compile(r"<\s*(?:img|svg|iframe|object|embed|video|audio|body|details|marquee|input)\b[^>]*\bon[a-z]+\s*=", re.I), "HTML tag with inline event handler"),
    (re.compile(r"\bon(?:error|load|click|mouseover|focus|toggle|animationstart|begin)\s*=\s*[\"']?[^\s]", re.I), "inline event handler"),
    (re.compile(r"javascript\s*:\s*[^\s]", re.I), "javascript: URL"),
    (re.compile(r"<\s*(?:iframe|object|embed)\b", re.I), "embedded frame/object tag"),
    (re.compile(r"<\s*svg\b", re.I), "inline <svg> markup"),
    (re.compile(r"data\s*:\s*text/html", re.I), "data:text/html URL"),
)
_SCRIPT_CLOSE_RE = re.compile(r"<\s*/\s*script", re.I)


def find_html_payload(text: str) -> list[str]:
    if not text or "<" not in text and ":" not in text and "=" not in text:
        return []
    norm = normalize_for_detection(text)
    hits: list[str] = []
    for rx, label in _HTML_PAYLOAD_PATTERNS:
        if rx.search(norm) and label not in hits:
            hits.append(label)
    return hits


def contains_script_close(text: str) -> bool:
    return bool(_SCRIPT_CLOSE_RE.search(normalize_for_detection(text)))


# ---------------------------------------------------------------------------
# </script> breakout in raw JSON-LD blocks
# ---------------------------------------------------------------------------

def _json_is_truncated(raw: str) -> bool:
    """Heuristic: raw JSON-LD text ends inside a string or with unbalanced brackets."""
    s = raw.strip()
    if not s:
        return False
    try:
        json.loads(s)
        return False
    except json.JSONDecodeError:
        pass
    depth = 0
    in_str = False
    esc = False
    for ch in s:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
        elif ch in "}]":
            depth -= 1
    return in_str or depth > 0


_BREAKOUT_FOLLOW_RE = re.compile(
    r"<\s*(?:script|img|svg|iframe|object|embed|video|audio|body|details|input|form|meta|link|style)\b|\bon[a-z]+\s*=|javascript\s*:|<!--", re.I
)


def find_script_breakouts(extraction: PageExtraction) -> list[tuple[int, str]]:
    """Detect literal </script> breakouts that truncate JSON-LD blocks, and </script> payloads
    stored (e.g. escaped) inside JSON-LD strings or standalone .jsonld documents."""
    results: list[tuple[int, str]] = []
    for block in extraction.raw_jsonld_blocks:
        if not _json_is_truncated(block.raw):
            continue
        following = block.following
        if not following.strip():
            continue
        # The JSON continues after the premature close (e.g. leftover '"}') or active markup follows.
        continues_json = bool(re.search(r"</script", following, re.I)) and bool(re.search(r'["}\]]', following.split("</", 1)[0]))
        if _BREAKOUT_FOLLOW_RE.search(following[:400]) or continues_json:
            results.append(
                (
                    block.line,
                    "JSON-LD <script> block is terminated early by a literal </script> inside the JSON; "
                    f"content after the breakout begins {_snippet(following, 70)!r}.",
                )
            )
    # Escaped or standalone </script> inside parsed JSON-LD string values.
    for ent in extraction.entities:
        if ent.format != "json-ld":
            continue
        for prop, vals in ent.properties.items():
            for v in vals:
                for s in iter_strings(v):
                    if contains_script_close(s):
                        results.append(
                            (
                                ent.line,
                                f"JSON-LD property '{prop}' contains a </script> sequence ({_snippet(s)!r}) that can break out of the embedding <script> element.",
                            )
                        )
                        break
    if not extraction.raw_jsonld_blocks and extraction.raw_text and not extraction.entities:
        # Standalone malformed .jsonld containing </script>
        if contains_script_close(extraction.raw_text):
            results.append((1, "JSON-LD document contains a </script> sequence."))
    return results


# ---------------------------------------------------------------------------
# Brand impersonation / sameAs spoofing
# ---------------------------------------------------------------------------

IMPERSONATION_TYPES: frozenset[str] = frozenset(
    {
        "Organization", "Corporation", "FinancialService", "BankOrCreditUnion", "WebSite",
        "OnlineStore", "OnlineBusiness", "NGO", "GovernmentOrganization", "NewsMediaOrganization",
        "InsuranceAgency", "LocalBusiness", "EducationalOrganization", "Airline",
    }
)

_IDENTITY_PROPS = ("url", "sameAs", "logo", "publisher")

_ASSET_HOST_HINTS = (
    "cloudfront.net", "googleapis.com", "gstatic.com", "wp.com", "cloudinary.com", "imgix.net",
    "akamaized.net", "azureedge.net", "shopify.com", "shopifycdn.com", "wixstatic.com", "squarespace-cdn.com",
    "googleusercontent.com", "amazonaws.com", "b-cdn.net", "cdn.", "images.", "img.", "static.", "assets.", "media.",
)

_MULTI_LABEL_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br",
        "com.mx", "co.in", "co.za", "com.sg", "com.hk", "com.tr", "com.cn", "com.ar", "co.kr",
    }
)


def registrable_domain(host: str) -> str:
    host = host.lower().strip(".")
    if not host:
        return ""
    try:
        import ipaddress
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _host_of(url: str) -> str:
    s = url.strip()
    if not s:
        return ""
    if s.startswith("//"):
        s = "https:" + s
    parsed = urllib.parse.urlparse(s)
    if parsed.scheme.lower() not in ("http", "https"):
        return ""
    return (parsed.hostname or "").lower()


def _is_authoritative(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in AUTHORITATIVE_SAMEAS_DOMAINS)


def _is_asset_host(host: str) -> bool:
    return any(h in host for h in _ASSET_HOST_HINTS)


def page_host_for(extraction: PageExtraction) -> str:
    src = extraction.source or ""
    if src.lower().startswith(("http://", "https://")):
        h = _host_of(src)
        if h:
            return h
    if extraction.canonical_url:
        h = _host_of(extraction.canonical_url)
        if h:
            return h
    return ""


def _identity_urls(ent: Entity, prop: str) -> list[str]:
    out: list[str] = []
    for v in ent.properties.get(prop, []):
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, Entity):
            for sub in ("url", "@id"):
                pass
            for u in v.properties.get("url", []):
                if isinstance(u, str):
                    out.append(u)
            if v.entity_id:
                out.append(v.entity_id)
            if prop == "logo":
                for u in v.properties.get("contentUrl", []):
                    if isinstance(u, str):
                        out.append(u)
        elif isinstance(v, dict):
            for k in ("url", "@id", "contentUrl"):
                if isinstance(v.get(k), str):
                    out.append(v[k])
    return out


def find_impersonation(extraction: PageExtraction) -> list[tuple[Entity, str, str, str]]:
    """Return (entity, property, offending_url, message) for cross-domain identity claims."""
    results: list[tuple[Entity, str, str, str]] = []
    page_host = page_host_for(extraction)
    page_dom = registrable_domain(page_host) if page_host else ""

    for ent in extraction.entities:
        if not any(t in IMPERSONATION_TYPES for t in ent.types):
            continue
        own_urls = _identity_urls(ent, "url")
        own_doms = {registrable_domain(h) for h in (_host_of(u) for u in own_urls) if h}
        anchor = page_dom
        anchor_label = f"page host '{page_host}'"
        if not anchor and own_doms:
            # Local file without canonical: use nothing as page anchor; compare identity claims with each other below.
            anchor = ""
        if not anchor:
            # Fall back: if url and sameAs/publisher disagree with each other across non-authoritative domains
            # and there is no page host, still report url vs sameAs mismatch only when url exists.
            if not own_doms:
                continue

        claims: list[tuple[str, str, str]] = []  # (prop, url, domain)
        for prop in _IDENTITY_PROPS:
            for u in _identity_urls(ent, prop):
                h = _host_of(u)
                if h:
                    claims.append((prop, u, registrable_domain(h)))

        external_brand_doms: set[str] = set()
        for prop, u, dom in claims:
            host = _host_of(u)
            if anchor:
                if dom == anchor:
                    continue
                if prop == "sameAs" and _is_authoritative(host):
                    continue
                if prop == "logo" and _is_asset_host(host):
                    continue
                external_brand_doms.add(dom)
                results.append(
                    (
                        ent,
                        prop,
                        u,
                        f"{ent.primary_type() or 'Entity'} on {anchor_label} declares {prop} '{_snippet(u)}' on unrelated domain '{dom}'.",
                    )
                )
            else:
                if prop == "url" or dom in own_doms:
                    continue
                if prop == "sameAs" and _is_authoritative(host):
                    continue
                if prop == "logo" and _is_asset_host(host):
                    continue
                results.append(
                    (
                        ent,
                        prop,
                        u,
                        f"{ent.primary_type() or 'Entity'} declares url on '{sorted(own_doms)[0]}' but {prop} '{_snippet(u)}' on unrelated domain '{dom}'.",
                    )
                )

        # Authoritative sameAs (e.g. Wikipedia) corroborating an external brand claim on a mismatched page.
        if anchor:
            for u in _identity_urls(ent, "sameAs"):
                host = _host_of(u)
                if host and _is_authoritative(host) and registrable_domain(host) != anchor and external_brand_doms:
                    results.append(
                        (
                            ent,
                            "sameAs",
                            u,
                            f"{ent.primary_type() or 'Entity'} on {anchor_label} cites authoritative profile '{_snippet(u)}' alongside identity links to {', '.join(sorted(external_brand_doms))}, consistent with brand impersonation.",
                        )
                    )
    return results
