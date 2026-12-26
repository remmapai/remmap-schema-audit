"""SSRF-hardened bounded HTTP fetcher for optional URL and sitemap auditing."""

from __future__ import annotations

import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass

# Tailscale / CGNAT ranges explicitly blocked in addition to RFC1918/loopback/link-local.
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_V6_NET = ipaddress.ip_network("fd7a:115c:a1e0::/48")

_BLOCKED_HOST_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".home.arpa",
    ".ts.net",
)

MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MiB
MAX_REDIRECTS = 5
MAX_SITEMAP_PAGES_CAP = 100
USER_AGENT = "remmap-schema-audit/0.1.0 (+https://remmap.com/tools)"


class SSRFBlockedError(ValueError):
    """Raised when a URL fails SSRF / private-network safety checks."""


def is_blocked_ip(ip_str: str) -> bool:
    """Return True if an IP address belongs to a non-public, private, or Tailscale range."""
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr in _TAILSCALE_V6_NET:
        return True
    return False


def validate_public_url(url: str, *, resolve_dns: bool = True) -> urllib.parse.ParseResult:
    """Validate that a URL is public http(s) and does not resolve to any blocked IP."""
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        raise SSRFBlockedError(f"Blocked URL scheme '{parsed.scheme or '<empty>'}': only http/https allowed.")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Blocked URL containing embedded credentials.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise SSRFBlockedError("Blocked URL with missing hostname.")
    if host == "localhost" or any(host.endswith(suf) for suf in _BLOCKED_HOST_SUFFIXES):
        raise SSRFBlockedError(f"Blocked local or private hostname '{host}'.")

    # Direct IP literal check
    is_ip_literal = False
    try:
        ipaddress.ip_address(host)
        is_ip_literal = True
    except ValueError:
        pass
    if is_ip_literal:
        if is_blocked_ip(host):
            raise SSRFBlockedError(f"Blocked non-public IP address '{host}'.")
        return parsed

    if not resolve_dns:
        return parsed

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for '{host}': {exc}") from exc

    if not infos:
        raise SSRFBlockedError(f"DNS returned no addresses for '{host}'.")

    for info in infos:
        ip_str = str(info[4][0])
        if is_blocked_ip(ip_str):
            raise SSRFBlockedError(f"Blocked hostname '{host}' resolving to non-public IP '{ip_str}'.")

    return parsed


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        super().__init__()
        self._redirects = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._redirects += 1
        if self._redirects > MAX_REDIRECTS:
            raise SSRFBlockedError(f"Too many redirects (>{MAX_REDIRECTS}).")
        validate_public_url(newurl, resolve_dns=True)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass
class FetchResponse:
    url: str
    status: int
    content_type: str
    text: str


def fetch_url(url: str, *, timeout: float = 10.0, max_bytes: int = MAX_RESPONSE_BYTES) -> FetchResponse:
    """Fetch a public HTTP(S) URL with SSRF protection, redirect checks, and size bounds."""
    validate_public_url(url, resolve_dns=True)
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,application/xml,application/ld+json;q=0.9,*/*;q=0.5"},
    )
    with opener.open(req, timeout=timeout) as resp:
        final_url = resp.geturl()
        validate_public_url(final_url, resolve_dns=True)
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError(f"Response from {final_url} exceeded {max_bytes} byte limit.")
        ctype = resp.headers.get("Content-Type", "")
        charset = resp.headers.get_content_charset() or "utf-8"
        text = raw.decode(charset, errors="replace")
        return FetchResponse(url=final_url, status=getattr(resp, "status", 200), content_type=ctype, text=text)


def parse_sitemap_xml(xml_text: str, *, max_urls: int = 25) -> tuple[list[str], list[str]]:
    """Parse sitemap XML into (page_urls, child_sitemap_urls)."""
    page_urls: list[str] = []
    child_sitemaps: list[str] = []
    root = ET.fromstring(xml_text)
    tag = root.tag.rsplit("}", 1)[-1].lower()
    if tag == "sitemapindex":
        for sm in root:
            if sm.tag.rsplit("}", 1)[-1].lower() != "sitemap":
                continue
            for child in sm:
                if child.tag.rsplit("}", 1)[-1].lower() == "loc" and child.text:
                    child_sitemaps.append(child.text.strip())
    elif tag == "urlset":
        for u in root:
            if u.tag.rsplit("}", 1)[-1].lower() != "url":
                continue
            for child in u:
                if child.tag.rsplit("}", 1)[-1].lower() == "loc" and child.text:
                    page_urls.append(child.text.strip())
                    if len(page_urls) >= max_urls:
                        return page_urls, child_sitemaps
    return page_urls, child_sitemaps


def fetch_sitemap_urls(sitemap_url: str, *, max_pages: int = 25, timeout: float = 10.0) -> list[str]:
    """Fetch a sitemap (or sitemapindex) with SSRF guard and return up to max_pages URLs."""
    bounded = max(1, min(max_pages, MAX_SITEMAP_PAGES_CAP))
    resp = fetch_url(sitemap_url, timeout=timeout)
    urls, child_sitemaps = parse_sitemap_xml(resp.text, max_urls=bounded)
    for child in child_sitemaps:
        if len(urls) >= bounded:
            break
        try:
            cresp = fetch_url(child, timeout=timeout)
            more, _ = parse_sitemap_xml(cresp.text, max_urls=bounded - len(urls))
            urls.extend(more)
        except Exception:
            continue
    return urls[:bounded]
