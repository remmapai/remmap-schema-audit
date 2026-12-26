"""SSRF-hardened bounded HTTP fetcher for optional URL and sitemap auditing."""

from __future__ import annotations

import gzip
import http.client
import io
import ipaddress
import re
import ssl
import socket
import urllib.error
import urllib.parse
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
USER_AGENT = "remmap-schema-audit/0.2.0 (+https://remmap.com/tools)"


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


def resolve_pinned_target(url: str) -> tuple[urllib.parse.ParseResult, str, int]:
    """Validate a URL and resolve it exactly once, returning (parsed, pinned_ip, port).

    Every resolved address must be public; the first validated address is pinned so the
    connection cannot be redirected to a different address by a second DNS lookup
    (DNS rebinding).
    """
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
    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError(f"Blocked URL with invalid port: {exc}") from exc

    is_literal = True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        is_literal = False
    if is_literal:
        if is_blocked_ip(host):
            raise SSRFBlockedError(f"Blocked non-public IP address '{host}'.")
        return parsed, host, port

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for '{host}': {exc}") from exc
    if not infos:
        raise SSRFBlockedError(f"DNS returned no addresses for '{host}'.")
    addresses: list[str] = []
    for info in infos:
        ip_str = str(info[4][0]).split("%", 1)[0]
        if is_blocked_ip(ip_str):
            raise SSRFBlockedError(f"Blocked hostname '{host}' resolving to non-public IP '{ip_str}'.")
        addresses.append(ip_str)
    return parsed, addresses[0], port


def validate_public_url(url: str, *, resolve_dns: bool = True) -> urllib.parse.ParseResult:
    """Validate that a URL is public http(s) and does not resolve to any blocked IP."""
    if resolve_dns:
        return resolve_pinned_target(url)[0]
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
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return parsed
    if is_blocked_ip(host):
        raise SSRFBlockedError(f"Blocked non-public IP address '{host}'.")
    return parsed


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection that connects only to a pre-validated, pinned IP address."""

    def __init__(self, host: str, pinned_ip: str, port: int, timeout: float) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self.pinned_ip = pinned_ip

    def connect(self) -> None:
        # Connect to the pinned IP directly; never call socket.getaddrinfo again.
        self.sock = socket.create_connection((self.pinned_ip, self.port), self.timeout, self.source_address)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to a validated IP, preserving SNI and certificate hostname checks."""

    def __init__(self, host: str, pinned_ip: str, port: int, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self.pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection((self.pinned_ip, self.port), self.timeout, self.source_address)
        try:
            # server_hostname keeps SNI and hostname verification bound to the original host name.
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def _host_header(parsed: urllib.parse.ParseResult) -> str:
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    default = 443 if parsed.scheme.lower() == "https" else 80
    if parsed.port and parsed.port != default:
        return f"{host}:{parsed.port}"
    return host


def _decode_body(raw: bytes, encoding: str) -> bytes:
    enc = (encoding or "").strip().lower()
    limit = MAX_RESPONSE_BYTES * 4
    if enc in ("gzip", "x-gzip"):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
            return gz.read(limit)
    if enc == "deflate":
        try:
            return zlib.decompressobj().decompress(raw, limit)
        except zlib.error:
            return zlib.decompressobj(-zlib.MAX_WBITS).decompress(raw, limit)
    return raw


@dataclass
class FetchResponse:
    url: str
    status: int
    content_type: str
    text: str
    pinned_ip: str = ""


_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def _open_pinned(parsed: urllib.parse.ParseResult, pinned_ip: str, port: int, timeout: float) -> tuple[int, dict[str, str], bytes]:
    host = parsed.hostname or ""
    if parsed.scheme.lower() == "https":
        conn: http.client.HTTPConnection = PinnedHTTPSConnection(
            host, pinned_ip, port, timeout, ssl.create_default_context()
        )
    else:
        conn = PinnedHTTPConnection(host, pinned_ip, port, timeout)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    try:
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", _host_header(parsed))
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Accept", "text/html,application/xhtml+xml,application/xml,application/ld+json;q=0.9,*/*;q=0.5")
        conn.putheader("Accept-Encoding", "gzip, deflate")
        conn.putheader("Connection", "close")
        conn.endheaders()
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        return resp.status, headers, raw
    finally:
        conn.close()


def fetch_url(url: str, *, timeout: float = 10.0, max_bytes: int = MAX_RESPONSE_BYTES) -> FetchResponse:
    """Fetch a public HTTP(S) URL with SSRF protection, DNS-rebinding-safe IP pinning,
    per-hop redirect checks, and size bounds."""
    current = url
    for _hop in range(MAX_REDIRECTS + 1):
        parsed, pinned_ip, port = resolve_pinned_target(current)
        status, headers, raw = _open_pinned(parsed, pinned_ip, port, timeout)
        if status in _REDIRECT_STATUSES and headers.get("location"):
            current = urllib.parse.urljoin(current, headers["location"].strip())
            continue
        if status >= 400:
            raise urllib.error.HTTPError(current, status, f"HTTP {status}", None, None)  # type: ignore[arg-type]
        if len(raw) > max_bytes:
            raise ValueError(f"Response from {current} exceeded {max_bytes} byte limit.")
        raw = _decode_body(raw, headers.get("content-encoding", ""))
        if len(raw) > max_bytes:
            raise ValueError(f"Response from {current} exceeded {max_bytes} byte limit.")
        ctype = headers.get("content-type", "")
        charset = "utf-8"
        m = re.search(r"charset\s*=\s*[\x22\x27]?([\w.-]+)", ctype, re.I)
        if m:
            charset = m.group(1)
        try:
            text = raw.decode(charset, errors="replace")
        except LookupError:
            text = raw.decode("utf-8", errors="replace")
        return FetchResponse(url=current, status=status, content_type=ctype, text=text, pinned_ip=pinned_ip)
    raise SSRFBlockedError(f"Too many redirects (>{MAX_REDIRECTS}).")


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
