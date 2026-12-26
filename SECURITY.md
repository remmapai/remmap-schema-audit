# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in `remmap-schema-audit` (such as an SSRF bypass in the optional URL/sitemap fetcher, XML/HTML parser DoS, or unsafe path handling), please report it privately rather than opening a public issue:

- **Email:** contact@remmap.com
- **Subject:** `[SECURITY] remmap-schema-audit: <short description>`

Please include steps to reproduce and any relevant sample HTML/JSON-LD or URL inputs. We aim to acknowledge reports within 48 hours and publish a fix promptly.

## Security Design Notes

- **Zero runtime dependencies:** Uses only Python 3.10+ standard library modules (`html.parser`, `json`, `ipaddress`, `socket`, `urllib.request`, `xml.etree.ElementTree`).
- **Offline by default:** Local file and directory auditing never makes network requests.
- **SSRF protection for URL/sitemap mode:** Optional `--url` and `--sitemap` fetching restricts schemes to `http`/`https`, blocks private, loopback, link-local, CGNAT/Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), multicast, and reserved IP ranges across DNS resolution and every HTTP redirect, and enforces response-size and timeout bounds. Since 0.2.0 each hop resolves DNS once and the socket connects directly to the validated pinned IP address, so a DNS answer that changes between validation and connection (DNS rebinding) cannot redirect the connection.
