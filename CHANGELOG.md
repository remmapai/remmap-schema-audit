# Changelog

## 0.2.0 (2026-12-26)

- Added `SCH025`: prompt-injection and agent-hijacking detection in JSON-LD, Microdata, and RDFa string values, including zero-width, bidirectional-override, and Unicode tag obfuscation.
- Added `SCH026`: hidden-DOM detection for prompt injection, invisible Unicode, HTML payloads, and cloaked Microdata/RDFa text (inline styles, `hidden`, `aria-hidden`, off-screen positioning, tiny fonts, and simple stylesheet rules).
- Added `SCH027`: cross-domain brand impersonation checks for `Organization`, `Corporation`, `FinancialService`, `BankOrCreditUnion`, `WebSite`, and related types whose `url`, `sameAs`, `logo`, or `publisher` points to a domain unrelated to the page host.
- Added `SCH028`: HTML/JavaScript payload detection (`<script>`, event handlers, `javascript:` URLs) inside JSON-LD strings.
- Added `SCH029`: explicit detection of literal `</script>` breakouts that truncate JSON-LD script blocks, and of `</script>` sequences inside JSON-LD strings.
- Added `--snapshot <file.json>` and `--diff <previous.json>` to track added, removed, and changed entities and new or resolved findings across runs.
- URL and sitemap fetching now resolves DNS once per hop and connects only to the validated, pinned IP address, preserving TLS SNI, certificate hostname verification, and the original `Host` header, which closes DNS-rebinding SSRF. Fixed IP-literal redirect targets being re-checked through DNS. gzip and deflate responses are decoded.

## 0.1.0 (2026-12-26)

- Initial public release of `remmap-schema-audit`.
- Pure Python 3.10+ stdlib multi-format extractor for JSON-LD, HTML Microdata, HTML RDFa Lite, and visible page text.
- Bundled `schema.org` core vocabulary snapshot covering 22+ core rich-result and AI-search types with inheritance and typo suggestions.
- 24 deterministic validation rules (`SCH001`-`SCH024`) spanning syntax, vocabulary, completeness, formats, `@id` entity-graph integrity, GEO `sameAs` disambiguation, canonical alignment, and visible-text verification.
- SSRF-hardened optional `--url` and `--sitemap` fetcher blocking private, loopback, link-local, CGNAT/Tailscale, and reserved IP ranges across DNS and HTTP redirects.
- Output formats: `text`, `json`, `markdown`, standalone `html`, and `sarif` (SARIF 2.1.0).
- Baselines (`--baseline`, `--write-baseline`), `--ignore`, `--changed-since <git-ref>`, stdio MCP server (`remmap-schema-audit-mcp`), and composite GitHub Action (`action.yml`).
