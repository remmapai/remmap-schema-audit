# Changelog

## 0.1.0 (2026-12-26)

- Initial public release of `remmap-schema-audit`.
- Pure Python 3.10+ stdlib multi-format extractor for JSON-LD, HTML Microdata, HTML RDFa Lite, and visible page text.
- Bundled `schema.org` core vocabulary snapshot covering 22+ core rich-result and AI-search types with inheritance and typo suggestions.
- 24 deterministic validation rules (`SCH001`-`SCH024`) spanning syntax, vocabulary, completeness, formats, `@id` entity-graph integrity, GEO `sameAs` disambiguation, canonical alignment, and visible-text verification.
- SSRF-hardened optional `--url` and `--sitemap` fetcher blocking private, loopback, link-local, CGNAT/Tailscale, and reserved IP ranges across DNS and HTTP redirects.
- Output formats: `text`, `json`, `markdown`, standalone `html`, and `sarif` (SARIF 2.1.0).
- Baselines (`--baseline`, `--write-baseline`), `--ignore`, `--changed-since <git-ref>`, stdio MCP server (`remmap-schema-audit-mcp`), and composite GitHub Action (`action.yml`).
