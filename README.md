> **Archived — Consolidated into Flagship [`remmapai/remmap`](https://github.com/remmapai/remmap) (`v0.14.0+`)**
>
> All rules, detection logic, and capabilities from `remmap-schema-audit` are now built directly into the unified modular [`remmap`](https://github.com/remmapai/remmap) CLI and MCP server via `remmap schema-audit (network module)`.
> Install once: `pip install remmap` or `brew install remmapai/tap/remmap`.

# remmap-schema-audit

Zero-dependency structured-data, `schema.org` vocabulary, `@id` entity-graph, and visible-text alignment auditor for **JSON-LD**, **HTML Microdata**, and **RDFa Lite**.

Built with pure Python 3.10+ standard library (`html.parser`, `json`, `ipaddress`, `urllib.request`, `xml.etree.ElementTree`). Runs 100% offline on local HTML/JSON-LD files and directories, with an optional SSRF-hardened URL and sitemap mode.

## Features

- **Multi-format extraction:** Parses `<script type="application/ld+json">` (including `@graph`, top-level arrays, nested entities, and exact line numbers for malformed JSON), HTML Microdata (`itemscope`, `itemtype`, `itemprop`, `itemid`, `itemref`), and HTML RDFa Lite (`vocab`, `typeof`, `property`, `resource`, `about`).
- **Bundled `schema.org` core vocabulary:** Validates 22+ core AI-search and rich-result types (`Organization`, `WebSite`, `WebPage`, `Article`, `NewsArticle`, `BlogPosting`, `TechArticle`, `Product`, `Offer`, `AggregateRating`, `Review`, `FAQPage`, `Question`, `Answer`, `HowTo`, `SoftwareApplication`, `Person`, `Event`, `BreadcrumbList`, `LocalBusiness`, `VideoObject`, `Dataset`, and supporting types) with type inheritance, close-match typo suggestions, and deprecated-property detection.
- **Entity-graph integrity:** Detects duplicate conflicting `@id` definitions (`SCH014`), dangling `@id` references (`SCH015`), and disconnected orphan top-level entities (`SCH016`).
- **GEO & entity disambiguation:** Checks `sameAs` authoritative profile links (`SCH017`, `SCH018`) and canonical URL alignment (`SCH024`).
- **Structured-data security:** Detects prompt-injection and agent-hijacking directives, including zero-width/bidi Unicode obfuscation, in JSON-LD, Microdata, and RDFa strings (`SCH025`); hidden-DOM injection and cloaked structured-data text (`SCH026`); cross-domain brand impersonation through `url`, `sameAs`, `logo`, or `publisher` (`SCH027`); HTML/JavaScript payloads in JSON-LD strings (`SCH028`); and `</script>` breakout attempts (`SCH029`).
- **Visible-text alignment:** Extracts rendered visible text (ignoring `<script>`, `<style>`, `<noscript>`, `hidden`, and `aria-hidden="true"`) and flags mismatched `headline`/`name` (`SCH019`), `FAQPage` questions/answers (`SCH020`), and `Product` offer prices (`SCH021`).
- **CI/CD & Agent ready:** Outputs `text`, `json`, `markdown`, standalone `html`, and `sarif` (SARIF 2.1.0 with `fixes`). Supports `--baseline`, `--write-baseline`, `--ignore`, `--changed-since <git-ref>`, `--snapshot <file.json>` / `--diff <previous.json>` change tracking, `--fail-on`, a composite GitHub Action (`action.yml`), and a stdio MCP server (`remmap-schema-audit-mcp` / `--mcp`).

## Installation

```bash
pip install remmap-schema-audit
```

## Quick Start

```bash
# Audit a local HTML file or static site build directory
remmap-schema-audit audit dist/
remmap-schema-audit audit examples/good-article.html --fail-on warning

# Generate SARIF 2.1.0 for GitHub Code Scanning
remmap-schema-audit audit public/ --format sarif --output schema.sarif

# Generate a standalone HTML report
remmap-schema-audit audit public/ --format html --output report.html

# Audit only files changed in a PR
remmap-schema-audit audit public/ --changed-since origin/main

# Create and apply a baseline
remmap-schema-audit audit public/ --write-baseline schema-baseline.json --fail-on none
remmap-schema-audit audit public/ --baseline schema-baseline.json

# Track structured-data changes between runs
remmap-schema-audit audit public/ --snapshot schema-snapshot.json --fail-on none
# ... later ...
remmap-schema-audit audit public/ --diff schema-snapshot.json --snapshot schema-snapshot.json --fail-on none

# Optional SSRF-hardened URL or sitemap audit
remmap-schema-audit audit --url https://example.org/
remmap-schema-audit audit --sitemap https://example.org/sitemap.xml --max-pages 20

# List all 24 validation rules
remmap-schema-audit list-rules
```

## Rule Catalog (SCH001-SCH029)

| Rule | Severity | Category | Description |
| --- | --- | --- | --- |
| `SCH001` | ERROR | syntax | Malformed JSON-LD block |
| `SCH002` | ERROR | syntax | Missing or invalid `@context` |
| `SCH003` | WARNING | syntax | Non-HTTPS `@context` URL |
| `SCH004` | ERROR | vocabulary | Missing `@type` on entity |
| `SCH005` | ERROR | vocabulary | Unknown or misspelled `schema.org` `@type` |
| `SCH006` | WARNING | vocabulary | Unknown or misspelled property for `@type` |
| `SCH007` | WARNING | vocabulary | Deprecated `schema.org` property |
| `SCH008` | ERROR | completeness | Missing required property |
| `SCH009` | INFO | completeness | Missing recommended property |
| `SCH010` | ERROR | format | Invalid ISO-8601 date format |
| `SCH011` | WARNING | format | Invalid or non-HTTPS URL property |
| `SCH012` | ERROR | format | Invalid price or ISO-4217 currency |
| `SCH013` | ERROR | format | Invalid rating value or bounds |
| `SCH014` | ERROR | graph | Duplicate conflicting `@id` definition |
| `SCH015` | ERROR | graph | Dangling `@id` reference |
| `SCH016` | INFO | graph | Disconnected orphan top-level entity |
| `SCH017` | WARNING | geo | Missing `sameAs` entity disambiguation |
| `SCH018` | WARNING | geo | Weak, non-HTTPS, or malformed `sameAs` URL |
| `SCH019` | WARNING | alignment | Visible-text mismatch for `headline` or `name` |
| `SCH020` | WARNING | alignment | Visible-text mismatch for `FAQPage` question or answer |
| `SCH021` | WARNING | alignment | Visible-text mismatch for `Product` price |
| `SCH022` | WARNING | syntax | Empty structured-data block or empty property value |
| `SCH023` | INFO | syntax | Duplicate entity type across mixed structured-data formats |
| `SCH024` | WARNING | geo | Entity URL conflicts with canonical link |
| `SCH025` | ERROR | security | Prompt-injection directive in structured data |
| `SCH026` | ERROR | security | Hidden DOM content with prompt injection or cloaked structured data |
| `SCH027` | WARNING | security | Possible brand impersonation via cross-domain identity links |
| `SCH028` | ERROR | security | HTML or JavaScript payload in JSON-LD string |
| `SCH029` | ERROR | security | `</script>` breakout attempt in JSON-LD |

## MCP Server Mode

Start the newline-delimited JSON-RPC 2.0 stdio MCP server:

```bash
remmap-schema-audit-mcp
# or
remmap-schema-audit --mcp
```

Exposed tools: `audit_html`, `audit_jsonld`, `audit_file`, `audit_url`, `inspect_entity_graph`, `list_rules`.

## GitHub Action

```yaml
- uses: remmapai/remmap-schema-audit@v0.2.0
  with:
    path: public/
    fail-on: error
    sarif-file: schema-audit.sarif
```

## License

MIT License. See [LICENSE](LICENSE).
