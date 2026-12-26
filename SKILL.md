---
name: remmap-schema-audit
description: Audit HTML and JSON-LD structured data (JSON-LD, Microdata, RDFa Lite) for schema.org validity, @id entity-graph integrity, GEO sameAs disambiguation, and visible-text alignment.
---

# remmap-schema-audit

Use `remmap-schema-audit` to validate structured data offline on HTML/JSON-LD files or safely on public URLs/sitemaps.

## CLI Usage

```bash
remmap-schema-audit audit <path> --format json --fail-on error
remmap-schema-audit audit --url https://example.org/ --format markdown
remmap-schema-audit list-rules --format json
```

## MCP Tools

Run `remmap-schema-audit-mcp` (or `remmap-schema-audit --mcp`) for stdio MCP tools:
- `audit_html`: Validate raw HTML string.
- `audit_jsonld`: Validate standalone JSON-LD string.
- `audit_file`: Validate local file or directory.
- `audit_url`: Validate public HTTP(S) URL (SSRF-protected).
- `inspect_entity_graph`: Inspect `@id` nodes, edges, dangling references, and orphan entities.
- `list_rules`: Retrieve the full `SCH001`-`SCH024` rule catalog.
