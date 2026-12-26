"""Offline stdio MCP server (JSON-RPC 2.0, newline-delimited) for remmap-schema-audit."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .engine import (
    audit_html_text,
    audit_jsonld_text,
    audit_path,
    audit_url,
    summarize_entity_graph,
)
from .extractor import extract_html, extract_jsonld_text
from .rules import RULES

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_html",
        "description": "Audit raw HTML containing JSON-LD, Microdata, or RDFa Lite against schema.org vocabulary, entity-graph integrity, GEO sameAs, and visible-text alignment.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "html": {"type": "string", "description": "HTML document text"},
                "source": {"type": "string", "description": "Optional source label", "default": "<html-input>"},
            },
            "required": ["html"],
        },
    },
    {
        "name": "audit_jsonld",
        "description": "Audit standalone JSON-LD text against schema.org vocabulary and @id entity-graph rules.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "jsonld": {"type": "string", "description": "JSON-LD text"},
                "source": {"type": "string", "description": "Optional source label", "default": "<jsonld-input>"},
            },
            "required": ["jsonld"],
        },
    },
    {
        "name": "audit_file",
        "description": "Audit a local HTML/JSON-LD file or directory offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to a local file or directory"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "audit_url",
        "description": "Fetch and audit a public HTTP(S) URL with strict SSRF protection.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public http:// or https:// URL"},
                "timeout": {"type": "number", "description": "Request timeout in seconds", "default": 10},
            },
            "required": ["url"],
        },
    },
    {
        "name": "inspect_entity_graph",
        "description": "Extract and return the structured-data @id entity graph (nodes, edges, dangling references, and orphan entities) from HTML or JSON-LD.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "html": {"type": "string", "description": "HTML text (provide either html or jsonld)"},
                "jsonld": {"type": "string", "description": "JSON-LD text (provide either html or jsonld)"},
                "source": {"type": "string", "default": "<input>"},
            },
        },
    },
    {
        "name": "list_rules",
        "description": "List all remmap-schema-audit validation rules (SCH001-SCH024).",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "audit_html":
        res = audit_html_text(str(args.get("html", "")), str(args.get("source") or "<html-input>"))
        return {"file": res.to_meta(), "findings": [f.to_dict() for f in res.findings]}
    if name == "audit_jsonld":
        res = audit_jsonld_text(str(args.get("jsonld", "")), str(args.get("source") or "<jsonld-input>"))
        return {"file": res.to_meta(), "findings": [f.to_dict() for f in res.findings]}
    if name == "audit_file":
        p = Path(str(args.get("path", "")))
        if not p.exists():
            raise ValueError(f"path not found: {p}")
        results = audit_path(p)
        return {
            "files": [r.to_meta() for r in results],
            "findings": [f.to_dict() for r in results for f in r.findings],
        }
    if name == "audit_url":
        url = str(args.get("url", ""))
        timeout = float(args.get("timeout", 10.0))
        res = audit_url(url, timeout=timeout)
        return {"file": res.to_meta(), "findings": [f.to_dict() for f in res.findings]}
    if name == "inspect_entity_graph":
        src = str(args.get("source") or "<input>")
        if "html" in args and args["html"] is not None:
            ext = extract_html(str(args["html"]), src)
        elif "jsonld" in args and args["jsonld"] is not None:
            ext = extract_jsonld_text(str(args["jsonld"]), src)
        else:
            raise ValueError("inspect_entity_graph requires either 'html' or 'jsonld'")
        return summarize_entity_graph(ext)
    if name == "list_rules":
        return {
            "rules": [
                {
                    "id": r.id,
                    "severity": r.severity,
                    "category": r.category,
                    "title": r.title,
                    "remediation": r.remediation,
                }
                for r in RULES.values()
            ]
        }
    raise ValueError(f"unknown tool: {name}")


def handle_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": params.get("protocolVersion") or "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-schema-audit", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tname = str(params.get("name", ""))
        targs = params.get("arguments") or {}
        try:
            data = _call(tname, targs)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_stdio_server() -> int:
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            msg = json.loads(s)
        except json.JSONDecodeError as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


def main() -> int:
    return run_stdio_server()
