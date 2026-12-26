"""Comprehensive unit test suite for remmap-schema-audit."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from remmap_schema_audit import __version__
from remmap_schema_audit.baseline import (
    filter_baseline,
    filter_ignores,
    finding_fingerprint,
    git_changed_files,
    load_baseline,
    load_ignore_file,
    write_baseline,
)
from remmap_schema_audit.cli import main as cli_main
from remmap_schema_audit.engine import (
    audit_file,
    audit_html_text,
    audit_jsonld_text,
    audit_path,
    summarize_entity_graph,
)
from remmap_schema_audit.extractor import extract_html, extract_jsonld_text
from remmap_schema_audit.fetcher import (
    SSRFBlockedError,
    is_blocked_ip,
    parse_sitemap_xml,
    validate_public_url,
)
from remmap_schema_audit.mcp_server import handle_rpc_message
from remmap_schema_audit.report import (
    format_html,
    format_json,
    format_markdown,
    format_sarif,
    format_text,
)
from remmap_schema_audit.rules import RULES


def _rule_ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


class TestExtraction(unittest.TestCase):
    def test_jsonld_single_object(self) -> None:
        html = """<html><head>
        <script type="application/ld+json">
        {"@context": "https://schema.org", "@type": "Organization", "name": "Acme"}
        </script></head><body>Acme</body></html>"""
        ext = extract_html(html, "page.html")
        self.assertEqual(ext.jsonld_blocks, 1)
        self.assertEqual(len(ext.entities), 1)
        self.assertEqual(ext.entities[0].types, ["Organization"])
        self.assertEqual(ext.entities[0].properties["name"], ["Acme"])

    def test_jsonld_top_level_array(self) -> None:
        raw = json.dumps([
            {"@context": "https://schema.org", "@type": "Organization", "name": "Org A"},
            {"@context": "https://schema.org", "@type": "WebSite", "name": "Site A", "url": "https://example.org"},
        ])
        ext = extract_jsonld_text(raw, "multi.jsonld")
        self.assertEqual(len(ext.entities), 2)
        self.assertEqual([e.primary_type() for e in ext.entities], ["Organization", "WebSite"])

    def test_jsonld_graph_inherits_context_and_refs(self) -> None:
        raw = json.dumps({
            "@context": "https://schema.org",
            "@graph": [
                {"@type": "Organization", "@id": "https://example.org/#org", "name": "Acme"},
                {"@type": "WebSite", "@id": "https://example.org/#site", "name": "Acme", "url": "https://example.org", "publisher": {"@id": "https://example.org/#org"}},
            ],
        })
        ext = extract_jsonld_text(raw, "graph.jsonld")
        self.assertEqual(len(ext.entities), 2)
        self.assertEqual(ext.entities[1].context, "https://schema.org")
        self.assertEqual(ext.entities[1].referenced_ids, [("publisher", "https://example.org/#org")])

    def test_jsonld_malformed_reports_exact_line(self) -> None:
        html = '''<html>
<head>
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "Article",
}
</script>
</head></html>'''
        res = audit_html_text(html, "bad.html")
        sch001 = [f for f in res.findings if f.rule_id == "SCH001"]
        self.assertEqual(len(sch001), 1)
        self.assertGreaterEqual(sch001[0].line or 0, 5)

    def test_jsonld_charset_type_attribute(self) -> None:
        html = '<script type="application/ld+json; charset=utf-8">{"@context":"https://schema.org","@type":"Thing","name":"X"}</script>'
        ext = extract_html(html, "c.html")
        self.assertEqual(len(ext.entities), 1)

    def test_microdata_nested_and_attrs(self) -> None:
        html = """<html><body>
        <div itemscope itemtype="https://schema.org/Product" itemid="https://example.org/#p1">
          <h1 itemprop="name">Super Wrench</h1>
          <img itemprop="image" src="https://example.org/w.png">
          <div itemprop="offers" itemscope itemtype="https://schema.org/Offer">
            <meta itemprop="priceCurrency" content="USD">
            <span itemprop="price" content="24.50">$24.50</span>
            <a itemprop="url" href="https://example.org/wrench">Buy</a>
          </div>
        </div></body></html>"""
        ext = extract_html(html, "md.html")
        self.assertEqual(ext.microdata_items, 2)
        prod = ext.entities[0]
        self.assertEqual(prod.primary_type(), "Product")
        self.assertEqual(prod.entity_id, "https://example.org/#p1")
        self.assertEqual(prod.properties["name"], ["Super Wrench"])
        self.assertEqual(prod.properties["image"], ["https://example.org/w.png"])
        offer = ext.entities[1]
        self.assertTrue(offer.is_nested)
        self.assertEqual(offer.properties["price"], ["24.50"])
        self.assertEqual(offer.properties["priceCurrency"], ["USD"])

    def test_microdata_itemref(self) -> None:
        html = """<html><body>
        <span id="author-name" itemprop="name">Jane Doe</span>
        <div itemscope itemtype="https://schema.org/Person" itemref="author-name"></div>
        </body></html>"""
        ext = extract_html(html, "ref.html")
        self.assertEqual(ext.entities[0].properties["name"], ["Jane Doe"])

    def test_rdfa_lite_extraction(self) -> None:
        html = """<html vocab="https://schema.org/"><body>
        <article typeof="Article" about="https://example.org/a1">
          <h1 property="headline">RDFa Guide</h1>
          <time property="datePublished" datetime="2026-12-20">Dec 20</time>
          <span property="author" typeof="Person"><span property="name">Sam Lee</span></span>
        </article></body></html>"""
        ext = extract_html(html, "rdfa.html")
        self.assertEqual(ext.rdfa_items, 2)
        art = ext.entities[0]
        self.assertEqual(art.primary_type(), "Article")
        self.assertEqual(art.entity_id, "https://example.org/a1")
        self.assertEqual(art.properties["headline"], ["RDFa Guide"])
        self.assertEqual(art.properties["datePublished"], ["2026-12-20"])
        person = ext.entities[1]
        self.assertTrue(person.is_nested)
        self.assertEqual(person.properties["name"], ["Sam Lee"])

    def test_visible_text_ignores_hidden_and_scripts(self) -> None:
        html = """<html><head><title>Page Title</title>
        <link rel="canonical" href="https://example.org/page">
        <style>.x { color: red; }</style></head>
        <body>
          <script>var secret = "Hidden Script";</script>
          <noscript>NoScript Text</noscript>
          <div hidden>Hidden Attr</div>
          <div aria-hidden="true">Aria Hidden</div>
          <div style="display: none">CSS Hidden</div>
          <h1>Visible Heading</h1>
          <p>Real body copy.</p>
        </body></html>"""
        ext = extract_html(html, "vis.html")
        self.assertEqual(ext.page_title, "Page Title")
        self.assertEqual(ext.canonical_url, "https://example.org/page")
        self.assertIn("Visible Heading", ext.visible_text)
        self.assertIn("Real body copy.", ext.visible_text)
        for hidden_str in ("Hidden Script", "NoScript Text", "Hidden Attr", "Aria Hidden", "CSS Hidden", "color: red"):
            self.assertNotIn(hidden_str, ext.visible_text)


class TestRules(unittest.TestCase):
    def test_rule_catalog_has_24_rules(self) -> None:
        self.assertGreaterEqual(len(RULES), 24)
        for i in range(1, 25):
            self.assertIn(f"SCH{i:03d}", RULES)

    def test_sch002_missing_context(self) -> None:
        res = audit_jsonld_text('{"@type": "Organization", "name": "Acme"}')
        self.assertIn("SCH002", _rule_ids(res.findings))

    def test_sch002_typo_context(self) -> None:
        res = audit_jsonld_text('{"@context": "https://schmea.org", "@type": "Organization", "name": "Acme"}')
        self.assertIn("SCH002", _rule_ids(res.findings))

    def test_sch003_http_context(self) -> None:
        res = audit_jsonld_text('{"@context": "http://schema.org", "@type": "Organization", "name": "Acme"}')
        self.assertIn("SCH003", _rule_ids(res.findings))
        self.assertNotIn("SCH002", _rule_ids(res.findings))

    def test_sch004_missing_type(self) -> None:
        res = audit_jsonld_text('{"@context": "https://schema.org", "name": "NoType"}')
        self.assertIn("SCH004", _rule_ids(res.findings))

    def test_sch005_unknown_type_with_suggestion(self) -> None:
        res = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Artcle", "headline": "Hi"}')
        sch005 = [f for f in res.findings if f.rule_id == "SCH005"]
        self.assertEqual(len(sch005), 1)
        self.assertIn("Article", sch005[0].message)

    def test_sch006_unknown_property_with_suggestion(self) -> None:
        res = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Article", "headline": "Hi", "datePublshed": "2026-12-20"}')
        sch006 = [f for f in res.findings if f.rule_id == "SCH006"]
        self.assertEqual(len(sch006), 1)
        self.assertIn("datePublished", sch006[0].message)

    def test_sch007_deprecated_property(self) -> None:
        res = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Product", "name": "Item", "reviews": "old"}')
        self.assertIn("SCH007", _rule_ids(res.findings))
        self.assertNotIn("SCH006", _rule_ids(res.findings))

    def test_sch008_missing_required_properties(self) -> None:
        res = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Event", "name": "Summit"}')
        reqs = [f.property_name for f in res.findings if f.rule_id == "SCH008"]
        self.assertIn("startDate", reqs)
        self.assertIn("location", reqs)

    def test_sch008_offer_with_price_specification_allowed(self) -> None:
        raw = json.dumps({
            "@context": "https://schema.org",
            "@type": "Offer",
            "priceSpecification": {"@type": "MonetaryAmount", "currency": "USD", "value": "10"},
        })
        res = audit_jsonld_text(raw)
        self.assertNotIn("SCH008", _rule_ids(res.findings))

    def test_sch009_missing_recommended(self) -> None:
        res = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Article", "headline": "Only Headline"}')
        self.assertIn("SCH009", _rule_ids(res.findings))

    def test_sch010_invalid_and_valid_dates(self) -> None:
        bad = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Article", "headline": "X", "datePublished": "12/26/2026"}')
        self.assertIn("SCH010", _rule_ids(bad.findings))
        bad_cal = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Article", "headline": "X", "datePublished": "2026-02-30"}')
        self.assertIn("SCH010", _rule_ids(bad_cal.findings))
        good = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Article", "headline": "X", "datePublished": "2026-12-26T10:00:00Z"}')
        self.assertNotIn("SCH010", _rule_ids(good.findings))

    def test_sch011_url_validation(self) -> None:
        rel = audit_jsonld_text('{"@context": "https://schema.org", "@type": "WebSite", "name": "S", "url": "/relative"}')
        self.assertIn("SCH011", _rule_ids(rel.findings))
        http = audit_jsonld_text('{"@context": "https://schema.org", "@type": "WebSite", "name": "S", "url": "http://example.org"}')
        self.assertIn("SCH011", _rule_ids(http.findings))
        https = audit_jsonld_text('{"@context": "https://schema.org", "@type": "WebSite", "name": "S", "url": "https://example.org"}')
        self.assertNotIn("SCH011", _rule_ids(https.findings))

    def test_sch012_price_and_currency(self) -> None:
        bad_price = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Offer", "price": "$19.99", "priceCurrency": "USD"}')
        self.assertIn("SCH012", _rule_ids(bad_price.findings))
        bad_curr = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Offer", "price": "19.99", "priceCurrency": "usd"}')
        self.assertIn("SCH012", _rule_ids(bad_curr.findings))
        good = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Offer", "price": 19.99, "priceCurrency": "USD"}')
        self.assertNotIn("SCH012", _rule_ids(good.findings))

    def test_sch013_rating_bounds(self) -> None:
        oob = audit_jsonld_text('{"@context": "https://schema.org", "@type": "AggregateRating", "ratingValue": 5.5, "ratingCount": 10}')
        self.assertIn("SCH013", _rule_ids(oob.findings))
        neg = audit_jsonld_text('{"@context": "https://schema.org", "@type": "AggregateRating", "ratingValue": 4.5, "reviewCount": -2}')
        self.assertIn("SCH013", _rule_ids(neg.findings))
        custom_ok = audit_jsonld_text('{"@context": "https://schema.org", "@type": "AggregateRating", "ratingValue": 85, "bestRating": 100, "worstRating": 0, "ratingCount": 42}')
        self.assertNotIn("SCH013", _rule_ids(custom_ok.findings))

    def test_sch014_duplicate_conflicting_id(self) -> None:
        raw = json.dumps({
            "@context": "https://schema.org",
            "@graph": [
                {"@type": "Organization", "@id": "https://example.org/#x", "name": "Org A"},
                {"@type": "Person", "@id": "https://example.org/#x", "name": "Person B"},
            ],
        })
        res = audit_jsonld_text(raw)
        self.assertIn("SCH014", _rule_ids(res.findings))

    def test_sch015_dangling_id_reference(self) -> None:
        raw = json.dumps({
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Test",
            "publisher": {"@id": "https://example.org/#ghost"},
        })
        res = audit_jsonld_text(raw)
        self.assertIn("SCH015", _rule_ids(res.findings))

    def test_sch016_disconnected_orphan_entities(self) -> None:
        raw = json.dumps({
            "@context": "https://schema.org",
            "@graph": [
                {"@type": "Organization", "@id": "https://example.org/#org", "name": "Acme", "sameAs": ["https://github.com/acme"]},
                {"@type": "Article", "headline": "Unlinked Article"},
            ],
        })
        res = audit_jsonld_text(raw)
        self.assertIn("SCH016", _rule_ids(res.findings))

    def test_sch017_and_sch018_sameas_disambiguation(self) -> None:
        missing = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Organization", "name": "Acme"}')
        self.assertIn("SCH017", _rule_ids(missing.findings))

        http_sameas = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Organization", "name": "Acme", "sameAs": ["http://github.com/acme"]}')
        self.assertIn("SCH018", _rule_ids(http_sameas.findings))

        non_auth = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Organization", "name": "Acme", "sameAs": ["https://random-blog.example/acme"]}')
        self.assertIn("SCH018", _rule_ids(non_auth.findings))

        good = audit_jsonld_text('{"@context": "https://schema.org", "@type": "Organization", "name": "Acme", "sameAs": ["https://en.wikipedia.org/wiki/Acme"]}')
        self.assertNotIn("SCH017", _rule_ids(good.findings))
        self.assertNotIn("SCH018", _rule_ids(good.findings))

    def test_sch019_visible_text_headline_mismatch_and_hidden_div(self) -> None:
        html = """<html><body>
        <div style="display:none">Secret Headline</div>
        <h1>Different Visible Title</h1>
        <script type="application/ld+json">
        {"@context": "https://schema.org", "@type": "Article", "headline": "Secret Headline"}
        </script></body></html>"""
        res = audit_html_text(html, "mismatch.html")
        self.assertIn("SCH019", _rule_ids(res.findings))

    def test_sch020_faq_visible_text_mismatch(self) -> None:
        html = """<html><body>
        <h1>FAQ</h1><p>Visible Question?</p><p>Visible answer text.</p>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "FAQPage",
          "mainEntity": [
            {
              "@type": "Question",
              "name": "Phantom Hidden Question?",
              "acceptedAnswer": {"@type": "Answer", "text": "Phantom hidden answer."}
            }
          ]
        }
        </script></body></html>"""
        res = audit_html_text(html, "faq.html")
        sch020 = [f for f in res.findings if f.rule_id == "SCH020"]
        self.assertEqual(len(sch020), 2)

    def test_sch021_product_price_visible_alignment(self) -> None:
        mismatch = """<html><body><h1>Camera</h1><p>Price: $1,499.00</p>
        <script type="application/ld+json">
        {"@context":"https://schema.org","@type":"Product","name":"Camera","offers":{"@type":"Offer","price":"999.00","priceCurrency":"USD"}}
        </script></body></html>"""
        self.assertIn("SCH021", _rule_ids(audit_html_text(mismatch).findings))

        matched = """<html><body><h1>Camera</h1><p>Price: $1,499</p>
        <script type="application/ld+json">
        {"@context":"https://schema.org","@type":"Product","name":"Camera","offers":{"@type":"Offer","price":"1499.00","priceCurrency":"USD"}}
        </script></body></html>"""
        self.assertNotIn("SCH021", _rule_ids(audit_html_text(matched).findings))

    def test_sch022_empty_block_and_empty_value(self) -> None:
        html = '<script type="application/ld+json">   </script><script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"  "}</script>'
        res = audit_html_text(html)
        sch022 = [f for f in res.findings if f.rule_id == "SCH022"]
        self.assertEqual(len(sch022), 2)

    def test_sch023_mixed_formats_duplicate_type(self) -> None:
        html = """<html><body>
        <div itemscope itemtype="https://schema.org/Product"><span itemprop="name">Widget</span></div>
        <script type="application/ld+json">
        {"@context":"https://schema.org","@type":"Product","name":"Widget"}
        </script></body></html>"""
        res = audit_html_text(html)
        self.assertIn("SCH023", _rule_ids(res.findings))

    def test_sch024_canonical_conflict(self) -> None:
        html = """<html><head><link rel="canonical" href="https://example.org/canon">
        <script type="application/ld+json">
        {"@context":"https://schema.org","@type":"Article","headline":"Hi","url":"https://example.org/other"}
        </script></head><body><h1>Hi</h1></body></html>"""
        res = audit_html_text(html)
        self.assertIn("SCH024", _rule_ids(res.findings))

    def test_good_article_example_has_zero_errors_or_warnings(self) -> None:
        example = Path(__file__).resolve().parent.parent / "examples" / "good-article.html"
        res = audit_file(example)
        errs_warns = [f for f in res.findings if f.severity in ("error", "warning")]
        self.assertEqual(errs_warns, [])

    def test_bad_product_example_triggers_multiple_rules(self) -> None:
        example = Path(__file__).resolve().parent.parent / "examples" / "bad-product.html"
        res = audit_file(example)
        ids = _rule_ids(res.findings)
        for expected in ("SCH003", "SCH006", "SCH007", "SCH010", "SCH012", "SCH015", "SCH019", "SCH021"):
            self.assertIn(expected, ids)


class TestSSRFAndSitemap(unittest.TestCase):
    def test_blocked_ips(self) -> None:
        for ip in (
            "127.0.0.1",
            "10.0.0.5",
            "172.16.5.1",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.100.100",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd7a:115c:a1e0::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ):
            self.assertTrue(is_blocked_ip(ip), f"expected {ip} to be blocked")

    def test_public_ips_allowed(self) -> None:
        for ip in ("93.184.216.34", "1.1.1.1", "2606:2800:220:1:248:1893:25c8:1946"):
            self.assertFalse(is_blocked_ip(ip), f"expected {ip} to be allowed")

    def test_validate_public_url_blocks_bad_schemes_creds_and_local_hosts(self) -> None:
        for bad in (
            "file:///etc/passwd",
            "ftp://example.org/file",
            "javascript:alert(1)",
            "https://user:pass@example.org/",
            "http://localhost/admin",
            "http://mybox.local/",
            "http://node.ts.net/",
            "http://metadata.internal/",
            "http://127.0.0.1:8080/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.2/",
            "http://[::1]/",
        ):
            with self.assertRaises(SSRFBlockedError, msg=f"expected block for {bad}"):
                validate_public_url(bad, resolve_dns=False)

    def test_validate_public_url_allows_public_ip_literal(self) -> None:
        parsed = validate_public_url("https://93.184.216.34/page", resolve_dns=False)
        self.assertEqual(parsed.hostname, "93.184.216.34")

    def test_parse_sitemap_urlset_and_cap(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <url><loc>https://example.org/1</loc></url>
          <url><loc>https://example.org/2</loc></url>
          <url><loc>https://example.org/3</loc></url>
        </urlset>"""
        urls, children = parse_sitemap_xml(xml, max_urls=2)
        self.assertEqual(urls, ["https://example.org/1", "https://example.org/2"])
        self.assertEqual(children, [])

    def test_parse_sitemap_index(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <sitemap><loc>https://example.org/s1.xml</loc></sitemap>
          <sitemap><loc>https://example.org/s2.xml</loc></sitemap>
        </sitemapindex>"""
        urls, children = parse_sitemap_xml(xml, max_urls=10)
        self.assertEqual(urls, [])
        self.assertEqual(children, ["https://example.org/s1.xml", "https://example.org/s2.xml"])


class TestReportsBaselinesAndCLI(unittest.TestCase):
    def test_all_report_formats(self) -> None:
        res = audit_html_text(
            '<html><body><h1>Hi</h1><script type="application/ld+json">{"@context":"http://schema.org","@type":"Article","headline":"<img src=x onerror=alert(1)>"}</script></body></html>',
            "xss.html",
        )
        txt = format_text(res.findings, files=[res.to_meta()])
        self.assertIn("remmap-schema-audit", txt)
        self.assertIn("SCH003", txt)

        js = json.loads(format_json(res.findings, files=[res.to_meta()]))
        self.assertEqual(js["tool"], "remmap-schema-audit")
        self.assertEqual(js["version"], __version__)
        self.assertGreater(js["summary"]["total"], 0)

        md = format_markdown(res.findings, files=[res.to_meta()])
        self.assertIn("# remmap-schema-audit", md)
        self.assertIn("| Severity | Rule |", md)

        html_rep = format_html(res.findings, files=[res.to_meta()])
        self.assertIn("<!DOCTYPE html>", html_rep)
        self.assertNotIn("<img src=x onerror=alert(1)>", html_rep)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html_rep)

        sarif = json.loads(format_sarif(res.findings))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "remmap-schema-audit")
        self.assertTrue(len(run["results"]) > 0)
        self.assertIn("fixes", run["results"][0])

    def test_baseline_write_load_and_filter(self) -> None:
        res = audit_jsonld_text('{"@context": "http://schema.org", "@type": "Organization", "name": "Acme"}', "a.jsonld")
        with tempfile.TemporaryDirectory() as td:
            bpath = Path(td) / "baseline.json"
            write_baseline(bpath, res.findings)
            fps = load_baseline(bpath)
            self.assertEqual(len(fps), len({finding_fingerprint(f) for f in res.findings}))
            kept, suppressed = filter_baseline(res.findings, fps)
            self.assertEqual(kept, [])
            self.assertEqual(suppressed, len(res.findings))

    def test_ignore_file_text_and_json(self) -> None:
        res = audit_jsonld_text('{"@context": "http://schema.org", "@type": "Organization", "name": "Acme"}', "dir/a.jsonld")
        with tempfile.TemporaryDirectory() as td:
            ig_txt = Path(td) / "ignore.txt"
            ig_txt.write_text("# comment\nSCH003:a.jsonld\n", encoding="utf-8")
            kept, sup = filter_ignores(res.findings, load_ignore_file(ig_txt))
            self.assertEqual(sup, 1)
            self.assertNotIn("SCH003", _rule_ids(kept))

            ig_json = Path(td) / "ignore.json"
            ig_json.write_text(json.dumps({"ignores": ["SCH017"]}), encoding="utf-8")
            kept2, sup2 = filter_ignores(res.findings, load_ignore_file(ig_json))
            self.assertEqual(sup2, 1)
            self.assertNotIn("SCH017", _rule_ids(kept2))

    def test_changed_since_git_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "contact@remmap.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "RemMap Team"], cwd=repo, check=True)
            f1 = repo / "one.html"
            f2 = repo / "two.html"
            f1.write_text('<html><body><script type="application/ld+json">{"@context":"http://schema.org","@type":"Organization","name":"A"}</script></body></html>', encoding="utf-8")
            f2.write_text('<html><body><script type="application/ld+json">{"@context":"http://schema.org","@type":"Organization","name":"B"}</script></body></html>', encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
            # Modify only f2
            f2.write_text('<html><body><script type="application/ld+json">{"@context":"http://schema.org","@type":"Organization","name":"B2"}</script></body></html>', encoding="utf-8")
            changed = git_changed_files("HEAD", cwd=repo)
            self.assertEqual(changed, {f2.resolve()})
            results = audit_path(repo, only_files=changed)
            self.assertEqual(len(results), 1)
            self.assertEqual(Path(results[0].source).resolve(), f2.resolve())

    def test_cli_audit_exit_codes_and_output(self) -> None:
        examples = Path(__file__).resolve().parent.parent / "examples"
        with tempfile.TemporaryDirectory() as td:
            out_sarif = Path(td) / "out.sarif"
            rc_good = cli_main(["audit", str(examples / "good-article.html"), "--fail-on", "warning"])
            self.assertEqual(rc_good, 0)

            rc_bad = cli_main(["audit", str(examples / "bad-product.html"), "--fail-on", "error", "--format", "sarif", "--output", str(out_sarif)])
            self.assertEqual(rc_bad, 1)
            self.assertEqual(json.loads(out_sarif.read_text(encoding="utf-8"))["version"], "2.1.0")

            rc_ssrf = cli_main(["audit", "--url", "http://127.0.0.1/secret"])
            self.assertEqual(rc_ssrf, 2)

            rc_rules = cli_main(["list-rules", "--format", "json"])
            self.assertEqual(rc_rules, 0)


class TestMCPServer(unittest.TestCase):
    def test_mcp_initialize_and_list_tools(self) -> None:
        init = handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertIsNotNone(init)
        self.assertEqual(init["result"]["serverInfo"]["name"], "remmap-schema-audit")

        ping = handle_rpc_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        self.assertEqual(ping["result"], {})

        notif = handle_rpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertIsNone(notif)

        tools = handle_rpc_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        names = {t["name"] for t in tools["result"]["tools"]}
        self.assertEqual(names, {"audit_html", "audit_jsonld", "audit_file", "audit_url", "inspect_entity_graph", "list_rules"})

    def test_mcp_audit_and_inspect_graph_and_ssrf_block(self) -> None:
        call_html = handle_rpc_message({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "audit_html",
                "arguments": {"html": '<script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"Acme"}</script>'},
            },
        })
        self.assertFalse(call_html["result"]["isError"])
        payload = json.loads(call_html["result"]["content"][0]["text"])
        self.assertIn("SCH017", {f["rule_id"] for f in payload["findings"]})

        call_graph = handle_rpc_message({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "inspect_entity_graph",
                "arguments": {
                    "jsonld": json.dumps({
                        "@context": "https://schema.org",
                        "@graph": [
                            {"@type": "Organization", "@id": "#org", "name": "Acme"},
                            {"@type": "Article", "@id": "#art", "headline": "Hi", "publisher": {"@id": "#org"}, "author": {"@id": "#missing"}},
                        ],
                    })
                },
            },
        })
        self.assertFalse(call_graph["result"]["isError"])
        gdata = json.loads(call_graph["result"]["content"][0]["text"])
        self.assertEqual(len(gdata["edges"]), 1)
        self.assertEqual(len(gdata["dangling_references"]), 1)

        call_ssrf = handle_rpc_message({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "audit_url", "arguments": {"url": "http://169.254.169.254/latest/meta-data/"}},
        })
        self.assertTrue(call_ssrf["result"]["isError"])

        call_rules = handle_rpc_message({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "list_rules", "arguments": {}},
        })
        self.assertFalse(call_rules["result"]["isError"])
        self.assertGreaterEqual(len(json.loads(call_rules["result"]["content"][0]["text"])["rules"]), 24)


class TestAdditionalCoverage(unittest.TestCase):
    def test_all_core_types_in_vocabulary(self) -> None:
        from remmap_schema_audit.vocabulary import TYPE_SPECS
        required_types = [
            "Organization", "WebSite", "WebPage", "Article", "NewsArticle",
            "BlogPosting", "Product", "Offer", "AggregateRating", "Review",
            "FAQPage", "Question", "Answer", "HowTo", "SoftwareApplication",
            "Person", "Event", "BreadcrumbList", "LocalBusiness",
            "VideoObject", "Dataset", "TechArticle",
        ]
        for t in required_types:
            self.assertIn(t, TYPE_SPECS, f"missing core type {t}")

    def test_inheritance_properties(self) -> None:
        from remmap_schema_audit.vocabulary import allowed_properties_for
        props = allowed_properties_for("TechArticle")
        self.assertIn("proficiencyLevel", props)
        self.assertIn("headline", props)
        self.assertIn("articleBody", props)
        self.assertIn("sameAs", props)

    def test_graph_example_file_clean(self) -> None:
        ex = Path(__file__).resolve().parent.parent / "examples" / "graph-example.jsonld"
        res = audit_file(ex)
        errs_warns = [f for f in res.findings if f.severity in ("error", "warning")]
        self.assertEqual(errs_warns, [])

    def test_summarize_entity_graph_directly(self) -> None:
        ext = extract_jsonld_text(
            json.dumps({
                "@context": "https://schema.org",
                "@graph": [
                    {"@type": "Organization", "@id": "#o", "name": "O"},
                    {"@type": "WebSite", "@id": "#w", "name": "W", "url": "https://example.org", "publisher": {"@id": "#o"}},
                    {"@type": "Person", "@id": "#orphan", "name": "Lonely"},
                ],
            }),
            "g.jsonld",
        )
        summary = summarize_entity_graph(ext)
        self.assertEqual(summary["entity_count"], 3)
        self.assertEqual(len(summary["edges"]), 1)
        self.assertEqual(len(summary["orphan_top_level_entities"]), 1)




class TestDeepEdgeCases(unittest.TestCase):
    def test_jsonld_context_as_dict_vocab_and_list(self) -> None:
        raw_dict = json.dumps({"@context": {"@vocab": "https://schema.org/"}, "@type": "Organization", "name": "DictOrg", "sameAs": ["https://github.com/dictorg"]})
        self.assertNotIn("SCH002", _rule_ids(audit_jsonld_text(raw_dict).findings))
        self.assertNotIn("SCH003", _rule_ids(audit_jsonld_text(raw_dict).findings))

        raw_list = json.dumps({"@context": ["https://schema.org", {"ex": "https://example.org/"}], "@type": "Organization", "name": "ListOrg", "sameAs": ["https://github.com/listorg"]})
        self.assertNotIn("SCH002", _rule_ids(audit_jsonld_text(raw_list).findings))

    def test_howto_required_and_steps(self) -> None:
        raw = json.dumps({
            "@context": "https://schema.org",
            "@type": "HowTo",
            "name": "Install CLI",
            "step": [{"@type": "HowToStep", "text": "Run pip install remmap-schema-audit."}],
        })
        res = audit_jsonld_text(raw)
        self.assertNotIn("SCH008", _rule_ids(res.findings))

    def test_breadcrumblist_and_listitem_item_fallback(self) -> None:
        raw = json.dumps({
            "@context": "https://schema.org",
            "@type": "BreadcrumbList",
            "itemListElement": [
                {"@type": "ListItem", "position": 1, "name": "Home", "item": "https://example.org/"},
                {"@type": "ListItem", "position": 2, "item": "https://example.org/docs"},
            ],
        })
        res = audit_jsonld_text(raw)
        self.assertNotIn("SCH008", _rule_ids(res.findings))

    def test_localbusiness_videoobject_dataset_validation(self) -> None:
        lb = audit_jsonld_text('{"@context":"https://schema.org","@type":"LocalBusiness","name":"Cafe"}')
        self.assertIn("SCH008", _rule_ids(lb.findings))  # missing address

        vid = audit_jsonld_text('{"@context":"https://schema.org","@type":"VideoObject","name":"Demo","description":"Desc","thumbnailUrl":"https://example.org/t.jpg","uploadDate":"2026-12-26"}')
        self.assertNotIn("SCH008", _rule_ids(vid.findings))

        ds = audit_jsonld_text('{"@context":"https://schema.org","@type":"Dataset","name":"Open Data","description":"Public corpus"}')
        self.assertNotIn("SCH008", _rule_ids(ds.findings))

    def test_newsarticle_requires_date_published(self) -> None:
        res = audit_jsonld_text('{"@context":"https://schema.org","@type":"NewsArticle","headline":"Breaking"}')
        reqs = [f.property_name for f in res.findings if f.rule_id == "SCH008"]
        self.assertIn("datePublished", reqs)

    def test_review_requires_author_and_rating(self) -> None:
        res = audit_jsonld_text('{"@context":"https://schema.org","@type":"Review","reviewBody":"Great tool"}')
        reqs = [f.property_name for f in res.findings if f.rule_id == "SCH008"]
        self.assertEqual(set(reqs), {"author", "reviewRating"})

    def test_sch014_same_id_conflicting_name(self) -> None:
        raw = json.dumps({
            "@context": "https://schema.org",
            "@graph": [
                {"@type": "Organization", "@id": "#org", "name": "Alpha Corp"},
                {"@type": "Organization", "@id": "#org", "name": "Beta Corp"},
            ],
        })
        self.assertIn("SCH014", _rule_ids(audit_jsonld_text(raw).findings))

    def test_sch015_main_entity_of_page_url_not_dangling(self) -> None:
        raw = json.dumps({
            "@context": "https://schema.org",
            "@type": "Article",
            "headline": "Hello",
            "mainEntityOfPage": {"@id": "https://example.org/hello"},
        })
        self.assertNotIn("SCH015", _rule_ids(audit_jsonld_text(raw).findings))

    def test_microdata_visible_text_mismatch(self) -> None:
        html = """<html><body>
        <h1>Actual Product</h1>
        <div itemscope itemtype="https://schema.org/Product">
          <meta itemprop="name" content="Fake Hidden Product">
        </div></body></html>"""
        self.assertIn("SCH019", _rule_ids(audit_html_text(html).findings))

    def test_rdfa_visible_text_and_date_validation(self) -> None:
        html = """<html vocab="https://schema.org/"><body>
        <article typeof="BlogPosting">
          <h1 property="headline">Real Blog Title</h1>
          <time property="datePublished" datetime="not-a-date">Yesterday</time>
        </article></body></html>"""
        ids = _rule_ids(audit_html_text(html).findings)
        self.assertIn("SCH010", ids)
        self.assertNotIn("SCH019", ids)

    def test_cli_baseline_and_formats(self) -> None:
        examples = Path(__file__).resolve().parent.parent / "examples"
        with tempfile.TemporaryDirectory() as td:
            bfile = Path(td) / "base.json"
            hfile = Path(td) / "report.html"
            mfile = Path(td) / "report.md"
            rc1 = cli_main(["audit", str(examples / "bad-product.html"), "--write-baseline", str(bfile), "--fail-on", "none", "--format", "html", "--output", str(hfile)])
            self.assertEqual(rc1, 0)
            self.assertIn("<!DOCTYPE html>", hfile.read_text(encoding="utf-8"))

            rc2 = cli_main(["audit", str(examples / "bad-product.html"), "--baseline", str(bfile), "--fail-on", "info", "--format", "markdown", "--output", str(mfile)])
            self.assertEqual(rc2, 0)
            self.assertIn("No findings.", mfile.read_text(encoding="utf-8"))

    def test_mcp_audit_file_jsonld_and_errors(self) -> None:
        ex = Path(__file__).resolve().parent.parent / "examples" / "good-article.html"
        r_file = handle_rpc_message({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "audit_file", "arguments": {"path": str(ex)}}})
        self.assertFalse(r_file["result"]["isError"])

        r_jld = handle_rpc_message({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "audit_jsonld", "arguments": {"jsonld": '{"@context":"https://schema.org","@type":"Dataset","name":"D","description":"Desc"}'}}})
        self.assertFalse(r_jld["result"]["isError"])

        r_unk = handle_rpc_message({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "nope", "arguments": {}}})
        self.assertTrue(r_unk["result"]["isError"])

        r_meth = handle_rpc_message({"jsonrpc": "2.0", "id": 13, "method": "unknown/method"})
        self.assertIn("error", r_meth)


if __name__ == "__main__":
    unittest.main()
