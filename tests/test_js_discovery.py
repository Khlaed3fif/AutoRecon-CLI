"""
Tests for JS & endpoint discovery (Stage 7).

Every HTTP call is patched: nothing here opens a connection.

Run from the project root:
    python -m unittest discover -s tests
"""

import csv
import gzip
import io
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import requests  # noqa: E402
from rich.console import Console  # noqa: E402

import autorecon  # noqa: E402
from modules import js_discovery as jd  # noqa: E402

SCOPE = ["example.com"]
# Fake key values are assembled at runtime so secret scanners do not flag this file.
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
FIREBASE_KEY = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
TURNSTILE_KEY = "0x4AAAA" + "AAABkMYinukE8nzY"
RECAPTCHA_KEY = "6L" + "c" * 38


class FakeRaw:
    def __init__(self, data=b"", endless=False, delay=0.0):
        self.data, self.endless, self.delay, self.pos = data, endless, delay, 0

    def read(self, amt=None, decode_content=None):
        assert decode_content is False
        if self.delay:
            time.sleep(self.delay)
        if self.endless:
            return b"A" * (amt or 1)
        chunk = self.data[self.pos:self.pos + (amt or len(self.data))]
        self.pos += len(chunk)
        return chunk


class FakeResponse:
    def __init__(self, status=200, body=b"", headers=None, raw=None):
        self.status_code = status
        self.headers = requests.structures.CaseInsensitiveDict(headers or {})
        self.raw = raw or FakeRaw(body)
        self.closed = False

    def close(self):
        self.closed = True


def router(routes):
    """requests.get stand-in: URL -> FakeResponse or exception; unknown URLs fail the test."""
    calls = []

    def fake_get(url, **kwargs):
        calls.append(url)
        assert kwargs.get("stream") is True and kwargs.get("allow_redirects") is False
        assert kwargs.get("timeout"), "every request needs a timeout"
        if url not in routes:
            raise AssertionError(f"unexpected request to {url}")
        value = routes[url]
        if isinstance(value, Exception):
            raise value
        return value() if callable(value) else value

    fake_get.calls = calls
    return fake_get


# --------------------------------------------------------------------------- #
# 1. Script URL extraction
# --------------------------------------------------------------------------- #
class TestScriptExtraction(unittest.TestCase):
    PAGE = "https://example.com/app/index.html"

    def urls(self, html, **kw):
        return jd.extract_script_urls(html, self.PAGE, SCOPE, **kw)

    def test_resolves_relative_absolute_and_protocol_relative(self):
        html = ('<script src="/assets/index-a1b2.js"></script>'
                '<script src="./chunk.js"></script>'
                '<script src="vendor.js?v=3#frag"></script>'
                '<script src="//cdn.example.com/lib.js"></script>'
                '<script src="https://example.com/abs.js"></script>')
        self.assertEqual(self.urls(html)["urls"], [
            "https://example.com/assets/index-a1b2.js",
            "https://example.com/app/chunk.js",
            "https://example.com/app/vendor.js?v=3",
            "https://cdn.example.com/lib.js",
            "https://example.com/abs.js",
        ])

    def test_third_party_and_lookalike_hosts_are_skipped(self):
        html = ('<script src="https://www.googletagmanager.com/gtm.js"></script>'
                '<script src="https://example.com.evil.net/x.js"></script>'
                '<script src="https://notexample.com/x.js"></script>'
                '<script src="/ok.js"></script>')
        found = self.urls(html)
        self.assertEqual(found["urls"], ["https://example.com/ok.js"])
        self.assertEqual(found["external"], 3)

    def test_non_http_sources_and_inline_scripts_are_ignored(self):
        html = ('<script>var a = "/api/inline";</script>'
                '<script src="data:text/javascript,alert(1)"></script>'
                '<script src="javascript:alert(1)"></script>'
                '<script src="ftp://example.com/x.js"></script>'
                '<script src=""></script>')
        found = self.urls(html)
        self.assertEqual(found["urls"], [])
        self.assertEqual(found["ignored"], 3)

    def test_modulepreload_and_base_href(self):
        html = ('<base href="https://example.com/static/">'
                '<link rel="modulepreload" href="m.js">'
                '<link rel="preload" as="script" href="p.js">'
                '<link rel="stylesheet" href="s.css">'
                '<script type="module" src="main.js"></script>')
        self.assertEqual(self.urls(html)["urls"], [
            "https://example.com/static/m.js",
            "https://example.com/static/p.js",
            "https://example.com/static/main.js",
        ])

    def test_off_site_base_href_is_not_trusted(self):
        html = '<base href="https://attacker.test/"><script src="x.js"></script>'
        self.assertEqual(self.urls(html)["urls"], ["https://example.com/app/x.js"])

    def test_duplicates_removed_and_file_limit_enforced(self):
        html = "".join(f'<script src="/s{i}.js"></script><script src="/s{i}.js"></script>'
                       for i in range(40))
        found = self.urls(html)
        self.assertEqual(len(found["urls"]), jd.MAX_JS_FILES)
        self.assertEqual(len(set(found["urls"])), jd.MAX_JS_FILES)
        self.assertTrue(found["capped"])

    def test_malformed_html_does_not_raise(self):
        found = self.urls('<script src="/a.js"><<<</script <script src="/b.js" \x00 <div')
        self.assertIn("https://example.com/a.js", found["urls"])


# --------------------------------------------------------------------------- #
# 2. Endpoint regexes and noise filtering
# --------------------------------------------------------------------------- #
class TestEndpointExtraction(unittest.TestCase):
    def values(self, js, kind=None):
        return [e["value"] for e in jd.extract_endpoints(js, SCOPE, "f.js")
                if kind is None or e["kind"] == kind]

    def test_http_and_websocket_urls(self):
        js = ('fetch("https://api.example.com/v2/users?id=1");'
              "const ws = new WebSocket('wss://rt.example.com/socket');"
              "connect(`ws://legacy.partner.io:8080/feed`);")
        eps = {e["value"]: e for e in jd.extract_endpoints(js, SCOPE, "f.js")}
        self.assertEqual(eps["https://api.example.com/v2/users?id=1"]["scope"], "same-site")
        self.assertEqual(eps["wss://rt.example.com/socket"]["kind"], "websocket")
        self.assertEqual(eps["ws://legacy.partner.io:8080/feed"]["scope"], "third-party")

    def test_noise_domains_are_filtered(self):
        js = ('"http://www.w3.org/2000/svg" "https://svelte.dev/e/foo" "https://schema.org/Thing" '
              '"https://fonts.googleapis.com/css2?family=Inter" "https://fonts.gstatic.com/s/x.woff2" '
              '"https://reactjs.org/docs/error-decoder.html" "https://api.stripe.com/v1/charges"')
        self.assertEqual(self.values(js, "http"), ["https://api.stripe.com/v1/charges"])

    def test_relative_api_routes(self):
        js = ('get("/api/v1/users/{id}"); post(\'/graphql\'); x(`/v2/orders?page=1`);'
              ' a("/auth/login"); b("/assets/logo.png"); c("/apiary"); d("/v1")')
        self.assertEqual(self.values(js, "route"),
                         ["/api/v1/users/{id}", "/graphql", "/v2/orders?page=1", "/auth/login", "/v1"])

    def test_noise_domain_that_is_the_target_is_kept(self):
        eps = jd.extract_endpoints('"https://api.w3.org/x" "https://www.w3.org/TR/"', ["w3.org"])
        self.assertEqual(len(eps), 2)

    def test_junk_hosts_and_trailing_punctuation(self):
        js = 'a="http://a"; b="https://x"; c="https://api.example.com/path)."; d="https://1.2"'
        self.assertEqual(self.values(js, "http"), ["https://api.example.com/path"])

    def test_results_are_deduplicated_and_capped(self):
        js = '"https://api.example.com/a" ' * 50
        self.assertEqual(self.values(js), ["https://api.example.com/a"])
        many = " ".join(f'"/api/r{i}"' for i in range(jd.MAX_ENDPOINTS + 50))
        self.assertEqual(len(self.values(many)), jd.MAX_ENDPOINTS)

    def test_hostile_input_is_fast(self):
        # Long runs that would make a nested-quantifier pattern backtrack.
        js = "https://" + "a." * 50000 + "\"/api/" + "a" * 100000 + " " + "/" * 100000
        start = time.monotonic()
        jd.extract_endpoints(js, SCOPE)
        jd.extract_keys(js)
        self.assertLess(time.monotonic() - start, 5.0)


# --------------------------------------------------------------------------- #
# 3. Keys
# --------------------------------------------------------------------------- #
class TestKeyExtraction(unittest.TestCase):
    def test_known_key_types_are_detected_and_masked(self):
        js = (f'aws="{AWS_KEY}";firebase={{apiKey:"{FIREBASE_KEY}"}};'
              f'turnstile.render("#c",{{sitekey:"{TURNSTILE_KEY}"}});grecaptcha("{RECAPTCHA_KEY}")')
        keys = {k["type"]: k for k in jd.extract_keys(js, "app.js")}
        self.assertEqual(keys["AWS access key ID"]["severity"], "Medium")
        self.assertEqual(keys["Google / Firebase API key"]["severity"], "Low")
        self.assertEqual(keys["Cloudflare Turnstile sitekey"]["severity"], "Info")
        self.assertEqual(keys["reCAPTCHA sitekey"]["severity"], "Info")
        self.assertEqual(keys["AWS access key ID"]["value"], "AKIA****MPLE")
        for raw in (AWS_KEY, FIREBASE_KEY, TURNSTILE_KEY, RECAPTCHA_KEY):
            self.assertNotIn(raw, repr(keys), "raw key value must never be stored")

    def test_keys_inside_longer_tokens_are_ignored(self):
        js = f'x="X{AWS_KEY}"; y="{AWS_KEY}Z"; z="{FIREBASE_KEY}abc"'
        self.assertEqual(jd.extract_keys(js), [])

    def test_mask_key(self):
        self.assertEqual(jd.mask_key("short"), "****")
        self.assertEqual(jd.mask_key(TURNSTILE_KEY), "0x4A****" + TURNSTILE_KEY[-4:])


# --------------------------------------------------------------------------- #
# 4. Fetching: size cap, timeouts, redirects
# --------------------------------------------------------------------------- #
class TestFetching(unittest.TestCase):
    def fetch(self, routes, url="https://example.com/a.js", limit=jd.MAX_JS_BYTES, **kw):
        with mock.patch.object(jd.requests, "get", side_effect=router(routes)):
            return jd.fetch_text(url, SCOPE, limit, **kw)

    def test_body_over_3mb_is_cut_at_the_limit(self):
        big = b"a" * (jd.MAX_JS_BYTES + 4096)
        result = self.fetch({"https://example.com/a.js": FakeResponse(body=big)})
        self.assertEqual(result["size"], jd.MAX_JS_BYTES)
        self.assertTrue(result["truncated"])
        self.assertIsNone(result["error"])

    def test_endless_body_stops_at_the_limit(self):
        resp = FakeResponse(raw=FakeRaw(endless=True))
        result = self.fetch({"https://example.com/a.js": resp}, limit=100_000)
        self.assertEqual(result["size"], 100_000)
        self.assertTrue(result["truncated"])
        self.assertTrue(resp.closed)

    def test_gzip_bomb_is_bounded(self):
        bomb = gzip.compress(b"\0" * (20 * 1024 * 1024))
        resp = FakeResponse(body=bomb, headers={"Content-Encoding": "gzip"})
        result = self.fetch({"https://example.com/a.js": resp})
        self.assertLessEqual(result["size"], jd.MAX_JS_BYTES)
        self.assertTrue(result["truncated"])

    def test_large_declared_length_marks_truncated(self):
        resp = FakeResponse(body=b"x" * 10, headers={"Content-Length": str(jd.MAX_JS_BYTES * 10)})
        self.assertTrue(self.fetch({"https://example.com/a.js": resp})["truncated"])

    def test_slow_body_hits_the_read_deadline(self):
        resp = FakeResponse(raw=FakeRaw(endless=True, delay=0.05))
        start = time.monotonic()
        result = self.fetch({"https://example.com/a.js": resp}, deadline=0.3)
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertTrue(result["truncated"])

    def test_timeout_and_connection_errors_are_reported_not_raised(self):
        result = self.fetch({"https://example.com/a.js": requests.exceptions.ReadTimeout()},
                            timeout=3)
        self.assertEqual(result["error"], "timed out after 3s")
        result = self.fetch({"https://example.com/a.js": requests.exceptions.ConnectionError()})
        self.assertIn("connection error", result["error"])

    def test_redirect_in_scope_is_followed(self):
        result = self.fetch({
            "https://example.com/a.js": FakeResponse(301, headers={"Location": "/b.js"}),
            "https://example.com/b.js": FakeResponse(body=b"ok"),
        })
        self.assertEqual(result["final_url"], "https://example.com/b.js")
        self.assertEqual(result["text"], "ok")

    def test_redirect_out_of_scope_is_not_followed(self):
        fake = router({"https://example.com/a.js":
                       FakeResponse(302, headers={"Location": "https://evil.test/x.js"})})
        with mock.patch.object(jd.requests, "get", side_effect=fake):
            result = jd.fetch_text("https://example.com/a.js", SCOPE, 1000)
        self.assertIn("leaves the target scope", result["error"])
        self.assertEqual(fake.calls, ["https://example.com/a.js"])

    def test_redirect_loop_is_bounded(self):
        loop = FakeResponse(302, headers={"Location": "/a.js"})
        result = self.fetch({"https://example.com/a.js": loop})
        self.assertIn("redirects", result["error"])


# --------------------------------------------------------------------------- #
# 5. Whole stage
# --------------------------------------------------------------------------- #
class TestDiscoverJs(unittest.TestCase):
    HTML = (b'<html><script src="/main.js"></script><script src="/gone.js"></script>'
            b'<script src="/slow.js"></script>'
            b'<script src="https://cdn.thirdparty.net/lib.js"></script></html>')
    MAIN = (f'fetch("/api/v1/me");new WebSocket("wss://ws.example.com/live");'
            f'k="{AWS_KEY}";u="https://www.w3.org/1999/xhtml"').encode()

    def run_stage(self, routes, **kw):
        fake = router(routes)
        with mock.patch.object(jd.requests, "get", side_effect=fake):
            return jd.discover_js("example.com", "https://example.com", **kw), fake

    def test_end_to_end_with_one_failing_file(self):
        result, fake = self.run_stage({
            "https://example.com/": FakeResponse(body=self.HTML),
            "https://example.com/main.js": FakeResponse(body=self.MAIN),
            "https://example.com/gone.js": FakeResponse(404, body=b'"/api/should-not-count"'),
            "https://example.com/slow.js": requests.exceptions.ReadTimeout(),
        })
        self.assertIsNone(result["error"])
        self.assertEqual(result["external_scripts"], 1)
        self.assertNotIn("https://cdn.thirdparty.net/lib.js", fake.calls)
        values = {e["value"]: e for e in result["endpoints"]}
        self.assertEqual(set(values), {"/api/v1/me", "wss://ws.example.com/live"})
        self.assertEqual(values["/api/v1/me"]["file"], "https://example.com/main.js")
        self.assertEqual([k["value"] for k in result["keys"]], ["AKIA****MPLE"])
        scripts = {s["url"]: s for s in result["scripts"]}
        self.assertEqual(scripts["https://example.com/main.js"]["endpoints"], 2)
        self.assertEqual(scripts["https://example.com/gone.js"]["status_code"], 404)
        self.assertIn("timed out", scripts["https://example.com/slow.js"]["error"])

    def test_main_page_failure_is_reported(self):
        result, _ = self.run_stage({"https://example.com/": requests.exceptions.ConnectTimeout()})
        self.assertIn("main page", result["error"])
        self.assertEqual(result["scripts"], [])

    def test_file_limit_applies_to_downloads(self):
        html = "".join(f'<script src="/s{i}.js"></script>' for i in range(30)).encode()
        routes = {"https://example.com/": FakeResponse(body=html)}
        for i in range(30):
            routes[f"https://example.com/s{i}.js"] = lambda: FakeResponse(body=b"")
        result, fake = self.run_stage(routes, max_files=5)
        self.assertEqual(len(fake.calls), 1 + 5)
        self.assertTrue(result["capped"])

    def test_stage_time_budget_stops_downloads(self):
        html = b'<script src="/a.js"></script><script src="/b.js"></script>'
        routes = {"https://example.com/": FakeResponse(body=html),
                  "https://example.com/a.js": FakeResponse(body=b""),
                  "https://example.com/b.js": FakeResponse(body=b"")}
        with mock.patch.object(jd, "STAGE_DEADLINE", -1):
            result, fake = self.run_stage(routes)
        self.assertTrue(result["time_budget_hit"])
        self.assertEqual(fake.calls, ["https://example.com/"])


# --------------------------------------------------------------------------- #
# 6. CLI / report integration
# --------------------------------------------------------------------------- #
XSS = "<img src=x onerror=alert(1)>"


def js_report():
    return {
        "tool": "AutoRecon-CLI", "version": "test", "target": "example.com",
        "scan_started": "2026-01-01T00:00:00+00:00", "duration_seconds": 1.0,
        "js_discovery": {
            "page_url": "https://example.com/", "error": None, "external_scripts": 2,
            "capped": False, "time_budget_hit": False,
            "limits": {"max_files": 15, "max_bytes": jd.MAX_JS_BYTES},
            "scripts": [{"url": "https://example.com/main.js", "status_code": 200, "size": 1234,
                         "truncated": False, "error": None, "endpoints": 2, "keys": 1}],
            "endpoints": [{"value": "/api/" + XSS, "kind": "route", "scope": "relative",
                           "file": "https://example.com/main.js"},
                          {"value": "=HYPERLINK(\"http://evil.test\")", "kind": "http",
                           "scope": "third-party", "file": "https://example.com/main.js"}],
            "keys": [{"type": "AWS access key ID", "value": "AKIA****MPLE", "severity": "Medium",
                      "note": "note", "file": "https://example.com/main.js"}],
        },
    }


class TestReportIntegration(unittest.TestCase):
    def test_keys_are_rated_and_endpoints_are_not(self):
        findings = [f for f in autorecon.collect_findings(js_report()) if f["stage"] == "JS"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "Medium")

    def test_old_reports_without_js_key_still_work(self):
        report = js_report()
        del report["js_discovery"]
        autorecon.collect_findings(report)
        self.assertIn("7. JS &amp; Endpoint Discovery", autorecon.build_html_report(report))

    def test_html_section_is_escaped(self):
        page = autorecon.build_html_report(js_report())
        self.assertIn("7. JS &amp; Endpoint Discovery", page)
        self.assertNotIn(XSS, page)
        self.assertIn(autorecon._e(XSS), page)
        self.assertIn("AKIA****MPLE", page)

    def test_skipped_and_failed_stage_render(self):
        report = js_report()
        report["js_discovery"] = jd.empty_result(skipped=True)
        self.assertIn("Skipped.", autorecon.build_html_report(report))
        report["js_discovery"] = jd.empty_result("main page: boom <b>")
        self.assertIn("main page: boom &lt;b&gt;", autorecon.build_html_report(report))

    def test_csv_rows_and_formula_neutralised(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "r.csv")
            autorecon.export_csv(js_report(), path)
            with open(path, encoding="utf-8-sig", newline="") as fh:
                rows = list(csv.DictReader(fh))
        cats = [r["category"] for r in rows]
        self.assertEqual(cats.count("js_file"), 1)
        self.assertEqual(cats.count("endpoint"), 2)
        self.assertEqual(cats.count("js_key"), 1)
        self.assertIn("'=HYPERLINK(\"http://evil.test\")", [r["item"] for r in rows])

    def test_terminal_output_escapes_markup(self):
        buf = io.StringIO()
        report = js_report()["js_discovery"]
        report["endpoints"][0]["value"] = "/api/[red]x[/bogus]"
        with mock.patch.object(autorecon, "console", Console(file=buf, width=200)), \
                mock.patch.object(autorecon, "discover_js", return_value=report):
            autorecon.run_js_discovery("example.com", {"status_code": 200,
                                                       "url": "https://example.com"})
        out = buf.getvalue()
        self.assertIn("/api/[red]x[/bogus]", out)
        self.assertIn("AKIA****MPLE", out)

    def test_stage_skips_without_header_response(self):
        with mock.patch.object(autorecon, "console", Console(file=io.StringIO())), \
                mock.patch.object(autorecon, "discover_js") as called:
            result = autorecon.run_js_discovery("example.com", {"status_code": None})
        called.assert_not_called()
        self.assertIn("header audit failed", result["error"])

    def test_no_js_flag(self):
        args = autorecon.build_parser().parse_args(["-d", "example.com", "--no-js"])
        self.assertTrue(args.no_js)


if __name__ == "__main__":
    unittest.main()
