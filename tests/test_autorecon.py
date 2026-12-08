"""
Unit tests for AutoRecon-CLI.

Every network-facing function is replaced with unittest.mock, so the suite
makes zero live network calls and runs in a couple of seconds.

Run from the project root:
    python -m unittest discover -s tests
"""

import argparse
import csv
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import requests  # noqa: E402

import autorecon  # noqa: E402
from modules import headers_audit, path_scanner, port_scanner, subdomains  # noqa: E402


# --------------------------------------------------------------------------- #
# Subdomain normalization, deduplication and wildcard filtering
# --------------------------------------------------------------------------- #
class TestSubdomainNormalization(unittest.TestCase):
    D = "example.com"

    def test_lowercases_and_strips_trailing_dot(self):
        self.assertEqual(subdomains.normalize_hostname(" API.Example.COM. ", self.D), "api.example.com")

    def test_strips_wildcard_prefix(self):
        self.assertEqual(subdomains.normalize_hostname("*.dev.example.com", self.D), "dev.example.com")
        self.assertEqual(subdomains.normalize_hostname("*.*.example.com", self.D), "example.com")

    def test_rejects_out_of_scope_lookalike(self):
        self.assertIsNone(subdomains.normalize_hostname("evilexample.com", self.D))
        self.assertIsNone(subdomains.normalize_hostname("example.com.attacker.net", self.D))

    def test_rejects_junk_entries(self):
        for junk in ("admin@example.com", "a b.example.com", "", None, "foo*.example.com",
                     "-bad.example.com"):
            self.assertIsNone(subdomains.normalize_hostname(junk, self.D), junk)

    def test_keeps_apex_domain(self):
        self.assertEqual(subdomains.normalize_hostname("example.com", self.D), "example.com")


class TestPassiveSourceAggregation(unittest.TestCase):
    def test_deduplicates_and_tracks_sources(self):
        fake_sources = {
            "A": lambda d, t: ["www.example.com", "WWW.example.com.", "*.api.example.com"],
            "B": lambda d, t: ["api.example.com", "mail.example.com", "other.org"],
        }
        with mock.patch.dict(subdomains.SOURCES, fake_sources, clear=True):
            found, status = subdomains.query_passive_sources("example.com")

        self.assertEqual(set(found), {"www.example.com", "api.example.com", "mail.example.com"})
        self.assertEqual(found["api.example.com"], {"A", "B"})
        self.assertEqual(found["www.example.com"], {"A"})
        self.assertEqual(status["A"], {"status": "ok", "count": 2, "error": None})
        self.assertEqual(status["B"]["count"], 2)

    def test_failing_source_does_not_stop_the_others(self):
        def broken(domain, timeout):
            raise requests.exceptions.ConnectionError("boom")

        def http_502(domain, timeout):
            raise RuntimeError("HTTP 502")

        fake_sources = {"ok": lambda d, t: ["dev.example.com"], "down": broken, "busy": http_502}
        with mock.patch.dict(subdomains.SOURCES, fake_sources, clear=True):
            found, status = subdomains.query_passive_sources("example.com")

        self.assertEqual(set(found), {"dev.example.com"})
        self.assertEqual(status["ok"]["status"], "ok")
        self.assertEqual(status["down"]["status"], "error")
        self.assertIn("ConnectionError", status["down"]["error"])
        self.assertEqual(status["busy"]["error"], "HTTP 502")


class TestEnumerateSubdomains(unittest.TestCase):
    WILDCARD_IP = "10.0.0.99"

    def _resolve(self, host, resolver):
        table = {
            "www.example.com": {"ips": ["10.0.0.1"], "cname": None},
            "dev.example.com": {"ips": [self.WILDCARD_IP], "cname": None},      # passive, on wildcard
            "vpn.example.com": {"ips": ["10.0.0.7"], "cname": None},            # real brute hit
            "shop.example.com": {"ips": [], "cname": "gone.herokuapp.com"},     # dangling CNAME
        }
        return table.get(host, {"ips": [self.WILDCARD_IP], "cname": None})      # wildcard answer

    def test_wildcard_filtering_and_source_merge(self):
        passive = ({"www.example.com": {"crt.sh"}, "dev.example.com": {"HackerTarget"},
                    "shop.example.com": {"CertSpotter"}},
                   {"crt.sh": {"status": "ok", "count": 1, "error": None}})
        with mock.patch.object(subdomains, "query_passive_sources", return_value=passive), \
             mock.patch.object(subdomains, "_make_resolver", return_value=None), \
             mock.patch.object(subdomains, "detect_wildcard",
                               return_value={"detected": True, "ips": [self.WILDCARD_IP], "probe": "x"}), \
             mock.patch.object(subdomains, "load_wordlist", return_value=["www", "vpn", "nothere", "dev"]), \
             mock.patch.object(subdomains, "resolve_host", side_effect=self._resolve), \
             mock.patch.object(subdomains, "probe_http",
                               return_value={"url": "https://x/", "http_status": 200,
                                             "title": "Home", "server": "nginx"}):
            result = subdomains.enumerate_subdomains("example.com")

        by_name = {r["subdomain"]: r for r in result["subdomains"]}
        # 'nothere' resolved only to the wildcard IP with no passive source -> dropped.
        self.assertNotIn("nothere.example.com", by_name)
        self.assertEqual(result["bruteforce"]["wildcard_filtered"], 1)
        # Real brute-force hit is kept and tagged.
        self.assertEqual(by_name["vpn.example.com"]["sources"], ["bruteforce"])
        # Passive + brute-force sources are merged, bruteforce listed last.
        self.assertEqual(by_name["www.example.com"]["sources"], ["crt.sh", "bruteforce"])
        # Passive name on the wildcard IP is kept but flagged.
        self.assertTrue(by_name["dev.example.com"]["wildcard_match"])
        self.assertNotIn("bruteforce", by_name["dev.example.com"]["sources"])
        # Dangling CNAME detected, not probed.
        self.assertTrue(by_name["shop.example.com"]["dangling_cname"])
        self.assertIsNone(by_name["shop.example.com"]["http_status"])
        # Live hosts first, HTTP fields merged in.
        self.assertFalse(result["subdomains"][-1]["resolves"])
        self.assertEqual(by_name["www.example.com"]["title"], "Home")
        self.assertEqual(result["total_resolved"], 3)

    def test_no_bruteforce_skips_wordlist(self):
        passive = ({"www.example.com": {"crt.sh"}}, {})
        with mock.patch.object(subdomains, "query_passive_sources", return_value=passive), \
             mock.patch.object(subdomains, "_make_resolver", return_value=None), \
             mock.patch.object(subdomains, "detect_wildcard") as wildcard, \
             mock.patch.object(subdomains, "resolve_host", side_effect=self._resolve), \
             mock.patch.object(subdomains, "probe_http", return_value={}):
            result = subdomains.enumerate_subdomains("example.com", bruteforce=False)
        wildcard.assert_not_called()
        self.assertEqual([r["subdomain"] for r in result["subdomains"]], ["www.example.com"])

    def test_load_wordlist_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as fh:
            fh.write("# comment\nWWW\nwww\napi  # inline\n\nbad word\n")
        try:
            self.assertEqual(subdomains.load_wordlist(fh.name), ["www", "api"])
        finally:
            os.remove(fh.name)


# --------------------------------------------------------------------------- #
# HTTP security headers
# --------------------------------------------------------------------------- #
def _fake_response(url, headers, ssl_error=None):
    return {"requested_url": url, "final_url": url + "/", "status_code": 200,
            "headers": headers, "ssl_error": ssl_error}


class TestHeadersAudit(unittest.TestCase):
    def test_scoring_and_case_insensitive_matching(self):
        headers = {"strict-transport-security": "max-age=31536000",
                   "X-FRAME-OPTIONS": "DENY", "Server": "nginx"}
        with mock.patch.object(headers_audit, "_fetch",
                               side_effect=lambda url, t: _fake_response(url, headers)):
            result = headers_audit.audit_headers("example.com")

        self.assertEqual(result["score"], "2/6")
        self.assertEqual(result["url"], "https://example.com")
        present = {p["header"] for p in result["present"]}
        self.assertEqual(present, {"Strict-Transport-Security", "X-Frame-Options"})
        missing = {m["header"]: m["severity"] for m in result["missing"]}
        self.assertEqual(missing["Content-Security-Policy"], "High")
        self.assertEqual(missing["X-Content-Type-Options"], "Medium")
        self.assertEqual(missing["Referrer-Policy"], "Low")
        self.assertIsNone(result["error"])

    def test_all_headers_present_scores_full(self):
        headers = {h: "x" for h in headers_audit.SECURITY_HEADERS}
        with mock.patch.object(headers_audit, "_fetch",
                               side_effect=lambda url, t: _fake_response(url, headers)):
            result = headers_audit.audit_headers("example.com")
        self.assertEqual(result["score"], "6/6")
        self.assertEqual(result["missing"], [])

    def test_falls_back_to_http_and_records_https_error(self):
        def fetch(url, timeout):
            if url.startswith("https"):
                raise requests.exceptions.ConnectionError()
            return _fake_response(url, {})

        with mock.patch.object(headers_audit, "_fetch", side_effect=fetch):
            result = headers_audit.audit_headers("example.com")
        self.assertEqual(result["url"], "http://example.com")
        self.assertIn("https: connection error", result["error"])
        self.assertEqual(result["score"], "0/6")

    def test_unreachable_target(self):
        with mock.patch.object(headers_audit, "_fetch",
                               side_effect=requests.exceptions.Timeout()):
            result = headers_audit.audit_headers("example.com", timeout=1)
        self.assertIsNone(result["status_code"])
        self.assertIn("timed out", result["error"])


# --------------------------------------------------------------------------- #
# Soft-404 detection and path classification
# --------------------------------------------------------------------------- #
def _resp(status, body=b"", content_type="text/html", location=None, size=None):
    return {"status": status, "reason": "", "body": body,
            "size": len(body) if size is None else size, "size_capped": False,
            "content_type": content_type, "location": location}


class TestSoft404Detection(unittest.TestCase):
    BASELINE = [{"path": "/rand", "status_code": 200, "size": 2000},
                {"path": "/rand.php", "status_code": 404, "size": 300}]

    def test_within_tolerance_is_soft404(self):
        self.assertTrue(path_scanner._is_soft404(_resp(200, size=2000), self.BASELINE))
        self.assertTrue(path_scanner._is_soft404(_resp(200, size=2100), self.BASELINE))  # +5%
        self.assertTrue(path_scanner._is_soft404(_resp(404, size=290), self.BASELINE))

    def test_outside_tolerance_or_other_status_is_real(self):
        self.assertFalse(path_scanner._is_soft404(_resp(200, size=2101), self.BASELINE))
        self.assertFalse(path_scanner._is_soft404(_resp(200, size=40), self.BASELINE))
        self.assertFalse(path_scanner._is_soft404(_resp(403, size=2000), self.BASELINE))

    def test_zero_size_baseline_only_matches_zero(self):
        baseline = [{"path": "/r", "status_code": 302, "size": 0}]
        self.assertTrue(path_scanner._is_soft404(_resp(302, size=0), baseline))
        self.assertFalse(path_scanner._is_soft404(_resp(302, size=10), baseline))

    def test_empty_baseline_never_filters(self):
        self.assertFalse(path_scanner._is_soft404(_resp(200, size=2000), []))


class TestPathScan(unittest.TestCase):
    CATCH_ALL = b"<html><title>Welcome</title>" + b"y" * 2000 + b"</html>"

    def _fake_get(self, url, timeout):
        path = url.split("http://t.test", 1)[1]
        pages = {
            "/.env": _resp(200, b"DB_PASSWORD=hunter2\nAPP_KEY=abc\n", "text/plain"),
            "/admin": _resp(301, location="/admin/"),
            "/server-status": _resp(403, b"<h1>Forbidden</h1>"),
            "/backup.zip": _resp(200, b"<html>not a zip</html>"),
            "/robots.txt": _resp(200, b"User-agent: *\nDisallow: /x\n", "text/plain"),
        }
        if path in pages:
            return pages[path]
        # Everything else: a catch-all 200 page whose size varies slightly with the path.
        return _resp(200, self.CATCH_ALL + path.encode()[:20])

    def test_scan_filters_soft404_and_classifies(self):
        with mock.patch.object(path_scanner, "_get", side_effect=self._fake_get):
            result = path_scanner.scan_paths("t.test", base_url="http://t.test")

        found = {r["path"]: r for r in result["results"]}
        self.assertEqual(set(found), {"/.env", "/admin", "/server-status", "/backup.zip", "/robots.txt"})
        self.assertEqual(result["soft404_filtered"], result["total_paths"] - 5)
        self.assertEqual(len(result["baseline"]), 2)

        env = found["/.env"]
        self.assertEqual((env["severity"], env["status_text"]), ("High", "200 OK"))
        self.assertEqual(env["response_detail"], "DB_PASSWORD=***")      # secret redacted
        self.assertEqual(found["/admin"]["response_detail"], "Redirect -> /admin/")
        self.assertEqual(found["/admin"]["status_text"], "301 Moved Permanently")
        self.assertEqual(found["/server-status"]["response_detail"], "Access Restricted")
        self.assertEqual(found["/server-status"]["severity"], "Low")
        # 200 whose content fails the ZIP signature is downgraded.
        self.assertEqual(found["/backup.zip"]["severity"], "Info")
        # Results are sorted most severe first; findings exclude Info.
        self.assertEqual(result["results"][0]["path"], "/.env")
        self.assertNotIn("/backup.zip", {f["path"] for f in result["findings"]})

    def test_status_code_filter(self):
        with mock.patch.object(path_scanner, "_get", side_effect=self._fake_get):
            result = path_scanner.scan_paths("t.test", base_url="http://t.test", status_codes=[403])
        self.assertEqual([r["path"] for r in result["results"]], ["/server-status"])

    def test_request_errors_are_counted_not_raised(self):
        with mock.patch.object(path_scanner, "_get",
                               side_effect=requests.exceptions.ConnectionError()):
            result = path_scanner.scan_paths("t.test", base_url="http://t.test")
        self.assertEqual(result["errors"], result["total_paths"])
        self.assertEqual(result["results"], [])

    def test_helpers(self):
        self.assertEqual(path_scanner.human_size(420), "420 B")
        self.assertEqual(path_scanner.human_size(1843), "1.8 KB")
        self.assertEqual(path_scanner.status_text(302), "302 Found")
        self.assertGreaterEqual(len(path_scanner.DEFAULT_PATHS), 150)


# --------------------------------------------------------------------------- #
# Port scanner parsing helpers (pure functions)
# --------------------------------------------------------------------------- #
class TestPortScannerHelpers(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(port_scanner.parse_ports("80, 22,25-23,80"), [22, 23, 24, 25, 80])
        with self.assertRaises(ValueError):
            port_scanner.parse_ports("0,70000")

    def test_http_banner_combines_server_and_powered_by(self):
        raw = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nX-Powered-By: PHP/8.2\r\n\r\n"
        self.assertEqual(port_scanner._parse_http(raw), "nginx/1.24.0 (PHP/8.2)")

    def test_mysql_binary_banner(self):
        raw = b"\x4a\x00\x00\x00\x0a8.0.36-0ubuntu0.22.04.1\x00\x08\x00abc"
        self.assertEqual(port_scanner._clean_banner(raw, 3306), "MySQL 8.0.36-0ubuntu0.22.04.1")

    def test_binary_noise_is_not_reported_as_banner(self):
        raw = bytes([0x01, 0x02, 0x00, 0x6c, 0x79, 0x39, 0x3d, 0x54, 0xff]) * 3
        self.assertTrue(port_scanner._clean_banner(raw, 9929).startswith("binary response"))


# --------------------------------------------------------------------------- #
# CLI argument validators
# --------------------------------------------------------------------------- #
class TestCliValidators(unittest.TestCase):
    def test_normalize_domain(self):
        self.assertEqual(autorecon.normalize_domain("HTTPS://user:pw@Example.com:8443/a?b#c"),
                         "example.com")
        with self.assertRaises(argparse.ArgumentTypeError):
            autorecon.normalize_domain("bad..domain")

    def test_status_code_list(self):
        self.assertEqual(autorecon.status_code_list("403,200,200"), [200, 403])
        for bad in ("200,abc", "99", "600"):
            with self.assertRaises(argparse.ArgumentTypeError):
                autorecon.status_code_list(bad)

    def test_parser_defaults(self):
        args = autorecon.build_parser().parse_args(["-d", "scanme.nmap.org"])
        self.assertEqual(args.threads, 20)
        self.assertEqual(args.status_codes, path_scanner.DEFAULT_STATUS_CODES)
        self.assertFalse(args.no_bruteforce)


# --------------------------------------------------------------------------- #
# Report generation (JSON / CSV / HTML)
# --------------------------------------------------------------------------- #
def sample_report():
    xss = "<script>alert(1)</script>"
    return {
        "tool": "AutoRecon-CLI", "version": "test", "target": "example.com",
        "scan_started": "2026-01-01T00:00:00+00:00", "duration_seconds": 1.5,
        "subdomains": {
            "sources": {"crt.sh": {"status": "ok", "count": 2, "error": None}},
            "wildcard": {"detected": False, "ips": [], "probe": None},
            "bruteforce": {"enabled": True, "wordlist": "built-in", "words": 112, "found": 0,
                           "wildcard_filtered": 0},
            "error": None, "total_found": 2, "total_resolved": 1,
            "subdomains": [
                {"subdomain": "www.example.com", "ip": "10.0.0.1", "ips": ["10.0.0.1"],
                 "cname": "cdn.example.net", "resolves": True, "dangling_cname": False,
                 "wildcard_match": False, "sources": ["crt.sh"], "http_status": 200,
                 "url": "https://www.example.com/", "title": xss, "server": "nginx"},
                {"subdomain": "old.example.com", "ip": None, "ips": [], "cname": "gone.herokuapp.com",
                 "resolves": False, "dangling_cname": True, "wildcard_match": False,
                 "sources": ["crt.sh"], "http_status": None, "url": None, "title": "", "server": ""},
            ],
        },
        "port_scan": {
            "host": "example.com", "ip": "10.0.0.1", "error": None, "scanned": 2,
            "counts": {"open": 1, "closed": 1, "filtered": 0, "error": 0},
            "open_ports": [{"port": 6379, "state": "open", "service": "redis", "banner": "+PONG",
                            "banner_method": "redis"}],
            "results": [{"port": 6379, "state": "open", "service": "redis", "banner": "+PONG",
                         "banner_method": "redis"},
                        {"port": 21, "state": "closed", "service": "ftp", "banner": "",
                         "banner_method": ""}],
        },
        "headers_audit": {
            "url": "https://example.com", "final_url": "https://example.com/", "status_code": 200,
            "ssl_error": None, "error": None, "score": "1/6", "all_headers": {},
            "present": [{"header": "X-Frame-Options", "value": "DENY", "severity": "Medium"}],
            "missing": [{"header": h, "severity": m["severity"], "description": m["description"]}
                        for h, m in headers_audit.SECURITY_HEADERS.items() if h != "X-Frame-Options"],
        },
        "ssl_dns": {
            "ssl": {"port": 443, "status": "Expired", "severity": "High", "issuer": "CN=Test CA",
                    "subject": "CN=example.com", "not_before": "", "expires": "2020-01-01 00:00 UTC",
                    "days_remaining": -100, "tls_version": "TLSv1.2",
                    "verify_error": "certificate has expired", "error": None, "note": "Expired."},
            "dns": {"spf": {"record": "v=spf1 ~all", "status": "Soft fail", "severity": "Low", "note": "~all"},
                    "dmarc": {"record": None, "policy": None, "source": "_dmarc.example.com",
                              "status": "Missing", "severity": "Medium", "note": "No DMARC"},
                    "error": None},
            "findings": [{"check": "SSL/TLS certificate (443)", "status": "Expired", "severity": "High",
                          "detail": "Expired."},
                         {"check": "SPF record", "status": "Soft fail", "severity": "Low", "detail": "~all"},
                         {"check": "DMARC policy", "status": "Missing", "severity": "Medium",
                          "detail": "No DMARC"}],
        },
        "path_scan": {
            "base_url": "https://example.com", "error": None, "wordlist": "built-in",
            "status_codes": [200, 403], "total_paths": 153,
            "baseline": [{"path": "/z", "status_code": 404, "size": 310}],
            "soft404_filtered": 0, "errors": 0,
            "results": [{"path": "/.git/config", "url": "https://example.com/.git/config",
                         "status_code": 200, "status_text": "200 OK", "size": 92, "size_human": "92 B",
                         "content_type": "text/plain", "response_detail": "[core]",
                         "location": None, "category": "Secrets & Configs", "severity": "High",
                         "risk_note": "Git metadata exposed."}],
            "findings": [],
        },
    }


class TestReportGeneration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.report = sample_report()
        self.report["path_scan"]["findings"] = list(self.report["path_scan"]["results"])

    def tearDown(self):
        self.tmp.cleanup()

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def test_collect_findings(self):
        findings = autorecon.collect_findings(self.report)
        stages = {f["stage"] for f in findings}
        self.assertEqual(stages, {"Subdomains", "Port scan", "Headers", "SSL/DNS", "Paths"})
        redis = [f for f in findings if f["item"].startswith("6379")][0]
        self.assertEqual(redis["severity"], "High")
        dangling = [f for f in findings if f["stage"] == "Subdomains"][0]
        self.assertEqual((dangling["item"], dangling["severity"]), ("old.example.com", "Medium"))

    def test_json_roundtrip(self):
        autorecon.export_json(self.report, self.path("r.json"))
        with open(self.path("r.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), self.report)

    def test_csv_rows(self):
        autorecon.export_csv(self.report, self.path("r.csv"))
        with open(self.path("r.csv"), encoding="utf-8-sig", newline="") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(list(rows[0]), ["category", "target", "item", "status", "severity", "detail"])
        cats = {}
        for r in rows:
            cats[r["category"]] = cats.get(r["category"], 0) + 1
        self.assertEqual(cats, {"subdomain": 2, "port": 2, "header": 6, "ssl_dns": 3, "path": 1})
        sub = [r for r in rows if r["item"] == "www.example.com"][0]
        self.assertIn("cname=cdn.example.net", sub["detail"])
        self.assertIn("sources=crt.sh", sub["detail"])
        old = [r for r in rows if r["item"] == "old.example.com"][0]
        self.assertEqual((old["status"], old["severity"]), ("dangling-cname", "Medium"))
        path = [r for r in rows if r["category"] == "path"][0]
        self.assertEqual((path["status"], path["severity"]), ("200 OK", "High"))

    def test_html_is_self_contained_and_escaped(self):
        autorecon.export_html(self.report, self.path("r.html"))
        with open(self.path("r.html"), encoding="utf-8") as fh:
            page = fh.read()
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        # Target-controlled text must be escaped (no stored XSS in our own report).
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        for section in ("1. Subdomain Enumeration", "2. TCP Port Scan", "3. HTTP Security Headers",
                        "4. WAF/CDN &amp; Technology Fingerprinting",
                        "5. SSL/TLS &amp; DNS Email Security", "6. Sensitive Path &amp; Directory Discovery"):
            self.assertIn(section, page)
        self.assertNotIn("<script src", page)
        self.assertNotIn('<link rel="stylesheet"', page)
        self.assertIn("b-high", page)

    def test_html_handles_skipped_and_failed_stages(self):
        report = sample_report()
        report["subdomains"] = None
        report["port_scan"] = {"error": "could not resolve example.com", "results": [], "open_ports": []}
        report["path_scan"] = {"error": "target not reachable", "results": [], "findings": []}
        page = autorecon.build_html_report(report)
        self.assertIn("Skipped.", page)
        self.assertIn("could not resolve example.com", page)
        self.assertIn("target not reachable", page)

    def test_export_report_dispatch_and_fallback(self):
        with mock.patch.object(autorecon.console, "print"):
            autorecon.export_report(self.report, self.path("out/report.HTM"))
            autorecon.export_report(self.report, self.path("weird.txt"))
        self.assertTrue(os.path.isfile(self.path("out/report.HTM")))     # dir created, .htm -> HTML
        with open(self.path("out/report.HTM"), encoding="utf-8") as fh:
            self.assertTrue(fh.read().startswith("<!DOCTYPE html>"))
        self.assertTrue(os.path.isfile(self.path("weird.json")))         # unknown ext -> JSON


if __name__ == "__main__":
    unittest.main()
