"""
Tests for passive WAF/CDN and technology fingerprinting (Stage 4).

Fingerprinting is a pure function over headers the header audit already
fetched, so nothing here opens a connection: the one test that exercises
the HTTP layer patches requests.get.

Run from the project root:
    python -m unittest discover -s tests
"""

import csv
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import requests  # noqa: E402
from rich.console import Console  # noqa: E402
from urllib3._collections import HTTPHeaderDict  # noqa: E402

import autorecon  # noqa: E402
from modules import headers_audit  # noqa: E402
# modules/__init__ re-exports the fingerprint() function under the same name
# as the submodule, so import the function directly from the submodule.
from modules.fingerprint import fingerprint  # noqa: E402


def _names(entries):
    return {e["name"]: e for e in entries}


def _waf(headers, cookies=None):
    return _names(fingerprint(headers, cookies)["waf"])


def _tech(headers, cookies=None):
    return _names(fingerprint(headers, cookies)["technologies"])


def quiet_console():
    return Console(file=io.StringIO(), width=200, force_terminal=False, color_system=None)


# --------------------------------------------------------------------------- #
# A. WAF / CDN detection
# --------------------------------------------------------------------------- #
class TestWafDetection(unittest.TestCase):
    def test_cloudflare_high_confidence(self):
        waf = _waf({"CF-RAY": "8a1b2c3d4e5f-DFW", "Server": "cloudflare"},
                   ["__cf_bm=abc123; path=/; HttpOnly"])
        self.assertEqual(waf["Cloudflare"]["confidence"], "High")
        self.assertEqual(waf["Cloudflare"]["category"], "WAF/CDN")
        evidence = " | ".join(waf["Cloudflare"]["evidence"])
        for part in ("CF-RAY", "Server: cloudflare", "cookie __cf_bm"):
            self.assertIn(part, evidence)

    def test_akamai_server_header(self):
        waf = _waf({"Server": "AkamaiGHost"})
        self.assertEqual(waf["Akamai"]["confidence"], "Medium")
        waf = _waf({"Server": "AkamaiGHost", "Akamai-GRN": "0.1234.5678"}, ["ak_bmsc=x"])
        self.assertEqual(waf["Akamai"]["confidence"], "High")

    def test_cloudfront_amz_headers(self):
        waf = _waf({"X-Amz-Cf-Id": "abc==", "X-Amz-Cf-Pop": "FRA56-C1",
                    "Via": "1.1 0123abcd.cloudfront.net (CloudFront)",
                    "X-Cache": "Miss from cloudfront"})
        self.assertEqual(waf["AWS CloudFront"]["confidence"], "High")
        self.assertEqual(len(waf["AWS CloudFront"]["evidence"]), 4)

    def test_aws_waf_token_cookie(self):
        waf = _waf({}, ["aws-waf-token=abc; Path=/; Secure"])
        self.assertEqual(waf["AWS WAF"]["confidence"], "Medium")
        # awselb / AWSALB are a load balancer, not a WAF.
        result = fingerprint({"Server": "awselb/2.0"}, ["AWSALB=xyz; Path=/"])
        self.assertNotIn("AWS WAF", _names(result["waf"]))
        self.assertEqual(_names(result["technologies"])["AWS ELB"]["category"], "Load balancer")

    def test_imperva_incapsula_cookies_and_xiinfo(self):
        waf = _waf({"X-Iinfo": "1-2345-0 0NNN RT(1 2) q(0 -1 -1 0)", "X-CDN": "Imperva"},
                   ["visid_incap_123=aa; path=/", "incap_ses_456_123=bb; path=/",
                    "nlbi_123=cc; path=/"])
        imperva = waf["Imperva Incapsula"]
        self.assertEqual(imperva["confidence"], "High")
        self.assertIn("cookie incap_ses_456_123", imperva["evidence"])
        self.assertIn("cookie visid_incap_123", imperva["evidence"])

    def test_sucuri_headers(self):
        waf = _waf({"X-Sucuri-ID": "11005", "Server": "Sucuri/Cloudproxy", "X-Sucuri-Cache": "HIT"})
        self.assertEqual(waf["Sucuri"]["confidence"], "High")

    def test_f5_bigip_cookie_and_ts_cookie(self):
        waf = _waf({}, ["BIGipServerpool_web=1677787402.20480.0000; path=/",
                        "TS01a2b3c4=0123abcdef; Path=/"])
        f5 = waf["F5 BIG-IP"]
        self.assertEqual(f5["confidence"], "High")             # strong 2 + weak 1
        self.assertIn("cookie TS01a2b3c4", f5["evidence"])
        # A TS cookie alone is only a weak hint.
        self.assertEqual(_waf({}, ["TS01a2b3c4=1"])["F5 BIG-IP"]["confidence"], "Low")

    def test_fastly_headers(self):
        waf = _waf({"X-Fastly-Request-ID": "abc", "X-Served-By": "cache-fra19120-FRA",
                    "X-Timer": "S1700000000.123456,VS0,VE12"})
        self.assertEqual(waf["Fastly"]["confidence"], "High")

    def test_azure_front_door_xazureref(self):
        waf = _waf({"X-Azure-Ref": "0abcDEF="})
        self.assertEqual(waf["Azure Front Door"]["confidence"], "Medium")
        self.assertEqual(_waf({"X-MSEdge-Ref": "Ref A: 1"})["Azure Front Door"]["confidence"], "Low")

    def test_barracuda_cookie(self):
        waf = _waf({}, ["barra_counter_session=123; path=/"])
        self.assertEqual(waf["Barracuda"]["confidence"], "Medium")
        waf = _waf({"Server": "Barracuda/NetScaler"},
                   ["barra_counter_session=123", "BNI_persistence=abc"])
        self.assertEqual(waf["Barracuda"]["confidence"], "High")

    def test_modsecurity_server_header_capped_at_medium(self):
        for server in ("Apache/2.4.41 (Unix) mod_security/2.9.3", "NOYB"):
            waf = _waf({"Server": server})
            self.assertEqual(waf["ModSecurity"]["confidence"], "Medium", server)

    def test_no_waf_on_plain_nginx(self):
        result = fingerprint({"Server": "nginx", "Content-Type": "text/html",
                              "Cache-Control": "no-cache"})
        self.assertEqual(result["waf"], [])
        self.assertEqual(_names(result["technologies"])["nginx"]["category"], "Web server")
        self.assertEqual(result["disclosures"], [])

    def test_confidence_scoring_levels(self):
        self.assertEqual(_waf({"CF-Cache-Status": "HIT"})["Cloudflare"]["confidence"], "Low")
        self.assertEqual(_waf({"CF-RAY": "1-DFW"})["Cloudflare"]["confidence"], "Medium")
        self.assertEqual(_waf({"CF-RAY": "1-DFW", "CF-Cache-Status": "HIT"})["Cloudflare"]
                         ["confidence"], "High")
        # Each indicator counts once: the same cookie twice is still one strong hit.
        self.assertEqual(_waf({}, ["__cf_bm=a", "__cf_bm=b"])["Cloudflare"]["confidence"], "Medium")


# --------------------------------------------------------------------------- #
# B. Technology detection
# --------------------------------------------------------------------------- #
class TestTechDetection(unittest.TestCase):
    def test_server_header_parsing_with_versions(self):
        from modules.fingerprint import _parse_product
        self.assertEqual(_parse_product("Apache/2.4.41 (Ubuntu)"), [("Apache", "2.4.41")])
        self.assertEqual(_parse_product("Werkzeug/2.0 Python/3.9"),
                         [("Werkzeug", "2.0"), ("Python", "3.9")])
        self.assertEqual(_parse_product("nginx/unknown"), [("nginx", None)])
        tech = _tech({"Server": "Werkzeug/2.0.3 Python/3.9.7"})
        self.assertEqual((tech["Werkzeug"]["version"], tech["Python"]["version"]), ("2.0.3", "3.9.7"))
        self.assertEqual(tech["Python"]["category"], "Language")
        tech = _tech({"Server": "Microsoft-IIS/10.0"})
        self.assertEqual(tech["Microsoft IIS"]["version"], "10.0")
        for server, name in (("openresty/1.21.4.1", "OpenResty"), ("LiteSpeed", "LiteSpeed"),
                             ("Caddy", "Caddy"), ("gunicorn", "Gunicorn"), ("Kestrel", "Kestrel"),
                             ("Jetty(9.4.44)", "Jetty"), ("envoy", "Envoy")):
            self.assertIn(name, _tech({"Server": server}), server)

    def test_powered_by_and_aspnet_version(self):
        tech = _tech({"X-Powered-By": "ASP.NET", "X-AspNet-Version": "4.0.30319",
                      "X-AspNetMvc-Version": "5.2"})
        self.assertEqual(tech["ASP.NET"]["version"], "4.0.30319")
        self.assertEqual(tech["ASP.NET"]["confidence"], "High")
        tech = _tech({"X-Powered-By": "PHP/8.1.2"})
        self.assertEqual((tech["PHP"]["version"], tech["PHP"]["category"]), ("8.1.2", "Language"))
        for value, name in (("Express", "Express"), ("Next.js", "Next.js"),
                            ("Servlet/3.1 JSP/2.3", "Java Servlet"), ("PleskLin", "Plesk")):
            self.assertIn(name, _tech({"X-Powered-By": value}), value)

    def test_session_cookies_identify_language(self):
        cases = {"PHPSESSID": "PHP", "JSESSIONID": "Java", "ASP.NET_SessionId": "ASP.NET",
                 ".AspNetCore.Session": "ASP.NET", "laravel_session": "Laravel",
                 "ci_session": "CodeIgniter", "connect.sid": "Express"}
        for cookie, name in cases.items():
            self.assertIn(name, _tech({}, [f"{cookie}=v; Path=/; HttpOnly"]), cookie)
        # Django needs both of its generic cookie names to reach Medium.
        self.assertEqual(_tech({}, ["csrftoken=a"])["Django"]["confidence"], "Low")
        self.assertEqual(_tech({}, ["csrftoken=a", "sessionid=b"])["Django"]["confidence"], "Medium")
        # PHP from both X-Powered-By and the cookie merges into one High entry.
        php = _tech({"X-Powered-By": "PHP/7.4.3"}, ["PHPSESSID=x"])["PHP"]
        self.assertEqual((php["confidence"], len(php["evidence"])), ("High", 2))
        self.assertEqual(_tech({"X-Runtime": "0.012"})["Ruby on Rails"]["confidence"], "Low")

    def test_cms_generator_and_wordpress_link(self):
        tech = _tech({"X-Generator": "Drupal 10 (https://www.drupal.org)", "X-Drupal-Cache": "HIT"})
        self.assertEqual(tech["Drupal"]["confidence"], "High")
        tech = _tech({"Link": '<https://e.test/wp-json/>; rel="https://api.w.org/"'})
        self.assertEqual(tech["WordPress"]["category"], "CMS")
        tech = _tech({"X-Pingback": "https://e.test/xmlrpc.php"}, ["wp-settings-1=x"])
        self.assertEqual(tech["WordPress"]["confidence"], "High")
        tech = _tech({"X-Generator": "WordPress 6.4.2"})
        self.assertEqual(tech["WordPress"]["version"], "6.4.2")
        tech = _tech({"Via": "1.1 varnish (Varnish/6.0)"})
        self.assertEqual(tech["Varnish"]["category"], "Proxy/Cache")
        # Unknown generators are still reported.
        self.assertEqual(_tech({"X-Generator": "Hugo 0.120.1"})["Hugo"]["version"], "0.120.1")

    def test_version_disclosure_is_low_and_bare_server_is_not(self):
        result = fingerprint({"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/8.1.2",
                              "X-AspNet-Version": "4.0.30319"})
        disc = {d["header"]: d for d in result["disclosures"]}
        self.assertEqual(set(disc), {"Server", "X-Powered-By", "X-AspNet-Version"})
        for d in disc.values():
            self.assertEqual(d["severity"], "Low")
        self.assertEqual(disc["Server"]["detail"], "Version disclosed in Server header")
        for bare in ({"Server": "nginx"}, {"Server": "cloudflare"}, {"X-Powered-By": "Express"}):
            self.assertEqual(fingerprint(bare)["disclosures"], [], bare)

    def test_case_insensitive_headers_and_cookie_values_not_stored(self):
        secret = "s3cr3t-session-value"
        upper = fingerprint({"CF-RAY": "1-DFW", "SERVER": "CLOUDFLARE"}, [f"PHPSESSID={secret}"])
        lower = fingerprint({"cf-ray": "1-DFW", "server": "cloudflare"}, [f"phpsessid={secret}"])
        self.assertEqual(_names(upper["waf"])["Cloudflare"]["confidence"], "High")
        self.assertEqual(_names(lower["waf"])["Cloudflare"]["confidence"], "High")
        self.assertIn("PHP", _names(lower["technologies"]))
        self.assertEqual(upper["cookies"], ["PHPSESSID"])
        self.assertNotIn(secret, repr(upper))
        # Merged Set-Cookie fallback: commas inside Expires must not create junk names.
        merged = fingerprint({"Set-Cookie": "a=1; Expires=Wed, 21 Oct 2025 07:28:00 GMT; Path=/, "
                                            "__cf_bm=2; Path=/"})
        self.assertEqual(merged["cookies"], ["a", "__cf_bm"])
        # Hostile values: control characters stripped, evidence length bounded.
        hostile = fingerprint({"Server": "cloudflare\x1b[31m" + "A" * 5000})
        ev = _names(hostile["waf"])["Cloudflare"]["evidence"][0]
        self.assertLessEqual(len(ev), 120)
        self.assertNotIn("\x1b", ev)


# --------------------------------------------------------------------------- #
# C. Integration with the header audit, the CLI stage and the reports
# --------------------------------------------------------------------------- #
class _Raw:
    """Raw stream stand-in; `headers` mimics urllib3's multi-value header dict."""

    def __init__(self, headers=None):
        if headers is not None:
            self.headers = headers
        self.calls = 0

    def read(self, *a, **k):
        self.calls += 1
        return b""


class _Resp:
    def __init__(self, headers, raw, url="https://t.test/"):
        self.status_code, self.url, self.raw = 200, url, raw
        self.headers = requests.structures.CaseInsensitiveDict(headers)
        self.is_redirect = False

    @property
    def content(self):
        raise AssertionError("response body was read")

    def close(self):
        pass


class TestFingerprintIntegration(unittest.TestCase):
    def test_fetch_collects_set_cookie_list_and_tolerates_missing_raw_headers(self):
        raw_headers = HTTPHeaderDict()
        raw_headers.add("Set-Cookie", "__cf_bm=a; Expires=Wed, 21 Oct 2025 07:28:00 GMT; Path=/")
        raw_headers.add("Set-Cookie", "PHPSESSID=b; Path=/")
        raw = _Raw(raw_headers)
        resp = _Resp({"Set-Cookie": "merged", "Server": "cloudflare"}, raw)
        with mock.patch.object(headers_audit.requests, "get", return_value=resp):
            out = headers_audit._fetch("https://t.test", 5)
        self.assertEqual(out["set_cookies"], ["__cf_bm=a; Expires=Wed, 21 Oct 2025 07:28:00 GMT; Path=/",
                                              "PHPSESSID=b; Path=/"])
        self.assertEqual(raw.calls, 0)   # body never read

        no_headers = _Resp({}, _Raw())   # raw object without a .headers attribute
        with mock.patch.object(headers_audit.requests, "get", return_value=no_headers):
            self.assertEqual(headers_audit._fetch("https://t.test", 5)["set_cookies"], [])

        # audit_headers passes the list through, and defaults to [] when absent.
        fetched = {"requested_url": "https://t.test", "final_url": "https://t.test/",
                   "status_code": 200, "headers": {}, "ssl_error": None,
                   "set_cookies": ["a=1"]}
        with mock.patch.object(headers_audit, "_fetch", return_value=fetched):
            self.assertEqual(headers_audit.audit_headers("t.test")["set_cookies"], ["a=1"])
        with mock.patch.object(headers_audit, "_fetch", side_effect=requests.exceptions.Timeout()):
            self.assertEqual(headers_audit.audit_headers("t.test", timeout=1)["set_cookies"], [])

    def test_run_fingerprint_handles_failed_header_audit_and_flag(self):
        con = quiet_console()
        with mock.patch.object(autorecon, "console", con):
            failed = autorecon.run_fingerprint({"status_code": None, "error": "timed out"})
            stage_error = autorecon.run_fingerprint({"error": "Header audit failed", "results": []})
        for result in (failed, stage_error):
            self.assertEqual(result["error"], "No HTTP response to fingerprint (header audit failed)")
            self.assertEqual((result["waf"], result["technologies"], result["disclosures"]), ([], [], []))
        parser = autorecon.build_parser()
        self.assertFalse(parser.parse_args(["-d", "example.com"]).no_fingerprint)
        self.assertTrue(parser.parse_args(["-d", "example.com", "--no-fingerprint"]).no_fingerprint)

    def test_reports_include_fingerprint_and_escape_values(self):
        xss = "<script>alert(1)</script>"
        hdrs = {"url": "https://example.com", "final_url": "https://example.com/",
                "status_code": 200, "ssl_error": None, "error": None, "score": "0/6",
                "present": [], "missing": [], "set_cookies": ["PHPSESSID=x"],
                "all_headers": {"CF-RAY": "1-DFW", "Server": "cloudflare " + xss,
                                "X-Powered-By": "=cmd|' /C calc'!A0 PHP/8.1.2"}}
        con = quiet_console()
        with mock.patch.object(autorecon, "console", con):
            fp = autorecon.run_fingerprint(hdrs)
            # Rich markup in a header value is printed literally, never parsed.
            hostile = dict(hdrs, all_headers={"Server": "[red]x[/bold] nginx/1.2.3"})
            autorecon.run_fingerprint(hostile)
        self.assertIn("[red]x[/bold]", con.file.getvalue())
        report = {"target": "example.com", "version": "test", "headers_audit": hdrs, "fingerprint": fp}

        findings = [f for f in autorecon.collect_findings(report) if f["stage"] == "Fingerprint"]
        severities = {f["severity"] for f in findings}
        self.assertEqual(severities, {"Info", "Low"})
        self.assertIn("Cloudflare", {f["item"] for f in findings})

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "r.csv")
            autorecon.export_csv(report, path)
            with open(path, encoding="utf-8-sig", newline="") as fh:
                rows = list(csv.DictReader(fh))
        cats = {r["category"] for r in rows}
        self.assertTrue({"waf", "tech", "disclosure"} <= cats)
        disclosure = [r for r in rows if r["category"] == "disclosure" and r["item"] == "X-Powered-By"][0]
        self.assertEqual(disclosure["severity"], "Low")
        self.assertTrue(disclosure["detail"].startswith("Version disclosed"))
        # A target-controlled value that starts a cell is neutralised.
        report_csv = dict(report, fingerprint=dict(fp, disclosures=[
            {"header": "=cmd", "value": "x", "severity": "Low", "detail": "d"}]))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "r.csv")
            autorecon.export_csv(report_csv, path)
            with open(path, encoding="utf-8-sig", newline="") as fh:
                items = [r["item"] for r in csv.DictReader(fh)]
        self.assertIn("'=cmd", items)

        page = autorecon.build_html_report(report)
        self.assertIn("4. WAF/CDN &amp; Technology Fingerprinting", page)
        self.assertNotIn(xss, page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn('<div class="v">Cloudflare</div>', page)
        skipped = autorecon.build_html_report(dict(report, fingerprint=autorecon._empty_fingerprint(
            skipped=True)))
        self.assertIn("Skipped.", skipped)


# --------------------------------------------------------------------------- #
# D. QA hardening: odd inputs, hostile sizes, false positives
# --------------------------------------------------------------------------- #
class TestFingerprintHardening(unittest.TestCase):
    def test_odd_header_values_do_not_crash(self):
        for headers in (None, {}, {"Server": None}, {"Server": b"cloudflare"}, {b"Server": "x"},
                        {"Server": 123}, {"": ""}, {"Server": ["nginx/1.2"]}, {None: None}):
            result = fingerprint(headers)
            self.assertEqual(set(result), {"source_url", "error", "waf", "technologies",
                                           "disclosures", "cookies"})
        for cookies in (None, [], "PHPSESSID=1", [None, 5, b"x=1", "", "=v", ";"]):
            self.assertIsInstance(fingerprint({}, cookies)["cookies"], list)

    def test_huge_cookie_iterable_is_not_materialised(self):
        consumed = []

        def gen():
            for i in range(10 ** 6):
                consumed.append(i)
                yield f"c{i}=v"

        names = fingerprint({}, gen())["cookies"]
        self.assertEqual(len(names), 50)
        self.assertLessEqual(len(consumed), 51)

    def test_hostile_header_sizes_are_fast(self):
        import time
        big = {"Server": "1" * 100000, "Via": "a" * 100000, "X-Cache": "(" * 50000,
               "X-Powered-By": "1." * 50000, "X-Generator": "9" * 100000, "Link": "x" * 100000,
               "Set-Cookie": ",".join(["a=b; Expires=Wed, 21 Oct"] * 20000)}
        start = time.perf_counter()
        result = fingerprint(big, ["x" * 100000 + "=1"] * 1000)
        self.assertLess(time.perf_counter() - start, 2.0)
        for rec in result["disclosures"]:
            self.assertLessEqual(len(rec["value"]), 120)

    def test_merged_set_cookie_fallback_keeps_names_only(self):
        result = fingerprint({"Set-Cookie": "PHPSESSID=SECRET1; Expires=Wed, 21 Oct 2025 07:28:00 GMT, "
                                            "laravel_session=SECRET2; path=/"})
        self.assertEqual(result["cookies"], ["PHPSESSID", "laravel_session"])
        self.assertNotIn("SECRET", repr(result))

    def test_ts_cookie_prefix_is_case_sensitive(self):
        # F5 ASM cookies are "TS" + hex; a lowercase "ts..." name is not F5.
        self.assertNotIn("F5 BIG-IP", _waf({}, ["tsdeadbeef=1", "TSESSION=1"]))
        self.assertIn("F5 BIG-IP", _waf({}, ["TS01abcdef=1"]))

    def test_generic_via_is_not_a_detection(self):
        result = fingerprint({"Via": "1.1 proxy.example.com"})
        self.assertEqual((result["waf"], result["technologies"]), ([], []))
        # "varnish" alone is only a weak Fastly hint.
        self.assertEqual(_waf({"Via": "1.1 varnish"})["Fastly"]["confidence"], "Low")

    def test_terminal_output_strips_escape_codes_and_trailing_backslash(self):
        con = quiet_console()
        hdrs = {"status_code": 200, "final_url": "https://t/",
                "all_headers": {"Server": "Apache/2.4.1 \\", "cf-ray": "[/bold]\\",
                                "X-AspNet-Version": "4.0\x1b[31m"}}
        with mock.patch.object(autorecon, "console", con):
            autorecon.run_fingerprint(hdrs)   # must not raise MarkupError
        out = con.file.getvalue()
        self.assertNotIn("\x1b", out)
        self.assertIn("[/bold]", out)


if __name__ == "__main__":
    unittest.main()
