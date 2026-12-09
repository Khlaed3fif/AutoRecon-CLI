"""
JS & endpoint discovery.

Workflow:
    1. GET the target's main page (bounded read) and collect same-site
       <script src> and <link rel="modulepreload"> URLs, resolved against the
       page URL (or its <base href>). Third-party scripts are not fetched.
    2. Download up to MAX_JS_FILES scripts, each capped at MAX_JS_BYTES and a
       read deadline; redirects are followed only while they stay in scope.
    3. Scan the JavaScript text with bounded, ReDoS-safe regexes for:
         * absolute HTTP(S) and WebSocket URLs (common noise domains dropped),
         * relative API routes such as "/api/...", "/v1/...", "/graphql",
         * public service keys / identifiers (Turnstile and reCAPTCHA
           sitekeys, Google/Firebase API keys, AWS access key IDs).
       Keys are masked before they are stored: the raw value never leaves
       this module.

Parsing uses only the standard library (html.parser, re, urllib.parse);
fetching reuses `requests` and the bounded reader in http_utils, like the
other stages.
"""

from __future__ import annotations

import re
import time
import warnings
from html.parser import HTMLParser
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
import urllib3

from .http_utils import REQUEST_HEADERS, parse_content_length, read_body

USER_AGENT = "AutoRecon-CLI/1.5 (+authorized security testing)"
REQUEST_TIMEOUT = 10.0              # seconds per connect / read
MAX_PAGE_BYTES = 2 * 1024 * 1024    # main HTML page
MAX_JS_BYTES = 3 * 1024 * 1024      # per JavaScript file
MAX_JS_FILES = 15
READ_DEADLINE = 20.0                # total seconds to read one body
STAGE_DEADLINE = 120.0              # total seconds for all JS downloads
MAX_REDIRECTS = 5
MAX_URL_LEN = 2048                  # longer src attributes are ignored
MAX_ENDPOINTS = 300
MAX_KEYS = 50
MAX_TAGS = 500                      # script/link tags inspected per page
REDIRECT_CODES = {301, 302, 303, 307, 308}

# --------------------------------------------------------------------------- #
# Patterns (every quantifier is bounded and none is nested: ReDoS-safe)
# --------------------------------------------------------------------------- #
_URL_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])((?:https?|wss?)://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?"
    r"(?:/[^\s\"'`<>\\()\x00-\x1f\x7f]{0,400})?)",
    re.IGNORECASE)
_ROUTE_RE = re.compile(
    r"[\"'`](/(?:api|v[0-9]{1,2}|graphql|rest|rpc|auth|oauth2?|admin|internal)\b"
    r"[A-Za-z0-9_\-./~%{}:$?=&]{0,200})[\"'`]")

# (type, regex, severity, note). Boundaries stop matches inside longer tokens.
KEY_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]", str, str], ...] = (
    ("AWS access key ID",
     re.compile(r"(?<![A-Za-z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Za-z0-9])"), "Medium",
     "AWS key IDs belong in a backend; check whether a secret key is also exposed."),
    ("Google / Firebase API key",
     re.compile(r"(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])"), "Low",
     "Public by design for Firebase/Maps, but should be restricted by referrer/API."),
    ("Cloudflare Turnstile sitekey",
     re.compile(r"(?<![A-Za-z0-9_-])(0x4AAAA[A-Za-z0-9_-]{12,30})(?![A-Za-z0-9_-])"), "Info",
     "Public sitekey (expected in client code)."),
    ("reCAPTCHA sitekey",
     re.compile(r"[\"'`](6L[0-9A-Za-z_-]{38})[\"'`]"), "Info",
     "Public sitekey (expected in client code)."),
)

# Hosts that show up in bundles but are documentation, specs or fonts, not APIs.
NOISE_DOMAINS = (
    "w3.org", "svelte.dev", "schema.org", "reactjs.org", "react.dev", "vuejs.org",
    "angular.io", "mozilla.org", "jquery.com", "jquery.org", "lodash.com", "momentjs.com",
    "opensource.org", "apache.org", "json-schema.org", "xmlsoap.org", "purl.org", "ogp.me",
    "example.com", "example.org", "example.net", "fb.me", "npms.io", "npmjs.com",
    "tc39.es", "whatwg.org", "ietf.org", "unicode.org",
)
NOISE_HOSTS = {"fonts.googleapis.com", "fonts.gstatic.com", "github.com", "localhost"}
_TRAILING_JUNK = ".,;:!'\"`)]}"


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def mask_key(value: str) -> str:
    """'AKIAABCDEFGHIJKLWXYZ' -> 'AKIA****WXYZ'. Short values are fully hidden."""
    if len(value) < 12:
        return "****"
    return f"{value[:4]}****{value[-4:]}"


def in_scope(host: Optional[str], scope: Iterable[str]) -> bool:
    """True when `host` is one of the scope hosts or a subdomain of one."""
    if not host:
        return False
    host = host.lower().rstrip(".")
    return any(host == s or host.endswith("." + s) for s in scope)


def _is_noise(host: str) -> bool:
    host = host.lower().rstrip(".")
    return host in NOISE_HOSTS or any(host == d or host.endswith("." + d) for d in NOISE_DOMAINS)


def _valid_host(host: str) -> bool:
    """A dotted hostname with an alphabetic TLD (drops 'http://a' style junk)."""
    if not host or "." not in host or ".." in host or host.startswith((".", "-")):
        return False
    tld = host.rsplit(".", 1)[1]
    return 2 <= len(tld) <= 24 and tld.isalpha()


class _AssetParser(HTMLParser):
    """Collects <base href>, <script src> and <link rel=modulepreload|preload as=script>."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.base: Optional[str] = None
        self.sources: List[str] = []
        self._tags = 0

    def handle_starttag(self, tag, attrs):
        if self._tags >= MAX_TAGS:
            return
        a = {k.lower(): (v or "") for k, v in attrs if k}
        if tag == "base" and self.base is None and a.get("href"):
            self.base = a["href"].strip()
        elif tag == "script" and a.get("src"):
            self._tags += 1
            self.sources.append(a["src"].strip())
        elif tag == "link" and a.get("href"):
            rel = a.get("rel", "").lower().split()
            if "modulepreload" in rel or ("preload" in rel and a.get("as", "").lower() == "script"):
                self._tags += 1
                self.sources.append(a["href"].strip())

    handle_startendtag = handle_starttag


def extract_script_urls(html_text: str, page_url: str, scope: Iterable[str],
                        max_files: int = MAX_JS_FILES) -> Dict[str, object]:
    """
    Same-site script URLs referenced by an HTML page, resolved and de-duplicated.

    Returns {"urls": [...], "external": int, "ignored": int, "capped": bool}:
    `external` counts third-party scripts that were skipped, `ignored` counts
    data:/javascript:/blob: or malformed sources, `capped` is True when more
    than `max_files` same-site scripts were found.
    """
    scope = [s.lower() for s in scope]
    parser = _AssetParser()
    try:
        parser.feed(html_text or "")
        parser.close()
    except Exception:  # malformed markup: keep whatever was parsed
        pass

    base = page_url
    if parser.base and len(parser.base) <= MAX_URL_LEN:
        candidate = urljoin(page_url, parser.base)
        if in_scope(urlsplit(candidate).hostname, scope):
            base = candidate

    urls: List[str] = []
    seen: Set[str] = set()
    external = ignored = 0
    capped = False
    for src in parser.sources:
        if not src or len(src) > MAX_URL_LEN or src.lower().startswith(("data:", "javascript:", "blob:")):
            ignored += 1
            continue
        try:
            parts = urlsplit(urljoin(base, src))
            host = parts.hostname
        except ValueError:
            ignored += 1
            continue
        if parts.scheme not in ("http", "https") or not host:
            ignored += 1
            continue
        if not in_scope(host, scope):
            external += 1
            continue
        url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
        if url in seen:
            continue
        if len(urls) >= max_files:
            capped = True
            continue
        seen.add(url)
        urls.append(url)
    return {"urls": urls, "external": external, "ignored": ignored, "capped": capped}


def extract_endpoints(js_text: str, scope: Iterable[str], source: str = "") -> List[Dict[str, str]]:
    """Absolute HTTP/WebSocket URLs (minus noise) and relative API routes in a script."""
    scope = [s.lower() for s in scope]
    out: List[Dict[str, str]] = []
    seen: Set[str] = set()

    for match in _URL_RE.finditer(js_text or ""):
        url = match.group(1).rstrip(_TRAILING_JUNK)
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
        except ValueError:
            continue
        if not _valid_host(host) or url in seen:
            continue
        same_site = in_scope(host, scope)
        if not same_site and _is_noise(host):  # the target itself is never noise
            continue
        seen.add(url)
        kind = "websocket" if parts.scheme.lower() in ("ws", "wss") else "http"
        out.append({"value": url, "kind": kind,
                    "scope": "same-site" if same_site else "third-party",
                    "file": source})
        if len(out) >= MAX_ENDPOINTS:
            return out

    for match in _ROUTE_RE.finditer(js_text or ""):
        route = match.group(1)
        if route in seen:
            continue
        seen.add(route)
        out.append({"value": route, "kind": "route", "scope": "relative", "file": source})
        if len(out) >= MAX_ENDPOINTS:
            break
    return out


def extract_keys(js_text: str, source: str = "") -> List[Dict[str, str]]:
    """Public keys / identifiers, masked. The raw value is never returned."""
    out: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str]] = set()
    for key_type, pattern, severity, note in KEY_PATTERNS:
        for match in pattern.finditer(js_text or ""):
            raw = match.group(1)
            if (key_type, raw) in seen:
                continue
            seen.add((key_type, raw))
            out.append({"type": key_type, "value": mask_key(raw), "severity": severity,
                        "note": note, "file": source})
            if len(out) >= MAX_KEYS:
                return out
    return out


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
def fetch_text(url: str, scope: Iterable[str], limit: int, timeout: float = REQUEST_TIMEOUT,
               deadline: float = READ_DEADLINE) -> Dict[str, object]:
    """
    GET `url` and read at most `limit` decoded bytes.

    Redirects are followed by hand (at most MAX_REDIRECTS) and only while the
    next hop stays inside `scope`. Never raises for network errors: they are
    returned in "error".
    """
    result: Dict[str, object] = {"url": url, "final_url": None, "status_code": None,
                                 "content_type": None, "size": 0, "truncated": False,
                                 "text": "", "error": None}
    current = url
    try:
        for _ in range(MAX_REDIRECTS + 1):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
                resp = requests.get(current, timeout=timeout, allow_redirects=False, verify=False,
                                    stream=True, headers={"User-Agent": USER_AGENT, **REQUEST_HEADERS})
            try:
                if resp.status_code in REDIRECT_CODES and resp.headers.get("Location"):
                    nxt = urljoin(current, resp.headers["Location"])
                    parts = urlsplit(nxt)
                    if parts.scheme not in ("http", "https") or not in_scope(parts.hostname, scope):
                        result["status_code"] = resp.status_code
                        result["error"] = f"redirect leaves the target scope ({parts.hostname or nxt})"
                        return result
                    current = nxt
                    continue
                result["final_url"] = current
                result["status_code"] = resp.status_code
                result["content_type"] = (resp.headers.get("Content-Type") or "").split(";")[0].strip()
                declared = parse_content_length(resp.headers.get("Content-Length"))
                body, truncated = read_body(resp, limit, deadline)
                result["size"] = len(body)
                result["truncated"] = truncated or bool(declared and declared > limit)
                result["text"] = body.decode("utf-8", errors="replace")
                return result
            finally:
                resp.close()
        result["error"] = f"more than {MAX_REDIRECTS} redirects"
    except requests.exceptions.Timeout:
        result["error"] = f"timed out after {timeout:g}s"
    except requests.exceptions.ConnectionError as exc:
        result["error"] = f"connection error ({exc.__class__.__name__})"
    except requests.exceptions.RequestException as exc:
        result["error"] = f"request failed ({exc.__class__.__name__})"
    except ValueError:  # e.g. a Location header that is not a parsable URL
        result["error"] = "invalid redirect URL"
    return result


def empty_result(error: Optional[str] = None, skipped: bool = False) -> Dict[str, object]:
    """JS-discovery result for a stage that did not run, with every list empty."""
    result: Dict[str, object] = {
        "page_url": None, "error": error, "scripts": [], "endpoints": [], "keys": [],
        "external_scripts": 0, "capped": False, "time_budget_hit": False,
        "limits": {"max_files": MAX_JS_FILES, "max_bytes": MAX_JS_BYTES},
    }
    if skipped:
        result["skipped"] = True
    return result


def discover_js(domain: str, base_url: str, timeout: float = REQUEST_TIMEOUT,
                max_files: int = MAX_JS_FILES, max_bytes: int = MAX_JS_BYTES,
                on_progress: Optional[Callable[[], None]] = None) -> Dict[str, object]:
    """
    Run the whole stage against `base_url` (e.g. "https://example.com").

    Scope is `domain` and its subdomains. Returns:
        {
          "page_url", "error", "external_scripts", "capped", "time_budget_hit",
          "limits": {"max_files", "max_bytes"},
          "scripts": [{"url", "status_code", "size", "truncated", "error",
                       "endpoints", "keys"}],
          "endpoints": [{"value", "kind": http|websocket|route,
                         "scope": same-site|third-party|relative, "file"}],
          "keys": [{"type", "value" (masked), "severity", "note", "file"}],
        }
    """
    scope = [domain.lower().rstrip(".")]
    result = empty_result()
    result["limits"] = {"max_files": max_files, "max_bytes": max_bytes}
    page_url = base_url.rstrip("/") + "/"
    result["page_url"] = page_url

    page = fetch_text(page_url, scope, MAX_PAGE_BYTES, timeout)
    if page["error"] or page["status_code"] is None:
        result["error"] = f"main page: {page['error'] or 'no response'}"
        return result
    result["page_url"] = page["final_url"] or page_url

    found = extract_script_urls(page["text"], result["page_url"], scope, max_files)
    result["external_scripts"] = found["external"]
    result["capped"] = found["capped"]

    seen_ep: Set[Tuple[str, str]] = set()
    seen_key: Set[Tuple[str, str]] = set()
    started = time.monotonic()
    for url in found["urls"]:
        if time.monotonic() - started > STAGE_DEADLINE:
            result["time_budget_hit"] = True
            break
        resp = fetch_text(url, scope, max_bytes, timeout)
        entry = {"url": url, "status_code": resp["status_code"], "size": resp["size"],
                 "truncated": resp["truncated"], "error": resp["error"], "endpoints": 0, "keys": 0}
        if not resp["error"] and resp["status_code"] and 200 <= resp["status_code"] < 300:
            for ep in extract_endpoints(resp["text"], scope, url):
                entry["endpoints"] += 1
                if (ep["kind"], ep["value"]) not in seen_ep and len(result["endpoints"]) < MAX_ENDPOINTS:
                    seen_ep.add((ep["kind"], ep["value"]))
                    result["endpoints"].append(ep)
            for key in extract_keys(resp["text"], url):
                entry["keys"] += 1
                if (key["type"], key["value"]) not in seen_key and len(result["keys"]) < MAX_KEYS:
                    seen_key.add((key["type"], key["value"]))
                    result["keys"].append(key)
        result["scripts"].append(entry)
        if on_progress:
            on_progress()
    return result
