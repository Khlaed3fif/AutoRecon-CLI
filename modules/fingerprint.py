"""
Passive WAF/CDN and technology fingerprinting.

Works only on the HTTP response the header audit already fetched (headers and
Set-Cookie lines): it sends no request and no payload, so it is safe to run
against any authorised target. The result is a best-effort guess. A missing
indicator proves nothing, because WAFs and CDNs can hide or rename their
headers.

Signature tables are plain data so they are easy to review and extend:

    {
        "name": "Cloudflare",
        "category": "WAF/CDN",
        "headers": {"cf-ray": None, "server": re.compile(...)},   # None = present
        "cookies": {"__cf_bm": re.compile(...)},                  # label -> name regex
        "strong": {"h:cf-ray", "c:__cf_bm"},                      # ids of strong indicators
    }

Indicator ids are "h:<lowercase header>" and "c:<cookie label>". A strong
indicator scores 2 points and a weak one 1; the total maps to a confidence
(>= 3 High, 2 Medium, 1 Low). Each indicator counts at most once.

All regexes are compiled with re.I, are anchored with ^ and have no nested
quantifiers, so a hostile header value cannot cause catastrophic
backtracking. Values are also cut to MAX_VALUE_LEN before matching.
"""

from __future__ import annotations

import re
from itertools import islice
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

MAX_VALUE_LEN = 512        # header values are cut to this before any matching
MAX_EVIDENCE_LEN = 120     # each evidence string shown in reports
MAX_COOKIES = 50           # Set-Cookie lines considered
STRONG, WEAK = 2, 1

CONFIDENCE_ORDER = {"High": 3, "Medium": 2, "Low": 1}

# RFC 6265 cookie-name characters; anything else is junk or a parsing artefact.
_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-$!#%&'*+^`|~]{1,64}$")
# A version number such as 2.4.41 or 10.0 (at least one dot).
_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")
# One "product[/version]" token of a Server / X-Powered-By value.
_PRODUCT_RE = re.compile(r"^([A-Za-z][A-Za-z0-9._+-]{0,40})(?:/([A-Za-z0-9._+-]{1,40}))?$")
_COMMENT_RE = re.compile(r"\([^()]{0,200}\)")

# Headers whose version numbers are reported as a Low "Version disclosure".
DISCLOSURE_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
                      "X-Generator")


def _rx(pattern: str) -> "re.Pattern[str]":
    return re.compile(pattern, re.I)


# --------------------------------------------------------------------------- #
# WAF / CDN signatures
# --------------------------------------------------------------------------- #
WAF_SIGNATURES: Tuple[Dict[str, object], ...] = (
    {
        "name": "Cloudflare", "category": "WAF/CDN",
        "headers": {"cf-ray": None, "server": _rx(r"^cloudflare"), "cf-cache-status": None},
        "cookies": {"__cf_bm": _rx(r"^__cf_bm$"), "cf_clearance": _rx(r"^cf_clearance$"),
                    "__cfduid": _rx(r"^__cfduid$")},
        "strong": {"h:cf-ray", "h:server", "c:__cf_bm", "c:cf_clearance"},
    },
    {
        "name": "Akamai", "category": "WAF/CDN",
        "headers": {"server": _rx(r"^AkamaiGHost"), "akamai-grn": None,
                    "x-akamai-transformed": None},
        "cookies": {"ak_bmsc": _rx(r"^ak_bmsc$"), "bm_sv": _rx(r"^bm_sv$"),
                    "_abck": _rx(r"^_abck$")},
        "strong": {"h:server", "h:akamai-grn", "h:x-akamai-transformed"},
    },
    {
        "name": "AWS CloudFront", "category": "WAF/CDN",
        "headers": {"x-amz-cf-id": None, "x-amz-cf-pop": None,
                    "via": _rx(r"^.{0,200}?cloudfront"), "x-cache": _rx(r"^.{0,200}?cloudfront")},
        "cookies": {},
        "strong": {"h:x-amz-cf-id", "h:x-amz-cf-pop"},
    },
    {
        "name": "AWS WAF", "category": "WAF/CDN",
        "headers": {"x-amzn-waf-action": None},
        "cookies": {"aws-waf-token": _rx(r"^aws-waf-token$")},
        "strong": {"h:x-amzn-waf-action", "c:aws-waf-token"},
    },
    {
        "name": "Imperva Incapsula", "category": "WAF/CDN",
        "headers": {"x-iinfo": None, "x-cdn": _rx(r"^(?:Incapsula|Imperva)")},
        "cookies": {"incap_ses_*": _rx(r"^incap_ses_"), "visid_incap_*": _rx(r"^visid_incap_"),
                    "nlbi_*": _rx(r"^nlbi_")},
        "strong": {"h:x-iinfo", "c:incap_ses_*", "c:visid_incap_*"},
    },
    {
        "name": "Sucuri", "category": "WAF/CDN",
        "headers": {"x-sucuri-id": None, "server": _rx(r"^Sucuri(?:/Cloudproxy)?"),
                    "x-sucuri-cache": None},
        "cookies": {},
        "strong": {"h:x-sucuri-id", "h:server"},
    },
    {
        "name": "F5 BIG-IP", "category": "WAF/CDN",
        "headers": {"server": _rx(r"^BigIP"), "x-wa-info": None},
        "cookies": {"BIGipServer*": _rx(r"^BIGipServer"), "TS*": _rx(r"^(?-i:TS)[0-9a-f]{6,}$"),
                    "F5_ST": _rx(r"^F5_ST$"), "MRHSession": _rx(r"^MRHSession$"),
                    "LastMRH_Session": _rx(r"^LastMRH_Session$")},
        "strong": {"c:BIGipServer*", "h:server", "h:x-wa-info"},
    },
    {
        "name": "Fastly", "category": "WAF/CDN",
        # x-served-by "cache-..." and x-timer "S<epoch>,VS..." are Fastly's
        # usual pair; each alone is only a weak hint.
        "headers": {"x-fastly-request-id": None, "fastly-debug-digest": None,
                    "x-served-by": _rx(r"^cache-"), "x-timer": _rx(r"^S\d+\.\d+,VS"),
                    "via": _rx(r"^.{0,200}?varnish")},
        "cookies": {},
        "strong": {"h:x-fastly-request-id", "h:fastly-debug-digest"},
    },
    {
        "name": "Azure Front Door", "category": "WAF/CDN",
        "headers": {"x-azure-ref": None, "x-fd-healthprobe": None, "x-msedge-ref": None},
        "cookies": {},
        "strong": {"h:x-azure-ref", "h:x-fd-healthprobe"},
    },
    {
        "name": "Barracuda", "category": "WAF/CDN",
        "headers": {"server": _rx(r"^Barracuda")},
        "cookies": {"barra_counter_session": _rx(r"^barra_counter_session"),
                    "BNI__BARRACUDA_LB_COOKIE": _rx(r"^BNI__BARRACUDA_LB_COOKIE"),
                    "BNI_persistence": _rx(r"^BNI_persistence")},
        "strong": {"c:barra_counter_session", "c:BNI__BARRACUDA_LB_COOKIE"},
    },
    {
        # ModSecurity rarely announces itself; when it does, it is through a
        # Server string that anyone can set, so confidence never exceeds Medium.
        "name": "ModSecurity", "category": "WAF/CDN",
        "headers": {"server": _rx(r"^.{0,200}?(?:mod_security|NOYB)")},
        "cookies": {},
        "strong": {"h:server"},
        "max_confidence": "Medium",
    },
)

# --------------------------------------------------------------------------- #
# Technology signatures (same shape, plus an optional version header)
# --------------------------------------------------------------------------- #
TECH_SIGNATURES: Tuple[Dict[str, object], ...] = (
    {
        "name": "ASP.NET", "category": "Framework",
        "headers": {"x-aspnet-version": None, "x-aspnetmvc-version": None},
        "cookies": {"ASP.NET_SessionId": _rx(r"^ASP\.NET_SessionId$"),
                    ".AspNetCore.*": _rx(r"^\.AspNetCore\.")},
        "strong": {"h:x-aspnet-version", "h:x-aspnetmvc-version", "c:ASP.NET_SessionId",
                   "c:.AspNetCore.*"},
        "version_headers": ("x-aspnet-version", "x-aspnetmvc-version"),
    },
    {
        "name": "PHP", "category": "Language",
        "headers": {}, "cookies": {"PHPSESSID": _rx(r"^PHPSESSID$")}, "strong": {"c:PHPSESSID"},
    },
    {
        "name": "Java", "category": "Language",
        "headers": {}, "cookies": {"JSESSIONID": _rx(r"^JSESSIONID$")}, "strong": {"c:JSESSIONID"},
    },
    {
        "name": "Laravel", "category": "Framework",
        "headers": {}, "cookies": {"laravel_session": _rx(r"^laravel_session$")},
        "strong": {"c:laravel_session"},
    },
    {
        "name": "CodeIgniter", "category": "Framework",
        "headers": {}, "cookies": {"ci_session": _rx(r"^ci_session$")}, "strong": {"c:ci_session"},
    },
    {
        # csrftoken and sessionid are generic names; only the pair is telling.
        "name": "Django", "category": "Framework",
        "headers": {}, "cookies": {"csrftoken": _rx(r"^csrftoken$"), "sessionid": _rx(r"^sessionid$")},
        "strong": set(),
    },
    {
        "name": "Express", "category": "Framework",
        "headers": {}, "cookies": {"connect.sid": _rx(r"^connect\.sid$")}, "strong": {"c:connect.sid"},
    },
    {
        "name": "Ruby on Rails", "category": "Framework",
        "headers": {"x-runtime": None}, "cookies": {"_session_id": _rx(r"^_session_id$")},
        "strong": set(),
    },
    {
        "name": "WordPress", "category": "CMS",
        "headers": {"x-generator": _rx(r"^WordPress"), "x-pingback": None,
                    "link": _rx(r"^.{0,400}?wp-json")},
        "cookies": {"wordpress_*": _rx(r"^wordpress_"), "wp-settings-*": _rx(r"^wp-settings-")},
        "strong": {"h:x-generator", "h:x-pingback", "h:link", "c:wordpress_*", "c:wp-settings-*"},
        "version_headers": ("x-generator",),
    },
    {
        "name": "Drupal", "category": "CMS",
        "headers": {"x-generator": _rx(r"^Drupal"), "x-drupal-cache": None,
                    "x-drupal-dynamic-cache": None},
        "cookies": {},
        "strong": {"h:x-generator", "h:x-drupal-cache", "h:x-drupal-dynamic-cache"},
        "version_headers": ("x-generator",),
    },
    {
        "name": "Joomla", "category": "CMS",
        "headers": {"x-generator": _rx(r"^Joomla")}, "cookies": {}, "strong": {"h:x-generator"},
        "version_headers": ("x-generator",),
    },
    {
        "name": "Varnish", "category": "Proxy/Cache",
        "headers": {"via": _rx(r"^.{0,200}?varnish"), "x-varnish": None}, "cookies": {},
        "strong": {"h:via", "h:x-varnish"},
    },
    {
        "name": "Squid", "category": "Proxy/Cache",
        "headers": {"via": _rx(r"^.{0,200}?squid")}, "cookies": {}, "strong": {"h:via"},
    },
    {
        "name": "AWS ELB", "category": "Load balancer",
        "headers": {"server": _rx(r"^awselb")},
        "cookies": {"AWSALB": _rx(r"^AWSALB$"), "AWSALBCORS": _rx(r"^AWSALBCORS$")},
        "strong": {"h:server", "c:AWSALB", "c:AWSALBCORS"},
    },
)

# Products recognised inside Server / X-Powered-By values:
# lowercase token -> (display name, category). The display names match the
# TECH_SIGNATURES names so both sources merge into one entry (e.g. PHP).
PRODUCTS: Dict[str, Tuple[str, str]] = {
    "nginx": ("nginx", "Web server"),
    "openresty": ("OpenResty", "Web server"),
    "apache": ("Apache", "Web server"),
    "microsoft-iis": ("Microsoft IIS", "Web server"),
    "litespeed": ("LiteSpeed", "Web server"),
    "caddy": ("Caddy", "Web server"),
    "gunicorn": ("Gunicorn", "App server"),
    "werkzeug": ("Werkzeug", "App server"),
    "kestrel": ("Kestrel", "App server"),
    "jetty": ("Jetty", "App server"),
    "envoy": ("Envoy", "Proxy/Cache"),
    "python": ("Python", "Language"),
    "php": ("PHP", "Language"),
    "asp.net": ("ASP.NET", "Framework"),
    "express": ("Express", "Framework"),
    "next.js": ("Next.js", "Framework"),
    "servlet": ("Java Servlet", "Framework"),
    "jsp": ("JSP", "Framework"),
    "plesklin": ("Plesk", "Hosting panel"),
}
PRODUCT_HEADERS = ("server", "x-powered-by")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _clean(value, limit: int) -> str:
    """Drop non-printable characters (escape codes, NUL, newlines) and cut to `limit`."""
    text = "" if value is None else str(value)[: limit * 4]
    return "".join(ch for ch in text if ch.isprintable())[:limit]


def _truncate(value, limit: int = MAX_EVIDENCE_LEN) -> str:
    text = _clean(value, limit + 1)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _lower_headers(headers: Optional[Mapping[str, str]]) -> Dict[str, Tuple[str, str]]:
    """lowercase name -> (printable original name, value cut to MAX_VALUE_LEN)."""
    out: Dict[str, Tuple[str, str]] = {}
    for name, value in (headers or {}).items():
        clean_name = _clean(name, 64)
        if clean_name:
            out[clean_name.lower()] = (clean_name, _clean(value, MAX_VALUE_LEN))
    return out


def _cookie_names(set_cookies: Optional[Sequence[str]],
                  hdrs: Dict[str, Tuple[str, str]]) -> List[str]:
    """
    Cookie names (never values) from the Set-Cookie lines.

    Falls back to the merged Set-Cookie header when no list is available
    (older reports, or a client without raw headers). That string joins
    cookies with commas, which also appear inside Expires dates, so it is
    split on commas and every piece that is not a valid cookie name is
    dropped by the name regex.
    """
    # islice: never materialise more than MAX_COOKIES items of a huge iterable.
    lines: Iterable[str] = list(islice(set_cookies or [], MAX_COOKIES))
    if not lines and "set-cookie" in hdrs:
        lines = hdrs["set-cookie"][1].split(",")
    names: List[str] = []
    for line in lines:
        first = _clean(line, MAX_VALUE_LEN).split(";", 1)[0]
        if "=" not in first:
            continue
        name = first.split("=", 1)[0].strip()
        if _COOKIE_NAME_RE.match(name) and name not in names:
            names.append(name)
        if len(names) >= MAX_COOKIES:
            break
    return names


def _match_signature(sig: Mapping[str, object], hdrs: Dict[str, Tuple[str, str]],
                     cookies: Sequence[str]) -> Tuple[int, List[str], Dict[str, str]]:
    """
    Score one signature. Returns (score, evidence, matched header values).

    The matched values are needed by callers that read a version from them.
    """
    strong = sig.get("strong") or set()
    score, evidence, matched = 0, [], {}
    for header, regex in (sig.get("headers") or {}).items():
        if header not in hdrs:
            continue
        name, value = hdrs[header]
        if regex is not None and not regex.match(value):
            continue
        score += STRONG if f"h:{header}" in strong else WEAK
        evidence.append(_truncate(f"{name}: {value}" if regex is not None or value
                                  else f"{name} header"))
        matched[header] = value
    for label, regex in (sig.get("cookies") or {}).items():
        hit = next((c for c in cookies if regex.match(c)), None)
        if hit is None:
            continue
        score += STRONG if f"c:{label}" in strong else WEAK
        evidence.append(_truncate(f"cookie {hit}"))
    return score, evidence, matched


def _score_to_confidence(score: int, cap: Optional[str] = None) -> Optional[str]:
    if score <= 0:
        return None
    level = "High" if score >= 3 else "Medium" if score == 2 else "Low"
    if cap and CONFIDENCE_ORDER[level] > CONFIDENCE_ORDER[cap]:
        level = cap
    return level


def _parse_product(value: str) -> List[Tuple[str, Optional[str]]]:
    """
    Split a Server / X-Powered-By value into (product, version) pairs.

    "Apache/2.4.41 (Ubuntu)"     -> [("Apache", "2.4.41")]
    "Werkzeug/2.0 Python/3.9"    -> [("Werkzeug", "2.0"), ("Python", "3.9")]
    "ASP.NET"                    -> [("ASP.NET", None)]
    A version without any digit (e.g. "nginx/unknown") is dropped.
    """
    text = _COMMENT_RE.sub(" ", _clean(value, MAX_VALUE_LEN))
    out: List[Tuple[str, Optional[str]]] = []
    for token in re.split(r"[\s,;]+", text):
        m = _PRODUCT_RE.match(token)
        if not m:
            continue
        version = m.group(2)
        if version and not any(ch.isdigit() for ch in version):
            version = None
        out.append((m.group(1), version))
        if len(out) >= 10:
            break
    return out


def _version_in(value: str) -> Optional[str]:
    m = _VERSION_RE.search(value or "")
    return m.group(0)[:40] if m else None


def _sort_key(entry: Dict[str, object]) -> Tuple[int, str]:
    return (-CONFIDENCE_ORDER.get(entry["confidence"], 0), str(entry["name"]).lower())


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def fingerprint(headers: Mapping[str, str], set_cookies: Optional[Sequence[str]] = None,
                source_url: Optional[str] = None) -> Dict[str, object]:
    """
    Identify WAF/CDN products and technologies from one HTTP response.

    Pure function: no network, no I/O. Returns
        {
            "source_url": str|None, "error": None,
            "waf":          [{"name", "category", "confidence", "evidence": [...]}],
            "technologies": [{"name", "category", "version", "confidence", "evidence": [...]}],
            "disclosures":  [{"header", "value", "severity": "Low", "detail"}],
            "cookies":      [cookie names only],
        }
    """
    hdrs = _lower_headers(headers)
    cookies = _cookie_names(set_cookies, hdrs)

    waf: List[Dict[str, object]] = []
    for sig in WAF_SIGNATURES:
        score, evidence, _ = _match_signature(sig, hdrs, cookies)
        confidence = _score_to_confidence(score, sig.get("max_confidence"))
        if confidence:
            waf.append({"name": sig["name"], "category": sig["category"],
                        "confidence": confidence, "evidence": evidence})

    # Technologies come from two sources that are merged by name: product
    # tokens in Server / X-Powered-By, and the signature table.
    found: Dict[str, Dict[str, object]] = {}

    def add(name, category, points, evidence, version=None):
        entry = found.setdefault(name, {"name": name, "category": category, "version": None,
                                        "score": 0, "evidence": []})
        entry["score"] += points
        entry["evidence"].extend(e for e in evidence if e not in entry["evidence"])
        if version and not entry["version"]:
            entry["version"] = _truncate(version, 40)

    for header in PRODUCT_HEADERS:
        if header not in hdrs:
            continue
        name, value = hdrs[header]
        seen = set()
        for product, version in _parse_product(value):
            known = PRODUCTS.get(product.lower())
            if known and known[0] not in seen:   # each product once per header
                seen.add(known[0])
                add(known[0], known[1], STRONG, [_truncate(f"{name}: {value}")], version)

    generator_known = False
    for sig in TECH_SIGNATURES:
        score, evidence, matched = _match_signature(sig, hdrs, cookies)
        if not score:
            continue
        generator_known = generator_known or "x-generator" in matched
        version = next((_version_in(matched[h]) for h in sig.get("version_headers", ())
                        if h in matched and _version_in(matched[h])), None)
        add(sig["name"], sig["category"], score, evidence, version)

    # An unknown X-Generator (not WordPress/Drupal/Joomla) is still a useful hint.
    if "x-generator" in hdrs and not generator_known:
        name, value = hdrs["x-generator"]
        products = _parse_product(value)
        if products:
            add(_truncate(products[0][0], 40), "CMS/Generator", STRONG,
                [_truncate(f"{name}: {value}")], _version_in(value))

    technologies = []
    for entry in found.values():
        technologies.append({"name": entry["name"], "category": entry["category"],
                             "version": entry["version"],
                             "confidence": _score_to_confidence(entry["score"]),
                             "evidence": entry["evidence"]})

    disclosures = []
    for header in DISCLOSURE_HEADERS:
        hit = hdrs.get(header.lower())
        if hit and _VERSION_RE.search(hit[1]):
            disclosures.append({"header": header, "value": _truncate(hit[1]), "severity": "Low",
                                "detail": f"Version disclosed in {header} header"})

    return {
        "source_url": source_url,
        "error": None,
        "waf": sorted(waf, key=_sort_key),
        "technologies": sorted(technologies, key=_sort_key),
        "disclosures": disclosures,
        "cookies": cookies,
    }
