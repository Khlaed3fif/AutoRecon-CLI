"""
HTTP security header auditing.

Fetches the target over HTTPS (falling back to HTTP), tolerating invalid
TLS certificates, and checks for the presence of key security headers.
"""

from __future__ import annotations

import time
import warnings
from typing import Dict, List, Optional
from urllib.parse import urljoin

import requests
import urllib3

USER_AGENT = "AutoRecon-CLI/1.0 (+authorized security testing)"
MAX_REDIRECTS = 10
FETCH_DEADLINE = 30.0          # total seconds for the whole redirect chain

# Header name -> (severity if missing, short description of what it protects)
SECURITY_HEADERS: Dict[str, Dict[str, str]] = {
    "Strict-Transport-Security": {
        "severity": "High",
        "description": "Forces browsers to use HTTPS, preventing protocol downgrade and cookie hijacking.",
    },
    "Content-Security-Policy": {
        "severity": "High",
        "description": "Restricts content sources, mitigating XSS and data injection attacks.",
    },
    "X-Frame-Options": {
        "severity": "Medium",
        "description": "Prevents the page from being framed, mitigating clickjacking.",
    },
    "X-Content-Type-Options": {
        "severity": "Medium",
        "description": "Stops MIME-type sniffing (expected value: nosniff).",
    },
    "Referrer-Policy": {
        "severity": "Low",
        "description": "Controls how much referrer information is leaked to other sites.",
    },
    "Permissions-Policy": {
        "severity": "Low",
        "description": "Restricts access to browser features such as camera, mic and geolocation.",
    },
}


def _follow(url: str, timeout: float, verify: bool) -> "requests.Response":
    """
    GET `url`, following redirects by hand, and return the final response.

    Only the status line and headers are needed, so every response is
    streamed and closed without reading its body: a huge, endless or
    compressed body from the target can never be buffered in memory. The
    whole redirect chain must also finish within FETCH_DEADLINE seconds.
    """
    stop_at = time.monotonic() + FETCH_DEADLINE
    for _ in range(MAX_REDIRECTS + 1):
        resp = requests.get(url, timeout=timeout, allow_redirects=False, stream=True,
                            verify=verify, headers={"User-Agent": USER_AGENT})
        resp.close()  # never read the body
        location = resp.headers.get("Location")
        if not (resp.is_redirect and location):
            return resp
        if time.monotonic() >= stop_at:
            raise requests.exceptions.Timeout(
                f"redirect chain exceeded the {FETCH_DEADLINE:.0f}s total deadline")
        url = urljoin(resp.url, location)
    raise requests.exceptions.TooManyRedirects(f"more than {MAX_REDIRECTS} redirects")


MAX_SET_COOKIES = 50


def _set_cookie_list(resp) -> List[str]:
    """
    Every Set-Cookie line of the response, one string per cookie.

    dict(resp.headers) merges repeated Set-Cookie headers into one
    comma-joined string, and Expires dates contain commas too, so cookie
    names cannot be recovered reliably from it. urllib3 keeps the separate
    lines in resp.raw.headers. Test doubles (or other clients) may have no
    raw headers, so any failure just yields an empty list.
    """
    try:
        raw_headers = getattr(getattr(resp, "raw", None), "headers", None)
        getlist = getattr(raw_headers, "getlist", None)
        if getlist is None:
            return []
        return [str(line) for line in getlist("Set-Cookie")][:MAX_SET_COOKIES]
    except Exception:
        return []


def _fetch(url: str, timeout: int) -> Dict[str, object]:
    """
    GET a URL and return response metadata.

    On an SSL verification error the request is retried with verification
    disabled, and the problem is recorded rather than aborting the audit.
    """
    ssl_error: Optional[str] = None
    try:
        resp = _follow(url, timeout, verify=True)
    except requests.exceptions.SSLError as exc:
        ssl_error = f"SSL verification failed: {exc.__class__.__name__}"
        # Suppress the InsecureRequestWarning only for this deliberate retry.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
            resp = _follow(url, timeout, verify=False)

    return {
        "requested_url": url,
        "final_url": resp.url,
        "status_code": resp.status_code,
        "headers": dict(resp.headers),
        "set_cookies": _set_cookie_list(resp),
        "ssl_error": ssl_error,
    }


def audit_headers(domain: str, timeout: int = 10) -> Dict[str, object]:
    """
    Audit security headers for `domain`.

    Tries https:// first and falls back to http://. Returns:
        {
            "url": str|None, "final_url": str|None, "status_code": int|None,
            "ssl_error": str|None, "error": str|None,
            "present": [{"header", "value", "severity"}],
            "missing": [{"header", "severity", "description"}],
            "score": "x/6",
            "all_headers": {...},
            "set_cookies": [raw Set-Cookie lines, max 50],
        }
    """
    report: Dict[str, object] = {
        "url": None,
        "final_url": None,
        "status_code": None,
        "ssl_error": None,
        "error": None,
        "present": [],
        "missing": [],
        "score": None,
        "all_headers": {},
        "set_cookies": [],
    }

    errors: List[str] = []
    response = None
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        try:
            response = _fetch(url, timeout)
            break
        except requests.exceptions.Timeout:
            errors.append(f"{scheme}: timed out after {timeout}s")
        except requests.exceptions.ConnectionError as exc:
            errors.append(f"{scheme}: connection error ({exc.__class__.__name__})")
        except requests.exceptions.RequestException as exc:
            errors.append(f"{scheme}: {exc}")

    if response is None:
        report["error"] = "; ".join(errors) or "no response"
        return report

    report.update({
        "url": response["requested_url"],
        "final_url": response["final_url"],
        "status_code": response["status_code"],
        "ssl_error": response["ssl_error"],
        "all_headers": response["headers"],
        "set_cookies": response.get("set_cookies") or [],
    })
    if errors:
        # e.g. HTTPS failed but HTTP worked: worth surfacing.
        report["error"] = "; ".join(errors)

    # requests' header dict is case-insensitive, but we copied it into a plain
    # dict, so build a lowercase lookup for matching.
    lookup = {k.lower(): v for k, v in response["headers"].items()}

    for header, meta in SECURITY_HEADERS.items():
        value = lookup.get(header.lower())
        if value is not None:
            report["present"].append({
                "header": header,
                "value": value,
                "severity": meta["severity"],
            })
        else:
            report["missing"].append({
                "header": header,
                "severity": meta["severity"],
                "description": meta["description"],
            })

    report["score"] = f"{len(report['present'])}/{len(SECURITY_HEADERS)}"
    return report
