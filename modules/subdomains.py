"""
Multi-source subdomain enumeration, DNS brute-forcing and live-host probing.

Workflow:
    1. Passive: query four keyless sources concurrently (crt.sh, CertSpotter,
       AlienVault OTX, HackerTarget). A failing source is recorded and the
       others carry on. Every name remembers which source(s) reported it.
    2. Wildcard check: resolve a random label. If it answers, the domain has
       wildcard DNS, and brute-force hits that point at the wildcard IPs are
       discarded as false positives.
    3. Active: resolve a curated (or user-supplied) wordlist of prefixes.
    4. Resolve every candidate concurrently (A + CNAME via dnspython).
    5. Probe every live host over HTTPS (HTTP fallback) for status code,
       <title> and Server header.
"""

from __future__ import annotations

import html
import re
import socket
import time
import uuid
import warnings
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

import requests
import urllib3

try:
    import dns.exception
    import dns.rdatatype
    import dns.resolver
    HAVE_DNSPYTHON = True
except ImportError:  # pragma: no cover - falls back to the socket module
    HAVE_DNSPYTHON = False

from .http_utils import REQUEST_HEADERS, read_body

USER_AGENT = "AutoRecon-CLI/1.2 (+authorized security testing)"
PROBE_MAX_BODY = 65536         # decoded bytes read per probe (enough for <title>)
PROBE_BODY_DEADLINE = 10.0     # total seconds allowed to read one probe body

SOURCE_URLS = {
    "crt.sh": "https://crt.sh/?q=%25.{domain}&output=json",
    "CertSpotter": ("https://api.certspotter.com/v1/issuances?domain={domain}"
                    "&include_subdomains=true&expand=dns_names"),
    "AlienVault OTX": "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
    "HackerTarget": "https://api.hackertarget.com/hostsearch/?q={domain}",
}
BRUTEFORCE_SOURCE = "bruteforce"

# Curated high-value prefixes for active brute-forcing.
DEFAULT_WORDLIST: List[str] = [
    "www", "mail", "webmail", "autodiscover", "cpanel", "whm", "ftp", "sftp", "vpn",
    "remote", "citrix", "portal", "admin", "administrator", "login", "sso", "auth",
    "oauth", "api", "api-v1", "api-v2", "graphql", "rest", "dev", "development",
    "staging", "stage", "test", "testing", "qa", "uat", "beta", "demo", "sandbox",
    "preview", "prod", "production", "internal", "intranet", "corp", "app", "apps",
    "mobile", "m", "cdn", "static", "assets", "media", "img", "images", "files",
    "docs", "support", "help", "status", "monitor", "metrics", "grafana", "kibana",
    "elastic", "prometheus", "jenkins", "ci", "cd", "git", "gitlab", "bitbucket",
    "jira", "confluence", "wiki", "db", "database", "mysql", "postgres", "redis",
    "mongo", "backup", "backups", "old", "new", "legacy", "v1", "v2", "shop", "store",
    "pay", "payment", "billing", "crm", "erp", "hr", "cloud", "aws", "s3", "azure",
    "ns1", "ns2", "ns3", "mx", "mx1", "mx2", "smtp", "imap", "pop", "relay", "gateway",
    "proxy", "firewall", "waf", "edge", "node1", "server1",
]

_HOST_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$")
_LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$")
_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

StatusFn = Optional[Callable[[str], None]]


# --------------------------------------------------------------------------- #
# Passive sources
# --------------------------------------------------------------------------- #
def _http_get(url: str, timeout: float) -> requests.Response:
    return requests.get(url, timeout=timeout, headers={"User-Agent": USER_AGENT})


def _src_crtsh(domain: str, timeout: float) -> Iterable[str]:
    # crt.sh is often overloaded, so retry with a short backoff.
    last = "unknown error"
    for attempt in range(1, 3):
        try:
            resp = _http_get(SOURCE_URLS["crt.sh"].format(domain=domain), timeout)
            if resp.status_code == 200:
                if not resp.text.strip():
                    return []  # crt.sh sends an empty body when nothing matches
                data = resp.json()
                names: List[str] = []
                for entry in data if isinstance(data, list) else []:
                    raw = f"{entry.get('name_value', '')}\n{entry.get('common_name', '')}"
                    names.extend(raw.splitlines())
                return names
            last = f"HTTP {resp.status_code}"
        except ValueError:
            last = "invalid JSON"
        except requests.exceptions.Timeout:
            last = f"timed out after {timeout:g}s"
        except requests.exceptions.RequestException as exc:
            last = exc.__class__.__name__
        if attempt < 2:
            time.sleep(2)
    raise RuntimeError(last)


def _src_certspotter(domain: str, timeout: float) -> Iterable[str]:
    resp = _http_get(SOURCE_URLS["CertSpotter"].format(domain=domain), timeout)
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")
    names: List[str] = []
    for issuance in resp.json():
        names.extend(issuance.get("dns_names") or [])
    return names


def _src_otx(domain: str, timeout: float) -> Iterable[str]:
    resp = _http_get(SOURCE_URLS["AlienVault OTX"].format(domain=domain), timeout)
    if resp.status_code in (401, 403):
        raise RuntimeError(f"HTTP {resp.status_code}: rate-limited or key required")
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")
    return [rec.get("hostname", "") for rec in resp.json().get("passive_dns") or []]


def _src_hackertarget(domain: str, timeout: float) -> Iterable[str]:
    resp = _http_get(SOURCE_URLS["HackerTarget"].format(domain=domain), timeout)
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")
    text = resp.text.strip()
    # Errors come back as plain text with HTTP 200, e.g. "API count exceeded".
    if text and "," not in text.splitlines()[0]:
        if text.lower().startswith("no records"):
            return []
        raise RuntimeError(text.splitlines()[0][:80])
    return [line.split(",", 1)[0] for line in text.splitlines()]


SOURCES: Dict[str, Callable[[str, float], Iterable[str]]] = {
    "crt.sh": _src_crtsh,
    "CertSpotter": _src_certspotter,
    "AlienVault OTX": _src_otx,
    "HackerTarget": _src_hackertarget,
}


def normalize_hostname(name: str, domain: str) -> Optional[str]:
    """Lower-case, strip wildcards/dots, and keep only in-scope valid hosts."""
    name = (name or "").strip().lower().rstrip(".")
    while name.startswith("*."):
        name = name[2:]
    if not name or "*" in name or " " in name or "@" in name:
        return None
    if name != domain and not name.endswith("." + domain):
        return None
    return name if _HOST_RE.match(name) else None


def query_passive_sources(domain: str, timeout: float = 20.0) -> Tuple[Dict[str, Set[str]],
                                                                        Dict[str, Dict[str, object]]]:
    """
    Query every passive source concurrently.

    Returns ({hostname: {sources}}, {source: {"status", "count", "error"}}).
    """
    found: Dict[str, Set[str]] = {}
    status: Dict[str, Dict[str, object]] = {}

    def run(item):
        name, fn = item
        try:
            return name, list(fn(domain, timeout)), None
        except requests.exceptions.Timeout:
            return name, [], f"timed out after {timeout:g}s"
        except requests.exceptions.RequestException as exc:
            return name, [], f"connection error ({exc.__class__.__name__})"
        except ValueError:
            return name, [], "invalid JSON response"
        except Exception as exc:  # one broken source must never stop the others
            return name, [], str(exc) or exc.__class__.__name__

    with ThreadPoolExecutor(max_workers=len(SOURCES)) as pool:
        for name, raw_names, error in pool.map(run, SOURCES.items()):
            hosts = {h for h in (normalize_hostname(n, domain) for n in raw_names) if h}
            for host in hosts:
                found.setdefault(host, set()).add(name)
            status[name] = {"status": "error" if error else "ok", "count": len(hosts),
                            "error": error}
    return found, status


# --------------------------------------------------------------------------- #
# DNS
# --------------------------------------------------------------------------- #
def _make_resolver(timeout: float):
    if not HAVE_DNSPYTHON:
        return None
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    return resolver


def resolve_host(host: str, resolver) -> Dict[str, object]:
    """
    Resolve A records and the CNAME (if any) for `host`.

    Returns {"ips": [...], "cname": str|None}. A CNAME without A records is a
    "dangling" CNAME, which can indicate a subdomain takeover opportunity.
    """
    if resolver is None:  # dnspython missing: use the OS resolver
        try:
            canonical, _, ips = socket.gethostbyname_ex(host)
            return {"ips": sorted(ips), "cname": canonical if canonical != host else None}
        except (socket.gaierror, socket.herror, UnicodeError, OSError):
            return {"ips": [], "cname": None}

    ips: List[str] = []
    cname: Optional[str] = None
    try:
        answer = resolver.resolve(host, "A")
        ips = sorted({r.address for r in answer})
        for rrset in answer.response.answer:
            if rrset.rdtype == dns.rdatatype.CNAME:
                cname = str(next(iter(rrset)).target).rstrip(".")
                break
    except (dns.exception.DNSException, ValueError):
        pass  # NXDOMAIN, NoAnswer, timeouts, malformed names...

    if not ips and cname is None:
        try:
            answer = resolver.resolve(host, "CNAME")
            cname = str(next(iter(answer)).target).rstrip(".")
        except (dns.exception.DNSException, ValueError, StopIteration):
            pass
    return {"ips": ips, "cname": cname}


def detect_wildcard(domain: str, resolver) -> Dict[str, object]:
    """Resolve random labels; any answer (A or CNAME) means wildcard DNS."""
    ips: Set[str] = set()
    cnames: Set[str] = set()
    probes = [f"z9x8c7v6check{uuid.uuid4().hex[:8]}.{domain}" for _ in range(2)]
    for probe in probes:
        info = resolve_host(probe, resolver)
        ips.update(info["ips"])
        if info["cname"]:
            cnames.add(info["cname"])
    return {"detected": bool(ips or cnames), "ips": sorted(ips), "cnames": sorted(cnames),
            "probe": probes[0]}


def load_wordlist(path: Optional[str]) -> List[str]:
    """Read a wordlist (one prefix per line, '#' comments allowed)."""
    if not path:
        return list(DEFAULT_WORDLIST)
    words: List[str] = []
    seen: Set[str] = set()
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            word = line.split("#", 1)[0].strip().lower().strip(".")
            if word and _LABEL_RE.match(word) and word not in seen:
                seen.add(word)
                words.append(word)
    return words


# --------------------------------------------------------------------------- #
# HTTP probing
# --------------------------------------------------------------------------- #
def _clean_title(raw: bytes, limit: int = 40) -> str:
    match = _TITLE_RE.search(raw)
    if not match:
        return ""
    title = html.unescape(match.group(1).decode("utf-8", errors="replace"))
    title = " ".join(title.split())
    return title if len(title) <= limit else title[: limit - 1].rstrip() + "…"


def probe_http(host: str, timeout: float = 3.0) -> Dict[str, object]:
    """HTTPS first, HTTP fallback. Redirects are not followed (a 301 is reported)."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
                resp = requests.get(url, timeout=timeout, verify=False, allow_redirects=False,
                                    stream=True,
                                    headers={"User-Agent": USER_AGENT, **REQUEST_HEADERS})
            try:
                # Size- and time-bounded: a trickling or compressed body cannot
                # pin a probe worker or blow up memory.
                body, _ = read_body(resp, PROBE_MAX_BODY, PROBE_BODY_DEADLINE)
            except Exception:
                body = b""
            finally:
                resp.close()
            return {"url": url, "http_status": resp.status_code, "title": _clean_title(body),
                    "server": resp.headers.get("Server", "")[:60]}
        except requests.exceptions.RequestException:
            continue
    return {"url": None, "http_status": None, "title": "", "server": ""}


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def enumerate_subdomains(
    domain: str,
    wordlist: Optional[str] = None,
    bruteforce: bool = True,
    probe: bool = True,
    timeout: float = 20.0,
    dns_timeout: float = 3.0,
    http_timeout: float = 3.0,
    threads: int = 40,
    on_status: StatusFn = None,
) -> Dict[str, object]:
    """
    Enumerate, resolve and probe subdomains of `domain`.

    Returns:
        {
            "sources": {name: {"status", "count", "error"}},
            "wildcard": {"detected", "ips", "probe"},
            "bruteforce": {"enabled", "wordlist", "words", "found", "wildcard_filtered"},
            "error": None|str, "total_found": int, "total_resolved": int,
            "subdomains": [{"subdomain", "ip", "ips", "cname", "resolves",
                            "dangling_cname", "wildcard_match", "sources", "http_status", "url",
                            "title", "server"}],
        }
    Never raises for network problems.
    """
    say = on_status or (lambda _msg: None)
    result: Dict[str, object] = {
        "sources": {}, "wildcard": {"detected": False, "ips": [], "cnames": [], "probe": None},
        "bruteforce": {"enabled": bruteforce, "wordlist": wordlist or "built-in",
                       "words": 0, "found": 0, "wildcard_filtered": 0},
        "error": None, "total_found": 0, "total_resolved": 0, "subdomains": [],
    }

    say("Querying crt.sh, CertSpotter, AlienVault OTX and HackerTarget...")
    candidates, result["sources"] = query_passive_sources(domain, timeout)

    resolver = _make_resolver(dns_timeout)
    words: List[str] = []
    if bruteforce:
        say("Checking for wildcard DNS...")
        result["wildcard"] = detect_wildcard(domain, resolver)
        try:
            words = load_wordlist(wordlist)
        except OSError as exc:
            result["error"] = f"could not read wordlist {wordlist}: {exc}"
            words = []
        result["bruteforce"]["words"] = len(words)
    brute_hosts = {f"{w}.{domain}" for w in words}

    all_hosts = sorted(set(candidates) | brute_hosts)
    say(f"Resolving {len(all_hosts)} candidate host(s) (A + CNAME)...")
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        resolved = dict(zip(all_hosts, pool.map(lambda h: resolve_host(h, resolver), all_hosts)))

    wildcard_ips = set(result["wildcard"]["ips"])
    wildcard_cnames = set(result["wildcard"].get("cnames") or [])
    records: List[Dict[str, object]] = []
    for host in all_hosts:
        dns_info = resolved[host]
        sources = set(candidates.get(host, set()))
        live = bool(dns_info["ips"])
        on_wildcard = ((bool(wildcard_ips) and live and set(dns_info["ips"]) <= wildcard_ips)
                       or (bool(dns_info["cname"]) and dns_info["cname"] in wildcard_cnames))
        # A CNAME-only answer is a real DNS hit too: it is exactly the
        # dangling-CNAME (subdomain takeover) case, so it must not be dropped.
        if host in brute_hosts and (live or dns_info["cname"]):
            # A brute-force hit that only points at the wildcard is noise.
            if on_wildcard:
                if not sources:
                    result["bruteforce"]["wildcard_filtered"] += 1
                    continue
            else:
                sources.add(BRUTEFORCE_SOURCE)
        if not sources:
            continue  # brute-force miss
        records.append({
            "subdomain": host,
            "ip": dns_info["ips"][0] if dns_info["ips"] else None,
            "ips": dns_info["ips"],
            "cname": dns_info["cname"],
            "resolves": live,
            "dangling_cname": bool(dns_info["cname"]) and not live,
            "wildcard_match": on_wildcard,
            "sources": sorted(sources, key=lambda s: (s == BRUTEFORCE_SOURCE, s)),
            "http_status": None, "url": None, "title": "", "server": "",
        })
    result["bruteforce"]["found"] = sum(BRUTEFORCE_SOURCE in r["sources"] for r in records)

    live_records = [r for r in records if r["resolves"]]
    if probe and live_records:
        say(f"Probing {len(live_records)} live host(s) over HTTP/HTTPS...")
        with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
            for rec, info in zip(live_records,
                                 pool.map(lambda r: probe_http(r["subdomain"], http_timeout),
                                          live_records)):
                rec.update(info)

    records.sort(key=lambda r: (not r["resolves"], r["subdomain"]))
    result["subdomains"] = records
    result["total_found"] = len(records)
    result["total_resolved"] = len(live_records)

    failed = [n for n, s in result["sources"].items() if s["status"] == "error"]
    if len(failed) == len(SOURCES) and not records:
        result["error"] = result["error"] or "all passive sources failed and no host was found"
    return result
