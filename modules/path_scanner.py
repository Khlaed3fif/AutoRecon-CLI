"""
Sensitive path, file and directory discovery.

Workflow:
    1. Pick a working base URL (https first, http fallback) unless given.
    2. Soft-404 baseline: request two random paths that cannot exist and
       record their status code and body size. Any later response with the
       same status and a size within +/-5% is treated as the site's
       "not found" page and dropped.
    3. Probe every wordlist path concurrently without following redirects,
       so the exact 301/302 target is captured.
    4. Keep responses whose status is in the allowed set, and describe each
       one: status text, size, MIME type, title / snippet / redirect target,
       severity and risk note.
"""

from __future__ import annotations

import html
import re
import uuid
import warnings
from concurrent.futures import ThreadPoolExecutor
from http import HTTPStatus
from typing import Callable, Dict, Iterable, List, Optional, Tuple

import requests
import urllib3

from .http_utils import REQUEST_HEADERS, parse_content_length, read_body

USER_AGENT = "AutoRecon-CLI/1.3 (+authorized security testing)"
DEFAULT_STATUS_CODES = [200, 201, 204, 301, 302, 307, 308, 401, 403, 405, 500]
DEFAULT_THREADS = 25
MAX_BODY = 256 * 1024          # decoded bytes kept per response (title, snippet, size)
BODY_DEADLINE = 15.0           # total seconds allowed to read one response body
SOFT404_TOLERANCE = 0.05       # +/-5% body size counts as "same page"
REDIRECT_CODES = {301, 302, 303, 307, 308}

_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")
# "KEY=value", "export KEY=value", "key: value" -> keep only the key name.
_SECRET_KEY_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][\w.\-]{0,40})\s*([=:])")
REDACTED = "(content redacted)"
REDACT_PATHS = {"/.htpasswd", "/.aws/credentials", "/.npmrc", "/.bash_history",
                "/config.yml", "/config.yaml", "/config.json", "/appsettings.json",
                "/docker-compose.yml", "/settings.py"}

# --------------------------------------------------------------------------- #
# Built-in wordlist: category -> [(path, severity if exposed (200), risk note)]
# --------------------------------------------------------------------------- #
_CATALOG: Dict[str, List[Tuple[str, str, str]]] = {
    "Secrets & Configs": [
        ("/.env", "High", "Environment file: database passwords, API keys and secrets."),
        ("/.env.local", "High", "Local environment file with secrets."),
        ("/.env.production", "High", "Production environment file with live secrets."),
        ("/.env.backup", "High", "Backup of the environment file with secrets."),
        ("/.git/config", "High", "Git metadata exposed: full source code can often be downloaded."),
        ("/.git/HEAD", "High", "Git repository exposed: source code can be reconstructed."),
        ("/.gitignore", "Low", "Reveals file and directory names used by the project."),
        ("/.svn/entries", "High", "Subversion metadata exposed: source code disclosure."),
        ("/config.php", "Medium", "Application config; harmless only if PHP executes it."),
        ("/config.json", "High", "JSON configuration may contain credentials or keys."),
        ("/configuration.php", "Medium", "Joomla-style config; harmless only if PHP executes it."),
        ("/settings.py", "High", "Django settings may contain SECRET_KEY and DB credentials."),
        ("/web.config", "High", "IIS/ASP.NET config may contain connection strings."),
        ("/.htaccess", "Medium", "Apache rules reveal rewrites, auth and internal paths."),
        ("/.htpasswd", "High", "Password hashes for HTTP basic auth."),
        ("/docker-compose.yml", "High", "Service layout, images and often credentials."),
        ("/Dockerfile", "Medium", "Build steps, base images and sometimes secrets."),
        ("/package.json", "Low", "Dependency list helps find vulnerable packages."),
        ("/composer.json", "Low", "PHP dependency list helps find vulnerable packages."),
    ],
    "Admin & Auth": [
        ("/admin", "Medium", "Administrative interface reachable from the internet."),
        ("/administrator", "Medium", "Administrative interface (Joomla-style)."),
        ("/admin/login", "Medium", "Admin login page: brute-force / credential-stuffing target."),
        ("/admin.php", "Medium", "Admin script reachable from the internet."),
        ("/login", "Low", "Login page: credential-stuffing target."),
        ("/signin", "Low", "Sign-in page: credential-stuffing target."),
        ("/dashboard", "Medium", "Dashboard may expose data without authentication."),
        ("/panel", "Medium", "Control panel reachable from the internet."),
        ("/cpanel", "Medium", "Hosting control panel exposed."),
        ("/wp-admin", "Low", "WordPress admin area (confirms WordPress)."),
        ("/wp-login.php", "Low", "WordPress login: brute-force target."),
        ("/phpmyadmin", "High", "phpMyAdmin exposed: direct database access."),
        ("/pma", "High", "phpMyAdmin alias exposed: direct database access."),
        ("/manager/html", "High", "Tomcat Manager: deploys WAR files (remote code execution)."),
        ("/portal", "Low", "Portal entry point."),
        ("/console", "High", "Web console may allow code execution."),
        ("/auth", "Low", "Authentication endpoint."),
        ("/sso", "Low", "Single sign-on endpoint."),
        ("/user/login", "Low", "User login page (Drupal-style)."),
    ],
    "APIs & Docs": [
        ("/api", "Low", "API root; may list endpoints."),
        ("/api/v1", "Low", "Versioned API endpoint."),
        ("/api/v2", "Low", "Versioned API endpoint."),
        ("/swagger", "Medium", "API documentation maps every endpoint."),
        ("/swagger-ui.html", "Medium", "Swagger UI maps every endpoint and allows test calls."),
        ("/swagger.json", "Medium", "OpenAPI spec maps every endpoint and parameter."),
        ("/openapi.json", "Medium", "OpenAPI spec maps every endpoint and parameter."),
        ("/api-docs", "Medium", "API documentation maps every endpoint."),
        ("/graphql", "Medium", "GraphQL endpoint; check whether introspection is enabled."),
        ("/graphiql", "Medium", "GraphiQL IDE allows schema browsing and queries."),
        ("/v1", "Low", "Versioned API endpoint."),
        ("/v2", "Low", "Versioned API endpoint."),
        ("/health", "Info", "Health check endpoint."),
        ("/status", "Low", "Status page may disclose versions or internals."),
        ("/metrics", "Medium", "Metrics (e.g. Prometheus) disclose internal details."),
        ("/actuator", "Medium", "Spring Boot Actuator lists management endpoints."),
        ("/actuator/env", "High", "Actuator env dumps configuration and secrets."),
        ("/actuator/health", "Info", "Spring Boot health endpoint."),
    ],
    "Backups & Logs": [
        ("/backup", "Medium", "Backup directory may hold archives or dumps."),
        ("/backups", "Medium", "Backup directory may hold archives or dumps."),
        ("/backup.zip", "High", "Backup archive: source code, configs or data."),
        ("/backup.tar.gz", "High", "Backup archive: source code, configs or data."),
        ("/backup.sql", "High", "Database dump: user data and password hashes."),
        ("/dump.sql", "High", "Database dump: user data and password hashes."),
        ("/db.sql", "High", "Database dump: user data and password hashes."),
        ("/database.sql", "High", "Database dump: user data and password hashes."),
        ("/site.zip", "High", "Site archive: full source code."),
        ("/www.zip", "High", "Web-root archive: full source code."),
        ("/old", "Low", "Old content often runs outdated, vulnerable code."),
        ("/archive", "Low", "Archived content may be outdated or sensitive."),
        ("/logs", "Medium", "Log directory may expose requests, tokens or errors."),
        ("/error.log", "Medium", "Error log discloses paths, queries and stack traces."),
        ("/access.log", "Medium", "Access log discloses visitors, URLs and tokens."),
        ("/debug.log", "Medium", "Debug log discloses internals and sometimes secrets."),
    ],
    "Info Disclosure": [
        ("/robots.txt", "Info", "Disallow entries may reveal hidden paths."),
        ("/sitemap.xml", "Info", "Lists site URLs; maps the attack surface."),
        ("/.well-known/security.txt", "Info", "Security contact information (good practice)."),
        ("/crossdomain.xml", "Low", "Flash cross-domain policy; check for allow-access-from *."),
        ("/phpinfo.php", "Medium", "phpinfo() discloses PHP version, modules, paths and env vars."),
        ("/info.php", "Medium", "Likely phpinfo(): discloses configuration."),
        ("/test.php", "Low", "Leftover test script."),
        ("/server-status", "Medium", "Apache mod_status discloses live requests and clients."),
        ("/server-info", "Medium", "Apache mod_info discloses full server configuration."),
        ("/readme.html", "Low", "Readme discloses software and often its version."),
        ("/README.md", "Low", "Readme discloses software and often its version."),
        ("/changelog.txt", "Low", "Changelog discloses the exact software version."),
        ("/license.txt", "Info", "License file identifies the software in use."),
    ],
    "Directories & Uploads": [
        ("/uploads", "Low", "Upload directory; check listing and executable uploads."),
        ("/upload", "Low", "Upload endpoint or directory."),
        ("/files", "Low", "File directory may allow listing."),
        ("/media", "Info", "Media directory."),
        ("/assets", "Info", "Static assets directory."),
        ("/static", "Info", "Static files directory."),
        ("/tmp", "Medium", "Temporary files may contain sensitive leftovers."),
        ("/temp", "Medium", "Temporary files may contain sensitive leftovers."),
        ("/private", "Medium", "Directory named private is reachable."),
        ("/secret", "Medium", "Directory named secret is reachable."),
        ("/internal", "Medium", "Internal area reachable from the internet."),
        ("/dev", "Medium", "Development area often lacks hardening."),
        ("/staging", "Medium", "Staging area often lacks hardening."),
        ("/test", "Low", "Test area may run debug code."),
        ("/cgi-bin", "Low", "CGI directory; legacy scripts are frequent targets."),
        ("/includes", "Low", "Include files may be readable as source."),
        ("/inc", "Low", "Include files may be readable as source."),
        ("/vendor", "Low", "Third-party code; may expose vulnerable libraries."),
    ],
}

# Additional high-value entries beyond the core list above.
_CATALOG["Secrets & Configs"] += [
    ("/.env.dev", "High", "Development environment file with secrets."),
    ("/.env.example", "Low", "Example env file reveals which secrets the app uses."),
    ("/.git/index", "High", "Git index exposed: file list and source reconstruction."),
    ("/.git/logs/HEAD", "Medium", "Git log exposes commit history, authors and e-mails."),
    ("/.DS_Store", "Low", "macOS metadata lists files and folders in the directory."),
    ("/config.yml", "High", "YAML configuration may contain credentials."),
    ("/config.yaml", "High", "YAML configuration may contain credentials."),
    ("/appsettings.json", "High", ".NET settings may contain connection strings and keys."),
    ("/wp-config.php.bak", "High", "WordPress config backup: database credentials in clear text."),
    ("/config.php.bak", "High", "Config backup served as plain text: credentials."),
    ("/.aws/credentials", "High", "AWS access keys."),
    ("/.npmrc", "High", "npm config may contain registry auth tokens."),
    ("/.bash_history", "High", "Shell history may contain passwords and commands."),
    ("/id_rsa", "High", "SSH private key."),
]
_CATALOG["Admin & Auth"] += [
    ("/admin/index.php", "Medium", "Admin script reachable from the internet."),
    ("/adminer.php", "High", "Adminer database UI exposed: direct database access."),
    ("/login.php", "Low", "Login page: credential-stuffing target."),
    ("/wp-json/wp/v2/users", "Medium", "WordPress REST API leaks usernames."),
    ("/jenkins", "High", "Jenkins CI may allow script console / code execution."),
    ("/user", "Low", "User area."),
    ("/register", "Low", "Open registration may allow account creation."),
]
_CATALOG["APIs & Docs"] += [
    ("/api/swagger.json", "Medium", "OpenAPI spec maps every endpoint and parameter."),
    ("/v2/api-docs", "Medium", "Springfox API docs map every endpoint."),
    ("/v3/api-docs", "Medium", "springdoc API docs map every endpoint."),
    ("/actuator/mappings", "Medium", "Actuator lists every route in the application."),
    ("/actuator/heapdump", "High", "JVM heap dump: secrets, sessions and data in memory."),
    ("/api/graphql", "Medium", "GraphQL endpoint; check whether introspection is enabled."),
    ("/.well-known/openid-configuration", "Info", "OpenID Connect discovery document."),
    ("/debug", "Medium", "Debug endpoint may expose internals."),
    ("/trace", "Medium", "Trace endpoint may expose recent requests and headers."),
]
_CATALOG["Backups & Logs"] += [
    ("/backup.tar", "High", "Backup archive: source code, configs or data."),
    ("/backup.rar", "High", "Backup archive: source code, configs or data."),
    ("/db.zip", "High", "Zipped database dump."),
    ("/database.zip", "High", "Zipped database dump."),
    ("/site.tar.gz", "High", "Site archive: full source code."),
    ("/index.php.bak", "High", "PHP source backup served as plain text."),
    ("/log", "Medium", "Log directory may expose requests, tokens or errors."),
    ("/log.txt", "Medium", "Log file discloses internals."),
]
_CATALOG["Info Disclosure"] += [
    ("/humans.txt", "Info", "Team and technology information."),
    ("/elmah.axd", "High", "ELMAH error log: stack traces, cookies and session data."),
    ("/trace.axd", "High", "ASP.NET trace: full request details including cookies."),
    ("/CHANGELOG.md", "Low", "Changelog discloses the exact software version."),
    ("/install.php", "High", "Installer still reachable: may allow re-installation/takeover."),
    ("/setup.php", "High", "Setup script still reachable: may allow reconfiguration."),
]
_CATALOG["Directories & Uploads"] += [
    ("/download", "Low", "Download directory may allow listing."),
    ("/downloads", "Low", "Download directory may allow listing."),
    ("/data", "Medium", "Data directory may expose raw files."),
    ("/conf", "Medium", "Configuration directory."),
    ("/config", "Medium", "Configuration directory or endpoint."),
    ("/scripts", "Low", "Script directory may allow listing."),
]

PATH_RULES: Dict[str, Dict[str, str]] = {
    path: {"category": cat, "severity": sev, "risk": risk}
    for cat, entries in _CATALOG.items() for path, sev, risk in entries
}
DEFAULT_PATHS: List[str] = list(PATH_RULES)

# Content checks for files whose 200 response is easy to fake.
SIGNATURES: Dict[str, Callable[[bytes], bool]] = {
    "/.git/config": lambda b: b"[core]" in b,
    "/.git/HEAD": lambda b: b.startswith(b"ref:") or bool(re.match(rb"^[0-9a-f]{40}", b)),
    "/.svn/entries": lambda b: b"<html" not in b[:500].lower(),
    "/.htpasswd": lambda b: b":" in b and b"<html" not in b[:500].lower(),
    "/backup.zip": lambda b: b.startswith(b"PK"),
    "/site.zip": lambda b: b.startswith(b"PK"),
    "/www.zip": lambda b: b.startswith(b"PK"),
    "/backup.tar.gz": lambda b: b.startswith(b"\x1f\x8b"),
    "/phpinfo.php": lambda b: b"phpinfo" in b.lower() or b"php version" in b.lower(),
    "/info.php": lambda b: b"phpinfo" in b.lower() or b"php version" in b.lower(),
}
SIGNATURES.update({
    "/.git/index": lambda b: b.startswith(b"DIRC"),
    "/.DS_Store": lambda b: b"Bud1" in b[:16],
    "/id_rsa": lambda b: b"PRIVATE KEY" in b,
    "/.aws/credentials": lambda b: b"aws_access_key_id" in b.lower(),
    "/db.zip": lambda b: b.startswith(b"PK"),
    "/database.zip": lambda b: b.startswith(b"PK"),
    "/site.tar.gz": lambda b: b.startswith(b"\x1f\x8b"),
    "/backup.rar": lambda b: b.startswith(b"Rar!"),
    "/index.php.bak": lambda b: b"<?php" in b,
    "/wp-config.php.bak": lambda b: b"DB_PASSWORD" in b or b"<?php" in b,
    "/config.php.bak": lambda b: b"<?php" in b,
})
for _p in ("/.env", "/.env.local", "/.env.production", "/.env.backup", "/.env.dev"):
    SIGNATURES[_p] = lambda b: b"=" in b and b"<html" not in b[:500].lower()
for _p in ("/backup.sql", "/dump.sql", "/db.sql", "/database.sql"):
    SIGNATURES[_p] = lambda b: b"<html" not in b[:500].lower() and any(
        k in b.upper() for k in (b"CREATE TABLE", b"INSERT INTO", b"-- MYSQL", b"DROP TABLE"))


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def human_size(n: Optional[int]) -> str:
    if n is None:
        return "-"
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def status_text(code: int, reason: str = "") -> str:
    try:
        phrase = HTTPStatus(code).phrase
    except ValueError:
        phrase = reason or ""
    return f"{code} {phrase}".strip()


def _clean(text: str, limit: int = 45) -> str:
    text = " ".join(html.unescape(text).split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _snippet(body: bytes, content_type: str, limit: int = 45) -> str:
    """HTML <title>, else the first readable line of the body."""
    match = _TITLE_RE.search(body)
    if match:
        title = _clean(match.group(1).decode("utf-8", errors="replace"), limit)
        if title:
            return title
    if body.startswith(b"PK"):
        return "ZIP archive"
    if body.startswith(b"\x1f\x8b"):
        return "gzip archive"
    if content_type and not content_type.startswith(("text/", "application/json",
                                                     "application/xml", "application/javascript")):
        if b"\x00" in body[:512]:
            return f"binary data ({content_type})"
    text = body[:4096].decode("utf-8", errors="replace")
    text = _TAG_RE.sub(" ", text)
    for line in text.splitlines():
        line = "".join(ch for ch in line if ch.isprintable()).strip()
        if line:
            return _clean(line, limit)
    return "(empty body)"


def _redact(detail: str) -> str:
    """
    Hide the whole secret value of a snippet from a secret-bearing file.

    'DB_PASSWORD="a b c"' -> 'DB_PASSWORD=***' and 'Authorization: Bearer x' ->
    'Authorization: ***'. A line without a key name (a shell command, JSON,
    a PEM block...) is replaced entirely, since any part of it may be secret.
    """
    match = _SECRET_KEY_RE.match(detail)
    if match:
        return f"{match.group(1)}{match.group(2)}***"
    return REDACTED


def _get(url: str, timeout: float) -> Dict[str, object]:
    """GET without redirects; read up to MAX_BODY bytes and measure the size."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
        resp = requests.get(url, timeout=timeout, allow_redirects=False, verify=False,
                            stream=True, headers={"User-Agent": USER_AGENT, **REQUEST_HEADERS})
    try:
        body, truncated = read_body(resp, MAX_BODY, BODY_DEADLINE)
    except Exception:
        body, truncated = b"", False
    finally:
        resp.close()

    # The header is target-controlled: only trust a sane ASCII number.
    header_len = parse_content_length(resp.headers.get("Content-Length"))
    size = header_len if truncated and header_len is not None else len(body)
    return {
        "status": resp.status_code, "reason": resp.reason or "", "body": body, "size": size,
        "size_capped": truncated and header_len is None,
        "content_type": (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower(),
        "location": resp.headers.get("Location"),
    }


def _is_soft404(resp: Dict[str, object], baseline: List[Dict[str, object]]) -> bool:
    for base in baseline:
        if resp["status"] != base["status_code"]:
            continue
        b_size, r_size = base["size"], resp["size"]
        if b_size == 0:
            if r_size == 0:
                return True
        elif abs(r_size - b_size) <= b_size * SOFT404_TOLERANCE:
            return True
    return False


def load_path_wordlist(path: Optional[str]) -> List[str]:
    """Read a custom wordlist; every entry gets a leading '/'. '#' starts a comment."""
    if not path:
        return list(DEFAULT_PATHS)
    seen, paths = set(), []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            entry = line.split()[0]  # ignore trailing comments / extra columns
            if not entry.startswith("/"):
                entry = "/" + entry
            if entry not in seen:
                seen.add(entry)
                paths.append(entry)
    return paths


def _classify(path: str, resp: Dict[str, object]) -> Dict[str, object]:
    """Severity, risk note and response detail for one kept response."""
    rule = PATH_RULES.get(path, {"severity": "Low", "risk": "Path from custom wordlist.",
                                 "category": "Custom"})
    code = resp["status"]
    base_sev, risk = rule["severity"], rule["risk"]

    if code in REDIRECT_CODES:
        detail = f"Redirect -> {resp['location'] or '?'}"
        return {"severity": "Info", "risk_note": f"Redirects. {risk}", "response_detail": detail}
    if code in (401, 403):
        sev = "Low" if base_sev in ("High", "Medium") else "Info"
        return {"severity": sev, "risk_note": f"Exists but access is denied. {risk}",
                "response_detail": "Access Restricted"}
    secret_path = path in REDACT_PATHS or path.startswith("/.env")
    if code == 500:
        detail = _snippet(resp["body"], resp["content_type"])
        return {"severity": "Low", "risk_note": "Server error; may leak stack traces. " + risk,
                "response_detail": _redact(detail) if secret_path else detail}
    if code == 405:
        return {"severity": "Info", "risk_note": "Endpoint exists but GET is not allowed. " + risk,
                "response_detail": "Method Not Allowed"}
    if code == 204:
        return {"severity": "Info", "risk_note": risk, "response_detail": "(no content)"}

    detail = _snippet(resp["body"], resp["content_type"])
    if secret_path:
        # Prove the exposure without copying the secret into reports.
        detail = _redact(detail)
    check = SIGNATURES.get(path)
    if check and not check(resp["body"]):
        return {"severity": "Info",
                "risk_note": "HTTP 200, but the content does not look like the expected file.",
                "response_detail": detail}
    return {"severity": base_sev, "risk_note": risk, "response_detail": detail}


def _pick_base(domain: str, timeout: float) -> Tuple[Optional[str], Optional[str]]:
    errors = []
    for scheme in ("https", "http"):
        base = f"{scheme}://{domain}"
        try:
            _get(base + "/", timeout)
            return base, None
        except requests.exceptions.RequestException as exc:
            errors.append(f"{scheme}: {exc.__class__.__name__}")
    return None, "; ".join(errors)


# --------------------------------------------------------------------------- #
# Main entry point
# --------------------------------------------------------------------------- #
def scan_paths(
    domain: str,
    base_url: Optional[str] = None,
    wordlist: Optional[str] = None,
    status_codes: Optional[Iterable[int]] = None,
    threads: int = DEFAULT_THREADS,
    timeout: float = 8.0,
    on_progress: Optional[Callable[[], None]] = None,
) -> Dict[str, object]:
    """
    Brute-force paths on the target.

    Returns:
        {
            "base_url", "error", "wordlist", "status_codes", "total_paths",
            "baseline": [{"path", "status_code", "size"}],
            "soft404_filtered": int, "errors": int,
            "results": [{"path", "url", "status_code", "status_text", "size",
                         "size_human", "content_type", "response_detail",
                         "location", "category", "severity", "risk_note"}],
            "findings": [results with severity above Info],
        }
    Raises OSError if a custom wordlist cannot be read.
    """
    allowed = sorted(set(status_codes or DEFAULT_STATUS_CODES))
    paths = load_path_wordlist(wordlist)
    report: Dict[str, object] = {
        "base_url": None, "error": None, "wordlist": wordlist or "built-in",
        "status_codes": allowed, "total_paths": len(paths), "baseline": [],
        "soft404_filtered": 0, "errors": 0, "results": [], "findings": [],
    }

    base = base_url.rstrip("/") if base_url else None
    if not base:
        base, err = _pick_base(domain, timeout)
        if not base:
            report["error"] = err or "target not reachable over HTTP(S)"
            return report
    report["base_url"] = base

    # Soft-404 baseline from two random paths (one plain, one .php).
    tag = uuid.uuid4().hex[:6]
    for probe in (f"/z9x8c7v6_nonexistent_test_{tag}", f"/q1w2e3r4_nonexistent_test_{tag}.php"):
        try:
            resp = _get(base + probe, timeout)
            report["baseline"].append({"path": probe, "status_code": resp["status"],
                                       "size": resp["size"]})
        except requests.exceptions.RequestException:
            pass
    baseline = report["baseline"]

    def probe_one(path: str):
        try:
            resp = _get(base + path, timeout)
        except requests.exceptions.RequestException:
            resp = None
        if on_progress:
            on_progress()
        return path, resp

    kept: List[Dict[str, object]] = []
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        for path, resp in pool.map(probe_one, paths):
            if resp is None:
                report["errors"] += 1
                continue
            if resp["status"] not in allowed:
                continue
            if _is_soft404(resp, baseline):
                report["soft404_filtered"] += 1
                continue
            info = _classify(path, resp)
            size_h = human_size(resp["size"]) + ("+" if resp["size_capped"] else "")
            kept.append({
                "path": path,
                "url": base + path,
                "status_code": resp["status"],
                "status_text": status_text(resp["status"], resp["reason"]),
                "size": resp["size"],
                "size_human": size_h,
                "content_type": resp["content_type"] or "-",
                "response_detail": info["response_detail"],
                "location": resp["location"],
                "category": PATH_RULES.get(path, {}).get("category", "Custom"),
                "severity": info["severity"],
                "risk_note": info["risk_note"],
            })

    rank = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    kept.sort(key=lambda r: (rank[r["severity"]], r["path"]))
    report["results"] = kept
    report["findings"] = [r for r in kept if r["severity"] != "Info"]
    return report


# Backwards-compatible name used by older callers.
SENSITIVE_PATHS = PATH_RULES
