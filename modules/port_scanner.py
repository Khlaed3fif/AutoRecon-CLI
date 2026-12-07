"""
Multi-threaded TCP connect scanner with multi-stage banner grabbing.

A full TCP handshake (connect scan) is used, so no raw sockets or admin
privileges are required. Every open port goes through up to four stages
to identify the service behind it:

    1. Passive read   - wait ~0.8s for a greeting (SSH, FTP, SMTP, POP3,
                        IMAP, MySQL...). Binary greetings are reduced to
                        their readable ASCII version string.
    2. Implicit TLS   - ports 465/993/995 speak TLS from the first byte, so
                        the socket is wrapped before the passive read.
    3. Active probing - silent or web ports get an HTTP HEAD request (over
                        TLS for 443/8443, or as a fallback); the Server and
                        X-Powered-By headers are combined into one banner,
                        e.g. "nginx/1.24.0 (PHP/8.2)". Redis gets PING.
    4. Generic nudge  - "\\r\\n\\r\\n" as a last resort for chatty services
                        that only answer after receiving input.
"""

from __future__ import annotations

import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List, Optional, Tuple

DEFAULT_PORTS = "21,22,25,53,80,110,143,443,445,3306,3389,8080,8443"
DEFAULT_TIMEOUT = 1.5
PASSIVE_READ_TIMEOUT = 0.8
HTTP_PROBE_DEADLINE = 8.0      # total seconds to read the headers of one HEAD probe

# Well-known service names for common ports.
COMMON_SERVICES: Dict[int, str] = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 67: "dhcp", 69: "tftp", 80: "http", 110: "pop3",
    111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap",
    443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission",
    631: "ipp", 636: "ldaps", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker",
    3000: "http-alt", 3306: "mysql", 3389: "rdp", 5000: "http-alt",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http-alt",
    8080: "http-proxy", 8443: "https-alt", 8888: "http-alt",
    9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}

# Ports that speak TLS immediately (no STARTTLS negotiation).
IMPLICIT_TLS_PORTS = {465, 993, 995}
# Web ports that never greet first: skip the passive read and probe directly.
HTTP_PROBE_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8443}
# Web ports where the HTTP probe is sent over TLS first.
HTTPS_PORTS = {443, 8443}
REDIS_PORTS = {6379}

_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{3,}")
_VERSION_LIKE = re.compile(r"\d+\.\d+")


def parse_ports(spec: str) -> List[int]:
    """
    Parse a port specification such as "22,80,443" or "20-25,80".

    Raises ValueError on malformed input or out-of-range ports.
    Returns a sorted list of unique ports.
    """
    ports = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, end_s = chunk.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(chunk))

    if not ports:
        raise ValueError("no ports specified")
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"port(s) out of range 1-65535: {bad[:5]}")
    return sorted(ports)


# --------------------------------------------------------------------------- #
# Banner helpers
# --------------------------------------------------------------------------- #
def _tls_context() -> ssl.SSLContext:
    """TLS context without verification: we want banners, not trust decisions."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _recv(sock: socket.socket, timeout: float, limit: int = 2048) -> bytes:
    """Read whatever arrives within `timeout`. Never raises."""
    try:
        sock.settimeout(timeout)
        return sock.recv(limit)
    except (socket.timeout, ssl.SSLError, OSError):
        return b""


def _clean_text_banner(raw: bytes, limit: int = 120) -> str:
    """First non-empty printable line of a text banner."""
    text = raw.decode("utf-8", errors="replace")
    for line in text.splitlines():
        line = "".join(ch for ch in line if ch.isprintable()).strip()
        if line:
            return line[:limit]
    return ""


def _clean_binary_banner(raw: bytes, limit: int = 120) -> str:
    """
    Pull a readable version string out of a binary greeting.

    MySQL/MariaDB, for example, sends a 4-byte packet header, a protocol byte
    and then a NUL-terminated version such as "8.0.36-0ubuntu0.22.04.1".
    We take printable ASCII runs and prefer one that looks like a version
    ("x.y"); short random runs from binary noise are ignored.
    """
    runs = [r.decode("ascii").strip() for r in _PRINTABLE_RUN.findall(raw)]
    versioned = [r for r in runs if _VERSION_LIKE.search(r)]
    if versioned:
        return versioned[0][:limit]
    long_runs = [r for r in runs if len(r) >= 8]
    if long_runs:
        return max(long_runs, key=len)[:limit]
    return f"binary response ({len(raw)} bytes)"


def _clean_banner(raw: bytes, port: int) -> str:
    if not raw:
        return ""
    printable_ratio = sum(32 <= b < 127 or b in (9, 10, 13) for b in raw) / len(raw)
    banner = _clean_text_banner(raw) if printable_ratio > 0.85 else _clean_binary_banner(raw)
    if port == 3306 and banner and not banner.lower().startswith("mysql"):
        banner = f"MySQL {banner}"
    return banner


def _parse_http(raw: bytes) -> str:
    """
    Turn an HTTP response into a compact banner.

    "Server: nginx/1.24.0" + "X-Powered-By: PHP/8.2" -> "nginx/1.24.0 (PHP/8.2)".
    Falls back to the status line when neither header is present.
    """
    text = raw.decode("iso-8859-1", errors="replace")
    if not text.startswith("HTTP/"):
        return ""
    server = powered = ""
    for line in text.split("\r\n")[1:]:
        if not line:
            break
        name, _, value = line.partition(":")
        name = name.strip().lower()
        if name == "server":
            server = value.strip()
        elif name == "x-powered-by":
            powered = value.strip()
    if server and powered:
        return f"{server} ({powered})"[:120]
    if server or powered:
        return (server or powered)[:120]
    return text.split("\r\n", 1)[0].strip()[:120]


def _connect(ip: str, port: int, timeout: float, host: str, use_tls: bool) -> socket.socket:
    sock = socket.create_connection((ip, port), timeout=timeout)
    if use_tls:
        try:
            sock = _tls_context().wrap_socket(sock, server_hostname=host)
        except (ssl.SSLError, OSError):
            sock.close()
            raise
    return sock


def _http_probe(ip: str, port: int, host: str, timeout: float, use_tls: bool) -> str:
    """Send HEAD / on a fresh connection and parse the response headers."""
    request = (f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: AutoRecon-CLI\r\n"
               "Accept: */*\r\nConnection: close\r\n\r\n").encode()
    # Total deadline: each recv only bounds idle time, so a target trickling
    # one byte just inside `timeout` could otherwise hold the probe for hours.
    stop_at = time.monotonic() + HTTP_PROBE_DEADLINE
    try:
        with _connect(ip, port, timeout, host, use_tls) as sock:
            sock.sendall(request)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 8192:
                remaining = stop_at - time.monotonic()
                if remaining <= 0:
                    break
                chunk = _recv(sock, min(timeout, remaining), 4096)
                if not chunk:
                    break
                data += chunk
            return _parse_http(data)
    except (socket.timeout, ssl.SSLError, ConnectionError, OSError):
        return ""


def _send_probe(ip: str, port: int, host: str, timeout: float, payload: bytes,
                use_tls: bool = False) -> str:
    """Send an arbitrary payload on a fresh connection and read the reply."""
    try:
        with _connect(ip, port, timeout, host, use_tls) as sock:
            sock.sendall(payload)
            return _clean_banner(_recv(sock, timeout), port)
    except (socket.timeout, ssl.SSLError, ConnectionError, OSError):
        return ""


def _grab_banner(sock: socket.socket, ip: str, host: str, port: int,
                 timeout: float) -> Tuple[str, str]:
    """
    Run the multi-stage banner grabber against an open port.

    `sock` is the already-connected socket from the scan. Returns
    (banner, method) where method is one of: passive, tls-passive, http,
    https, redis, generic, or "" when nothing answered.
    """
    # Stage a/b: passive read (wrapped in TLS for implicit-TLS ports).
    if port in IMPLICIT_TLS_PORTS:
        try:
            sock.settimeout(timeout)
            tls_sock = _tls_context().wrap_socket(sock, server_hostname=host)
            banner = _clean_banner(_recv(tls_sock, PASSIVE_READ_TIMEOUT), port)
            if banner:
                return banner, "tls-passive"
        except (ssl.SSLError, OSError):
            pass
    elif port not in HTTP_PROBE_PORTS:
        banner = _clean_banner(_recv(sock, PASSIVE_READ_TIMEOUT), port)
        if banner:
            return banner, "passive"

    # Stage c: smart active probing.
    if port in REDIS_PORTS:
        banner = _send_probe(ip, port, host, timeout, b"PING\r\n")
        if banner:
            return banner, "redis"

    tls_first = port in HTTPS_PORTS
    for use_tls in ((True, False) if tls_first else (False, True)):
        banner = _http_probe(ip, port, host, timeout, use_tls)
        if banner:
            return banner, "https" if use_tls else "http"

    # Stage d: generic nudge for services that only talk after input.
    banner = _send_probe(ip, port, host, timeout, b"\r\n\r\n")
    if banner:
        return banner, "generic"
    return "", ""


def _scan_port(ip: str, host: str, port: int, timeout: float,
               grab_banner: bool) -> Dict[str, object]:
    """Scan a single TCP port. Always returns a result dict, never raises."""
    result = {
        "port": port,
        "state": "closed",
        "service": COMMON_SERVICES.get(port, "unknown"),
        "banner": "",
        "banner_method": "",
    }
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            result["state"] = "open"
            if grab_banner:
                result["banner"], result["banner_method"] = _grab_banner(
                    sock, ip, host, port, timeout)
    except socket.timeout:
        result["state"] = "filtered"  # no response at all: likely firewalled
    except ConnectionRefusedError:
        result["state"] = "closed"  # RST received
    except OSError:
        result["state"] = "filtered"

    # An unknown port that answered HTTP is worth labelling as such.
    if result["service"] == "unknown" and result["banner_method"] in ("http", "https"):
        result["service"] = result["banner_method"]
    return result


def scan_ports(
    host: str,
    ports: List[int],
    threads: int = 20,
    timeout: float = DEFAULT_TIMEOUT,
    grab_banner: bool = True,
    on_progress: Optional[Callable[[], None]] = None,
) -> Dict[str, object]:
    """
    Scan `ports` on `host` concurrently.

    Returns a dict:
        {
            "host": str, "ip": str|None, "error": None|str, "scanned": int,
            "counts": {"open": n, "closed": n, "filtered": n, "error": n},
            "open_ports": [...], "results": [...all ports...]
        }
    """
    summary: Dict[str, object] = {
        "host": host,
        "ip": None,
        "error": None,
        "scanned": len(ports),
        "counts": {"open": 0, "closed": 0, "filtered": 0, "error": 0},
        "open_ports": [],
        "results": [],
    }

    # Resolve once up front so every worker hits the same IP.
    try:
        ip = socket.gethostbyname(host)
        summary["ip"] = ip
    except (socket.gaierror, UnicodeError, OSError) as exc:
        summary["error"] = f"could not resolve {host}: {exc}"
        return summary

    results: List[Dict[str, object]] = []
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futures = {pool.submit(_scan_port, ip, host, p, timeout, grab_banner): p for p in ports}
        for future in as_completed(futures):
            try:
                results.append(future.result())
            except Exception as exc:  # defensive: _scan_port should not raise
                results.append({"port": futures[future], "state": "error",
                                "service": "unknown", "banner": str(exc),
                                "banner_method": ""})
            if on_progress:
                on_progress()

    results.sort(key=lambda r: r["port"])
    summary["results"] = results
    summary["open_ports"] = [r for r in results if r["state"] == "open"]
    for r in results:
        summary["counts"][r["state"]] = summary["counts"].get(r["state"], 0) + 1
    return summary
