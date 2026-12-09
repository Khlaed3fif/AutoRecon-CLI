#!/usr/bin/env python3
"""
AutoRecon-CLI - automated reconnaissance and security header auditing.

Developed by Khaled (@Khlaed3fif) | github.com/Khlaed3fif/AutoRecon-CLI

FOR AUTHORIZED SECURITY TESTING AND EDUCATIONAL USE ONLY.
Only run this tool against systems you own or have explicit written
permission to test.

Usage:
    python autorecon.py -d example.com
    python autorecon.py -d https://example.com -p 22,80,443 -t 50 -o report.csv
    python autorecon.py -d example.com -p 1-1024 --show-all -o report.html
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from typing import Dict, List, Tuple

try:
    from rich import box
    from rich.console import Console
    from rich.markup import escape as _rich_escape
    from rich.panel import Panel
    from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
    from rich.table import Table
except ImportError:  # pragma: no cover - friendly message instead of a traceback
    sys.stderr.write("Missing dependency 'rich'. Run: pip install -r requirements.txt\n")
    sys.exit(1)

from modules import (SECURITY_HEADERS, audit_headers, audit_ssl_dns, discover_js,
                     enumerate_subdomains, fingerprint, parse_ports, scan_paths, scan_ports)
from modules import __version__
from modules.js_discovery import empty_result as _empty_js
from modules.path_scanner import DEFAULT_STATUS_CODES, human_size
from modules.port_scanner import DEFAULT_PORTS, DEFAULT_TIMEOUT

# Legacy Windows consoles (e.g. cp1252/cp1256 code pages) cannot encode symbols
# such as ✔ or →. Switch the streams to UTF-8 and replace anything unprintable
# instead of crashing mid-scan.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

console = Console()

SEVERITY_STYLES = {"High": "bold red", "Medium": "bold yellow", "Low": "bold cyan", "Info": "dim"}
SEVERITY_ORDER = ["High", "Medium", "Low", "Info"]
# Above this many ports, the terminal table lists only open ports unless --show-all.
COMPACT_TABLE_THRESHOLD = 25
# Services that should rarely be reachable from the internet.
RISKY_SERVICES = {
    21: ("Medium", "FTP sends credentials in clear text"),
    23: ("High", "Telnet sends everything in clear text"),
    445: ("High", "SMB exposed to the internet"),
    1433: ("Medium", "Database port exposed"),
    2375: ("High", "Unauthenticated Docker API"),
    3306: ("Medium", "Database port exposed"),
    3389: ("Medium", "RDP exposed; frequent brute-force target"),
    5432: ("Medium", "Database port exposed"),
    5900: ("Medium", "VNC exposed"),
    6379: ("High", "Redis is often deployed without authentication"),
    9200: ("Medium", "Elasticsearch API exposed"),
    11211: ("Medium", "Memcached exposed"),
    27017: ("Medium", "Database port exposed"),
}
STATE_STYLES = {"open": "bold green", "closed": "red", "filtered": "yellow", "error": "magenta"}

BANNER = r"""
    _         _        ____
   / \  _   _| |_ ___ |  _ \ ___  ___ ___  _ __
  / _ \| | | | __/ _ \| |_) / _ \/ __/ _ \| '_ \
 / ___ \ |_| | || (_) |  _ <  __/ (_| (_) | | | |
/_/   \_\__,_|\__\___/|_| \_\___|\___\___/|_| |_|
"""
CREDIT = "Developed by Khaled (@Khlaed3fif) | github.com/Khlaed3fif/AutoRecon-CLI"


# --------------------------------------------------------------------------- #
# Argument handling
# --------------------------------------------------------------------------- #
def normalize_domain(value: str) -> str:
    """Strip scheme, credentials, path, port and trailing dot from user input."""
    d = value.strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)   # http://, https://, etc.
    d = d.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    d = d.rsplit("@", 1)[-1]                       # user:pass@host
    d = d.split(":", 1)[0]                         # host:port
    d = d.rstrip(".")
    if not d or not re.fullmatch(r"[a-z0-9.-]+", d) or ".." in d:
        raise argparse.ArgumentTypeError(f"invalid domain: {value!r}")
    return d


def port_list(value: str) -> List[int]:
    try:
        return parse_ports(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid port list {value!r}: {exc}")


def wordlist_file(value: str) -> str:
    if not os.path.isfile(value):
        raise argparse.ArgumentTypeError(f"wordlist not found: {value!r}")
    return value


def status_code_list(value: str) -> List[int]:
    try:
        codes = sorted({int(c) for c in value.split(",") if c.strip()})
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid status code list: {value!r}")
    if not codes or any(not 100 <= c <= 599 for c in codes):
        raise argparse.ArgumentTypeError("status codes must be between 100 and 599")
    return codes


def positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {value!r}")
    if not 1 <= n <= 500:
        raise argparse.ArgumentTypeError("must be between 1 and 500")
    return n


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="autorecon",
        description=("AutoRecon-CLI: subdomain enumeration, TCP port scanning with banner\n"
                     "grabbing, HTTP security header auditing, passive WAF/CDN and technology\n"
                     "fingerprinting, SSL/TLS + DNS email security checks, sensitive path\n"
                     "discovery and JS endpoint discovery. For authorized testing only.\n\n"
                     + CREDIT),
        epilog="Example: python autorecon.py -d scanme.nmap.org -p 22,80,443 -o report.html",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-d", "--domain", required=True, type=normalize_domain,
                        help="target domain, e.g. example.com (http:// or https:// is stripped)")
    parser.add_argument("-p", "--ports", type=port_list, default=parse_ports(DEFAULT_PORTS),
                        help=f"comma-separated ports or ranges (default: {DEFAULT_PORTS})")
    parser.add_argument("-t", "--threads", type=positive_int, default=20,
                        help="concurrent threads for port scanning (default: 20)")
    parser.add_argument("-o", "--output", default="recon_report.json",
                        help="output file: .json, .csv or .html (default: recon_report.json)")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help=f"per-port socket timeout in seconds (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--show-all", action="store_true",
                        help=f"list closed/filtered ports in the terminal even when scanning "
                             f"more than {COMPACT_TABLE_THRESHOLD} ports")
    parser.add_argument("--skip-subdomains", action="store_true",
                        help="skip the whole subdomain enumeration stage")
    parser.add_argument("-w", "--wordlist", type=wordlist_file, default=None,
                        help="custom subdomain wordlist for DNS brute-forcing "
                             "(one prefix per line; default: built-in list of ~110 names)")
    parser.add_argument("--no-bruteforce", action="store_true",
                        help="skip active DNS brute-forcing (passive sources only)")
    parser.add_argument("--no-fingerprint", action="store_true",
                        help="skip WAF/CDN and technology fingerprinting")
    parser.add_argument("--path-wordlist", type=wordlist_file, default=None,
                        help="custom wordlist of paths/files for directory discovery "
                             "(one per line; default: built-in list of ~150 paths)")
    parser.add_argument("--status-codes", type=status_code_list, default=list(DEFAULT_STATUS_CODES),
                        help="HTTP status codes to report in path discovery (default: "
                             + ",".join(map(str, DEFAULT_STATUS_CODES)) + ")")
    parser.add_argument("--no-js", action="store_true",
                        help="skip JS & endpoint discovery (no JavaScript files are downloaded)")
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


# --------------------------------------------------------------------------- #
# Recon stages (each wraps a module call with rich progress UI)
# --------------------------------------------------------------------------- #
SOURCE_SHORT = {"crt.sh": "crt", "CertSpotter": "certspot", "AlienVault OTX": "otx",
                "HackerTarget": "htarget", "bruteforce": "brute"}


def _m(value) -> str:
    """
    Escape text for Rich markup.

    Everything that comes from the scanned target or a third-party source
    (banners, headers, titles, certificate fields, DNS records, error text)
    must go through this before it is printed: otherwise '[red]' would
    restyle the terminal and an unmatched '[/x]' would raise MarkupError.
    """
    return _rich_escape("" if value is None else str(value))


def _http_style(code) -> str:
    if code is None:
        return "dim"
    return {2: "green", 3: "cyan", 4: "yellow", 5: "red"}.get(code // 100, "white")


def run_subdomains(domain: str, wordlist: str = None, bruteforce: bool = True) -> Dict[str, object]:
    console.rule("[bold blue]1. Subdomain Enumeration (passive + DNS brute-force)")
    with console.status("[cyan]Starting subdomain enumeration...", spinner="dots") as status:
        result = enumerate_subdomains(domain, wordlist=wordlist, bruteforce=bruteforce,
                                      on_status=lambda msg: status.update(f"[cyan]{msg}"))

    # Per-source status line: one failing source should be visible, not fatal.
    parts = []
    for name, info in result["sources"].items():
        if info["status"] == "ok":
            parts.append(f"[green]✔[/green] {_m(name)} [bold]{info['count']}[/bold]")
        else:
            parts.append(f"[red]✘[/red] {_m(name)} [dim]({_m(info['error'])})[/dim]")
    console.print("Sources: " + "  ".join(parts))

    bf = result["bruteforce"]
    if bf["enabled"]:
        console.print(f"Brute-force: {bf['words']} word(s) from {_m(bf['wordlist'])}, "
                      f"[bold]{bf['found']}[/bold] hit(s)"
                      + (f", [dim]{bf['wildcard_filtered']} wildcard false positive(s) dropped[/dim]"
                         if bf["wildcard_filtered"] else ""))
    else:
        console.print("[dim]Brute-force skipped (--no-bruteforce).[/dim]")
    wc = result["wildcard"]
    if wc["detected"]:
        answers = ", ".join(list(wc["ips"]) + list(wc.get("cnames") or []))
        console.print(f"[yellow]⚠ Wildcard DNS detected → {_m(answers)} "
                      "(brute-force hits on these answers are ignored)[/yellow]")

    if result["error"]:
        console.print(f"[red]✘ {_m(result['error'])}[/red]")
    if not result["subdomains"]:
        console.print("[yellow]No subdomains found.[/yellow]")
        return result

    live = [r for r in result["subdomains"] if r["resolves"]]
    dead = [r for r in result["subdomains"] if not r["resolves"]]
    if live:
        table = Table(box=box.ROUNDED, header_style="bold magenta")
        table.add_column("#", justify="right", style="dim")
        table.add_column("Subdomain", style="white", overflow="fold")
        table.add_column("IP / CNAME", overflow="fold")
        table.add_column("HTTP", justify="center")
        table.add_column("Title / Server", overflow="fold", max_width=44)
        table.add_column("Source", style="dim", overflow="fold")

        for i, rec in enumerate(live, 1):
            addr = _m(", ".join(rec["ips"][:2])) + (f" +{len(rec['ips']) - 2}" if len(rec["ips"]) > 2 else "")
            if rec["cname"]:
                addr += f"\n[cyan]→ {_m(rec['cname'])}[/cyan]"
            if rec.get("wildcard_match"):
                addr += " [dim](wildcard)[/dim]"
            code = rec["http_status"]
            style = _http_style(code)
            http_cell = f"[{style}]{_m(code)}[/{style}]" if code else "[dim]-[/dim]"
            info = _m(rec["title"] or "")
            if rec["server"]:
                info += ("\n" if info else "") + f"[dim]{_m(rec['server'])}[/dim]"
            table.add_row(str(i), _m(rec["subdomain"]), addr, http_cell, info or "[dim]-[/dim]",
                          _m(", ".join(SOURCE_SHORT.get(s, s) for s in rec["sources"])))
        console.print(table)

    dangling = [r for r in dead if r.get("dangling_cname")]
    console.print(f"[bold]Found {result['total_found']} unique subdomain(s): "
                  f"[green]{len(live)} live[/green], "
                  f"[dim]{len(dead)} unresolved (historical)[/dim].")
    for rec in dangling:
        console.print(f"[bold yellow]⚠ Dangling CNAME:[/bold yellow] {_m(rec['subdomain'])} → "
                      f"{_m(rec['cname'])} [dim](target does not resolve; check for subdomain takeover)[/dim]")
    return result


def run_port_scan(domain: str, ports: List[int], threads: int, timeout: float,
                  show_all: bool = False) -> Dict[str, object]:
    console.rule("[bold blue]2. TCP Port Scan")
    with Progress(
        SpinnerColumn(),
        TextColumn("[cyan]Scanning {task.fields[host]}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total} ports"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("scan", total=len(ports), host=domain)
        result = scan_ports(domain, ports, threads=threads, timeout=timeout,
                            on_progress=lambda: progress.advance(task))

    if result["error"]:
        console.print(f"[red]✘ {_m(result['error'])}[/red]")
        return result

    console.print(f"Target: [bold]{domain}[/bold] ([cyan]{_m(result['ip'])}[/cyan]) - "
                  f"{result['scanned']} port(s) scanned with {threads} thread(s)")

    compact = len(ports) > COMPACT_TABLE_THRESHOLD and not show_all
    rows = result["open_ports"] if compact else result["results"]
    counts = result["counts"]

    if rows:
        table = Table(box=box.ROUNDED, header_style="bold magenta")
        table.add_column("Port", justify="right")
        table.add_column("State", justify="center")
        table.add_column("Service")
        table.add_column("Banner", overflow="fold", max_width=60)
        table.add_column("Via", style="dim")

        for rec in rows:
            style = STATE_STYLES.get(rec["state"], "white")
            table.add_row(f"{rec['port']}/tcp", f"[{style}]{_m(rec['state'])}[/{style}]",
                          _m(rec["service"]), _m(rec["banner"]) or "[dim]-[/dim]",
                          _m(rec.get("banner_method") or "-"))
        console.print(table)

    summary = (f"[bold green]{counts.get('open', 0)} open[/bold green], "
               f"[yellow]{counts.get('filtered', 0)} filtered[/yellow], "
               f"[red]{counts.get('closed', 0)} closed[/red]")
    if counts.get("error"):
        summary += f", [magenta]{counts['error']} error[/magenta]"
    if compact:
        summary += " [dim](only open ports listed; use --show-all for every port)[/dim]"
    console.print(summary)
    return result


def run_headers_audit(domain: str) -> Dict[str, object]:
    console.rule("[bold blue]3. HTTP Security Headers Audit")
    with console.status("[cyan]Fetching HTTP response headers...", spinner="dots"):
        result = audit_headers(domain)

    if result["status_code"] is None:
        console.print(f"[red]✘ Could not fetch headers: {_m(result['error'])}[/red]")
        return result

    console.print(f"URL: [bold]{_m(result['url'])}[/bold] → {_m(result['final_url'])} "
                  f"(HTTP {_m(result['status_code'])})")
    if result["ssl_error"]:
        console.print(f"[yellow]⚠ {_m(result['ssl_error'])} - continued without verification.[/yellow]")
    if result["error"]:
        console.print(f"[yellow]⚠ {_m(result['error'])}[/yellow]")

    table = Table(box=box.ROUNDED, header_style="bold magenta")
    table.add_column("Header", style="bold")
    table.add_column("Status", justify="center")
    table.add_column("Severity", justify="center")
    table.add_column("Value / Recommendation", overflow="fold", max_width=70)

    present = {p["header"]: p for p in result["present"]}
    missing = {m["header"]: m for m in result["missing"]}
    for header in SECURITY_HEADERS:  # keep a consistent order
        if header in present:
            table.add_row(header, "[green]✔ present[/green]", "[dim]-[/dim]", _m(present[header]["value"]))
        else:
            sev = missing[header]["severity"]
            style = SEVERITY_STYLES[sev]
            table.add_row(header, "[red]✘ missing[/red]", f"[{style}]{sev}[/{style}]",
                          f"[dim]{missing[header]['description']}[/dim]")

    console.print(table)
    console.print(f"[bold]Security header score: {result['score']}[/bold]")
    return result


CONFIDENCE_STYLES = {"High": "bold green", "Medium": "yellow", "Low": "dim"}


def _empty_fingerprint(error: str = None, skipped: bool = False) -> Dict[str, object]:
    """Fingerprint result for a stage that did not run, with every list empty."""
    result = {"source_url": None, "error": error, "waf": [], "technologies": [],
              "disclosures": [], "cookies": []}
    if skipped:
        result["skipped"] = True
    return result


def run_fingerprint(headers_result: Dict[str, object]) -> Dict[str, object]:
    """
    Stage 4: passive WAF/CDN and technology detection.

    Reuses the response the header audit already fetched, so this stage sends
    no traffic of its own.
    """
    console.rule("[bold blue]4. WAF/CDN & Technology Fingerprinting")
    headers_result = headers_result or {}
    if headers_result.get("status_code") is None:
        result = _empty_fingerprint("No HTTP response to fingerprint (header audit failed)")
        console.print(f"[yellow]⚠ {_m(result['error'])}[/yellow]")
        return result

    result = fingerprint(headers_result.get("all_headers") or {},
                         headers_result.get("set_cookies"), headers_result.get("final_url"))

    def conf_cell(level):
        style = CONFIDENCE_STYLES.get(level, "white")
        return f"[{style}]{_m(level)}[/{style}]"

    if result["waf"]:
        table = Table(box=box.ROUNDED, header_style="bold magenta", title="WAF / CDN",
                      title_style="bold")
        table.add_column("Name", style="bold")
        table.add_column("Category")
        table.add_column("Confidence", justify="center")
        table.add_column("Evidence", overflow="fold", max_width=70)
        for rec in result["waf"]:
            table.add_row(_m(rec["name"]), _m(rec["category"]), conf_cell(rec["confidence"]),
                          _m("\n".join(rec["evidence"])))
        console.print(table)
    else:
        console.print("[dim]No WAF/CDN detected (passive check; absence is not proof)[/dim]")

    if result["technologies"]:
        table = Table(box=box.ROUNDED, header_style="bold magenta", title="Technologies",
                      title_style="bold")
        table.add_column("Name", style="bold")
        table.add_column("Category")
        table.add_column("Version")
        table.add_column("Confidence", justify="center")
        table.add_column("Evidence", overflow="fold", max_width=60)
        for rec in result["technologies"]:
            table.add_row(_m(rec["name"]), _m(rec["category"]), _m(rec["version"] or "-"),
                          conf_cell(rec["confidence"]), _m("\n".join(rec["evidence"])))
        console.print(table)
    else:
        console.print("[dim]No technologies identified from the response headers.[/dim]")

    for rec in result["disclosures"]:
        console.print(f"[yellow]⚠ {_m(rec['detail'])}: {_m(rec['value'])}[/yellow]")
    return result


def run_ssl_dns(domain: str) -> Dict[str, object]:
    console.rule("[bold blue]5. SSL/TLS & DNS Email Security")
    with console.status("[cyan]Inspecting certificate and querying TXT records...", spinner="dots"):
        result = audit_ssl_dns(domain)

    cert = result["ssl"]
    table = Table(box=box.ROUNDED, header_style="bold magenta", title="TLS certificate (port 443)",
                  title_style="bold")
    table.add_column("Field", style="bold")
    table.add_column("Value", overflow="fold", max_width=70)
    status_style = {"Valid": "green", "Expiring": "yellow", "Untrusted": "yellow",
                    "Invalid": "yellow", "Expired": "bold red",
                    "Missing": "red"}.get(cert["status"], "white")
    table.add_row("Status", f"[{status_style}]{_m(cert['status'])}[/{status_style}]")
    if cert["issuer"] or cert["subject"]:
        table.add_row("Subject", _m(cert["subject"] or "-"))
        table.add_row("Issuer", _m(cert["issuer"] or "-"))
        table.add_row("Expires", _m(cert["expires"] or "-"))
        days = cert["days_remaining"]
        table.add_row("Days remaining", "-" if days is None else str(days))
        table.add_row("TLS version", _m(cert["tls_version"] or "-"))
    if cert["verify_error"]:
        table.add_row("Verification", f"[yellow]{_m(cert['verify_error'])}[/yellow]")
    if cert["error"]:
        table.add_row("Error", f"[red]{_m(cert['error'])}[/red]")
    console.print(table)

    if result["dns"]["error"]:
        console.print(f"[yellow]⚠ {_m(result['dns']['error'])}[/yellow]")

    table = Table(box=box.ROUNDED, header_style="bold magenta", title="Findings", title_style="bold")
    table.add_column("Check", style="bold")
    table.add_column("Status", justify="center")
    table.add_column("Severity", justify="center")
    table.add_column("Record / Note", overflow="fold", max_width=70)
    for f in result["findings"]:
        style = SEVERITY_STYLES.get(f["severity"], "white")
        detail = _m(f["detail"])
        key = {"SPF record": "spf", "DMARC policy": "dmarc"}.get(f["check"])
        record = (result["dns"].get(key) or {}).get("record") if key else None
        if record:
            detail = f"[cyan]{_m(record)}[/cyan]\n[dim]{detail}[/dim]"
        table.add_row(_m(f["check"]), _m(f["status"]), f"[{style}]{_m(f['severity'])}[/{style}]", detail)
    console.print(table)
    return result


def _status_style(code) -> str:
    if code is None:
        return "dim"
    if code in (401, 403):
        return "yellow"
    return {2: "bold green", 3: "cyan", 4: "magenta", 5: "red"}.get(code // 100, "white")


def run_path_scan(domain: str, base_url: str = None, wordlist: str = None,
                  status_codes: List[int] = None) -> Dict[str, object]:
    console.rule("[bold blue]6. Sensitive Path & Directory Discovery")
    from modules.path_scanner import load_path_wordlist
    try:
        total = len(load_path_wordlist(wordlist))
    except OSError as exc:
        console.print(f"[red]✘ Could not read path wordlist: {_m(exc)}[/red]")
        return {"error": str(exc), "results": [], "findings": []}

    with Progress(SpinnerColumn(), TextColumn("[cyan]Probing paths"), BarColumn(),
                  TextColumn("{task.completed}/{task.total}"), TimeElapsedColumn(),
                  console=console, transient=True) as progress:
        task = progress.add_task("paths", total=total)
        result = scan_paths(domain, base_url=base_url, wordlist=wordlist,
                            status_codes=status_codes, on_progress=lambda: progress.advance(task))

    if result["error"]:
        console.print(f"[red]✘ {_m(result['error'])}[/red]")
        return result

    console.print(f"Base URL: [bold]{_m(result['base_url'])}[/bold] - {result['total_paths']} path(s) "
                  f"from {_m(result['wordlist'])} wordlist, status filter "
                  f"[dim]{','.join(map(str, result['status_codes']))}[/dim]")
    if result["baseline"]:
        base = ", ".join(f"{b['status_code']}/{human_size(b['size'])}" for b in result["baseline"])
        console.print(f"Soft-404 baseline: [dim]{base}[/dim] → "
                      f"[bold]{result['soft404_filtered']}[/bold] look-alike response(s) filtered")

    if result["results"]:
        table = Table(box=box.ROUNDED, header_style="bold magenta")
        table.add_column("Path", style="bold", overflow="fold")
        table.add_column("Status", no_wrap=True)
        table.add_column("Size", justify="right", no_wrap=True)
        table.add_column("Content-Type", overflow="fold")
        table.add_column("Response / Redirect", overflow="fold", max_width=50)
        table.add_column("Severity", justify="center")
        for rec in result["results"]:
            cstyle = _status_style(rec["status_code"])
            sstyle = SEVERITY_STYLES.get(rec["severity"], "white")
            table.add_row(_m(rec["path"]), f"[{cstyle}]{_m(rec['status_text'])}[/{cstyle}]",
                          _m(rec["size_human"]), _m(rec["content_type"]), _m(rec["response_detail"]),
                          f"[{sstyle}]{_m(rec['severity'])}[/{sstyle}]")
        console.print(table)
    else:
        console.print("[green]No paths matched the status filter.[/green]")

    by_sev = {s: sum(r["severity"] == s for r in result["results"]) for s in SEVERITY_ORDER}
    msg = (f"[bold]{len(result['results'])} path(s) discovered[/bold] of {result['total_paths']}: "
           + ", ".join(f"[{SEVERITY_STYLES[s]}]{n} {s}[/{SEVERITY_STYLES[s]}]"
                       for s, n in by_sev.items() if n))
    if result["errors"]:
        msg += f" [magenta]({result['errors']} request error(s))[/magenta]"
    console.print(msg)
    return result


# Endpoint rows printed in the terminal; the HTML/JSON/CSV reports keep all of them.
JS_TERMINAL_ROWS = 40


def run_js_discovery(domain: str, headers_result: Dict[str, object]) -> Dict[str, object]:
    """
    Stage 7: same-site JavaScript bundles -> endpoints, WebSockets, public keys.

    Starts from the scheme that worked for the header audit and stays on the
    target domain and its subdomains.
    """
    console.rule("[bold blue]7. JS & Endpoint Discovery")
    headers_result = headers_result or {}
    if headers_result.get("status_code") is None or not headers_result.get("url"):
        result = _empty_js("No HTTP response to start from (header audit failed)")
        console.print(f"[yellow]⚠ {_m(result['error'])}[/yellow]")
        return result
    base_url = headers_result["url"].split("://", 1)[0] + "://" + domain

    with Progress(SpinnerColumn(), TextColumn("[cyan]Fetching JavaScript"), BarColumn(),
                  TextColumn("{task.completed} file(s)"), TimeElapsedColumn(),
                  console=console, transient=True) as progress:
        task = progress.add_task("js", total=None)
        result = discover_js(domain, base_url, on_progress=lambda: progress.advance(task))

    if result["error"]:
        console.print(f"[red]✘ {_m(result['error'])}[/red]")
        return result

    limits = result["limits"]
    console.print(f"Page: [bold]{_m(result['page_url'])}[/bold] - {len(result['scripts'])} same-site "
                  f"script(s) fetched (max {limits['max_files']}, "
                  f"{human_size(limits['max_bytes'])} each), "
                  f"{result['external_scripts']} third-party script(s) skipped")
    if result["capped"]:
        console.print(f"[yellow]⚠ More than {limits['max_files']} scripts referenced; "
                      "only the first ones were fetched.[/yellow]")
    if result["time_budget_hit"]:
        console.print("[yellow]⚠ Time budget reached; remaining scripts were not fetched.[/yellow]")

    if result["scripts"]:
        table = Table(box=box.ROUNDED, header_style="bold magenta", title="JavaScript files",
                      title_style="bold")
        table.add_column("File", overflow="fold", max_width=60)
        table.add_column("Status", no_wrap=True)
        table.add_column("Size", justify="right", no_wrap=True)
        table.add_column("Endpoints", justify="right")
        table.add_column("Keys", justify="right")
        for rec in result["scripts"]:
            if rec["error"]:
                status = f"[magenta]{_m(rec['error'])}[/magenta]"
            else:
                style = _http_style(rec["status_code"])
                status = f"[{style}]{_m(rec['status_code'])}[/{style}]"
            size = human_size(rec["size"]) + (" (cut)" if rec["truncated"] else "")
            table.add_row(_m(rec["url"]), status, _m(size), str(rec["endpoints"]), str(rec["keys"]))
        console.print(table)
    else:
        console.print("[dim]No same-site <script src> found on the main page.[/dim]")

    endpoints = result["endpoints"]
    if endpoints:
        table = Table(box=box.ROUNDED, header_style="bold magenta", title="Endpoints",
                      title_style="bold")
        table.add_column("Type", no_wrap=True)
        table.add_column("Endpoint", overflow="fold", max_width=70)
        table.add_column("Scope", no_wrap=True)
        for rec in endpoints[:JS_TERMINAL_ROWS]:
            table.add_row(_m(rec["kind"]), _m(rec["value"]), _m(rec["scope"]))
        console.print(table)
        if len(endpoints) > JS_TERMINAL_ROWS:
            console.print(f"[dim]... {len(endpoints) - JS_TERMINAL_ROWS} more endpoint(s) "
                          "in the saved report.[/dim]")
    elif result["scripts"]:
        console.print("[dim]No endpoints found in the fetched scripts.[/dim]")

    if result["keys"]:
        table = Table(box=box.ROUNDED, header_style="bold magenta", title="Public keys / identifiers",
                      title_style="bold")
        table.add_column("Type", style="bold")
        table.add_column("Value (masked)", no_wrap=True)
        table.add_column("Severity", justify="center")
        table.add_column("Note", overflow="fold", max_width=50)
        for rec in result["keys"]:
            sstyle = SEVERITY_STYLES.get(rec["severity"], "white")
            table.add_row(_m(rec["type"]), _m(rec["value"]),
                          f"[{sstyle}]{_m(rec['severity'])}[/{sstyle}]", _m(rec["note"]))
        console.print(table)

    kinds = {k: sum(e["kind"] == k for e in endpoints) for k in ("http", "websocket", "route")}
    console.print(f"[bold]{len(endpoints)} endpoint(s)[/bold]: {kinds['http']} URL, "
                  f"{kinds['websocket']} WebSocket, {kinds['route']} route; "
                  f"[bold]{len(result['keys'])} key(s)[/bold]")
    return result


# --------------------------------------------------------------------------- #
# Export
# --------------------------------------------------------------------------- #
def export_json(report: Dict[str, object], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)


def _port_risk(rec: Dict[str, object]) -> Tuple[str, str]:
    """Severity + note for an open port."""
    sev, note = RISKY_SERVICES.get(rec["port"], ("Info", "Service reachable"))
    return sev, note


def collect_findings(report: Dict[str, object]) -> List[Dict[str, str]]:
    """One flat list of every rated finding, used for summary counts."""
    findings: List[Dict[str, str]] = []
    subs = report.get("subdomains") or {}
    for rec in subs.get("subdomains", []):
        if rec.get("dangling_cname"):
            findings.append({"stage": "Subdomains", "item": rec["subdomain"], "severity": "Medium",
                             "detail": f"Dangling CNAME to {rec['cname']}: possible subdomain takeover"})
    scan = report.get("port_scan") or {}
    for rec in scan.get("open_ports", []):
        sev, note = _port_risk(rec)
        findings.append({"stage": "Port scan", "item": f"{rec['port']}/tcp {rec['service']}",
                         "severity": sev, "detail": note})
    hdrs = report.get("headers_audit") or {}
    for rec in hdrs.get("missing", []):
        findings.append({"stage": "Headers", "item": rec["header"], "severity": rec["severity"],
                         "detail": "Missing: " + rec["description"]})
    # .get(...) or {} so reports written before 1.4.0 (no "fingerprint" key) still work.
    fp = report.get("fingerprint") or {}
    for rec in fp.get("waf") or []:
        findings.append({"stage": "Fingerprint", "item": rec["name"], "severity": "Info",
                         "detail": f"{rec['category']} detected ({rec['confidence']}): "
                                   + ", ".join(rec["evidence"])})
    for rec in fp.get("technologies") or []:
        item = rec["name"] + (f" {rec['version']}" if rec.get("version") else "")
        findings.append({"stage": "Fingerprint", "item": item, "severity": "Info",
                         "detail": f"{rec['category']} detected ({rec['confidence']}): "
                                   + ", ".join(rec["evidence"])})
    for rec in fp.get("disclosures") or []:
        findings.append({"stage": "Fingerprint", "item": rec["header"], "severity": rec["severity"],
                         "detail": f"{rec['detail']}: {rec['value']}"})
    sd = report.get("ssl_dns") or {}
    for rec in sd.get("findings", []):
        findings.append({"stage": "SSL/DNS", "item": rec["check"], "severity": rec["severity"],
                         "detail": f"{rec['status']}: {rec['detail']}"})
    paths = report.get("path_scan") or {}
    for rec in paths.get("findings", []):
        findings.append({"stage": "Paths", "item": rec["path"], "severity": rec["severity"],
                         "detail": f"{rec['status_text']}: {rec['risk_note']}"})
    # Endpoints are inventory, not issues; only keys are rated. Pre-1.5.0 reports lack the key.
    js = report.get("js_discovery") or {}
    for rec in js.get("keys") or []:
        findings.append({"stage": "JS", "item": f"{rec['type']} {rec['value']}",
                         "severity": rec["severity"], "detail": f"{rec['note']} (in {rec['file']})"})
    return findings


def export_csv(report: Dict[str, object], path: str) -> None:
    """Flatten every finding into one row with a common schema."""
    fields = ["category", "target", "item", "status", "severity", "detail"]
    rows: List[Dict[str, object]] = []
    domain = report["target"]

    subs = report.get("subdomains") or {}
    for rec in subs.get("subdomains", []):
        detail = "; ".join(f"{k}={v}" for k, v in (
            ("ip", ", ".join(rec.get("ips") or ([rec["ip"]] if rec.get("ip") else []))),
            ("cname", rec.get("cname")), ("http", rec.get("http_status")),
            ("title", rec.get("title")), ("server", rec.get("server")),
            ("sources", ", ".join(rec.get("sources") or []))) if v)
        rows.append({"category": "subdomain", "target": domain, "item": rec["subdomain"],
                     "status": "resolves" if rec["resolves"] else
                               ("dangling-cname" if rec.get("dangling_cname") else "no-dns"),
                     "severity": "Medium" if rec.get("dangling_cname") else "",
                     "detail": detail})

    scan = report.get("port_scan") or {}
    for rec in scan.get("results", []):
        sev = _port_risk(rec)[0] if rec["state"] == "open" else ""
        rows.append({"category": "port", "target": scan.get("ip") or domain,
                     "item": f"{rec['port']}/tcp", "status": rec["state"],
                     "severity": sev, "detail": f"{rec['service']} {rec['banner']}".strip()})

    hdrs = report.get("headers_audit") or {}
    for rec in hdrs.get("present", []):
        rows.append({"category": "header", "target": hdrs.get("final_url") or domain,
                     "item": rec["header"], "status": "present", "severity": "",
                     "detail": rec["value"]})
    for rec in hdrs.get("missing", []):
        rows.append({"category": "header", "target": hdrs.get("final_url") or domain,
                     "item": rec["header"], "status": "missing", "severity": rec["severity"],
                     "detail": rec["description"]})

    fp = report.get("fingerprint") or {}
    fp_target = fp.get("source_url") or hdrs.get("final_url") or domain
    for rec in fp.get("waf") or []:
        rows.append({"category": "waf", "target": fp_target, "item": rec["name"],
                     "status": rec["confidence"], "severity": "Info",
                     "detail": f"category={rec['category']}; evidence={', '.join(rec['evidence'])}"})
    for rec in fp.get("technologies") or []:
        rows.append({"category": "tech", "target": fp_target, "item": rec["name"],
                     "status": rec["confidence"], "severity": "Info",
                     "detail": f"category={rec['category']}; version={rec.get('version') or '-'}; "
                               f"evidence={', '.join(rec['evidence'])}"})
    for rec in fp.get("disclosures") or []:
        rows.append({"category": "disclosure", "target": fp_target, "item": rec["header"],
                     "status": "disclosed", "severity": rec["severity"],
                     "detail": f"{rec['detail']}: {rec['value']}"})

    sd = report.get("ssl_dns") or {}
    for rec in sd.get("findings", []):
        rows.append({"category": "ssl_dns", "target": domain, "item": rec["check"],
                     "status": rec["status"], "severity": rec["severity"], "detail": rec["detail"]})

    paths = report.get("path_scan") or {}
    for rec in paths.get("results", []):
        rows.append({"category": "path", "target": rec["url"], "item": rec["path"],
                     "status": rec["status_text"], "severity": rec["severity"],
                     "detail": f"size={rec['size_human']}; type={rec['content_type']}; "
                               f"response={rec['response_detail']}; risk={rec['risk_note']}"})

    js = report.get("js_discovery") or {}
    for rec in js.get("scripts") or []:
        rows.append({"category": "js_file", "target": js.get("page_url") or domain, "item": rec["url"],
                     "status": rec["error"] or rec["status_code"], "severity": "",
                     "detail": f"size={rec['size']}; truncated={rec['truncated']}; "
                               f"endpoints={rec['endpoints']}; keys={rec['keys']}"})
    for rec in js.get("endpoints") or []:
        rows.append({"category": "endpoint", "target": rec["file"], "item": rec["value"],
                     "status": rec["kind"], "severity": "", "detail": f"scope={rec['scope']}"})
    for rec in js.get("keys") or []:
        rows.append({"category": "js_key", "target": rec["file"], "item": rec["type"],
                     "status": rec["value"], "severity": rec["severity"], "detail": rec["note"]})

    # utf-8-sig so Excel opens the file with the right encoding.
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows({k: _csv_safe(v) for k, v in row.items()} for row in rows)


# A spreadsheet treats a cell starting with one of these as a formula.
_CSV_FORMULA_CHARS = ("=", "+", "-", "@", "\t", "\r", "\n")


def _csv_safe(value):
    """
    Neutralise spreadsheet formula injection (OWASP "CSV injection").

    Many cells hold text from the scanned target (header values, titles,
    banners). A value that starts with a formula character, even after
    leading spaces, is prefixed with a single quote so Excel/LibreOffice show
    it as text instead of evaluating it.
    """
    if isinstance(value, str) and value.lstrip(" ").startswith(_CSV_FORMULA_CHARS):
        return "'" + value
    return value


# --------------------------------------------------------------------------- #
# HTML report
# --------------------------------------------------------------------------- #
HTML_CSS = """
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1c2330;--border:#30363d;--text:#e6edf3;
--muted:#8b949e;--accent:#58a6ff;--high:#f85149;--medium:#d29922;--low:#39c5cf;--info:#6e7681;
--ok:#3fb950}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,
"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:32px 20px 60px}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px;
border-bottom:1px solid var(--border);padding-bottom:18px;margin-bottom:24px}
h1{margin:0;font-size:26px;letter-spacing:.3px}
h1 span{color:var(--accent)}
.meta{color:var(--muted);font-size:13px;text-align:right}
.meta b{color:var(--text);font-weight:600}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));gap:12px;margin-bottom:28px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.card .v{font-size:28px;font-weight:700;line-height:1.1}
.card .l{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.6px;margin-top:4px}
.card.high .v{color:var(--high)}.card.medium .v{color:var(--medium)}
.card.low .v{color:var(--low)}.card.info .v{color:var(--info)}
section{background:var(--panel);border:1px solid var(--border);border-radius:10px;margin-bottom:22px;
overflow:hidden}
section h2{margin:0;padding:14px 18px;font-size:16px;background:var(--panel2);
border-bottom:1px solid var(--border)}
section h2 small{color:var(--muted);font-weight:400;margin-left:8px;font-size:13px}
.sub{padding:10px 18px 0;color:var(--muted);font-size:13px}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th,td{padding:9px 14px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.5px;font-weight:600}
tr:last-child td{border-bottom:none}
td.mono,code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px;
word-break:break-all}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11.5px;font-weight:700;
letter-spacing:.3px;border:1px solid transparent;white-space:nowrap}
.b-high{background:rgba(248,81,73,.15);color:var(--high);border-color:rgba(248,81,73,.4)}
.b-medium{background:rgba(210,153,34,.15);color:var(--medium);border-color:rgba(210,153,34,.4)}
.b-low{background:rgba(57,197,207,.12);color:var(--low);border-color:rgba(57,197,207,.4)}
.b-info{background:rgba(110,118,129,.15);color:var(--muted);border-color:rgba(110,118,129,.4)}
.b-ok{background:rgba(63,185,80,.13);color:var(--ok);border-color:rgba(63,185,80,.4)}
.empty{padding:16px 18px;color:var(--muted)}
.err{padding:12px 18px;color:var(--high)}
.muted{color:var(--muted)}
.nw{white-space:nowrap}
footer{color:var(--muted);font-size:12px;text-align:center;margin-top:30px}
@media (max-width:600px){.meta{text-align:left}th,td{padding:8px 10px}}
"""


def _e(value) -> str:
    return html.escape("" if value is None else str(value))


def _badge(severity: str) -> str:
    key = (severity or "info").lower()
    if key not in ("high", "medium", "low", "info", "ok"):
        key = "info"
    return f'<span class="badge b-{key}">{_e(severity)}</span>'


def _table(headers: List[str], rows: List[List[str]], empty: str = "No data.") -> str:
    if not rows:
        return f'<div class="empty">{_e(empty)}</div>'
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


# Confidence is not a severity: High confidence is shown green, not red.
_CONFIDENCE_BADGE = {"High": "ok", "Medium": "low", "Low": "info"}


def _confidence_badge(level: str) -> str:
    return f'<span class="badge b-{_CONFIDENCE_BADGE.get(level, "info")}">{_e(level)}</span>'


def _section(title: str, subtitle: str, body: str) -> str:
    sub = f"<small>{_e(subtitle)}</small>" if subtitle else ""
    return f"<section><h2>{_e(title)}{sub}</h2>{body}</section>"


def build_html_report(report: Dict[str, object]) -> str:
    findings = collect_findings(report)
    sev_counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITY_ORDER}
    subs = report.get("subdomains") or {}
    scan = report.get("port_scan") or {}
    hdrs = report.get("headers_audit") or {}
    sd = report.get("ssl_dns") or {}
    paths = report.get("path_scan") or {}
    fp = report.get("fingerprint") or {}
    fp_ran = bool(fp) and not fp.get("skipped") and not fp.get("error")
    waf_list = fp.get("waf") or []
    js = report.get("js_discovery") or {}
    js_ran = bool(js) and not js.get("skipped") and not js.get("error")

    cards = [
        (len(scan.get("open_ports", [])), "Open ports", ""),
        (f"{subs.get('total_resolved', 0)}/{subs.get('total_found', 0)}" if subs else "–",
         "Live subdomains", ""),
        (hdrs.get("score") or "–", "Header score", ""),
        ((waf_list[0]["name"] if waf_list else "None") if fp_ran else "–", "WAF / CDN", ""),
        ((sd.get("ssl") or {}).get("status", "–"), "TLS certificate", ""),
        (len(js.get("endpoints") or []) if js_ran else "–", "JS endpoints", ""),
        (sev_counts["High"], "High", "high"),
        (sev_counts["Medium"], "Medium", "medium"),
        (sev_counts["Low"], "Low", "low"),
        (sev_counts["Info"], "Info", "info"),
    ]
    cards_html = "".join(f'<div class="card {c}"><div class="v">{_e(v)}</div>'
                         f'<div class="l">{_e(l)}</div></div>' for v, l, c in cards)

    # Top findings (everything except Info), most severe first.
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    top = sorted((f for f in findings if f["severity"] != "Info"), key=lambda f: rank[f["severity"]])
    top_html = _table(["Severity", "Stage", "Item", "Detail"],
                      [[_badge(f["severity"]), _e(f["stage"]), f"<b>{_e(f['item'])}</b>",
                        _e(f["detail"])] for f in top],
                      "No High, Medium or Low findings.")
    sections = [_section("Key Findings", f"{len(top)} rated issue(s)", top_html)]

    # 1. Subdomains
    if not subs:
        body = '<div class="empty">Skipped.</div>'
    else:
        src_bits = []
        for name, info in (subs.get("sources") or {}).items():
            if info["status"] == "ok":
                src_bits.append(f"{_e(name)}: <b>{info['count']}</b>")
            else:
                src_bits.append(f'{_e(name)}: <span style="color:var(--high)">{_e(info["error"])}</span>')
        bf = subs.get("bruteforce") or {}
        meta = " &middot; ".join(src_bits)
        if bf.get("enabled"):
            meta += (f"<br>Brute-force: {bf.get('words', 0)} words ({_e(bf.get('wordlist'))}), "
                     f"{bf.get('found', 0)} hit(s)")
            if bf.get("wildcard_filtered"):
                meta += f", {bf['wildcard_filtered']} wildcard false positive(s) dropped"
        wc = subs.get("wildcard") or {}
        if wc.get("detected"):
            meta += f"<br>Wildcard DNS detected &rarr; {_e(', '.join(wc['ips']))}"
        rows = []
        for i, r in enumerate(subs.get("subdomains", []), 1):
            addr = _e(", ".join(r.get("ips") or ([r["ip"]] if r.get("ip") else [])) or "-")
            if r.get("cname"):
                addr += f'<br><span class="muted">&rarr; {_e(r["cname"])}</span>'
            if r.get("wildcard_match"):
                addr += ' <span class="muted">(wildcard)</span>'
            if r["resolves"]:
                state = '<span class="badge b-ok">live</span>'
            elif r.get("dangling_cname"):
                state = _badge("Medium") + ' <span class="muted">dangling CNAME</span>'
            else:
                state = '<span class="muted">no DNS</span>'
            code = r.get("http_status")
            rows.append([str(i), f'<span class="mono">{_e(r["subdomain"])}</span>', addr, state,
                         _e(code) if code else '<span class="muted">-</span>',
                         _e(r.get("title") or "-"),
                         f'<span class="mono">{_e(r.get("server") or "-")}</span>',
                         _e(", ".join(r.get("sources") or []))])
        body = (f'<div class="sub">{meta}</div>'
                + (f'<div class="err">{_e(subs["error"])}</div>' if subs.get("error") else "")
                + _table(["#", "Subdomain", "IP / CNAME", "DNS", "HTTP", "Title", "Server", "Sources"],
                         rows, "No subdomains found."))
    sections.append(_section("1. Subdomain Enumeration",
                             "crt.sh, CertSpotter, AlienVault OTX, HackerTarget + DNS brute-force", body))

    # 2. Ports
    if scan.get("error"):
        body = f'<div class="err">{_e(scan["error"])}</div>'
    else:
        counts = scan.get("counts", {})
        rows = []
        for r in scan.get("results", []):
            if r["state"] == "open":
                sev, note = _port_risk(r)
                state = '<span class="badge b-ok">open</span>'
                risk = f"{_badge(sev)} <span class='muted'>{_e(note)}</span>"
            else:
                state = f'<span class="muted">{_e(r["state"])}</span>'
                risk = '<span class="muted">-</span>'
            rows.append([f"<b>{r['port']}/tcp</b>", state, _e(r["service"]),
                         f'<span class="mono">{_e(r["banner"] or "-")}</span>',
                         _e(r.get("banner_method") or "-"), risk])
        body = (f'<div class="sub">{_e(scan.get("host"))} ({_e(scan.get("ip"))}) &middot; '
                f'{counts.get("open", 0)} open, {counts.get("filtered", 0)} filtered, '
                f'{counts.get("closed", 0)} closed</div>'
                + _table(["Port", "State", "Service", "Banner", "Via", "Risk"], rows))
    sections.append(_section("2. TCP Port Scan", f"{scan.get('scanned', 0)} port(s)", body))

    # 3. Headers
    if hdrs.get("status_code") is None:
        body = f'<div class="err">{_e(hdrs.get("error") or "Not run.")}</div>'
    else:
        present = {p["header"]: p for p in hdrs.get("present", [])}
        missing = {m["header"]: m for m in hdrs.get("missing", [])}
        rows = []
        for h in SECURITY_HEADERS:
            if h in present:
                rows.append([f"<b>{_e(h)}</b>", '<span class="badge b-ok">present</span>',
                             '<span class="muted">-</span>',
                             f'<span class="mono">{_e(present[h]["value"])}</span>'])
            elif h in missing:
                rows.append([f"<b>{_e(h)}</b>", '<span class="muted">missing</span>',
                             _badge(missing[h]["severity"]), _e(missing[h]["description"])])
        body = (f'<div class="sub">{_e(hdrs.get("final_url"))} &middot; HTTP {_e(hdrs.get("status_code"))}'
                f'{" &middot; " + _e(hdrs["ssl_error"]) if hdrs.get("ssl_error") else ""}</div>'
                + _table(["Header", "Status", "Severity", "Value / Recommendation"], rows))
    sections.append(_section("3. HTTP Security Headers", f"score {hdrs.get('score') or '-'}", body))

    # 4. Fingerprinting
    if not fp:
        body = '<div class="empty">Not run.</div>'
    elif fp.get("skipped"):
        body = '<div class="empty">Skipped.</div>'
    elif fp.get("error"):
        body = f'<div class="err">{_e(fp["error"])}</div>'
    else:
        def evidence(rec):
            return f'<span class="mono">{_e(", ".join(rec.get("evidence") or []))}</span>'

        waf_rows = [[f"<b>{_e(r['name'])}</b>", _e(r["category"]),
                     _confidence_badge(r["confidence"]), evidence(r)] for r in waf_list]
        tech_rows = [[f"<b>{_e(r['name'])}</b>", _e(r["category"]),
                      f'<span class="mono">{_e(r.get("version") or "-")}</span>',
                      _confidence_badge(r["confidence"]), evidence(r)]
                     for r in fp.get("technologies") or []]
        body = (f'<div class="sub">{_e(fp.get("source_url") or hdrs.get("final_url") or "-")} '
                '&middot; passive, from the response the header audit fetched</div>'
                + _table(["WAF / CDN", "Category", "Confidence", "Evidence"], waf_rows,
                         "No WAF/CDN detected (passive check; absence is not proof).")
                + _table(["Technology", "Category", "Version", "Confidence", "Evidence"], tech_rows,
                         "No technologies identified from the response headers."))
    n_tech = len(fp.get("technologies") or [])
    sections.append(_section("4. WAF/CDN & Technology Fingerprinting",
                             (f"{len(waf_list)} WAF/CDN, {n_tech} "
                              f"technolog{'y' if n_tech == 1 else 'ies'}") if fp_ran else "passive",
                             body))

    # 5. SSL / DNS
    if not sd:
        body = '<div class="empty">Not run.</div>'
    elif not sd.get("ssl"):  # the stage failed before producing results
        body = f'<div class="err">{_e(sd.get("error") or "No results.")}</div>'
    else:
        c = sd["ssl"]
        days = c["days_remaining"]
        cert_rows = [["Status", _badge(c["severity"]) + f" <b>{_e(c['status'])}</b>"],
                     ["Subject", _e(c["subject"] or "-")], ["Issuer", _e(c["issuer"] or "-")],
                     ["Expires", _e(c["expires"] or "-")],
                     ["Days remaining", _e("-" if days is None else days)],
                     ["TLS version", _e(c["tls_version"] or "-")]]
        if c["verify_error"]:
            cert_rows.append(["Verification", _e(c["verify_error"])])
        if c["error"]:
            cert_rows.append(["Error", _e(c["error"])])
        dns_rows = []
        for key, label in (("spf", "SPF"), ("dmarc", "DMARC")):
            rec = (sd["dns"] or {}).get(key)
            if rec:
                dns_rows.append([f"<b>{label}</b>", _e(rec["status"]), _badge(rec["severity"]),
                                 f'<span class="mono">{_e(rec["record"] or "-")}</span>',
                                 _e(rec["note"])])
        body = (_table(["Certificate (443)", ""], [[f"<b>{a}</b>", b] for a, b in cert_rows])
                + (f'<div class="err">{_e(sd["dns"]["error"])}</div>' if sd["dns"].get("error") else "")
                + _table(["Check", "Status", "Severity", "Record", "Note"], dns_rows,
                         "DNS checks unavailable."))
    sections.append(_section("5. SSL/TLS & DNS Email Security", "certificate, SPF, DMARC", body))

    # 6. Paths
    if not paths:
        body = '<div class="empty">Not run.</div>'
    elif paths.get("error"):
        body = f'<div class="err">{_e(paths["error"])}</div>'
    else:
        rows = []
        for r in paths.get("results", []):
            code = r["status_code"]
            cls = ("ok" if 200 <= code < 300 else "low" if 300 <= code < 400
                   else "medium" if code in (401, 403) else "high" if code >= 500 else "info")
            rows.append([f'<a class="mono" href="{_e(r["url"])}" style="color:var(--text)">'
                         f'<b>{_e(r["path"])}</b></a>',
                         f'<span class="badge b-{cls}">{_e(r["status_text"])}</span>',
                         f'<span class="nw">{_e(r["size_human"])}</span>',
                         f'<span class="mono">{_e(r["content_type"])}</span>',
                         _e(r["response_detail"]),
                         _badge(r["severity"]),
                         f'<span class="muted">{_e(r["risk_note"])}</span>'])
        meta = (f'{_e(paths.get("base_url"))} &middot; {paths.get("total_paths", 0)} paths '
                f'({_e(paths.get("wordlist"))}) &middot; status filter '
                f'{_e(",".join(map(str, paths.get("status_codes", []))))}')
        if paths.get("baseline"):
            meta += ("<br>Soft-404 baseline: "
                     + _e(", ".join(f"{b['status_code']} / {human_size(b['size'])}"
                                    for b in paths["baseline"]))
                     + f" &middot; {paths.get('soft404_filtered', 0)} look-alike response(s) filtered")
        body = (f'<div class="sub">{meta}</div>'
                + _table(["Path", "Status", "Size", "Content-Type", "Response / Redirect",
                          "Severity", "Risk note"], rows, "No paths matched the status filter."))
    sections.append(_section("6. Sensitive Path & Directory Discovery",
                             f"{len(paths.get('results', []))} discovered, "
                             f"{len(paths.get('findings', []))} rated", body))

    # 7. JS & endpoints
    if not js:
        body = '<div class="empty">Not run.</div>'
    elif js.get("skipped"):
        body = '<div class="empty">Skipped.</div>'
    elif js.get("error"):
        body = f'<div class="err">{_e(js["error"])}</div>'
    else:
        limits = js.get("limits") or {}
        meta = (f'{_e(js.get("page_url"))} &middot; {len(js.get("scripts") or [])} same-site script(s) '
                f'fetched (max {_e(limits.get("max_files"))}, '
                f'{_e(human_size(limits.get("max_bytes") or 0))} each) &middot; '
                f'{_e(js.get("external_scripts", 0))} third-party script(s) skipped')
        if js.get("capped"):
            meta += "<br>More scripts were referenced than the file limit allows."
        if js.get("time_budget_hit"):
            meta += "<br>Time budget reached; remaining scripts were not fetched."
        file_rows = []
        for r in js.get("scripts") or []:
            status = (f'<span class="muted">{_e(r["error"])}</span>' if r["error"]
                      else _e(r["status_code"]))
            size = human_size(r["size"]) + (" (truncated)" if r["truncated"] else "")
            file_rows.append([f'<span class="mono">{_e(r["url"])}</span>', status,
                              f'<span class="nw">{_e(size)}</span>', _e(r["endpoints"]), _e(r["keys"])])
        ep_rows = [[_e(r["kind"]), f'<span class="mono">{_e(r["value"])}</span>', _e(r["scope"]),
                    f'<span class="mono muted">{_e(r["file"])}</span>']
                   for r in js.get("endpoints") or []]
        key_rows = [[f"<b>{_e(r['type'])}</b>", f'<span class="mono">{_e(r["value"])}</span>',
                     _badge(r["severity"]), _e(r["note"]),
                     f'<span class="mono muted">{_e(r["file"])}</span>']
                    for r in js.get("keys") or []]
        body = (f'<div class="sub">{meta}</div>'
                + _table(["JavaScript file", "Status", "Size", "Endpoints", "Keys"], file_rows,
                         "No same-site <script src> found on the main page.")
                + _table(["Type", "Endpoint", "Scope", "Found in"], ep_rows,
                         "No endpoints found in the fetched scripts.")
                + _table(["Key / identifier", "Value (masked)", "Severity", "Note", "Found in"],
                         key_rows, "No public keys or identifiers found."))
    sections.append(_section("7. JS & Endpoint Discovery",
                             (f"{len(js.get('endpoints') or [])} endpoint(s), "
                              f"{len(js.get('keys') or [])} key(s)") if js_ran else "passive",
                             body))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AutoRecon Report - {_e(report['target'])}</title>
<style>{HTML_CSS}</style>
</head>
<body>
<div class="wrap">
<header>
  <div><h1>AutoRecon<span>-CLI</span> Security Report</h1>
  <div class="muted">Target: <b style="color:var(--text)">{_e(report['target'])}</b></div></div>
  <div class="meta">Started <b>{_e(report.get('scan_started'))}</b><br>
  Duration <b>{_e(report.get('duration_seconds'))}s</b> &middot; v{_e(report.get('version'))}</div>
</header>
<div class="cards">{cards_html}</div>
{''.join(sections)}
<footer>Generated by AutoRecon-CLI v{_e(report.get('version'))}.
For authorized security testing and educational use only.</footer>
</div>
</body>
</html>
"""


def export_html(report: Dict[str, object], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(build_html_report(report))


EXPORTERS = {".json": export_json, ".csv": export_csv, ".html": export_html}


def export_report(report: Dict[str, object], path: str) -> None:
    ext = os.path.splitext(path)[1].lower()
    if ext == ".htm":
        ext = ".html"
    if ext not in EXPORTERS:
        console.print(f"[yellow]⚠ Unknown extension '{ext or 'none'}', saving as JSON.[/yellow]")
        path = os.path.splitext(path)[0] + ".json"
        ext = ".json"

    try:
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        EXPORTERS[ext](report, path)
        console.print(f"[bold green]✔ Report saved to {_m(os.path.abspath(path))}[/bold green]")
    except OSError as exc:
        console.print(f"[red]✘ Could not write report to {_m(path)}: {_m(exc)}[/red]")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def run_stage(name: str, func, *args, **kwargs) -> Dict[str, object]:
    """
    Run one recon stage so that its failure cannot end the whole scan.

    Any unexpected exception (for example from malformed data sent by the
    target) is reported and turned into {"error": ...}; the remaining stages
    still run and the report with every finished stage is still written.
    KeyboardInterrupt is not caught here, so Ctrl+C keeps working.
    """
    try:
        return func(*args, **kwargs)
    except Exception as exc:
        message = f"{name} failed: {exc.__class__.__name__}: {exc}"
        console.print(f"[red]✘ {_m(message)} - continuing with the next stage.[/red]")
        return {"error": message, "results": [], "findings": []}


def main() -> int:
    args = build_parser().parse_args()

    console.print(f"[bold cyan]{BANNER}[/bold cyan]", highlight=False)
    console.print(f"[dim]{CREDIT}[/dim]\n", highlight=False)
    console.print(Panel.fit(
        f"[bold]Target:[/bold] {args.domain}\n"
        f"[bold]Ports:[/bold] {len(args.ports)}  [bold]Threads:[/bold] {args.threads}  "
        f"[bold]Timeout:[/bold] {args.timeout}s  [bold]Output:[/bold] {args.output}\n"
        "[dim]For authorized security testing and educational use only.[/dim]",
        title=f"AutoRecon-CLI v{__version__}", border_style="cyan",
    ))

    started = time.time()
    report: Dict[str, object] = {
        "tool": "AutoRecon-CLI",
        "version": __version__,
        "target": args.domain,
        "scan_started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "subdomains": None,
        "port_scan": None,
        "headers_audit": None,
        "fingerprint": None,
        "ssl_dns": None,
        "path_scan": None,
        "js_discovery": None,
    }

    try:
        if args.skip_subdomains:
            console.print("[dim]Subdomain enumeration skipped (--skip-subdomains).[/dim]")
        else:
            report["subdomains"] = run_stage("Subdomain enumeration", run_subdomains, args.domain,
                                             wordlist=args.wordlist,
                                             bruteforce=not args.no_bruteforce)
        report["port_scan"] = run_stage("Port scan", run_port_scan, args.domain, args.ports,
                                        args.threads, args.timeout, show_all=args.show_all)
        headers = run_stage("Header audit", run_headers_audit, args.domain)
        report["headers_audit"] = headers
        if args.no_fingerprint:
            console.print("[dim]WAF/CDN & technology fingerprinting skipped (--no-fingerprint).[/dim]")
            report["fingerprint"] = _empty_fingerprint(skipped=True)
        else:
            report["fingerprint"] = run_stage("Fingerprinting", run_fingerprint, headers)
        report["ssl_dns"] = run_stage("SSL/DNS audit", run_ssl_dns, args.domain)
        # Reuse the scheme that worked for the header audit (https or http).
        base_url = None
        if headers.get("url"):
            base_url = headers["url"].split("://", 1)[0] + "://" + args.domain
        report["path_scan"] = run_stage("Path scan", run_path_scan, args.domain, base_url,
                                        wordlist=args.path_wordlist,
                                        status_codes=args.status_codes)
        if args.no_js:
            console.print("[dim]JS & endpoint discovery skipped (--no-js).[/dim]")
            report["js_discovery"] = _empty_js(skipped=True)
        else:
            report["js_discovery"] = run_stage("JS discovery", run_js_discovery, args.domain, headers)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted by user - saving partial results.[/yellow]")

    report["duration_seconds"] = round(time.time() - started, 2)
    console.rule("[bold blue]Summary")
    findings = collect_findings(report)
    console.print("Findings: " + "  ".join(
        f"[{SEVERITY_STYLES[s]}]{s}: {sum(f['severity'] == s for f in findings)}[/{SEVERITY_STYLES[s]}]"
        for s in SEVERITY_ORDER))
    export_report(report, args.output)
    console.print(f"Completed in [bold]{report['duration_seconds']}s[/bold].")
    return 0


if __name__ == "__main__":
    sys.exit(main())
