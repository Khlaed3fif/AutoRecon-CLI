# AutoRecon-CLI

**Automated reconnaissance and web security auditing from a single command.**

AutoRecon-CLI maps a target's attack surface in five stages: subdomains, open ports and service banners, HTTP security headers, TLS certificate plus SPF/DMARC email security, and exposed sensitive files. You get a color-coded terminal report and a JSON, CSV or self-contained HTML export.

[![Version](https://img.shields.io/badge/version-1.3.0-blue.svg)](https://github.com/Khlaed3fif/AutoRecon-CLI)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-3776AB.svg?logo=python&logoColor=white)](https://www.python.org/)

> ⚠️ **For authorized security testing and educational use only.** Read the [Legal Disclaimer](#legal-disclaimer) before use.

---

## Table of Contents

- [Features](#features)
- [Project Structure](#project-structure)
- [Installation](#installation)
- [Usage](#usage)
- [CLI Arguments](#cli-arguments)
- [Reports](#reports)
- [Severity Model](#severity-model)
- [Screenshots](#screenshots)
- [Running the Tests](#running-the-tests)
- [Notes and Limitations](#notes-and-limitations)
- [Legal Disclaimer](#legal-disclaimer)
- [License](#license)

---

## Features

### 1. Subdomain Enumeration: passive and active
- **Four keyless passive sources, queried concurrently:** [crt.sh](https://crt.sh), CertSpotter, AlienVault OTX and HackerTarget. If one source fails (HTTP 502, rate limits, timeouts), the others still count. The terminal shows each source as ✔ with its count or ✘ with the error.
- **Normalization and deduplication:** wildcard entries (`*.`) are stripped and out-of-scope look-alikes are rejected (`evilexample.com` does not match `example.com`). Every subdomain records which source(s) found it.
- **Active DNS brute-forcing** with a built-in list of 112 high-value prefixes (`www`, `vpn`, `dev`, `staging`, `jenkins`, `grafana`…) or your own wordlist (`-w`).
- **Wildcard DNS detection:** random labels are resolved first. If they answer, brute-force hits that point only at the wildcard IPs are dropped as false positives.
- **Deep probing:** concurrent A and CNAME resolution (`dnspython`), then a quick HTTPS request with HTTP fallback for the status code, `<title>` and `Server` header of every live host.
- **Subdomain takeover hint:** a CNAME whose target no longer resolves is flagged as a *dangling CNAME*.

### 2. TCP Port Scan with Multi-Stage Banner Grabbing
- Multi-threaded TCP connect scan (no root or admin rights needed) that reports each port as **open**, **closed** or **filtered**.
- A 4-stage banner grabber runs on every open port:
  1. **Passive read** (0.8 s) for server-first protocols: SSH, FTP, SMTP, POP3, IMAP. Binary greetings such as MySQL are reduced to their readable version string.
  2. **Implicit TLS** on ports 465, 993 and 995: the socket is wrapped in TLS before reading.
  3. **Active probes**: an HTTP `HEAD /` request (over TLS on 443/8443, or as a fallback) reports `Server` and `X-Powered-By` together, e.g. `nginx/1.24.0 (PHP/8.2)`. Redis (6379) gets a `PING`.
  4. **Generic nudge** (`\r\n\r\n`) for services that only answer after input.
- With more than 25 ports, the terminal lists only open ports and the summary line counts filtered and closed ones (`--show-all` lists every port).

### 3. HTTP Security Header Audit
Fetches the site over HTTPS (HTTP fallback; invalid certificates are tolerated and reported) and checks `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` and `Permissions-Policy`. Each missing header is rated, and the result is a score out of 6.

### 4. SSL/TLS Certificate and DNS Email Security
- Inspects the certificate on port 443: subject, issuer, expiry date, days remaining and TLS version. Status is **Valid**, **Expiring** (under 30 days), **Untrusted**, **Expired** or **Missing**. Expired and self-signed certificates are still decoded, so their details are reported.
- Evaluates **SPF** (`v=spf1`, including `+all`, `~all`, `-all` and duplicate records) and **DMARC** (`p=none`, `quarantine`, `reject`). If a subdomain has no DMARC record, the parent domain's policy is used, as mail receivers do.

### 5. Sensitive Path and Directory Discovery
- Concurrently probes **~150 high-value paths** (25 threads): secrets and configs (`/.env`, `/.git/config`, `/web.config`…), admin panels (`/phpmyadmin`, `/manager/html`…), API docs (`/swagger.json`, `/actuator/env`…), backups and logs (`/backup.zip`, `/dump.sql`…), info-disclosure files (`/phpinfo.php`, `/server-status`…) and common directories.
- **Soft-404 filtering:** two random non-existent paths set a baseline. Any response with the same status code and a body size within ±5% is discarded.
- **Content signatures:** a 200 for a high-value file must look like the real thing (`[core]` in a Git config, `PK` for a ZIP, `CREATE TABLE` in a SQL dump), or it is downgraded to Info.
- Redirects are not followed, so the exact `Location` is captured. Each hit reports status text, size, MIME type, a title, snippet or redirect target, severity and a risk note.
- **No secrets copied into reports:** `.env` and credential snippets keep the key names but mask the values (`DB_PASSWORD=***`).

### Engineering
- Concurrency throughout (`ThreadPoolExecutor`) for I/O-bound work.
- Graceful degradation: network failures are caught and reported, and the scan continues. `Ctrl+C` saves partial results.
- Modular design: each stage is an independent module that returns plain dicts. The CLI handles rendering and export.
- Target-controlled text is HTML-escaped in reports, so a hostile page title cannot inject script into your report.

---

## Project Structure

```
AutoRecon-CLI/
├── autorecon.py              # CLI entry point: argparse, rich terminal UI, findings summary, JSON/CSV/HTML export
├── modules/
│   ├── __init__.py           # Package exports and __version__
│   ├── subdomains.py         # 4 passive sources, DNS brute-force, wildcard detection, A/CNAME + HTTP probing
│   ├── port_scanner.py       # Threaded TCP connect scanner with 4-stage banner grabbing
│   ├── headers_audit.py      # HTTP security header audit and scoring
│   ├── ssl_dns_audit.py      # TLS certificate inspection, SPF and DMARC evaluation
│   └── path_scanner.py       # Sensitive path discovery with soft-404 filtering and severity rating
├── tests/
│   └── test_autorecon.py     # Offline unit tests (unittest + unittest.mock, no network calls)
├── docs/
│   └── screenshots/          # Images used in this README
├── requirements.txt          # Third-party dependencies
├── LICENSE                   # MIT License
└── README.md
```

---

## Installation

Requires **Python 3.8 or newer**.

```bash
# 1. Clone the repository
git clone https://github.com/Khlaed3fif/AutoRecon-CLI.git
cd AutoRecon-CLI

# 2. (Optional) Create and activate a virtual environment
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Check the installation
python autorecon.py --help
```

Dependencies: [`requests`](https://pypi.org/project/requests/) and [`urllib3`](https://pypi.org/project/urllib3/) (HTTP), [`rich`](https://pypi.org/project/rich/) (terminal UI) and [`dnspython`](https://pypi.org/project/dnspython/) (DNS queries).

---

## Usage

```
python autorecon.py -d <domain> [options]
```

The examples below use only hosts that are published for security testing: [`scanme.nmap.org`](http://scanme.nmap.org) (provided by the Nmap project) and [`testphp.vulnweb.com`](http://testphp.vulnweb.com) (a deliberately vulnerable demo site from Acunetix).

```bash
# Full five-stage recon with the default ports, saved as JSON
python autorecon.py -d scanme.nmap.org

# Standalone HTML security report for selected ports
python autorecon.py -d testphp.vulnweb.com -p 21,22,80,443,8080 -o demo_report.html

# Quick, quiet run: passive subdomain sources only, web ports only, CSV output
python autorecon.py -d scanme.nmap.org --no-bruteforce -p 80,443 -o scanme.csv

# Wider port range with more threads; terminal shows only open ports
python autorecon.py -d scanme.nmap.org -p 1-1024 -t 100 --skip-subdomains

# Same scan, but list closed and filtered ports too
python autorecon.py -d scanme.nmap.org -p 1-1024 -t 100 --skip-subdomains --show-all

# Custom wordlists, keeping only 200 and 403 responses in path discovery
python autorecon.py -d testphp.vulnweb.com -w my_subdomains.txt --path-wordlist my_paths.txt --status-codes 200,403 -o report.html
```

Please be gentle with these public test hosts. Avoid aggressive thread counts and repeated full-range scans.

---

## CLI Arguments

| Flag | Argument | Default | Description |
|---|---|---|---|
| `-d`, `--domain` | `DOMAIN` | *required* | Target domain. A scheme, credentials, path and port are stripped (`https://Example.com/x` becomes `example.com`). |
| `-p`, `--ports` | `PORTS` | `21,22,25,53,80,110,143,443,445,3306,3389,8080,8443` | Comma-separated ports and/or ranges, e.g. `22,80,8000-8010`. |
| `-t`, `--threads` | `THREADS` | `20` | Concurrent threads for port scanning (1–500). |
| `-o`, `--output` | `OUTPUT` | `recon_report.json` | Report file. The extension picks the format: `.json`, `.csv` or `.html` (`.htm` works too; anything else falls back to JSON). |
| `--timeout` | `TIMEOUT` | `1.5` | Per-port socket timeout in seconds (connect and banner probes). |
| `--show-all` | – | off | List closed/filtered ports in the terminal even when scanning more than 25 ports. |
| `--skip-subdomains` | – | off | Skip the whole subdomain enumeration stage. |
| `-w`, `--wordlist` | `WORDLIST` | built-in (112 names) | Custom wordlist for DNS brute-forcing: one prefix per line, `#` comments allowed. |
| `--no-bruteforce` | – | off | Skip active DNS brute-forcing and use passive sources only. |
| `--path-wordlist` | `PATH_WORDLIST` | built-in (~150 paths) | Custom wordlist for path discovery: one path per line (a leading `/` is added if missing). |
| `--status-codes` | `STATUS_CODES` | `200,201,204,301,302,307,308,401,403,405,500` | HTTP status codes to report in path discovery. |
| `-v`, `--version` | – | – | Print the version and exit. |
| `-h`, `--help` | – | – | Show the help message and exit. |

**Fixed internal timeouts:** passive sources 20 s, DNS 3 s, subdomain HTTP probe 3 s, header audit 10 s, TLS/DNS checks 5 s, each path request 8 s.

---

## Reports

| Format | Best for | Contents |
|---|---|---|
| **JSON** | Automation, archiving, diffing scans | The full nested result of every stage, including raw response headers, source status and the soft-404 baseline. |
| **CSV** | Sorting and filtering in Excel | One finding per row: `category, target, item, status, severity, detail`. UTF-8 with BOM, so Excel opens it correctly. |
| **HTML** | Sharing with people | A single dark-themed file with no external assets or JavaScript: summary cards, a Key Findings list, color-coded severity badges and a table for each of the five stages. |

---

## Severity Model

| Finding | Severity |
|---|---|
| Missing `Strict-Transport-Security` / `Content-Security-Policy` | 🔴 High |
| Expired TLS certificate, SPF `+all` | 🔴 High |
| Exposed secrets, VCS metadata, backups/dumps, DB admin UIs, `/actuator/env` | 🔴 High |
| Telnet, SMB, Redis or Docker API port open | 🔴 High |
| Missing `X-Frame-Options` / `X-Content-Type-Options` | 🟡 Medium |
| Untrusted or missing certificate; SPF missing/neutral; DMARC missing or `p=none` | 🟡 Medium |
| Exposed admin panels, API docs, logs, `phpinfo`, `server-status` | 🟡 Medium |
| FTP, RDP, VNC or database port open; dangling CNAME | 🟡 Medium |
| Missing `Referrer-Policy` / `Permissions-Policy` | 🔵 Low |
| Certificate expiring within 30 days; SPF `~all`; DMARC `p=quarantine` | 🔵 Low |
| Login pages, readmes/changelogs, HTTP 500, or a High/Medium path behind 401/403 | 🔵 Low |
| Other open ports, redirects, standard files (`robots.txt`, `sitemap.xml`) | ⚪ Info |

---

## Screenshots

**Terminal output**

![AutoRecon-CLI terminal output](docs/screenshots/cli_output.png)

**HTML report**

![AutoRecon-CLI HTML report](docs/screenshots/html_report.png)

> To add your own: run a scan, then save the screenshots as `docs/screenshots/cli_output.png` and `docs/screenshots/html_report.png`.

---

## Running the Tests

The test suite uses only the standard library (`unittest` and `unittest.mock`). Every network call is mocked, so it runs offline in well under a second.

```bash
python -m unittest discover -s tests -v
```

It covers subdomain normalization, deduplication and wildcard filtering, header auditing and scoring, soft-404 detection and path classification, banner parsing, CLI validators, and JSON/CSV/HTML report generation, including HTML escaping of target-controlled content.

---

## Notes and Limitations

- The passive sources are free public services with rate limits. crt.sh often returns 502/503, AlienVault OTX may answer 403 to unauthenticated clients, and HackerTarget allows only a few free queries per day. Failed sources are reported, and the rest of the scan continues.
- This is a TCP **connect** scan: it does not need elevated privileges, but the target's logs will record it. It does not replace a full scanner such as Nmap. UDP is not scanned.
- Banner grabbing sends small probes (`HEAD /`, `PING`, blank lines). Silent ports take longer, because each probe waits up to the timeout.
- Port scanning and subdomain resolution use IPv4.
- The DMARC parent-domain fallback drops the first label, so it can be wrong for multi-part TLDs such as `co.uk`.

---

## Legal Disclaimer

**AutoRecon-CLI is intended strictly for authorized security testing and educational purposes.**

- Only scan systems that you own or that you have **explicit, written permission** to test.
- Unauthorized port scanning, brute-forcing and reconnaissance may violate laws such as the U.S. Computer Fraud and Abuse Act (CFAA), the UK Computer Misuse Act and similar laws in other jurisdictions. It may also break your network provider's terms of service.
- The author and contributors accept **no liability** for misuse of this software or for any damage it causes. By using AutoRecon-CLI you accept full responsibility for complying with all applicable laws and regulations.

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Khaled.

**Developed by Khaled ([@Khlaed3fif](https://github.com/Khlaed3fif))** · [github.com/Khlaed3fif/AutoRecon-CLI](https://github.com/Khlaed3fif/AutoRecon-CLI)
