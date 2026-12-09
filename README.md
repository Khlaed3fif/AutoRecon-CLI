# AutoRecon-CLI

**Automated reconnaissance and web security auditing from a single command.**

AutoRecon-CLI maps a target's attack surface in seven stages: subdomains, open ports and service banners, HTTP security headers, passive WAF/CDN and technology fingerprinting, TLS certificate plus SPF/DMARC email security, exposed sensitive files, and API endpoints and public keys found in the site's JavaScript. You get a color-coded terminal report and a JSON, CSV or self-contained HTML export.

[![Version](https://img.shields.io/badge/version-1.5.0-blue.svg)](https://github.com/Khlaed3fif/AutoRecon-CLI)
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
- [Changelog](#changelog)
- [Legal Disclaimer](#legal-disclaimer)
- [License](#license)

---

## Features

### 1. Subdomain Enumeration: passive and active
- **Four keyless passive sources, queried concurrently:** [crt.sh](https://crt.sh), CertSpotter, AlienVault OTX and HackerTarget. If one source fails (HTTP 502, rate limits, timeouts), the others still count. The terminal shows each source as ✔ with its count or ✘ with the error.
- **Normalization and deduplication:** wildcard entries (`*.`) are stripped and out-of-scope look-alikes are rejected (`evilexample.com` does not match `example.com`). Every subdomain records which source(s) found it.
- **Active DNS brute-forcing** with a built-in list of 112 high-value prefixes (`www`, `vpn`, `dev`, `staging`, `jenkins`, `grafana`…) or your own wordlist (`-w`).
- **Wildcard DNS detection:** random labels are resolved first. If they answer with an IP or a CNAME, brute-force hits that point only at those wildcard answers are dropped as false positives.
- **Deep probing:** concurrent A and CNAME resolution (`dnspython`), then a quick HTTPS request with HTTP fallback for the status code, `<title>` and `Server` header of every live host.
- **Subdomain takeover hint:** a CNAME whose target no longer resolves is flagged as a *dangling CNAME* (Medium). This applies to names from passive sources and to names found only by DNS brute force: a wordlist hit such as `shop.example.com → gone.herokuapp.com` with no A record is kept and reported, not discarded as a miss.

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

### 4. WAF/CDN and Technology Fingerprinting
- **Passive, no extra traffic:** uses only the headers and `Set-Cookie` names of the final response that the header audit already fetched. No new requests are sent and the body is never read.
- **WAF/CDN detection:** Cloudflare, Akamai, AWS CloudFront, AWS WAF, Imperva Incapsula, Sucuri, F5 BIG-IP, Fastly, Azure Front Door, Barracuda and ModSecurity. ModSecurity is identified only from a `Server` string that anyone can set, so its confidence is capped at Medium.
- **Technology detection:**
  - web and app servers from `Server` / `X-Powered-By` (nginx, OpenResty, Apache, Microsoft IIS, LiteSpeed, Caddy, Gunicorn, Werkzeug, Kestrel, Jetty, Envoy) and languages/frameworks such as PHP, Python, ASP.NET, Express and Next.js;
  - `X-AspNet-Version` / `X-AspNetMvc-Version`, `X-Generator` (WordPress, Drupal, Joomla or any other generator), WordPress and Drupal hint headers, `Via` (Varnish, Squid) and `X-Runtime` (Ruby on Rails);
  - session cookie names: PHP, Java, ASP.NET, Laravel, CodeIgniter, Django, Express, Rails and WordPress. `AWSALB` / `awselb` are reported as the technology **AWS ELB**.
- **Confidence:** a strong indicator scores 2 points and a weak one 1. A total of 3 or more is **High**, 2 is **Medium** and 1 is **Low**. Every detection lists its evidence (the matching header or cookie name).
- **Version disclosure:** a version number in `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version` or `X-Generator` is reported as a Low finding.
- **Cookie values are never stored** by this stage, only cookie names. Header values are cut to 512 characters before matching and evidence to 120, non-printable characters are stripped, and all patterns are anchored and ReDoS-safe.
- Skip the stage with `--no-fingerprint`.

### 5. SSL/TLS Certificate and DNS Email Security
- Inspects the certificate on port 443: subject, issuer, expiry date, days remaining and TLS version. Status is **Valid**, **Expiring** (under 30 days), **Untrusted**, **Expired**, **Invalid** (malformed or out-of-range expiry date) or **Missing**. Expired and self-signed certificates are still decoded, so their details are reported.
- Evaluates **SPF** (`v=spf1`, including `+all`, `~all`, `-all` and duplicate records) and **DMARC** (`p=none`, `quarantine`, `reject`), rating the policy that mail receivers actually apply (RFC 7489):
  - If a subdomain has no DMARC record, the parent domain's record is used, and its **`sp=`** (subdomain policy) tag takes precedence over `p=`. For example, parent `p=reject; sp=none` is reported as *Monitor only* for the subdomain.
  - **Partial** (Medium): `p=quarantine` or `p=reject` with `pct` below 100, so the policy covers only part of the spoofed mail (e.g. `pct=0` enforces nothing).
  - **Invalid** (Medium): more than one DMARC record. Receivers then ignore DMARC entirely.

### 6. Sensitive Path and Directory Discovery
- Concurrently probes **~150 high-value paths** (25 threads): secrets and configs (`/.env`, `/.git/config`, `/web.config`…), admin panels (`/phpmyadmin`, `/manager/html`…), API docs (`/swagger.json`, `/actuator/env`…), backups and logs (`/backup.zip`, `/dump.sql`…), info-disclosure files (`/phpinfo.php`, `/server-status`…) and common directories.
- **Soft-404 filtering:** two random non-existent paths set a baseline. Any response with the same status code and a body size within ±5% is discarded.
- **Content signatures:** a 200 for a high-value file must look like the real thing (`[core]` in a Git config, `PK` for a ZIP, `CREATE TABLE` in a SQL dump), or it is downgraded to Info.
- Redirects are not followed, so the exact `Location` is captured. Each hit reports status text, size, MIME type, a title, snippet or redirect target, severity and a risk note.
- **No secrets copied into reports:** for `.env*` files and other credential files (including their HTTP 500 pages), only the key name is kept and the *whole* value is masked. A line with no key name is replaced entirely:

  | First line of the exposed file | Shown in terminal and reports |
  |---|---|
  | `DB_PASSWORD="correct horse battery"` | `DB_PASSWORD=***` |
  | `export API_KEY=abc123` | `API_KEY=***` |
  | `Authorization: Bearer eyJhbGci…` | `Authorization:***` |
  | `mysql -uroot -pS3cret` (e.g. `.bash_history`) | `(content redacted)` |

### 7. JS and Endpoint Discovery
- **Finds the site's own scripts:** fetches the main page once and parses it with the standard library's `html.parser`. Every `<script src>` and `<link rel="modulepreload">` is resolved against the page URL (or its `<base href>`), so `/assets/index-a1b2.js`, `./chunk.js` and `//cdn.example.com/x.js` all work.
- **Stays in scope:** only scripts on the target domain or its subdomains are downloaded. Third-party scripts (analytics, public CDNs) are counted but not fetched, `data:` and `javascript:` sources are ignored, and a redirect that leaves the target is not followed.
- **Safe limits:** at most **15 scripts** per target, at most **3 MB** of decoded content per file (larger files are cut and marked *truncated*), a request timeout, a read deadline per file and a total time budget for the stage. A file that fails or times out is recorded and the stage carries on.
- **Extracts, with bounded ReDoS-safe patterns:**
  - absolute `http`, `https`, `ws` and `wss` URLs, labelled *same-site* or *third-party*. Documentation, spec and font hosts such as `w3.org`, `svelte.dev`, `schema.org`, `reactjs.org` and `fonts.googleapis.com` are filtered out;
  - quoted relative API routes: `/api/…`, `/v1/…`, `/graphql`, `/rest/…`, `/auth/…`, `/oauth/…`, `/admin/…`, `/internal/…`;
  - public keys and identifiers. **Keys are masked** (`AKIA****MPLE`) everywhere; the full value is never stored:

    | Key | Severity |
    |---|---|
    | AWS access key ID (`AKIA…` / `ASIA…`) | 🟡 Medium |
    | Google / Firebase API key (`AIza…`) | 🔵 Low |
    | Cloudflare Turnstile sitekey (`0x4AAAA…`) | ⚪ Info |
    | reCAPTCHA sitekey (`6L…`) | ⚪ Info |
- Endpoints are an inventory, not findings, so they do not change the severity counts. Skip the stage with `--no-js`.

### Engineering
- Concurrency throughout (`ThreadPoolExecutor`) for I/O-bound work.
- Graceful degradation: network failures are caught and reported, and the scan continues. Each stage is also isolated, so an unexpected error in one stage is recorded in the report and the remaining stages still run. `Ctrl+C` saves partial results.
- Modular design: each stage is an independent module that returns plain dicts. The CLI handles rendering and export.
- Hostile targets are expected. Everything the target sends is treated as untrusted:
  - It is HTML-escaped in reports, so a hostile page title cannot inject script.
  - It is escaped for the terminal, so text such as `[/x]` in a banner cannot crash or restyle the output.
  - It is neutralised in CSV, so a cell starting with `=`, `+`, `-` or `@` is not run as a spreadsheet formula.
- Bounded network reads: response bodies are capped by *decoded* size (a gzip "bomb" cannot fill memory), and every body read and HTTP banner probe has a total deadline, so a server trickling one byte at a time cannot stall the scan. The header audit reads headers only.

---

## Project Structure

```
AutoRecon-CLI/
├── autorecon.py              # CLI entry point: argparse, rich terminal UI, findings summary, JSON/CSV/HTML export
├── modules/
│   ├── __init__.py           # Package exports and __version__
│   ├── subdomains.py         # 4 passive sources, DNS brute-force, wildcard detection, A/CNAME + HTTP probing
│   ├── port_scanner.py       # Threaded TCP connect scanner with 4-stage banner grabbing
│   ├── headers_audit.py      # HTTP security header audit and scoring (also keeps Set-Cookie lines for fingerprinting)
│   ├── fingerprint.py        # Passive WAF/CDN and technology fingerprinting from response headers and cookie names
│   ├── ssl_dns_audit.py      # TLS certificate inspection, SPF and DMARC evaluation
│   ├── path_scanner.py       # Sensitive path discovery with soft-404 filtering and severity rating
│   ├── js_discovery.py       # Same-site JavaScript download, endpoint/WebSocket/route and public-key extraction
│   └── http_utils.py         # Size- and time-bounded HTTP body reading shared by the scanners
├── tests/
│   ├── test_autorecon.py     # Offline unit tests (unittest + unittest.mock, no network calls)
│   ├── test_security_fixes.py # Regression tests for hostile-target hardening (v1.3.1)
│   ├── test_fingerprint.py   # WAF/CDN and technology fingerprinting tests (v1.4.0)
│   └── test_js_discovery.py  # JS and endpoint discovery tests (v1.5.0)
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
# Full seven-stage recon with the default ports, saved as JSON
python autorecon.py -d scanme.nmap.org

# Standalone HTML security report for selected ports
python autorecon.py -d testphp.vulnweb.com -p 21,22,80,443,8080 -o demo_report.html

# Quick, quiet run: passive subdomain sources only, web ports only, CSV output
python autorecon.py -d scanme.nmap.org --no-bruteforce -p 80,443 -o scanme.csv

# Skip WAF/CDN and technology fingerprinting
python autorecon.py -d scanme.nmap.org --no-fingerprint -o scanme.html

# Skip JS and endpoint discovery (no JavaScript files are downloaded)
python autorecon.py -d scanme.nmap.org --no-js -o scanme.html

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
| `--no-fingerprint` | – | off | Skip the WAF/CDN and technology fingerprinting stage (the HTML report shows "Skipped."). |
| `--path-wordlist` | `PATH_WORDLIST` | built-in (~150 paths) | Custom wordlist for path discovery: one path per line (a leading `/` is added if missing). |
| `--status-codes` | `STATUS_CODES` | `200,201,204,301,302,307,308,401,403,405,500` | HTTP status codes to report in path discovery. |
| `--no-js` | – | off | Skip the JS and endpoint discovery stage (the HTML report shows "Skipped."). |
| `-v`, `--version` | – | – | Print the version and exit. |
| `-h`, `--help` | – | – | Show the help message and exit. |

**Fixed internal timeouts** (per socket read):
- passive sources 20 s;
- DNS 3 s;
- subdomain HTTP probe 3 s;
- header audit 10 s;
- TLS/DNS checks 5 s;
- each path request 8 s;
- JS discovery 10 s per request.

**Total deadlines:**
- path response body 15 s;
- subdomain probe body 10 s;
- header-audit redirect chain 30 s;
- port HTTP banner probe 8 s;
- JS discovery: 20 s per file body, 120 s for all script downloads.

---

## Reports

| Format | Best for | Contents |
|---|---|---|
| **JSON** | Automation, archiving, diffing scans | The full nested result of every stage, including raw response headers, source status and the soft-404 baseline. Fingerprinting results are under the `fingerprint` key (`waf`, `technologies`, `disclosures`, `cookies`), and JS discovery under `js_discovery` (`scripts`, `endpoints`, `keys`). |
| **CSV** | Sorting and filtering in Excel | One finding per row: `category, target, item, status, severity, detail`. UTF-8 with BOM, so Excel opens it correctly. Cells that start with a formula character are prefixed with `'`. Fingerprinting adds the categories `waf`, `tech` and `disclosure`; JS discovery adds `js_file`, `endpoint` and `js_key`. |
| **HTML** | Sharing with people | A single dark-themed file with no external assets or JavaScript: summary cards (including **WAF / CDN** and **JS endpoints** cards), a Key Findings list, color-coded severity badges and a table for each of the seven stages. Section 4 has separate WAF/CDN and Technologies tables with confidence badges; Section 7 lists the JavaScript files, endpoints and masked keys. |

---

## Severity Model

| Finding | Severity |
|---|---|
| Missing `Strict-Transport-Security` / `Content-Security-Policy` | 🔴 High |
| Expired TLS certificate, SPF `+all` | 🔴 High |
| Exposed secrets, VCS metadata, backups/dumps, DB admin UIs, `/actuator/env` | 🔴 High |
| Telnet, SMB, Redis or Docker API port open | 🔴 High |
| Missing `X-Frame-Options` / `X-Content-Type-Options` | 🟡 Medium |
| Untrusted, missing or invalid-date certificate; SPF missing/neutral; DMARC missing, `p=none`, Partial (`pct` < 100) or Invalid (multiple records) | 🟡 Medium |
| Exposed admin panels, API docs, logs, `phpinfo`, `server-status` | 🟡 Medium |
| FTP, RDP, VNC or database port open; dangling CNAME | 🟡 Medium |
| AWS access key ID in a same-site JavaScript file | 🟡 Medium |
| Missing `Referrer-Policy` / `Permissions-Policy` | 🔵 Low |
| Certificate expiring within 30 days; SPF `~all`; DMARC `p=quarantine` | 🔵 Low |
| Login pages, readmes/changelogs, HTTP 500, or a High/Medium path behind 401/403 | 🔵 Low |
| Google / Firebase API key in JavaScript | 🔵 Low |
| Version number disclosed in `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version` or `X-Generator` | 🔵 Low |
| Other open ports, redirects, standard files (`robots.txt`, `sitemap.xml`) | ⚪ Info |
| Detected WAF/CDN or technology (counted in the summary) | ⚪ Info |
| Turnstile or reCAPTCHA sitekey in JavaScript (public by design) | ⚪ Info |

---

## Screenshots

**Terminal output**

![AutoRecon-CLI terminal output](docs/screenshots/cli_output.png)

**HTML report**

![AutoRecon-CLI HTML report](docs/screenshots/html_report.png)

> The screenshots were taken with v1.3.x and do not show the fingerprinting stage (v1.4.0) or the JS and endpoint discovery stage (v1.5.0).

> To add your own: run a scan, then save the screenshots as `docs/screenshots/cli_output.png` and `docs/screenshots/html_report.png`.

---

## Running the Tests

The test suite has **143 tests** and uses only the standard library (`unittest` and `unittest.mock`). Every network call is mocked, so it runs offline in a couple of seconds.

```bash
python -m unittest discover -s tests -v
# Windows with the Python launcher:
py -m unittest discover -s tests -v
```

- `tests/test_autorecon.py` (35 tests) covers:
  - subdomain normalization, deduplication and wildcard filtering;
  - header auditing and scoring;
  - soft-404 detection and path classification;
  - banner parsing and CLI validators;
  - JSON/CSV/HTML report generation, including HTML escaping of target-controlled content.
- `tests/test_security_fixes.py` (41 tests) covers hostile-target behaviour:
  - stage isolation;
  - terminal markup escaping and CSV formula neutralisation;
  - full secret redaction;
  - malformed `Content-Length` and certificate dates;
  - decompression bombs and trickling responses;
  - DMARC `sp`/`pct`/duplicate handling;
  - dangling CNAMEs found by brute force.
- `tests/test_fingerprint.py` (29 tests) covers:
  - WAF/CDN and technology detection from headers and cookie names;
  - confidence scoring and the ModSecurity Medium cap;
  - version disclosure;
  - hostile input (long values, non-printable characters, ReDoS-shaped strings);
  - CSV and HTML output of the new stage (including escaping), and the `--no-fingerprint` flag.
- `tests/test_js_discovery.py` (38 tests) covers:
  - script URL extraction: relative, `./`, protocol-relative and `<base href>` resolution, third-party and look-alike hosts, `data:` sources, the 15-file limit;
  - endpoint patterns: HTTP and WebSocket URLs, relative API routes, noise-domain filtering, deduplication and caps, ReDoS-shaped input;
  - key detection, boundaries and masking (raw values never stored);
  - fetching: the 3 MB cap, endless and gzip-bomb bodies, slow-body deadline, timeouts, in-scope and out-of-scope redirects, redirect loops;
  - the whole stage with mocked responses, and its terminal, CSV and HTML output (escaping, formula neutralisation, `--no-js`).

---

## Notes and Limitations

- The passive sources are free public services with rate limits. crt.sh often returns 502/503, AlienVault OTX may answer 403 to unauthenticated clients, and HackerTarget allows only a few free queries per day. Failed sources are reported, and the rest of the scan continues.
- This is a TCP **connect** scan: it does not need elevated privileges, but the target's logs will record it. It does not replace a full scanner such as Nmap. UDP is not scanned.
- Banner grabbing sends small probes (`HEAD /`, `PING`, blank lines). Silent ports take longer, because each probe waits up to the timeout.
- Port scanning and subdomain resolution use IPv4.
- JS discovery reads only the scripts referenced by the main page; code loaded later at runtime (lazy chunks, scripts injected by other scripts) is not followed. Found endpoints are leads for manual review: the stage does not call them.
- Fingerprinting is passive and uses response headers only. Not detecting a WAF or CDN is not proof that none is in place, and headers and cookie names can be removed or spoofed by the server, so treat detections as hints, not facts.
- The DMARC parent-domain fallback drops the first label, so it can be wrong for multi-part TLDs such as `co.uk`.

---

## Changelog

**v1.5.0 – JS and endpoint discovery.**
- New Stage 7: downloads the site's own JavaScript (up to 15 files, 3 MB each, with timeouts and a stage time budget) and extracts HTTP and WebSocket URLs, relative API routes and public keys or sitekeys.
- Script discovery uses the standard library (`html.parser`, `urllib.parse`) and skips third-party scripts; redirects that leave the target are not followed.
- Keys are masked before they are stored; AWS key IDs are rated Medium and Google/Firebase keys Low.
- New `--no-js` flag; new HTML "JS endpoints" card and section; CSV categories `js_file`, `endpoint`, `js_key`; JSON key `js_discovery`.
- 38 new tests (143 in total).

**v1.4.0 – WAF/CDN and technology fingerprinting.**
- New Stage 4: passive WAF/CDN and technology detection from the final response headers and `Set-Cookie` names already fetched by the header audit (no new requests, body never read). SSL/TLS & DNS is now Stage 5 and path discovery Stage 6.
- Detects 11 WAF/CDN products and common web servers, frameworks, CMSs, caches and session cookies, each with High/Medium/Low confidence and evidence.
- Version numbers in `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version` and `X-Generator` are reported as Low "Version disclosure" findings.
- New `--no-fingerprint` flag; new HTML "WAF / CDN" card and section; CSV categories `waf`, `tech`, `disclosure`; JSON key `fingerprint`.
- The header audit now keeps each `Set-Cookie` line (up to 50) so cookie names survive.
- Hardened against hostile headers: input truncation, non-printable stripping, ReDoS-safe patterns, escaped output.
- 29 new tests (105 in total).

**v1.3.1 – Security hardening.** Twelve robustness and security fixes for scanning hostile targets:
- Per-stage error isolation: a failing stage no longer aborts the run or loses the report.
- Rich markup escaping for all target-supplied text.
- CSV formula-injection protection.
- Full secret redaction (`***` / `(content redacted)`).
- Correct DMARC evaluation (`sp`, `pct` → **Partial**, multiple records → **Invalid**).
- Dangling CNAMEs found by brute force are now reported.
- Size- and time-bounded HTTP reads: decoded-size cap, total deadlines, header audit without body reads, port-probe deadline.
- Safe `Content-Length` and certificate-date parsing.
- 41 new regression tests (76 in total).

**v1.3.0** – Initial public release.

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
