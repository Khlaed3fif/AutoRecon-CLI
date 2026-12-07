"""
SSL/TLS certificate inspection and DNS email-security (SPF / DMARC) checks.

The certificate on port 443 is fetched with full verification first. If
verification fails (self-signed, hostname mismatch, expired...) the
certificate is fetched again without verification so its details can still
be reported, and the verification error is recorded.

DNS TXT lookups use dnspython. If the package is missing, the DNS part
reports an error and the SSL part still runs.
"""

from __future__ import annotations

import os
import socket
import ssl
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

try:
    import dns.exception
    import dns.resolver
    HAVE_DNSPYTHON = True
except ImportError:  # pragma: no cover - reported at runtime instead
    HAVE_DNSPYTHON = False

EXPIRY_WARNING_DAYS = 30
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


# --------------------------------------------------------------------------- #
# SSL / TLS
# --------------------------------------------------------------------------- #
def _name_to_str(name) -> str:
    """Flatten getpeercert()'s nested ((('CN', 'x'),),) tuples."""
    if not name:
        return ""
    parts = []
    for rdn in name:
        for key, value in rdn:
            if key in ("commonName", "organizationName", "countryName"):
                short = {"commonName": "CN", "organizationName": "O", "countryName": "C"}[key]
                parts.append(f"{short}={value}")
    return ", ".join(parts)


def _decode_der(der: bytes) -> Dict[str, object]:
    """
    Decode a DER certificate into getpeercert()-style dict without extra
    dependencies, using the stdlib's internal PEM decoder.
    """
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(pem)
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:
        return {}
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def _verify_context() -> ssl.SSLContext:
    """
    Verified context trusting both the OS store and certifi's Mozilla bundle.
    The Windows store fetches some roots lazily, so on its own it can report
    perfectly valid certificates as "unable to get local issuer certificate".
    """
    ctx = ssl.create_default_context()
    try:
        import certifi  # installed with requests
        ctx.load_verify_locations(cafile=certifi.where())
    except (ImportError, OSError, ssl.SSLError):
        pass
    return ctx


def _fetch_cert(domain: str, port: int, timeout: float, verify: bool):
    ctx = _verify_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((domain, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=domain) as tls:
            der = tls.getpeercert(binary_form=True)
            cert = tls.getpeercert() if verify else _decode_der(der or b"")
            return cert, tls.version()


def check_ssl(domain: str, port: int = 443, timeout: float = 5.0) -> Dict[str, object]:
    """
    Inspect the TLS certificate served on `port`.

    status is one of: Valid, Expiring (valid but < 30 days left),
    Untrusted (verification failed but not expired), Expired, Missing.
    """
    result: Dict[str, object] = {
        "port": port, "status": "Missing", "severity": "Medium",
        "issuer": "", "subject": "", "not_before": "", "expires": "",
        "days_remaining": None, "tls_version": "", "verify_error": None,
        "error": None, "note": "",
    }

    cert: Optional[dict] = None
    try:
        cert, result["tls_version"] = _fetch_cert(domain, port, timeout, verify=True)
    except ssl.SSLCertVerificationError as exc:
        result["verify_error"] = exc.verify_message or str(exc)
        try:
            cert, result["tls_version"] = _fetch_cert(domain, port, timeout, verify=False)
        except (ssl.SSLError, OSError) as exc2:
            result["error"] = f"TLS handshake failed: {exc2}"
    except ConnectionRefusedError:
        result["error"] = f"port {port} closed (connection refused)"
    except socket.timeout:
        result["error"] = f"port {port} timed out (filtered?)"
    except ssl.SSLError as exc:
        result["error"] = f"TLS handshake failed: {exc.reason or exc}"
    except OSError as exc:
        result["error"] = f"connection failed: {exc}"

    if not cert:
        result["note"] = "No TLS certificate served on 443; traffic is likely sent in clear text."
        if result["verify_error"] and not result["error"]:
            result["error"] = "certificate could not be decoded"
        return result

    result["issuer"] = _name_to_str(cert.get("issuer"))
    result["subject"] = _name_to_str(cert.get("subject"))
    result["not_before"] = cert.get("notBefore", "")
    result["expires"] = cert.get("notAfter", "")

    bad_date = False
    if result["expires"]:
        # notAfter comes from the target (also via the unverified retry), so it
        # can be malformed or out of range. Epoch + timedelta avoids the
        # platform gmtime() limits of fromtimestamp() (e.g. dates before 1970
        # on Windows); anything still unparseable is reported, not raised.
        try:
            expiry = _EPOCH + timedelta(seconds=ssl.cert_time_to_seconds(result["expires"]))
            result["expires"] = expiry.strftime("%Y-%m-%d %H:%M UTC")
            result["days_remaining"] = (expiry - datetime.now(timezone.utc)).days
        except (ValueError, OverflowError, OSError) as exc:
            bad_date = True
            result["error"] = f"could not parse certificate expiry date: {exc.__class__.__name__}"

    days = result["days_remaining"]
    if bad_date:
        result.update(status="Invalid", severity="Medium",
                      note="Certificate expiry date (notAfter) is malformed or out of range.")
    elif days is not None and days < 0:
        result.update(status="Expired", severity="High",
                      note=f"Certificate expired {abs(days)} day(s) ago.")
    elif result["verify_error"]:
        result.update(status="Untrusted", severity="Medium",
                      note=f"Certificate not trusted: {result['verify_error']}.")
    elif days is not None and days < EXPIRY_WARNING_DAYS:
        result.update(status="Expiring", severity="Low",
                      note=f"Certificate expires in {days} day(s); renew soon.")
    else:
        result.update(status="Valid", severity="Info", note="Certificate is trusted and in date.")
    return result


# --------------------------------------------------------------------------- #
# DNS (SPF / DMARC)
# --------------------------------------------------------------------------- #
def _txt_records(name: str, timeout: float) -> List[str]:
    """Return TXT strings for `name`; [] when the name or record does not exist."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    try:
        answer = resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    return [b"".join(r.strings).decode("utf-8", errors="replace") for r in answer]


def _parent_domain(domain: str) -> Optional[str]:
    """Rough organisational domain: drop the left-most label if 3+ labels."""
    labels = domain.split(".")
    return ".".join(labels[1:]) if len(labels) > 2 else None


def _evaluate_spf(records: List[str]) -> Dict[str, object]:
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return {"record": None, "status": "Missing", "severity": "Medium",
                "note": "No SPF record: anyone can send mail claiming to be this domain."}
    if len(spf) > 1:
        return {"record": " | ".join(spf), "status": "Invalid", "severity": "Medium",
                "note": "Multiple SPF records found; receivers treat this as a permanent error."}
    rec = spf[0]
    lower = rec.lower()
    if "+all" in lower or lower.rstrip().endswith(" all"):
        return {"record": rec, "status": "Weak", "severity": "High",
                "note": "'+all' authorises every server on the internet to send mail."}
    if "-all" in lower:
        return {"record": rec, "status": "Strict", "severity": "Info",
                "note": "Hard fail (-all) for unauthorised senders."}
    if "~all" in lower:
        return {"record": rec, "status": "Soft fail", "severity": "Low",
                "note": "Soft fail (~all): spoofed mail is usually only marked, not rejected."}
    return {"record": rec, "status": "Neutral", "severity": "Medium",
            "note": "No enforcing 'all' mechanism ('?all' or none); spoofing is not blocked."}


def _evaluate_dmarc(records: List[str], source: str, for_subdomain: bool = False) -> Dict[str, object]:
    """
    Rate the DMARC policy that receivers actually apply (RFC 7489).

    `for_subdomain` is True when the record was inherited from the
    organisational domain: receivers then use its `sp` tag (falling back to
    `p`). `pct` below 100 only applies the policy to part of the failing mail,
    and more than one DMARC record means receivers apply no policy at all.
    """
    dmarc = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        return {"record": None, "policy": None, "source": source, "status": "Missing",
                "severity": "Medium",
                "note": "No DMARC policy: receivers get no instruction for spoofed mail."}
    if len(dmarc) > 1:
        return {"record": " | ".join(dmarc), "policy": None, "source": source,
                "status": "Invalid", "severity": "Medium",
                "note": "Multiple DMARC records found; receivers ignore DMARC entirely."}
    rec = dmarc[0]
    tags = {}
    for part in rec.split(";"):
        key, _, value = part.strip().partition("=")
        tags[key.strip().lower()] = value.strip().lower()
    tag = "sp" if for_subdomain and tags.get("sp") else "p"
    policy = tags.get(tag, "")
    pct_raw = tags.get("pct", "100")
    pct = int(pct_raw) if pct_raw.isascii() and pct_raw.isdigit() and int(pct_raw) <= 100 else 100
    base = {"record": rec, "policy": policy or None, "source": source}
    if policy in ("reject", "quarantine") and pct < 100:
        return {**base, "status": "Partial", "severity": "Medium",
                "note": f"{tag}={policy} but pct={pct}: the policy applies to only {pct}% of "
                        "spoofed mail; the rest is delivered."}
    if policy == "reject":
        return {**base, "status": "Enforced", "severity": "Info",
                "note": f"{tag}=reject: spoofed mail is rejected."}
    if policy == "quarantine":
        return {**base, "status": "Enforced", "severity": "Low",
                "note": f"{tag}=quarantine: spoofed mail goes to spam. Consider {tag}=reject."}
    return {**base, "status": "Monitor only", "severity": "Medium",
            "note": f"{tag}={policy or 'missing'}: reports only, spoofed mail is still delivered."}


def check_dns(domain: str, timeout: float = 5.0) -> Dict[str, object]:
    result: Dict[str, object] = {"spf": None, "dmarc": None, "error": None}
    if not HAVE_DNSPYTHON:
        result["error"] = "dnspython is not installed (pip install -r requirements.txt)"
        return result

    try:
        result["spf"] = _evaluate_spf(_txt_records(domain, timeout))
    except dns.exception.DNSException as exc:
        result["error"] = f"SPF lookup failed: {exc.__class__.__name__}"

    try:
        dmarc_name = f"_dmarc.{domain}"
        records = _txt_records(dmarc_name, timeout)
        dmarc = _evaluate_dmarc(records, dmarc_name)
        # Receivers fall back to the organisational domain's DMARC policy.
        parent = _parent_domain(domain)
        if dmarc["status"] == "Missing" and parent:
            parent_name = f"_dmarc.{parent}"
            parent_dmarc = _evaluate_dmarc(_txt_records(parent_name, timeout), parent_name,
                                           for_subdomain=True)
            if parent_dmarc["status"] != "Missing":
                parent_dmarc["note"] += f" (inherited from {parent})"
                dmarc = parent_dmarc
        result["dmarc"] = dmarc
    except dns.exception.DNSException as exc:
        msg = f"DMARC lookup failed: {exc.__class__.__name__}"
        result["error"] = f"{result['error']}; {msg}" if result["error"] else msg
    return result


# --------------------------------------------------------------------------- #
# Combined
# --------------------------------------------------------------------------- #
def audit_ssl_dns(domain: str, timeout: float = 5.0) -> Dict[str, object]:
    """
    Run both checks and return:
        {"ssl": {...}, "dns": {"spf": {...}, "dmarc": {...}, "error": ...},
         "findings": [{"check", "status", "severity", "detail"}]}
    """
    ssl_result = check_ssl(domain, timeout=timeout)
    dns_result = check_dns(domain, timeout=timeout)

    findings = [{
        "check": "SSL/TLS certificate (443)",
        "status": ssl_result["status"],
        "severity": ssl_result["severity"],
        "detail": ssl_result["note"] + (f" [{ssl_result['error']}]" if ssl_result["error"] else ""),
    }]
    for key, label in (("spf", "SPF record"), ("dmarc", "DMARC policy")):
        rec = dns_result.get(key)
        if rec:
            findings.append({"check": label, "status": rec["status"],
                             "severity": rec["severity"], "detail": rec["note"]})
        else:
            findings.append({"check": label, "status": "Error", "severity": "Info",
                             "detail": dns_result["error"] or "lookup failed"})

    return {"ssl": ssl_result, "dns": dns_result, "findings": findings}
