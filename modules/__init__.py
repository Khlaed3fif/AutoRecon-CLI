"""
AutoRecon-CLI modules package.

Each module is self-contained and returns plain Python data structures
(dicts / lists) so results can be rendered by the CLI or exported as-is.
"""

from .subdomains import enumerate_subdomains
from .port_scanner import scan_ports, parse_ports
from .headers_audit import audit_headers, SECURITY_HEADERS
from .ssl_dns_audit import audit_ssl_dns
from .path_scanner import scan_paths, SENSITIVE_PATHS
from .fingerprint import fingerprint, WAF_SIGNATURES, TECH_SIGNATURES
from .js_discovery import discover_js

__all__ = [
    "enumerate_subdomains",
    "scan_ports",
    "parse_ports",
    "audit_headers",
    "SECURITY_HEADERS",
    "audit_ssl_dns",
    "scan_paths",
    "SENSITIVE_PATHS",
    "fingerprint",
    "WAF_SIGNATURES",
    "TECH_SIGNATURES",
    "discover_js",
]

__version__ = "1.5.0"
