"""
Target Policy & SSRF / Private-Network Guard
============================================
Enforces URL length limits, strips control characters, and checks whether
scanning loopback, private, link-local, or other non-public addresses is
allowed.

Private targets are **opt-in**: they are blocked unless the environment
variable ``ALLOW_PRIVATE_TARGETS`` is set to ``true`` (intended only for local
lab testing against WAMP / DVWA / Juice Shop). Production settings refuse to
start with it enabled.

This module performs an early, user-friendly check before a scan starts. The
authoritative enforcement happens at connection time in
``services.safe_http``, which validates every resolved IP (including after
redirects and for form actions) and connects to exactly the IP it validated,
preventing DNS rebinding.
"""

import ipaddress
import os
import re
import socket
from urllib.parse import urlparse

MAX_URL_LENGTH = 2048
_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://")

_BLOCKED_HOSTNAMES = ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback")
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")


def sanitize_target_url(raw_url: str) -> str:
    """Strip ASCII control characters and surrounding whitespace from *raw_url*."""
    if not raw_url:
        return ""
    cleaned = "".join(ch for ch in raw_url if ord(ch) >= 32 and ord(ch) != 127)
    return cleaned.strip()


def private_targets_allowed() -> bool:
    """Return True only when local-lab private targets were explicitly enabled."""
    return os.environ.get("ALLOW_PRIVATE_TARGETS", "false").strip().lower() in ("true", "1", "yes", "on")


def is_restricted_ip(ip_str: str) -> bool:
    """
    Return True if *ip_str* is not a publicly routable unicast address:
    loopback, RFC-1918 private, link-local (incl. cloud metadata 169.254.169.254),
    carrier-grade NAT, unspecified, reserved, multicast, documentation ranges,
    and IPv4-mapped/NAT64 forms of those. Unparseable values are treated as restricted.
    """
    try:
        ip_obj = ipaddress.ip_address(str(ip_str).split("%", 1)[0])
    except ValueError:
        return True
    if ip_obj.version == 6:
        if ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        elif ip_obj in ipaddress.ip_network("64:ff9b::/96"):
            ip_obj = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
        elif ip_obj.sixtofour is not None:
            ip_obj = ip_obj.sixtofour
    return (not ip_obj.is_global) or ip_obj.is_multicast


# Backwards-compatible alias
_is_private_or_loopback_ip = is_restricted_ip


def is_restricted_hostname(hostname: str) -> bool:
    """Return True for host names that always refer to local/internal machines."""
    host = (hostname or "").strip().lower().rstrip(".")
    return host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_SUFFIXES)


def is_target_allowed(url: str) -> tuple[bool, str | None]:
    """
    Check whether *url* is permitted by the target policy BEFORE any HTTP
    request is sent.

    Returns
    -------
    tuple[bool, str | None]
        ``(allowed, error_message)``
    """
    cleaned = sanitize_target_url(url)
    if not cleaned:
        return False, "Please enter a target URL."

    if len(cleaned) > MAX_URL_LENGTH:
        return (
            False,
            f"Target URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters.",
        )

    candidate = cleaned
    scheme_match = _SCHEME_RE.match(candidate)
    if scheme_match and scheme_match.group(1).lower() not in ("http", "https"):
        return False, "Only http:// and https:// targets can be scanned."
    if not scheme_match:
        candidate = "http://" + candidate

    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, "Only http:// and https:// targets can be scanned."
    try:
        hostname = (parsed.hostname or "").strip().lower()
        parsed.port  # raises ValueError for invalid ports
    except ValueError:
        return False, "Invalid URL: malformed host or port."
    if not hostname:
        return False, "Invalid URL: no hostname found."

    if private_targets_allowed():
        return True, None

    blocked_msg = (
        "Scanning local, private, or internal network targets is disabled. "
        "Set ALLOW_PRIVATE_TARGETS=true only for a local lab."
    )

    if is_restricted_hostname(hostname):
        return False, blocked_msg

    try:
        ipaddress.ip_address(hostname.strip("[]"))
        is_literal = True
    except ValueError:
        is_literal = False
    if is_literal:
        if is_restricted_ip(hostname.strip("[]")):
            return False, f"Address '{hostname}' is private or internal. {blocked_msg}"
        return True, None

    # Resolve hostname and verify none of its resolved IPs are restricted.
    # (The connection-time guard re-checks the IP actually used.)
    try:
        addr_info = socket.getaddrinfo(hostname, parsed.port or None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        # DNS resolution failure is reported cleanly by url_input.validate_url
        return True, None
    for entry in addr_info:
        resolved_ip = entry[4][0]
        if is_restricted_ip(resolved_ip):
            return (
                False,
                f"Target '{hostname}' resolves to private/internal address '{resolved_ip}'. {blocked_msg}",
            )

    return True, None
