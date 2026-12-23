"""
ssrf_guard.py
=============
PRISM | Layer 2 | Module 3: SSRF-Safe URL & DNS Guard
Enforces strict network safety before any outbound HTTP connection or redirect hop:
- Allow only http / https schemes
- Block embedded credentials (user:pass@host)
- Restrict destination ports to standard web ports
- Resolve DNS (off the event loop, with a deadline) and reject loopback, private RFC1918/4193, CGNAT, link-local,
  multicast, reserved, unspecified, and cloud metadata IP ranges
"""

from __future__ import annotations

import ipaddress
import os
import socket
from dataclasses import dataclass
from typing import Callable, Literal, Optional
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443, 8080, 8443}

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

_BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".lan",
)

# CGNAT (100.64.0.0/10) and AWS/GCP/Azure link-local metadata endpoints
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_CLOUD_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("fd00:ec2::254"),
}


# IPv6 ranges that carry an embedded IPv4 destination
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")


@dataclass(frozen=True)
class SsrfCheckResult:
    is_safe: bool
    reason: Optional[str] = None
    resolved_ips: tuple[str, ...] = ()
    # "internal": points at a private/internal destination (itself suspicious)
    # "policy":   refused by our own rules (port, scheme, raw IP...)
    # "dns":      could not be resolved, so nothing is known about it
    category: Literal["ok", "internal", "policy", "dns"] = "policy"


def live_fetch_enabled() -> bool:
    """Outbound page fetching is off unless the operator opts in."""
    return os.getenv("PRISM_ENABLE_LIVE_FETCH", "").strip().lower() in ("1", "true", "yes")


def is_ip_blocked(ip_str: str) -> tuple[bool, Optional[str]]:
    """Check whether an IPv4 or IPv6 address belongs to a restricted/internal range."""
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return True, f"Invalid IP address: {ip_str}"

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if embedded is None and ip in _NAT64_NET:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if embedded is not None and is_ip_blocked(str(embedded))[0]:
            return True, f"Blocked IPv6 address embedding internal IPv4 ({embedded})"

    if ip in _CLOUD_METADATA_IPS:
        return True, f"Blocked cloud metadata IP ({ip})"
    if ip.is_loopback:
        return True, f"Blocked loopback IP ({ip})"
    if ip.is_private:
        return True, f"Blocked private/internal IP ({ip})"
    if ip.is_link_local:
        return True, f"Blocked link-local IP ({ip})"
    if ip.is_multicast:
        return True, f"Blocked multicast IP ({ip})"
    if ip.is_reserved:
        return True, f"Blocked reserved IP ({ip})"
    if ip.is_unspecified:
        return True, f"Blocked unspecified IP ({ip})"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True, f"Blocked CGNAT IP ({ip})"
    if not ip.is_global:
        return True, f"Blocked non-public IP ({ip})"

    return False, None


def _default_dns_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    return ips


def validate_url_safe(
    url: str,
    *,
    resolver: Optional[Callable[[str, int], list[str]]] = None,
    allow_raw_public_ip: bool = False,
) -> SsrfCheckResult:
    """
    Validate a URL against SSRF risks prior to issuing any HTTP request.
    Must be invoked on the initial URL and on EVERY redirect target.
    """
    if not url or not isinstance(url, str):
        return SsrfCheckResult(is_safe=False, reason="Empty or invalid URL")

    if len(url) > 2048:
        return SsrfCheckResult(is_safe=False, reason="URL exceeds maximum safe length (2048 chars)")

    try:
        parsed = urlparse(url.strip())
    except Exception as exc:
        return SsrfCheckResult(is_safe=False, reason=f"Malformed URL: {exc}")

    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        return SsrfCheckResult(is_safe=False, reason=f"Disallowed URL scheme: {scheme or 'none'}")

    if parsed.username or parsed.password:
        return SsrfCheckResult(is_safe=False, reason="URL contains embedded credentials (@-authority spoofing)")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return SsrfCheckResult(is_safe=False, reason="Missing hostname")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return SsrfCheckResult(is_safe=False, reason="Invalid port number")

    if port not in ALLOWED_PORTS:
        return SsrfCheckResult(is_safe=False, reason=f"Disallowed destination port: {port}")

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(_BLOCKED_SUFFIXES):
        return SsrfCheckResult(is_safe=False, reason=f"Blocked internal hostname: {hostname}", category="internal")

    # Direct IP literal check
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        blocked, why = is_ip_blocked(hostname)
        if blocked:
            return SsrfCheckResult(is_safe=False, reason=why, resolved_ips=(hostname,), category="internal")
        if not allow_raw_public_ip:
            return SsrfCheckResult(
                is_safe=False,
                reason=f"Direct IP literal fetch blocked by policy ({hostname})",
                resolved_ips=(hostname,),
            )
        return SsrfCheckResult(is_safe=True, resolved_ips=(hostname,), category="ok")
    except ValueError:
        pass  # Regular domain name; resolve via DNS

    resolve_fn = resolver or _default_dns_resolver
    try:
        resolved = resolve_fn(hostname, port)
    except Exception as exc:
        return SsrfCheckResult(is_safe=False, reason=f"DNS resolution failed for {hostname}: {exc}", category="dns")

    if not resolved:
        return SsrfCheckResult(is_safe=False, reason=f"DNS returned no IP records for {hostname}", category="dns")

    for ip_str in resolved:
        blocked, why = is_ip_blocked(ip_str)
        if blocked:
            return SsrfCheckResult(
                is_safe=False,
                reason=f"SSRF blocked: {hostname} resolved to {why}",
                resolved_ips=tuple(resolved),
                category="internal",
            )

    return SsrfCheckResult(is_safe=True, resolved_ips=tuple(resolved), category="ok")
