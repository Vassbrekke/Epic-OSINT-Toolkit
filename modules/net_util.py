"""Shared network helpers — SSRF-safe URL checks and HTTP defaults."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Optional
from urllib.parse import urlparse

UA = (
    "Mozilla/5.0 (compatible; EpicOSINT/2.0; +https://github.com/Vassbrekke/Epic-OSINT-Toolkit)"
)
DEFAULT_HEADERS = {"User-Agent": UA, "Accept": "text/html,application/json,*/*"}

_ONION = re.compile(r"^(?:[a-z0-9-]+\.)*(?:[a-z2-7]{16}|[a-z2-7]{56})\.onion$")


def _is_public_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value.split("%")[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_global and not ip.is_multicast


def is_safe_host(host: str) -> bool:
    """Reject empty, local-only and .onion names, and any non-public IP."""
    if not host or len(host) > 253:
        return False
    h = host.strip("[]").lower().rstrip(".")
    if h == "localhost" or h.endswith((".localhost", ".local", ".internal", ".lan", ".onion")):
        return False
    try:
        return _is_public_ip(h)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None)
    except (socket.gaierror, UnicodeError):
        # Unresolved: allow FQDN-shaped hosts (the request itself will fail later)
        return "." in h
    return all(_is_public_ip(info[4][0]) for info in infos)


def is_safe_url(url: str) -> bool:
    try:
        p = urlparse(url)
        return p.scheme in ("http", "https") and is_safe_host(p.hostname or "")
    except ValueError:
        return False


def is_tor_url(url: str) -> bool:
    """URLs a Tor session may fetch: onion services and the Tor project's own check."""
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
    except ValueError:
        return False
    return p.scheme in ("http", "https") and (
        host == "check.torproject.org" or bool(_ONION.match(host))
    )


def normalize_ip(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None
