"""Shared HTTP layer — every outbound request goes through one guarded adapter.

The adapter runs once per hop (redirects included) and enforces SSRF checks,
passive mode, rate limiting and a body-size cap. It also records which sources
failed, so a report can tell "nothing found" from "could not check".
"""

from __future__ import annotations

import random
import re
import threading
import time
from typing import Dict, List, Optional
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from modules.net_util import DEFAULT_HEADERS, UA, is_safe_url, is_tor_url, normalize_ip

_USER_AGENTS = [
    UA,
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0",
]

MAX_BODY = 25 * 1024 * 1024  # bytes kept per response (large CT-log JSON needs ~20 MB)
MAX_BODY_SECONDS = 60
DEFAULT_TIMEOUT = 15

_lock = threading.Lock()
_last_request = 0.0
_min_interval = 0.0  # seconds between requests (global soft limit)
_passive_target = ""
_failures: Dict[str, str] = {}


def set_rate_limit(requests_per_second: float) -> None:
    """0 = unlimited. e.g. 2.0 → at most 2 req/s."""
    global _min_interval
    _min_interval = 0.0 if requests_per_second <= 0 else 1.0 / requests_per_second


def bare_host(target: str) -> str:
    """Hostname exactly as requests will send it (no scheme, port or path; IDNA). ValueError if none."""
    ip = normalize_ip(target)
    if ip:
        return ip
    url = requests.Request("GET", "http://" + target.strip().split("://")[-1]).prepare().url
    host = (urlparse(url).hostname or "").rstrip(".")
    if not re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", host):
        raise ValueError(f"Not a domain or IP: {target!r}")
    return host


def set_passive_target(host: str) -> None:
    """Refuse HTTP requests to this host and its subdomains ("" = off)."""
    global _passive_target
    _passive_target = (host or "").strip().lower().rstrip(".")


def drain_failures() -> List[str]:
    """Return and clear "host: reason" for every source that failed or blocked us."""
    with _lock:
        out = [f"{host}: {reason}" for host, reason in sorted(_failures.items())]
        _failures.clear()
    return out


def rotate_headers(extra: Optional[dict] = None) -> dict:
    h = dict(DEFAULT_HEADERS)
    h["User-Agent"] = random.choice(_USER_AGENTS)
    if extra:
        h.update(extra)
    return h


def _pace() -> None:
    global _last_request
    if _min_interval <= 0:
        return
    with _lock:
        wait = _min_interval - (time.monotonic() - _last_request)
        if wait > 0:
            time.sleep(wait)
        _last_request = time.monotonic()


def _note_failure(host: str, reason: str) -> None:
    with _lock:
        _failures[host] = reason


def _read_capped(response: requests.Response) -> None:
    """Buffer at most MAX_BODY decoded bytes (stops endless bodies and gzip bombs)."""
    body, deadline = bytearray(), time.monotonic() + MAX_BODY_SECONDS
    for chunk in response.iter_content(65536):
        body += chunk
        if len(body) >= MAX_BODY or time.monotonic() > deadline:
            break
    response.close()
    response._content = bytes(body[:MAX_BODY])
    response._content_consumed = True


class _GuardedAdapter(HTTPAdapter):
    probe = False

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        host = (urlparse(request.url).hostname or "").lower().rstrip(".")
        via_tor = any("socks5h" in str(p) for p in (proxies or {}).values())
        # Never resolve hostnames locally for Tor traffic — that would leak them to DNS.
        if not (is_tor_url(request.url) if via_tor else is_safe_url(request.url)):
            raise requests.exceptions.InvalidURL(f"{host}: blocked address")
        if _passive_target and (host == _passive_target or host.endswith("." + _passive_target)):
            raise requests.exceptions.InvalidURL(f"{host}: skipped (passive mode)")
        _pace()
        try:
            r = super().send(request, stream=True, timeout=timeout or DEFAULT_TIMEOUT,
                             verify=verify, cert=cert, proxies=proxies)
            if not stream or r.is_redirect:
                _read_capped(r)
        except requests.RequestException as exc:
            if not self.probe:
                _note_failure(host, type(exc).__name__)
            # Original messages embed the full URL, which can carry API keys.
            raise type(exc)(f"{host}: {type(exc).__name__}", request=request) from None
        if not self.probe and (r.status_code in (401, 403, 429) or r.status_code >= 500):
            _note_failure(host, "HTTP 401 (API key needed)" if r.status_code == 401 else f"HTTP {r.status_code}")
        return r


class SafeSession(requests.Session):
    """requests.Session whose every hop passes through the guarded adapter.

    probe=True: hosts are guesses, so failures are expected and not reported.
    """

    def __init__(self, probe: bool = False):
        super().__init__()
        self.headers.update(rotate_headers())
        retry = Retry(total=2, connect=0, read=0, status=2, backoff_factor=0.5,
                      status_forcelist=(502, 503, 504), raise_on_status=False,
                      respect_retry_after_header=False)
        adapter = _GuardedAdapter(max_retries=retry, pool_maxsize=20)
        adapter.probe = probe
        self.mount("https://", adapter)
        self.mount("http://", adapter)


def http_get(url: str, **kwargs) -> requests.Response:
    """One-off GET through the guarded adapter (drop-in for requests.get)."""
    with SafeSession() as s:
        return s.get(url, **kwargs)
