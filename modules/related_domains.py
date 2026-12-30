"""Related domain discovery — shared certs, same IP, CT SANs."""

from __future__ import annotations

import socket
import ssl
from typing import Any, Dict, List, Set

from modules.domain_intel import DomainIntel
from modules.net_util import is_safe_host
from modules.passive_dns import PassiveDNSIntel


class RelatedDomainsIntel:
    """Find domains related to a target via CT + shared IP + SSL SANs."""

    def find(self, domain: str) -> Dict[str, Any]:
        domain = (domain or "").strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]
        if not domain or not is_safe_host(domain):
            return {"error": "Invalid domain", "domain": domain}

        related: Set[str] = set()
        sources: Dict[str, List[str]] = {"ct_sans": [], "ssl_sans": [], "same_ip": []}

        for n in DomainIntel._ct_names(domain):
            if n and n != domain and self._same_sld(domain, n):
                related.add(n)
                sources["ct_sans"].append(n)

        # Live SSL SAN
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    for typ, val in cert.get("subjectAltName") or []:
                        if typ == "DNS":
                            n = val.lstrip("*.").lower()
                            if n and n != domain:
                                related.add(n)
                                sources["ssl_sans"].append(n)
        except OSError:
            pass

        # Other names on the same IP
        try:
            ip = socket.gethostbyname(domain)
            sources["ip"] = [ip]
            sources["same_ip"] = [h for h in PassiveDNSIntel()._by_ip(ip)["hosts"] if h != domain]
            related.update(sources["same_ip"])
        except OSError:
            pass

        # de-dupe source lists
        for k in list(sources.keys()):
            if isinstance(sources[k], list) and k != "ip":
                sources[k] = sorted(set(sources[k]))[:50]

        return {
            "domain": domain,
            "count": len(related),
            "related": sorted(related)[:100],
            "sources": sources,
        }

    @staticmethod
    def _same_sld(a: str, b: str) -> bool:
        def sld(d: str) -> str:
            parts = d.split(".")
            return ".".join(parts[-2:]) if len(parts) >= 2 else d
        return sld(a) == sld(b) and a != b
