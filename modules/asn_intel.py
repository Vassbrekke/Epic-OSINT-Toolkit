"""ASN / netblock intelligence via RIPEstat (free, no key, global coverage)."""

from __future__ import annotations

from typing import Any, Dict

import requests

from modules.http_util import SafeSession
from modules.net_util import is_safe_host, normalize_ip


class ASNIntel:
    """Expand IP → ASN → prefixes / neighbouring networks."""

    def __init__(self):
        self.session = SafeSession()

    def analyze(self, target: str) -> Dict[str, Any]:
        ip = normalize_ip(target)
        out: Dict[str, Any] = {"target": target, "ip": ip}
        if ip:
            if not is_safe_host(ip):
                return {"error": "Private/reserved IP blocked", "target": target}
            out.update(self.from_ip(ip))
        else:
            raw = target.strip().upper().removeprefix("AS")
            if not raw.isdigit():
                return {"error": "Provide IP or ASN (e.g. AS15169)", "target": target}
            out["asn"] = int(raw)
        asn = out.get("asn")
        if not asn:
            return out

        try:
            out["asn_name"] = self._query("as-overview", f"AS{asn}").get("holder")
            prefixes = self._query("announced-prefixes", f"AS{asn}").get("prefixes") or []
            out["prefix_count"] = len(prefixes)
            out["prefixes"] = [{"prefix": p.get("prefix")} for p in prefixes[:40]]
            # RIPEstat: "left" sits towards the wider internet (upstream), "right" is downstream.
            neighbours = self._query("asn-neighbours", f"AS{asn}").get("neighbours") or []
            neighbours.sort(key=lambda n: -(n.get("power") or 0))
            for key, side in (("upstreams", "left"), ("downstreams", "right"), ("peers", "uncertain")):
                out[key] = [{"asn": n.get("asn")} for n in neighbours if n.get("type") == side][:15]
        except (requests.RequestException, ValueError) as exc:
            out["error"] = f"Incomplete ASN data: {exc}"
        return out

    def from_ip(self, ip: str) -> Dict[str, Any]:
        """Announcing ASN and prefix for an IP."""
        try:
            data = self._query("prefix-overview", ip)
        except (requests.RequestException, ValueError) as exc:
            return {"error": str(exc)}
        asns = data.get("asns") or [{}]
        return {
            "asn": asns[0].get("asn"),
            "asn_name": asns[0].get("holder"),
            "prefix": data.get("resource") if data.get("announced") else None,
            "source": "stat.ripe.net",
        }

    def _query(self, call: str, resource: str) -> Dict[str, Any]:
        r = self.session.get(
            f"https://stat.ripe.net/data/{call}/data.json",
            params={"resource": resource, "sourceapp": "epic-osint-toolkit"},
            timeout=25,
        )
        if r.status_code != 200:
            raise ValueError(f"stat.ripe.net {call}: HTTP {r.status_code}")
        return r.json().get("data") or {}
