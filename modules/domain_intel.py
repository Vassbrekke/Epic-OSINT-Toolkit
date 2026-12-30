"""Domain Intelligence Module - DNS, Subdomain, WHOIS, SSL analysis"""

import secrets
import socket
import ssl
import subprocess
import re
from typing import Dict, List, Optional
import requests
from modules.http_util import http_get
from concurrent.futures import ThreadPoolExecutor

try:
    import dns.resolver
    import dns.exception
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False


class DomainIntel:
    """Domain intelligence gathering"""
    
    def __init__(self):
        self.dns_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']
        self.subdomain_wordlist = [
            'www', 'mail', 'ftp', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk',
            'ns2', 'cpanel', 'whm', 'autodiscover', 'autoconfig', 'm', 'imap', 'test',
            'ns', 'blog', 'pop3', 'dev', 'www2', 'admin', 'forum', 'news', 'vpn',
            'ns3', 'mail2', 'new', 'mysql', 'old', 'lists', 'support', 'mobile', 'mx',
            'static', 'docs', 'beta', 'shop', 'sql', 'secure', 'demo', 'cp', 'calendar',
            'wiki', 'web', 'media', 'email', 'images', 'img', 'www1', 'intranet', 'portal',
            'video', 'sip', 'dns2', 'api', 'cdn', 'stats', 'dns1', 'ns4', 'www3', 'dns',
            'search', 'staging', 'server', 'mx1', 'chat', 'wap', 'my', 'svn', 'mail1',
            'sites', 'proxy', 'ads', 'online', 'ads', 'crm', 'cms', 'backup', 'mx2',
            'lyncdiscover', 'info', 'apps', 'download', 'remote', 'db', 'forums', 'store',
            'relay', 'files', 'news', 'vpn', 'ns', 'live', 'owa', 'en', 'start', 'sms',
            'office', 'exchange', 'ipv4', 'smtp2', 'smtp1', 'smtp3', 'smtp4', 'smtp5'
        ]
    
    def enumerate_dns(self, domain: str) -> Dict:
        """Enumerate DNS records including mail auth + DNSSEC."""
        results = {}
        
        if not DNS_AVAILABLE:
            try:
                ip = socket.gethostbyname(domain)
                results['A'] = [ip]
            except OSError:
                pass
            return results
        
        selectors = ("default", "selector1", "selector2", "google", "k1", "s1", "s2", "dkim")
        queries = [(domain, t) for t in (*self.dns_types, "DNSKEY", "DS")]
        queries += [(f"_dmarc.{domain}", "TXT")]
        queries += [(f"{sel}._domainkey.{domain}", "TXT") for sel in selectors]
        with ThreadPoolExecutor(max_workers=len(queries)) as pool:
            answers = dict(zip(queries, pool.map(lambda q: self._query(*q), queries)))

        for record_type in self.dns_types:
            if answers[(domain, record_type)]:
                results[record_type] = answers[(domain, record_type)]
        dmarc = answers[(f"_dmarc.{domain}", "TXT")]
        dkim = {sel: " ".join(answers[(f"{sel}._domainkey.{domain}", "TXT")]).strip('"')[:300] for sel in selectors}
        results["email_security"] = {
            "spf": next((t.strip('"') for t in results.get("TXT", []) if "v=spf1" in t.lower()), None),
            "dmarc": " ".join(dmarc).strip('"') or None,
            "dkim_selectors": {sel: rec for sel, rec in dkim.items() if rec},
        }
        dnskey, ds = bool(answers[(domain, "DNSKEY")]), bool(answers[(domain, "DS")])
        results["dnssec"] = {"enabled": dnskey and ds, "dnskey": dnskey, "ds": ds}

        if results.get("A"):
            results["IP"] = results["A"][0]
            try:
                results["PTR"] = socket.gethostbyaddr(results["IP"])[0]
            except OSError:
                pass
        return results

    @staticmethod
    def _query(name: str, rtype: str) -> List[str]:
        try:
            return [str(r) for r in dns.resolver.resolve(name, rtype)]
        except dns.exception.DNSException:
            return []

    def discover_subdomains(self, domain: str, threads: int = 50, brute: bool = True) -> List[str]:
        """Certificate transparency + passive DNS, plus an optional DNS wordlist."""
        domain = domain.strip().lower()
        found = set(self._ct_names(domain)) | set(self._hackertarget(domain))
        if brute:
            # Wildcard zones answer for every label; ignore hits that only match the wildcard.
            wildcard = set()
            for _ in range(3):
                wildcard |= self._resolve(f"{secrets.token_hex(8)}.{domain}")

            def check(label: str) -> Optional[str]:
                host = f"{label}.{domain}"
                return host if self._resolve(host) - wildcard else None

            with ThreadPoolExecutor(max_workers=threads) as pool:
                found.update(h for h in pool.map(check, set(self.subdomain_wordlist)) if h)
        return sorted(
            h for h in found
            if h.endswith("." + domain) and re.fullmatch(r"[a-z0-9_.\-]+", h)
        )

    @staticmethod
    def _resolve(host: str) -> set:
        try:
            return {info[4][0] for info in socket.getaddrinfo(host, None)}
        except (OSError, UnicodeError):
            return set()

    @staticmethod
    def _ct_names(domain: str) -> List[str]:
        """Names from certificate transparency: crt.sh, or CertSpotter when it is down."""
        try:
            r = http_get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=20)
            if r.status_code == 200:
                names = "\n".join(str(e.get("name_value") or "") for e in r.json()).split("\n")
                return [n.strip().lower().removeprefix("*.") for n in names]
        except (requests.RequestException, ValueError):
            pass
        try:
            r = http_get(
                "https://api.certspotter.com/v1/issuances",
                params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
                timeout=20,
            )
            if r.status_code == 200:
                return [n.lower().removeprefix("*.") for c in r.json() for n in c.get("dns_names") or []]
        except (requests.RequestException, ValueError):
            pass
        return []

    @staticmethod
    def _hackertarget(domain: str) -> List[str]:
        try:
            r = http_get("https://api.hackertarget.com/hostsearch/", params={"q": domain}, timeout=15)
            if r.status_code == 200:
                return [line.split(",")[0].strip().lower() for line in r.text.splitlines() if "," in line]
        except requests.RequestException:
            pass
        return []

    def get_whois(self, domain: str) -> Dict:
        """Get WHOIS information"""
        whois_info = {}
        
        try:
            # Try using python-whois if available
            try:
                import whois
                w = whois.whois(domain)
                whois_info = {
                    'domain_name': str(w.domain_name) if w.domain_name else None,
                    'registrar': str(w.registrar) if w.registrar else None,
                    'creation_date': str(w.creation_date) if w.creation_date else None,
                    'expiration_date': str(w.expiration_date) if w.expiration_date else None,
                    'updated_date': str(w.updated_date) if w.updated_date else None,
                    'name_servers': list(w.name_servers) if w.name_servers else [],
                    'status': list(w.status) if w.status else [],
                    'emails': list(w.emails) if w.emails else [],
                    'org': str(w.org) if w.org else None,
                    'country': str(w.country) if w.country else None
                }
            except ImportError:
                # Fallback to system whois command
                try:
                    result = subprocess.run(['whois', domain], capture_output=True, text=True, timeout=10)
                    if result.returncode == 0:
                        whois_info['raw'] = result.stdout
                except:
                    pass
        except Exception:
            # Fallback to system whois command
            try:
                result = subprocess.run(['whois', domain], capture_output=True, text=True, timeout=10)
                if result.returncode == 0:
                    whois_info['raw'] = result.stdout
            except:
                pass
        
        return whois_info
    
    def analyze_ssl(self, domain: str) -> Dict:
        """Analyze SSL certificate"""
        ssl_info = {}
        
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    ssl_info = {
                        'subject': dict(x[0] for x in cert['subject']),
                        'issuer': dict(x[0] for x in cert['issuer']),
                        'version': cert.get('version'),
                        'serialNumber': cert.get('serialNumber'),
                        'notBefore': cert.get('notBefore'),
                        'notAfter': cert.get('notAfter'),
                        'subjectAltName': cert.get('subjectAltName', []),
                        'OCSP': cert.get('OCSP', []),
                        'caIssuers': cert.get('caIssuers', [])
                    }
        except:
            pass
        
        return ssl_info

