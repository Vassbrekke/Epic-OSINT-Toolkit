"""Offline regression tests. Run: python -m unittest discover -s tests"""

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import requests
from requests.adapters import HTTPAdapter
from urllib3.response import HTTPResponse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules import http_util, net_util
from modules.correlate import Correlator, detect_target_type
from modules.domain_intel import DomainIntel
from modules.email_intel import EmailIntel
from modules.employee_intel import EmployeeIntel
from modules.port_scanner import PortScanner
from modules.report_generator import ReportGenerator
from modules.result_quality import annotate_results
from modules.social_intel import SocialIntel
from modules.takeover_intel import FINGERPRINTS
from modules.web_crawler import WebCrawler
from osint_toolkit import OSINTToolkit

PUBLIC, PRIVATE = "93.184.215.14", "10.0.0.5"


def fake_dns(host, *_args, **_kw):
    ip = host if host.replace(".", "").isdigit() else PRIVATE if host.startswith("internal") else PUBLIC
    return [(2, 1, 6, "", (ip, 0))]


class FakeWeb:
    """Replaces the network below the guarded adapter; records what was sent."""

    def __init__(self, handler):
        self.handler, self.sent = handler, []

    def __call__(self, _adapter, request, **_kw):
        self.sent.append(request)
        status, headers, body = self.handler(request)
        raw = HTTPResponse(body=io.BytesIO(body), status=status, headers=headers, preload_content=False)
        return HTTPAdapter().build_response(request, raw)


class Offline(unittest.TestCase):
    def setUp(self):
        self.patch(net_util.socket, "getaddrinfo", fake_dns)
        http_util.drain_failures()
        self.addCleanup(http_util.set_passive_target, "")

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def web(self, handler):
        fake = FakeWeb(handler)
        self.patch(HTTPAdapter, "send", lambda adapter, request, **kw: fake(adapter, request, **kw))
        return fake


class HttpGuard(Offline):
    def test_only_real_sources_are_reported_as_failed(self):
        self.web(lambda _r: (403, {}, b""))
        http_util.SafeSession(probe=True).get("https://guess.example.com/")
        self.assertEqual(http_util.drain_failures(), [])
        http_util.SafeSession().get("https://example.com/")
        self.assertEqual(http_util.drain_failures(), ["example.com: HTTP 403"])

    def test_blocks_non_public_addresses(self):
        for host in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "100.64.0.1", "[::1]",
                     "[::ffff:127.0.0.1]", "localhost", "x.onion", "internal.example.com"):
            self.assertFalse(net_util.is_safe_url(f"http://{host}/"), host)
        self.assertTrue(net_util.is_safe_url("https://example.com/"))
        self.assertFalse(net_util.is_safe_url("file:///etc/passwd"))

    def test_redirect_to_internal_host_is_blocked(self):
        web = self.web(lambda r: (302, {"Location": "http://169.254.169.254/latest"}, b""))
        with self.assertRaises(requests.RequestException):
            http_util.http_get("https://example.com/")
        self.assertEqual(len(web.sent), 1)

    def test_tor_session_never_resolves_or_leaves_onion(self):
        self.assertTrue(net_util.is_tor_url("http://" + "a" * 56 + ".onion/"))
        self.assertFalse(net_util.is_tor_url("https://example.com/"))

    def test_body_is_capped(self):
        self.web(lambda r: (200, {}, b"x" * 5000))
        self.patch(http_util, "MAX_BODY", 1000)
        self.assertEqual(len(http_util.http_get("https://example.com/").content), 1000)

    def test_errors_do_not_leak_keys_and_are_reported(self):
        def boom(_r):
            raise requests.ConnectionError("failed: https://api.example.com/?key=SECRET")
        self.web(boom)
        with self.assertRaises(requests.ConnectionError) as ctx:
            http_util.http_get("https://api.example.com/", params={"key": "SECRET"})
        self.assertNotIn("SECRET", str(ctx.exception))
        self.assertEqual(http_util.drain_failures(), ["api.example.com: ConnectionError"])

    def test_passive_mode_refuses_target_only(self):
        web = self.web(lambda r: (200, {}, b"ok"))
        http_util.set_passive_target("example.com")
        for url in ("https://example.com/", "https://www.example.com/"):
            with self.assertRaises(requests.RequestException):
                http_util.http_get(url)
        http_util.http_get("https://notexample.com/")
        self.assertEqual(len(web.sent), 1)

    def test_passive_target_matches_what_requests_sends(self):
        web = self.web(lambda r: (200, {}, b"ok"))
        for raw in ("example.com/", "example.com:8443", "https://Example.com./x", "münchen.de", "8.8.8.8"):
            http_util.set_passive_target(http_util.bare_host(raw))
            with self.assertRaises(requests.RequestException):
                http_util.http_get("https://" + raw.split("://")[-1])
        self.assertEqual(web.sent, [])
        for raw in ("", "localhost", "exa mple.com", "https://"):
            with self.assertRaises(ValueError):
                http_util.bare_host(raw)


class Accuracy(Offline):
    def test_github_token_only_goes_to_github(self):
        web = self.web(lambda r: (200, {}, b"[]"))
        self.patch(EmailIntel, "_extract_from_whois", lambda *_: [])
        EmailIntel(github_token="TOKEN").find_sources("example.com")
        with_token = {requests.utils.urlparse(r.url).hostname for r in web.sent if "Authorization" in r.headers}
        self.assertEqual(with_token, {"api.github.com"})
        self.assertGreater(len(web.sent), 2)

    def test_guessed_mailboxes_are_not_discovered(self):
        found = EmailIntel().discover("example.com", {"website": ["Jo@example.com", "a@notexample.com"]})
        self.assertEqual(found, ["jo@example.com"])

    def test_missing_hibp_key_is_not_reported_as_clean(self):
        self.assertIsNone(EmployeeIntel().check_leaked_credentials("a@example.com")["breached"])

    def test_wildcard_dns_yields_no_subdomains(self):
        self.patch(DomainIntel, "_ct_names", staticmethod(lambda d: ["real.example.com", "evilexample.com"]))
        self.patch(DomainIntel, "_hackertarget", staticmethod(lambda d: []))
        self.assertEqual(DomainIntel().discover_subdomains("example.com"), ["real.example.com"])

    def test_social_control_probe_downgrades_accept_all_sites(self):
        def handler(r):
            real = r.url.rstrip("/").endswith("/alice")
            return (200 if "accepts-all" in r.url or real else 404), {}, b"<title>Profile</title>"
        self.web(handler)
        s = SocialIntel()
        s.platforms = {"a": "https://accepts-all.com/{}", "b": "https://honest.com/{}"}
        got = s.search_username("alice")
        self.assertEqual((got["a"]["confidence"], got["b"]["confidence"]), ("low", "high"))

    def test_directory_scan_ignores_catch_all_sites(self):
        self.patch(sys.modules["modules.web_crawler"].time, "sleep", lambda _s: None)
        self.web(lambda r: (200, {}, b"real page" * 99 if r.url.endswith("/admin") else b"app shell"))
        found = WebCrawler().enumerate_directories("https://example.com")
        self.assertEqual([f["url"] for f in found], ["https://example.com/admin"])

    def test_takeover_fingerprints_are_tuples(self):
        for service, cnames, bodies in FINGERPRINTS:
            self.assertIsInstance(cnames, tuple, service)
            self.assertIsInstance(bodies, tuple, service)

    def test_correlation_ignores_negatives_and_guesses(self):
        ents = Correlator().correlate({"target": "alice", "scan_type": "username", "results": {
            "social": {"profiles": {
                "x": {"url": "https://yes.com/alice", "exists": True, "confidence": "high"},
                "y": {"url": "https://no.com/alice", "exists": False, "confidence": "high"},
                "z": {"url": "https://weak.com/alice", "exists": True, "confidence": "low"}}},
            "emails": {"pattern_guesses": ["admin@example.com"]},
            "buckets": {"exists": [{"url": "https://b.s3.amazonaws.com", "confidence": "high"}]},
        }})["entities"]
        self.assertEqual(ents["urls"], ["https://b.s3.amazonaws.com", "https://yes.com/alice"])
        self.assertEqual(ents["emails"], [])

    def test_html_links_are_complete_and_escaped(self):
        out = ReportGenerator._linkify("https://github.com/torvalds?a=1&amp;b=2 x")
        self.assertIn("href='https://github.com/torvalds?a=1&amp;b=2'", out)

    def test_plain_facts_reach_the_ledger(self):
        rows = annotate_results({"target": "t", "results": {
            "domain": {"subdomains": ["a.example.com"]},
            "host_intel": {"internetdb": {"ports": [22], "vulns": ["CVE-2024-6387"]}},
        }})["findings"]
        self.assertEqual({r["finding"]: r["confidence"] for r in rows}, {
            "subdomain: a.example.com": "medium", "open port (Shodan): 22": "medium",
            "possible CVE (Shodan): CVE-2024-6387": "low"})

    def test_silent_host_is_not_reported_as_closed(self):
        scanner = PortScanner()
        self.patch(scanner, "_scan_port", lambda *_: (False, None, False))
        self.assertIn("No port answered", scanner.scan("example.com")["note"])
        self.patch(scanner, "_scan_port", lambda *_: (False, None, True))
        self.assertNotIn("note", scanner.scan("example.com"))

    def test_target_detection(self):
        for raw, kind in {"example.com": "domain", "8.8.8.8": "ip", "a@b.co": "email", "+4791234567": "phone",
                          "https://a.com/x": "url", "johndoe": "username", "Jane Doe": "person",
                          "Acme Corp": "company", "vitalik.eth": "wallet", "a" * 56 + ".onion": "onion"}.items():
            self.assertEqual(detect_target_type(raw), kind, raw)


class Orchestration(Offline):
    def test_failures_surface_and_keys_come_from_env(self):
        cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            os.chdir(tmp)
            try:
                with mock.patch.dict(os.environ, {"SHODAN_API_KEY": "k"}):
                    kit = OSINTToolkit(passive=True)
                self.assertEqual(kit.host_intel.shodan_key, "k")
                out = {}
                kit._run_steps(out, ("good", lambda: 1), ("bad", lambda: 1 / 0))
                self.assertEqual(out["good"], 1)
                self.assertIn("ZeroDivisionError", out["bad"]["error"])
                with self.assertRaises(ValueError):
                    kit.run_full_scan("alice", "username")
                http_util._note_failure("crt.sh", "HTTP 502")
                results = {"target": "t", "timestamp": kit.timestamp, "results": {}}
                text = Path(kit.save_results(results, "txt")).read_text()
                self.assertIn("crt.sh: HTTP 502", text)
            finally:
                os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
