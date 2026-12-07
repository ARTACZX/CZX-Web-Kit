import unittest

from core.config import Config, ConfigError
from core.scope import ScopeEngine
from utils.validators import TargetError, load_targets_file, normalize_target
import os
import tempfile


class ValidatorTests(unittest.TestCase):
    def test_valid_targets_are_normalised(self):
        cases = {"example.com": "example.com", "https://Example.COM/a?b=1": "example.com",
                 "http://example.com:80": "example.com", "bücher.de": "xn--bcher-kva.de",
                 "93.184.216.34": "93.184.216.34", "::1": "::1"}
        for raw, host in cases.items():
            self.assertEqual(normalize_target(raw).host, host, raw)

    def test_ports_and_urls(self):
        self.assertIsNone(normalize_target("http://example.com:80").port)
        self.assertEqual(normalize_target("https://example.com:8443").base_url, "https://example.com:8443")
        self.assertEqual(normalize_target("example.com").base_url, "https://example.com")
        self.assertEqual(normalize_target("bücher.de").unicode_host, "bücher.de")

    def test_invalid_targets_are_rejected(self):
        bad = ["", "  ", "ftp://example.com", "javascript:alert(1)", "http://user:pw@example.com", "localhost",
               "exa mple.com", "-bad.example.com", "http://", "example.com:99999", "example.com:abc", "a..com",
               "x" * 300 + ".com", "http://[::1", "file:///etc/passwd", "1.2.3.999"]
        for raw in bad:
            with self.assertRaises(TargetError, msg=repr(raw)):
                normalize_target(raw)

    def test_targets_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
            f.write("# c\nexample.com\nhttps://example.com/\nbad url\n\nexample.org # inline\n")
        try:
            valid, errors = load_targets_file(f.name)
        finally:
            os.unlink(f.name)
        self.assertEqual([t.host for t in valid], ["example.com", "example.org"])
        self.assertEqual([e[0] for e in errors], [4])


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.s = ScopeEngine(["example.com"], allowlist=["*.cdn-ok.net"], denylist=["admin.example.com", "10.0.0.0/8"])

    def test_decisions(self):
        cases = {"example.com": True, "www.example.com": True, "EXAMPLE.com.": True, "evil-example.com": False,
                 "example.com.evil.org": False, "admin.example.com": False, "x.admin.example.com": False,
                 "a.cdn-ok.net": True, "cdn-ok.net": False, "google.com": False, "127.0.0.1": False,
                 "169.254.169.254": False, "10.1.1.1": False, "localhost": False, "": False}
        for host, expected in cases.items():
            self.assertEqual(self.s.is_allowed(host), expected, (host, self.s.check(host).reason))

    def test_subdomain_toggle_and_private_opt_in(self):
        s = ScopeEngine(["example.com"], include_subdomains=False)
        self.assertTrue(s.is_allowed("example.com"))
        self.assertFalse(s.is_allowed("www.example.com"))
        p = ScopeEngine(["192.168.1.5"], allow_private=True)
        self.assertTrue(p.is_allowed("192.168.1.5"))
        self.assertFalse(p.is_allowed("192.168.1.6"))

    def test_resolved_ip_check(self):
        self.assertFalse(self.s.check_ip("10.2.3.4"))
        self.assertFalse(self.s.check_ip("192.168.0.1"))
        self.assertTrue(self.s.check_ip("93.184.216.34"))


class ConfigTests(unittest.TestCase):
    def test_overrides_and_validation(self):
        c = Config.load(overrides={"timeout": 5, "rate_limit": None})
        self.assertEqual((c.timeout, c.rate_limit), (5, 2.0))
        for bad in ({"timeout": 0}, {"concurrency": 99}, {"rate_limit": 500}, {"modules": ["nope"]},
                    {"formats": ["pdf"]}, {"bogus": 1}):
            with self.assertRaises(ConfigError, msg=str(bad)):
                Config.load(overrides=bad)

    def test_api_key_is_redacted(self):
        self.assertEqual(Config.load(overrides={"nvd_api_key": "k"}).to_dict()["nvd_api_key"], "***")


if __name__ == "__main__":
    unittest.main()
