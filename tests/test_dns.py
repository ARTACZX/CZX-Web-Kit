import asyncio
import base64
import shutil
import subprocess
import unittest

import modules.dns as dnsmod
from modules.dns import DnsAnswer
from tests.helpers import make_ctx, titles
from utils.validators import normalize_target


class FakeDns:
    def __init__(self, table):
        self.table = {(k[0].lower(), k[1]): v for k, v in table.items()}

    async def query(self, name, rtype):
        return self.table.get((name.lower(), rtype), DnsAnswer("nodata"))


def ok(*records, ttl=300):
    return DnsAnswer("ok", list(records), ttl)


def base_table():
    return {("example.com", "SOA"): ok("ns1.example.com. h.example.com. 1 7200 3600 1209600 300"),
            ("example.com", "A"): ok("93.184.216.34"), ("example.com", "AAAA"): ok("2606:2800::1"),
            ("example.com", "NS"): ok("ns1.example.com.", "ns2.example.com."),
            ("example.com", "MX"): ok("10 mail.example.com."), ("mail.example.com", "A"): ok("93.184.216.40"),
            ("example.com", "CAA"): ok('0 issue "letsencrypt.org"'),
            ("example.com", "DNSKEY"): ok("257 3 13 abc"), ("example.com", "DS"): ok("1 13 2 abc")}


def run_dns(table, host="example.com", **cfg):
    ctx = make_ctx(shared={"dns_client": FakeDns(table)}, **cfg)
    return asyncio.run(dnsmod.run(normalize_target(host), ctx)), ctx


class ParserTests(unittest.TestCase):
    def test_parse_spf(self):
        p = dnsmod.parse_spf(["google-site=x", "v=spf1 include:_spf.x.com ip4:1.2.3.4 ~all"])
        self.assertEqual((p["count"], p["all"]), (1, "~all"))
        self.assertEqual(dnsmod.parse_spf(["v=spf1 -all"])["all"], "-all")
        self.assertEqual(dnsmod.parse_spf(["v=spf1 ptr all"])["all"], "+all")
        self.assertTrue(dnsmod.parse_spf(["v=spf1 ptr -all"])["uses_ptr"])
        self.assertEqual(dnsmod.parse_spf(["hello"])["count"], 0)

    def test_spf_lookup_counting(self):
        zones = {"a.com": ["v=spf1 include:b.com mx a -all"], "b.com": ["v=spf1 include:c.com ip4:1.1.1.1 -all"],
                 "c.com": ["v=spf1 a:x.com -all"]}

        async def fetch(d):
            return zones.get(d, [])
        count, complete = asyncio.run(dnsmod.count_spf_lookups("a.com", fetch))
        self.assertEqual((count, complete), (5, True))

    def test_spf_loop_and_budget(self):
        async def fetch(d):
            return ["v=spf1 include:" + d + " -all"]
        count, _ = asyncio.run(dnsmod.count_spf_lookups("loop.com", fetch))
        self.assertEqual(count, 1)

        async def deep(d):
            return [f"v=spf1 include:n{abs(hash(d)) % 10**8}x -all"]
        _count, complete = asyncio.run(dnsmod.count_spf_lookups("s.com", deep, max_queries=3))
        self.assertFalse(complete)

    def test_tag_parser(self):
        self.assertEqual(dnsmod.parse_tag_record("v=DMARC1; p=none; rua=mailto:a@b.c")["p"], "none")

    def test_soa_parser(self):
        self.assertEqual(dnsmod.parse_soa("n. r. 5 1 2 3 4")["serial"], 5)
        self.assertEqual(dnsmod.parse_soa("bad"), {})

    @unittest.skipUnless(shutil.which("openssl"), "openssl not available")
    def test_rsa_bits(self):
        for bits in (1024, 2048):
            key = subprocess.run(["openssl", "genrsa", str(bits)], capture_output=True, check=True).stdout
            der = subprocess.run(["openssl", "rsa", "-pubout", "-outform", "DER"], input=key,
                                 capture_output=True, check=True).stdout
            self.assertEqual(dnsmod.rsa_bits_from_spki(base64.b64encode(der).decode()), bits)
        self.assertIsNone(dnsmod.rsa_bits_from_spki("not-base64-der"))


class ModuleTests(unittest.TestCase):
    def test_well_configured_domain(self):
        t = base_table()
        t[("example.com", "TXT")] = ok("v=spf1 ip4:93.184.216.0/24 -all")
        t[("_dmarc.example.com", "TXT")] = ok("v=DMARC1; p=reject; rua=mailto:r@example.com")
        res, _ = run_dns(t)
        self.assertEqual(res.status, "ok", res.errors)
        self.assertEqual(titles(res.findings), [])
        self.assertEqual(res.data["dnssec"]["status"], "signed (DNSKEY and DS present)")
        self.assertEqual(res.data["addresses"]["ipv4"], ["93.184.216.34"])

    def test_missing_email_records_are_not_called_critical(self):
        res, _ = run_dns(base_table())
        self.assertIn("No SPF record", titles(res.findings))
        self.assertIn("No DMARC record", titles(res.findings))
        self.assertTrue(all(f.severity.value in ("LOW", "INFO") for f in res.findings))
        spf = [f for f in res.findings if f.title == "No SPF record"][0]
        self.assertIn("not proof", spf.false_positive_notes)

    def test_multiple_spf_and_weak_dmarc(self):
        t = base_table()
        t[("example.com", "TXT")] = ok("v=spf1 -all", "v=spf1 +all")
        t[("_dmarc.example.com", "TXT")] = ok("v=DMARC1; p=none")
        res, _ = run_dns(t)
        self.assertIn("Multiple SPF records", titles(res.findings))
        self.assertIn("DMARC policy is p=none (monitoring only)", titles(res.findings))
        self.assertIn("DMARC has no aggregate reporting address", titles(res.findings))

    def test_permissive_spf(self):
        t = base_table()
        t[("example.com", "TXT")] = ok("v=spf1 +all")
        res, _ = run_dns(t)
        self.assertIn("SPF ends with permissive '+all'", titles(res.findings))

    def test_nxdomain(self):
        res, _ = run_dns({("example.com", "A"): DnsAnswer("nxdomain"), ("example.com", "SOA"): DnsAnswer("nxdomain")})
        self.assertEqual(res.status, "error")
        self.assertIn("Domain does not resolve (NXDOMAIN)", titles(res.findings))

    def test_resolution_errors_are_reported_not_raised(self):
        t = base_table()
        t[("example.com", "TXT")] = DnsAnswer("timeout", error="query timed out")
        res, _ = run_dns(t)
        self.assertEqual(res.status, "partial")
        self.assertTrue(any("timeout" in e for e in res.errors))

    def test_private_address_and_mx_cname(self):
        t = base_table()
        t[("example.com", "A")] = ok("10.0.0.5")
        t[("mail.example.com", "CNAME")] = ok("other.example.net.")
        res, _ = run_dns(t)
        self.assertIn("Hostname resolves to a private or reserved address", titles(res.findings))
        self.assertIn("MX points to a CNAME", titles(res.findings))

    def test_dkim_only_for_supplied_selectors(self):
        res, _ = run_dns(base_table())
        self.assertIn("note", res.data["dkim"])
        t = base_table()
        t[("s1._domainkey.example.com", "TXT")] = ok("v=DKIM1; k=rsa; p=")
        res, _ = run_dns(t, dkim_selectors=["s1", "bad selector!"])
        self.assertTrue(res.data["dkim"]["s1"]["revoked"])
        self.assertTrue(any("invalid DKIM selector" in e for e in res.errors))

    def test_subdomain_uses_parent_zone_for_mail(self):
        t = base_table()
        t[("www.example.com", "A")] = ok("93.184.216.34")
        t[("example.com", "TXT")] = ok("v=spf1 -all")
        t[("_dmarc.example.com", "TXT")] = ok("v=DMARC1; p=reject; rua=mailto:r@example.com")
        res, _ = run_dns(t, host="www.example.com")
        self.assertEqual(res.data["zone"], "example.com")
        self.assertNotIn("No SPF record", titles(res.findings))

    def test_ip_target_skipped(self):
        res, _ = run_dns({}, host="93.184.216.34")
        self.assertEqual(res.status, "skipped")


if __name__ == "__main__":
    unittest.main()
