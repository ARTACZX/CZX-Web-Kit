import asyncio
import unittest

from core.http_client import HttpClient, httpx
from core.models import ModuleResult
from core.scope import ScopeEngine
from modules import cookies, cors, headers, http as http_mod
from tests.helpers import make_ctx, make_resp, titles

GOOD = [("content-type", "text/html"), ("strict-transport-security", "max-age=31536000; includeSubDomains"),
        ("content-security-policy", "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"),
        ("x-content-type-options", "nosniff"), ("referrer-policy", "strict-origin-when-cross-origin"),
        ("permissions-policy", "camera=()"), ("cross-origin-opener-policy", "same-origin")]


class HeaderTests(unittest.TestCase):
    def run_checks(self, hdrs, **kw):
        res = ModuleResult("headers")
        headers.run_checks(make_resp(headers=hdrs, **kw), res)
        return res.findings

    def test_good_headers_produce_no_findings(self):
        self.assertEqual(titles(self.run_checks(GOOD)), [])

    def test_missing_headers_never_exceed_low(self):
        findings = self.run_checks([("content-type", "text/html")])
        self.assertTrue(findings)
        self.assertTrue(all(f.severity.value in ("LOW", "INFO") for f in findings), titles(findings))

    def test_values_are_analysed(self):
        h = [("content-type", "text/html"), ("strict-transport-security", "max-age=60"),
             ("content-security-policy", "script-src 'unsafe-inline' *"), ("x-frame-options", "ALLOW-FROM x"),
             ("x-content-type-options", "sniff")]
        t = titles(self.run_checks(h))
        for expected in ("HSTS max-age is short", "CSP allows 'unsafe-inline' scripts",
                         "CSP script-src allows any origin", "X-Frame-Options has an unsupported value",
                         "X-Content-Type-Options not set to nosniff"):
            self.assertIn(expected, t)

    def test_nonce_makes_unsafe_inline_acceptable(self):
        issues = headers.csp_issues(headers.parse_csp("script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic'"))
        self.assertNotIn("CSP allows 'unsafe-inline' scripts", [i[1] for i in issues])

    def test_hsts_not_evaluated_over_http(self):
        findings = self.run_checks(GOOD[:1], url="http://example.com/")
        self.assertNotIn("Missing Strict-Transport-Security header", titles(findings))

    def test_hsts_parser(self):
        p = headers.parse_hsts("max-age=\"100\"; includeSubDomains; preload")
        self.assertEqual((p["max_age"], p["include_subdomains"], p["preload"]), (100, True, True))
        self.assertIsNone(headers.parse_hsts("includeSubDomains")["max_age"])


class CookieTests(unittest.TestCase):
    def test_flags_and_value_redaction(self):
        res = ModuleResult("cookies")
        out = cookies.analyze_cookies(["sessionid=SECRETVALUE; Path=/", "theme=dark; Secure; HttpOnly; SameSite=Lax"],
                                      True, "https://example.com/", res)
        dumped = str([f.to_dict() for f in res.findings]) + str(out)
        self.assertNotIn("SECRETVALUE", dumped)
        sess = [f for f in res.findings if "sessionid" in f.title]
        self.assertTrue(any(f.severity.value == "MEDIUM" and "Secure" in f.title for f in sess))
        self.assertFalse([f for f in res.findings if "theme" in f.title])

    def test_samesite_none_requires_secure(self):
        res = ModuleResult("cookies")
        cookies.analyze_cookies(["a=1; SameSite=None"], True, "https://example.com/", res)
        self.assertIn("Cookie 'a' uses SameSite=None without Secure", titles(res.findings))

    def test_host_prefix(self):
        res = ModuleResult("cookies")
        cookies.analyze_cookies(["__Host-x=1; Secure; Path=/app"], True, "https://example.com/", res)
        self.assertIn("Cookie '__Host-x' violates __Host- prefix rules", titles(res.findings))


class CorsTests(unittest.TestCase):
    def evaluate(self, probe_h, null_h=(), base_h=()):
        res = ModuleResult("cors")
        cors.evaluate_cors(make_resp(headers=list(base_h)), make_resp(headers=list(probe_h)),
                           make_resp(headers=list(null_h)), "https://example.com/", res)
        return res.findings

    def test_reflection_with_credentials_is_high(self):
        f = self.evaluate([("access-control-allow-origin", cors.TEST_ORIGIN), ("access-control-allow-credentials", "true")])
        self.assertEqual(f[0].severity.value, "HIGH")
        self.assertEqual(f[0].kind.value, "potential")
        self.assertIn("Reflected CORS origin without 'Vary: Origin'", titles(f))

    def test_wildcard_is_informational(self):
        f = self.evaluate([("access-control-allow-origin", "*")])
        self.assertEqual([x.severity.value for x in f], ["INFO"])

    def test_null_origin(self):
        f = self.evaluate([], [("access-control-allow-origin", "null")])
        self.assertIn("CORS trusts the 'null' origin", titles(f))

    def test_clean(self):
        self.assertEqual(self.evaluate([]), [])


class HttpModuleTests(unittest.TestCase):
    def test_disclosure(self):
        res = ModuleResult("http")
        http_mod.assess_disclosure(make_resp(headers=[("server", "Apache/2.4.41"), ("x-powered-by", "PHP/7.4.3")]), res)
        self.assertEqual(len(res.findings), 2)
        self.assertTrue(all(f.severity.value == "LOW" for f in res.findings))

    def test_no_redirect_to_https(self):
        res = ModuleResult("http")
        info = http_mod.assess_redirect_to_https(make_resp(url="http://example.com/", final_url="http://example.com/"), True, res)
        self.assertFalse(info["redirects_to_https"])
        self.assertIn("HTTP does not redirect to HTTPS", titles(res.findings))

    def test_redirect_to_https_ok(self):
        res = ModuleResult("http")
        r = make_resp(url="http://example.com/", final_url="https://example.com/")
        info = http_mod.assess_redirect_to_https(r, True, res)
        self.assertTrue(info["redirects_to_https"])
        self.assertEqual(res.findings, [])

    def test_cookie_values_redacted_in_report_headers(self):
        out = http_mod.redact_headers([("Set-Cookie", "sid=abc123; Path=/")])
        self.assertNotIn("abc123", str(out))


@unittest.skipIf(httpx is None, "httpx is not installed")
class HttpClientTests(unittest.TestCase):
    def _client(self, handler, targets=("example.com",), **cfg):
        ctx = make_ctx(targets, rate_limit=20, retries=1, backoff_base=0, **cfg)
        return HttpClient(ctx.config, ScopeEngine(targets), transport=httpx.MockTransport(handler))

    def test_scope_blocks_third_party_redirect(self):
        def handler(req):
            return httpx.Response(302, headers={"location": "https://evil.org/x"})

        async def go():
            async with self._client(handler) as c:
                return await c.get("https://example.com/")
        r = asyncio.run(go())
        self.assertEqual(r.error_type, "redirect")
        self.assertFalse(r.redirect_chain[0].in_scope)

    def test_follows_in_scope_redirects(self):
        def handler(req):
            if req.url.path == "/":
                return httpx.Response(301, headers={"location": "/final"})
            return httpx.Response(200, text="ok", headers={"Set-Cookie": "a=1"})

        async def go():
            async with self._client(handler) as c:
                return await c.get("https://example.com/")
        r = asyncio.run(go())
        self.assertEqual((r.status, r.final_url, len(r.redirect_chain)), (200, "https://example.com/final", 1))

    def test_out_of_scope_start_url_never_sent(self):
        calls = []

        def handler(req):
            calls.append(req)
            return httpx.Response(200)

        async def go():
            async with self._client(handler) as c:
                return await c.get("https://other.org/")
        r = asyncio.run(go())
        self.assertTrue(r.blocked_by_scope)
        self.assertEqual(calls, [])

    def test_only_get_and_head(self):
        async def go():
            async with self._client(lambda r: httpx.Response(200)) as c:
                await c.request("POST", "https://example.com/")
        with self.assertRaises(ValueError):
            asyncio.run(go())

    def test_response_size_cap(self):
        async def go():
            async with self._client(lambda r: httpx.Response(200, content=b"x" * 5000)) as c:
                return await c.get("https://example.com/", max_bytes=1000)
        r = asyncio.run(go())
        self.assertTrue(r.truncated)
        self.assertEqual(len(r.body), 1000)

    def test_timeout_is_reported_after_retries(self):
        calls = []

        def handler(req):
            calls.append(1)
            raise httpx.ReadTimeout("slow")

        async def go():
            async with self._client(handler) as c:
                return await c.get("https://example.com/")
        r = asyncio.run(go())
        self.assertEqual(r.error_type, "timeout")
        self.assertEqual(len(calls), 2)

    def test_redirect_loop(self):
        def handler(req):
            return httpx.Response(302, headers={"location": "https://example.com/"})

        async def go():
            async with self._client(handler) as c:
                return await c.get("https://example.com/")
        self.assertEqual(asyncio.run(go()).error, "Redirect loop detected")


if __name__ == "__main__":
    unittest.main()
