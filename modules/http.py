"""HTTP assessment: status, redirects, HTTP-vs-HTTPS behaviour, disclosure headers."""
from __future__ import annotations

import re
import time
from typing import Any, Dict, Optional

from core.http_client import FetchResult
from core.models import ModuleResult
from modules.base import OWASP_A02, ScanContext, clip, get_main_response, mk
from utils.validators import NormalizedTarget

NAME = "http"
_VERSION_RE = re.compile(r"\d+\.\d+")
_DISCLOSURE_HEADERS = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
_COOKIE_VALUE_RE = re.compile(r"^([^=;]+)=[^;]*")


def redact_headers(raw_headers) -> Dict[str, str]:
    """Header dict for reports; cookie values are never stored."""
    out: Dict[str, str] = {}
    for k, v in raw_headers:
        k = k.lower()
        if k in ("set-cookie", "authorization", "proxy-authenticate"):
            v = _COOKIE_VALUE_RE.sub(r"\1=<redacted>", v) if k == "set-cookie" else "<redacted>"
        out[k] = clip(f"{out[k]} | {v}" if k in out else v, 500)
    return out


def summarize(resp: FetchResult) -> Dict[str, Any]:
    h = resp.headers
    return {
        "requested_url": resp.requested_url, "final_url": resp.final_url, "status": resp.status,
        "http_version": resp.http_version, "content_type": h.get("content-type", ""),
        "content_length_header": h.get("content-length", ""), "body_bytes": len(resp.body),
        "truncated": resp.truncated, "elapsed_ms": resp.elapsed_ms,
        "server": h.get("server", ""), "x_powered_by": h.get("x-powered-by", ""),
        "cache": {k: h[k] for k in ("cache-control", "pragma", "expires", "etag", "last-modified", "age", "vary") if k in h},
        "redirect_chain": [{"url": x.url, "status": x.status, "location": x.location, "in_scope": x.in_scope}
                           for x in resp.redirect_chain],
        "headers": redact_headers(resp.raw_headers), "error": resp.error,
    }


def assess_disclosure(resp: FetchResult, res: ModuleResult) -> None:
    comp = resp.final_url
    server = resp.headers.get("server", "")
    if server and _VERSION_RE.search(server):
        res.add(mk(NAME, "Server header discloses software version", "LOW", "CONFIRMED", comp,
                   "The Server response header includes a product version number.",
                   "Version details help attackers select known exploits for that exact release.",
                   "Remove or genericise the Server header (e.g. 'ServerTokens Prod' in Apache, 'server_tokens off' in nginx).",
                   evidence=[f"Server: {clip(server)}"], category="Information Disclosure",
                   cwe=["CWE-200"], fp="A CDN or proxy may set this header and not reflect the origin server."))
    for name in _DISCLOSURE_HEADERS:
        val = resp.headers.get(name)
        if val:
            versioned = bool(_VERSION_RE.search(val))
            res.add(mk(NAME, f"{name.upper() if name == 'x-powered-by' else name} header discloses technology",
                       "LOW" if versioned else "INFO", "CONFIRMED", comp,
                       f"The {name} header reveals the backend technology" + (" and version." if versioned else "."),
                       "Technology disclosure reduces the effort needed for targeted attacks.",
                       f"Remove the {name} header at the application or proxy layer.",
                       evidence=[f"{name}: {clip(val)}"], category="Information Disclosure", cwe=["CWE-200"]))
    cc = resp.headers.get("cache-control", "").lower()
    if resp.get_all("set-cookie") and "public" in cc:
        res.add(mk(NAME, "Response sets cookies but is publicly cacheable", "LOW", "MEDIUM", comp,
                   "Cache-Control allows shared caches to store a response that also sets cookies.",
                   "Shared caches could serve one user's session cookie to another.",
                   "Use 'Cache-Control: private' or 'no-store' for responses that set session cookies.",
                   evidence=[f"Cache-Control: {clip(cc)}", "Set-Cookie present"], kind="potential",
                   cwe=["CWE-524"], fp="CDNs usually strip Set-Cookie from cached objects; verify CDN behaviour."))


def assess_redirect_to_https(http_res: FetchResult, https_ok: bool, res: ModuleResult) -> Dict[str, Any]:
    info: Dict[str, Any] = {"http_status": http_res.status, "final_url": http_res.final_url,
                            "redirects_to_https": False, "chain_length": len(http_res.redirect_chain)}
    if http_res.blocked_by_scope or (not http_res.ok and http_res.error_type != "redirect"):
        info["error"] = http_res.error
        return info
    final_https = http_res.final_url.lower().startswith("https://")
    info["redirects_to_https"] = final_https
    first = http_res.redirect_chain[0] if http_res.redirect_chain else None
    if first:
        info["first_redirect_status"] = first.status
    if https_ok and not final_https:
        res.add(mk(NAME, "HTTP does not redirect to HTTPS", "MEDIUM", "HIGH", http_res.requested_url,
                   "Plain-HTTP requests are served (or end) without being upgraded to HTTPS.",
                   "Users who type the bare domain or follow old links expose traffic to interception and downgrade attacks.",
                   "Redirect all HTTP requests to HTTPS with a 301/308 and enable HSTS.",
                   evidence=[f"GET {http_res.requested_url} -> {http_res.status} (final {http_res.final_url})"],
                   category="Transport Security", cwe=["CWE-319"], owasp=[OWASP_A02],
                   fp="Some hosts intentionally serve plaintext only for ACME challenges or legacy devices."))
    if final_https and first and first.status in (302, 303, 307):
        res.add(mk(NAME, "HTTP-to-HTTPS redirect is temporary", "INFO", "CONFIRMED", http_res.requested_url,
                   "The upgrade redirect uses a temporary status code.",
                   "Browsers and caches will not remember the upgrade, adding a plaintext request each visit.",
                   "Prefer 301 or 308 and add an HSTS header.", evidence=[f"First hop status: {first.status}"],
                   category="Transport Security"))
    return info


async def run(target: NormalizedTarget, ctx: ScanContext) -> ModuleResult:
    res = ModuleResult(NAME)
    started = time.monotonic()
    main = await get_main_response(ctx, target)
    res.data["main"] = summarize(main)

    if not main.ok:
        res.status = "partial"
        res.errors.append(main.error or "request failed")
        if main.error_type == "tls":
            res.notes.append("TLS verification failed; header-based modules were skipped. See the tls module, "
                             "or re-run with verify_tls=false to inspect headers anyway.")
    else:
        assess_disclosure(main, res)
        if len(main.redirect_chain) > 4:
            res.add(mk(NAME, "Long redirect chain", "INFO", "CONFIRMED", main.requested_url,
                       f"The request passed through {len(main.redirect_chain)} redirects.",
                       "Long chains slow page loads and complicate security policy enforcement.",
                       "Collapse redirects into a single hop where possible.",
                       evidence=[f"{r.status} {clip(r.url, 80)}" for r in main.redirect_chain[:6]]))
        if main.status and main.status >= 500:
            res.add(mk(NAME, "Server error response", "INFO", "CONFIRMED", main.final_url,
                       f"The server returned HTTP {main.status}.", "May indicate instability or misconfiguration.",
                       "Review server logs.", evidence=[f"HTTP {main.status}"], kind="informational"))

    if target.port is None and ctx.http is not None:
        path = target.path or "/"
        http_url, https_url = f"http://{target.netloc}{path}", f"https://{target.netloc}{path}"
        if target.scheme == "http":
            http_res, https_res = main, await ctx.http.get(https_url)
        else:
            http_res, https_res = await ctx.http.get(http_url), main
        res.data["https_available"] = https_res.ok
        res.data["http_vs_https"] = assess_redirect_to_https(http_res, https_res.ok, res)
    else:
        res.notes.append("HTTP-vs-HTTPS comparison skipped (custom port or no client).")
    res.duration_ms = int((time.monotonic() - started) * 1000)
    return res
