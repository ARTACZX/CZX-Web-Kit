"""CORS configuration review using harmless GET requests with an Origin header."""
from __future__ import annotations

import time
from typing import Any, Dict, Optional

from core.http_client import FetchResult
from core.models import ModuleResult
from modules.base import OWASP_A01, ScanContext, clip, get_main_response, mk
from utils.validators import NormalizedTarget

NAME = "cors"
TEST_ORIGIN = "https://czx-web-kit-origin-test.invalid"


def evaluate_cors(baseline: FetchResult, probe: FetchResult, null_probe: Optional[FetchResult],
                  comp: str, res: ModuleResult) -> Dict[str, Any]:
    def acao(r: Optional[FetchResult]) -> str:
        return (r.headers.get("access-control-allow-origin", "") if r and r.ok else "").strip()

    def acac(r: Optional[FetchResult]) -> bool:
        return (r.headers.get("access-control-allow-credentials", "").strip().lower() == "true") if r and r.ok else False

    data = {"baseline_acao": acao(baseline), "probe_acao": acao(probe), "probe_credentials": acac(probe),
            "null_acao": acao(null_probe), "null_credentials": acac(null_probe),
            "vary": probe.headers.get("vary", "") if probe.ok else ""}
    reflected = data["probe_acao"] == TEST_ORIGIN
    if reflected:
        creds = data["probe_credentials"]
        res.add(mk(NAME, "CORS reflects arbitrary Origin" + (" with credentials" if creds else ""),
                   "HIGH" if creds else "MEDIUM", "HIGH", comp,
                   "The server echoed an untrusted, made-up Origin in Access-Control-Allow-Origin"
                   + (" and allows credentials." if creds else "."),
                   "Any website could read responses from this endpoint" + (" using the visitor's cookies." if creds else "."),
                   "Validate Origin against an explicit allowlist; never reflect it blindly, especially with credentials.",
                   evidence=[f"Origin: {TEST_ORIGIN}", f"Access-Control-Allow-Origin: {clip(data['probe_acao'])}",
                             f"Access-Control-Allow-Credentials: {creds}"],
                   category="Access Control", kind="potential", cwe=["CWE-942"], owasp=[OWASP_A01],
                   fp="Impact depends on whether the endpoint returns non-public data; a public API may intend this."))
        if "origin" not in data["vary"].lower():
            res.add(mk(NAME, "Reflected CORS origin without 'Vary: Origin'", "LOW", "HIGH", comp,
                       "Responses vary by Origin but caches are not told to.", "A shared cache could serve one origin's CORS headers to another.",
                       "Add 'Vary: Origin'.", evidence=[f"Vary: {clip(data['vary']) or '(absent)'}"],
                       category="Access Control", cwe=["CWE-942"], owasp=[OWASP_A01]))
    elif data["probe_acao"] == "*":
        if data["probe_credentials"]:
            res.add(mk(NAME, "Wildcard CORS origin combined with credentials header", "LOW", "CONFIRMED", comp,
                       "Browsers ignore this invalid combination, but it signals a misconfiguration.",
                       "May indicate intent to allow credentialed cross-origin access.",
                       "Remove the wildcard or the credentials header.",
                       evidence=["Access-Control-Allow-Origin: *", "Access-Control-Allow-Credentials: true"],
                       category="Access Control", cwe=["CWE-942"], owasp=[OWASP_A01]))
        else:
            res.add(mk(NAME, "CORS allows any origin (wildcard)", "INFO", "CONFIRMED", comp,
                       "Access-Control-Allow-Origin is '*'.", "Acceptable for public, unauthenticated content only.",
                       "Confirm no sensitive data is served from this URL.", evidence=["Access-Control-Allow-Origin: *"],
                       category="Access Control", cwe=["CWE-942"], kind="informational"))
    if null_probe is not None and data["null_acao"] == "null":
        creds = data["null_credentials"]
        res.add(mk(NAME, "CORS trusts the 'null' origin", "MEDIUM" if creds else "LOW", "HIGH", comp,
                   "The server accepts Origin: null, which sandboxed iframes and local files can produce.",
                   "Attackers can use sandboxed documents to make cross-origin reads" + (" with credentials." if creds else "."),
                   "Remove 'null' from the allowed origins.", evidence=["Origin: null", "Access-Control-Allow-Origin: null"],
                   category="Access Control", kind="potential", cwe=["CWE-942"], owasp=[OWASP_A01]))
    return data


async def run(target: NormalizedTarget, ctx: ScanContext) -> ModuleResult:
    res = ModuleResult(NAME)
    started = time.monotonic()
    base = await get_main_response(ctx, target)
    if not base.ok or ctx.http is None:
        res.status = "skipped"
        res.errors.append(base.error or "no response available")
        return res
    url = base.final_url
    probe = await ctx.http.get(url, follow_redirects=False, headers={"Origin": TEST_ORIGIN})
    null_probe = await ctx.http.get(url, follow_redirects=False, headers={"Origin": "null"})
    res.data = evaluate_cors(base, probe, null_probe, url, res)
    res.notes.append("Only simple GET requests with an Origin header were sent; preflight (OPTIONS) is not tested.")
    res.duration_ms = int((time.monotonic() - started) * 1000)
    return res
