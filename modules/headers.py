"""Security header analysis: values are evaluated, not just checked for presence."""
from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple

from core.models import ModuleResult
from modules.base import ScanContext, clip, get_main_response, is_html, mk
from utils.validators import NormalizedTarget

NAME = "headers"
PROXY_FP = ("Reverse proxies/CDNs may add or strip headers; confirm on the origin and for the specific "
            "application before treating this as a defect.")


def parse_hsts(value: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {"max_age": None, "include_subdomains": False, "preload": False}
    for part in value.split(";"):
        p = part.strip().lower()
        if p.startswith("max-age"):
            m = re.match(r"max-age\s*=\s*\"?(\d+)\"?$", p)
            out["max_age"] = int(m.group(1)) if m else None
        elif p == "includesubdomains":
            out["include_subdomains"] = True
        elif p == "preload":
            out["preload"] = True
    return out


def parse_csp(value: str) -> Dict[str, List[str]]:
    directives: Dict[str, List[str]] = {}
    for part in value.split(";"):
        toks = part.strip().split()
        if toks and toks[0].lower() not in directives:
            directives[toks[0].lower()] = toks[1:]
    return directives


def csp_issues(d: Dict[str, List[str]]) -> List[Tuple[str, str, str]]:
    """Return (severity, title, detail) issues for a parsed CSP."""
    issues: List[Tuple[str, str, str]] = []
    eff = d.get("script-src", d.get("default-src"))
    if eff is None:
        issues.append(("INFO", "CSP does not restrict script sources",
                       "Neither script-src nor default-src is set."))
    else:
        low = [t.lower() for t in eff]
        guarded = any(t.startswith("'nonce-") or t.startswith("'sha") for t in low)
        strict = "'strict-dynamic'" in low
        if "'unsafe-inline'" in low and not guarded:
            issues.append(("MEDIUM", "CSP allows 'unsafe-inline' scripts",
                           "Inline script execution is permitted without a nonce or hash."))
        if "'unsafe-eval'" in low:
            issues.append(("LOW", "CSP allows 'unsafe-eval'", "eval()-style execution is permitted."))
        if not strict:
            if "*" in low:
                issues.append(("MEDIUM", "CSP script-src allows any origin", "A bare '*' wildcard is present."))
            if "data:" in low:
                issues.append(("MEDIUM", "CSP script-src allows data: URIs", "data: sources can carry script payloads."))
            if "http:" in low:
                issues.append(("LOW", "CSP script-src allows any http: origin", "Scheme-only http: source is present."))
            elif "https:" in low:
                issues.append(("LOW", "CSP script-src allows any https: origin", "Scheme-only https: source is very broad."))
    obj = d.get("object-src", d.get("default-src"))
    if obj is None or "'none'" not in [t.lower() for t in obj]:
        issues.append(("INFO", "CSP does not set object-src 'none'", "Plugins/embeds are not explicitly blocked."))
    if "base-uri" not in d:
        issues.append(("INFO", "CSP does not set base-uri", "Injected <base> tags are not restricted."))
    return issues


def run_checks(resp, res: ModuleResult) -> Dict[str, Any]:
    h = resp.headers
    comp = resp.final_url
    https = comp.lower().startswith("https://")
    html = is_html(resp)
    analysis: Dict[str, Any] = {}

    def record(name: str, value: Optional[str], issues: List[str]) -> None:
        analysis[name] = {"present": value is not None, "value": clip(value) if value else None, "issues": issues}

    # --- HSTS (only meaningful over HTTPS)
    hsts = h.get("strict-transport-security")
    if https:
        issues: List[str] = []
        if hsts is None:
            issues.append("missing")
            res.add(mk(NAME, "Missing Strict-Transport-Security header", "LOW", "CONFIRMED", comp,
                       "The HTTPS response does not send HSTS.",
                       "Browsers will not force HTTPS, leaving first and later visits open to downgrade (SSL-strip) attacks.",
                       "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' after verifying all subdomains support HTTPS.",
                       category="Transport Security", cwe=["CWE-319"], owasp=["A02:2021-Cryptographic Failures"], fp=PROXY_FP))
        else:
            p = parse_hsts(hsts)
            if p["max_age"] is None:
                issues.append("invalid max-age")
                res.add(mk(NAME, "HSTS header has no valid max-age", "LOW", "CONFIRMED", comp,
                           "The HSTS header is malformed, so browsers ignore it.", "HSTS protection is not applied.",
                           "Use a valid 'max-age=<seconds>' directive.", evidence=[f"Strict-Transport-Security: {clip(hsts)}"],
                           category="Transport Security", cwe=["CWE-319"]))
            elif p["max_age"] < 15552000:
                issues.append("short max-age")
                res.add(mk(NAME, "HSTS max-age is short", "LOW" if p["max_age"] >= 86400 else "INFO", "CONFIRMED", comp,
                           f"max-age is {p['max_age']} seconds (recommended: at least 15552000, ideally 31536000).",
                           "A short window lets protection lapse between visits.", "Increase max-age to at least 6 months.",
                           evidence=[f"Strict-Transport-Security: {clip(hsts)}"], category="Transport Security"))
            if p["preload"] and (not p["include_subdomains"] or (p["max_age"] or 0) < 31536000):
                issues.append("preload requirements not met")
                res.add(mk(NAME, "HSTS preload directive without preload requirements", "LOW", "CONFIRMED", comp,
                           "'preload' requires includeSubDomains and max-age >= 31536000.",
                           "The domain will not be accepted into browser preload lists.",
                           "Add includeSubDomains and raise max-age, or drop 'preload'.",
                           evidence=[f"Strict-Transport-Security: {clip(hsts)}"], category="Transport Security"))
        record("strict-transport-security", hsts, issues)
    else:
        record("strict-transport-security", hsts, ["not evaluated (response was not HTTPS)"])

    # --- CSP
    csp = h.get("content-security-policy")
    csp_ro = h.get("content-security-policy-report-only")
    if csp:
        issues_c = csp_issues(parse_csp(csp))
        record("content-security-policy", csp, [t for _, t, _ in issues_c])
        for sev, title, detail in issues_c:
            res.add(mk(NAME, title, sev, "HIGH", comp, detail,
                       "A weak policy reduces protection against cross-site scripting.",
                       "Tighten the Content-Security-Policy; prefer nonces/hashes with 'strict-dynamic' over broad sources.",
                       evidence=[f"Content-Security-Policy: {clip(csp, 300)}"], category="Browser Security",
                       kind="potential", cwe=["CWE-693"], fp="Applications with legacy inline scripts may need a phased rollout. " + PROXY_FP))
    elif html:
        record("content-security-policy", None, ["missing"])
        res.add(mk(NAME, "Missing Content-Security-Policy header", "LOW", "CONFIRMED", comp,
                   "The HTML response has no CSP" + (" (a report-only policy is present)." if csp_ro else "."),
                   "Without CSP the browser applies no policy-based mitigation for injected scripts.",
                   "Define a CSP (start with Report-Only, then enforce).", category="Browser Security",
                   cwe=["CWE-693"], fp=PROXY_FP))
    else:
        record("content-security-policy", None, ["not evaluated (non-HTML response)"])

    # --- Clickjacking
    xfo = h.get("x-frame-options")
    fa = parse_csp(csp).get("frame-ancestors") if csp else None
    if html:
        xfo_ok = bool(xfo) and xfo.strip().upper() in ("DENY", "SAMEORIGIN")
        issues_f: List[str] = []
        if not xfo and not fa:
            issues_f.append("no framing protection")
            res.add(mk(NAME, "No clickjacking protection", "LOW", "CONFIRMED", comp,
                       "Neither X-Frame-Options (DENY/SAMEORIGIN) nor CSP frame-ancestors is set.",
                       "The page can be embedded in a hostile site for UI-redress (clickjacking) attacks.",
                       "Send 'Content-Security-Policy: frame-ancestors 'self'' (and optionally X-Frame-Options: SAMEORIGIN).",
                       evidence=[f"X-Frame-Options: {clip(xfo) if xfo else '(absent)'}"], category="Browser Security",
                       cwe=["CWE-1021"], fp="Pages with no sensitive actions, or intentionally embeddable widgets, are not affected."))
        elif xfo and not xfo_ok and not fa:
            issues_f.append("invalid X-Frame-Options value")
            res.add(mk(NAME, "X-Frame-Options has an unsupported value", "LOW", "CONFIRMED", comp,
                       "ALLOW-FROM and other values are ignored by modern browsers.", "Framing is not restricted.",
                       "Use frame-ancestors in CSP.", evidence=[f"X-Frame-Options: {clip(xfo)}"],
                       category="Browser Security", cwe=["CWE-1021"]))
        record("x-frame-options", xfo, issues_f)

    # --- X-Content-Type-Options
    xcto = h.get("x-content-type-options")
    if xcto is None or xcto.strip().lower() != "nosniff":
        res.add(mk(NAME, "X-Content-Type-Options not set to nosniff", "LOW", "CONFIRMED", comp,
                   "MIME sniffing protection is not enabled.", "Browsers may interpret responses as a different content type.",
                   "Send 'X-Content-Type-Options: nosniff'.", evidence=[f"X-Content-Type-Options: {clip(xcto) if xcto else '(absent)'}"],
                   category="Browser Security", cwe=["CWE-693"], fp=PROXY_FP))
    record("x-content-type-options", xcto, [] if xcto and xcto.strip().lower() == "nosniff" else ["missing or invalid"])

    # --- Referrer-Policy
    rp = h.get("referrer-policy")
    if html:
        issues_r: List[str] = []
        if rp is None:
            issues_r.append("missing")
            res.add(mk(NAME, "Missing Referrer-Policy header", "INFO", "CONFIRMED", comp,
                       "No Referrer-Policy is set; browsers apply their default (strict-origin-when-cross-origin in modern browsers).",
                       "Minimal: URLs may leak to third parties on older browsers.",
                       "Send 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.", category="Browser Security"))
        elif rp.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade", "origin-when-cross-origin"):
            issues_r.append("weak policy")
            res.add(mk(NAME, "Referrer-Policy leaks full URLs", "LOW", "CONFIRMED", comp,
                       f"The policy '{clip(rp)}' may send full URLs cross-origin.",
                       "Tokens or sensitive paths in URLs may leak to third parties.",
                       "Use 'strict-origin-when-cross-origin' or 'no-referrer'.", evidence=[f"Referrer-Policy: {clip(rp)}"],
                       category="Browser Security", cwe=["CWE-200"]))
        record("referrer-policy", rp, issues_r)

    # --- Permissions-Policy, COOP, CORP, COEP (informational hardening)
    pp = h.get("permissions-policy")
    record("permissions-policy", pp, [] if pp else ["missing"])
    if html and pp is None:
        res.add(mk(NAME, "Missing Permissions-Policy header", "INFO", "CONFIRMED", comp,
                   "Powerful browser features are not explicitly restricted.", "Embedded content may request features such as camera or geolocation.",
                   "Add a Permissions-Policy disabling unused features.", category="Browser Security",
                   fp="Optional hardening header; not required for every site."))
    coop = h.get("cross-origin-opener-policy")
    record("cross-origin-opener-policy", coop, [] if coop else ["missing"])
    if html and coop is None:
        res.add(mk(NAME, "Missing Cross-Origin-Opener-Policy header", "INFO", "CONFIRMED", comp,
                   "The page shares a browsing context group with cross-origin popups.", "Increases exposure to cross-window attacks (XS-Leaks).",
                   "Consider 'Cross-Origin-Opener-Policy: same-origin' where compatible.", category="Browser Security",
                   fp="Can break OAuth/payment popups; deploy with testing."))
    corp = h.get("cross-origin-resource-policy")
    record("cross-origin-resource-policy", corp, [] if corp else ["missing"])
    record("cross-origin-embedder-policy", h.get("cross-origin-embedder-policy"), [])

    xxp = h.get("x-xss-protection")
    if xxp and xxp.strip().startswith("1"):
        res.add(mk(NAME, "Deprecated X-XSS-Protection enabled", "INFO", "CONFIRMED", comp,
                   "The legacy XSS auditor header is enabled; it is removed from modern browsers and could introduce side channels in old ones.",
                   "No protection on modern browsers.", "Set 'X-XSS-Protection: 0' or remove it and rely on CSP.",
                   evidence=[f"X-XSS-Protection: {clip(xxp)}"], category="Browser Security"))
    record("x-xss-protection", xxp, [])
    return analysis


async def run(target: NormalizedTarget, ctx: ScanContext) -> ModuleResult:
    res = ModuleResult(NAME)
    started = time.monotonic()
    resp = await get_main_response(ctx, target)
    if not resp.ok:
        res.status = "skipped"
        res.errors.append(resp.error or "no response available")
        return res
    res.data["analysis"] = run_checks(resp, res)
    if not is_html(resp):
        res.notes.append("Response is not HTML; page-level headers (CSP, framing, referrer) were not evaluated.")
    res.duration_ms = int((time.monotonic() - started) * 1000)
    return res
