"""Cookie security attribute analysis. Cookie values are never stored or reported."""
from __future__ import annotations

import re
import time
from typing import Any, Dict, List

from core.models import ModuleResult
from modules.base import OWASP_A07, ScanContext, clip, get_main_response, mk
from utils.validators import NormalizedTarget

NAME = "cookies"
_SESSION_RE = re.compile(r"(sess|sid$|^sid|auth|token|jwt|login|jsessionid|phpsessid|connect\.sid|remember|csrf|xsrf)", re.I)


def parse_set_cookie(header: str) -> Dict[str, Any]:
    parts = [p.strip() for p in header.split(";")]
    name, _, value = parts[0].partition("=")
    attrs: Dict[str, Any] = {"name": name.strip(), "value_length": len(value), "secure": False,
                             "httponly": False, "samesite": None, "domain": None, "path": None,
                             "max_age": None, "expires": None}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        k = k.strip().lower()
        v = v.strip()
        if k == "secure":
            attrs["secure"] = True
        elif k == "httponly":
            attrs["httponly"] = True
        elif k == "samesite":
            attrs["samesite"] = v.lower()
        elif k in ("domain", "path", "expires"):
            attrs[k] = v
        elif k == "max-age":
            attrs["max_age"] = v
    attrs["session_like"] = bool(_SESSION_RE.search(attrs["name"]))
    return attrs


def analyze_cookies(headers: List[str], https: bool, comp: str, res: ModuleResult) -> List[Dict[str, Any]]:
    cookies = [parse_set_cookie(h) for h in headers]
    for c in cookies:
        name, sess = clip(c["name"], 60), c["session_like"]
        c["issues"] = []
        ev = [f"Cookie: {name} (value hidden; attributes: secure={c['secure']}, httponly={c['httponly']}, samesite={c['samesite']})"]
        if https and not c["secure"]:
            c["issues"].append("missing Secure")
            res.add(mk(NAME, f"Cookie '{name}' lacks the Secure attribute", "MEDIUM" if sess else "LOW", "CONFIRMED", comp,
                       "The cookie can be sent over plain HTTP.", "It may be intercepted on insecure networks or after a downgrade.",
                       "Add the Secure attribute.", evidence=ev, category="Session Management", cwe=["CWE-614"],
                       owasp=[OWASP_A07], fp="Non-sensitive preference cookies are lower risk."))
        if not c["httponly"]:
            c["issues"].append("missing HttpOnly")
            res.add(mk(NAME, f"Cookie '{name}' lacks the HttpOnly attribute", "LOW" if sess else "INFO", "CONFIRMED", comp,
                       "Client-side scripts can read the cookie.", "An XSS flaw could steal the cookie value.",
                       "Add HttpOnly unless JavaScript genuinely needs this cookie.", evidence=ev,
                       category="Session Management", cwe=["CWE-1004"], owasp=[OWASP_A07],
                       fp="CSRF-token and analytics cookies are often intentionally script-readable."))
        ss = c["samesite"]
        if ss is None:
            c["issues"].append("missing SameSite")
            if sess:
                res.add(mk(NAME, f"Cookie '{name}' has no SameSite attribute", "LOW", "CONFIRMED", comp,
                           "Browsers default to Lax, but the intent is not explicit.", "Older browsers may send the cookie cross-site (CSRF).",
                           "Set SameSite=Lax or Strict explicitly.", evidence=ev, category="Session Management",
                           cwe=["CWE-1275"], owasp=[OWASP_A07]))
        elif ss == "none" and not c["secure"]:
            c["issues"].append("SameSite=None without Secure")
            res.add(mk(NAME, f"Cookie '{name}' uses SameSite=None without Secure", "LOW", "CONFIRMED", comp,
                       "Modern browsers reject SameSite=None cookies that are not Secure.", "The cookie may be silently dropped.",
                       "Add Secure or choose Lax/Strict.", evidence=ev, category="Session Management", cwe=["CWE-1275"]))
        lname = c["name"].lower()
        if lname.startswith("__host-") and not (c["secure"] and c["path"] == "/" and not c["domain"]):
            c["issues"].append("__Host- prefix rules violated")
            res.add(mk(NAME, f"Cookie '{name}' violates __Host- prefix rules", "LOW", "CONFIRMED", comp,
                       "__Host- cookies require Secure, Path=/, and no Domain attribute.", "Browsers will reject the cookie.",
                       "Fix the attributes or remove the prefix.", evidence=ev, category="Session Management"))
        if lname.startswith("__secure-") and not c["secure"]:
            c["issues"].append("__Secure- prefix rules violated")
            res.add(mk(NAME, f"Cookie '{name}' violates __Secure- prefix rules", "LOW", "CONFIRMED", comp,
                       "__Secure- cookies require the Secure attribute.", "Browsers will reject the cookie.",
                       "Add Secure.", evidence=ev, category="Session Management"))
    return cookies


async def run(target: NormalizedTarget, ctx: ScanContext) -> ModuleResult:
    res = ModuleResult(NAME)
    started = time.monotonic()
    resp = await get_main_response(ctx, target)
    if not resp.ok:
        res.status = "skipped"
        res.errors.append(resp.error or "no response available")
        return res
    https = resp.final_url.lower().startswith("https://")
    cookies = analyze_cookies(resp.get_all("set-cookie"), https, resp.final_url, res)
    res.data = {"count": len(cookies), "cookies": cookies}
    if not cookies:
        res.notes.append("No Set-Cookie headers were observed on the landing response.")
    res.notes.append("Only cookies set on the first response are visible without authentication or interaction.")
    res.duration_ms = int((time.monotonic() - started) * 1000)
    return res
