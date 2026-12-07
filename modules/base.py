"""Shared plumbing for assessment modules."""
from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.config import Config
from core.http_client import FetchResult, HttpClient
from core.models import Finding
from core.scope import ScopeEngine
from utils.formatting import Console
from utils.validators import NormalizedTarget

OWASP_A01 = "A01:2021-Broken Access Control"
OWASP_A02 = "A02:2021-Cryptographic Failures"
OWASP_A05 = "A05:2021-Security Misconfiguration"
OWASP_A06 = "A06:2021-Vulnerable and Outdated Components"
OWASP_A07 = "A07:2021-Identification and Authentication Failures"


@dataclass
class ScanContext:
    config: Config
    scope: ScopeEngine
    http: Optional[HttpClient]
    console: Console
    shared: Dict[str, Any] = field(default_factory=dict)


def mk(module: str, title: str, severity: str, confidence: str, component: str,
       explanation: str, impact: str, remediation: str, *, category: str = "Security Misconfiguration",
       evidence: Optional[List[str]] = None, kind: str = "confirmed",
       cwe: Optional[List[str]] = None, owasp: Optional[List[str]] = None,
       refs: Optional[List[str]] = None, fp: str = "") -> Finding:
    return Finding(
        title=title, category=category, severity=severity, confidence=confidence,  # type: ignore[arg-type]
        module=module, affected_component=component, explanation=explanation, impact=impact,
        remediation=remediation, evidence=evidence or [], kind=kind,  # type: ignore[arg-type]
        cwe=cwe or [], owasp=owasp if owasp is not None else [OWASP_A05],
        references=refs or [], false_positive_notes=fp,
    )


async def get_main_response(ctx: ScanContext, target: NormalizedTarget) -> FetchResult:
    """Fetch the target once and share the response between modules."""
    lock = ctx.shared.setdefault("_main_lock", asyncio.Lock())
    async with lock:
        if "main_response" not in ctx.shared:
            if ctx.http is None:
                raise RuntimeError("HTTP client is not available")
            ctx.shared["main_response"] = await ctx.http.get(target.url)
        return ctx.shared["main_response"]


def is_html(resp: FetchResult) -> bool:
    ctype = resp.headers.get("content-type", "").lower()
    if ctype:
        return "text/html" in ctype or "application/xhtml" in ctype
    return resp.body.lstrip()[:1] == b"<"


def clip(text: str, limit: int = 200) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(text))
    return text if len(text) <= limit else text[: limit - 3] + "..."
