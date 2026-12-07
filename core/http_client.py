"""Scope-aware, rate-limited async HTTP client (GET/HEAD only)."""
from __future__ import annotations

import asyncio
import random
import socket
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

try:
    import httpx
except ImportError:  # pragma: no cover - handled with a clear message
    httpx = None  # type: ignore[assignment]

from core.config import Config
from core.logger import audit, get_logger
from core.scope import ScopeDecision, ScopeEngine

REDIRECT_CODES = {301, 302, 303, 307, 308}
RETRY_STATUS = {429, 502, 503, 504}
ALLOWED_METHODS = {"GET", "HEAD"}


@dataclass
class RedirectHop:
    url: str
    status: int
    location: str
    in_scope: bool = True


@dataclass
class FetchResult:
    requested_url: str
    final_url: str = ""
    status: Optional[int] = None
    http_version: str = ""
    raw_headers: List[Tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    truncated: bool = False
    elapsed_ms: int = 0
    redirect_chain: List[RedirectHop] = field(default_factory=list)
    error: Optional[str] = None
    error_type: Optional[str] = None     # timeout | connect | tls | scope | redirect | other
    blocked_by_scope: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None

    @property
    def headers(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for k, v in self.raw_headers:
            k = k.lower()
            out[k] = f"{out[k]}, {v}" if k in out else v
        return out

    def get_all(self, name: str) -> List[str]:
        name = name.lower()
        return [v for k, v in self.raw_headers if k.lower() == name]

    @property
    def text(self) -> str:
        charset = "utf-8"
        ctype = self.headers.get("content-type", "")
        if "charset=" in ctype.lower():
            charset = ctype.lower().split("charset=", 1)[1].split(";")[0].strip().strip('"') or "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


class RateLimiter:
    """Global requests-per-second limiter (spacing based, loop-safe)."""

    def __init__(self, rate: float):
        self._interval = 1.0 / rate
        self._lock: Optional[asyncio.Lock] = None
        self._next = 0.0

    async def acquire(self) -> None:
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            now = time.monotonic()
            wait = self._next - now
            if wait > 0:
                await asyncio.sleep(wait)
                now = time.monotonic()
            self._next = max(now, self._next) + self._interval


class HttpClient:
    """Async client enforcing scope on every hop, rate limits, size caps, and retries."""

    def __init__(self, config: Config, scope: ScopeEngine, verify: Optional[bool] = None,
                 transport: Any = None):
        if httpx is None:
            raise RuntimeError("The 'httpx' package is required. Install it with: pip install httpx")
        self.config = config
        self.scope = scope
        self.verify = config.verify_tls if verify is None else verify
        self._transport = transport
        self._client: Any = None
        self._limiter = RateLimiter(config.rate_limit)
        self._sem: Optional[asyncio.Semaphore] = None
        self.log = get_logger("http")
        self.request_count = 0
        self.retry_count = 0

    async def __aenter__(self) -> "HttpClient":
        limits = httpx.Limits(max_connections=self.config.concurrency * 2,
                              max_keepalive_connections=self.config.concurrency)
        kwargs: Dict[str, Any] = dict(
            limits=limits, timeout=httpx.Timeout(self.config.timeout),
            follow_redirects=False, verify=self.verify,
            headers={"User-Agent": self.config.user_agent, "Accept": "*/*"},
        )
        if self._transport is not None:
            kwargs["transport"] = self._transport
        self._client = httpx.AsyncClient(**kwargs)
        self._sem = asyncio.Semaphore(self.config.concurrency)
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def get(self, url: str, **kw: Any) -> FetchResult:
        return await self.request("GET", url, **kw)

    async def head(self, url: str, **kw: Any) -> FetchResult:
        return await self.request("HEAD", url, **kw)

    async def request(self, method: str, url: str, follow_redirects: bool = True,
                      max_bytes: Optional[int] = None,
                      headers: Optional[Dict[str, str]] = None) -> FetchResult:
        method = method.upper()
        if method not in ALLOWED_METHODS:
            raise ValueError(f"HTTP method {method} is not permitted (only GET/HEAD)")
        if self._client is None:
            raise RuntimeError("HttpClient must be used as an async context manager")
        limit = max_bytes or self.config.max_response_bytes
        result = FetchResult(requested_url=url, final_url=url)
        current = url
        visited = {url}

        for _hop in range(self.config.max_redirects + 1):
            decision = self._check_url(current)
            if not decision.allowed:
                result.blocked_by_scope = True
                result.error_type = "scope"
                result.error = f"Blocked by scope: {decision.reason} ({decision.host})"
                audit(self.log, "request_blocked", url=current, reason=decision.reason)
                return result

            address_decision = await self._check_resolved_addresses(current)
            if not address_decision.allowed:
                result.blocked_by_scope = True
                result.error_type = "scope"
                result.error = f"Blocked by resolved-address policy: {address_decision.reason} ({address_decision.host})"
                audit(self.log, "request_blocked", url=current, reason=address_decision.reason)
                return result

            ok = await self._fetch_with_retry(method, current, limit, headers, result)
            if not ok:
                return result
            result.final_url = current

            location = result.headers.get("location")
            if follow_redirects and result.status in REDIRECT_CODES and location:
                nxt = urljoin(current, location)
                scheme = urlsplit(nxt).scheme.lower()
                host = urlsplit(nxt).hostname or ""
                in_scope = scheme in ("http", "https") and self.scope.is_allowed(host)
                result.redirect_chain.append(RedirectHop(current, result.status or 0, nxt, in_scope))
                if not in_scope:
                    result.error_type = "redirect"
                    result.error = f"Redirect to out-of-scope or unsupported location not followed: {nxt}"
                    return result
                if nxt in visited:
                    result.error_type = "redirect"
                    result.error = "Redirect loop detected"
                    return result
                visited.add(nxt)
                current = nxt
                result.body, result.raw_headers, result.status = b"", [], None
                continue
            return result

        result.error_type = "redirect"
        result.error = f"Too many redirects (>{self.config.max_redirects})"
        return result

    def _check_url(self, url: str) -> ScopeDecision:
        parts = urlsplit(url)
        if parts.scheme.lower() not in ("http", "https"):
            return ScopeDecision(False, "unsupported URL scheme", parts.hostname or "")
        return self.scope.check(parts.hostname or "")

    async def _check_resolved_addresses(self, url: str) -> ScopeDecision:
        """Reject hostnames that resolve to private, reserved, or out-of-scope IPs.

        This preflight reduces accidental access to internal services. DNS can
        change between this check and the HTTP library's own connection lookup;
        it is not a substitute for network-level egress controls.
        """
        # Custom transports are commonly used by the unit tests and may not
        # perform real DNS resolution; their scope is controlled by the caller.
        if self._transport is not None:
            return ScopeDecision(True, "custom transport; DNS preflight skipped", url)
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
        try:
            loop = asyncio.get_running_loop()
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            # Let the HTTP transport report ordinary DNS/connectivity failures.
            return ScopeDecision(True, "address preflight unavailable; transport will report resolution failure", host)
        addresses = {entry[4][0] for entry in infos}
        if not addresses:
            return ScopeDecision(False, "hostname resolved to no addresses", host)
        for address in addresses:
            decision = self.scope.check_ip(address)
            if not decision.allowed:
                return ScopeDecision(False, f"{address}: {decision.reason}", host)
        return ScopeDecision(True, "all resolved addresses permitted", host)

    async def _fetch_with_retry(self, method: str, url: str, limit: int,
                                headers: Optional[Dict[str, str]], result: FetchResult) -> bool:
        assert self._sem is not None
        attempts = self.config.retries + 1
        for attempt in range(attempts):
            async with self._sem:
                await self._limiter.acquire()
                started = time.monotonic()
                self.request_count += 1
                try:
                    await self._fetch_once(method, url, limit, headers, result)
                    result.elapsed_ms = int((time.monotonic() - started) * 1000)
                    result.error = result.error_type = None
                    audit(self.log, "http_request", method=method, url=url,
                          status=result.status, ms=result.elapsed_ms, attempt=attempt + 1)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - classified below
                    result.elapsed_ms = int((time.monotonic() - started) * 1000)
                    result.error_type, result.error = self._classify(exc)
                    audit(self.log, "http_error", method=method, url=url,
                          error_type=result.error_type, error=result.error)
                    retryable = result.error_type in ("timeout", "connect")
                    if retryable and attempt < attempts - 1:
                        await self._backoff(attempt)
                        continue
                    return False
            if result.status in RETRY_STATUS and attempt < attempts - 1:
                await self._backoff(attempt, result.headers.get("retry-after"))
                continue
            return True
        return result.error is None

    async def _backoff(self, attempt: int, retry_after: Optional[str] = None) -> None:
        self.retry_count += 1
        delay = self.config.backoff_base * (2 ** attempt) + random.uniform(0, 0.1)
        if retry_after and retry_after.strip().isdigit():
            delay = max(delay, min(float(retry_after), 10.0))
        await asyncio.sleep(min(delay, 10.0))

    async def _fetch_once(self, method: str, url: str, limit: int,
                          headers: Optional[Dict[str, str]], result: FetchResult) -> None:
        async with self._client.stream(method, url, headers=headers) as resp:
            body = bytearray()
            truncated = False
            if method != "HEAD":
                async for chunk in resp.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > limit:
                        del body[limit:]
                        truncated = True
                        break
            result.status = resp.status_code
            result.http_version = resp.http_version
            result.raw_headers = [(k, v) for k, v in resp.headers.multi_items()]
            result.body = bytes(body)
            result.truncated = truncated

    @staticmethod
    def _classify(exc: Exception) -> Tuple[str, str]:
        text = str(exc) or exc.__class__.__name__
        if httpx is not None:
            if isinstance(exc, httpx.TimeoutException):
                return "timeout", f"Timeout: {text}"
            if isinstance(exc, httpx.ConnectError):
                if "CERTIFICATE_VERIFY_FAILED" in text or "certificate" in text.lower():
                    return "tls", f"TLS verification failed: {text}"
                return "connect", f"Connection error: {text}"
            if isinstance(exc, httpx.TransportError):
                return "connect", f"Transport error: {text}"
            if isinstance(exc, httpx.InvalidURL):
                return "other", f"Invalid URL: {text}"
        return "other", f"{exc.__class__.__name__}: {text}"
