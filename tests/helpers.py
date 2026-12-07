"""Shared test helpers (no network access required)."""
from __future__ import annotations

from core.config import Config
from core.http_client import FetchResult
from core.scope import ScopeEngine
from modules.base import ScanContext
from utils.formatting import Console


def make_ctx(targets=("example.com",), http=None, shared=None, **cfg) -> ScanContext:
    config = Config(**cfg).validate()
    return ScanContext(config=config, scope=ScopeEngine(targets), http=http,
                       console=Console(quiet=True, color=False), shared=shared or {})


def make_resp(url="https://example.com/", status=200, headers=None, body=b"<html></html>", **kw) -> FetchResult:
    hdrs = [("content-type", "text/html; charset=utf-8")] if headers is None else list(headers)
    return FetchResult(requested_url=url, final_url=kw.pop("final_url", url), status=status,
                       raw_headers=hdrs, body=body, **kw)


def titles(findings):
    return [f.title for f in findings]
