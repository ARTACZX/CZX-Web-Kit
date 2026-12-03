#!/usr/bin/env python3
"""CZX Web Kit - authorized, low-impact web security assessment."""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from core import __version__
from core.config import Config, ConfigError
from core.http_client import HttpClient
from core.logger import setup_logging
from core.models import ScanResult
from core.scope import ScopeEngine
from modules import cookies, cors, dns, headers, http, tls
from modules.base import ScanContext
from utils.formatting import Console
from utils.helpers import ensure_dir, safe_filename, setup_utf8
from utils.validators import TargetError, normalize_target

MODULES = {m.NAME: m for m in (dns, tls, http, headers, cookies, cors)}


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="czx-web-kit",
        description="CZX Web Kit — low-impact web security reconnaissance for authorized targets.",
        epilog="Example: python secrecon.py https://example.com --yes --format json",
    )
    p.add_argument("target", help="Domain, IP address, or http(s) URL you own or are authorized to assess")
    p.add_argument("--yes", action="store_true", help="Confirm you are authorized to assess this target")
    p.add_argument("--modules", default="dns,tls,http,headers,cookies,cors",
                   help="Comma-separated modules: dns,tls,http,headers,cookies,cors")
    p.add_argument("--format", choices=("json", "csv", "both"), default="json", help="Report format")
    p.add_argument("--output", default="", help="Report output directory (default: ./czx_reports)")
    p.add_argument("--timeout", type=float, default=10.0, help="Network timeout in seconds (1–120)")
    p.add_argument("--rate", type=float, default=1.0, help="Maximum request rate (0.05–20 requests/second)")
    p.add_argument("--concurrency", type=int, default=2, help="Maximum concurrent requests (1–10)")
    p.add_argument("--allowlist", action="append", default=[], metavar="HOST",
                   help="Explicitly allow an additional host (repeatable; use only authorized hosts)")
    p.add_argument("--denylist", action="append", default=[], metavar="HOST", help="Deny a host or network (repeatable)")
    p.add_argument("--verbose", action="store_true", help="Verbose diagnostic logging")
    p.add_argument("--version", action="version", version=f"CZX Web Kit {__version__}")
    return p


def save_reports(result: ScanResult, out_dir: Path, formats: set[str]) -> list[Path]:
    ensure_dir(out_dir)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    stem = f"czx_{safe_filename(result.target.get('host', 'target'))}_{stamp}"
    written: list[Path] = []
    payload = result.to_dict()
    if "json" in formats:
        path = out_dir / f"{stem}.json"
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        written.append(path)
    if "csv" in formats:
        path = out_dir / f"{stem}.csv"
        fields = ["id", "title", "severity", "confidence", "kind", "category", "module",
                  "affected_component", "explanation", "impact", "remediation", "evidence"]
        with path.open("w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for finding in payload["findings"]:
                row = {k: finding.get(k, "") for k in fields}
                row["evidence"] = " | ".join(finding.get("evidence", []))
                writer.writerow(row)
        written.append(path)
    return written


async def scan(target, selected: list[str], config: Config, console: Console) -> ScanResult:
    scope = ScopeEngine(targets=[target.host], allowlist=config.allowlist,
                        denylist=config.denylist, allow_private=False,
                        include_subdomains=config.include_subdomains)
    decision = scope.check(target.host)
    if not decision.allowed:
        raise ValueError(f"Target rejected by scope policy: {decision.reason}")

    result = ScanResult(target=target.to_dict(), tool_version=__version__, scope=scope.describe(),
                        config_summary={"timeout": config.timeout, "rate_limit": config.rate_limit,
                                        "concurrency": config.concurrency, "modules": selected,
                                        "verify_tls": config.verify_tls})
    async with HttpClient(config, scope) as client:
        context = ScanContext(config=config, scope=scope, http=client, console=console)
        for name in selected:
            module = MODULES[name]
            console.section(f"{name.upper()} assessment")
            try:
                if name == "tls" and target.scheme == "http":
                    from core.models import ModuleResult
                    module_result = ModuleResult(name, status="skipped")
                    module_result.notes.append("TLS assessment skipped because the supplied URL explicitly uses HTTP.")
                else:
                    module_result = await module.run(target, context)
                result.modules[name] = module_result
                console.info(f"Status: {module_result.status} | Findings: {len(module_result.findings)}")
                for error in module_result.errors:
                    console.warning(error)
            except Exception as exc:  # keep other modules running if one fails
                from core.models import ModuleResult
                failed = ModuleResult(name, status="error")
                failed.errors.append(f"{type(exc).__name__}: {exc}")
                result.modules[name] = failed
                console.error(f"Module failed: {type(exc).__name__}: {exc}")
        result.request_count = client.request_count
    result.finished_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    result.summary = {"modules_run": len(result.modules), "modules_with_errors": sum(
        1 for m in result.modules.values() if m.status == "error")}
    return result


def main() -> int:
    setup_utf8()
    args = parser().parse_args()
    setup_logging(verbose=args.verbose)
    console = Console(verbose=args.verbose)
    if not args.yes:
        console.error("Authorization confirmation required. Use --yes only when you own the target or have explicit permission.")
        return 2
    try:
        target = normalize_target(args.target)
        selected = [x.strip().lower() for x in args.modules.split(",") if x.strip()]
        if not selected or len(selected) != len(set(selected)):
            raise ValueError("Select one or more unique modules.")
        unknown = sorted(set(selected) - set(MODULES))
        if unknown:
            raise ValueError(f"Unknown module(s): {', '.join(unknown)}. Available: {', '.join(MODULES)}")
        out = Path(args.output).expanduser() if args.output else Path.cwd() / "czx_reports"
        config = Config.load(overrides={"timeout": args.timeout, "rate_limit": args.rate,
                                        "concurrency": args.concurrency, "allowlist": args.allowlist,
                                        "denylist": args.denylist, "modules": selected,
                                        "output_dir": str(out), "user_agent": f"CZX-Web-Kit/{__version__} (+authorized-assessment)"})
        console.banner(__version__)
        console.info(f"Target: {target.url}")
        console.info(f"Modules: {', '.join(selected)}")
        result = asyncio.run(scan(target, selected, config, console))
        formats = {"json", "csv"} if args.format == "both" else {args.format}
        paths = save_reports(result, out, formats)
        console.success(f"Assessment completed. Requests: {result.request_count}; findings: {len(result.findings)}")
        for path in paths:
            console.success(f"Report: {path}")
        return 0
    except (TargetError, ConfigError, ValueError, OSError) as exc:
        console.error(str(exc))
        return 2
    except KeyboardInterrupt:
        console.warning("Interrupted by user.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
