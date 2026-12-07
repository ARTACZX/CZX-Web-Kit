"""General-purpose helpers (platform detection, paths, time, hashing)."""
from __future__ import annotations

import hashlib
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Union

PathLike = Union[str, "os.PathLike[str]"]


def is_termux() -> bool:
    """Return True when running inside Android Termux."""
    prefix = os.environ.get("PREFIX", "")
    return "com.termux" in prefix or "TERMUX_VERSION" in os.environ


def setup_utf8() -> None:
    """Force UTF-8 output without crashing on odd terminals (Termux, Windows)."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def default_output_dir() -> Path:
    """Pick a sensible report directory for the current platform."""
    home = Path.home()
    if is_termux():
        shared = home / "storage" / "shared"
        if shared.is_dir():
            return shared / "SecRecon"
        return home / "czx_reports"
    return Path.cwd() / "czx_reports"


def ensure_dir(path: PathLike) -> Path:
    """Create a directory (and parents) and verify it is writable."""
    p = Path(path).expanduser()
    try:
        p.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise OSError(f"Cannot create directory '{p}': {exc}") from exc
    if not os.access(p, os.W_OK):
        hint = ""
        if is_termux():
            hint = " (Termux: run 'termux-setup-storage' to grant storage access)"
        raise PermissionError(f"Directory is not writable: '{p}'{hint}")
    return p


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().replace(microsecond=0).isoformat()


_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_filename(name: str, max_len: int = 80) -> str:
    """Convert arbitrary text into a filesystem-safe name."""
    cleaned = _SAFE_RE.sub("_", name).strip("._") or "unnamed"
    return cleaned[:max_len]


def timestamp_slug() -> str:
    return utc_now().strftime("%Y%m%dT%H%M%SZ")


def stable_id(*parts: str, length: int = 10) -> str:
    """Deterministic short ID, so the same issue keeps the same ID across scans."""
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()
    return digest[:length].upper()


def truncate(text: str, limit: int = 300) -> str:
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def human_size(num: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(num) < 1024.0 or unit == "GB":
            return f"{num:.0f} {unit}" if unit == "B" else f"{num:.1f} {unit}"
        num /= 1024.0
    return f"{num:.1f} GB"
