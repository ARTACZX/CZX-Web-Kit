"""Terminal formatting: colours, safe text, banner, and a dependency-free progress bar."""
from __future__ import annotations

import os
import re
import sys
from typing import Optional, TextIO

_RESET = "\033[0m"
COLORS = {
    "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
    "blue": "\033[34m", "magenta": "\033[35m", "cyan": "\033[36m",
    "grey": "\033[90m", "bold": "\033[1m", "bred": "\033[1;31m",
}
SEVERITY_COLORS = {
    "CRITICAL": "bred", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "INFO": "grey",
}
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def supports_color(stream: Optional[TextIO] = None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if os.environ.get("TERM") == "dumb":
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def sanitize_for_terminal(text: str) -> str:
    """Strip control/escape characters so remote data cannot inject terminal codes."""
    return _CTRL_RE.sub("?", str(text))


def colorize(text: str, color: str, enabled: bool = True) -> str:
    if not enabled or color not in COLORS:
        return text
    return f"{COLORS[color]}{text}{_RESET}"


def _utf8(stream: TextIO) -> bool:
    return "utf" in (getattr(stream, "encoding", "") or "").lower()


class Console:
    """User-facing output. Respects --quiet / --verbose and NO_COLOR."""

    def __init__(self, quiet: bool = False, verbose: bool = False,
                 color: Optional[bool] = None, stream: Optional[TextIO] = None):
        self.quiet = quiet
        self.verbose = verbose
        self.stream = stream or sys.stdout
        self.color = supports_color(self.stream) if color is None else color
        self._utf8 = _utf8(self.stream)

    def _write(self, text: str) -> None:
        try:
            self.stream.write(text + "\n")
            self.stream.flush()
        except (OSError, ValueError):
            pass

    def _c(self, text: str, color: str) -> str:
        return colorize(text, color, self.color)

    def banner(self, version: str) -> None:
        if self.quiet:
            return
        title = "CZX Web Kit"
        self._write(self._c(f"== {title} v{version} ==", "cyan"))
        self._write(self._c("Authorized security assessment only. Passive by default.", "grey"))

    def info(self, msg: str) -> None:
        if not self.quiet:
            self._write(f"{self._c('[*]', 'blue')} {sanitize_for_terminal(msg)}")

    def success(self, msg: str) -> None:
        if not self.quiet:
            self._write(f"{self._c('[+]', 'green')} {sanitize_for_terminal(msg)}")

    def warning(self, msg: str) -> None:
        self._write(f"{self._c('[!]', 'yellow')} {sanitize_for_terminal(msg)}")

    def error(self, msg: str) -> None:
        self._write(f"{self._c('[x]', 'red')} {sanitize_for_terminal(msg)}")

    def debug(self, msg: str) -> None:
        if self.verbose and not self.quiet:
            self._write(self._c(f"[d] {sanitize_for_terminal(msg)}", "grey"))

    def section(self, title: str) -> None:
        if not self.quiet:
            self._write("\n" + self._c(sanitize_for_terminal(title), "bold"))

    def severity(self, level: str) -> str:
        return self._c(f"{level:<8}", SEVERITY_COLORS.get(level, "grey"))

    def raw(self, msg: str) -> None:
        self._write(sanitize_for_terminal(msg))


class Progress:
    """Minimal progress indicator (works on any terminal, including Termux)."""

    def __init__(self, total: int, console: Console, label: str = "Progress", width: int = 20):
        self.total = max(1, total)
        self.done = 0
        self.console = console
        self.label = label
        self.width = width
        self._tty = bool(getattr(console.stream, "isatty", lambda: False)())

    def advance(self, item: str = "") -> None:
        self.done = min(self.total, self.done + 1)
        if self.console.quiet:
            return
        filled = int(self.width * self.done / self.total)
        fill, empty = ("█", "░") if self.console._utf8 else ("#", "-")
        bar = fill * filled + empty * (self.width - filled)
        line = f"{self.label} [{bar}] {self.done}/{self.total} {sanitize_for_terminal(item)}"
        if self._tty:
            self.console.stream.write("\r" + line.ljust(70))
            if self.done >= self.total:
                self.console.stream.write("\n")
            self.console.stream.flush()
        else:
            self.console._write(line)
