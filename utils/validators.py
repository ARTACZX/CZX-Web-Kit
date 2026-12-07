"""Target validation and normalisation (URLs, hostnames, IDNA, IPs)."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

try:  # optional, better IDNA (UTS46) handling
    import idna as _idna
except ImportError:  # pragma: no cover
    _idna = None

MAX_URL_LEN = 2048
MAX_HOST_LEN = 253
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


class TargetError(ValueError):
    """Raised when a target string is malformed or unsupported."""


@dataclass(frozen=True)
class NormalizedTarget:
    original: str
    host: str                 # ASCII (punycode) lowercase host or IP literal
    scheme: Optional[str]     # None when the user supplied a bare domain
    port: Optional[int]
    path: str
    is_ip: bool
    unicode_host: str = ""

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}" if self.port else host

    @property
    def base_url(self) -> str:
        return f"{self.scheme or 'https'}://{self.netloc}"

    @property
    def url(self) -> str:
        return self.base_url + (self.path or "/")

    def to_dict(self) -> dict:
        return {
            "original": self.original,
            "host": self.host,
            "unicode_host": self.unicode_host or self.host,
            "scheme": self.scheme,
            "port": self.port,
            "path": self.path,
            "is_ip": self.is_ip,
            "url": self.url,
        }


def to_ascii_host(host: str) -> str:
    """Convert an internationalised hostname to lowercase ASCII (punycode)."""
    host = host.strip().rstrip(".").lower()
    if not host:
        raise TargetError("Empty hostname")
    try:
        if _idna is not None:
            ascii_host = _idna.encode(host, uts46=True).decode("ascii")
        else:
            ascii_host = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError) as exc:  # idna.IDNAError subclasses UnicodeError
        raise TargetError(f"Invalid internationalised hostname: {exc}") from exc
    return ascii_host.lower()


def to_unicode_host(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return host


def _validate_domain(host: str) -> str:
    ascii_host = to_ascii_host(host)
    if len(ascii_host) > MAX_HOST_LEN:
        raise TargetError("Hostname is too long")
    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise TargetError(
            f"'{host}' is not a fully qualified domain name (expected e.g. example.com)"
        )
    for label in labels:
        if not _LABEL_RE.match(label):
            raise TargetError(f"Invalid hostname label: '{label}'")
    if labels[-1].isdigit():
        raise TargetError("Top-level domain cannot be numeric")
    return ascii_host


def normalize_target(raw: str) -> NormalizedTarget:
    """Validate and normalise a domain, IP, or http(s) URL."""
    if not isinstance(raw, str):
        raise TargetError("Target must be a string")
    text = raw.strip()
    if not text:
        raise TargetError("Target is empty")
    if len(text) > MAX_URL_LEN:
        raise TargetError("Target is too long")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in text):
        raise TargetError("Target contains whitespace or control characters")

    # Bare IP literal (v4 or v6)
    try:
        ip = ipaddress.ip_address(text.strip("[]"))
        return NormalizedTarget(raw, str(ip), None, None, "/", True)
    except ValueError:
        pass

    has_scheme = "://" in text
    try:
        parts = urlsplit(text if has_scheme else "//" + text)
        port = parts.port
        hostname = parts.hostname
    except ValueError as exc:
        raise TargetError(f"Malformed target: {exc}") from exc

    scheme = parts.scheme.lower() if has_scheme else None
    if scheme not in (None, "http", "https"):
        raise TargetError(f"Unsupported scheme '{scheme}' (only http/https allowed)")
    if "@" in parts.netloc or parts.username or parts.password:
        raise TargetError("Credentials in the target URL are not allowed")
    if not hostname:
        raise TargetError("Target has no hostname")
    if port is not None and not (1 <= port <= 65535):
        raise TargetError("Port out of range")
    if port is not None and scheme and _DEFAULT_PORTS.get(scheme) == port:
        port = None

    path = parts.path or "/"
    if not path.startswith("/"):
        raise TargetError("Malformed path")

    try:
        ip = ipaddress.ip_address(hostname)
        return NormalizedTarget(raw, str(ip), scheme, port, path, True)
    except ValueError:
        pass

    host = _validate_domain(hostname)
    return NormalizedTarget(raw, host, scheme, port, path, False, to_unicode_host(host))


def load_targets_file(path: str) -> Tuple[List[NormalizedTarget], List[Tuple[int, str, str]]]:
    """Read a targets file. Returns (valid_targets, [(line_no, raw, error)])."""
    valid: List[NormalizedTarget] = []
    errors: List[Tuple[int, str, str]] = []
    seen = set()
    file_path = Path(path).expanduser()
    try:
        content = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise TargetError(f"Cannot read targets file '{path}': {exc}") from exc
    for lineno, line in enumerate(content.splitlines(), start=1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            target = normalize_target(entry)
        except TargetError as exc:
            errors.append((lineno, entry, str(exc)))
            continue
        if target.url in seen:
            continue
        seen.add(target.url)
        valid.append(target)
    return valid, errors
