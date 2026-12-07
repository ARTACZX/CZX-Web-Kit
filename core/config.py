"""Configuration system: defaults < default.json < user file < CLI overrides."""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Dict, List, Optional

from utils.helpers import default_output_dir

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BUNDLED_CONFIG = PROJECT_ROOT / "configs" / "default.json"
USER_CONFIG = Path.home() / ".czx-web-kit" / "config.json"

ALL_MODULES = [
    "dns", "tls", "http", "headers", "cookies", "cors",
    "technology", "public_resources", "wordpress", "cve",
]
VALID_FORMATS = ("html", "json", "csv")

# Hard safety caps: prevent accidental request floods.
MAX_CONCURRENCY = 10
MAX_RATE_LIMIT = 20.0
MIN_TIMEOUT, MAX_TIMEOUT = 1.0, 120.0


class ConfigError(ValueError):
    """Raised for invalid configuration values."""


@dataclass
class Config:
    timeout: float = 10.0
    rate_limit: float = 2.0            # requests per second (global)
    concurrency: int = 3
    max_response_bytes: int = 2_000_000
    max_redirects: int = 5
    retries: int = 2
    backoff_base: float = 0.5
    user_agent: str = "CZX-Web-Kit/1.0 (+authorized-security-assessment)"
    verify_tls: bool = True
    output_dir: str = ""
    formats: List[str] = field(default_factory=lambda: list(VALID_FORMATS))
    modules: List[str] = field(default_factory=lambda: list(ALL_MODULES))
    allowlist: List[str] = field(default_factory=list)
    denylist: List[str] = field(default_factory=list)
    allow_private_targets: bool = False
    include_subdomains: bool = True
    dkim_selectors: List[str] = field(default_factory=list)
    log_file: str = ""
    history_dir: str = ""
    require_confirmation: bool = True
    nvd_enabled: bool = False
    osv_enabled: bool = False
    nvd_api_key: str = ""              # optional; also read from NVD_API_KEY
    cve_cache_path: str = ""
    cve_cache_ttl_hours: int = 24
    dns_nameservers: List[str] = field(default_factory=list)
    tls_expiry_warn_days: int = 30

    def __post_init__(self) -> None:
        if not self.output_dir:
            self.output_dir = str(default_output_dir())
        if not self.history_dir:
            self.history_dir = str(Path(self.output_dir) / "history")
        if not self.cve_cache_path:
            self.cve_cache_path = str(Path.home() / ".czx-web-kit" / "cve_cache.json")
        if not self.nvd_api_key:
            self.nvd_api_key = os.environ.get("NVD_API_KEY", "")

    def validate(self) -> "Config":
        if not (MIN_TIMEOUT <= float(self.timeout) <= MAX_TIMEOUT):
            raise ConfigError(f"timeout must be between {MIN_TIMEOUT} and {MAX_TIMEOUT} seconds")
        if not (0.05 <= float(self.rate_limit) <= MAX_RATE_LIMIT):
            raise ConfigError(f"rate_limit must be between 0.05 and {MAX_RATE_LIMIT} requests/second")
        if not (1 <= int(self.concurrency) <= MAX_CONCURRENCY):
            raise ConfigError(f"concurrency must be between 1 and {MAX_CONCURRENCY}")
        if not (1024 <= int(self.max_response_bytes) <= 50_000_000):
            raise ConfigError("max_response_bytes must be between 1 KB and 50 MB")
        if not (0 <= int(self.max_redirects) <= 15):
            raise ConfigError("max_redirects must be between 0 and 15")
        if not (0 <= int(self.retries) <= 5):
            raise ConfigError("retries must be between 0 and 5")
        if float(self.backoff_base) < 0:
            raise ConfigError("backoff_base must be >= 0")
        bad_fmt = [f for f in self.formats if f not in VALID_FORMATS]
        if bad_fmt:
            raise ConfigError(f"Unknown format(s): {', '.join(bad_fmt)} (valid: {', '.join(VALID_FORMATS)})")
        bad_mod = [m for m in self.modules if m not in ALL_MODULES]
        if bad_mod:
            raise ConfigError(f"Unknown module(s): {', '.join(bad_mod)} (valid: {', '.join(ALL_MODULES)})")
        if not self.modules:
            raise ConfigError("At least one module must be enabled")
        return self

    def to_dict(self, redact: bool = True) -> Dict[str, Any]:
        d = asdict(self)
        if redact and d.get("nvd_api_key"):
            d["nvd_api_key"] = "***"
        return d

    @classmethod
    def load(cls, path: Optional[str] = None,
             overrides: Optional[Dict[str, Any]] = None) -> "Config":
        """Merge bundled defaults, user config, explicit file, then overrides."""
        merged: Dict[str, Any] = {}
        sources = [BUNDLED_CONFIG, USER_CONFIG]
        if path:
            explicit = Path(path).expanduser()
            if not explicit.is_file():
                raise ConfigError(f"Config file not found: {explicit}")
            sources.append(explicit)
        for src in sources:
            if src.is_file():
                merged.update(_read_json(src))
        for key, value in (overrides or {}).items():
            if value is not None:
                merged[key] = value
        valid = {f.name for f in fields(cls)}
        unknown = sorted(set(merged) - valid)
        if unknown:
            raise ConfigError(f"Unknown configuration key(s): {', '.join(unknown)}")
        try:
            return cls(**merged).validate()
        except TypeError as exc:
            raise ConfigError(f"Invalid configuration: {exc}") from exc


def _read_json(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Cannot read config '{path}': {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Config '{path}' must contain a JSON object")
    return {k: v for k, v in data.items() if not k.startswith("_")}
