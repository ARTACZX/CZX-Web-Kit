"""Scope engine: explicit targets, allowlist, denylist, third-party exclusion."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable, List, Optional, Union

from utils.validators import TargetError, to_ascii_host

IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    host: str

    def __bool__(self) -> bool:
        return self.allowed


@dataclass(frozen=True)
class _Rule:
    raw: str
    host: Optional[str] = None        # domain rule
    wildcard: bool = False            # "*.example.com" -> subdomains only
    network: Optional[IPNet] = None   # IP / CIDR rule


def _parse_rule(pattern: str) -> _Rule:
    p = pattern.strip().lower()
    if not p:
        raise TargetError("Empty scope rule")
    try:
        if "/" in p:
            return _Rule(pattern, network=ipaddress.ip_network(p, strict=False))
        return _Rule(pattern, network=ipaddress.ip_network(p))
    except ValueError:
        pass
    wildcard = p.startswith("*.")
    if wildcard:
        p = p[2:]
    return _Rule(pattern, host=to_ascii_host(p), wildcard=wildcard)


def _is_private_ip(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified)


class ScopeEngine:
    """Decides whether a host may be contacted.

    Rules:
      * the denylist always wins;
      * private/loopback/link-local addresses are refused unless allow_private;
      * a host is in scope if it equals (or is a subdomain of) an explicit target
        or an allowlist entry; everything else is treated as third-party.
    """

    def __init__(self, targets: Iterable[str] = (), allowlist: Iterable[str] = (),
                 denylist: Iterable[str] = (), allow_private: bool = False,
                 include_subdomains: bool = True):
        self.allow_private = allow_private
        self.include_subdomains = include_subdomains
        self._targets: List[_Rule] = [_parse_rule(t) for t in targets]
        self._allow: List[_Rule] = [_parse_rule(a) for a in allowlist]
        self._deny: List[_Rule] = [_parse_rule(d) for d in denylist]

    def add_target(self, host: str) -> None:
        self._targets.append(_parse_rule(host))

    def _matches(self, rule: _Rule, host: str, ip: Optional[ipaddress._BaseAddress],
                 subdomains: bool) -> bool:
        if rule.network is not None:
            return ip is not None and ip.version == rule.network.version and ip in rule.network
        if rule.host is None or ip is not None:
            return False
        if rule.wildcard:
            return host.endswith("." + rule.host)
        if host == rule.host:
            return True
        return subdomains and host.endswith("." + rule.host)

    def check(self, host: str) -> ScopeDecision:
        raw = (host or "").strip().strip("[]")
        if not raw:
            return ScopeDecision(False, "empty host", raw)
        ip: Optional[ipaddress._BaseAddress] = None
        try:
            ip = ipaddress.ip_address(raw)
            norm = str(ip)
        except ValueError:
            try:
                norm = to_ascii_host(raw)
            except TargetError as exc:
                return ScopeDecision(False, f"invalid host: {exc}", raw)

        for rule in self._deny:
            if self._matches(rule, norm, ip, True):
                return ScopeDecision(False, f"denylisted by rule '{rule.raw}'", norm)

        if not self.allow_private:
            if ip is not None and _is_private_ip(ip):
                return ScopeDecision(False, "private/loopback/reserved address not permitted", norm)
            if ip is None and (norm == "localhost" or norm.endswith(".localhost")):
                return ScopeDecision(False, "localhost not permitted", norm)

        for rule in self._targets:
            if self._matches(rule, norm, ip, self.include_subdomains):
                return ScopeDecision(True, f"in scope (target '{rule.raw}')", norm)
        for rule in self._allow:
            if self._matches(rule, norm, ip, True):
                return ScopeDecision(True, f"in scope (allowlist '{rule.raw}')", norm)
        return ScopeDecision(False, "third-party host excluded from assessment", norm)

    def is_allowed(self, host: str) -> bool:
        return self.check(host).allowed

    def check_ip(self, ip_text: str) -> ScopeDecision:
        """Check a resolved IP (guards against targets resolving to internal ranges)."""
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError:
            return ScopeDecision(False, "invalid IP address", ip_text)
        for rule in self._deny:
            if self._matches(rule, str(ip), ip, True):
                return ScopeDecision(False, f"denylisted by rule '{rule.raw}'", str(ip))
        if not self.allow_private and _is_private_ip(ip):
            return ScopeDecision(False, "resolves to private/reserved address", str(ip))
        return ScopeDecision(True, "address permitted", str(ip))

    def describe(self) -> dict:
        return {
            "targets": [r.raw for r in self._targets],
            "allowlist": [r.raw for r in self._allow],
            "denylist": [r.raw for r in self._deny],
            "allow_private": self.allow_private,
            "include_subdomains": self.include_subdomains,
            "third_party_excluded": True,
        }
