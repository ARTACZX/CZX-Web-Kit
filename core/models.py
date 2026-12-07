"""Data models shared by all modules, the risk engine, and the reports."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from utils.helpers import stable_id, utc_now_iso


class Severity(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}[self.value]

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls(str(value).upper())
        except ValueError as exc:
            raise ValueError(f"Unknown severity: {value!r}") from exc


class Confidence(str, enum.Enum):
    CONFIRMED = "CONFIRMED"   # directly observed, deterministic
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def weight(self) -> float:
        return {"CONFIRMED": 1.0, "HIGH": 0.85, "MEDIUM": 0.6, "LOW": 0.35}[self.value]

    @classmethod
    def parse(cls, value: str) -> "Confidence":
        try:
            return cls(str(value).upper())
        except ValueError as exc:
            raise ValueError(f"Unknown confidence: {value!r}") from exc


class FindingKind(str, enum.Enum):
    CONFIRMED = "confirmed"          # observation verified from a direct response
    POTENTIAL = "potential"          # possible risk, needs manual validation
    INFORMATIONAL = "informational"


def make_finding_id(module: str, title: str, component: str) -> str:
    return "SR-" + stable_id(module, title, component)


@dataclass
class Finding:
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    module: str
    affected_component: str
    explanation: str
    impact: str
    remediation: str
    evidence: List[str] = field(default_factory=list)
    kind: FindingKind = FindingKind.CONFIRMED
    cwe: List[str] = field(default_factory=list)
    cve: List[str] = field(default_factory=list)
    owasp: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    false_positive_notes: str = ""
    score: float = 0.0
    detected_at: str = field(default_factory=utc_now_iso)
    id: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.severity, Severity):
            self.severity = Severity.parse(self.severity)
        if not isinstance(self.confidence, Confidence):
            self.confidence = Confidence.parse(self.confidence)
        if not isinstance(self.kind, FindingKind):
            self.kind = FindingKind(self.kind)
        if not self.id:
            self.id = make_finding_id(self.module, self.title, self.affected_component)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "title": self.title, "category": self.category,
            "severity": self.severity.value, "confidence": self.confidence.value,
            "kind": self.kind.value, "module": self.module,
            "affected_component": self.affected_component, "evidence": list(self.evidence),
            "explanation": self.explanation, "impact": self.impact,
            "remediation": self.remediation, "cwe": list(self.cwe), "cve": list(self.cve),
            "owasp": list(self.owasp), "references": list(self.references),
            "false_positive_notes": self.false_positive_notes,
            "score": self.score, "detected_at": self.detected_at,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Finding":
        return cls(
            title=d["title"], category=d.get("category", ""),
            severity=Severity.parse(d["severity"]),
            confidence=Confidence.parse(d.get("confidence", "MEDIUM")),
            module=d.get("module", ""), affected_component=d.get("affected_component", ""),
            explanation=d.get("explanation", ""), impact=d.get("impact", ""),
            remediation=d.get("remediation", ""), evidence=list(d.get("evidence", [])),
            kind=FindingKind(d.get("kind", "confirmed")), cwe=list(d.get("cwe", [])),
            cve=list(d.get("cve", [])), owasp=list(d.get("owasp", [])),
            references=list(d.get("references", [])),
            false_positive_notes=d.get("false_positive_notes", ""),
            score=float(d.get("score", 0.0)),
            detected_at=d.get("detected_at", utc_now_iso()), id=d.get("id", ""),
        )


@dataclass
class ModuleResult:
    name: str
    status: str = "ok"                      # ok | partial | skipped | error
    data: Dict[str, Any] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    duration_ms: int = 0

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name, "status": self.status, "data": self.data,
            "findings": [f.to_dict() for f in self.findings],
            "errors": list(self.errors), "notes": list(self.notes),
            "duration_ms": self.duration_ms,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ModuleResult":
        return cls(
            name=d["name"], status=d.get("status", "ok"), data=d.get("data", {}),
            findings=[Finding.from_dict(f) for f in d.get("findings", [])],
            errors=list(d.get("errors", [])), notes=list(d.get("notes", [])),
            duration_ms=int(d.get("duration_ms", 0)),
        )


DEFAULT_LIMITATIONS = [
    "Passive and low-impact checks only; results reflect a single point-in-time observation.",
    "Absence of a finding does not prove absence of a vulnerability.",
    "CDNs, WAFs, and reverse proxies may alter what is observable from outside.",
    "Version-based CVE matches are potential indicators and require manual validation.",
]


@dataclass
class ScanResult:
    target: Dict[str, Any]
    tool_version: str
    scan_id: str = ""
    started_at: str = field(default_factory=utc_now_iso)
    finished_at: str = ""
    scope: Dict[str, Any] = field(default_factory=dict)
    config_summary: Dict[str, Any] = field(default_factory=dict)
    modules: Dict[str, ModuleResult] = field(default_factory=dict)
    limitations: List[str] = field(default_factory=lambda: list(DEFAULT_LIMITATIONS))
    summary: Dict[str, Any] = field(default_factory=dict)
    risk: Dict[str, Any] = field(default_factory=dict)
    request_count: int = 0

    def __post_init__(self) -> None:
        if not self.scan_id:
            self.scan_id = stable_id(self.target.get("host", ""), self.started_at, length=12)

    @property
    def findings(self) -> List[Finding]:
        """All findings with unique IDs (suffix added if two modules collide)."""
        seen: Dict[str, int] = {}
        out: List[Finding] = []
        for module in self.modules.values():
            for f in module.findings:
                count = seen.get(f.id, 0)
                seen[f.id] = count + 1
                if count:
                    f.id = f"{f.id}-{count + 1}"
                out.append(f)
        return out

    def finding_counts(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        findings = sorted(self.findings, key=lambda f: (-f.severity.rank, -f.score, f.id))
        return {
            "tool": "CZX Web Kit", "tool_version": self.tool_version,
            "scan_id": self.scan_id, "target": self.target,
            "started_at": self.started_at, "finished_at": self.finished_at,
            "scope": self.scope, "config": self.config_summary,
            "summary": {**self.summary, "finding_counts": self.finding_counts()},
            "risk": self.risk, "request_count": self.request_count,
            "modules": {k: v.to_dict() for k, v in self.modules.items()},
            "findings": [f.to_dict() for f in findings],
            "limitations": list(self.limitations),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ScanResult":
        result = cls(
            target=d.get("target", {}), tool_version=d.get("tool_version", ""),
            scan_id=d.get("scan_id", ""), started_at=d.get("started_at", ""),
            finished_at=d.get("finished_at", ""), scope=d.get("scope", {}),
            config_summary=d.get("config", {}), summary=d.get("summary", {}),
            risk=d.get("risk", {}), limitations=list(d.get("limitations", [])),
            request_count=int(d.get("request_count", 0)),
        )
        for name, md in d.get("modules", {}).items():
            result.modules[name] = ModuleResult.from_dict(md)
        return result
