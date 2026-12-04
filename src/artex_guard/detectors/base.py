"""Shared types for every detector.

A detector is a pure function: path in, findings out. No detector ever
executes, imports, unpickles or extracts the artifact it inspects. That
property is load-bearing -- a scanner that loads a pickle is the vulnerability
it claims to find.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _RANK[self]


_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass
class Finding:
    rule: str
    severity: Severity
    path: str
    message: str
    evidence: str = ""
    offset: int | None = None

    def to_dict(self) -> dict:
        out = {
            "rule": self.rule,
            "severity": self.severity.value,
            "path": self.path,
            "message": self.message,
        }
        if self.evidence:
            out["evidence"] = self.evidence
        if self.offset is not None:
            out["offset"] = self.offset
        return out


@dataclass
class ScanReport:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    skipped: list[str] = field(default_factory=list)

    def add(self, items: list[Finding]) -> None:
        self.findings.extend(items)

    @property
    def worst(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    @property
    def blocked(self) -> bool:
        """True when policy says the artifact must not be touched further."""
        return any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in self.findings)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity.value] = out.get(f.severity.value, 0) + 1
        return out
