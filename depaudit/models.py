from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

SEVERITY_ORDER = ["none", "low", "medium", "high", "critical"]


def sev_rank(sev: str) -> int:
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else 0


@dataclass(frozen=True)
class Dependency:
    name: str
    version: Optional[str]          # None when the file does not pin an exact version
    ecosystem: str                  # "PyPI" or "npm"
    source: str                     # file it came from
    spec: str = ""                  # original specifier, e.g. ">=2.0,<3"
    dev: bool = False

    @property
    def pinned(self) -> bool:
        return self.version is not None

    @property
    def key(self) -> tuple[str, str, Optional[str]]:
        return (self.ecosystem, self.name.lower(), self.version)


@dataclass
class Finding:
    dep: Dependency
    vuln_id: str
    aliases: list[str]
    summary: str
    severity: str
    score: Optional[float]
    fixed_in: Optional[str]
    ignored: bool = False
    ignore_reason: str = ""
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "package": self.dep.name,
            "version": self.dep.version,
            "ecosystem": self.dep.ecosystem,
            "source": self.dep.source,
            "dev": self.dep.dev,
            "id": self.vuln_id,
            "aliases": self.aliases,
            "summary": self.summary,
            "severity": self.severity,
            "score": self.score,
            "fixed_in": self.fixed_in,
            "ignored": self.ignored,
            "ignore_reason": self.ignore_reason,
        }
