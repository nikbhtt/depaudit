from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

from .cvss import cvss3_base_score, rating
from .ignores import Ignore
from .models import Dependency, Finding, sev_rank
from .osv import OSVClient
from .parsers import normalize_pypi
from .versions import smallest_fix

_DB_SEVERITY = {"low": "low", "moderate": "medium", "medium": "medium", "high": "high", "critical": "critical"}


@dataclass
class AuditResult:
    deps: list[Dependency]
    findings: list[Finding]
    unpinned: list[Dependency]
    warnings: list[str] = field(default_factory=list)

    def active(self) -> list[Finding]:
        return [f for f in self.findings if not f.ignored]

    def worst(self) -> str:
        act = self.active()
        return max((f.severity for f in act), key=sev_rank, default="none")


def _severity(vuln: dict) -> tuple[str, float | None, list[str]]:
    notes = []
    for s in vuln.get("severity", []) or []:
        if s.get("type") in ("CVSS_V3", "CVSS_V3_1") or str(s.get("score", "")).startswith("CVSS:3"):
            try:
                score = cvss3_base_score(s["score"])
                return rating(score), score, notes
            except ValueError as exc:
                notes.append(f"unreadable CVSS vector ({exc})")
    db = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(db, str) and db.lower() in _DB_SEVERITY:
        return _DB_SEVERITY[db.lower()], None, notes
    notes.append("no published severity; treated as medium")
    return "medium", None, notes


def _same_pkg(dep: Dependency, pkg: dict) -> bool:
    if pkg.get("ecosystem") != dep.ecosystem:
        return False
    name = pkg.get("name", "")
    if dep.ecosystem == "PyPI":
        return normalize_pypi(name) == dep.name
    return name == dep.name


def _fixed_versions(vuln: dict, dep: Dependency) -> list[str]:
    out = []
    for aff in vuln.get("affected", []) or []:
        if not _same_pkg(dep, aff.get("package", {})):
            continue
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    out.append(ev["fixed"])
    return out


def run_audit(deps: list[Dependency], client: OSVClient, ignores: list[Ignore] | None = None,
              include_dev: bool = True) -> AuditResult:
    ignores = ignores or []
    scope = [d for d in deps if include_dev or not d.dev]
    unpinned = [d for d in scope if not d.pinned]
    hits = client.query(scope)
    findings: list[Finding] = []
    for d in scope:
        for vid in hits.get(d.key, []):
            v = client.vuln(vid)
            sev, score, notes = _severity(v)
            aliases = sorted(v.get("aliases", []) or [])
            f = Finding(
                dep=d, vuln_id=vid, aliases=aliases,
                summary=(v.get("summary") or v.get("details", "")[:120] or "").strip(),
                severity=sev, score=score,
                fixed_in=smallest_fix(d.ecosystem, d.version, _fixed_versions(v, d)),
                notes=notes,
            )
            for ig in ignores:
                if ig.matches(vid, aliases, d.name):
                    f.ignored, f.ignore_reason = True, f"{ig.reason} (until {ig.expires.isoformat()})"
                    break
            findings.append(f)
    findings.sort(key=lambda f: (-sev_rank(f.severity), -(f.score or 0), f.dep.name, f.vuln_id))
    return AuditResult(scope, findings, unpinned)
