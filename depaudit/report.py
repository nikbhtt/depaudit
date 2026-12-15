from __future__ import annotations

import json
from collections import defaultdict

from .audit import AuditResult
from .models import SEVERITY_ORDER


def counts(res: AuditResult) -> dict[str, int]:
    c = {s: 0 for s in reversed(SEVERITY_ORDER[1:])}
    for f in res.active():
        c[f.severity] += 1
    return c


def upgrade_plan(res: AuditResult) -> list[dict]:
    """One line per package: the single upgrade that clears every finding that has a fix."""
    by_pkg = defaultdict(list)
    for f in res.active():
        by_pkg[(f.dep.ecosystem, f.dep.name, f.dep.version)].append(f)
    plan = []
    from .versions import sort_key
    for (eco, name, ver), fs in sorted(by_pkg.items()):
        fixes = [f.fixed_in for f in fs if f.fixed_in]
        no_fix = [f.vuln_id for f in fs if not f.fixed_in]
        target = max(fixes, key=lambda v: sort_key(eco, v)) if fixes else None
        plan.append({"ecosystem": eco, "package": name, "from": ver, "to": target,
                     "clears": len(fixes), "no_fix_yet": no_fix})
    return plan


def to_json(res: AuditResult) -> str:
    return json.dumps({
        "dependencies": len(res.deps),
        "unpinned": [d.name for d in res.unpinned],
        "counts": counts(res),
        "findings": [f.to_dict() for f in res.findings],
        "upgrade_plan": upgrade_plan(res),
        "warnings": res.warnings,
    }, indent=2)


def to_markdown(res: AuditResult) -> str:
    c = counts(res)
    lines = ["# Dependency audit", "",
             f"{len(res.deps)} dependencies checked. Open findings: "
             + ", ".join(f"{k} {v}" for k, v in c.items()) + ".", ""]
    if res.active():
        lines += ["| Severity | Package | Version | Advisory | Fixed in | Summary |", "|---|---|---|---|---|---|"]
        for f in res.active():
            score = f" ({f.score})" if f.score is not None else ""
            lines.append(f"| {f.severity}{score} | {f.dep.name} | {f.dep.version} | {f.vuln_id} | "
                         f"{f.fixed_in or 'no fix yet'} | {f.summary[:90]} |")
        lines += ["", "## Upgrade plan", ""]
        for p in upgrade_plan(res):
            tail = f" ({len(p['no_fix_yet'])} without a fix: {', '.join(p['no_fix_yet'])})" if p["no_fix_yet"] else ""
            lines.append(f"- {p['package']} {p['from']} -> {p['to'] or 'no fixed release'}{tail}")
    ignored = [f for f in res.findings if f.ignored]
    if ignored:
        lines += ["", "## Ignored", ""] + [f"- {f.vuln_id} in {f.dep.name}: {f.ignore_reason}" for f in ignored]
    if res.unpinned:
        lines += ["", "## Not pinned (cannot be audited exactly)", ""]
        lines += [f"- {d.name} `{d.spec or 'any version'}` in {d.source}" for d in res.unpinned]
    if res.warnings:
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in res.warnings]
    return "\n".join(lines) + "\n"


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "none": "note"}


def to_sarif(res: AuditResult) -> str:
    rules, results, seen = [], [], set()
    for f in res.active():
        if f.vuln_id not in seen:
            seen.add(f.vuln_id)
            rules.append({"id": f.vuln_id, "shortDescription": {"text": f.summary or f.vuln_id},
                          "helpUri": f"https://osv.dev/vulnerability/{f.vuln_id}"})
        fix = f"upgrade to {f.fixed_in}" if f.fixed_in else "no fixed release yet"
        results.append({
            "ruleId": f.vuln_id, "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.dep.name} {f.dep.version} is affected by {f.vuln_id} ({f.severity}); {fix}."},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.dep.source}}}],
        })
    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "depaudit", "rules": rules}}, "results": results}],
    }, indent=2)
