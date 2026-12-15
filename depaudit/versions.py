"""Version ordering for PyPI (PEP 440 via packaging) and npm (semver)."""
from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")


def _semver_key(v: str):
    m = _SEMVER.match(v.strip())
    if not m:
        raise ValueError(f"not a semver version: {v!r}")
    major, minor, patch = (int(x or 0) for x in m.group(1, 2, 3))
    pre = m.group(4)
    # release sorts after any prerelease of the same version
    pre_key = (1,) if pre is None else (0, tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")))
    return (major, minor, patch, pre_key)


def sort_key(ecosystem: str, version: str):
    if ecosystem == "npm":
        return _semver_key(version)
    try:
        return Version(version)
    except InvalidVersion as exc:
        raise ValueError(str(exc)) from None


def smallest_fix(ecosystem: str, current: str, fixed_versions: list[str]) -> str | None:
    """Smallest fixed version that is newer than the current one."""
    try:
        cur = sort_key(ecosystem, current)
    except ValueError:
        return None
    candidates = []
    for f in fixed_versions:
        try:
            k = sort_key(ecosystem, f)
        except ValueError:
            continue
        if k > cur:
            candidates.append((k, f))
    return min(candidates)[1] if candidates else None
