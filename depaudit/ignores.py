"""Ignore list with mandatory reasons and expiry dates.

.depaudit.toml:

    [[ignore]]
    id = "GHSA-xxxx-xxxx-xxxx"
    package = "jinja2"          # optional: limit to one package
    reason = "template input is never user-controlled"
    expires = 2027-03-31        # required; after this date the finding fails CI again

Ignores without a reason or expiry are rejected, so "temporary" exceptions can't
quietly become permanent.
"""
from __future__ import annotations

import tomllib
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Optional

MAX_DAYS = 180


@dataclass
class Ignore:
    id: str
    reason: str
    expires: date
    package: Optional[str] = None

    def matches(self, vuln_id: str, aliases: list[str], package: str) -> bool:
        ids = {vuln_id.upper(), *(a.upper() for a in aliases)}
        if self.id.upper() not in ids:
            return False
        return self.package is None or self.package.lower() == package.lower()


def load_ignores(path: str | Path, today: date) -> tuple[list[Ignore], list[str]]:
    """Return (active ignores, warnings). Raises ValueError for malformed entries."""
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    active, warnings = [], []
    for n, entry in enumerate(data.get("ignore", []), 1):
        vid = entry.get("id")
        reason = (entry.get("reason") or "").strip()
        expires = entry.get("expires")
        if not vid:
            raise ValueError(f"ignore #{n}: missing id")
        if not reason:
            raise ValueError(f"ignore {vid}: a reason is required")
        if not isinstance(expires, date):
            raise ValueError(f"ignore {vid}: expires must be a date like 2027-03-31")
        if (expires - today).days > MAX_DAYS:
            raise ValueError(f"ignore {vid}: expiry is more than {MAX_DAYS} days away; pick a nearer review date")
        if expires < today:
            warnings.append(f"ignore for {vid} expired on {expires.isoformat()} and is no longer applied")
            continue
        active.append(Ignore(vid, reason, expires, entry.get("package")))
    return active, warnings
