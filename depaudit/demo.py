"""Offline demo: a fake OSV backend with synthetic advisories for made-up packages.

Nothing here describes a real vulnerability. IDs start with DEMO- and packages with acme-.
Used by the tests and by `python -m depaudit.demo <folder>` to write sample lockfiles.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ADVISORIES = {
    "DEMO-2026-0001": {
        "id": "DEMO-2026-0001", "aliases": ["CVE-0000-0001"],
        "summary": "Template sandbox escape in acme-templates",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"package": {"name": "acme-templates", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.4.1"}]},
                                 {"type": "ECOSYSTEM", "events": [{"introduced": "3.0.0"}, {"fixed": "3.0.2"}]}]}],
    },
    "DEMO-2026-0002": {
        "id": "DEMO-2026-0002", "aliases": [],
        "summary": "Reflected XSS in acme-templates error page",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}],
        "affected": [{"package": {"name": "Acme_Templates", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.5.0"}]}]}],
    },
    "DEMO-2026-0003": {
        "id": "DEMO-2026-0003", "aliases": ["GHSA-demo-0003-xxxx"],
        "summary": "Request smuggling in acme-http",
        "database_specific": {"severity": "MODERATE"},
        "affected": [{"package": {"name": "acme-http", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.9.0"}]}]}],
    },
    "DEMO-2026-0004": {
        "id": "DEMO-2026-0004", "aliases": [],
        "summary": "Prototype pollution in acme-merge",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L"}],
        "affected": [{"package": {"name": "acme-merge", "ecosystem": "npm"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.2.0"}]}]}],
    },
    "DEMO-2026-0005": {
        "id": "DEMO-2026-0005", "aliases": [],
        "summary": "Denial of service in acme-yaml (no fix released yet)",
        "affected": [{"package": {"name": "acme-yaml", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}],
    },
}

# which (ecosystem, name, version) are affected
AFFECTED = {
    ("PyPI", "acme-templates", "2.3.0"): ["DEMO-2026-0001", "DEMO-2026-0002"],
    ("PyPI", "acme-http", "1.8.2"): ["DEMO-2026-0003"],
    ("PyPI", "acme-yaml", "6.0"): ["DEMO-2026-0005"],
    ("npm", "acme-merge", "4.1.0"): ["DEMO-2026-0004"],
}


class FakeOSV:
    def __init__(self):
        self.requests: list[tuple[str, str]] = []

    def __call__(self, method, url, body):
        self.requests.append((method, url))
        if url.endswith("/querybatch"):
            results = []
            for q in body["queries"]:
                ids = AFFECTED.get((q["package"]["ecosystem"], q["package"]["name"].lower(), q["version"]), [])
                results.append({"vulns": [{"id": i} for i in ids]} if ids else {})
            return {"results": results}
        vid = url.rsplit("/", 1)[-1]
        if vid not in ADVISORIES:
            raise ValueError(f"unknown advisory {vid}")
        return ADVISORIES[vid]


REQUIREMENTS = """\
# web app
-r requirements-base.txt
acme-templates==2.3.0
acme-http == 1.8.2 ; python_version >= "3.9"
acme-yaml==6.0 \\
    --hash=sha256:0000000000000000000000000000000000000000000000000000000000000000
acme-utils>=1.0,<2      # not pinned
"""

REQUIREMENTS_BASE = "acme-core==5.1.0\n"

PACKAGE_LOCK = {
    "name": "frontend", "lockfileVersion": 3,
    "packages": {
        "": {"name": "frontend", "version": "1.0.0"},
        "node_modules/acme-merge": {"version": "4.1.0"},
        "node_modules/acme-left-pad": {"version": "1.3.0", "dev": True},
    },
}


def write(folder: str | Path) -> list[Path]:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "requirements-base.txt").write_text(REQUIREMENTS_BASE)
    req = folder / "requirements.txt"
    req.write_text(REQUIREMENTS)
    lock = folder / "package-lock.json"
    lock.write_text(json.dumps(PACKAGE_LOCK, indent=2))
    return [req, lock]


if __name__ == "__main__":  # pragma: no cover
    from .cli import main
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "demo")
    files = write(out)
    raise SystemExit(main([str(f) for f in files] + sys.argv[2:] + ["--cache-dir", str(out / ".cache")],
                          transport=FakeOSV()))
