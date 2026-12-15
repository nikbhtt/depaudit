from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from .audit import run_audit
from .ignores import load_ignores
from .models import SEVERITY_ORDER, sev_rank
from .osv import OfflineMiss, OSVClient
from .parsers import parse_file
from .report import to_json, to_markdown, to_sarif


def main(argv: list[str] | None = None, transport=None, today: date | None = None) -> int:
    p = argparse.ArgumentParser(prog="depaudit", description="Audit lockfiles against OSV.dev.")
    p.add_argument("files", nargs="+", help="requirements*.txt, poetry.lock, uv.lock, Pipfile.lock, package-lock.json")
    p.add_argument("--fail-on", choices=SEVERITY_ORDER[1:], default="high",
                   help="exit 1 if an open finding is at or above this severity (default: high)")
    p.add_argument("--ignore-file", help="TOML ignore list (default: .depaudit.toml if present)")
    p.add_argument("--no-dev", action="store_true", help="skip dev-only dependencies")
    p.add_argument("--strict-pins", action="store_true", help="fail when a dependency is not pinned")
    p.add_argument("--cache-dir", default=".depaudit-cache")
    p.add_argument("--offline", action="store_true", help="use only cached OSV data")
    p.add_argument("--json"), p.add_argument("--md"), p.add_argument("--sarif")
    args = p.parse_args(argv)
    today = today or date.today()

    try:
        deps = []
        for f in args.files:
            deps += parse_file(f)
        ignores, warnings = [], []
        ig_path = args.ignore_file or (".depaudit.toml" if Path(".depaudit.toml").exists() else None)
        if ig_path:
            ignores, warnings = load_ignores(ig_path, today)
        client = OSVClient(transport=transport, cache_dir=args.cache_dir, offline=args.offline)
        res = run_audit(deps, client, ignores, include_dev=not args.no_dev)
        res.warnings += warnings
    except (OSError, ValueError, OfflineMiss, ConnectionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    md = to_markdown(res)
    for path, text in ((args.md, md), (args.json, to_json(res)), (args.sarif, to_sarif(res))):
        if path:
            Path(path).write_text(text, encoding="utf-8")
    print(md if not (args.md or args.json or args.sarif) else
          f"{len(res.deps)} dependencies, {len(res.active())} open findings, worst: {res.worst()}")

    failed = sev_rank(res.worst()) >= sev_rank(args.fail_on)
    if args.strict_pins and res.unpinned:
        print(f"{len(res.unpinned)} unpinned dependencies (--strict-pins)", file=sys.stderr)
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
