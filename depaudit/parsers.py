"""Read dependencies from the files teams actually commit.

Supported: requirements*.txt (with -r includes), poetry.lock, Pipfile.lock,
uv.lock, package-lock.json (npm lockfile v2/v3).
"""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from .models import Dependency

_REQ_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def normalize_pypi(name: str) -> str:
    """PEP 503 normalisation, so 'Django', 'django' and 'DJANGO_' compare equal."""
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(path: Path, _seen: set[Path] | None = None) -> list[Dependency]:
    seen = _seen if _seen is not None else set()
    path = path.resolve()
    if path in seen:  # include loop
        return []
    seen.add(path)
    deps: list[Dependency] = []
    text = path.read_text(encoding="utf-8")
    # join backslash line continuations
    text = re.sub(r"\\\r?\n", " ", text)
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r ", "--requirement ")):
            inc = line.split(None, 1)[1].strip()
            deps += parse_requirements(path.parent / inc, seen)
            continue
        if line.startswith("-") or "://" in line or line.startswith((".", "/")):
            continue  # options, URLs and local paths are not audited against OSV
        line = line.split(";", 1)[0].strip()        # drop environment markers
        line = re.sub(r"\s--hash=\S+", "", line)     # drop hashes
        m = _REQ_RE.match(line)
        if not m:
            continue
        name, spec = m.group(1), m.group(3).strip()
        version = None
        pin = re.fullmatch(r"===?\s*([A-Za-z0-9.!+_-]+)", spec)
        if pin and "*" not in pin.group(1):
            version = pin.group(1)
        deps.append(Dependency(normalize_pypi(name), version, "PyPI", path.name, spec))
    return deps


def parse_poetry_lock(path: Path) -> list[Dependency]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    out = []
    for pkg in data.get("package", []):
        dev = pkg.get("category") == "dev" or "dev" in pkg.get("groups", [])
        out.append(Dependency(normalize_pypi(pkg["name"]), str(pkg["version"]), "PyPI", path.name,
                              f"=={pkg['version']}", dev))
    return out


def parse_uv_lock(path: Path) -> list[Dependency]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    out = []
    for pkg in data.get("package", []):
        src = pkg.get("source", {})
        if "editable" in src or "virtual" in src:
            continue  # the project itself
        out.append(Dependency(normalize_pypi(pkg["name"]), str(pkg["version"]), "PyPI", path.name,
                              f"=={pkg['version']}"))
    return out


def parse_pipfile_lock(path: Path) -> list[Dependency]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for section, dev in (("default", False), ("develop", True)):
        for name, meta in data.get(section, {}).items():
            spec = meta.get("version", "")
            version = spec[2:] if spec.startswith("==") else None
            out.append(Dependency(normalize_pypi(name), version, "PyPI", path.name, spec, dev))
    return out


def parse_package_lock(path: Path) -> list[Dependency]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    packages = data.get("packages")
    if packages is None:
        raise ValueError(f"{path.name}: lockfileVersion 1 is not supported; run npm install with npm 7+")
    for key, meta in packages.items():
        if not key:  # root project
            continue
        if meta.get("link"):
            continue
        name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
        version = meta.get("version")
        if not version:
            continue
        out.append(Dependency(name, version, "npm", path.name, version, bool(meta.get("dev"))))
    return out


def parse_file(path: str | Path) -> list[Dependency]:
    p = Path(path)
    name = p.name.lower()
    if name == "poetry.lock":
        deps = parse_poetry_lock(p)
    elif name == "uv.lock":
        deps = parse_uv_lock(p)
    elif name == "pipfile.lock":
        deps = parse_pipfile_lock(p)
    elif name in ("package-lock.json", "npm-shrinkwrap.json"):
        deps = parse_package_lock(p)
    elif name.endswith(".txt") and "requirement" in name or name.endswith(".in"):
        deps = parse_requirements(p)
    else:
        raise ValueError(f"don't know how to read {p.name}")
    # dedupe identical (ecosystem, name, version)
    seen, out = set(), []
    for d in deps:
        if d.key not in seen:
            seen.add(d.key)
            out.append(d)
    return out
