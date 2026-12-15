"""Small OSV.dev client: batch query, vulnerability details, on-disk cache, offline mode."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Optional

from .models import Dependency

API = "https://api.osv.dev/v1"
BATCH_SIZE = 1000  # OSV limit per querybatch call

Transport = Callable[[str, str, Optional[dict]], dict]


def urllib_transport(method: str, url: str, body: Optional[dict], timeout: float = 20, retries: int = 3) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    last: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": "application/json", "User-Agent": "depaudit/0.1"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code < 500 and exc.code != 429:
                raise
            last = exc
        except (urllib.error.URLError, TimeoutError) as exc:
            last = exc
        time.sleep(0.5 * 2 ** attempt)
    raise ConnectionError(f"OSV request failed after {retries} tries: {last}")


class OfflineMiss(Exception):
    pass


class OSVClient:
    def __init__(self, transport: Transport | None = None, cache_dir: str | Path | None = None,
                 ttl_hours: float = 24, offline: bool = False, clock: Callable[[], float] = time.time):
        self.transport = transport or urllib_transport
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.ttl = ttl_hours * 3600
        self.offline = offline
        self.clock = clock
        self.calls = 0
        if self.cache_dir:
            self.cache_dir.mkdir(parents=True, exist_ok=True)

    # -- cache helpers -------------------------------------------------
    def _cache_path(self, kind: str, key: str) -> Path | None:
        if not self.cache_dir:
            return None
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in key)
        return self.cache_dir / f"{kind}__{safe}.json"

    def _cache_get(self, kind: str, key: str):
        p = self._cache_path(kind, key)
        if not p or not p.exists():
            return None
        entry = json.loads(p.read_text())
        if not self.offline and self.clock() - entry["at"] > self.ttl:
            return None
        return entry["data"]

    def _cache_put(self, kind: str, key: str, data) -> None:
        p = self._cache_path(kind, key)
        if p:
            p.write_text(json.dumps({"at": self.clock(), "data": data}))

    # -- API -----------------------------------------------------------
    def query(self, deps: list[Dependency]) -> dict[tuple, list[str]]:
        """Return {dep.key: [vuln ids]} for pinned dependencies."""
        out: dict[tuple, list[str]] = {}
        todo = []
        for d in deps:
            if not d.pinned:
                continue
            key = f"{d.ecosystem}:{d.name.lower()}@{d.version}"
            cached = self._cache_get("q", key)
            if cached is not None:
                out[d.key] = cached
            elif self.offline:
                raise OfflineMiss(f"no cached OSV result for {key}; run once online first")
            else:
                todo.append(d)
        for i in range(0, len(todo), BATCH_SIZE):
            chunk = todo[i:i + BATCH_SIZE]
            body = {"queries": [{"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
                                for d in chunk]}
            self.calls += 1
            res = self.transport("POST", f"{API}/querybatch", body)
            results = res.get("results", [])
            if len(results) != len(chunk):
                raise ValueError("OSV returned a different number of results than queries")
            for d, r in zip(chunk, results):
                ids = sorted(v["id"] for v in r.get("vulns", []) or [])
                out[d.key] = ids
                self._cache_put("q", f"{d.ecosystem}:{d.name.lower()}@{d.version}", ids)
        return out

    def vuln(self, vuln_id: str) -> dict:
        cached = self._cache_get("v", vuln_id)
        if cached is not None:
            return cached
        if self.offline:
            raise OfflineMiss(f"no cached details for {vuln_id}")
        self.calls += 1
        data = self.transport("GET", f"{API}/vulns/{vuln_id}", None)
        self._cache_put("v", vuln_id, data)
        return data
