import json
from datetime import date

import pytest

from depaudit.audit import run_audit
from depaudit.cli import main
from depaudit.cvss import cvss3_base_score, rating
from depaudit.demo import FakeOSV, write
from depaudit.ignores import load_ignores
from depaudit.osv import OfflineMiss, OSVClient
from depaudit.parsers import parse_file
from depaudit.report import to_sarif, upgrade_plan
from depaudit.versions import smallest_fix

TODAY = date(2026, 12, 15)


@pytest.fixture()
def demo(tmp_path):
    files = write(tmp_path / "demo")
    return files


def deps_of(files):
    out = []
    for f in files:
        out += parse_file(f)
    return out


# --- CVSS -----------------------------------------------------------------

@pytest.mark.parametrize("vector, score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss_scores_match_first_calculator(vector, score):
    assert cvss3_base_score(vector) == score


def test_cvss_bad_vectors_and_ratings():
    with pytest.raises(ValueError):
        cvss3_base_score("CVSS:2.0/AV:N")
    with pytest.raises(ValueError):
        cvss3_base_score("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert [rating(s) for s in (0, 3.9, 4.0, 7.0, 9.0)] == ["none", "low", "medium", "high", "critical"]


# --- parsers --------------------------------------------------------------

def test_requirements_includes_markers_hashes_and_unpinned(demo):
    deps = {d.name: d for d in parse_file(demo[0])}
    assert deps["acme-core"].version == "5.1.0"            # from -r include
    assert deps["acme-http"].version == "1.8.2"            # marker stripped
    assert deps["acme-yaml"].version == "6.0"              # hash continuation joined
    assert deps["acme-utils"].version is None and not deps["acme-utils"].pinned


def test_requirements_include_loop_and_name_normalisation(tmp_path):
    (tmp_path / "a.txt").write_text("-r b.txt\nDjango_Rest.Framework==3.15.0\n")
    (tmp_path / "b.txt").write_text("-r a.txt\nrequests==2.32.0\n")
    (tmp_path / "requirements.txt").write_text("-r a.txt\n")
    names = sorted(d.name for d in parse_file(tmp_path / "requirements.txt"))
    assert names == ["django-rest-framework", "requests"]


def test_lockfiles_poetry_uv_pipfile_npm(tmp_path):
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "Flask"\nversion = "3.0.0"\n\n[[package]]\nname = "pytest"\nversion = "8.0.0"\ngroups = ["dev"]\n')
    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "myapp"\nversion = "0.1.0"\nsource = { editable = "." }\n\n'
        '[[package]]\nname = "httpx"\nversion = "0.27.0"\nsource = { registry = "https://pypi.org/simple" }\n')
    (tmp_path / "Pipfile.lock").write_text(json.dumps(
        {"default": {"urllib3": {"version": "==2.2.0"}}, "develop": {"black": {"version": "==24.1.0"}}}))
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "x"}, "node_modules/@scope/pkg": {"version": "1.0.0"},
        "node_modules/linked": {"link": True}}}))
    poetry = parse_file(tmp_path / "poetry.lock")
    assert [(d.name, d.dev) for d in poetry] == [("flask", False), ("pytest", True)]
    assert [d.name for d in parse_file(tmp_path / "uv.lock")] == ["httpx"]
    assert {d.name: d.dev for d in parse_file(tmp_path / "Pipfile.lock")} == {"urllib3": False, "black": True}
    assert [(d.name, d.ecosystem) for d in parse_file(tmp_path / "package-lock.json")] == [("@scope/pkg", "npm")]
    (tmp_path / "old" ).mkdir()
    (tmp_path / "old" / "package-lock.json").write_text('{"lockfileVersion": 1, "dependencies": {}}')
    with pytest.raises(ValueError, match="lockfileVersion 1"):
        parse_file(tmp_path / "old" / "package-lock.json")


# --- versions -------------------------------------------------------------

def test_smallest_fix_respects_pep440_and_semver():
    assert smallest_fix("PyPI", "2.3.0", ["3.0.2", "2.4.1", "2.10.0"]) == "2.4.1"
    assert smallest_fix("PyPI", "2.4.1", ["2.4.1"]) is None
    assert smallest_fix("PyPI", "1.0", ["1.0.post1", "1.0rc1"]) == "1.0.post1"
    assert smallest_fix("npm", "4.1.0", ["4.10.0", "4.2.0-beta.1", "4.2.0"]) == "4.2.0-beta.1"
    assert smallest_fix("npm", "4.2.0-beta.1", ["4.2.0"]) == "4.2.0"


# --- audit ----------------------------------------------------------------

def test_audit_finds_scores_and_upgrade_plan(demo, tmp_path):
    client = OSVClient(transport=FakeOSV(), cache_dir=tmp_path / "c")
    res = run_audit(deps_of(demo), client)
    got = {(f.dep.name, f.vuln_id): (f.severity, f.score, f.fixed_in) for f in res.findings}
    assert got[("acme-templates", "DEMO-2026-0001")] == ("critical", 9.8, "2.4.1")
    assert got[("acme-templates", "DEMO-2026-0002")] == ("medium", 6.1, "2.5.0")   # odd package spelling matched
    assert got[("acme-http", "DEMO-2026-0003")] == ("medium", None, "1.9.0")        # GHSA MODERATE
    assert got[("acme-yaml", "DEMO-2026-0005")][2] is None
    assert res.findings[0].severity == "critical"
    plan = {p["package"]: p for p in upgrade_plan(res)}
    assert plan["acme-templates"]["to"] == "2.5.0" and plan["acme-templates"]["clears"] == 2
    assert plan["acme-yaml"]["to"] is None and plan["acme-yaml"]["no_fix_yet"] == ["DEMO-2026-0005"]
    assert [d.name for d in res.unpinned] == ["acme-utils"]


def test_cache_avoids_repeat_calls_and_offline_mode(demo, tmp_path):
    fake = FakeOSV()
    c1 = OSVClient(transport=fake, cache_dir=tmp_path / "c")
    run_audit(deps_of(demo), c1)
    first = len(fake.requests)
    c2 = OSVClient(transport=fake, cache_dir=tmp_path / "c")
    run_audit(deps_of(demo), c2)
    assert len(fake.requests) == first and c2.calls == 0
    offline = OSVClient(transport=None, cache_dir=tmp_path / "c", offline=True)
    assert len(run_audit(deps_of(demo), offline).findings) == 5
    with pytest.raises(OfflineMiss):
        run_audit(deps_of(demo), OSVClient(cache_dir=tmp_path / "empty", offline=True))


def test_cache_expires_after_ttl(demo, tmp_path):
    now = [1_000_000.0]
    fake = FakeOSV()
    c = OSVClient(transport=fake, cache_dir=tmp_path / "c", ttl_hours=1, clock=lambda: now[0])
    run_audit(deps_of(demo), c)
    n = len(fake.requests)
    now[0] += 2 * 3600
    run_audit(deps_of(demo), OSVClient(transport=fake, cache_dir=tmp_path / "c", ttl_hours=1, clock=lambda: now[0]))
    assert len(fake.requests) > n


def test_no_dev_skips_dev_dependencies(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "node_modules/acme-merge": {"version": "4.1.0", "dev": True}}}))
    deps = parse_file(tmp_path / "package-lock.json")
    client = OSVClient(transport=FakeOSV())
    assert len(run_audit(deps, client).findings) == 1
    assert run_audit(deps, client, include_dev=False).findings == []


# --- ignores --------------------------------------------------------------

def test_ignores_need_reason_and_expire(tmp_path):
    f = tmp_path / ".depaudit.toml"
    f.write_text('[[ignore]]\nid = "CVE-0000-0001"\nreason = "sandbox not used"\nexpires = 2027-01-31\n'
                 '[[ignore]]\nid = "DEMO-2026-0003"\nreason = "old"\nexpires = 2026-12-01\n')
    active, warnings = load_ignores(f, TODAY)
    assert [i.id for i in active] == ["CVE-0000-0001"]
    assert "expired" in warnings[0]
    f.write_text('[[ignore]]\nid = "X"\nexpires = 2027-01-01\n')
    with pytest.raises(ValueError, match="reason"):
        load_ignores(f, TODAY)
    f.write_text('[[ignore]]\nid = "X"\nreason = "r"\nexpires = 2028-01-01\n')
    with pytest.raises(ValueError, match="more than"):
        load_ignores(f, TODAY)


# --- CLI ------------------------------------------------------------------

def test_cli_gate_ignore_by_alias_and_reports(demo, tmp_path):
    files = [str(p) for p in demo]
    cache = ["--cache-dir", str(tmp_path / "c")]
    out = tmp_path / "r.json"
    sarif = tmp_path / "r.sarif"
    assert main(files + cache + ["--json", str(out), "--sarif", str(sarif)], transport=FakeOSV(), today=TODAY) == 1
    data = json.loads(out.read_text())
    assert data["counts"] == {"critical": 1, "high": 1, "medium": 3, "low": 0}
    s = json.loads(sarif.read_text())
    assert s["version"] == "2.1.0" and len(s["runs"][0]["results"]) == 5
    assert s["runs"][0]["results"][0]["level"] == "error"

    ig = tmp_path / "ig.toml"
    ig.write_text('[[ignore]]\nid = "CVE-0000-0001"\nreason = "not reachable"\nexpires = 2027-01-31\n'
                  '[[ignore]]\nid = "DEMO-2026-0004"\nreason = "server never merges user objects"\nexpires = 2027-02-01\n')
    # with the critical (by alias) and the high ignored, the worst open finding is medium
    assert main(files + cache + ["--ignore-file", str(ig), "--json", str(out)], transport=FakeOSV(), today=TODAY) == 0
    assert main(files + cache + ["--ignore-file", str(ig), "--fail-on", "medium"], transport=FakeOSV(), today=TODAY) == 1
    assert main(files + cache + ["--ignore-file", str(ig), "--strict-pins"], transport=FakeOSV(), today=TODAY) == 1
    assert main([str(tmp_path / "nope.lock")], transport=FakeOSV(), today=TODAY) == 2


def test_sarif_has_rule_per_advisory(demo, tmp_path):
    res = run_audit(deps_of(demo), OSVClient(transport=FakeOSV()))
    s = json.loads(to_sarif(res))
    ids = [r["id"] for r in s["runs"][0]["tool"]["driver"]["rules"]]
    assert len(ids) == len(set(ids)) == 5
    assert all(r["helpUri"].startswith("https://osv.dev/vulnerability/") for r in s["runs"][0]["tool"]["driver"]["rules"])
