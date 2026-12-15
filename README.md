# depaudit

Check the packages your app actually ships against the public [OSV.dev](https://osv.dev) vulnerability database, and fail CI when something serious is found. Works on Python and npm lockfiles.

## The problem

Most teams pin dependencies once and never look again. Known-vulnerable versions ship for months because nobody reads lockfiles, and the tools that do often stop at "47 vulnerabilities" with no clear next step. Teams want:

- one command that reads the files they already commit;
- a severity they can trust, and the exact upgrade that fixes it;
- a CI gate that fails on real risk, with a way to accept a risk *for a while* without silencing it forever.

## What it does

1. **Reads** `requirements*.txt` (with `-r` includes, markers, hashes and line continuations), `poetry.lock`, `uv.lock`, `Pipfile.lock` and npm `package-lock.json` (v2/v3). Package names are normalised (PEP 503) and dev dependencies are tagged.
2. **Queries OSV.dev** in batches of up to 1,000 packages, then fetches each advisory once. Results are cached on disk with a TTL, and `--offline` runs from the cache only (useful in air-gapped CI).
3. **Scores** each advisory with a CVSS v3.x base-score calculator (implemented from the FIRST spec), falling back to the database's own severity label.
4. **Plans upgrades**: finds the smallest fixed release above your version (PEP 440 for Python, semver for npm) and gives one upgrade per package that clears all its fixable findings.
5. **Ignores with expiry**: `.depaudit.toml` entries need a reason and an expiry date at most 180 days out. Expired ignores stop applying and show up as warnings. Ignores also match CVE/GHSA aliases.
6. **Reports** to Markdown, JSON and SARIF (for GitHub code scanning), and exits 1 when an open finding reaches `--fail-on` (default `high`). `--strict-pins` also fails on unpinned dependencies, since they can't be audited exactly.

## Quick start

```bash
pip install -e ".[dev]"
depaudit requirements.txt package-lock.json --md audit.md --sarif audit.sarif
pytest -q
```

Try it offline on synthetic data (made-up `acme-*` packages and `DEMO-` advisories, nothing real):

```bash
python -m depaudit.demo demo
```

See [examples/demo_report.md](examples/demo_report.md). It shows 1 critical, 1 high and 3 medium findings, an upgrade plan, and one unpinned dependency.

### Ignore file

```toml
[[ignore]]
id = "CVE-2024-12345"          # OSV id, CVE or GHSA alias
package = "jinja2"             # optional
reason = "templates are never built from user input"
expires = 2027-03-31
```

### In GitHub Actions

```yaml
- run: pip install depaudit   # or install from this repo
- run: depaudit requirements.txt --sarif depaudit.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: depaudit.sarif }
```

## Design choices

- **OSV instead of a scraped list.** OSV aggregates GitHub, PyPA and npm advisories with machine-readable affected ranges, so "fixed in" comes from data, not guesses.
- **Batch, then detail, then cache.** One `querybatch` call covers a whole lockfile; advisory details are fetched once and cached, so repeat runs in CI make almost no requests.
- **Own CVSS calculator.** Advisories often ship only a vector string. Computing the score locally keeps severity consistent across sources and is tested against the FIRST reference values.
- **Expiring ignores.** "Accept for now" is a real need; "accept forever by accident" is how breaches happen.
- **Transport is injectable.** Tests use a fake OSV backend, so the suite runs offline and is deterministic. CI also does one live smoke query against the real API.

## Tests

17 tests cover CVSS scoring (5 reference vectors plus bad input), every parser, version ordering, the audit and upgrade plan, caching, TTL expiry, offline mode, dev-dependency filtering, ignore rules, SARIF and the CLI exit codes.

## License

MIT
