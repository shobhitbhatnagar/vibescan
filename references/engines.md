# Engines

**By default you don't need to install anything manually.** On the first scan, the runner
(`scan.py`; `run_scan.sh` is a shim) auto-installs any missing engine with a printed notice — gitleaks into `~/.vibescan/bin` and
semgrep into the user site. OSV needs no install (it's an API call). Pass `--no-install` (or
`VIBESCAN_NO_INSTALL=1`) to skip that, in which case a missing engine is simply skipped and
reported as degraded. The manual steps below are for that case, or for pinning specific versions.

All three engines are also optional at runtime — a missing one is recorded in
`degradedScanners` and the scan continues.

## Gitleaks (secrets) — MIT

Prefer `python3 scripts/update.py`, which installs the version pinned in `vibescan.lock`
(currently v8.30.1) and verifies it. Manual install, matching the lock:

```bash
# Linux x86_64
GL=8.30.1
curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GL}/gitleaks_${GL}_linux_x64.tar.gz" \
  | tar -xz -C /usr/local/bin gitleaks
gitleaks version
```

## Opengrep (SAST) — LGPL 2.1

Opengrep is the Semgrep-compatible fork VibeScan standardized on. If Opengrep isn't
available, the runner falls back to `semgrep` automatically (same rule format).

```bash
# via pip (works in most sandboxes)
pip install semgrep --break-system-packages   # fallback engine
# or install the opengrep binary per its release instructions
```

The runner passes `--config assets/rules` so every `*.yml` rule file in that directory
is loaded. `severity: ERROR` → high, `WARNING` → medium, `INFO` → low.

## OSV.dev (dependency vulnerabilities) — Apache 2.0

No install needed — `osv_deps.py` queries the public OSV API over HTTPS. It parses npm
`package-lock.json` / `npm-shrinkwrap.json`, `pnpm-lock.yaml` (v5–v9), `yarn.lock` (v1 and berry), `Cargo.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Gemfile.lock`, `composer.lock`, `go.mod` (or `go.sum` alone), `package.json` (pinned versions) and `requirements.txt`
(PyPI: `==`/`===` pins, extras, environment markers, `--hash`; unpinned or ranged entries and
`-r`/`-c` includes are reported as not assessed). Symlinked manifests are skipped. Advisories
are de-duplicated across aliases (GHSA/PYSEC/CVE). Extend `_collect_*` in that script
to add ecosystems (Maven, Gradle, NuGet, etc.). Batches retry transient errors (timeouts, 429, 5xx) with backoff. If the sandbox is offline, this
stage degrades to an empty result.

## Not used (on purpose)

- **TruffleHog** — AGPL-3.0, a copyleft SaaS risk.
- **Semgrep's `--config auto` / registry path** — logs into the registry and sends the
  project URL (telemetry). Avoided; SAST runs local rule folders only.
- **Rule sources.** The bundled `assets/rules/` pack is original, MIT-licensed VibeScan work.
  Multi-language SAST additionally uses the opengrep-rules mirror, which is LGPL-2.1 + Commons
  Clause (no-sell) — a mixed-license build. See `THIRD_PARTY_LICENSES.md`.
