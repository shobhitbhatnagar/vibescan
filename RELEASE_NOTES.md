# VibeScan — Release Notes

## v0.4.3 — interactive dashboard for single-repo scans

### New
- **`<target>/.vibescan/dashboard.html`.** Every scan (and every `--render`) now also writes the
  interactive, tabbed page that until now only came from an org roll-up. It is scoped to one
  repo: the brand reads "repository report", the KPIs show the repo's risk, score, secrets,
  manual crit/high and findings by severity, and the overview lists the files with the most
  serious findings.
- **The findings explorer holds every finding at every severity**, not just critical/high, with
  no per-repo cap. Recurring issues are the ones that occur more than once in the repo.
- **`org_report.py --single`** builds the same page by hand from one scanned directory and
  writes only `dashboard.html`. It refuses more than one target, `--root` or `--status`.

### Changed
- If the dashboard can't be built, the scan warns and carries on; `findings.json`, `report.md`
  and `report.html` are unaffected. A stale `dashboard.html` is removed at the start of a scan.

### Tested
- 60 hermetic tests (two new: `--single` keeps all 400 findings across five severities; scan and
  `--render` write the dashboard and pick up `manual.json`). Checked in a browser on a real
  312-finding scan: six tabs, no console errors, file drill-down works.

## v0.4.2 — runs in Codex and Cursor

### New
- **One skill for three agents.** Claude Code, OpenAI Codex and Cursor all load the same
  `<skills-dir>/vibescan/SKILL.md` folder.
- **`install.sh --claude | --codex | --cursor | --all`** installs to `~/.claude/skills`,
  `${CODEX_HOME:-~/.codex}/skills` and `~/.cursor/skills`. A plain path still works, and so does
  no argument (Claude Code).
- **`agents/openai.yaml`** gives Codex a display name, a short description and a default
  `$vibescan` prompt.

### Changed
- **Script paths in SKILL.md.** Commands now call the scripts by the skill's own path
  (`"$VS/scripts/scan.py"`), because Codex and Cursor run commands from the user's project, not
  the skill folder. Claude-only wording was made neutral.
- **SKILL.md now says what to do when the agent's sandbox blocks network or home-folder access:**
  the scan degrades to `partial`, and the agent should ask for approval or use `--no-install`.

### Tested
- Claude Code (this plugin), Codex CLI 0.177 (`codex exec`, explicit `$vibescan`) and the
  Cursor-installed copy run from a project folder. All produce the same report. In Codex's
  default sandbox, OSV was blocked by its domain allowlist and the scan was correctly reported
  as `partial`.
- Known limit: Codex doesn't pick the skill on its own when too many skills are installed;
  invoke it with `$vibescan`.

## v0.4.1 — wider dependency coverage, OSV retries

### New
- **Lockfile parsers for more ecosystems** in `osv_deps.py`: `pnpm-lock.yaml` (v5–v9), `yarn.lock` (v1 and berry), `Cargo.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Gemfile.lock`, `composer.lock`, `go.mod` (or `go.sum` alone). Pure Python with no
  extra libraries. A lockfile covers the manifest beside it (`Cargo.toml`, `Gemfile`,
  `composer.json`, `Pipfile`, `package.json` under a pnpm/yarn lock), so those no longer mark a
  scan `partial`. Git, path, workspace and patched entries are listed as not assessed.
- **`queryErrorReasons`** in the OSV output counts why queries failed (`HTTP 503`,
  `network: …`, `offline`).

### Fixed
- **Transient OSV failures made scans partial or failed.** A whole 1,000-query batch failed on
  one timeout or 5xx, with no retry. Batches now retry timeouts, network errors, 408/425/429 and
  5xx up to 4 times with exponential backoff and jitter, honouring `Retry-After` (capped at 30 s).
  A batch rejected with another 4xx is split in half until the bad query is isolated, so one bad
  entry no longer loses the other 999. Results with more vulns than one page follow
  `next_page_token`.
- The OSV request timeout is now 60 s (was 30 s).

### Still unsupported
- Maven (`pom.xml`), Gradle and NuGet `packages.lock.json`; a `Gemfile`/`composer.json`/`Pipfile`
  with no lockfile; version ranges with no lockfile.

## v0.4.0 — organisation reports

### New
- **`scripts/scan_org.py`**: a batch runner for a whole org or a repo list. It takes
  `--gh-org ORG` (via the user's own `gh` login; skips empty repos) or `--list`, with parallel
  `--jobs`, a per-repo `--timeout`, resume (`status.tsv`, `--rescan`), `--limit` for trial runs,
  and `--use-git-credentials` passed through to scan.py. It refuses credential URLs and finishes
  by building the org report.
- **`scripts/org_report.py` + `assets/org_report.html`** produce one report across many scanned
  repos:
  - `org-report.html` is interactive and self-contained (strict CSP, no external requests). Its
    tabs: overview KPIs, risk-band roll-up, priority actions, a sortable and filterable repo
    table, a findings explorer, deduplicated secrets, recurring issues, and coverage & method.
    It also has a per-repo drawer with deep links to the code and the repo report, and every
    table exports CSV (formula-safe).
  - `ORG_REPORT.md` is the same content as Markdown.
  - `org-findings.json` uses schema `vibescan-org/1`.
- **Secret deduplication by value across repos.** Values are read back from the clone in memory
  and only a masked prefix plus a hash id is emitted; gitleaks author/email are never carried.
  Each group gets a heuristic verdict (likely-real / unclear / test / placeholder /
  false-positive) based on provider key formats, committed `.env` files, test/doc paths and
  randomness. A production-path flag is set too.
- **Analyst inputs.** `secrets_triage.json` overrides verdicts by id. `org_notes.json` supplies
  the narrative: summary, caveats, P0/P1 priority actions, sections, and reviewed-repo verdicts.
- **`"verified": true`** on a manual finding is carried through and shown as ✔.

### Fixed
- **Secrets were undercounted.** gitleaks runs with `--redact`, so every secret's match text was
  `REDACTED` and all secrets of one rule in one file shared a fingerprint and collapsed into one
  finding. Redacted hits now include the line in the fingerprint. On the 1,410-repo test org,
  95,876 raw hits had normalized to 3,208 findings. **This changes secret fingerprints once**:
  the first re-scan after upgrading shows those findings as new or fixed in the diff.
- Corrected the docs: `raw/gitleaks.json` is redacted. The plaintext secrets live in the cloned
  sources under `~/.vibescan/repos/`, and that is what needs protecting.

## v0.3.2 — hardening from the council review (P0 + P1)

### Security (P0)
- **Output can't be redirected.** A symlinked `.vibescan/` (or `raw/`) is refused; symlinked report
  files are removed and every write uses `O_NOFOLLOW`, so a hostile repo can't make a scan overwrite
  files elsewhere.
- **Target scanner config is ignored by default.** A repo's own `.gitleaks.toml`, `.gitleaksignore`
  and `.semgrepignore` could suppress every finding. They are now ignored and disclosed in the
  report; `--trust-target-config` honours them for the user's own repo.
- **Report injection fixed.** `manual.json` / engine fields are type-checked (`lineStart` must be a
  positive integer) and escaped in HTML and Markdown, so text can't inject markup or fake headings.
- **Malformed `manual.json` fails loudly** (non-zero exit, file and line named) instead of silently
  dropping manual findings.
- **Credential URLs refused.** `https://user:token@host/...` is rejected without echoing it; URLs
  with a query or fragment are refused too.
- **DAST loopback check is exact.** Only `localhost` and real loopback IPs are auto-authorized —
  `127.evil.com`, `0.0.0.0`, `localhost.evil.com` now need `--authorized`.
- **`install.sh` ships the lockfile**, `VERSION` and licences, so installed copies verify engines.

### Correctness (P1)
- `requirements.txt`: extras, environment markers, `--hash`, continuations and `===` pins are parsed;
  bare names and ranges are reported as not assessed; `-r`/`-c` includes are listed.
- OSV advisories de-duplicated across aliases (GHSA / PYSEC / CVE).
- Empty target reports `unknown`, never clean.
- Symlinked dependency manifests (e.g. pointing outside the repo) are skipped, not read.
- DAST no longer follows a redirect to another host.
- A repo that commits its own `.vibescan/` (fake baseline / manual findings) has it removed from the
  cache clone.
- `update.py` stages all downloads before installing any, and refuses to lower an engine's
  verification level in strict mode.
- `/tree/<branch>/…` browser URLs clone the repository root.
- `references/scoring.md` and `references/engines.md` match the code.

### 0.3.1 regressions fixed
- The GitHub token is no longer forwarded when an API request redirects.
- The clone-failure hint no longer reads as an instruction to retry with `--use-git-credentials`;
  SKILL.md says to ask the user first.

### Tests
- 17 new hermetic regression tests (46 total).

## v0.3.1 — npm lockfiles, private-repo opt-in, and toolchain fixes

### New
- **`--use-git-credentials`** (opt-in). For a repo URL, git clones with the user's own
  configured credential helper (e.g. macOS Keychain), like a manual `git clone`. VibeScan never
  reads, receives or stores the credential, and still never prompts. Without the flag, clones stay
  anonymous; a failed clone now suggests the flag.
- **npm lockfile support** in OSV: `package-lock.json` / `npm-shrinkwrap.json` v1–v3, with the
  full transitive tree. Any `package.json` covered by a lockfile is resolved through it, not
  skipped as a range.
- **Batched OSV queries** (`/v1/querybatch`, 1000 per call) plus parallel detail fetches: about
  1,300 packages resolve in seconds.
- **Optional GitHub token** (`VIBESCAN_GITHUB_TOKEN` / `GITHUB_TOKEN`) raises the API limit for
  `update.py`. It is sent only to `api.github.com` and never written to the lock or to reports.

### Fixes
- `update.py` / staleness check no longer fail when the GitHub API is rate-limited. They fall back
  to the `releases/latest` redirect, the `expanded_assets` page, and `git ls-remote`.
- Engines installed with `pip --user` (e.g. `~/Library/Python/3.x/bin` on macOS) are now on PATH,
  so SAST no longer degrades silently.
- `doctor.py` finds engines in `~/.vibescan/bin` even when it isn't on PATH.
- The gitleaks version follows `vibescan.lock` instead of a hard-coded 8.28.0.
- `tests/validate.py` leak check works on macOS (`pgrep -a` means something else there).

### Packaging
- Ships `vibescan.lock`: opengrep v2.1.0 (cosign-verified), gitleaks v8.30.1 (checksum),
  opengrep-rules f1d2b562b414.

## v0.3.0 (suggested) — Pinned toolchain, verified rules, and coverage-honest reporting

> Suggested version bump: **minor** (new `update`/`doctor` commands and lockfile model are
> additive and backward-compatible). Adjust the tag to match your existing versioning.

This release makes VibeScan's verdicts trustworthy and reproducible. The through-line is that
a scan now never claims **clean** for something it did not actually assess, and the engines and
rules it runs are pinned and cryptographically verifiable.

### Highlights

- **Pinned toolchain (`vibescan.lock`).** New `update` and `doctor` commands fetch, verify, and
  pin the engines and rules; scans run against the lock and stamp the exact versions, verification
  level, and rules commit into every report.
- **Coverage-honest status.** Every scan reports `scanStatus` (`complete`/`partial`/`failed`)
  separately from the risk verdict. Missing engines, unassessable dependencies, or an unreachable
  DAST target produce `unknown` / `partial`, never a false `clean`.
- **Hardened passive DAST.** Per-cookie assessment, an active Origin-reflection probe, and
  baseline-compared exposed-path checks that don't false-positive on SPA/404 shells.
- **A genuinely hermetic test suite** (26 offline cases) that is the deterministic release gate.

### New features

- `scripts/update.py` (`vibescan update`) — resolves the latest opengrep + gitleaks releases and
  the latest opengrep-rules commit, downloads and verifies each at the strongest level upstream
  supports (cosign signature for opengrep; signed checksums for gitleaks), installs the engines,
  and writes `vibescan.lock`. `--dry-run` resolves and prints the plan without downloading.
- `scripts/doctor.py` (`vibescan doctor`) — verifies installed engines against the lock (hash
  match), reports the verification level for each, and runs a cached staleness check. Non-zero
  exit on a hash mismatch so it can gate CI. `--refresh` forces a fresh check.
- `scripts/lockfile.py` — lock schema, artifact hashing, verification helpers, and the cached
  (daily) engine/rules staleness check.
- Scan-time toolchain verification and a non-blocking "update available" notice
  (`--no-update-check` to skip).

### Trust & reproducibility fixes

- **Unreachable DAST** now returns `failed`/degraded, never `complete`/`clean`/0.
- **`--render`** preserves the original coverage state (via `raw/execution.json`) instead of
  resetting engines to "all ran, none degraded."
- **Rules pinning is enforced, not just recorded:** the mirror's actual `HEAD` is checked out to
  and verified against the locked commit; a mismatch aborts. The working tree must be clean
  (`git status --porcelain`), and the origin is verified against the pinned `host/owner/repo`
  (host is pinned — an attacker host with the same path is rejected). Verification fails closed:
  if `git status` can't be determined, the scan aborts in strict mode.
- **No silent engine substitution:** a lock that pins opengrep aborts rather than quietly running
  an unpinned semgrep; the toolchain stamp records the engine actually selected.
- Lock commit must be a 12–40 char hex sha (no short-prefix ambiguity).
- Strict verification is the default; `VIBESCAN_VERIFY=permissive` downgrades hard-fails to
  warnings. `VIBESCAN_OFFLINE=1` disables VibeScan's own network operations. `VIBESCAN_TIMING=1`
  prints per-stage wall time for diagnosing slow scans.

### Dependency scanning

- Only exact-pinned versions are assessed; ranges, wildcards (`1.2.x`), compound (`1.2.3 || 4.0.0`),
  hyphen ranges, and tags (`latest`) are reported as skipped rather than mis-resolved.
- Malformed and recognized-but-unparseable manifests degrade to `partial`, never `not_applicable`/
  clean. OSV emits declared/collected/queried/skipped counts, skipped specs, parse errors, and
  unsupported-manifest lists, with truncation flagged.
- Ecosystem manifests VibeScan doesn't assess yet (Maven `pom.xml`, Gradle, `Cargo.toml`,
  `composer.json`, `Gemfile`, `Pipfile`) are recognized as **unsupported** and degrade the scan to
  `partial` with a coverage note, so a Java/Rust/PHP project can't read as "0 findings / clean".

### DAST hardening

- Each `Set-Cookie` is assessed independently (attributes parsed structurally, so a cookie
  name/value substring can't fake a `Secure`/`HttpOnly`/`SameSite` flag); findings report the
  cookie name only, never its value.
- Active CORS **Origin-reflection probe** (not full preflight analysis).
- Exposed-path checks compare against a random-path baseline and are redirect-aware; suppression
  is on exact body-hash match only (equal length alone never suppresses a real file). Fingerprint
  reads up to 64 KB.
- Tarball extraction hardened (streamed single validated regular-file member; no path traversal).

### Reporting

- **Headline band reflects the worst severity actually present.** `overallRisk` is `critical`/
  `high` only when at least one such finding exists — a large volume of medium/low findings can no
  longer saturate the additive score into a `critical` headline (the `riskScore` still captures
  volume for prioritization). Example: 0 critical, 0 high, 40 medium, 45 low now reads `medium`.
- **Engine-failure notes distinguish timeout-under-load from engine-unavailable** (and a hard
  error), so a scan degraded by contention reads differently from a missing engine.
- Reports (`findings.json`, `report.md`, `report.html`) stamp the toolchain, verification levels,
  rules commit, and coverage notes. Incomplete scans render an "ASSESSMENT INCOMPLETE" state
  instead of a green zero-findings pill.

### Reproducible validation bundle

- `tests/validate.py` automates the manual validation plan into a repeatable evidence
  artifact: it clones each target repo (recording the exact commit SHA), runs a real scan
  with `VIBESCAN_TIMING=1`, captures raw `findings.json`, timing, and logs, checks for leaked
  engine processes (filtering the driver's own matches), records environment + engine versions,
  and writes a `manifest.json` + `summary.md` linking every recorded result to its scan output.
  Run: `python3 tests/validate.py --local` (no network), `--min`, or full. `--write-lock` records
  resolved commit SHAs to `tests/repos.lock` for deterministic re-runs. The manifest carries a
  schema version, VibeScan version + git commit, per-artifact sha256 hashes, and an exit reason
  (completed/timeout/error) for each target — complete, tamper-evident provenance.

### Tests

- `tests/e2e_test.py` — 26 hermetic cases (offline-enforced, per-case watchdog + cleanup,
  process-group kills so a stuck child can't stall the suite) plus opt-in `--live` cases. Covers
  the full scan-status matrix, lockfile integrity, rules commit/dirty/origin verification, engine
  substitution, and the DAST behaviors (cookie substring, CORS reflection, equal-length exposure,
  SPA suppression). Run: `python3 tests/e2e_test.py` (add `--live` for real engines).

### Known limitations (intentionally deferred)

- Reports are not written atomically.
- CORS testing is an Origin-reflection probe only (no OPTIONS preflight).
- PyPI requirement parsing is limited to simple pinned lines; complex requirement syntax is
  reported as incomplete coverage.
- The risk score is an additive heuristic for prioritization, not a formal risk quantification.
- No hosted-service SSRF controls (not applicable to local skill use).

### Scope

Results are advisory. A clean result is not a guarantee; coverage depends on the engines and
supported ecosystems that completed successfully. Suitable for free/personal/beta use.
