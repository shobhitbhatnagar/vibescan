---
name: vibescan
description: Scan code for security vulnerabilities, exposed secrets, insecure dependencies, and AI-generated ("vibe-coded") anti-patterns, then return findings with severity, evidence, and copy-pasteable fixes. Use this whenever the user asks to scan, audit, security-review, or check code for secrets/vulnerabilities/vulns/CVEs — whether they paste a snippet, point at a local directory, give a public git repo URL, or want a whole GitHub org or list of repos scanned into one org report — even if they don't say the word "VibeScan". Also trigger on "is this code safe", "find hardcoded keys", "check my dependencies", or "review this for injection". When it triggers, actually run the scanner (scripts/scan.py) to produce the report files — do not substitute a freehand manual code read, which produces no report and skips the deterministic secret/dependency coverage.
---

# VibeScan

A self-contained security scanner. It runs real analysis engines locally (in your shell or the
agent's code-execution sandbox) — **static** analysis over source (secrets, dependency CVEs, insecure patterns) and
**passive dynamic** analysis over a running app (security headers, TLS, cookies, CORS, exposed
paths) — with no hosted API or account. Findings from every engine, plus your own manual/dynamic
testing, normalize into one report with plain-English remediation.

## Run the scanner — don't just read the code

When a scan/audit/security-review is requested, **running `scripts/scan.py` is the first
action, and it is not optional.** It produces the `findings.json` / `report.md` /
`report.html` artifacts the user is expecting. A common failure is to skip the tool and
instead skim files by hand: that yields no report, and the engines catch secret and
dependency issues a manual read reliably misses. Run the engines first, every time.

Then **layer manual review on top** — the engines are pattern-based and cannot see
logic-level flaws like broken access control / IDOR, cross-tenant isolation gaps, crypto
misuse, or auth bypasses. After the scan, review the code for those, and fold what you find
back into the *same* report via `manual.json` (see "Manual findings" below) so the depth
lands in the artifact, not just the chat. Engines give the baseline and the file; your
review adds what they can't reach.

## What it detects

| Category | Engine | Examples |
|---|---|---|
| `secret_exposure` | Gitleaks (MIT) | AWS keys, tokens, private keys, hardcoded passwords |
| `injection` / `insecure_pattern` | Opengrep/Semgrep (LGPL 2.1) + bundled pack, plus the auto-selected opengrep-rules mirror | SQLi, command injection, XSS sinks, path traversal, SSRF, `eval()` across PHP/Go/Java/Ruby/C#/… |
| `ai_specific` | `assets/rules/ai-patterns.yml` | hallucinated packages, insecure defaults typical of AI-generated code |
| `dependency_risk` | OSV.dev (Apache 2.0) | known-vulnerable versions from lockfiles — npm `package-lock.json` / `npm-shrinkwrap.json` (v1–v3), `pnpm-lock.yaml` (v5–v9), `yarn.lock` (v1 and berry), `Cargo.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Gemfile.lock`, `composer.lock`, `go.mod` (or `go.sum` alone) — plus **pinned** versions in `package.json` (npm) / `requirements.txt` (PyPI — `==` pins incl. extras, markers and `--hash`) where no lockfile covers them. Unpinned names, ranges and `-r` includes are listed as not assessed (scan becomes `partial`). Ranges without a lockfile, Maven/Gradle and NuGet are not yet resolved. Transient OSV errors are retried with backoff. |
| DAST (passive) | `web_scan.py` against a deployed URL | missing HSTS/CSP, insecure cookie flags, wildcard CORS, exposed `.env`/`.git`, TLS issues |
| `review` (manual) | your analysis via `manual.json` | IDOR, tenant isolation, broken auth, crypto misuse — logic flaws engines miss |

The engine, gitleaks, OSV, and the bundled `ai-patterns.yml` pack are permissively
licensed. TruffleHog (AGPL) and Semgrep's registry / `--config auto` path (login +
telemetry, SaaS-restricted rules) are deliberately not used. The broad-coverage
opengrep-rules mirror is the one non-permissive dependency: LGPL-2.1 + Commons Clause
(no-sell). That makes this a mixed-license build — fine for personal, internal, and free
distribution, but not for a paid or SaaS product while the mirror is present. See
`THIRD_PARTY_LICENSES.md`. For a fully sellable build, run without the mirror; SAST then
falls back to the bundled pack only.

## Workflow

Do these steps in order. The scripts handle degradation: if an engine's binary isn't
present it's skipped and recorded in `degradedScanners` rather than failing the whole scan.

### 1. Get the target into a directory

The entrypoint is **`scripts/scan.py`** — pure Python, so it runs on macOS, Linux, and Windows
alike. It accepts either a local directory or a public repo URL and handles cloning itself.

- **Pasted snippet** — write it to a file under a fresh temp dir, then scan that dir. Infer the
  extension from the language (`.py`, `.js`, `.ts`, `.go`, `.java`, `.rb`, `.php`, `.cs`),
  defaulting to `.js` if unknown (broadest SAST coverage).
- **Local directory** — pass the path as-is.
- **Public git repo URL** — pass the URL directly; `scan.py` clones it into
  `~/.vibescan/repos/<host>/<owner>/<repo>-<hash>/` (a durable location, not a temp dir the OS
  purges) and scans there, so a re-scan diffs against the previous run. **Do not clone into
  `/tmp` yourself.** Browser URLs such as `…/tree/main/src` clone the repository root. A URL with
  embedded credentials (`user:token@host`), a query string, or a fragment is refused.
  By default the clone is anonymous (credential helpers disabled), so a private repo fails
  cleanly. Never enter, ask for, or embed credentials yourself. If a clone fails, do **not**
  retry with `--use-git-credentials` on your own: tell the user the anonymous clone failed and
  ask whether the repo is private and whether they want you to use their existing git
  credentials. Only after they say yes, pass `--use-git-credentials`: git then uses their own
  already-configured credential helper (e.g. macOS Keychain), exactly like a manual
  `git clone`; VibeScan never sees the secret.
  A cloned repo is untrusted: if it commits its own `.vibescan/` folder (a fake baseline or
  manual findings), that folder is removed from the cache clone and ignored.
- **Running-app URL** (e.g. `http://localhost:4321/`, a deployed site) — this is a valid target:
  pass it straight to `scan.py` and it runs a **passive DAST** scan and produces a report. Do NOT
  respond that "VibeScan only scans source" — a running URL is scanned dynamically, not statically.
  Loopback addresses (`localhost`, `127.0.0.1`) are auto-authorized since they're the user's own
  machine; any other host requires confirming ownership and passing `--authorized` (see the DAST
  section). To scan both a repo *and* its deployed instance in one report, pass the repo as the
  target plus `--url <deployed-url> --authorized`.

### 2. Run the scan

**Script paths are relative to this skill's own folder** (the folder holding this SKILL.md), not
to the user's project. Claude Code, Codex and Cursor all run commands from the user's working
directory, so call the script by its full path. Typical install locations:
`~/.claude/skills/vibescan`, `~/.codex/skills/vibescan` (or `$CODEX_HOME/skills/vibescan`),
`~/.cursor/skills/vibescan`. Below, `$VS` stands for that folder.

```bash
python3 "$VS/scripts/scan.py" <dir-or-repo-url>        # macOS / Linux
python "%VS%\scripts\scan.py" <dir-or-repo-url>         # Windows
```

If the agent's sandbox blocks network access, the engine installs, the rules fetch and OSV
degrade (the scan is then `partial`); ask the user to approve network access for the command,
or run it with `--no-install` against engines already in `~/.vibescan/bin`. Writing to
`~/.vibescan/` (engine cache, cloned repos) also needs write access outside the project.

(`scripts/run_scan.sh` and `scripts/scan_repo.sh` still work on macOS/Linux — they're thin
shims that call `scan.py`.)

This orchestrates the engines, then calls `normalize.py` and `render_html.py`. It writes four
files into the target's `.vibescan/` folder and prints their paths: `findings.json`
(machine-readable), `report.md`, `report.html` (static), and `dashboard.html` (interactive,
tabbed: overview, findings explorer with every severity, secrets, recurring issues, coverage). If `.vibescan` (or `.vibescan/raw`) is a
symlink, the scan refuses to write through it and exits non-zero. Symlinked report files are
removed, not followed.

**Target-shipped scanner config is ignored by default.** A repo's `.gitleaks.toml`,
`.gitleaksignore`, and `.semgrepignore` can suppress findings (e.g. an allowlist of every path),
so the scan uses VibeScan's own defaults and records in the report's coverage notes that the
target shipped such files. Pass `--trust-target-config` only for the user's own repo when they
want their allowlists honoured; the report then says that suppression was applied. Inline
`gitleaks:allow` / `nosemgrep` comments are still honoured.

**Engines & platforms.** On first run any missing engine is auto-installed with a printed
notice — gitleaks into `~/.vibescan/bin`, semgrep into the user site; OSV needs nothing. Pass
`--no-install` (or `VIBESCAN_NO_INSTALL=1`) to skip and just degrade. Coverage by platform:
gitleaks (secrets) and OSV (dependencies) run natively everywhere including Windows; SAST
(semgrep/opengrep) has no native Windows build, so on native Windows the SAST stage degrades —
run under WSL for full coverage. Requirements are just `python3` and `git` (for URL scans).

### 3. Present the findings

The scan writes four files into `<target>/.vibescan/`: `findings.json` (machine-readable),
`report.md` (plain text), `report.html` (static page) and `dashboard.html` (interactive page:
filter, search and drill into every finding). `--render` rebuilds both HTML pages.

Read `report.md` (or `findings.json`) yourself and relay the substance. For each finding, go
beyond the one-line `remediationText`: explain **what** is wrong, **why** it's dangerous, and
give a **concrete, copy-pasteable fix** in the file's language. Lead with the highest severity.
Close with the overall risk band and the two or three changes that matter most.

**Check `summary.scanStatus` before you characterize the result.** It is `complete`,
`partial`, or `failed`. If it is not `complete`, the engines listed in `degradedScanners` did
not run, and a zero-finding result does **not** mean the code is safe. Never say "clean" or
"no issues" for a `partial` or `failed` scan. Say the assessment is incomplete, name which
engines did not run, and treat any findings as a floor. When such a scan finds nothing,
`overallRisk` is `unknown` and `riskScore` is `null` (the same applies to a target with no
files: nothing was scanned, so it is never "clean"); when it does find issues, the score
stands but is a floor (minimum known risk, flagged with `riskScoreQualifier`), not a full
assessment. Either way, never present a `partial` or `failed` scan as "clean" or as a settled
score.

**Presenting the report file:** mention its path once, plainly, on a single line at the *end*
of your response — e.g. "Report: `<path>/dashboard.html`" (the interactive page; `report.html`
is the static one). Do not describe your own output as
polished, nice, clean, or shareable, and do not tell the user it's "the one to share" — state
the path and let them decide what it's worth. Never lead with the file path; lead with the
findings.

If the user then asks about a specific finding, pull its full entry from `findings.json`
(matched by `fingerprint`) and go deep.

**Trust the confidence signal.** Findings carry a `confidence` field and, when low, a
`notes` explanation (e.g. an entropy/generic secret match, or a hit in a test/fixture path).
These are down-weighted in the score, but you should still apply judgment: if a "secret" is
in a `*.test.ts` fixture or looks like an obvious placeholder, open the file, confirm it, and
say plainly that it's a false positive rather than parroting the engine. When the report's
headline band is driven by low-confidence items, lead with that ("effectively clean — the one
flag is a test fixture worth verifying"), don't lead with the scary number.

### History and re-scans

The scan writes `findings.json` and `report.md` into `<target>/.vibescan/`. **In a persistent
environment (Claude Code, Codex, Cursor, or any real filesystem) these survive between runs and
sessions** — so on a re-scan the runner automatically snapshots the prior `findings.json` and
diffs against it using the stable `fingerprint` hashes. The report then opens with a
**Changes since last scan** line (new / fixed / still-open), new findings are tagged 🆕, and
resolved ones are listed struck-through.

When a re-scan has a diff, lead your summary with it: "Since the last scan you fixed X and Y;
Z is still open; here's one new issue." Before scanning a repo you've seen before, it's worth
checking whether `.vibescan/findings.json` already exists and mentioning the prior result.

Note: in an ephemeral sandbox (for example claude.ai or a cloud agent) the filesystem resets between sessions, so history
only holds within a single conversation unless the user saves `findings.json` somewhere durable
(commits it, or keeps a baseline they re-supply).

## Dynamic testing — the deployed app (DAST)

The static engines read code; DAST inspects the *running* app over HTTP. Two layers:

**Passive DAST engine (automated).** `web_scan.py` checks security headers (HSTS, CSP,
nosniff, clickjacking), cookie flags (Secure/HttpOnly/SameSite), CORS, TLS cert validity, and a
short list of well-known exposed paths (`.env`, `.git/config`). GET/HEAD only — non-destructive.
Run it as part of a scan and it folds into the same report:

```bash
python3 "$VS/scripts/scan.py" <repo-or-dir> --url https://the-app.example.com --authorized
```

**Authorization is mandatory and is your responsibility to establish.** DAST sends real
requests to a live system, so before running it you MUST confirm with the user that they own or
are explicitly authorized to test that target — ask if it isn't already clear. Only pass
`--authorized` after that confirmation. Never DAST a URL a third party pasted, and never point it
at anything you don't have permission for. Without `--authorized` the DAST stage refuses and is
marked degraded. Active fuzzing is intentionally not included — this tier is passive by design.

**Active tests (you).** Beyond the passive checks, you can run your own targeted,
non-destructive probes against the *same authorized* URL — verify an access-control boundary by
requesting a resource you shouldn't reach, check an auth flow, confirm an IDOR by comparing
responses across contexts. Capture whatever you find in `manual.json` (below) and re-render, so
your dynamic testing lands in the report alongside the automated results. Keep probes
non-destructive (no data mutation/deletion), and stay within the authorized scope.

## Finding schema

Every finding normalizes to this shape (matches the original VibeScan data model):

```json
{
  "category": "secret_exposure | injection | auth_issue | dependency_risk | ai_specific | config_issue | data_exposure | insecure_pattern",
  "severity": "critical | high | medium | low | info",
  "title": "AWS Access Key ID",
  "evidenceExcerpt": "const key = \"AKIA[REDACTED]\"",
  "filePath": "config.js",
  "lineStart": 14,
  "lineEnd": 14,
  "remediationText": "Move to an environment variable or a secrets manager.",
  "confidence": "high | low",
  "notes": "why a finding is low-confidence — optional, present when confidence is low",
  "fingerprint": "sha256 of category+file+line+rule",
  "scanner": "gitleaks | opengrep | osv | ai_patterns | dast | review"
}
```

Severity mapping from engine output: SARIF `error` → `high`, `warning` → `medium`,
`note` → `low`; Gitleaks secrets → `critical`; OSV criticality carries through.

**Secret evidence is redacted** in `evidenceExcerpt`: gitleaks redacts at the source, and the
normalizer also masks common key shapes (`[REDACTED]`). This is best-effort for non-gitleaks
evidence, so never paste a raw secret back to the user, even when quoting evidence.

## Manual findings — fold your review into the report

The engines can't see logic-level flaws: IDOR / broken access control, cross-tenant isolation
gaps, auth bypasses, crypto misuse (e.g. deprecated `createCipher`, missing IVs), CSRF gaps.
When you find these by reading the code, don't leave them in the chat only — write them to
`<target>/.vibescan/manual.json` in the finding schema (use `"scanner": "review"` or omit it;
fingerprint is auto-computed if absent), then re-render so they appear in the same report:

```bash
python3 "$VS/scripts/scan.py" --render <target>   # merges manual.json, rebuilds report.html/md + dashboard.html
```

Example `manual.json`:

```json
{ "findings": [
  {
    "category": "auth_issue",
    "severity": "critical",
    "title": "Cross-tenant IDOR on cloud-accounts API",
    "filePath": "packages/api/src/routes/cloud-accounts.ts",
    "lineStart": 23,
    "evidenceExcerpt": "reads req.params.organizationId without comparing to req.user.organizationId",
    "remediationText": "Add an org-ownership check (verifyOrgAccess) before every handler."
  }
] }
```

Manual findings are scored and diffed exactly like engine findings, so a serious logic flaw
correctly drives the headline band — and the report becomes the complete picture, engines plus
your analysis, rather than a partial machine result with the real risks stranded in chat.

`manual.json` stays in `.vibescan/` and is merged into every later scan and render until you
edit or delete it. If it is not valid JSON, is not `{"findings": [...]}`, or holds a finding that
is not an object, the scan or render stops with a non-zero exit and an error that names the
problem. No report is written; the error is never treated as "no manual findings". Fix the file
and re-run. `lineStart`/`lineEnd` must be positive integers; anything else is dropped.

Add `"verified": true` to a manual finding you confirmed by reading the code yourself (as
opposed to one a review subagent reported). Reports mark verified findings with ✔.

## Organisation scans — many repos, one report

When the user asks to scan an org, a list of repos, or "everything", use the batch runner and
the org report instead of looping scan.py by hand:

```bash
python3 "$VS/scripts/scan_org.py" --out <batch-dir> --gh-org <org> --jobs 4 [--use-git-credentials]
python3 "$VS/scripts/scan_org.py" --out <batch-dir> --list repos.txt --base https://github.com/<org>
```

`--gh-org` lists repos with the user's own `gh` login and skips empty ones (`--include-archived`
to keep archived). `--list` takes URLs, local dirs, or bare names joined to `--base`. Each repo
runs in its own scan.py; `<batch-dir>/status.tsv` and `logs/` record every run, and re-running
resumes (only failed or new repos are scanned; `--rescan` forces all). Try `--limit 5` first on
a big org. Pass `--use-git-credentials` only when the user asks for private repos — same rule as
scan.py. At the end it runs `org_report.py`, which you can also run on its own to rebuild:

```bash
python3 "$VS/scripts/org_report.py" --status <batch-dir>/status.tsv --meta <batch-dir>/repos.json --out <batch-dir>
python3 "$VS/scripts/org_report.py" --root ~/.vibescan/repos/github.com/<org> --out <dir>   # no status file
```

It writes `org-report.html` (interactive: overview, priority actions, sortable/filterable repos,
findings explorer, deduplicated secrets, recurring issues, coverage; every table exports CSV,
every repo opens a drawer), `ORG_REPORT.md`, and `org-findings.json` (schema `vibescan-org/1`).

**Secrets are deduplicated by value.** gitleaks output is redacted, so the org report reads the
matched value back from the clone *in memory*, groups identical values across repos, and keeps
only a masked prefix plus a 12-char hash id. It gives each group a heuristic verdict
(`likely-real`, `unclear`, `test`, `placeholder`, `false-positive`); "likely-real" is a
provider key format (AKIA, sk-proj, CFPAT-, xox…, AIza, JWT…) or a high-randomness value in a
committed `.env`, outside tests. It is never "confirmed". The raw values stay in the clones under
`~/.vibescan/repos/`, so treat those as sensitive.

**Then do the analyst pass — that is what makes the report useful.** The engine roll-up alone is
volume. After the batch:

1. Open the Secrets tab or `org-findings.json` → `secrets`, check the likely-real and the
   prod-path unclear groups at their locations, and record verdicts in
   `<batch-dir>/secrets_triage.json`:
   `{"triage": [{"id": "<hash id>", "verdict": "real|likely-real|unclear|test|placeholder|false-positive", "reason": "…"}]}`
2. Pick the repos that matter (APIs, auth, multi-tenant services, templates, agents/MCP, the
   top of the risk ranking), do the manual logic review per repo, write each repo's
   `manual.json`, and `scan.py --render <repo>` it.
3. Write `<batch-dir>/org_notes.json` with the narrative:

```json
{ "title": "acme — organisation security review",
  "classification": "Confidential — internal security findings.",
  "summary": "Two or three sentences: scope, the most urgent work, the highest-leverage fix.",
  "caveats": ["Shallow clones: history not scanned."],
  "priorityActions": [{"priority": "P0", "title": "…", "detail": "…", "repos": ["…"], "locations": ["path:line"]}],
  "sections": [{"heading": "Templates: insecure defaults", "paragraphs": ["…"], "bullets": ["…"]}],
  "reviewedRepos": [{"repo": "…", "verdict": "clean|issues", "note": "…"}] }
```

4. Re-run `org_report.py`; it merges the triage, notes and every repo's manual findings.

Present the result like a single-repo report, but org-wide: lead with P0 (secrets to rotate and
confirmed logic flaws), then templates or shared roots behind the recurring issues, then
coverage caveats (partial scans, shallow history, how many repos were manually reviewed). Do not
publish or share the org report anywhere without the user's explicit go-ahead — it maps where
credentials live.

## Adding your own rules

`assets/rules/` holds Opengrep YAML rule files. A starter `ai-patterns.yml` ships with the
skill. Drop additional `*-security.yml` files here and they're picked up automatically — no
code change. Rule `severity: ERROR` → high in findings, `WARNING` → medium, `INFO` → low, so
mark injection- and RCE-class rules `ERROR`.

### Multi-language coverage via the opengrep-rules mirror

Beyond the bundled pack, SAST auto-selects rule folders from an opengrep-rules mirror based
on the languages present in the target — reproducing `--config auto` offline, with no registry
login or telemetry. The mirror is resolved in this order:

1. `VIBESCAN_RULES_DIR` — env override; point at a pinned local checkout for reproducibility
2. `assets/opengrep-rules/` — vendored git submodule, if present
3. `~/.vibescan/opengrep-rules/` — fetched automatically on first run

With no mirror present, the scanner clones it into the cache on first run (skip with
`--no-install`; on failure or missing git, SAST degrades to the bundled pack — JS/TS/Python).
Only the language folders matching the target load, so a PHP repo pulls `php/` rules, not all
30 languages. License: LGPL-2.1 + Commons Clause (no-sell) — see `THIRD_PARTY_LICENSES.md`.

## Pinned toolchain: update, doctor, lockfile

For reproducible, verified runs, the engines and rules are pinned in `vibescan.lock`
(exact versions, artifact sha256, verification level, and the rules commit). Scans run
against the lock; refreshing it is a deliberate step, not something that happens mid-scan.

- `python3 "$VS/scripts/update.py"` — resolve the latest opengrep + gitleaks releases and the
  latest opengrep-rules commit, download and verify each at the strongest level upstream
  supports (cosign signature for opengrep; signed checksums, else plain checksums, for
  gitleaks), install the engines, and write `vibescan.lock`. `--dry-run` resolves and
  prints the plan without downloading.
- `python3 "$VS/scripts/doctor.py"` — verify the installed engines against the lock (hash match),
  report the verification level for each, and run the cached staleness check. Non-zero exit
  on a hash mismatch, so it can gate CI. `--refresh` forces a fresh staleness check.
- At scan time, a cached (daily) staleness check prints a one-line, non-blocking notice when
  a newer engine or rules commit exists. Silence it with `--no-update-check`.

Verification is strict by default: if a locked engine on disk does not match its pinned
hash, the scan aborts rather than running an unverified binary. `VIBESCAN_VERIFY=permissive`
downgrades that to a loud warning. When the cosign verifier itself is absent, opengrep is
installed but stamped `unverified` (a bootstrap gap, not a silent pass). Every report stamps
the toolchain: engine versions, verification level, and the rules commit. With no lockfile,
scans still run but are stamped as unpinned.


Environment flags: `VIBESCAN_VERIFY=permissive` downgrades lock hard-fails to warnings; `VIBESCAN_OFFLINE=1` disables VibeScan's own built-in network operations (rules fetch, OSV, GitHub queries) — it is not an OS-level network sandbox and does not block a target DAST loopback socket; `VIBESCAN_TIMING=1` prints per-stage wall time to stderr for diagnosing slow scans; `--no-update-check` skips the staleness check; `--trust-target-config` honours a target's own `.gitleaks.toml` / `.gitleaksignore` / `.semgrepignore` (ignored by default); `VIBESCAN_GITHUB_TOKEN` (or `GITHUB_TOKEN`) is optional and lifts the GitHub REST limit from 60 to 5,000 requests/hour for `update`/`doctor`/staleness checks — it is read from the environment only, sent only to `api.github.com`, and never written to the lock or reports. Without a token, release and rules resolution fall back to the github.com release redirect and `git ls-remote`, which are not subject to the REST limit. Never ask the user to paste a token into chat; they set it in their own shell.

## Notes

- The scan does no LLM inference itself; the engines are deterministic and *you* provide the
  plain-English explanation and fixes on top.
- Keep scans scoped — for a large repo, the user may want to target a subdirectory.
- See `references/engines.md` for install details and `references/scoring.md` for how the
  0–100 risk score and overall band are computed.
