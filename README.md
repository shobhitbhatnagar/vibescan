# VibeScan — a security-scanning skill for Claude Code, Codex and Cursor

> **Installing:** in Claude, upload `vibescan.skill` from the [releases](../../releases). For
> Codex or Cursor, run `bash install.sh --codex` / `--cursor` from a checkout (see below).

A self-contained agent skill for Claude, OpenAI Codex and Cursor that scans code for exposed
secrets, injection and other insecure patterns, AI-generated ("vibe-coded") anti-patterns,
and known-vulnerable dependencies — then returns findings with severity, evidence, and
plain-English fixes. It can also passively check a running app (DAST), and roll up a whole
GitHub organisation into one interactive report. No hosted service, no account: everything
runs locally using open-source engines.

**Current version: 0.4.3** — see [`RELEASE_NOTES.md`](RELEASE_NOTES.md).

## What's new in 0.4.3

- **Interactive dashboard for every scan.** A single-repo scan now also writes
  `<target>/.vibescan/dashboard.html`: the same tabbed page as the org report (overview, priority
  actions, findings explorer, secrets, recurring issues, coverage), but scoped to one repo and
  holding every finding at every severity. Rebuild it any time with `scan.py --render <target>`,
  or directly with `scripts/org_report.py <target> --single --out <target>/.vibescan`.

## What's new in 0.4.2

- **Runs in Codex and Cursor as well as Claude.** All three read the same `SKILL.md` folder.
  `bash install.sh --codex`, `--cursor` or `--all` puts it in the right place, and SKILL.md
  now calls the scripts by the skill's own path, so it works from any project folder.

## What's new in 0.4.1

- **More dependency ecosystems.** OSV now reads `pnpm-lock.yaml` (v5–v9), `yarn.lock` (v1 and berry), `Cargo.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Gemfile.lock`, `composer.lock`, `go.mod` (or `go.sum` alone), as well as npm and PyPI.
- **OSV retries.** Timeouts, rate limits and 5xx are retried with backoff, so a flaky network
  no longer leaves a scan `partial`.

## What's new in 0.4.0

- **Organisation reports.** `scripts/scan_org.py` scans a whole GitHub org or a list of repos
  in parallel (with resume), then `scripts/org_report.py` builds one interactive, self-contained
  `org-report.html` plus `ORG_REPORT.md` and `org-findings.json`.
- **Secrets deduplicated across repos.** The same key committed in ten repos is one group, with
  a heuristic verdict (likely-real / unclear / test / placeholder / false-positive). Only a
  masked prefix and a hash id ever reach the report.
- **Secret undercount fixed.** Redacted gitleaks hits in one file used to collapse into a single
  finding. The first re-scan after upgrading shows those fingerprints as changed once.

Since 0.3.0 the scanner has also gained npm lockfile support, batched OSV queries, an opt-in for
private repos (`--use-git-credentials`), and a hardening pass (symlink-safe output, target
scanner config ignored by default, report-injection fixes, exact DAST loopback check).

## What it uses

| Category | Engine | License |
|---|---|---|
| Secrets | Gitleaks | MIT |
| SAST (injection, XSS, etc.) | Opengrep / Semgrep engine + bundled `ai-patterns.yml` | LGPL 2.1 (engine); bundled pack is original |
| SAST (multi-language, auto-selected) | opengrep-rules mirror | LGPL 2.1 + Commons Clause (no-sell) |
| Dependency vulnerabilities | OSV.dev API (npm, pnpm, yarn, PyPI incl. poetry/uv/Pipfile, Cargo, Go, RubyGems, Packagist) | Apache 2.0 |
| Passive DAST | `scripts/web_scan.py` (headers, TLS, cookies, CORS, exposed paths) | MIT |

TruffleHog (AGPL) and Semgrep's registry / `--config auto` path (login + telemetry) are
intentionally avoided. The opengrep-rules mirror carries a Commons Clause (no-sell) — this is a
mixed-license build. See `THIRD_PARTY_LICENSES.md`.

## Install as a skill

Download `vibescan.skill` from the [releases](../../releases) and click **Save skill** in
Claude, or add the folder to your skills directory. Then just ask Claude things like:

- "Scan this code for security issues: …"
- "Security-review the repo https://github.com/OWASP/NodeGoat"
- "Check my project for hardcoded secrets and vulnerable dependencies"
- "Scan every repo in my GitHub org and give me one report"

### Claude Code (put it on disk directly)

Account-skill sync into a Claude Code container can be flaky — if a session reports the skill
isn't found, install it on disk yourself, which always works:

```bash
git clone https://github.com/shobhitbhatnagar/vibescan ~/.claude/skills/vibescan
# or, from a checkout of this repo:
bash install.sh
```

Then run "scan" in that session. (If your Code environment lists skills under a different path,
point `install.sh` at it: `bash install.sh /that/path/.claude/skills`.)

### OpenAI Codex

```bash
bash install.sh --codex        # -> ${CODEX_HOME:-~/.codex}/skills/vibescan
```

Start a new Codex session and ask: `Use $vibescan to scan this repo`. Naming the skill with
`$vibescan` is the reliable way to invoke it. Codex drops skill descriptions from the model's
context when many skills are installed, and then it won't pick VibeScan on its own.

Codex's sandbox blocks network access by default, so engine installs, the rules fetch and OSV
need either approval when prompted or network access for the session, for example:

```bash
codex -c sandbox_workspace_write.network_access=true --add-dir ~/.vibescan
```

If your Codex setup also uses a domain allowlist, allow `api.osv.dev`, `github.com` and
`objects.githubusercontent.com`. Without network access the scan still runs, but it is marked
`partial` and says the dependency check didn't run.

### Cursor

```bash
bash install.sh --cursor       # -> ~/.cursor/skills/vibescan
```

Open a new Agent chat and ask for a security scan (or mention VibeScan). Cursor's agent runs
the scanner in its terminal; approve the command when asked.

### All three at once

```bash
bash install.sh --all
```

## Run standalone

Cross-platform — runs anywhere Python does (macOS, Linux, Windows):

```bash
python3 scripts/scan.py <dir-or-repo-url>        # macOS / Linux
python scripts\scan.py  <dir-or-repo-url>        # Windows
# writes <target>/.vibescan/findings.json, report.md, report.html, dashboard.html
```

A repo URL is cloned durably into `~/.vibescan/repos/<name>/` and re-scans diff against the
previous run. (`scripts/run_scan.sh` / `scan_repo.sh` remain as macOS/Linux shims.)

Useful flags:

| Flag | What it does |
|---|---|
| `--url <app> --authorized` | add a passive DAST pass against a deployed app you own (loopback needs no `--authorized`) |
| `--use-git-credentials` | clone a private repo with **your own** git credential helper; VibeScan never sees the credential |
| `--render <target>` | rebuild the report, merging your `manual.json` review findings |
| `--trust-target-config` | honour the repo's own `.gitleaks.toml` / `.semgrepignore` (ignored by default) |
| `--no-install` | don't auto-install missing engines; degrade instead |

Credential URLs (`https://user:token@…`) are refused. `VIBESCAN_GITHUB_TOKEN` / `GITHUB_TOKEN`,
if set, is used only to raise the GitHub API limit for `update.py` and is never written anywhere.

**Platform coverage:** gitleaks (secrets) and OSV (dependencies) run natively everywhere,
including Windows; SAST (semgrep/opengrep) has no native Windows build, so on native Windows the
SAST stage degrades — use WSL for full coverage. Only `python3` and `git` are required.

Engines auto-install on first run (with a notice) — missing ones degrade gracefully and the
report says so (`scanStatus: partial`, never "clean"). See
[`references/engines.md`](references/engines.md).

## Scan a whole organisation

```bash
# every non-empty repo in an org (uses your own `gh` login)
python3 scripts/scan_org.py --out ./acme-scan --gh-org acme --jobs 6

# or a list of URLs, local dirs, or bare names joined with --base
python3 scripts/scan_org.py --out ./acme-scan --list repos.txt \
    --base https://github.com/acme --use-git-credentials
```

- Writes `status.tsv` and per-repo `logs/` into `--out`, and resumes: re-running skips repos
  that already succeeded (`--rescan` forces them). `--limit N` does a trial run.
- Finishes by building `org-report.html`, `ORG_REPORT.md` and `org-findings.json` in `--out`.
  Rebuild them any time with `python3 scripts/org_report.py --status <out>/status.tsv --out <out>`.
- The HTML report is a single file with a strict CSP and no external requests. Tabs: overview,
  priority actions, repos (sortable, filterable, with a per-repo drawer), findings explorer,
  deduplicated secrets, recurring issues, and coverage & method. Every table exports CSV.
- Add your analysis by dropping these into `--out` before rebuilding:
  - `org_notes.json` — summary, caveats, P0/P1 priority actions, sections, reviewed-repo verdicts
  - `secrets_triage.json` — override a secret group's verdict by id

Treat the org report as confidential: it lists where real secrets live. The plaintext values
stay only in the cloned sources under `~/.vibescan/repos/` — protect or delete that folder.

## Trustworthy severity

How the headline risk band avoids false alarms:

- **Secret confidence tiering** — named-provider matches (AWS, Stripe, GitHub, private keys)
  are critical; entropy/generic matches are medium and flagged **⚠️ verify**.
- **Path awareness** — findings in `test/`, `fixtures/`, `spec/`, `examples/` and `*.test.*`
  files are down-weighted one level, since they're rarely production risk.
- **Honest headline** — when the score is driven entirely by low-confidence items, the report
  says so up front instead of leading with a scary number.
- **Coverage honesty** — if an engine didn't run, the scan is `partial` and a zero-finding
  result is `unknown`, not clean.
- **Manual review folded in** — logic flaws you find (IDOR, tenant isolation, crypto misuse) go
  in `.vibescan/manual.json` and are scored and diffed like engine findings; mark confirmed ones
  `"verified": true`.

## Pinned toolchain

Engines and rules are pinned in `vibescan.lock` (versions, sha256, verification level, rules
commit).

```bash
python3 scripts/update.py      # resolve latest, verify (cosign / checksums), rewrite the lock
python3 scripts/doctor.py      # verify installed engines against the lock; non-zero on mismatch
```

A locked engine that doesn't match its hash aborts the scan (`VIBESCAN_VERIFY=permissive`
downgrades that to a warning). Every report stamps the toolchain it ran with.

## Custom rules

Drop additional Opengrep/Semgrep `*.yml` files into `assets/rules/` — they're picked up
automatically. Rule `severity: ERROR` maps to high, `WARNING` to medium, `INFO` to low.
Multi-language coverage beyond this pack comes from the auto-selected opengrep-rules mirror
(see License).

## Tests

```bash
python3 tests/e2e_test.py      # 60 hermetic tests (fake secrets only); live cases need network
python3 tests/validate.py      # reproducible validation bundle against public targets
```

## License

VibeScan's own code and the bundled `ai-patterns.yml` pack are MIT (see `LICENSE`). The
scanner also uses the opengrep-rules mirror for multi-language SAST, which is LGPL 2.1 +
Commons Clause (no-sell); it is fetched at runtime into `~/.vibescan/` or vendored as a
submodule. This makes the project mixed-license: fine for personal, internal, and free use,
but not for a paid or SaaS product while the mirror is present. Full terms and the notice
requirement are in `THIRD_PARTY_LICENSES.md`. For a fully MIT/sellable build, run without the
mirror and SAST falls back to the bundled pack only.
