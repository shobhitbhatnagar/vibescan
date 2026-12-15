#!/usr/bin/env python3
"""Roll many per-repo VibeScan results up into one organisation report.

Inputs (any mix):
  --root DIR       every DIR/*/.vibescan/findings.json (e.g. ~/.vibescan/repos/github.com/<org>)
  --status FILE    status.tsv from scan_org.py (repo, rc, seconds, findings path); failed rows listed
  TARGET ...       individual scanned directories

Writes into --out:
  org-findings.json   machine-readable roll-up (schema vibescan-org/1)
  ORG_REPORT.md       written report
  org-report.html     interactive page (single file, no network)

Analyst input, all optional and read from --out unless given:
  org_notes.json        narrative: summary, priority actions, caveats, sections, reviewed repos
  secrets_triage.json   verdicts for deduplicated secrets, by secret id

Secret values are read only to hash them for deduplication. Outputs carry a masked prefix
and a short hash id, never the value.
"""
import argparse
import collections
import datetime
import hashlib
import html as _html
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from normalize import md_code, md_text, rel, safe_write  # noqa: E402

SCHEMA = "vibescan-org/1"
SEVS = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVS)}
BANDS = ["critical", "high", "medium", "low", "clean", "unknown"]
VERDICTS = ["real", "likely-real", "unclear", "test", "placeholder", "false-positive"]
FP_VERDICTS = {"test", "placeholder", "false-positive"}
SCANNER_RANK = {"review": 0, "gitleaks": 1, "osv": 2, "opengrep": 3, "semgrep": 3, "ai_patterns": 3, "dast": 2}
HASH_SUFFIX = re.compile(r"-[0-9a-f]{8}$")

TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|__mocks__|spec|specs|fixtures?|mocks?|e2e|cypress|testdata|"
                       r"test-data|stubs?|examples?|samples?|demo)(/|$)|\.(test|spec|stories)\.[a-z]+$", re.I)
DOC_PATH = re.compile(r"(\.md|\.mdx|\.rst|\.txt|\.example|\.sample|\.template|\.dist|\.tpl)$|"
                      r"(^|/)(docs?|README)[^/]*($|/)|\.env\.(example|sample|template|dist)$", re.I)
PLACEHOLDER_VAL = re.compile(r"example|sample|dummy|placeholder|changeme|change_me|your[_-]|replace|"
                             r"redacted|fake|mock|test|xxxx|\*\*\*|<[^>]*>|\{\{|\$\{|%s|0000|1234|abcd", re.I)
PLACEHOLDER_KEY = re.compile(r"\.\.\.|xxxx|\*\*\*|<[^>]*>|\{\{|\$\{|your[_-]|placeholder|redacted", re.I)
PROD_PATH = re.compile(r"(^|/|[-_.])(prod|production|live|release|deploy|deployment|k8s|kube|kubeconfigs?|helm|"
                       r"terraform|infra|\.github/workflows|\.env(\.local|\.production)?)($|/|[-_.])", re.I)
STRONG_RULE = re.compile(r"aws|gcp|azure|private-key|stripe|github|gitlab|slack|openai|anthropic|twilio|"
                         r"sendgrid|shopify|jwt|npm|pypi|okta|algolia|contentful|datadog|heroku|supabase", re.I)


# ----------------------------------------------------------------------------- inputs
def repo_name(target):
    return HASH_SUFFIX.sub("", Path(target).name)


def repo_url(target):
    """https://host/owner/repo for a VibeScan cache clone, or the clone's origin, else None."""
    p = Path(target).resolve()
    parts = p.parts
    if "repos" in parts:
        i = len(parts) - 1 - parts[::-1].index("repos")
        rest = parts[i + 1:]
        if len(rest) == 3:
            return f"https://{rest[0]}/{rest[1]}/{HASH_SUFFIX.sub('', rest[2])}"
    cfg = p / ".git" / "config"
    try:
        m = re.search(r'\[remote "origin"\][^\[]*?url\s*=\s*(\S+)', cfg.read_text(errors="replace"))
    except OSError:
        return None
    if not m:
        return None
    u = m.group(1)
    u = re.sub(r"^git@([^:]+):", r"https://\1/", u)
    u = re.sub(r"\.git$", "", u)
    u = re.sub(r"//[^/@]+@", "//", u)  # never carry credentials
    return u if u.startswith("https://") else None


def head_sha(target):
    g = Path(target) / ".git"
    try:
        head = (g / "HEAD").read_text().strip()
    except OSError:
        return None
    if not head.startswith("ref:"):
        return head if re.fullmatch(r"[0-9a-f]{40}", head) else None
    ref = head[4:].strip()
    try:
        return (g / ref).read_text().strip()
    except OSError:
        pass
    try:
        for line in (g / "packed-refs").read_text().splitlines():
            if line.endswith(" " + ref):
                return line.split()[0]
    except OSError:
        pass
    return None


def load_json(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def collect_targets(args):
    targets, failed = {}, []
    for root in args.root or []:
        for d in sorted(Path(root).expanduser().iterdir()):
            if (d / ".vibescan" / "findings.json").is_file():
                targets[str(d)] = None
    if args.status:
        for line in open(args.status):
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4 or parts[0] == "repo":
                continue
            name, rc, _secs, path = parts[:4]
            if path and Path(path).is_file():
                targets[str(Path(path).parent.parent)] = name
            else:
                failed.append({"repo": name, "rc": rc})
    for t in args.targets:
        if (Path(t) / ".vibescan" / "findings.json").is_file():
            targets[str(Path(t))] = None
        else:
            failed.append({"repo": repo_name(t), "rc": "no findings.json"})
    # a repo that failed once but later succeeded is not failed
    ok = {n or repo_name(t) for t, n in targets.items()}
    failed = [f for f in {f["repo"]: f for f in failed}.values() if f["repo"] not in ok]
    return targets, failed


def load_meta(path):
    """gh repo list --json name,isArchived,visibility,... output, keyed by name."""
    if not path:
        return {}
    data = load_json(path) or []
    return {r.get("name"): r for r in data if isinstance(r, dict)}


# ----------------------------------------------------------------------------- secrets
def mask(value):
    v = str(value or "")
    if v.startswith("-----BEGIN"):
        return "-----BEGIN…PRIVATE KEY****"
    v = v.strip().lstrip("-")
    keep = min(4, len(v) // 4)
    return (v[:keep] + "****") if v else "****"


def auto_verdict(rule, value, files):
    """Heuristic first pass. Returns (verdict, reason). Only an analyst assigns 'real'."""
    v = str(value or "")
    if v.startswith("unreadable:"):
        return "unclear", "value could not be read back from the clone — open the location to judge"
    if len(v) < 8:
        return "false-positive", "match too short to be a credential"
    if v.startswith("-----BEGIN"):
        body = v.split("-----", 3)[-1]
        if len(body) < 64 or PLACEHOLDER_KEY.search(body):
            return "placeholder", "private-key header with a short or templated body"
    elif PLACEHOLDER_VAL.search(v) or len(set(v)) <= 4:
        return "placeholder", "value looks like a placeholder or dummy"
    if all(TEST_PATH.search(f) for f in files):
        return "test", "only in test, fixture or example paths"
    if all(DOC_PATH.search(f) for f in files):
        return "placeholder", "only in docs or example config"
    generic = bool(re.search(r"generic|entropy", rule, re.I))
    if generic and (WORDY.fullmatch(v) or _entropy(v) < 3.0):
        return "false-positive", "generic match on a plain word or low-randomness value"
    if WORDY.fullmatch(v):
        return "false-positive", "matched text is a plain identifier or word, not a credential"
    if FORMATTED_RULE.search(rule) and not KNOWN.fullmatch(v):
        return "unclear", "provider rule fired but the value does not fit that provider's format — often a match inside other text"
    if KNOWN.fullmatch(v):
        return "likely-real", "matches the provider's key format in non-test code — confirm and rotate"
    if any(ENV_FILE.search(f) for f in files) and _entropy(v) >= 3.5 and len(v) >= 16:
        return "likely-real", "high-randomness value in a committed .env file — confirm and rotate"
    if STRONG_RULE.search(rule) and not generic:
        return "likely-real", "provider-specific format in non-test code — confirm and rotate"
    return "unclear", "generic/entropy match — needs a human look"


TOKEN = re.compile(r"[A-Za-z0-9_\-+/=.:]{8,}")
# provider formats: when one appears in the matched span, it is the secret
KNOWN = re.compile(r"(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{30,}|"
                   r"github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_\-]{20}|xox[abposr]-[A-Za-z0-9\-]{10,}|"
                   r"https://hooks\.slack\.com/[A-Za-z0-9/_\-]+|AIza[A-Za-z0-9_\-]{35}|"
                   r"sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}|"
                   r"CFPAT-[A-Za-z0-9_\-]{20,}|eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}|"
                   r"IQoJb3JpZ2lu[A-Za-z0-9+/=]{40,}|tpuf_[A-Za-z0-9]{20,}|"
                   r"-----BEGIN[A-Z ]*PRIVATE KEY-----")
FORMATTED_RULE = re.compile(r"^(aws-access-token|github-|gitlab-pat|slack-|gcp-api-key|openai|jwt$|private-key|stripe)", re.I)
ENV_FILE = re.compile(r"(^|/)\.env(\.(local|production|prod|staging|dev|development))?$", re.I)
WORDY = re.compile(r"[A-Za-z]+(?:[-_.][A-Za-z]+)*")
MAX_READ = 64 << 20
_line_cache = {}


def _entropy(v):
    import math
    n = len(v)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(v).values()) if n else 0.0


def pick_token(span):
    """Choose the credential inside a gitleaks match span: a known provider format if present,
    else the most random-looking token after the last assignment (generic rules match
    `key = "value"`), skipping plain words like identifiers or prose."""
    k = KNOWN.search(span)
    if k:
        return k.group(0)
    tail = re.split(r"[:=]\s*|\s=>\s*", span)
    tail = tail[-1] if len(tail) > 1 and len(tail[-1].strip(" '\"`,;")) >= 8 else span
    toks = [t.strip("=:'\"`.,;-") for t in TOKEN.findall(tail)]
    toks = [t for t in toks if len(t) >= 8]
    if not toks:
        return span.strip(" '\"`,;")
    real = [t for t in toks if not WORDY.fullmatch(t)] or toks
    return max(real, key=lambda t: (_entropy(t) * min(len(t), 40), len(t)))


def source_secret(target, h):
    """gitleaks runs with --redact, so recover the matched span from the source file (in memory
    only) and take its longest token as the secret. Returns '' when the file can't be read."""
    path, line = h.get("File") or "", h.get("StartLine")
    if not path or not isinstance(line, int) or line < 1:
        return ""
    full = path if os.path.isabs(path) else os.path.join(target, path)
    root = os.path.realpath(target)
    real = os.path.realpath(full)
    if not real.startswith(root + os.sep) or os.path.islink(full):
        return ""
    lines = _line_cache.get(real)
    if lines is None:
        try:
            if os.path.getsize(real) > MAX_READ:
                return ""
            with open(real, errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            return ""
        _line_cache.clear()
        _line_cache[real] = lines
    if line > len(lines):
        return ""
    text = lines[line - 1]
    sc, ec = h.get("StartColumn") or 1, h.get("EndColumn") or len(text)
    # gitleaks columns are shifted by one: the match is text[StartColumn-2 : EndColumn-1]
    end = ec - 1 if h.get("EndLine") in (None, line) else len(text)
    span = text[max(0, sc - 2): max(end, sc - 1)] or text
    tok = pick_token(span)
    if tok.startswith("-----BEGIN"):
        # the header is identical for every key: identify the key by its body instead
        rest = text[max(0, sc - 2):].split("-----", 2)[-1]   # single-line / escaped "\n" keys
        body = []
        if "-----END" not in rest:
            for x in lines[line:line + 60]:
                if "-----END" in x:
                    break
                body.append(x.strip())
        else:
            rest = rest.split("-----END")[0]
        tok = tok + ("".join(body) or rest)
    return tok


def secret_groups(repo_rows, triage):
    groups = {}
    for r in repo_rows:
        r["secretHits"] = 0
        raw = load_json(Path(r["_target"]) / ".vibescan" / "raw" / "gitleaks.json") or []
        for h in raw if isinstance(raw, list) else []:
            if not isinstance(h, dict):
                continue
            val = h.get("Secret") or ""
            if not val or val == "REDACTED" or "REDACTED" in str(h.get("Match", "")):
                val = source_secret(r["_target"], h)
            if not val:
                val = f"unreadable:{h.get('Fingerprint') or (h.get('File'), h.get('StartLine'), h.get('RuleID'))}"
            sid = hashlib.sha256(str(val).encode()).hexdigest()[:12]
            f = rel(r["_target"], h.get("File", ""))
            g = groups.setdefault(sid, {"id": sid, "rule": h.get("RuleID") or "secret", "masked": "(unreadable)" if val.startswith("unreadable:") else mask(val),
                                        "occurrences": 0, "repos": [], "locations": [], "_files": [],
                                        "_val": val})
            g["occurrences"] += 1
            r["secretHits"] += 1
            if r["name"] not in g["repos"]:
                g["repos"].append(r["name"])
            g["_files"].append(f)
            if len(g["locations"]) < 25:
                g["locations"].append({"repo": r["name"], "file": f, "line": h.get("StartLine"),
                                       "url": blob_url(r, f, h.get("StartLine"))})
    out = []
    for g in groups.values():
        files = g.pop("_files")
        verdict, reason = auto_verdict(g["rule"], g.pop("_val"), files)
        g["prodPath"] = any(PROD_PATH.search(f) for f in files)
        g["verdict"], g["reason"], g["verdictSource"] = verdict, reason, "auto"
        t = triage.get(g["id"])
        if t:
            g["verdict"] = t.get("verdict") if t.get("verdict") in VERDICTS else g["verdict"]
            g["reason"] = str(t.get("reason") or g["reason"])
            g["verdictSource"] = "analyst"
        if g["verdict"] in ("test", "placeholder", "false-positive"):
            g["locations"] = g["locations"][:5]   # keep the page light for noise buckets
        out.append(g)
    vr = {v: i for i, v in enumerate(VERDICTS)}
    out.sort(key=lambda g: (vr[g["verdict"]], not g["prodPath"], -len(g["repos"]), -g["occurrences"], g["rule"]))
    return out


def load_triage(path):
    data = load_json(path) if path and Path(path).is_file() else None
    items = (data or {}).get("triage", []) if isinstance(data, dict) else (data or [])
    return {str(t.get("id")): t for t in items if isinstance(t, dict) and t.get("id")}


# ----------------------------------------------------------------------------- per repo
def blob_url(r, file, line):
    if not r.get("url") or not file:
        return None
    ref = r.get("sha") or "HEAD"
    u = f"{r['url']}/blob/{ref}/{file}"
    return u + (f"#L{line}" if isinstance(line, int) and line > 0 else "")


def scan_repo(target, name, meta, curated, hot, cap_per_repo, all_sev=False):
    d = load_json(Path(target) / ".vibescan" / "findings.json")
    if not isinstance(d, dict):
        return None
    s, f = d.get("summary", {}) or {}, d.get("findings", []) or []
    name = name or repo_name(target)
    m = meta.get(name, {})
    r = {"name": name, "_target": target, "url": repo_url(target), "sha": head_sha(target),
         "archived": bool(m.get("isArchived", False)), "visibility": m.get("visibility"),
         "status": s.get("scanStatus"), "risk": s.get("overallRisk") or "unknown",
         "score": s.get("riskScore"), "total": s.get("totalFindings", len(f)),
         "bySeverity": {k: (s.get("bySeverity") or {}).get(k, 0) for k in SEVS},
         "byCategory": s.get("byCategory") or {}, "degraded": s.get("degradedScanners") or [],
         "shallow": (Path(target) / ".git" / "shallow").exists(),
         "report": str(Path(target) / ".vibescan" / "report.html"),
         "toolchain": s.get("toolchain"), "coverageNotes": s.get("coverageNotes") or []}
    review = [x for x in f if x.get("scanner") == "review"]
    hi = [x for x in f if x.get("confidence") != "low"]
    r["manual"] = {k: sum(1 for x in review if x.get("severity") == k) for k in SEVS}
    r["reviewed"] = bool(review)
    r["critHigh"] = sum(1 for x in hi if x.get("severity") == "critical")
    r["injHigh"] = sum(1 for x in hi if x.get("category") == "injection" and x.get("severity") in ("critical", "high"))
    r["depCritical"] = sum(1 for x in f if x.get("category") == "dependency_risk" and x.get("severity") == "critical")
    r["secretHits"] = sum(1 for x in f if x.get("category") == "secret_exposure")
    seen = collections.Counter()
    for x in f:
        key = (x.get("category") or "", x.get("title") or "")
        h = hot.setdefault(key, {"category": key[0], "title": key[1], "severity": x.get("severity"),
                                 "scanner": x.get("scanner"), "findings": 0, "repos": set()})
        h["findings"] += 1
        h["repos"].add(name)
        if SEV_RANK.get(x.get("severity"), 9) < SEV_RANK.get(h["severity"], 9):
            h["severity"] = x.get("severity")
    # curated: all review findings; then critical; then high-confidence high, per-repo cap
    pick = []
    for x in f:
        sev, sc = x.get("severity"), x.get("scanner")
        if sc == "review":
            pick.append((0, x))
        elif sev == "critical":
            pick.append((1, x))
        elif sev == "high" and x.get("confidence") != "low":
            pick.append((2, x))
        elif all_sev:
            pick.append((3, x))
    pick.sort(key=lambda t: (t[0], SEV_RANK.get(t[1].get("severity"), 9), SCANNER_RANK.get(t[1].get("scanner"), 5)))
    rest = [x for tier, x in pick if tier > 0]
    kept = [x for tier, x in pick if tier == 0] + (rest if cap_per_repo is None else rest[:cap_per_repo])
    for x in kept:
        seen[x.get("severity")] += 1
        curated.append({"repo": name, "severity": x.get("severity"), "category": x.get("category"),
                        "title": x.get("title"), "file": x.get("filePath"), "line": x.get("lineStart"),
                        "scanner": x.get("scanner"), "confidence": x.get("confidence", "high"),
                        "verified": bool(x.get("verified")),
                        "evidence": str(x.get("evidenceExcerpt") or "")[:240],
                        "notes": str(x.get("notes") or "")[:400],
                        "fix": str(x.get("remediationText") or "")[:600],
                        "fp": str(x.get("fingerprint") or "")[:16],
                        "url": blob_url(r, x.get("filePath"), x.get("lineStart"))})
    r["curatedOmitted"] = len(pick) - len(kept)
    return r


def repo_rank(r):
    return (r.get("likelyRealSecrets", 0), r["manual"]["critical"] + r["manual"]["high"], r["critHigh"],
            r["injHigh"], r["score"] or 0)


# ----------------------------------------------------------------------------- build
def build(args):
    single = bool(getattr(args, "single", False))
    targets, failed = collect_targets(args)
    if not targets:
        sys.exit("error: no scanned repos found (need <dir>/.vibescan/findings.json). "
                 "Scan first, e.g. scripts/scan_org.py, then point --root at the clones.")
    out = Path(args.out).expanduser()
    notes_path = args.notes or out / "org_notes.json"
    notes = load_json(notes_path) if Path(notes_path).is_file() else {}
    if notes is None:
        sys.exit(f"error: {notes_path} is not valid JSON — fix or delete it; no report was written.")
    triage = load_triage(args.triage or out / "secrets_triage.json")
    meta = load_meta(args.meta)

    curated, hot, repos = [], {}, []
    for t, name in targets.items():
        r = scan_repo(t, name, meta, curated, hot, None if single else args.per_repo, all_sev=single)
        if r:
            repos.append(r)
    secrets = secret_groups(repos, triage)
    live = {}
    for g in secrets:
        if g["verdict"] in ("real", "likely-real"):
            for n in g["repos"]:
                live[n] = live.get(n, 0) + 1
    for r in repos:
        r["likelyRealSecrets"] = live.get(r["name"], 0)
    repos.sort(key=repo_rank, reverse=True)
    rank = {r["name"]: i for i, r in enumerate(repos)}

    curated.sort(key=lambda x: (SEV_RANK.get(x["severity"], 9), SCANNER_RANK.get(x["scanner"], 5),
                                rank.get(x["repo"], 1 << 30)))
    total_curated = len(curated)
    review = [x for x in curated if x["scanner"] == "review"]
    rest = [x for x in curated if x["scanner"] != "review"][: max(0, args.max_findings - len(review))]
    curated = sorted(review + rest, key=lambda x: (SEV_RANK.get(x["severity"], 9),
                                                   SCANNER_RANK.get(x["scanner"], 5), rank.get(x["repo"], 1 << 30)))

    hotspots = sorted(({**h, "repos": sorted(h["repos"]), "repoCount": len(h["repos"])} for h in hot.values()),
                      key=lambda h: (SEV_RANK.get(h["severity"], 9), -h["repoCount"], -h["findings"]))
    keep = (lambda h: h["findings"] >= 2) if single else (lambda h: h["repoCount"] >= 2 or h["severity"] == "critical")
    hotspots = [h for h in hotspots if keep(h)][: args.hotspots]
    for h in hotspots:
        h["repos"] = h["repos"][:200]

    sev_tot, cat_tot, scan_tot = collections.Counter(), collections.Counter(), collections.Counter()
    for r in repos:
        sev_tot.update(r["bySeverity"])
        cat_tot.update(r["byCategory"])
    bands = collections.Counter(r["risk"] for r in repos)
    status = collections.Counter(r["status"] for r in repos)
    degraded = collections.Counter(e for r in repos for e in r["degraded"])
    verdicts = collections.Counter(g["verdict"] for g in secrets)
    toolchain = next((r["toolchain"] for r in repos if r.get("toolchain")), None)
    reviewed = [r["name"] for r in repos if r["reviewed"]]
    fp_only = sum(1 for r in repos if r["secretHits"] and not r["likelyRealSecrets"]
                  and not any(r["name"] in g["repos"] and g["verdict"] == "unclear" for g in secrets))

    if single and len(repos) != 1:
        sys.exit("error: --single takes exactly one scanned directory.")
    coverage = [
        f"{len(repos)} repos scanned" + (f", {len(failed)} failed or missing" if failed else "") + ".",
        f"{status.get('complete', 0)} complete · {status.get('partial', 0)} partial · {status.get('failed', 0)} failed."
        + (f" Partial scans: {', '.join(f'{k} ({v})' for k, v in degraded.most_common())} did not fully run, "
           "so their scores are a floor." if status.get("partial") else ""),
    ]
    if bands.get("unknown"):
        coverage.append(f"{bands['unknown']} repos are 'unknown': incomplete scans that found nothing, or empty "
                        "targets. They are not confirmed clean.")
    shallow = sum(1 for r in repos if r["shallow"])
    if shallow:
        coverage.append(f"{shallow} clones are shallow: secrets that exist only in git history were not scanned.")
    if single:
        r0 = repos[0]
        coverage = [f"Scan status: {r0['status'] or 'unknown'}."
                    + (f" Engines that did not fully run: {', '.join(r0['degraded'])}, so the score is a floor."
                       if r0["degraded"] else "")]
        if r0["risk"] == "unknown":
            coverage.append("Risk is 'unknown': an incomplete scan that found nothing is not confirmed clean.")
        if r0["shallow"]:
            coverage.append("The clone is shallow: secrets that exist only in git history were not scanned.")
        coverage += [str(c) for c in r0.get("coverageNotes") or []][:10]
        coverage.append("Manual (logic-level) review: " + ("included (.vibescan/manual.json)." if reviewed
                        else "none yet — engine results only. Add .vibescan/manual.json and re-render."))
    else:
        coverage.append(f"Manual (logic-level) review: {len(reviewed)} repos; the other {len(repos) - len(reviewed)} "
                        "have engine results only.")
    coverage.append("Static analysis only: reachability depends on deployment, which was not verified.")
    if total_curated > len(curated):
        coverage.append(f"The findings explorer holds {len(curated):,} of {total_curated:,} critical/high "
                        "findings (all manual-review ones kept). Every finding is in each repo's own report.")
    coverage += [str(c) for c in (notes.get("caveats") or [])]

    doc = {
        "schema": SCHEMA,
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "mode": "repo" if single else "org",
        "title": str(notes.get("title") or args.title
                     or (f"{repos[0]['name']} — VibeScan security review" if single
                         else "VibeScan organisation security review")),
        "classification": str(notes.get("classification")
                              or "Confidential — internal security findings. No raw secret values appear here."),
        "summaryText": str(notes.get("summary") or ""),
        "summary": {
            "repos": len(repos), "failed": failed, "archived": sum(1 for r in repos if r["archived"]),
            "scanStatus": dict(status), "riskBands": {b: bands.get(b, 0) for b in BANDS},
            "bySeverity": {k: sev_tot.get(k, 0) for k in SEVS}, "byCategory": dict(cat_tot.most_common()),
            "degraded": dict(degraded), "reviewedRepos": len(reviewed),
            "secrets": {"hits": sum(r["secretHits"] for r in repos), "distinct": len(secrets),
                        "byVerdict": {v: verdicts.get(v, 0) for v in VERDICTS},
                        "reposFalsePositiveOnly": fp_only,
                        "analystTriaged": sum(1 for g in secrets if g["verdictSource"] == "analyst")},
            "findingsInExplorer": len(curated), "criticalHighTotal": total_curated,
        },
        "coverage": coverage,
        "toolchain": toolchain,
        "notes": {k: notes.get(k) for k in ("priorityActions", "sections", "reviewedRepos") if notes.get(k)},
        "repos": [{k: v for k, v in r.items() if not k.startswith("_") and k not in ("toolchain",)}
                  for r in repos],
        "secrets": secrets,
        "hotspots": hotspots,
        "findings": curated,
    }
    if args.no_local_links:
        for r in doc["repos"]:
            r.pop("report", None)
    return doc


# ----------------------------------------------------------------------------- markdown
def write_md(doc, path):
    s = doc["summary"]
    L = [f"# {md_text(doc['title'], 200)}", "",
         f"**Generated:** {doc['generatedAt']} · **Scope:** {s['repos']:,} repos"
         + (f" ({s['archived']} archived)" if s["archived"] else "") + f" · **Classification:** "
         f"{md_text(doc['classification'], 200)}", ""]
    if doc["summaryText"]:
        L += [md_text(doc["summaryText"], 4000), ""]
    L += ["## Coverage and caveats", ""] + [f"- {md_text(c, 600)}" for c in doc["coverage"]] + [""]
    L += ["## Risk roll-up", "", "| Risk band | Repos |", "|---|---|"]
    L += [f"| {b} | {s['riskBands'][b]:,} |" for b in BANDS]
    L += ["", "Raw findings: " + " · ".join(f"{s['bySeverity'][k]:,} {k}" for k in SEVS if s["bySeverity"][k]), ""]
    if s["byCategory"]:
        L += ["By category: " + " · ".join(f"{md_text(k)} {v:,}" for k, v in list(s["byCategory"].items())[:8]), ""]

    pa = (doc["notes"] or {}).get("priorityActions") or []
    if pa:
        L += ["## Priority actions", ""]
        for p in pa:
            if not isinstance(p, dict):
                continue
            L.append(f"- **{md_text(p.get('priority', ''), 10)} — {md_text(p.get('title', ''), 200)}**"
                     + (f" ({', '.join(md_code(x, 80) for x in p.get('repos', [])[:8])})" if p.get("repos") else ""))
            if p.get("detail"):
                L.append(f"  {md_text(p['detail'], 1500)}")
        L.append("")

    live = [g for g in doc["secrets"] if g["verdict"] in ("real", "likely-real")]
    sv = s["secrets"]
    L += ["## Secrets (deduplicated)", "",
          f"{sv['hits']:,} secret hits reduce to {sv['distinct']:,} distinct values: "
          + " · ".join(f"{sv['byVerdict'][v]} {v}" for v in VERDICTS if sv["byVerdict"][v]) + ".",
          f"{sv['reposFalsePositiveOnly']} repos with secret hits have only test/placeholder/false-positive ones. "
          f"Verdicts: {sv['analystTriaged']} by analyst, the rest heuristic (`likely-real` is not confirmed).", ""]
    if live:
        L += ["### Rotate or contain", "", "| Verdict | Secret | Rule | Occ. | Prod path | Repos | Example |",
              "|---|---|---|---|---|---|---|"]
        for g in live[:40]:
            loc = g["locations"][0] if g["locations"] else {}
            L.append(f"| {g['verdict']} | `{md_code(g['masked'])}` [{g['id'][:8]}] | {md_text(g['rule'], 60)} | "
                     f"{g['occurrences']} | {'Y' if g['prodPath'] else ''} | "
                     f"{md_text(', '.join(g['repos'][:4]) + (' …' if len(g['repos']) > 4 else ''), 200)} | "
                     f"`{md_code(loc.get('file', ''), 100)}:{loc.get('line') or ''}` |")
        if len(live) > 40:
            L.append(f"\n…and {len(live) - 40} more in org-findings.json / the interactive page.")
        L.append("")

    rv = [x for x in doc["findings"] if x["scanner"] == "review"]
    if rv:
        L += ["## Manual review findings", ""]
        top = [x for x in rv if x["severity"] in ("critical", "high")]
        if top:
            L += ["| Sev | Repo | Issue | Location | Verified |", "|---|---|---|---|---|"]
            for x in top:
                L.append(f"| {x['severity']} | {md_text(x['repo'], 80)} | {md_text(x['title'], 300)} | "
                         f"`{md_code(x['file'], 120)}{':' + str(x['line']) if x['line'] else ''}` | "
                         f"{'✔' if x['verified'] else ''} |")
            L.append("")
        rest = [x for x in rv if x["severity"] not in ("critical", "high")]
        by = collections.defaultdict(list)
        for x in rest:
            by[x["repo"]].append(x)
        if by:
            L += ["### Medium and low", ""]
            for repo, xs in by.items():
                L.append(f"- **{md_text(repo, 80)}**")
                L += [f"  - {md_text(x['title'], 300)} (`{md_code(x['file'], 100)}`)" for x in xs]
            L.append("")

    for sec in (doc["notes"] or {}).get("sections") or []:
        if not isinstance(sec, dict):
            continue
        L += [f"## {md_text(sec.get('heading', ''), 120)}", ""]
        L += [md_text(p, 3000) + "\n" for p in sec.get("paragraphs", []) or []]
        L += [f"- {md_text(b, 800)}" for b in sec.get("bullets", []) or []] + [""]

    rr = (doc["notes"] or {}).get("reviewedRepos") or []
    if rr:
        L += ["## Reviewed repos — verdicts", "", "| Repo | Verdict | Note |", "|---|---|---|"]
        L += [f"| {md_text(x.get('repo'), 80)} | {md_text(x.get('verdict'), 40)} | {md_text(x.get('note'), 400)} |"
              for x in rr if isinstance(x, dict)] + [""]

    L += ["## Recurring issues (hotspots)", "", "| Sev | Category | Issue | Repos | Findings |", "|---|---|---|---|---|"]
    L += [f"| {h['severity']} | {md_text(h['category'])} | {md_text(h['title'], 160)} | {h['repoCount']} | "
          f"{h['findings']:,} |" for h in doc["hotspots"][:25]] + [""]

    L += ["## Highest-risk repos", "",
          "| Repo | Risk | Score | Live secrets | Manual crit/high | Critical | Injection (high) | Total |",
          "|---|---|---|---|---|---|---|---|"]
    for r in doc["repos"][:40]:
        L.append(f"| {md_text(r['name'], 80)}{' (archived)' if r['archived'] else ''} | {r['risk']} | "
                 f"{'' if r['score'] is None else r['score']} | {r['likelyRealSecrets']} | "
                 f"{r['manual']['critical'] + r['manual']['high']} | {r['critHigh']} | {r['injHigh']} | {r['total']:,} |")
    L.append("")
    if s["failed"]:
        L += ["## Failed scans", ""] + [f"- {md_text(f['repo'], 80)} (rc={md_text(f['rc'], 20)})"
                                         for f in s["failed"]] + [""]
    L += ["## Files", "", "- `org-report.html`: interactive page (filter, search, drill down).",
          "- `org-findings.json`: everything above, machine-readable.",
          "- Per repo: `<clone>/.vibescan/report.html`.",
          "- **Sensitive:** VibeScan stores gitleaks output redacted, but the cloned sources under "
          "`~/.vibescan/repos/` still contain every secret. Restrict or delete the clones once remediation "
          "is tracked.", ""]
    safe_write(path, "\n".join(L))


# ----------------------------------------------------------------------------- html
def write_html(doc, path):
    tpl = (Path(__file__).resolve().parent.parent / "assets" / "org_report.html").read_text()
    data = json.dumps(doc, separators=(",", ":"), default=str)
    data = data.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    data = data.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    head, rest = tpl.split("__TITLE__", 1)
    mid, tail = rest.split("__DATA__", 1)
    page = head + _html.escape(doc["title"]) + mid + data + tail
    safe_write(path, page)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="*", help="scanned directories")
    ap.add_argument("--root", action="append", help="directory whose children are scanned clones (repeatable)")
    ap.add_argument("--status", help="status.tsv from scan_org.py")
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--title", help="report title (org_notes.json title wins)")
    ap.add_argument("--notes", help="org_notes.json (default: <out>/org_notes.json)")
    ap.add_argument("--triage", help="secrets_triage.json (default: <out>/secrets_triage.json)")
    ap.add_argument("--meta", help="JSON list from `gh repo list ORG --json name,isArchived,visibility`")
    ap.add_argument("--max-findings", type=int, default=20000, help="findings kept in the explorer (default 20000)")
    ap.add_argument("--per-repo", type=int, default=150, help="engine critical/high findings kept per repo")
    ap.add_argument("--hotspots", type=int, default=300, help="recurring issues listed")
    ap.add_argument("--single", action="store_true",
                    help="one repo: every severity in the explorer, no cap; writes only dashboard.html")
    ap.add_argument("--no-local-links", action="store_true", help="omit file paths to per-repo reports")
    args = ap.parse_args()
    if args.single and (len(args.targets) != 1 or args.root or args.status):
        ap.error("--single takes exactly one scanned directory (no --root/--status)")
    out = Path(args.out).expanduser()
    if out.is_symlink():
        sys.exit(f"error: {out} is a symlink — refusing to write through it.")
    out.mkdir(parents=True, exist_ok=True)
    doc = build(args)
    if args.single:
        write_html(doc, out / "dashboard.html")
        print(f"dashboard.html: {out / 'dashboard.html'}")
        return
    safe_write(out / "org-findings.json", json.dumps(doc, indent=1, default=str))
    write_md(doc, out / "ORG_REPORT.md")
    write_html(doc, out / "org-report.html")
    s = doc["summary"]
    print(f"repos: {s['repos']} · failed: {len(s['failed'])} · distinct secrets: {s['secrets']['distinct']} "
          f"(likely-real/real: {s['secrets']['byVerdict']['likely-real'] + s['secrets']['byVerdict']['real']}) · "
          f"explorer findings: {s['findingsInExplorer']}")
    for n in ("org-report.html", "ORG_REPORT.md", "org-findings.json"):
        print(f"{n}: {out / n}")


if __name__ == "__main__":
    main()
