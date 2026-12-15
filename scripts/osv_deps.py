#!/usr/bin/env python3
"""Parse dependency manifests under a target dir and query OSV.dev for known vulns.

Supports package-lock.json / npm-shrinkwrap.json (v1-v3), pnpm-lock.yaml (v5/v6/v9) and
yarn.lock (classic + berry), all incl. transitive deps; package.json (npm, exact pins only
when no lockfile covers it); requirements.txt, poetry.lock, uv.lock and Pipfile.lock (PyPI);
go.mod / go.sum (Go); Cargo.lock (crates.io); Gemfile.lock (RubyGems); composer.lock
(Packagist). Batches are retried with backoff on timeouts, 429 and 5xx.
Emits JSON:
{"findings": [{"package","version","ecosystem","id","summary","severity","manifest"}]}
Emits a coverage-honest status (success/partial/failed/unsupported/not_applicable) with declared/collected/queried/skipped counts, parse errors, unsupported manifests, and skipped specs so the pipeline degrades cleanly.
"""
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

OSV_API = "https://api.osv.dev/v1/query"


def _query_osv(name, version, ecosystem):
    if os.environ.get("VIBESCAN_OFFLINE"):
        raise RuntimeError("offline")
    body = json.dumps(
        {"version": version, "package": {"name": name, "ecosystem": ecosystem}}
    ).encode()
    req = urllib.request.Request(OSV_API, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=8) as resp:
        return json.loads(resp.read())


def _osv_severity(vuln):
    # Prefer CVSS-derived database_specific severity if present, else map by keywords.
    sev = (vuln.get("database_specific", {}) or {}).get("severity", "")
    if isinstance(sev, str) and sev:
        s = sev.lower()
        if "critical" in s:
            return "critical"
        if "high" in s:
            return "high"
        if "moderate" in s or "medium" in s:
            return "medium"
        if "low" in s:
            return "low"
    return "high"  # a matched, known vuln with no rating is treated as high by default


EXACT_NPM = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def _collect_npm(path):
    deps, skipped, ok = {}, [], True
    try:
        with open(path) as f:
            data = json.load(f)
    except Exception:
        return deps, skipped, False   # recognized manifest, but unparseable
    for key in ("dependencies", "devDependencies"):
        for name, spec in (data.get(key) or {}).items():
            spec_s = str(spec).strip()
            # Only a complete exact semver is assessable. Ranges (^1.2, ~1.2, >=1.2),
            # wildcards (1.2.x), compound (1.2.3 || 4.0.0), hyphen ranges, tags (latest),
            # and URLs/workspaces are skipped rather than mis-resolved to one version.
            if EXACT_NPM.fullmatch(spec_s):
                deps[name] = spec_s.lstrip("v")
            else:
                skipped.append({"package": name, "specification": spec_s})
    return deps, skipped, ok


NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")


def _collect_npm_lock(path):
    """Resolve exact installed versions from an npm lockfile (v1, v2 or v3), including
    transitive deps. Returns ({(name, version)}, skipped, ok)."""
    deps, skipped = set(), []
    try:
        with open(path) as f:
            data = json.load(f)
    except Exception:
        return deps, skipped, False
    if not isinstance(data, dict):
        return deps, skipped, False

    def add(name, ver):
        v = str(ver or "").strip()
        if not name:
            return
        if EXACT_NPM.fullmatch(v):
            deps.add((name, v.lstrip("v")))
        else:   # git/file/tarball URLs etc. — not resolvable to a registry version
            skipped.append({"package": name, "specification": v or "(no version)"})

    pkgs = data.get("packages")
    if isinstance(pkgs, dict) and pkgs:            # lockfileVersion 2 / 3
        for key, meta in pkgs.items():
            if not key or not isinstance(meta, dict) or meta.get("link"):
                continue                            # root project / workspace symlink
            if "node_modules/" not in key:
                continue                            # local workspace package, not from a registry
            name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            add(name, meta.get("version"))
        return deps, skipped, True

    def walk(tree):                                 # lockfileVersion 1
        for name, meta in (tree or {}).items():
            if not isinstance(meta, dict):
                continue
            add(name, meta.get("version"))
            walk(meta.get("dependencies"))
    walk(data.get("dependencies"))
    return deps, skipped, True


# ---------------------------------------------------------------------------
# Lockfiles of other ecosystems. Each collector returns ({(name, version)}, skipped, ok),
# reads only exact resolved versions, and is a small line parser (no YAML/TOML dependency,
# Python 3.9 compatible). Local/workspace packages are ignored; git/URL sources are
# reported as skipped rather than guessed.
# ---------------------------------------------------------------------------

def _read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def _collect_pnpm(path):
    """pnpm-lock.yaml v5 / v6 / v9: keys of the top-level `packages:` map."""
    deps, skipped = set(), []
    try:
        text = _read(path)
    except Exception:
        return deps, skipped, False
    m = re.search(r"(?m)^lockfileVersion:\s*['\"]?([0-9.]+)", text)
    v5 = bool(m and m.group(1).startswith("5"))
    in_pk = False
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        if not line[0].isspace():
            in_pk = line.rstrip() == "packages:"
            continue
        if not in_pk:
            continue
        km = re.match(r"^  (\S.*?):\s*$", line)
        if not km:
            continue
        key = km.group(1).strip().strip("'\"").lstrip("/")
        key = key.split("(", 1)[0]                         # v6/v9 peer suffix
        if v5:
            if "/" not in key:
                continue
            name, ver = key.rsplit("/", 1)
            ver = ver.split("_", 1)[0]                     # v5 peer suffix
        else:
            at = key.rfind("@")
            if at <= 0:
                continue
            name, ver = key[:at], key[at + 1:]
        if EXACT_NPM.fullmatch(ver):
            deps.add((name, ver.lstrip("v")))
        else:
            skipped.append({"package": name, "specification": ver[:80] or "(no version)"})
    return deps, skipped, True


def _yarn_name(desc):
    d = desc.strip().strip("'\"")
    at = d.find("@", 1)
    return d[:at] if at > 0 else d


def _collect_yarn(path):
    """yarn.lock classic (v1) and berry (v2+)."""
    deps, skipped = set(), []
    try:
        text = _read(path)
    except Exception:
        return deps, skipped, False
    berry = bool(re.search(r"(?m)^__metadata:", text))
    entries, cur = [], None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            cur = {"head": line.rstrip().rstrip(":")}
            entries.append(cur)
            continue
        if cur is None or line.startswith("    "):
            continue                                       # nested maps (dependencies)
        m = re.match(r'^  "?(version|resolved|resolution)"?:?\s+"?([^"]*)"?\s*$', line)
        if m:
            cur[m.group(1)] = m.group(2)
    for e in entries:
        head = e["head"]
        if head == "__metadata":
            continue
        first = head.split(",")[0]
        name, ver = _yarn_name(first), e.get("version", "")
        if berry:
            res = e.get("resolution", "")
            if "@npm:" in res:
                name, ver = res.rsplit("@npm:", 1)
            elif re.search(r"@(workspace|patch|link|portal|file):", res or first):
                continue                                   # local or patched copy of an npm entry
            else:
                skipped.append({"package": name, "specification": (res or first)[:80]})
                continue
        else:
            res = e.get("resolved", "")
            if res.startswith(("git", "file:")) or "codeload.github.com" in res:
                skipped.append({"package": name, "specification": res[:80]})
                continue
        if EXACT_NPM.fullmatch(ver):
            deps.add((name, ver.lstrip("v")))
        elif ver:
            skipped.append({"package": name, "specification": ver[:80]})
    return deps, skipped, True


TOML_KV = re.compile(r'^([A-Za-z0-9_-]+)\s*=\s*(.+?)\s*$')


def _toml_packages(path):
    """[[package]] tables of Cargo.lock / poetry.lock / uv.lock as dicts of raw values."""
    pkgs, cur, sub = [], None, None
    for line in _read(path).splitlines():
        if line.startswith("[["):
            cur = {} if line.strip() == "[[package]]" else None
            sub = None
            if cur is not None:
                pkgs.append(cur)
            continue
        if line.startswith("["):
            sub = line.strip() if cur is not None and line.startswith("[package.") else None
            if not line.startswith("[package."):
                cur = None
            continue
        if cur is None:
            continue
        m = TOML_KV.match(line)
        if not m:
            continue
        k, v = m.group(1), m.group(2)
        if sub == "[package.source]":
            cur["source." + k] = v.strip('"')
        elif sub is None and k in ("name", "version", "source"):
            cur[k] = v.strip('"') if v.startswith('"') else v
    return pkgs


def _collect_cargo(path):
    deps, skipped = set(), []
    try:
        pkgs = _toml_packages(path)
    except Exception:
        return deps, skipped, False
    for p in pkgs:
        name, ver, src = p.get("name"), p.get("version"), p.get("source", "")
        if not name or not ver or not src:
            continue                                       # workspace member
        if src.startswith(("registry+", "sparse+")) and "crates.io" in src:
            deps.add((name, ver))
        else:
            skipped.append({"package": name, "specification": src.split("#")[0][:80]})
    return deps, skipped, True


def _collect_poetry(path):
    deps, skipped = set(), []
    try:
        pkgs = _toml_packages(path)
    except Exception:
        return deps, skipped, False
    for p in pkgs:
        name, ver, typ = p.get("name"), p.get("version"), p.get("source.type", "")
        if not name or not ver:
            continue
        if typ in ("directory", "file"):
            continue
        if typ in ("git", "url"):
            skipped.append({"package": name, "specification": typ})
            continue
        deps.add((name, ver))
    return deps, skipped, True


def _collect_uv(path):
    deps, skipped = set(), []
    try:
        pkgs = _toml_packages(path)
    except Exception:
        return deps, skipped, False
    for p in pkgs:
        name, ver, src = p.get("name"), p.get("version"), p.get("source", "")
        if not name or not ver:
            continue
        if re.search(r"\b(editable|virtual|path|directory)\s*=", src):
            continue
        if re.search(r"\b(git|url)\s*=", src):
            skipped.append({"package": name, "specification": "git/url source"})
            continue
        deps.add((name, ver))
    return deps, skipped, True


def _collect_pipfile_lock(path):
    deps, skipped = set(), []
    try:
        data = json.loads(_read(path))
    except Exception:
        return deps, skipped, False
    if not isinstance(data, dict):
        return deps, skipped, False
    for sect in ("default", "develop"):
        for name, meta in (data.get(sect) or {}).items():
            v = (meta or {}).get("version", "") if isinstance(meta, dict) else ""
            pin = PIN_RE.match(v.replace(" ", "")) if v else None
            if pin:
                deps.add((name, pin.group(1)))
            else:
                skipped.append({"package": name, "specification": v or "(git/path)"})
    return deps, skipped, True


def _collect_gemfile_lock(path):
    """GEM section specs only (PATH / GIT gems are local or unversioned)."""
    deps, skipped = set(), []
    try:
        text = _read(path)
    except Exception:
        return deps, skipped, False
    section, in_specs = None, False
    for line in text.splitlines():
        if line and not line[0].isspace():
            section, in_specs = line.strip(), False
            continue
        if section != "GEM":
            continue
        if line.strip() == "specs:":
            in_specs = True
            continue
        m = re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)\s*$", line)
        if in_specs and m:
            vm = re.match(r"^(\d[0-9A-Za-z.]*)(?:-.+)?$", m.group(2))  # drop platform suffix
            if vm:
                deps.add((m.group(1), vm.group(1)))
            else:
                skipped.append({"package": m.group(1), "specification": m.group(2)[:80]})
    return deps, skipped, True


def _collect_composer_lock(path):
    deps, skipped = set(), []
    try:
        data = json.loads(_read(path))
    except Exception:
        return deps, skipped, False
    if not isinstance(data, dict):
        return deps, skipped, False
    for sect in ("packages", "packages-dev"):
        for p in data.get(sect) or []:
            if not isinstance(p, dict) or not p.get("name"):
                continue
            v = str(p.get("version", ""))
            if re.match(r"^v?\d", v) and not v.startswith("dev-"):
                deps.add((p["name"], v.lstrip("v")))
            else:
                skipped.append({"package": p["name"], "specification": v[:80]})
    return deps, skipped, True


GO_REQ = re.compile(r"^\s*([^\s()]+)\s+(v[0-9][^\s]*)")


def _collect_go_mod(path):
    """go.mod require directives (Go 1.17+ lists every module in the build graph)."""
    deps, skipped = set(), []
    try:
        text = _read(path)
    except Exception:
        return deps, skipped, False
    in_req = False
    for line in text.splitlines():
        s = line.split("//", 1)[0].rstrip()
        if not s.strip():
            continue
        if re.match(r"^require\s*\(\s*$", s):
            in_req = True
            continue
        if in_req and s.strip() == ")":
            in_req = False
            continue
        m = None
        if in_req:
            m = GO_REQ.match(s)
        elif s.startswith("require "):
            m = GO_REQ.match(s[len("require "):])
        if m:
            deps.add((m.group(1), m.group(2)))
    return deps, skipped, True


def _go_ver_key(v):
    return [int(x) if x.isdigit() else -1 for x in re.split(r"[.\-+]", v.lstrip("v"))]


def _collect_go_sum(path):
    """go.sum without a go.mod beside it: the highest version of each built module."""
    best = {}
    try:
        for line in _read(path).splitlines():
            parts = line.split()
            if len(parts) < 3 or parts[1].endswith("/go.mod"):
                continue
            mod, ver = parts[0], parts[1]
            if mod not in best or _go_ver_key(ver) > _go_ver_key(best[mod]):
                best[mod] = ver
    except Exception:
        return set(), [], False
    return set(best.items()), [], True


# lockfile name -> (collector, OSV ecosystem)
LOCK_COLLECTORS = {
    "pnpm-lock.yaml": (_collect_pnpm, "npm"),
    "yarn.lock": (_collect_yarn, "npm"),
    "Cargo.lock": (_collect_cargo, "crates.io"),
    "poetry.lock": (_collect_poetry, "PyPI"),
    "uv.lock": (_collect_uv, "PyPI"),
    "Pipfile.lock": (_collect_pipfile_lock, "PyPI"),
    "Gemfile.lock": (_collect_gemfile_lock, "RubyGems"),
    "composer.lock": (_collect_composer_lock, "Packagist"),
    "go.mod": (_collect_go_mod, "Go"),
}
# manifest -> (lockfile that resolves it, whether an ancestor's lockfile also counts)
COVERED_BY = {
    "Cargo.toml": ("Cargo.lock", True),      # cargo workspaces share the root lock
    "Gemfile": ("Gemfile.lock", False),
    "composer.json": ("composer.lock", False),
    "Pipfile": ("Pipfile.lock", False),
    "go.sum": ("go.mod", False),
}
JS_LOCKS = NPM_LOCKS + ("pnpm-lock.yaml", "yarn.lock")


OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
OSV_ATTEMPTS = 4


def _post(url, payload, timeout=60):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def _sleep(seconds):
    time.sleep(seconds)


def _err_label(e):
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code}"
    if isinstance(e, urllib.error.URLError):
        return f"network: {type(e.reason).__name__}"
    return type(e).__name__


def _post_retry(payload, reasons):
    """POST one batch with retries on timeouts, network errors, 429 and 5xx (exponential
    backoff with jitter, honouring Retry-After). Returns (response | None, rejected_label):
    rejected_label names a non-retryable 4xx (the caller bisects and records it), else None.
    Retryable failures that exhaust OSV_ATTEMPTS are recorded in reasons here."""
    delay = 1.0
    for attempt in range(OSV_ATTEMPTS):
        try:
            res = _post(OSV_BATCH, payload)
            if not isinstance(res, dict) or len(res.get("results") or []) != len(payload["queries"]):
                raise ValueError("batch result length mismatch")
            return res, None
        except urllib.error.HTTPError as e:
            label = _err_label(e)
            if e.code not in (408, 425, 429) and e.code < 500:
                return None, label                         # a bad query: caller bisects
            wait = delay
            try:
                wait = max(wait, float(e.headers.get("Retry-After") or 0))
            except (TypeError, ValueError):
                pass
        except Exception as e:                             # timeout, reset, bad JSON
            label, wait = _err_label(e), delay
        if attempt == OSV_ATTEMPTS - 1:
            reasons[label] = reasons.get(label, 0) + 1
            return None, None
        _sleep(min(wait, 30) + random.uniform(0, 0.5))
        delay *= 2
    return None, None


def _query_batch(items, reasons=None):
    """items: [(name, version, eco)] -> (list of vuln-id lists | None per item).
    None means that item's query errored after retries. Uses /v1/querybatch (1000 per
    request). A 4xx-rejected batch is split in half until the bad entries are isolated."""
    reasons = {} if reasons is None else reasons
    if os.environ.get("VIBESCAN_OFFLINE"):
        if items:
            reasons["offline"] = len(items)
        return [None] * len(items)

    def run(chunk):
        res, rejected = _post_retry({"queries": [
            {"version": v, "package": {"name": n, "ecosystem": e}} for n, v, e in chunk]}, reasons)
        if res is None:
            if rejected and len(chunk) > 1:
                mid = len(chunk) // 2
                return run(chunk[:mid]) + run(chunk[mid:])
            if rejected:                                   # one query OSV will not accept
                reasons[rejected] = reasons.get(rejected, 0) + 1
            return [None] * len(chunk)
        out = []
        for (n, v, e), r in zip(chunk, res["results"]):
            ids = [x.get("id") for x in (r.get("vulns") or []) if x.get("id")]
            if r.get("next_page_token"):                   # more vulns than one page holds
                ids += _query_rest(n, v, e, r["next_page_token"])
            out.append(ids)
        return out

    out = []
    for i in range(0, len(items), 1000):
        out.extend(run(items[i:i + 1000]))
    return out


def _query_rest(name, version, eco, token):
    ids = []
    for _ in range(20):
        try:
            res = _post(OSV_API, {"version": version, "page_token": token,
                                  "package": {"name": name, "ecosystem": eco}})
        except Exception:
            break
        ids += [x.get("id") for x in (res.get("vulns") or []) if x.get("id")]
        token = res.get("next_page_token")
        if not token:
            break
    return ids


def _vuln_details(ids):
    """Fetch full records for the unique vuln ids (summary + severity), concurrently."""
    from concurrent.futures import ThreadPoolExecutor

    def get(vid):
        for attempt in range(3):
            try:
                with urllib.request.urlopen(OSV_VULN + urllib.parse.quote(vid), timeout=15) as r:
                    return vid, json.loads(r.read())
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    break
            except Exception:
                pass
            if attempt < 2:
                _sleep(1 + attempt)
        return vid, {"id": vid}
    with ThreadPoolExecutor(max_workers=16) as ex:
        return dict(ex.map(get, ids))


PEP508_NAME = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$")
PIN_RE = re.compile(r"^===?\s*([0-9][A-Za-z0-9.+!_-]*)$")


def _pypi_lines(path):
    """Logical requirement lines: comments stripped, backslash continuations joined."""
    buf = ""
    with open(path) as f:
        for raw in f:
            line = re.sub(r"(^|\s)#.*$", "", raw.rstrip("\n"))
            if line.rstrip().endswith("\\"):
                buf += line.rstrip()[:-1] + " "
                continue
            yield (buf + line).strip()
            buf = ""
    if buf.strip():
        yield buf.strip()


def _collect_pypi(path, includes=None):
    """Parse requirements.txt. Assessable = exact pins (==X / ===X), with or without extras,
    environment markers, or --hash options. Everything else declared is reported as
    skipped (never silently dropped, never mis-split)."""
    deps, skipped, ok = {}, [], True
    try:
        for line in _pypi_lines(path):
            if not line:
                continue
            if line.startswith("-"):
                m = re.match(r"^(-r|--requirement|-c|--constraint)\s*=?\s*(\S+)", line)
                if m and includes is not None:
                    includes.append(m.group(2))
                continue          # other pip options (-e, --index-url, ...) declare no pin
            line = re.sub(r"\s--hash[=\s]\S+", "", line)      # per-requirement options
            req = line.split(";", 1)[0].strip()                  # drop environment markers
            m = PEP508_NAME.match(req)
            if not m:
                skipped.append({"package": req[:80], "specification": "(unparsed)"})
                continue
            name, spec = m.group(1), (m.group(3) or "").strip()
            pin = PIN_RE.match(spec)
            if pin and "*" not in pin.group(1):
                deps[name] = pin.group(1)
            else:
                skipped.append({"package": name,
                                "specification": spec[:80] if spec else "(unpinned)"})
    except Exception:
        return deps, skipped, False
    return deps, skipped, ok


def main():
    target = sys.argv[1]
    findings = []
    manifests = collected = queried = errors = 0
    unsupported_files = []
    skipped_specs = []
    parse_errors = []
    # Ecosystem manifests we detect but don't assess yet — surfaced as unsupported so a
    # Maven/Gradle/NuGet project can't read as "0 findings / clean". Cargo.toml, Gemfile,
    # composer.json, Pipfile and go.sum are unsupported only when no lockfile resolves them.
    UNSUPPORTED = {"packages.lock.json", "pom.xml", "build.gradle", "build.gradle.kts"}
    SKIP_DIRS = ("node_modules", ".git", ".vibescan", "vendor", ".venv")

    # Pass 1: find directories holding each kind of lockfile. A package.json in a JS lock's
    # directory or below (npm/pnpm/yarn workspaces) is resolved through the lockfile, so its
    # ^/~ ranges are not reported as "skipped" — the lockfile pins what actually installs.
    lock_dirs_by = {}
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            if fn in JS_LOCKS or fn in LOCK_COLLECTORS:
                lock_dirs_by.setdefault("js" if fn in JS_LOCKS else fn, set()).add(
                    os.path.abspath(root))
    lock_dirs = lock_dirs_by.get("js", set())

    def covered_by_lock(d, dirs_with=None, ancestors=True):
        dirs_with = lock_dirs if dirs_with is None else dirs_with
        d = os.path.abspath(d)
        top = os.path.abspath(target)
        while True:
            if d in dirs_with:
                return True
            if not ancestors or d == top or os.path.dirname(d) == d:
                return False
            d = os.path.dirname(d)

    queue = []          # (name, version, eco, manifest)
    seen = set()
    symlinked, includes = [], []
    troot = os.path.realpath(target)
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        has_lock = os.path.abspath(root) in lock_dirs
        for fn in sorted(files):
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, target)
            if (fn in NPM_LOCKS or fn in LOCK_COLLECTORS or fn in COVERED_BY
                    or fn in ("package.json", "requirements.txt", "requirements.in")):
                real = os.path.realpath(full)
                if os.path.islink(full) or not real.startswith(troot + os.sep):
                    # Never read through a link: it can point outside the target and leak
                    # that file's contents into the report's coverage notes.
                    symlinked.append(rel)
                    continue
            if fn in NPM_LOCKS:
                if fn == "npm-shrinkwrap.json" and "package-lock.json" in files:
                    continue   # npm ignores package-lock when a shrinkwrap exists; avoid double count
                pairs, sk, ok = _collect_npm_lock(full)
                eco = "npm"
            elif fn == "package.json":
                if has_lock or covered_by_lock(root):
                    manifests += 1          # resolved via the lockfile instead
                    continue
                d, sk, ok = _collect_npm(full)
                pairs, eco = set(d.items()), "npm"
            elif fn in ("requirements.txt", "requirements.in"):
                incs = []
                d, sk, ok = _collect_pypi(full, incs)
                pairs, eco = set(d.items()), "PyPI"
                includes.extend(f"{rel} -> {i}" for i in incs)
            elif fn in LOCK_COLLECTORS:
                collector, eco = LOCK_COLLECTORS[fn]
                pairs, sk, ok = collector(full)
            elif fn in COVERED_BY:
                lock, anc = COVERED_BY[fn]
                if covered_by_lock(root, lock_dirs_by.get(lock, set()), anc):
                    manifests += 1          # resolved via its lockfile instead
                    continue
                if fn == "go.sum":          # no go.mod beside it: read go.sum directly
                    pairs, sk, ok = _collect_go_sum(full)
                    eco = "Go"
                else:
                    unsupported_files.append(rel)
                    continue
            else:
                if fn in UNSUPPORTED:
                    unsupported_files.append(rel)
                continue
            manifests += 1
            if not ok:
                parse_errors.append(rel)
                continue
            for s in sk:
                s["manifest"] = rel
                skipped_specs.append(s)
            for name, version in sorted(pairs):
                key = (name, version, eco, rel)
                if key in seen:
                    continue
                seen.add(key)
                queue.append(key)

    collected = len(queue)
    error_reasons = {}
    results = _query_batch([(n, v, e) for n, v, e, _ in queue], error_reasons)
    hit_ids = sorted({vid for r in results if r for vid in r})
    details = _vuln_details(hit_ids) if hit_ids else {}
    for (name, version, eco, rel), ids in zip(queue, results):
        if ids is None:
            errors += 1
            continue
        queried += 1
        # One advisory is often published under several ids (GHSA-…, PYSEC-…, CVE-…).
        # Report it once per package/version, keeping the first id and listing the rest.
        covered = set()
        for vid in sorted(ids, key=lambda i: (not i.startswith("GHSA-"), i)):
            vuln = details.get(vid) or {"id": vid}
            names = {vid, *(vuln.get("aliases") or [])}
            if names & covered:
                covered |= names
                continue
            covered |= names
            findings.append(
                {
                    "package": name,
                    "version": version,
                    "ecosystem": eco,
                    "id": vid,
                    "summary": (vuln.get("summary") or vuln.get("details", ""))[:200],
                    "severity": _osv_severity(vuln),
                    "manifest": rel,
                    "aliases": sorted(a for a in names if a != vid),
                }
            )
    # Coverage-honest status. The key distinction is "no dependencies exist" vs
    # "dependencies exist but VibeScan could not assess them":
    #   failed   = supported packages existed but every query errored (API unreachable)
    #   partial  = some queries errored, some specs skipped, or some manifest unparseable
    #   unsupported = recognized manifests declared deps but none were parseable, only
    #                 unparseable lockfiles were present, or a manifest failed to parse
    #   not_applicable = no recognized manifests, or manifests declaring zero deps
    declared = collected + len(skipped_specs)
    if parse_errors and collected:
        status = "partial"
    elif parse_errors:
        status = "unsupported"
    elif collected and queried == 0:
        status = "failed"
    elif collected and (errors or skipped_specs or unsupported_files or symlinked or includes):
        status = "partial"
    elif collected:
        status = "success"
    elif declared > 0:
        status = "unsupported"
    elif unsupported_files or symlinked:
        status = "unsupported"
    else:
        status = "not_applicable"
    print(json.dumps({
        "status": status,
        "manifestsFound": manifests,
        "packagesDeclared": declared,
        "packagesCollected": collected,
        "packagesQueried": queried,
        "packagesSkipped": len(skipped_specs),
        "queryErrors": errors,
        "queryErrorReasons": error_reasons,
        "unsupportedManifests": len(unsupported_files),
        "unsupportedManifestFiles": unsupported_files,
        "manifestParseErrors": parse_errors,
        "skippedSpecifications": skipped_specs[:50],
        "symlinkedManifests": symlinked,
        "includesNotFollowed": includes,
        "skippedSpecificationsTruncated": len(skipped_specs) > 50,
        "findings": findings,
    }))


if __name__ == "__main__":
    main()
