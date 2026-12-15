#!/usr/bin/env python3
"""Parse dependency manifests under a target dir and query OSV.dev for known vulns.

Supports package-lock.json / npm-shrinkwrap.json (v1-v3, incl. transitive deps),
package.json (npm, exact pins only when no lockfile covers it) and requirements.txt (PyPI).
Emits JSON:
{"findings": [{"package","version","ecosystem","id","summary","severity","manifest"}]}
Emits a coverage-honest status (success/partial/failed/unsupported/not_applicable) with declared/collected/queried/skipped counts, parse errors, unsupported manifests, and skipped specs so the pipeline degrades cleanly.
"""
import json
import os
import re
import sys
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


OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"


def _post(url, payload, timeout=30):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def _query_batch(items):
    """items: [(name, version, eco)] -> (list of vuln-id lists | None per item).
    None means that item's query errored. Uses /v1/querybatch (1000 per request)."""
    if os.environ.get("VIBESCAN_OFFLINE"):
        return [None] * len(items)
    out = []
    for i in range(0, len(items), 1000):
        chunk = items[i:i + 1000]
        try:
            res = _post(OSV_BATCH, {"queries": [
                {"version": v, "package": {"name": n, "ecosystem": e}} for n, v, e in chunk]})
            results = res.get("results") or []
            if len(results) != len(chunk):
                raise ValueError("batch result length mismatch")
            out.extend([[x.get("id") for x in (r.get("vulns") or []) if x.get("id")] for r in results])
        except Exception:
            out.extend([None] * len(chunk))
    return out


def _vuln_details(ids):
    """Fetch full records for the unique vuln ids (summary + severity), concurrently."""
    from concurrent.futures import ThreadPoolExecutor

    def get(vid):
        try:
            with urllib.request.urlopen(OSV_VULN + urllib.parse.quote(vid), timeout=15) as r:
                return vid, json.loads(r.read())
        except Exception:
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
    UNSUPPORTED = {"yarn.lock", "pnpm-lock.yaml",
                   "poetry.lock", "Pipfile.lock", "uv.lock", "go.mod", "go.sum", "Cargo.lock",
                   "Gemfile.lock", "composer.lock", "packages.lock.json",
                   # ecosystem manifests we detect but don't assess yet — surfaced as
                   # unsupported so a Maven/Gradle/etc. project can't read as "0 findings / clean"
                   "pom.xml", "build.gradle", "build.gradle.kts", "Cargo.toml",
                   "composer.json", "Gemfile", "Pipfile"}
    SKIP_DIRS = ("node_modules", ".git", ".vibescan")

    # Pass 1: find directories holding a parseable npm lockfile. A package.json in that
    # directory or below (npm workspaces) is resolved through the lockfile, so its
    # ^/~ ranges are not reported as "skipped" — the lockfile pins what actually installs.
    lock_dirs = set()
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        if any(fn in files for fn in NPM_LOCKS):
            lock_dirs.add(os.path.abspath(root))

    def covered_by_lock(d):
        d = os.path.abspath(d)
        top = os.path.abspath(target)
        while True:
            if d in lock_dirs:
                return True
            if d == top or os.path.dirname(d) == d:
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
            if fn in NPM_LOCKS or fn in ("package.json", "requirements.txt", "requirements.in"):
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
    results = _query_batch([(n, v, e) for n, v, e, _ in queue])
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
