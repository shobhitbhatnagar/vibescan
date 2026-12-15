#!/usr/bin/env python3
"""Scan many repos with scan.py, then build one organisation report.

    python3 scan_org.py --out ~/scans/acme --list repos.txt
    python3 scan_org.py --out ~/scans/acme --gh-org acme --jobs 6 --use-git-credentials

Repos come from --list (one URL or name per line, '#' comments allowed; bare names are
joined to --base) and/or --gh-org, which asks the GitHub CLI for the org's repos and
skips empty ones. Each repo is scanned in its own scan.py process. The batch writes:

    <out>/status.tsv   repo, exit code, seconds, findings.json path (one line per run)
    <out>/logs/        one scan log per repo
    <out>/repos.json   repo metadata (only with --gh-org)

and finally runs org_report.py into <out>. Re-running resumes: repos whose last run
succeeded are skipped unless --rescan. Credentials are never passed in URLs; with
--use-git-credentials the user's own git credential helper is used, as in scan.py.
"""
import argparse
import concurrent.futures as cf
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


def read_list(path, base):
    out = []
    for line in Path(path).read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if os.path.isdir(os.path.expanduser(line)):
            line = os.path.abspath(os.path.expanduser(line))
        elif "://" not in line and not line.startswith("git@"):
            if not base:
                sys.exit(f"error: '{line}' is a bare name; pass --base https://github.com/ORG")
            line = base.rstrip("/") + "/" + line
        out.append(line)
    return out


def gh_org(org, out_dir, include_archived):
    if not shutil.which("gh"):
        sys.exit("error: --gh-org needs the GitHub CLI (gh); use --list instead")
    cmd = ["gh", "repo", "list", org, "--limit", "10000",
           "--json", "name,isArchived,isEmpty,visibility,diskUsage,url"]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f"error: gh repo list failed: {p.stderr.strip()[:300]}")
    repos = json.loads(p.stdout or "[]")
    (out_dir / "repos.json").write_text(json.dumps(repos, indent=1))
    keep = [r for r in repos if not r.get("isEmpty") and (include_archived or not r.get("isArchived"))]
    print(f"{org}: {len(repos)} repos, {len(repos) - len(keep)} skipped (empty"
          f"{'' if include_archived else ' or archived'}), {len(keep)} to scan")
    return [r.get("url") or f"https://github.com/{org}/{r['name']}" for r in keep]


def name_of(url):
    return SAFE_NAME.sub("_", url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")) or "repo"


def last_status(status_file):
    st = {}
    if status_file.is_file():
        for line in status_file.read_text().splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                st[parts[0]] = parts
    return st


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", required=True, help="batch folder: status.tsv, logs/, and the org report")
    ap.add_argument("--list", help="file with one repo URL or name per line")
    ap.add_argument("--base", help="prefix for bare names in --list, e.g. https://github.com/acme")
    ap.add_argument("--gh-org", help="list repos with `gh repo list ORG` (skips empty repos)")
    ap.add_argument("--include-archived", action="store_true", help="with --gh-org, also scan archived repos")
    ap.add_argument("--jobs", type=int, default=4, help="parallel scans (default 4)")
    ap.add_argument("--timeout", type=int, default=1800, help="seconds per repo (default 1800)")
    ap.add_argument("--rescan", action="store_true", help="scan again even if the last run succeeded")
    ap.add_argument("--use-git-credentials", action="store_true",
                    help="let git use your own credential helper for private repos (passed to scan.py)")
    ap.add_argument("--no-install", action="store_true", help="passed to scan.py")
    ap.add_argument("--limit", type=int, help="scan at most N repos (for a trial run)")
    ap.add_argument("--title", help="org report title")
    ap.add_argument("--no-report", action="store_true", help="scan only; don't build the org report")
    a = ap.parse_args(argv)

    out = Path(a.out).expanduser()
    if out.is_symlink():
        sys.exit(f"error: refusing to write into symlinked folder {out}")
    (out / "logs").mkdir(parents=True, exist_ok=True)
    urls = []
    if a.list:
        urls += read_list(a.list, a.base)
    if a.gh_org:
        urls += gh_org(a.gh_org, out, a.include_archived)
    if not urls:
        sys.exit("error: give --list and/or --gh-org")
    if any(re.match(r"https?://[^/]*@", u) for u in urls):
        sys.exit("error: a repo URL contains credentials; remove them (use --use-git-credentials instead)")
    urls = list(dict.fromkeys(urls))
    status_file = out / "status.tsv"
    prev = last_status(status_file)
    todo = [u for u in urls if a.rescan or prev.get(name_of(u), [None, None])[1] != "0"]
    if a.limit:
        todo = todo[:a.limit]
    print(f"{len(urls)} repos · {len(urls) - len(todo)} already scanned · {len(todo)} to scan · {a.jobs} jobs")

    lock = threading.Lock()
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    done = [0]

    def run(url):
        name = name_of(url)
        cmd = [sys.executable, str(HERE / "scan.py"), url, "--no-update-check"]
        if a.use_git_credentials:
            cmd.append("--use-git-credentials")
        if a.no_install:
            cmd.append("--no-install")
        t0 = time.time()
        log = out / "logs" / f"{name}.log"
        try:
            with open(log, "w") as fh:
                rc = subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT, env=env,
                                    timeout=a.timeout).returncode
        except subprocess.TimeoutExpired:
            rc = "timeout"
        findings = ""
        try:
            m = re.search(r"^findings: *(.+)$", log.read_text(errors="replace"), re.M)
            findings = m.group(1).strip() if m else ""
        except OSError:
            pass
        with lock:
            with open(status_file, "a") as fh:
                fh.write(f"{name}\t{rc}\t{int(time.time() - t0)}\t{findings}\n")
            done[0] += 1
            flag = "ok " if rc == 0 else f"rc={rc}"
            print(f"[{done[0]}/{len(todo)}] {flag} {name} ({int(time.time() - t0)}s)", flush=True)
        return rc

    with cf.ThreadPoolExecutor(max_workers=max(1, a.jobs)) as ex:
        results = list(ex.map(run, todo))
    bad = sum(1 for r in results if r != 0)
    print(f"scanned {len(todo)} · failed {bad}")

    if a.no_report:
        return 0
    cmd = [sys.executable, str(HERE / "org_report.py"), "--status", str(status_file), "--out", str(out)]
    if (out / "repos.json").is_file():
        cmd += ["--meta", str(out / "repos.json")]
    if a.title:
        cmd += ["--title", a.title]
    return subprocess.run(cmd).returncode


if __name__ == "__main__":
    sys.exit(main())
