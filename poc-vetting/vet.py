#!/usr/bin/env python3
"""Static vetting of public CVE PoC repositories.

This is a triage tool, not a runner.  It scores GitHub repos for identity,
exploit evidence, hygiene and provenance, then emits a JSON + Markdown report.
A high score is a candidate for container reproduction, not proof of exploitability.
"""
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

UA = {"User-Agent": "vulnz-poc-vetter/0.1"}
EXPLOIT_EXT = {".py", ".go", ".sh", ".rb", ".js", ".ts", ".java", ".c", ".cc",
               ".cpp", ".rs", ".php", ".pl", ".ps1", ".cs", ".kt", ".swift"}
SCAN_WORDS = ("scanner", "detection", "triage", "fingerprint", "inventory",
              "assessor", "checker", "version check", "detection-only",
              "no payload", "audit")
UNSAFE = [
    (re.compile(r"curl\s+[^|\n]+\|\s*(?:sudo\s+)?(?:ba)?sh", re.I), "curl | sh"),
    (re.compile(r"wget\s+[^|\n]+\|\s*(?:sudo\s+)?(?:ba)?sh", re.I), "wget | sh"),
    (re.compile(r"--privileged", re.I), "privileged container"),
    (re.compile(r"network_mode:\s*host", re.I), "host network"),
    (re.compile(r"-\s*/:/", re.I), "host root mount"),
    (re.compile(r"rm\s+-rf\s+/(?:\s|$)", re.I), "rm -rf /"),
]

def get(url, tries=3):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=25) as r:
                return json.loads(r.read().decode("utf-8", "replace"))
        except Exception as e:
            if i == tries - 1:
                raise
            time.sleep(4 * (i + 1))

def raw(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.read(12000).decode("utf-8", "replace")

def rank_repo(cve, repo, contents, readme):
    name = repo.get("full_name", "")
    desc = repo.get("description") or ""
    files = [c.get("name", "") for c in contents] if isinstance(contents, list) else []
    code = [f for f in files if Path(f).suffix.lower() in EXPLOIT_EXT]
    text = (name + "\n" + desc + "\n" + readme).lower()
    flags, score = [], 0.0

    if cve.lower() in text:
        score += 2
    else:
        flags.append("CVE not mentioned")
    if code:
        score += 2
    else:
        flags.append("no obvious exploit file")
    if readme and len(readme) > 200:
        score += 1
    if "dockerfile" in [f.lower() for f in files] or any("docker-compose" in f for f in files):
        score += 1
    if repo.get("license"):
        score += 0.5
    if repo.get("stargazers_count", 0) >= 3:
        score += 0.5
    if repo.get("updated_at"):
        try:
            dt = datetime.fromisoformat(repo["updated_at"].replace("Z", "+00:00"))
            if (datetime.now(timezone.utc) - dt).days <= 45:
                score += 0.5
        except ValueError:
            pass
    if any(w in text for w in SCAN_WORDS):
        score -= 2
        flags.append("scanner/detection language")
    for rx, label in UNSAFE:
        if rx.search(readme):
            score -= 1
            flags.append("unsafe: " + label)
    if not code:
        verdict = "scanner-only" if any(w in text for w in SCAN_WORDS) else "unverified"
    elif score >= 5.5:
        verdict = "vetted-public-candidate"
    elif score >= 4:
        verdict = "usable-with-warning"
    else:
        verdict = "unverified"
    return {
        "repo": name, "url": repo.get("html_url"), "description": desc,
        "stars": repo.get("stargazers_count", 0), "updated_at": repo.get("updated_at"),
        "license": (repo.get("license") or {}).get("spdx_id") if repo.get("license") else None,
        "files": files[:30], "exploit_files": code, "score": round(score, 2),
        "verdict": verdict, "flags": flags,
    }

def main():
    if len(sys.argv) < 2:
        print("usage: vet.py CVE-... [CVE-...]", file=sys.stderr)
        sys.exit(2)
    outdir = Path(__file__).parent / "reports"
    outdir.mkdir(exist_ok=True)
    for cve in sys.argv[1:]:
        q = urllib.parse.quote(f'"{cve}"')
        search = get(f"https://api.github.com/search/repositories?q={q}&per_page=8&sort=stars")
        repos = []
        for item in search.get("items", []):
            try:
                contents = get(f"https://api.github.com/repos/{item['full_name']}/contents")
            except Exception:
                contents = []
            readme = ""
            try:
                rd = next((c for c in contents if c.get("name", "").lower().startswith("readme")), None)
                if rd and rd.get("download_url"):
                    readme = raw(rd["download_url"])
            except Exception:
                pass
            repos.append(rank_repo(cve, item, contents, readme))
            time.sleep(0.4)
        report = {"cve": cve, "checked_at": datetime.now(timezone.utc).isoformat(),
                  "total": search.get("total_count", 0), "repos": repos}
        (outdir / f"{cve}.json").write_text(json.dumps(report, indent=2) + "\n")
        lines = [f"# {cve} — public PoC static vetting", "",
                 f"Checked: {report['checked_at']}; GitHub search total: {report['total']}.", "",
                 "| Repo | Score | Verdict | Signals |", "|---|---:|---|---|"]
        for r in sorted(repos, key=lambda x: x["score"], reverse=True):
            lines.append(f"| [{r['repo']}]({r['url']}) | {r['score']} | {r['verdict']} | {', '.join(r['flags']) or '-'} |")
        lines += ["", "Static vet only: no clone/run. A high score is a candidate for container reproduction."]
        (outdir / f"{cve}.md").write_text("\n".join(lines) + "\n")
        print(f"{cve}: {len(repos)} candidates -> {outdir/f'{cve}.md'}")
        time.sleep(4)

if __name__ == "__main__":
    main()
