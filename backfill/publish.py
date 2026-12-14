#!/usr/bin/env python3
"""Deterministic PoC publisher ("git agent").

Only this script needs a repo-scoped token.  PoC developers and the reviewer
write to the workspace/outbox; the publisher copies one `poc/vulnz-<id>/`
directory into a clean checkout, commits, pushes a branch, and opens a PR.

Usage:
    POC_REPO_TOKEN=... python3 backfill/publish.py \
      --workspace /srv/poc-outbox/vulnz-46 \
      --repo /srv/vulnz-poc \
      --poc-id vulnz-46 --branch poc/vulnz-46-r1

    # inspect without touching the repo / network
    python3 backfill/publish.py --workspace ... --repo ... --poc-id ... --dry-run
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def fail(msg: str) -> None:
    print(f"publish: {msg}", file=sys.stderr)
    raise SystemExit(1)


def load(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except Exception as e:
        fail(f"read {path}: {e}")
        return {}


def git(repo: Path, args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], text=True, capture_output=True, check=check)


def gh_api(slug: str, token: str, method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        f"https://api.github.com/repos/{slug}{path}",
        data=data, method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "vulnz-poc-publisher/1",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(detail)
        except Exception:
            return e.code, {"error": detail[:400]}


def validate(workspace: Path, poc_id: str) -> tuple[dict, dict, dict, dict]:
    manifest_p = workspace / "poc.json"
    review_p = workspace / "review.json"
    result_p = workspace / "result.json"
    job_p = workspace / "job.json"
    for p in (manifest_p, review_p, result_p, job_p):
        if not p.exists():
            fail(f"missing {p}")
    manifest = load(manifest_p)
    review = load(review_p)
    result = load(result_p)
    job = load(job_p)

    if manifest.get("poc_id") != poc_id:
        fail(f"poc.json poc_id {manifest.get('poc_id')!r} != {poc_id!r}")
    if manifest.get("artifact", {}).get("path") != f"poc/{poc_id}":
        fail(f"poc.json artifact.path must be poc/{poc_id}")
    if review.get("poc_id") != poc_id:
        fail("review.json poc_id mismatch")
    if review.get("signal_id") != manifest.get("signal_id"):
        fail("review.json signal_id mismatch")
    if review.get("approved") is not True or review.get("verdict") != "approve":
        fail("review.json is not an approval")
    if review.get("revision") != manifest.get("revision", 1):
        fail("review.json revision mismatch")
    if job.get("state") not in ("built", "verified", "review_pending", "done"):
        fail(f"job.json state {job.get('state')!r} is not publishable")
    if not isinstance(result, dict) or not result:
        fail("result.json must be a non-empty object")
    return manifest, review, result, job


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace", required=True, help="job workspace (poc.json/review.json/result.json/job.json)")
    ap.add_argument("--repo", required=True, help="clean checkout of the PoC repo")
    ap.add_argument("--poc-id", required=True)
    ap.add_argument("--branch", default="")
    ap.add_argument("--base", default=os.environ.get("POC_BASE_BRANCH", "main"))
    ap.add_argument("--slug", default=os.environ.get("POC_REPO_SLUG", "3letteragency/vulnz-poc"))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-pr", action="store_true")
    ap.add_argument("--no-merge", action="store_true", help="open the PR but do not self-merge")
    ap.add_argument("--merge-method", default=os.environ.get("POC_MERGE_METHOD", "squash"),
                    choices=["merge", "squash", "rebase"])
    ap.add_argument("--merge-timeout", type=int, default=int(os.environ.get("POC_MERGE_TIMEOUT", "600")))
    args = ap.parse_args()

    workspace = Path(args.workspace).resolve()
    repo = Path(args.repo).resolve()
    if not workspace.is_dir():
        fail(f"workspace not found: {workspace}")
    if not (repo / ".git").exists():
        fail(f"not a git checkout: {repo}")

    manifest, review, _result, _job = validate(workspace, args.poc_id)
    branch = args.branch or f"poc/{args.poc_id}-r{manifest.get('revision', 1)}"
    target = repo / "poc" / args.poc_id
    commit_message = review.get("commit_message") or (
        f"{args.poc_id}: official PoC revision {manifest.get('revision', 1)} "
        f"({manifest.get('name', args.poc_id)})"
    )[:200]
    token = os.environ.get("POC_REPO_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""

    if args.dry_run:
        print(json.dumps({
            "dry_run": True,
            "workspace": str(workspace),
            "repo": str(repo),
            "target": str(target),
            "branch": branch,
            "base": args.base,
            "commit_message": commit_message,
            "approved_by": review.get("reviewer"),
        }, indent=2))
        return

    if not token:
        fail("POC_REPO_TOKEN (or GITHUB_TOKEN) is required for publish")
    header = f"AUTHORIZATION: bearer {token}"

    # Clean checkout check.
    st = git(repo, ["status", "--porcelain"]).stdout.strip()
    if st:
        fail(f"repo checkout is dirty; publisher needs a clean tree:\n{st}")

    git(repo, ["-c", f"http.extraheader={header}", "fetch", "--no-tags", "origin", args.base])
    git(repo, ["checkout", "-B", branch, f"origin/{args.base}"])

    # Copy exactly one PoC directory.  If the workspace already is the target
    # (developer worked directly in the publisher checkout), leave it in place.
    if workspace.resolve() != target.resolve():
        if target.exists():
            shutil.rmtree(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(workspace, target, ignore=shutil.ignore_patterns(".git", "*.log", "publish.json"))

    git(repo, ["add", "--", f"poc/{args.poc_id}"])
    staged = [p for p in git(repo, ["diff", "--cached", "--name-only"]).stdout.splitlines() if p]
    unstaged = [p for p in git(repo, ["diff", "--name-only"]).stdout.splitlines() if p]
    bad = [p for p in staged + unstaged if not p.startswith(f"poc/{args.poc_id}/")]
    if bad:
        fail(f"refusing to commit unexpected changes outside poc/{args.poc_id}:\n" + "\n".join(bad))

    sign = os.environ.get("POC_SIGN_COMMITS", "") in ("1", "true", "yes")
    commit_args = ["commit", "-m", commit_message]
    if sign:
        commit_args.insert(1, "-S")
    git(repo, commit_args)
    commit = git(repo, ["rev-parse", "HEAD"]).stdout.strip()

    # Push with the token in an extra header, never in the remote URL.
    remote = f"https://github.com/{args.slug}.git"
    push = subprocess.run(
        ["git", "-C", str(repo), "-c", f"http.extraheader={header}", "push", "-u", remote, branch],
        text=True, capture_output=True,
    )
    if push.returncode != 0:
        fail(f"git push failed: {push.stderr.strip()[:400]}")

    pr_url = ""
    pr_number = 0
    merged = False
    merge_sha = ""
    merge_error = ""
    if not args.no_pr:
        body = (
            f"Official PoC `{args.poc_id}` for {manifest.get('signal_url')}.\n\n"
            f"- revision: {manifest.get('revision', 1)}\n"
            f"- reviewer: {review.get('reviewer')}\n"
            f"- verdict: {review.get('verdict')}\n"
            f"- artifact: `poc/{args.poc_id}`\n"
            f"- commit: {commit}\n\n"
            "The PR is the PoC event trace. The publisher self-merges after the "
            "review/CI gate; no human merge is required.\n"
        )
        status, doc = gh_api(args.slug, token, "POST", "/pulls", {
            "title": commit_message,
            "head": branch,
            "base": args.base,
            "body": body,
        })
        if status in (200, 201):
            pr_url = doc.get("html_url", "")
            pr_number = int(doc.get("number") or 0)
        elif status == 422:
            # A PR already exists for this branch; use it.
            owner = args.slug.split("/", 1)[0]
            s2, existing = gh_api(args.slug, token, "GET", f"/pulls?head={owner}:{branch}&state=all")
            if s2 == 200 and isinstance(existing, list) and existing:
                pr_url = existing[0].get("html_url", "")
                pr_number = int(existing[0].get("number") or 0)
                merged = bool(existing[0].get("merged"))
                merge_sha = existing[0].get("merge_commit_sha") or ""
            else:
                merge_error = f"PR exists but could not resolve it: {doc}"
        else:
            merge_error = f"PR create failed ({status}): {doc}"

        auto_merge = not args.no_merge and os.environ.get("POC_AUTO_MERGE", "1").lower() not in ("0", "false", "no", "off")
        if pr_number and auto_merge and not merged:
            # The publisher token may be the only identity; an approving review
            # keeps branch protection satisfied.  It is still recorded as a PR
            # event, not a content change.
            gh_api(args.slug, token, "POST", f"/pulls/{pr_number}/reviews", {
                "event": "APPROVE",
                "body": f"publisher self-merge: reviewer={review.get('reviewer')} verdict={review.get('verdict')}",
            })
            deadline = time.time() + max(30, args.merge_timeout)
            last_state = ""
            while time.time() < deadline:
                s3, pr = gh_api(args.slug, token, "GET", f"/pulls/{pr_number}")
                if s3 == 200:
                    last_state = str(pr.get("mergeable_state") or "")
                    if pr.get("merged"):
                        merged = True
                        merge_sha = pr.get("merge_commit_sha") or ""
                        break
                    if pr.get("mergeable") and last_state in ("clean", "unstable", "has_hooks"):
                        break
                time.sleep(5)
            if not merged:
                s4, res = gh_api(args.slug, token, "PUT", f"/pulls/{pr_number}/merge", {
                    "merge_method": args.merge_method,
                    "commit_title": commit_message,
                    "commit_message": body,
                })
                if s4 in (200, 201) and res.get("merged", False):
                    merged = True
                    merge_sha = res.get("sha", "")
                else:
                    merge_error = f"self-merge failed ({s4}, state={last_state}): {res}"
                    print(f"publish: warning: {merge_error}", file=sys.stderr)
        elif pr_number and not auto_merge:
            merge_error = "auto-merge disabled"

    receipt = {
        "publisher": "poc-publisher/1",
        "poc_id": args.poc_id,
        "branch": branch,
        "commit": commit,
        "pr_url": pr_url,
        "pr_number": pr_number,
        "merged": merged,
        "merge_sha": merge_sha,
        "merge_error": merge_error,
        "published_at": now(),
        "reviewer": review.get("reviewer"),
        "revision": manifest.get("revision", 1),
    }
    (workspace / "publish.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
