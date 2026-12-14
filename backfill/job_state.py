#!/usr/bin/env python3
"""Claim, checkpoint, pause, resume and finish a resumable PoC job.

The authoritative state is `poc/vulnz-<signal_id>/job.json`.  The queue is a
backlog; a preempted or crashed agent resumes from the last checkpoint here.

Examples:
    python3 backfill/job_state.py claim --poc-id vulnz-46 --agent box-1
    python3 backfill/job_state.py checkpoint --poc-id vulnz-46 --step build \
        --result ok --notes "image sha256:..."
    python3 backfill/job_state.py pause --poc-id vulnz-46 --reason "new KEV"
    python3 backfill/job_state.py resume --poc-id vulnz-46 --agent box-1
    python3 backfill/job_state.py finish --poc-id vulnz-46 --status done
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUEUE = ROOT / "backfill" / "queue.json"
SCHEMA = "vulnz.poc_job.v1"
STATE_BY_STEP = {
    "source": "claimed",
    "build": "building",
    "vulnerable": "running_vulnerable",
    "fixed": "running_fixed",
    "package": "packaging",
    "verify": "verifying",
    "publish": "verifying",
    "done": "done",
}


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def job_path(poc_id: str) -> Path:
    return ROOT / "poc" / poc_id / "job.json"


def queue_item(poc_id: str) -> dict:
    if not QUEUE.exists():
        return {}
    doc = json.loads(QUEUE.read_text())
    for item in doc.get("jobs", []):
        if item.get("poc_id") == poc_id:
            return item
    return {}


def load(poc_id: str) -> dict:
    p = job_path(poc_id)
    if p.exists():
        return json.loads(p.read_text())
    item = queue_item(poc_id)
    if not item or not item.get("signal_id"):
        raise SystemExit(f"{poc_id}: no job.json and no queue entry with a signal_id")
    return {
        "schema": SCHEMA,
        "poc_id": poc_id,
        "signal_id": int(item["signal_id"]),
        "signal_uid": item.get("signal_uid"),
        "tier": item.get("tier"),
        "state": "queued",
        "step": "source",
        "attempt": 0,
        "agent": None,
        "lease_until": None,
        "preempted": False,
        "reason": "",
        "updated_at": now(),
        "checkpoints": [],
        "artifacts": {},
        "notes": item.get("notes", ""),
    }


def save(poc_id: str, doc: dict) -> None:
    p = job_path(poc_id)
    p.parent.mkdir(parents=True, exist_ok=True)
    doc["updated_at"] = now()
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n")
    os.replace(tmp, p)


def locked(poc_id: str):
    p = job_path(poc_id)
    p.parent.mkdir(parents=True, exist_ok=True)
    lock = p.with_suffix(".json.lock")
    fh = lock.open("w")
    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
    return fh


def add_checkpoint(doc: dict, step: str, result: str, notes: str = "", sha: str | None = None,
                   digest: str | None = None) -> None:
    doc["checkpoints"].append({
        "step": step,
        "at": now(),
        "result": result,
        "notes": notes,
        "sha": sha,
        "digest": digest,
    })


def cmd_claim(args) -> None:
    fh = locked(args.poc_id)
    try:
        doc = load(args.poc_id)
        if doc["state"] in ("done",):
            raise SystemExit(f"{args.poc_id}: already done")
        doc["state"] = "claimed"
        doc["step"] = "source"
        doc["attempt"] = int(doc.get("attempt", 0)) + 1
        doc["agent"] = args.agent
        doc["lease_until"] = (datetime.now(timezone.utc) + timedelta(seconds=args.lease)).isoformat()
        doc["preempted"] = False
        add_checkpoint(doc, "source", "ok", f"claimed by {args.agent}")
        save(args.poc_id, doc)
        print(json.dumps(doc, indent=2))
    finally:
        fh.close()


def cmd_checkpoint(args) -> None:
    fh = locked(args.poc_id)
    try:
        doc = load(args.poc_id)
        doc["step"] = args.step
        if args.state:
            doc["state"] = args.state
        else:
            doc["state"] = STATE_BY_STEP.get(args.step, doc.get("state", "claimed"))
        if args.lease:
            doc["lease_until"] = (datetime.now(timezone.utc) + timedelta(seconds=args.lease)).isoformat()
        add_checkpoint(doc, args.step, args.result, args.notes, args.sha, args.digest)
        save(args.poc_id, doc)
        print(json.dumps(doc, indent=2))
    finally:
        fh.close()


def cmd_pause(args) -> None:
    fh = locked(args.poc_id)
    try:
        doc = load(args.poc_id)
        doc["state"] = "paused"
        doc["preempted"] = True
        doc["reason"] = args.reason
        add_checkpoint(doc, doc.get("step", "source"), "paused", args.reason)
        save(args.poc_id, doc)
        print(json.dumps(doc, indent=2))
    finally:
        fh.close()


def cmd_resume(args) -> None:
    fh = locked(args.poc_id)
    try:
        doc = load(args.poc_id)
        doc["state"] = "claimed"
        doc["agent"] = args.agent
        doc["lease_until"] = (datetime.now(timezone.utc) + timedelta(seconds=args.lease)).isoformat()
        doc["preempted"] = False
        doc["attempt"] = int(doc.get("attempt", 0)) + 1
        doc["reason"] = ""
        add_checkpoint(doc, doc.get("step", "source"), "resumed", f"resumed by {args.agent}")
        save(args.poc_id, doc)
        print(json.dumps(doc, indent=2))
    finally:
        fh.close()


def cmd_finish(args) -> None:
    fh = locked(args.poc_id)
    try:
        doc = load(args.poc_id)
        doc["state"] = args.status
        if args.status == "done":
            doc["step"] = "done"
        doc["reason"] = args.reason
        add_checkpoint(doc, doc.get("step", "source"), "ok" if args.status == "done" else "fail", args.reason)
        save(args.poc_id, doc)
        print(json.dumps(doc, indent=2))
    finally:
        fh.close()


def cmd_show(args) -> None:
    print(json.dumps(load(args.poc_id), indent=2))


def cmd_list(args) -> None:
    for p in sorted((ROOT / "poc").glob("vulnz-*/job.json")):
        doc = json.loads(p.read_text())
        print(f"{doc['poc_id']:12} {doc['state']:18} {doc['step']:12} {doc.get('agent') or '-'} {doc.get('lease_until') or '-'}")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--poc-id", required=True)
        p.add_argument("--agent", default="agent")
        p.add_argument("--lease", type=int, default=7200, help="lease seconds")
        p.add_argument("--reason", default="")

    c = sub.add_parser("claim"); common(c); c.set_defaults(func=cmd_claim)
    c = sub.add_parser("resume"); common(c)
    c.add_argument("--notes", default="")
    c.set_defaults(func=cmd_resume)
    c = sub.add_parser("checkpoint"); common(c)
    c.add_argument("--step", required=True, choices=["source", "build", "vulnerable", "fixed", "package", "verify", "publish", "done"])
    c.add_argument("--result", default="ok", choices=["ok", "fail", "info", "paused", "resumed"])
    c.add_argument("--notes", default="")
    c.add_argument("--state", default="")
    c.add_argument("--sha", default=None)
    c.add_argument("--digest", default=None)
    c.set_defaults(func=cmd_checkpoint)
    c = sub.add_parser("pause"); common(c); c.set_defaults(func=cmd_pause)
    c = sub.add_parser("finish"); common(c)
    c.add_argument("--status", required=True, choices=["done", "failed", "blocked"])
    c.set_defaults(func=cmd_finish)
    c = sub.add_parser("show"); c.add_argument("--poc-id", required=True); c.set_defaults(func=cmd_show)
    c = sub.add_parser("list"); c.set_defaults(func=cmd_list)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
