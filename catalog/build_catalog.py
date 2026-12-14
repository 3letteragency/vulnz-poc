#!/usr/bin/env python3
"""Generate catalog/index.json from poc/vulnz-*/poc.json.

The feed watcher consumes this catalog (or walks the manifests directly).  The
catalog is discovery only; the verifier attestation is the trust record.

Set POC_REPO_URL (e.g. https://github.com/org/vulnz-poc) to populate
artifact_url with a commit-pinned tree link.
"""
from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "catalog" / "index.json"


def path_commit(path: str) -> str | None:
    try:
        return subprocess.check_output(
            ["git", "-C", str(ROOT), "log", "-1", "--format=%H", "--", path],
            text=True, stderr=subprocess.DEVNULL,
        ).strip() or None
    except Exception:
        return None


def main() -> None:
    repo = os.environ.get("POC_REPO_URL", "").rstrip("/")
    entries = []
    for manifest in sorted((ROOT / "poc").glob("vulnz-*/poc.json")):
        doc = json.loads(manifest.read_text())
        rel = str(manifest.parent.relative_to(ROOT))
        sha = path_commit(rel)
        url = f"{repo}/tree/{sha}/{rel}" if repo and sha else None
        att = ROOT / "attestations" / doc["poc_id"]
        ver = doc.get("verification") or {}
        # Until the verifier writes a separate verified_commit, the current path
        # commit is the verified revision; a later path change marks drift.
        entries.append({
            "poc_id": doc["poc_id"],
            "signal_id": doc["signal_id"],
            "signal_uid": doc.get("signal_uid"),
            "revision": doc.get("revision", 1),
            "status": doc.get("status"),
            "path": rel,
            "path_commit": sha,
            "verified_commit": sha,
            "artifact_url": url,
            "attestation": str(att.relative_to(ROOT)) if att.exists() else None,
            "verifier": ver.get("verifier"),
            "verified_at": ver.get("checked_at"),
            "vulnerable": ver.get("vulnerable"),
            "fixed": ver.get("fixed"),
            "visibility": doc.get("visibility", "public"),
        })
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({
        "schema": "vulnz.poc_catalog.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "entries": entries,
    }, indent=2) + "\n")
    print(f"wrote {OUT} ({len(entries)} entries)")


if __name__ == "__main__":
    main()
