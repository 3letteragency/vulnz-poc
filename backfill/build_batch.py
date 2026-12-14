#!/usr/bin/env python3
"""Build a curated, diversified PoC batch from backfill/queue.json.

Batch 001 is intentionally small: high-value KEV and high/critical stealth
entries, used as the blind taste-test set across OpenCode/Pi/Orca models.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUEUE = ROOT / "backfill" / "queue.json"
OUT = ROOT / "backfill" / "batch-001.json"

# 3 KEV + 3 stealth, high value.  Keep the same six tasks for every model.
SELECT = [
    (8, "kev", "F5 BIG-IP APM: unauthenticated TMM RCE via /vdesk/ VDI eval injection; CVSS 9.8, advisory-only"),
    (77, "kev", "Mitel MiCollab AWV: unauthenticated XML injection -> command execution; CVSS 9.0"),
    (13, "kev", "Ping Identity PingIDM: authenticated arbitrary script execution; CVSS 9.9, Docker image available"),
    (2464, "stealth", "ClickHouse: auth/authz bypass in HTTP basic credentials and CREATE AS SELECT; agent verdict SECURITY_CONFIRMED"),
    (2582, "stealth", "RabbitMQ: management/OAuth authz bypass; agent verdict SECURITY_CONFIRMED"),
    (985, "stealth", "EMQX: MQTT authn username/credential binding bypass; agent verdict SECURITY_CONFIRMED"),
]


def main() -> None:
    q = json.loads(QUEUE.read_text())
    by_id = {x.get("poc_id"): x for x in q.get("jobs", [])}
    items = []
    for i, (signal_id, group, why) in enumerate(SELECT, 1):
        poc_id = f"vulnz-{signal_id}"
        src = by_id.get(poc_id)
        if not src:
            raise SystemExit(f"{poc_id} not in queue")
        item = {
            "sample": f"sample-{chr(64 + i)}",
            "group": group,
            "poc_id": poc_id,
            "signal_id": src["signal_id"],
            "signal_uid": src.get("signal_uid"),
            "signal_url": src.get("signal_url"),
            "tier": src["tier"],
            "product": src.get("product"),
            "vendor": src.get("vendor"),
            "cve": src.get("cve"),
            "cves": src.get("cves", []),
            "severity": src.get("severity"),
            "cvss": src.get("cvss"),
            "epss": src.get("epss"),
            "public_status": src.get("public_status"),
            "diff_verdict": src.get("diff_verdict"),
            "diff_synthesized_by": src.get("diff_synthesized_by"),
            "vuln_class": src.get("vuln_class"),
            "why": why,
            "state": src.get("state"),
        }
        items.append(item)
    doc = {
        "schema": "vulnz.backfill.batch.v1",
        "batch": "batch-001",
        "purpose": "diversified first PoC batch + blind model/runtime taste test",
        "selection": "3 KEV backfills + 3 high/critical stealth; high-value RCE/auth-bypass targets",
        "items": items,
    }
    OUT.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"wrote {OUT} ({len(items)} items)")


if __name__ == "__main__":
    main()
