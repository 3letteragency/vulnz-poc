#!/usr/bin/env python3
"""Aggregate the vulnz.watch backfill queue.

The queue is keyed by the feed entry.  A job's canonical directory is
`poc/vulnz-<signal_id>/`; the product/CVE are metadata.  Entries without a
feed signal are marked feed_missing: ingest the KEV/CVE record first.

Usage:
    python3 backfill/build_queue.py            # use cached feed snapshots
    python3 backfill/build_queue.py --refresh  # fetch the live feed
"""
from __future__ import annotations

import argparse
import json
import time
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKFILL = ROOT / "backfill"
DATA = BACKFILL / "data"
KEV_DIR = ROOT / "kev-candidates-2026"
FEED = "https://vulnz.watch"
UA = {"User-Agent": "vulnz-poc-backfill/0.1"}
NOW = datetime.now(timezone.utc)
KEV_NEW_DAYS = 30


def fetch_signals(kind: str | None, min_sev: str | None, since: str, limit: int = 500) -> list[dict]:
    out: list[dict] = []
    offset = 0
    while True:
        params = [f"since={since}", f"limit={limit}", f"offset={offset}"]
        if kind:
            params.append(f"kind={kind}")
        if min_sev:
            params.append(f"min_sev={min_sev}")
        url = f"{FEED}/api/signals?{'&'.join(params)}"
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=45) as resp:
            doc = json.load(resp)
        page = doc.get("signals") or []
        if not page:
            break
        out.extend(page)
        offset += limit
        if offset > 30000:
            break
        time.sleep(0.1)
    return out


def load_or_fetch(path: Path, refresh: bool, fetcher) -> list[dict]:
    if path.exists() and not refresh:
        return json.loads(path.read_text())
    data = fetcher()
    DATA.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1) + "\n")
    return data


def load_kev_snapshot() -> dict[str, dict]:
    """CISA KEV records plus the curated public-PoC status where available."""
    cisa = json.loads((KEV_DIR / "data" / "cisa_kev.json").read_text())["vulnerabilities"]
    curated = {r["cve"]: r for r in json.loads((KEV_DIR / "kev-2026-rce-candidates.json").read_text())}
    epss = json.loads((KEV_DIR / "data" / "kev_ytd_epss.json").read_text())
    cvss = json.loads((KEV_DIR / "data" / "cvss.json").read_text())
    out: dict[str, dict] = {}
    for v in cisa:
        cve = v["cveID"].upper()
        date = v.get("dateAdded", "")
        if not date or date < (NOW - timedelta(days=366)).strftime("%Y-%m-%d"):
            continue
        row = curated.get(cve, {})
        e = epss.get(cve, {})
        out[cve] = {
            "cve": cve,
            "date_added": date,
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "name": v.get("vulnerabilityName", ""),
            "description": v.get("shortDescription", ""),
            "impact": row.get("impact", ""),
            "public_status": row.get("public_status", "unknown"),
            "cvss": row.get("cvss") or cvss.get(cve),
            "epss": float(row.get("epss") or e.get("epss") or 0),
            "epss_percentile": float(row.get("epss_percentile") or e.get("percentile") or 0),
            "public_repos": row.get("repos", ""),
            "curated_score": row.get("score"),
        }
    return out


def _published(p: Path) -> bool:
    """An artifact is DONE only after the reviewer approved it (or the
    publisher recorded a merge). Merely existing in the repo means it is
    still legacy/imported and needs the review pipeline."""
    d = p.parent
    if (d / "publish.json").exists():
        return True
    rp = d / "review.json"
    if not rp.exists():
        return False
    try:
        review = json.loads(rp.read_text())
    except Exception:
        return False
    return review.get("approved") is True and review.get("verdict") == "approve"


def load_existing() -> tuple[dict[int, dict], dict[str, dict], dict[int, dict], dict[str, dict]]:
    by_signal: dict[int, dict] = {}
    by_cve: dict[str, dict] = {}
    legacy_by_signal: dict[int, dict] = {}
    legacy_by_cve: dict[str, dict] = {}
    for p in sorted((ROOT / "poc").glob("vulnz-*/poc.json")):
        doc = json.loads(p.read_text())
        legacy_by_signal[doc["signal_id"]] = doc
        for cve in doc.get("cves") or ([doc["cve"]] if doc.get("cve") else []):
            legacy_by_cve[cve] = doc
        if _published(p):
            by_signal[doc["signal_id"]] = doc
            for cve in doc.get("cves") or ([doc["cve"]] if doc.get("cve") else []):
                by_cve[cve] = doc
    return by_signal, by_cve, legacy_by_signal, legacy_by_cve


def kind_rank(kind: str) -> int:
    return {
        "KEV": 0,
        "CVE": 1,
        "GHSA": 2,
        "OSS_SEC": 3,
        "MULTI_BRANCH": 4,
        "NUCLEI_PR": 5,
        "METASPLOIT_PR": 6,
        "EPSS_SPIKE": 7,
    }.get(kind, 9)


def primary_by_cve(signals: list[dict]) -> dict[str, dict]:
    grouped: dict[str, list[dict]] = defaultdict(list)
    for sig in signals:
        cve = (sig.get("cve_id") or "").upper()
        if cve:
            grouped[cve].append(sig)
    out: dict[str, dict] = {}
    for cve, rows in grouped.items():
        rows.sort(key=lambda s: (kind_rank(s.get("kind", "")), -s.get("score", 0), s.get("observed_at", "")))
        out[cve] = rows[0]
    return out


def sibling_ids(signals: list[dict], cve: str, anchor_id: int | None) -> list[int]:
    ids = sorted({int(s["id"]) for s in signals if (s.get("cve_id") or "").upper() == cve and int(s["id"]) != anchor_id})
    return ids


def public_status_from_feed(sig: dict | None) -> str:
    if not sig:
        return "unknown"
    meta = sig.get("meta") or {}
    if meta.get("poc_refs"):
        return "public"
    if meta.get("detection_refs"):
        return "scanner-only"
    if meta.get("has_poc"):
        return "poc-indicator"
    return "none"


def score_high_crit(sig: dict) -> float:
    meta = sig.get("meta") or {}
    score = 0.0
    score += 30 if sig.get("severity") == "CRITICAL" else 15
    cvss = meta.get("cvss") or 0
    score += min(30.0, float(cvss) / 10.0 * 30.0)
    epss = float(meta.get("epss") or 0)
    score += min(20.0, epss * 200.0)
    if not meta.get("poc_refs"):
        score += 10
    if meta.get("detection_refs"):
        score += 5
    if (sig.get("kind") or "") == "CVE":
        score += 5
    if sig.get("observed_at", "") >= (NOW - timedelta(days=30)).strftime("%Y-%m-%d"):
        score += 5
    return round(score, 2)


def priority_for(tier: str, score: float) -> int:
    base = {
        "NEW_KEV": 1200,
        "STEALTH": 1150,
        "STEALTH_REVIEW": 1100,
        "KEV_NO_POC": 900,
        "KEV_SCANNER_ONLY": 880,
        "KEV_REVIEW": 860,
        "STEALTH_WAIT_DIFF": 850,
        "STEALTH_BACKFILL": 700,
        "HIGH_CRIT_BACKFILL": 600,
        "PUBLIC_UPGRADE": 400,
        "STEALTH_MAINTENANCE": 200,
        "LINK_ONLY": 100,
        "DONE": 0,
    }.get(tier, 200)
    # Class priority is strict; score orders within a class.
    return int(base * 1000 + score)


def make_item(**kw) -> dict:
    item = {
        "poc_id": None,
        "signal_id": None,
        "signal_uid": None,
        "signal_url": None,
        "signal_kind": None,
        "signal_primary_cve": None,
        "origin_signal_id": None,
        "related_signal_ids": [],
        "cve": None,
        "cves": [],
        "vendor": "",
        "product": "",
        "severity": "",
        "cvss": None,
        "epss": None,
        "public_status": "unknown",
        "diff_verdict": None,
        "diff_synthesized_by": None,
        "vuln_class": None,
        "diff_confidence": None,
        "diff_summary": None,
        "tier": "",
        "reason": "",
        "priority": 0,
        "score": 0.0,
        "recency": "",
        "window": "",
        "state": "queued",
        "existing_artifact": None,
        "job_state": None,
        "notes": "",
    }
    item.update(kw)
    if item["signal_id"] and not item["poc_id"]:
        item["poc_id"] = f"vulnz-{item['signal_id']}"
    if item["signal_id"] and not item["origin_signal_id"]:
        item["origin_signal_id"] = item["signal_id"]
    if item["signal_id"] and not item["signal_url"]:
        item["signal_url"] = f"{FEED}/v/{item['signal_id']}"
    if not item["cves"] and item["cve"]:
        item["cves"] = [item["cve"]]
    return item


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--refresh", action="store_true", help="fetch live feed instead of cached snapshots")
    args = ap.parse_args()

    DATA.mkdir(parents=True, exist_ok=True)
    since = (NOW - timedelta(days=366)).strftime("%Y-%m-%dT00:00:00Z")
    kev_feed = load_or_fetch(DATA / "feed_kev_12m.json", args.refresh,
                             lambda: fetch_signals("KEV", None, since))
    high_feed = load_or_fetch(DATA / "feed_high_crit_12m.json", args.refresh,
                              lambda: fetch_signals(None, "HIGH", since))
    kev_snapshot = load_kev_snapshot()
    existing_by_signal, existing_by_cve, legacy_by_signal, legacy_by_cve = load_existing()

    kev_by_cve = primary_by_cve(kev_feed)
    all_by_cve = primary_by_cve(kev_feed + high_feed)
    all_signals = kev_feed + high_feed
    items: list[dict] = []
    seen_cves: set[str] = set()

    # KEV backlog: use the CISA snapshot (last ~12 months), map to the feed entry.
    for cve, row in sorted(kev_snapshot.items(), key=lambda kv: (kv[1]["date_added"], kv[0]), reverse=True):
        if cve in seen_cves:
            continue
        seen_cves.add(cve)
        sig = kev_by_cve.get(cve) or all_by_cve.get(cve)
        if sig:
            signal_id = int(sig["id"])
            signal_kind = sig.get("kind")
            signal_uid = sig.get("uid")
            primary_cve = (sig.get("cve_id") or "").upper() or cve
            severity = sig.get("severity") or "CRITICAL"
        else:
            signal_id = None
            signal_kind = "KEV"
            signal_uid = None
            primary_cve = cve
            severity = "CRITICAL"
        effective_ps = row["public_status"]
        if sig and effective_ps == "unknown":
            effective_ps = public_status_from_feed(sig)
        existing = existing_by_cve.get(cve) or (existing_by_signal.get(signal_id) if signal_id else None)
        legacy = legacy_by_cve.get(cve) or (legacy_by_signal.get(signal_id) if signal_id else None)
        if existing:
            state, tier, artifact = "done", "DONE", existing["artifact"]["path"]
        elif not signal_id:
            state, tier, artifact = "feed_missing", "KEV_REVIEW", None
        else:
            if effective_ps in ("none", "advisory-only"):
                tier = "KEV_NO_POC"
            elif effective_ps == "scanner-only":
                tier = "KEV_SCANNER_ONLY"
            elif effective_ps in ("cve-repo", "exploit-repo"):
                tier = "KEV_REVIEW"
            else:
                tier = "KEV_NO_POC" if effective_ps in ("none", "poc-indicator") else "KEV_SCANNER_ONLY" if effective_ps == "scanner-only" else "KEV_REVIEW"
            state, artifact = "queued", None
        age_days = (NOW.date() - datetime.strptime(row["date_added"], "%Y-%m-%d").date()).days
        is_new = age_days <= KEV_NEW_DAYS
        if tier != "DONE" and tier != "KEV_REVIEW" and is_new:
            tier = "NEW_KEV"
        # A stable, interpretable score: exploitation + public-gap + visibility.
        gap = {"none": 10, "advisory-only": 9, "scanner-only": 6, "poc-indicator": 6}.get(effective_ps, 2)
        score = round(gap + min(20, (row.get("cvss") or 0) * 1.8) + min(20, row.get("epss", 0) * 100), 2)
        reason = f"KEV added {row['date_added']}; public={effective_ps}"
        if not signal_id:
            reason += "; feed entry missing — ingest KEV/CVE first"
        item = make_item(
            poc_id=f"vulnz-{signal_id}" if signal_id else None,
            signal_id=signal_id,
            signal_uid=signal_uid,
            signal_kind=signal_kind,
            signal_primary_cve=primary_cve,
            related_signal_ids=sibling_ids(all_signals, cve, signal_id),
            cve=cve,
            cves=[cve],
            vendor=row["vendor"],
            product=row["product"],
            severity=severity,
            cvss=row.get("cvss"),
            epss=row.get("epss"),
            public_status=effective_ps,
            tier=tier,
            reason=reason,
            score=score,
            recency=row["date_added"],
            window="kev-new" if is_new else "kev-12m",
            state=state,
            existing_artifact=artifact or (legacy["artifact"]["path"] if legacy else None),
            notes=("legacy artifact present, unreviewed; " if legacy else "") + row.get("public_repos", ""),
        )
        item["priority"] = priority_for(tier, score)
        items.append(item)

    # Stealth backlog: every MULTI_BRANCH signal is its own feed anchor, even
    # when it has no CVE yet.  Do not start PoC work until the diff-analyst has
    # produced a verdict; the verdict selects the goal (memory safety, authz,
    # injection, DoS, ...) and tells the developer whether the diff is worth it.
    non_kev: list[dict] = []
    stealth_ids: set[int] = set()
    for sig in all_signals:
        if (sig.get("kind") or "") != "MULTI_BRANCH":
            continue
        sid = int(sig["id"])
        if sid in stealth_ids:
            continue
        stealth_ids.add(sid)
        cve = (sig.get("cve_id") or "").upper()
        if cve and cve in seen_cves:
            # A KEV entry already owns this CVE; don't create a second artifact.
            continue
        meta = sig.get("meta") or {}
        dv = meta.get("diff_verdict") or {}
        verdict = (dv.get("verdict") or "").upper()
        synthesized_by = (dv.get("synthesized_by") or "").lower()
        agent_ready = synthesized_by.startswith("agent:") or synthesized_by.startswith("mechanistic+llm")
        vuln_class = dv.get("vuln_class") or None
        confidence = dv.get("confidence") or None
        summary = dv.get("summary") or None
        existing = existing_by_signal.get(sid) or (existing_by_cve.get(cve) if cve else None)
        legacy = legacy_by_signal.get(sid) or (legacy_by_cve.get(cve) if cve else None)
        ps = public_status_from_feed(sig)
        recent = sig.get("observed_at", "") >= (NOW - timedelta(days=30)).strftime("%Y-%m-%d")
        if existing:
            tier, state, artifact = "DONE", "done", existing["artifact"]["path"]
        elif ps in ("public", "poc-indicator"):
            tier, state, artifact = "LINK_ONLY", "queued", None
        elif verdict == "MAINTENANCE_LIKELY":
            tier, state, artifact = "STEALTH_MAINTENANCE", "deferred", None
        elif not verdict or not agent_ready:
            tier, state, artifact = "STEALTH_WAIT_DIFF", "waiting_diff_analyst", None
        elif verdict == "NEEDS_REVIEW":
            tier, state, artifact = "STEALTH_REVIEW", "queued", None
        elif recent:
            tier, state, artifact = "STEALTH", "queued", None
        else:
            tier, state, artifact = "STEALTH_BACKFILL", "queued", None
        score = score_high_crit(sig)
        if verdict in ("SECURITY_CONFIRMED", "SECURITY_LIKELY"):
            score = round(score + 10, 2)
        item = make_item(
            signal_id=sid,
            signal_uid=sig.get("uid"),
            signal_kind="MULTI_BRANCH",
            signal_primary_cve=cve or None,
            related_signal_ids=sibling_ids(all_signals, cve, sid) if cve else [],
            cve=cve or None,
            cves=[cve] if cve else [],
            vendor=sig.get("vendor", ""),
            product=sig.get("product", ""),
            severity=sig.get("severity", ""),
            cvss=meta.get("cvss"),
            epss=meta.get("epss"),
            public_status=ps,
            diff_verdict=verdict or None,
            diff_synthesized_by=synthesized_by or None,
            vuln_class=vuln_class,
            diff_confidence=confidence,
            diff_summary=summary,
            tier=tier,
            reason=f"MULTI_BRANCH; diff={verdict or 'MISSING'} (by={synthesized_by or 'none'}); public={ps}",
            score=score,
            recency=(sig.get("observed_at") or "")[:10],
            window="stealth-new" if recent else "stealth-12m",
            state=state,
            existing_artifact=artifact or (legacy["artifact"]["path"] if legacy else None),
            notes=("legacy artifact present, unreviewed; " if legacy else ""),
        )
        item["priority"] = priority_for(tier, score)
        non_kev.append(item)
        if cve:
            seen_cves.add(cve)

    # Non-KEV backlog: dedupe by CVE, all criticals + top half of highs by score.
    for cve, sig in all_by_cve.items():
        if cve in seen_cves:
            continue
        seen_cves.add(cve)
        meta = sig.get("meta") or {}
        existing = existing_by_cve.get(cve) or existing_by_signal.get(int(sig["id"]))
        legacy = legacy_by_cve.get(cve) or legacy_by_signal.get(int(sig["id"]))
        ps = public_status_from_feed(sig)
        kind = sig.get("kind") or ""
        recent = sig.get("observed_at", "") >= (NOW - timedelta(days=30)).strftime("%Y-%m-%d")
        if existing:
            tier, state, artifact = "DONE", "done", existing["artifact"]["path"]
        elif kind == "MULTI_BRANCH":
            if ps in ("public", "poc-indicator"):
                tier, state, artifact = "LINK_ONLY", "queued", None
            elif recent:
                tier, state, artifact = "STEALTH", "queued", None
            else:
                tier, state, artifact = "STEALTH_BACKFILL", "queued", None
        elif ps in ("none", "scanner-only", "poc-indicator"):
            tier, state, artifact = "HIGH_CRIT_BACKFILL", "queued", None
        elif ps == "public" and sig.get("severity") == "CRITICAL":
            tier, state, artifact = "PUBLIC_UPGRADE", "queued", None
        else:
            tier, state, artifact = "LINK_ONLY", "queued", None
        score = score_high_crit(sig)
        item = make_item(
            signal_id=int(sig["id"]),
            signal_uid=sig.get("uid"),
            signal_kind=kind,
            signal_primary_cve=(sig.get("cve_id") or "").upper() or None,
            related_signal_ids=sibling_ids(all_signals, cve, int(sig["id"])),
            cve=cve,
            cves=[cve],
            vendor=sig.get("vendor", ""),
            product=sig.get("product", ""),
            severity=sig.get("severity", ""),
            cvss=meta.get("cvss"),
            epss=meta.get("epss"),
            public_status=ps,
            tier=tier,
            reason=f"{kind} {sig.get('severity','')}; public={ps}",
            score=score,
            recency=(sig.get("observed_at") or "")[:10],
            window="stealth" if kind == "MULTI_BRANCH" else "high-crit-12m",
            state=state,
            existing_artifact=artifact or (legacy["artifact"]["path"] if legacy else None),
            notes=("legacy artifact present, unreviewed; " if legacy else ""),
        )
        item["priority"] = priority_for(tier, score)
        non_kev.append(item)

    # "Top half of highs": keep every critical, and the upper half of highs by score.
    highs = [x for x in non_kev if x["tier"] == "HIGH_CRIT_BACKFILL" and x["severity"] == "HIGH"]
    highs.sort(key=lambda x: x["score"], reverse=True)
    keep_high = {x["poc_id"] for x in highs[: (len(highs) + 1) // 2]}
    for x in non_kev:
        if x["tier"] == "HIGH_CRIT_BACKFILL" and x["severity"] == "HIGH" and x["poc_id"] not in keep_high:
            x["tier"] = "LINK_ONLY"
            x["priority"] = priority_for("LINK_ONLY", x["score"])
            x["reason"] += "; long-tail high (outside top half)"

    items.extend(non_kev)
    items.sort(key=lambda x: x["cve"] or "")
    items.sort(key=lambda x: x["score"], reverse=True)
    items.sort(key=lambda x: x["recency"], reverse=True)
    items.sort(key=lambda x: x["priority"] // 1000, reverse=True)
    for i, x in enumerate(items, 1):
        x["rank"] = i
        # Attach resumable state if a job file already exists.
        if x["poc_id"]:
            job = ROOT / "poc" / x["poc_id"] / "job.json"
            if job.exists():
                try:
                    j = json.loads(job.read_text())
                    x["job_state"] = j.get("state")
                except Exception:
                    x["job_state"] = "invalid"
        if x["state"] == "queued" and x["job_state"] in (
            "paused", "claimed", "building", "verifying", "built", "verified", "review_pending"):
            x["state"] = x["job_state"]

    counts: dict[str, int] = defaultdict(int)
    for x in items:
        counts[x["tier"]] += 1
    states: dict[str, int] = defaultdict(int)
    for x in items:
        states[x["state"]] += 1
    doc = {
        "schema": "vulnz.backfill.v1",
        "generated_at": NOW.isoformat(),
        "feed": FEED,
        "window": {
            "kev": "last ~12 months (CISA snapshot)",
            "high_crit": "last 12 months (feed)",
            "new_kev_days": KEV_NEW_DAYS,
        },
        "counts": dict(sorted(counts.items())),
        "states": dict(sorted(states.items())),
        "jobs": items,
    }
    (BACKFILL / "queue.json").write_text(json.dumps(doc, indent=2) + "\n")

    # Human summary.
    lines = [
        "# vulnz backfill queue",
        "",
        f"Generated: `{doc['generated_at']}`  |  feed: {FEED}",
        "",
        "Keyed by the feed entry: every job directory is `poc/vulnz-<signal_id>/`.",
        "A `feed_missing` entry has no `/v/<id>` yet and must be ingested before it can be built.",
        "",
        "## Counts",
        "",
        "| Tier | Count |",
        "|---|---:|",
    ]
    for k, v in sorted(counts.items(), key=lambda kv: -kv[1]):
        lines.append(f"| `{k}` | {v} |")
    lines += ["", "| State | Count |", "|---|---:|"]
    for k, v in sorted(states.items(), key=lambda kv: -kv[1]):
        lines.append(f"| `{k}` | {v} |")
    lines += [
        "",
        "## Next 40 buildable jobs",
        "",
        "| # | PoC | Tier | CVE | Product | CVSS | EPSS | Public | Diff verdict | State |",
        "|---:|---|---|---|---|---:|---:|---|---|---|",
    ]
    buildable = [x for x in items if x["state"] in ("queued", "paused", "claimed", "building", "verifying") and x["tier"] not in ("LINK_ONLY", "DONE")]
    for x in buildable[:40]:
        diff = x.get("diff_verdict") or "—"
        if x.get("diff_synthesized_by"):
            by = x["diff_synthesized_by"]
            if by.startswith("agent:"):
                by = "agent"
            diff = f"{diff} ({by})"
        lines.append(
            f"| {x['rank']} | `{x['poc_id'] or '—'}` | `{x['tier']}` | {x['cve'] or '—'} | "
            f"{x['vendor']} {x['product']} | {x['cvss'] if x['cvss'] is not None else '—'} | "
            f"{x['epss'] if x['epss'] is not None else '—'} | {x['public_status']} | {diff} | `{x['state']}` |"
        )
    lines += [
        "",
        "## Notes",
        "",
        "- **News preempts backfill.** Reserve at least one slot for new KEV/stealth; pause a backfill job at its next checkpoint.",
        "- **Resume from `job.json`.** The queue is a backlog, not a batch; the first 30 days of execution consume the top of the list.",
        "- **Feed coverage.** The live KEV ingester keeps only the recent 60 days. Older KEV entries appear as `feed_missing` until a historical KEV ingest creates their `/v/<id>`.",
        "- Rebuild with `python3 backfill/build_queue.py --refresh`.",
    ]
    (BACKFILL / "queue.md").write_text("\n".join(lines) + "\n")
    print(json.dumps({"counts": doc["counts"], "states": doc["states"], "total": len(items)}, indent=2))


if __name__ == "__main__":
    main()
