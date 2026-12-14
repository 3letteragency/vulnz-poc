# vulnz-poc workspace

Persistent PoC packages built from `vulnz.watch` signals (stealth, KEV, and
release signals).  All work is outside the `dotwatch` repo.

| PoC | Signal | Status | CVE / advisory |
|---|---|---|---|
| `poc/vulnz-247` | #247, 2026-12-10 | **confirmed** | none found — strict stealth |
| `poc/vulnz-907` | #907, 2026-12-02 | confirmed | CVE-2026-66039 (stable backport / patch gap) |
| `poc/vulnz-990` | #990, 2026-12-03 | confirmed | CVE-2026-142044 (security release + CVE) |
| `poc/vulnz-1` | KEV #1, 2026-12-10 | confirmed | CVE-2026-136858 (KEV; official patch plugin) |

The layout is deliberately flat and keyed by the feed entry:
`poc/vulnz-<id>/` ↔ `https://vulnz.watch/v/<id>`. Product/vendor/CVE are
metadata in `poc.json`, not directory keys. Each PoC is isolated; there are
no shared product directories or shared mutable assets. See [`poc/README.md`](poc/README.md).
`catalog/build_catalog.py` generates the feed pickup catalog
(`catalog/index.json`); set `POC_REPO_URL` to populate commit-pinned links.

## Run

```sh
# Nextcloud (strict stealth)
cd poc/vulnz-247 && docker compose up -d && ./test.sh && docker compose down

# FFmpeg (ASan, vulnerable 8.0.3 vs fixed 8.0.4)
cd poc/vulnz-907 && podman build -t ffmpeg-mace-poc . && podman run --rm ffmpeg-mace-poc

# Ktor (LDAP empty-password bypass, 3.6.1 vs 3.6.2)
cd poc/vulnz-990 && docker compose up -d --build && ./test.sh && docker compose down

# TeamCity (CVE-2026-136858, 2026.2.2 vs official patch plugin)
cd poc/vulnz-1 && sudo docker compose up -d && COMPOSE_CMD="sudo docker compose" ./test.sh && sudo docker compose down -v --timeout 10
```

## Prompt and PoC strategy

- `STEALTH_POC_PROMPT.md` — reusable agent prompt for turning a stealth
  cross-branch signal into a verified vulnerable/fixed PoC and an enrichment
  record.  It explicitly includes CVE-by-commit / CVE-by-function lookup,
  because release notes and GitHub advisories are incomplete.
- `VULNZ_POC_STRATEGY.md` — public-PoC vetting gates, official PoC standard,
  enrichment schema, and the `exploit.auto` brand recommendation.
- `poc-vetting/` — static GitHub vetting prototype (`vet.py`), `poc.schema.json`,
  and first-pass reports for Vite, Puppet, TeamCity, and F5.

All four packages now have a `poc.json` official-PoC record in addition to
`enrichment.json`.  The feed may surface NVD/CVE PoC-availability indicators;
the analyst layer still locates, vets and records the sources in
`poc.json.public_alternatives`, and ships a vulnz-branded implementation when
the public code is absent or less cleanly packaged.

## Backfill queue

`backfill/` aggregates the PoC backlog and defines the 30-day authorization
batches.  The queue is keyed by the feed entry (`poc/vulnz-<id>`) and stores
the tier, score, public-PoC status, and resumable `job.json` state.  New KEV
and stealth entries preempt backfill; backfill jobs checkpoint and resume.

The first diversified batch is [`backfill/batch-001.md`](backfill/batch-001.md):
3 high-value KEV entries (F5 BIG-IP APM, Mitel MiCollab, PingIDM) + 3
agent-verdict stealth high/critical entries (ClickHouse, RabbitMQ, EMQX), used
for the blind OpenCode/Pi/Orca model comparison.

Current queue (2026-12-14, after the 351-entry KEV seed): 1,830 entries —
16 `NEW_KEV`, 80 `KEV_NO_POC`, 551 `HIGH_CRIT_BACKFILL`, 52
`PUBLIC_UPGRADE`, 8 agent-verdict `STEALTH`, 288 `STEALTH_WAIT_DIFF`, plus
KEV review, link/vet and long-tail rows.  There are **zero** `feed_missing`
rows now.  Rebuild with `python3 backfill/build_queue.py --refresh` (live
feed; cache in `backfill/data/`).  See
[`backfill/README.md`](backfill/README.md),
[`backfill/RUNBOOK.md`](backfill/RUNBOOK.md) and
[`backfill/SYNC_CONTRACT.md`](backfill/SYNC_CONTRACT.md).

## KEV candidate lists

- `kev-candidates-2026/kev-2026-rce-candidates.csv` / `.json` — 166
  RCE/impact KEV entries added in 2026, with public-PoC status.
- `kev-candidates-2026/kev-2026-no-public-poc.md` — 47 entries with no
  credible public PoC.
- `kev-candidates-2026/kev-2026-30d-shortlist.md` / `.json` — first five
  builds for the 30-day window (F5 BIG-IP APM, TeamCity, Mitel MiCollab,
  PingIDM, Danfoss), plus alternates.
- Rebuild with `python3 kev-candidates-2026/build.py`; data snapshots are in
  `kev-candidates-2026/data/`.

## Nextcloud result

Reworked vulnz feed (2026-12-14) still reports signal #247 as
`[stealth-sec-diff]` with `stealth_signal: true` and no disclosure links.
The package verifies:

```text
vulnerable 35.0.3: initial=201 update=201
fixed      35.0.4: initial=201 update=403
vulnerable db: {"token":"attacker-token","permissions":15}
fixed      db: {"token":"token-one","permissions":1}
[+] PASS: unrelated OCM sender overwrites token/permissions only on 35.0.3
```

## TeamCity result

`poc/vulnz-1` (CVE-2026-136858) uses a seeded, license-free TeamCity
2026.2.2 install and the official 1.0.1 patch plugin:

```text
vulnerable 2026.2.2: status=200 agentId=... token=...
fixed 2026.2.2+patch: status=403
vulnerable log: accepted the claimed id with a different token
fixed log:      rejected the claimed id
[+] PASS: 2026.2.2 accepts a registration with agentId=1 and a different token; the official patch returns 403
```

The `2026.2.3-linux` image tested still accepted the same request, so the
vendor patch plugin is the fixed artifact in the package.
