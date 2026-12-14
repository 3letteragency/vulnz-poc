# Backfill queue

`backfill/queue.json` is the aggregated PoC backlog.  It is keyed by the
**vulnz.watch feed entry**, never by product or CVE:

```text
poc/vulnz-<signal_id>/  ↔  https://vulnz.watch/v/<signal_id>
```

The queue is a backlog, not a batch.  A 30-day authorization is a period of
execution: the box works the queue in priority order for 30 days, then the
operator reviews the results and authorizes the next 30 days.  New KEV and
new stealth entries preempt backfill.

Rebuild:

```sh
python3 backfill/build_queue.py --refresh   # live feed
python3 backfill/build_queue.py             # cached snapshots in backfill/data/
```

Outputs `backfill/queue.json` and a human summary in `backfill/queue.md`.

Ordering is **newest-first within a tier class**: `NEW_KEV` > `STEALTH` >
`KEV_*` > high/critical, then the recency key (CISA `date_added` for KEV,
`observed_at` for CVE/MULTI_BRANCH) descending, then score.  A KEV added this
week is worked before one added last month even when the older CVE has a higher
EPSS.

## Tiers

| Tier | Meaning | Build? |
|---|---|---|
| `NEW_KEV` | KEV added in the last 30 days, no credible public PoC | yes, first |
| `STEALTH` | Recent `MULTI_BRANCH` with an **agent** diff verdict and no public PoC | yes, news |
| `STEALTH_REVIEW` | `MULTI_BRANCH` whose agent verdict is `NEEDS_REVIEW` | yes, cautious |
| `STEALTH_WAIT_DIFF` | `MULTI_BRANCH` with no agent/LLM verdict yet | wait |
| `STEALTH_MAINTENANCE` | `MULTI_BRANCH` judged `MAINTENANCE_LIKELY` | no |
| `STEALTH_BACKFILL` | Older agent-verdict `MULTI_BRANCH` with no public PoC | later |
| `KEV_NO_POC` | Older KEV in the 12-month window, no credible public PoC | yes |
| `KEV_SCANNER_ONLY` | KEV with only a scanner/advisory public artifact | yes |
| `KEV_REVIEW` | KEV with a public `cve-repo`/`exploit-repo`, or a feed gap | vet/link or ingest first |
| `HIGH_CRIT_BACKFILL` | Non-KEV critical (all) and top-half high, no public PoC | yes, after KEV |
| `PUBLIC_UPGRADE` | Critical/noteworthy vulnerability with a deficient public PoC | yes, capped |
| `LINK_ONLY` | A good public PoC exists; link/vet it, do not rebuild | no |
| `DONE` | An official PoC already exists for the entry/CVE | no |

### Stealth diff-verdict gate

A stealth PoC does not start until `meta.diff_verdict.synthesized_by` is an
**agent/LLM** verdict (`agent:diff-analyst…` or `mechanistic+llm`).  A
mechanistic-only verdict is a lead, not the final analyst verdict; the queue
marks it `state=waiting_diff_analyst`.  The verdict's `vuln_class`, summary,
confidence and candidate files/symbols are part of the task bundle and select
the PoC goal (memory safety, authz, injection, DoS, …).  `MAINTENANCE_LIKELY`
is deferred; `NEEDS_REVIEW` is queued but flagged.

The first diversified batch is [`batch-001.json`](batch-001.json) /
[`batch-001.md`](batch-001.md): 3 KEV + 3 high/critical stealth entries for
the first PoC run and the blind OpenCode/Pi/Orca model comparison.

## Selection policy

- **Stealth** only after the diff-analyst agent has produced its verdict.
  Use `vuln_class`, confidence, summary and candidate files/symbols to choose
  the trigger; wait on `waiting_diff_analyst`, defer `MAINTENANCE_LIKELY`, and
  treat `NEEDS_REVIEW` as lower confidence.
- **All new KEV** without a credible public PoC; KEV is active exploitation.
  Do not filter to RCE only.  Priority is unauthenticated reachability, CVSS,
  EPSS and product prevalence.
- **Last 12 months of KEV** without a credible public PoC.  The current data
  has 342 KEV entries in 2026 YTD; 166 are RCE/impact and 47 have no credible
  public PoC.  A year of KEV is a few hundred, not thousands.
- **Non-KEV high/critical:** all criticals, and the top half of highs by
  score, with no credible public PoC.  Hard gates: CVSS >= 9.0, or >= 8.0
  with unauth/network reachability; EPSS >= 0.10 or >= 95th percentile;
  prevalent/internet-facing product; fixed artifact known.  Do not backfill
  every CVE.
- **Public upgrade:** only when the public PoC is scanner/README-only,
  wrong-version, unsafe, opaque, unmaintained, or lacks a vulnerable/fixed
  comparison, and the vulnerability is critical/noteworthy.  If the public
  PoC is already `vetted-public` and clean, link it instead.
- **Popularity** (stars, downloads, media) is a prioritization input, not a
  trust signal.  Stars are star-farmed; use them to schedule an audit.

## Feed coverage

The KEV ingester exposes `KEV_LOOKBACK_DAYS` (default 365; `0` = full
catalog) and seeds historical CISA KEV entries quietly.  The 2026-12-14 KEV
seed is live: the feed has 351 KEV entries from 2025-12-15…2026-12-11 and the
regenerated queue has **zero** `feed_missing` rows.

If a future target has no feed entry, ingest its KEV/CVE/GHSA record first.
The PoC directory must map to a real `/v/<id>`.  `feed_missing` is a
feed-ingest task, not a PoC build.

## Resumable jobs

`poc/vulnz-<signal_id>/job.json` is the authoritative state for an
in-progress or paused job.  The schema is `backfill/job.schema.json`.

```sh
# claim (lease defaults to 2h)
python3 backfill/job_state.py claim --poc-id vulnz-46 --agent box-1

# checkpoint after a completed step
python3 backfill/job_state.py checkpoint --poc-id vulnz-46 \
  --step build --result ok --notes "image sha256:..."

# preempt for news; resume later on any slot
python3 backfill/job_state.py pause --poc-id vulnz-46 --reason "new KEV"
python3 backfill/job_state.py resume --poc-id vulnz-46 --agent box-2

# finish
python3 backfill/job_state.py finish --poc-id vulnz-46 --status done
```

The state machine is `queued → claimed → building → running_vulnerable →
running_fixed → packaging → verifying → done`, with `paused`, `blocked` and
`failed` side states.  Write checkpoints atomically after source pinning,
build, vulnerable run, fixed run, package and verifier attestation.  A lease
prevents two agents from working the same job.

## 30-day pilot

1. Ingest the KEV window so the top of the queue has real `/v/<id>` entries.
2. Run the queue at the box's safe maximum parallelism, reserving at least one
   slot for new KEV/stealth.  Backfill uses the remaining slots.
3. Review: verified / failed / blocked counts, time per tier, false repro,
   public-upgrade quality, and feed gaps.
4. Authorize the next 30 days; keep the same queue and job state.

See [`RUNBOOK.md`](RUNBOOK.md) for box sizing, isolation, parallelism and
preemption.  See [`SUBMISSION.md`](SUBMISSION.md) for the developer → verifier
→ reviewer → publisher gate and the repo-scoped token.  See
[`AGENT_WORKFLOW.md`](AGENT_WORKFLOW.md) for the harness/worker adaptation and
[`SYNC_CONTRACT.md`](SYNC_CONTRACT.md) for how the feed picks up and links the
completed artifacts.
