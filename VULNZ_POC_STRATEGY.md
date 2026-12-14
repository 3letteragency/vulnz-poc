# vulnz.watch / exploit.auto — PoC strategy

## Goal

Turn each interesting stealth patch / KEV entry into three layers of evidence:

1. **Public implementations** — what exists, who claims it, whether it is real.
2. **Vetted / official PoC** — a reproducible, safe, vulnz.watch-branded package.
3. **Entry enrichment** — structured facts the feed can show and the backend can
   rank/filter on, linking to the official artifact.

Public PoCs are evidence, not truth.  Many are scanners, copied generations,
wrong-version demos, AI slop, or unsafe scripts.  The official PoC should be
the one a human can trust and run.

The feed's NVD/CVE PoC-availability indicators are discovery inputs, not
verdicts.  The analyst still locates the actual sources, checks the code path
and affected/fixed versions, records the evidence (including scanner-only or
advisory-only status), and decides whether a vulnz-branded container/VM
artifact packages the trigger more cleanly than the public code.

## Public PoC tiers

| Tier | Source | Default trust | What to check |
|---|---|---|---|
| A | Vendor advisory / upstream test | high | exact fixed tag, no exploit code |
| B | Named researcher repo / Exploit-DB / Metasploit / nuclei | medium-high | author, CVE, version, payload, license |
| C | CVE-named GitHub repo | medium | actual exploit code vs scanner; commit history; dependencies |
| D | Aggregator / generated repo (`cveForge`, `googlesky`, etc.) | low | copy of another PoC? no code? fake demo? |
| E | Scanner / detector only | not a PoC | version grading only |

A repo named `CVE-XXXX-YYYY` is not evidence of exploitation.  A `poc.py` is
not evidence it runs.  A green CI badge is not evidence it targets the vulnerable
version.

## Vetting gates

Every candidate gets a score and a verdict.  Hard fails:

- CVE does not match the advisory or the affected product.
- No exploit code (README-only / version scanner).
- Cannot be run from the documented steps or requires an unavailable private
  target.
- Unsafe by default: `curl | sh`, host network, privileged container, host
  mounts, destructive filesystem operations, live external callbacks with no
  documented target.
- Wrong affected/fixed versions.

Then score:

| Dimension | Weight | What good looks like |
|---|---|---|
| Identity | 15 | CVE, product, affected and fixed versions match |
| Exploit evidence | 25 | actual payload / code path, not just a detector |
| Reproducibility | 20 | pinned deps, Dockerfile, deterministic target, expected output |
| Effectiveness | 20 | succeeds on vulnerable, fails on fixed (or sanitizer signature) |
| Safety | 10 | isolated container, no host reach, no secrets, resource limits |
| Provenance | 10 | source URL, commit, license, author, retrieval date |

Verdicts: `official`, `vetted-public`, `usable-with-warning`, `scanner-only`,
`unverified`, `reject`.

## Official PoC standard

Every official PoC lives in `poc/vulnz-<id>/`, where `<id>` is the originating
`vulnz.watch/v/<id>` entry:

```text
poc/vulnz-<id>/        one directory per feed entry, never per product
  README.md            what it is, exact commands, expected output
  analysis.md          root cause, fix, reachability, impact, caveats
  Dockerfile           pinned upstream build, minimal components
  docker-compose.yml   optional if a target service is needed
  verify.sh            vulnerable/fixed assertions; emits result.json
  harness.c / poc.py   trigger + target harness
  expected/            captured vulnerable + fixed logs
  result.json          machine-readable observations for the verifier
  poc.json             machine-readable metadata (see schema)
  job.json             resumable work state (in-progress jobs only)
  LICENSE              this PoC's license
```

The mapping is 1:1 and stable:

```text
poc/vulnz-<id>  ↔  https://vulnz.watch/v/<id>
```

- `poc_id` is always `vulnz-<signal_id>`. Product, vendor, CVE and advisory
  are metadata in `poc.json`; they are not directory keys.
- If the feed lacks an entry for a target, ingest/create that entry first.
  There is no separate PoC ID namespace.
- One originating entry owns the directory. Sibling entries for the same CVE
  link to the artifact via `related_signal_ids[]`; they do not get duplicate
  PoCs.
- An upgrade, correction, or re-verification stays in the same directory as a
  new `revision`; do not create a second directory for the same entry.
- Each PoC is fully isolated: no shared product directory, no shared mutable
  fixtures, no cross-PoC build logic.

Rules:

- Source pinned to a tag or commit; no floating `latest` for the target.
- Vulnerable and fixed are both built and exercised.
- The trigger is deterministic and generated from a script.
- `verify.sh --json` emits `result.json`; the verifier compares structured
  observations, not prose.
- The result is a sanitizer signature, HTTP status, or other machine-checkable
  evidence — not “it works on my machine”.
- No host network, no privileged mode, no host mounts, no secrets in the image.
- The PoC does not claim RCE unless it demonstrates code execution; “crash” and
  “heap write primitive” are distinct.
- A public PoC may be adapted, but provenance and license must be recorded.

## PoC workloads and backfill policy

The feed entry is the unit of work; every job is keyed by `poc/vulnz-<id>`.
Workload classes, highest priority first:

1. **New KEV** — a new `KEV` entry without a credible public PoC. All
   severities qualify; KEV is active exploitation. Priority by unauthenticated
   reachability, CVSS, EPSS and product prevalence.
2. **New stealth** — a fresh `MULTI_BRANCH` stealth patch with no CVE. The
   dedicated `STEALTH_POC_PROMPT.md` workflow; highest lead-time value.
   **Wait for the diff-analyst agent's verdict** (`synthesized_by` is
   `agent:diff-analyst…` or `mechanistic+llm`) before starting; a
   mechanistic-only verdict is a lead. The verdict's `vuln_class`, summary,
   confidence and candidate files/symbols select the PoC goal. Defer
   `MAINTENANCE_LIKELY`; queue `NEEDS_REVIEW` as lower confidence.
3. **KEV backfill** — the last 12 months of KEV entries without a credible
   public PoC. KEV is the strongest selection signal and the volume is a few
   hundred, not thousands.
4. **High/critical backfill** — non-KEV CVEs/GHSAs with no credible public
   PoC. Hard gates: CVSS >= 9.0, or >= 8.0 with unauth/network reachability;
   EPSS >= 0.10 or >= 95th percentile; prevalent/internet-facing product;
   fixed artifact known. Use a score/percentile (“top half”) and a quota;
   never backfill every CVE.
5. **Public upgrade** — an existing public PoC is scanner/README-only,
   wrong-version, unsafe by default, opaque, unmaintained, or lacks a
   vulnerable/fixed comparison, and the vulnerability is critical/noteworthy.
   Build a vulnz-branded revision in the same `vulnz-<id>` directory and
   record the public source in `public_alternatives[]`. If the public PoC is
   already `vetted-public` and clean, link it instead of reimplementing.
6. **Re-verify** — an existing official artifact after a path-scoped commit,
   fixed artifact, base image, verifier or toolchain change. New attestation,
   same `poc_id`/revision lineage.

**News preempts backfill.** Reserve at least one slot for new KEV/stealth; if
more news arrives, pause backfill jobs at a checkpoint. Backfill may use the
remaining slots at maximum box parallelism. A 30-day authorization batch is a
time window, not a promise to finish the queue: run the prioritized queue for
30 days, review the results, then authorize the next 30 days. Do not let a
long backfill build block a new KEV.

**Feed coverage prerequisite.** The live KEV ingester keeps only the recent
60 days (`kev_epss.go`), so older KEV candidates may not have a `/v/<id>`
entry. Before queuing a historical KEV for PoC work, ingest its KEV record
(or a CVE entry for the same CVE) into vulnz; the PoC directory must map to a
real entry. The same applies to older CVE/GHSA records that the cvelist
catch-up did not cover. A `signal_missing` queue entry is a feed-ingest task,
not a PoC task.

**Resumable jobs.** `job.json` in the PoC directory is the authoritative work
state: `state`, `step`, `attempt`, `agent`, `lease_until`, `checkpoints[]`,
`artifacts{}` and `notes`. Write it atomically after every checkpoint
(source pinned, build, vulnerable captured, fixed captured, package complete,
verifier attestation). A preempted or crashed agent resumes at the last
incomplete step; the lease prevents two agents from working the same entry.

## Pickup and linking

The PoC repository is out of band; the feed does not host artifacts and does
not need a `/poc` endpoint. The vulnz pipeline should:

1. Poll the PoC repo's generated `catalog/index.json` (or walk
   `poc/*/poc.json`) with an ETag; optional webhook for latency.
2. Resolve `signal_id` via the feed entry ID, then `signal_uid` as the durable
   fallback. Keep unresolved entries pending until the entry is ingested.
3. Upsert a separate `official_poc` block on the entry (not the public
   `PoCRefs` array): `poc_id`, `revision`, `artifact` path, `verified_commit`,
   `path_commit`, `status`, `verifier`, `attestation`, `visibility`.
4. Link the artifact on the originating `/v/<id>` entry; sibling entries for
   the same CVE cross-link to the same artifact. No duplicate artifacts.
5. Use a **path-scoped** last commit (`poc/vulnz-<id>`), not repo HEAD, for
   drift. A commit elsewhere in the monorepo must not downgrade every PoC.
6. Update the entry after the fact when a PoC is added to an existing entry,
   revised, or withdrawn. The public PoC-audit queue only covers external
   public refs; official artifacts use the verifier attestation.
7. Respect `visibility`/embargo: a pre-disclosure artifact may be internal or
   private; the public feed only links it when allowed.

## Enrichment schema

Add to each feed entry:

```json
{
  "poc": {
    "public": [
      {
        "url": "https://github.com/...",
        "tier": "B|C|D|E",
        "verdict": "vetted-public|scanner-only|reject",
        "score": 0,
        "checked_at": "RFC3339",
        "notes": "..."
      }
    ],
    "official": {
      "poc_id": "vulnz-1",
      "signal_id": 1,
      "signal_uid": "kev:CVE-2026-136858",
      "revision": 1,
      "status": "verified",
      "confidence": "high",
      "artifact": "poc/vulnz-1",
      "artifact_url": "https://github.com/org/vulnz-poc/tree/<sha>/poc/vulnz-1",
      "verified_commit": "<sha>",
      "path_commit": "<sha>",
      "verifier": "dotwatch-poc-verifier/<version>",
      "attestation": "attestations/vulnz-1/<run>.json",
      "visibility": "public",
      "verification": {
        "vulnerable": "...",
        "fixed": "..."
      }
    },
    "summary": "no public PoC found; official PoC verified on vulnerable and fixed"
  }
}
```

Ranking should prefer `official.status == verified`, then vetted-public, then
unverified.  Do not let a scanner repo mark an entry as “PoC available”.

## Brand / domain

`exploit.auto`:
- WHOIS: **not registered** as of 2026-12-14.
- `.auto` is an XYZ.COM LLC gTLD; the registry markets it to the automotive
  industry, but no obvious eligibility restriction was found in the public
  policy.  Confirm registrar price and eligibility before buying; it may be
  premium.
- The name is cheeky and memorable.  It reads as “exploit automatically” in a
  security context, which fits an exploitation/PoC site, though it can also read
  as automotive.

Recommendation:

1. **Buy `exploit.auto` defensively** if the price is reasonable, even if it is
   only a redirect for now.
2. Keep **`vulnz.watch` canonical** for the feed and the official-PoC link
   initially: the `/v/<id>` entry points at the artifact in the PoC repository.
   There is no public `/poc` route.  One brand, one index, one trust story.
3. Use `exploit.auto` as the future **exploitation/PoC front end** when there is
   enough differentiated content: vetted public implementations, official
   packages, backfill queue, and maybe a private/paid exploitation pipeline.
4. Cross-link, don’t duplicate: each artifact has one canonical host; the other
   site links to it.  `vulnz` is vulnerability management, `exploit.auto` is
   exploitation.
5. Only split when the exploitation workflow has its own users and its own
   content cadence.  Splitting early fragments SEO, brand trust, and engineering.

## Suggested rollout

1. **Done:** flat `poc/vulnz-<id>` packages and schema v1.1; the four existing
   PoCs are migrated and keyed to their feed entries.
2. **Queue:** aggregate the backfill backlog (KEV first, then capped
   high/critical, then public upgrades) and run it in 30-day authorization
   batches. New KEV/stealth preempts backfill; every job checkpoints to
   `job.json` and resumes.
3. **Pickup:** add the feed-side watcher/`official_poc` block; link artifacts
   to the originating `/v/<id>`, cross-link siblings, and use path-scoped
   drift. No public `/poc` route.
4. **Vet and upgrade:** run the vetting script on public PoCs; publish
   `vetted / scanner-only / reject` notes; build upgrades only where the
   public code is deficient and the vulnerability is noteworthy.
5. **Automate:** on a new stealth/KEV hit, enqueue (a) public search,
   (b) static vet, (c) container reproduction, (d) official PoC if no credible
   public one exists.
6. **Only then:** decide whether `exploit.auto` is a real product or a redirect.

## Anti-patterns

- Treating a GitHub repo named after the CVE as a working exploit.
- Counting a version scanner as a PoC.
- Publishing an official PoC that only crashes and calling it RCE.
- Running untrusted PoCs on the host or with host networking.
- Letting `exploit.auto` and `vulnz.watch` both host the same canonical page.
- Backfilling every CVE; backfill only targets with reachability + impact.
