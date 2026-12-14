# Feed pickup contract — out-of-band official PoCs

The PoC repository is a producer; vulnz.watch is the index.  There is no
public `/poc` route.  The feed links an official artifact to the originating
`/v/<id>` entry and cross-links sibling entries for the same CVE.

## Repository interface

The PoC repo publishes a generated catalog, preferably
`catalog/index.json`, with one record per `poc/vulnz-<id>/poc.json`:

```json
{
  "schema": "vulnz.poc_catalog.v1",
  "generated_at": "RFC3339",
  "entries": [
    {
      "poc_id": "vulnz-46",
      "signal_id": 46,
      "signal_uid": "kev:CVE-2023-25915",
      "revision": 1,
      "status": "verified|not_reproduced|failed",
      "path": "poc/vulnz-46",
      "path_commit": "<sha of the last commit touching path>",
      "verified_commit": "<sha the verifier attested>",
      "artifact_url": "https://github.com/org/vulnz-poc/tree/<verified_sha>/poc/vulnz-46",
      "attestation": "attestations/vulnz-46/<run>.json",
      "attestation_sha256": "...",
      "verifier": "dotwatch-poc-verifier/<version>",
      "verified_at": "RFC3339",
      "visibility": "public|embargoed|internal"
    }
  ]
}
```

The catalog is discovery only; the verifier attestation is the trust record.
A producer's CI badge is not verification.

## Feed-side watcher

1. Poll the catalog with an ETag (or fetch on a signed-tag webhook); fall back
   to walking `poc/*/poc.json`.
2. Resolve `signal_id` via `GetSignalByID`; fall back to `signal_uid` via
   `GetSignalByUID`.  If neither exists, keep the entry pending and retry.
   This handles both orderings: PoC before the feed entry, and entry before
   the PoC.
3. Upsert a **separate** `meta.official_poc` block; do not put official
   artifacts into the public `meta.poc_refs` array.  The existing public PoC
   badge/count/warning must remain about external public PoCs.
4. The originating entry owns the artifact.  For sibling entries with the
   same CVE, set a cross-link to the same `poc_id`; do not duplicate the
   artifact.
5. On revision: update the same `poc_id`, increment `revision`, replace the
   path/commit and attestation.  On catalog removal: mark `withdrawn` or
   clear the link.
6. Publish `signal_update` so the live list/SSE and the 30s detail cache
   refresh.
7. Respect `visibility`: do not publish an embargoed/internal link on the
   public feed; show a private-access note or omit the URL.

## `official_poc` block

```json
{
  "official_poc": {
    "poc_id": "vulnz-46",
    "signal_id": 46,
    "signal_uid": "kev:CVE-2023-25915",
    "revision": 1,
    "status": "verified",
    "artifact": "poc/vulnz-46",
    "artifact_url": "https://github.com/org/vulnz-poc/tree/<sha>/poc/vulnz-46",
    "verified_commit": "<sha>",
    "path_commit": "<sha>",
    "verifier": "dotwatch-poc-verifier/<version>",
    "attestation": "attestations/vulnz-46/<run>.json",
    "attestation_sha256": "...",
    "verified_at": "RFC3339",
    "visibility": "public",
    "verification": {
      "vulnerable": "...",
      "fixed": "..."
    }
  }
}
```

`status=verified` means “the verifier independently reproduced the claimed
vulnerable/fixed delta from pinned materials.”  It does not mean the analysis
is correct, the impact is RCE, or the exploit is weaponized.  Say so in the UI.

## Drift

Use **path-scoped** history: `GET /repos/{owner}/{repo}/commits?path=poc/vulnz-<id>&per_page=1`
or a `path_commit` supplied by the catalog.  Do not compare repo HEAD: in a
monorepo, a commit to any other PoC changes HEAD and must not downgrade every
official artifact.  When `path_commit` differs from `verified_commit`, mark
the artifact stale and queue re-verification; keep the last verified commit
link pinned.

## Implementation status (2026-12-14)

- The watcher is implemented in `vulnz/internal/ingest/official_poc.go`:
  catalog fetch (raw or GitHub contents API), `signal_id`/`signal_uid`
  resolution with pending retry, separate `meta.official_poc`, sibling
  cross-links, catalog-removal withdrawal, and path-scoped stale detection.
- The detail page has a distinct `OFFICIAL POC` block and the list rows carry
  an `[official …]` badge; the public PoC section and warning are unchanged.
- `POC_CATALOG_URL`, `POC_CATALOG_TOKEN`, `POC_REPO_URL`,
  `POC_SYNC_INTERVAL` and `POC_SYNC_ENABLED` are wired in config/compose.
- The KEV ingester now exposes `KEV_LOOKBACK_DAYS` (default 365; 0 = full
  catalog) and seeds historical KEV entries quietly.  The CVE catch-up is
  configurable with `CVE_INITIAL_LOOKBACK` (default 336h).
- Remaining public-PoC issue: `CheckVerifiedPoCDrift` still compares repo HEAD
  for external public PoC refs, and `pinnedCommitURL` is not path-aware.
  Official artifacts use the catalog's `path_commit`/`verified_commit` and are
  not affected.
- `POST /internal/v1/poc-audit` remains the external public-PoC audit path;
  official artifacts are written by the in-process watcher.
