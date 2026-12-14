# vulnz official PoCs

One directory per **originating vulnz.watch feed entry**:

```text
poc/vulnz-<id>/  ↔  https://vulnz.watch/v/<id>
```

`poc_id` is always `vulnz-<signal_id>`. The product, vendor, CVE and advisory
are metadata in `poc.json`; they are not directory keys. This keeps the
mapping 1:1 even when a signal is a batch, when a CVE is assigned later, or
when the same product has many entries.

Each PoC is fully isolated: no shared product directory, no shared mutable
fixtures, no cross-PoC build logic. If a PoC needs a fixture, copy it in or
fetch it by pinned hash.

## Current packages

| PoC | Feed entry | Product | CVE | Status |
|---|---|---|---|---|
| [`vulnz-247`](vulnz-247/) | [`/v/247`](https://vulnz.watch/v/247) | Nextcloud Server | none (strict stealth) | verified |
| [`vulnz-907`](vulnz-907/) | [`/v/907`](https://vulnz.watch/v/907) | FFmpeg libavcodec | CVE-2026-66039 | verified |
| [`vulnz-990`](vulnz-990/) | [`/v/990`](https://vulnz.watch/v/990) | Ktor LDAP | CVE-2026-142044 | verified |
| [`vulnz-1`](vulnz-1/) | [`/v/1`](https://vulnz.watch/v/1) | JetBrains TeamCity | CVE-2026-136858 | verified |

## Files per PoC

```text
poc.json        official manifest (schema: ../poc-vetting/poc.schema.json)
README.md       what it is, exact commands, expected output
analysis.md     root cause, fix, reachability, impact, caveats
job.json        resumable work state (only for in-progress jobs)
verify.sh       machine-checkable vulnerable/fixed assertions → result.json
result.json     structured observations consumed by the verifier
expected/       captured vulnerable + fixed logs
```

The four migrated packages still use their original `test.sh`/`run.sh`; new
and upgraded packages must use `verify.sh` and emit `result.json`.  Retrofitting
the four is part of the backfill/verification work, not a layout dependency.

## Submission

PoC developers work in an isolated workspace and do not hold a repo token.  A
verifier reproduces the artifact, a reviewer approves it, and the publisher
(`backfill/publish.py`) commits one `poc/vulnz-<id>/` directory, opens a PR for
the event trace, and self-merges after the review/CI gate with a repo-scoped
token.  See `../backfill/SUBMISSION.md`.

## Rules

- Pin source tags/commits; no floating `latest` for the target.
- Build and exercise both vulnerable and fixed artifacts.
- The trigger is deterministic; the result is a sanitizer signature, HTTP
  status, or another machine-checkable observation.
- No host network, privileged mode, host mounts, or secrets in the image.
- `verify.sh` must emit `result.json`; do not make the verifier parse prose.
- An upgrade or correction stays in the same `vulnz-<id>` directory as a new
  `revision`; do not create a second directory for the same feed entry.
- Sibling feed entries for the same CVE link to this artifact through
  `related_signal_ids[]`; they do not get duplicate PoCs.
