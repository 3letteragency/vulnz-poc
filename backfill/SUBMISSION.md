# Submission, review and publish

The PoC repo is producer-owned.  Dev agents do **not** get a repo write token.
A deterministic publisher is the only component that pushes, and only after a
reviewer approves and the verifier has an attestation.

```text
PoC developer (no token)
  → outbox/job workspace (poc/vulnz-<id>/, job.json, result.json)
      → verifier (independent build/run → attestation)
      → reviewer agent (no token → review.json approve/changes/reject)
          → publisher (repo-scoped token → branch + PR/merge)
```

## Roles and trust boundaries

| Role | Token | Can do | Cannot do |
|---|---|---|---|
| PoC developer | none | read task bundle; write workspace/outbox; run builds | push, merge, modify another PoC |
| Verifier | none (read-only repo) | build/run from pinned materials; write attestation | approve content, push |
| Reviewer | none | inspect workspace; run static checks; write `review.json` | push, change artifact |
| Publisher | repo-scoped | commit/push branch, open/merge PR | change PoC content, bypass review |

The dev/reviewer sandbox gets zero secrets.  The publisher runs on the host
control plane.  The token is a GitHub App installation token or a fine-grained
PAT scoped to `3letteragency/vulnz-poc` with **Contents: write** and
**Pull requests: write** only.  Branch protection requires the publisher/CI
check; signed commits; no force-push.

## Workspace/outbox contract

The developer works in `poc/vulnz-<id>/` (or a copy under
`/srv/poc-outbox/vulnz-<id>/`) and writes:

```text
poc.json          # schema v1.1; poc_id == vulnz-<signal_id>
job.json          # resumable state (vulnz.poc_job.v1)
result.json       # machine observations from verify.sh
review.json       # written by the reviewer, not the developer
publish.json      # written by the publisher after a successful push
```

The reviewer reads the workspace plus the task bundle.  The publisher copies
exactly the `poc/vulnz-<id>/` directory into a clean checkout; it refuses if:

- `job.json.state` is not `built`/`verified`/`review_pending`;
- `review.json.approved` is not `true`;
- `review.json.poc_id` / `signal_id` don't match `poc.json`;
- `poc.json.artifact.path` is not `poc/vulnz-<id>`;
- there are unexpected top-level changes in the checkout.

## Publisher

`scripts/poc-publish.sh` (or the equivalent host service) performs:

1. Validate `review.json` + `poc.json` + `result.json`.
2. Create/update branch `poc/vulnz-<id>-r<revision>`.
3. Commit only `poc/vulnz-<id>/` with a message containing the feed entry,
   revision, verifier/attestation and reviewer.
4. Push using `git -c http.extraheader="AUTHORIZATION: bearer $TOKEN"` (never
   put the token in the remote URL or logs).
5. Open a PR via GitHub API/`gh`; body links `/v/<id>`, the attestation and
   the review; the PR is the **event trace**, not a human merge gate.
6. Wait for the verifier/CI check, then **self-merge** the PR (`squash` by
   default).  The publisher is allowed to self-merge; the reviewer already
   approved the content.
7. Write `publish.json` with branch, commit, PR, merge SHA and timestamp.

A direct push to `main` is allowed only if branch protection is configured to
require the same review/CI gate.  Default: PR + self-merge.  Use
`--no-merge` only for a tracing-only PR.

## Why not let dev agents push

- A prompt-injected PoC or tool loop with a token can rewrite other PoCs,
  branches, or workflow files.
- The reviewer would be bypassable.
- The publisher gives an auditable, idempotent commit per `poc_id`/revision.
- The token scope is one repo, not the whole org.

## Reviewer gate (fail closed)

Approve only if all hold:

- `poc_id == vulnz-<signal_id>`; `signal_id`/`signal_uid` match the feed.
- Product/vulnerable/fixed versions match the advisory/diff; fixed artifact is
  official or pinned by hash.
- `verify.sh` is deterministic, emits `result.json`, and the structured
  observations match `poc.json.verification`.
- Vulnerable shows the claimed signature; fixed is clean; both are captured.
- No host network/privileged/host mounts/secrets; source and dependencies
  pinned; safe defaults.
- Impact claims are accurate (no RCE without demonstrated execution).
- `public_alternatives[]` records the public source/license/verdict.
- `job.json` checkpoints explain how to resume; no unfilled placeholders.

The reviewer writes `review.json`; only the publisher acts on it.
