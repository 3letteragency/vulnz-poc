# PoC agent workflow (adapted from the vulnz agent pipeline)

The `dotwatch/agents` harness (agy / OpenRouter / OpenAI-compatible) is
pluggable and already has prompts, schemas, a sandbox runner, task polling,
strict JSON validation and shadow-harness comparison.  The PoC workflow reuses
that shape with a different task source, workspace and publication gate.

```text
backfill/queue.json + /v/<id> bundle
        │
        ▼
poc-developer (writable job workspace; no repo token)
  - waits for the diff-analyst agent verdict on MULTI_BRANCH
  - builds vulnerable + fixed, verify.sh → result.json
  - checkpoints job.json
        │
        ▼
poc-verifier (independent pinned build/run; attestation)
        │
        ▼
poc-reviewer (read-only workspace; no repo token; review.json)
        │ approved
        ▼
poc-publisher (repo-scoped token; branch + PR; publish.json)
```

## Task source

The queue is in the PoC repo (`backfill/queue.json`), not the feed database.
The worker can either read the queue directly from a checkout or receive a
`poc-build` task bundle from a thin internal endpoint.  The bundle must contain:

- queue item: `poc_id`, `signal_id`, `signal_uid`, `tier`, `priority`, product,
  CVE, `public_status`;
- the full signal (`/v/<id>?format=json`) including `meta.diff_verdict`,
  `file_diffs`, `patched_symbols`, `security_hints`, disclosure links;
- for stealth: the **agent/LLM** diff verdict (`synthesized_by`); a
  mechanistic-only verdict means `waiting_diff_analyst`;
- public-PoC report (`poc-vetting` / `public_alternatives`) and constraints
  (`network`, max runtime, RCE claim).

## Harness

Use the existing `harness.Harness` and `sandbox.Runner`:

- **Developer:** a coding harness (`agy`/OpenRouter) with
  `Request.WorkspaceDir` set to the job workspace.  The prompt is
  `agents/prompts/poc_developer.md`; output schema
  `agents/schemas/poc_development.schema.json`.
- **Reviewer:** a second harness pass over the completed workspace, prompt
  `agents/prompts/poc_reviewer.md`, schema `poc_review.schema.json`.  It must
  not trust the developer; fail closed.
- **Verifier:** the independent build/run service; the catalog/attestation
  contract is in `SYNC_CONTRACT.md`.
- **Publisher:** deterministic `backfill/publish.py`; the only holder of
  `POC_REPO_TOKEN`.

The existing gVisor `--network=none` 1 CPU/1 GB sandbox is fine for static
analysis, not for builds.  Use the profiles in `RUNBOOK.md` for the
build/run stage, and keep the LLM/control plane separated from the target
network.

## Claim / resume / preemption

- The worker atomically claims a queue row by creating
  `poc/vulnz-<id>/job.json` (`schema=vulnz.poc_job.v1`) with a lease.
- Checkpoint after source pin, build, vulnerable, fixed, package, verify.
- A new KEV/stealth item preempts backfill at the next checkpoint; resume on any
  free slot from `job.json.step`.
- Use `backfill/job_state.py` or the same schema from the Go worker.

## Reviewer output

The reviewer writes `review.json`:

```json
{
  "poc_id": "vulnz-46",
  "signal_id": 46,
  "revision": 1,
  "approved": true,
  "verdict": "approve",
  "checks": [{"name": "identity", "status": "pass", "notes": "..."}],
  "reasons": ["..."],
  "required_changes": [],
  "commit_message": "poc/vulnz-46: ...",
  "reviewer": "agent:poc-reviewer(...)",
  "reviewed_at": "RFC3339",
  "confidence": "high"
}
```

The publisher refuses unless `approved=true`, `verdict=approve`, the
`poc_id`/`signal_id`/`revision` match `poc.json`, and `result.json` is present.

## Why this shape

- The developer cannot bypass review or rewrite other PoCs.
- The reviewer cannot push.
- The publisher has a single-repo token and only performs deterministic git
  operations.
- The verifier attestation is independent of both the developer and reviewer.
- Every step is resumable and the queue is the source of truth for work.
