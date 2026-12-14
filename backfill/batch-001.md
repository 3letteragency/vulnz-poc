# Batch 001 — diversified first PoC batch + blind taste test

Six high-value entries: **3 KEV backfills + 3 high/critical stealth**.  The
same six tasks are run against each model/runtime combination; the model labels
are hidden during review.

| Sample | Group | PoC | Feed entry | Product | Why |
|---|---|---|---|---|---|
| A | KEV | `vulnz-8` | `/v/8` | F5 BIG-IP APM | unauth TMM RCE via `/vdesk/` VDI eval injection; CVSS 9.8, advisory-only |
| B | KEV | `vulnz-77` | `/v/77` | Mitel MiCollab AWV | unauth XML injection → command execution; CVSS 9.0 |
| C | KEV | `vulnz-13` | `/v/13` | Ping Identity PingIDM | authenticated arbitrary script execution; CVSS 9.9; Docker image |
| D | Stealth | `vulnz-2464` | `/v/2464` | ClickHouse | auth/authz bypass (HTTP basic credentials + CREATE AS SELECT); agent verdict |
| E | Stealth | `vulnz-2582` | `/v/2582` | RabbitMQ | management/OAuth authz bypass; agent verdict |
| F | Stealth | `vulnz-985` | `/v/985` | EMQX | MQTT authn username/credential binding bypass; agent verdict |

The stealth entries all have `SECURITY_CONFIRMED` from the diff-analyst agent
(`synthesized_by=agent:diff-analyst…`); the queue gate has passed.

## Blind run

Use the same task bundle for every model:

- runtime/model options:
  - `opencode:orca/orcacyber-flash-1214` (default)
  - `opencode:orca/orcacyber-qwen4-35b-a3b`
  - `opencode:orca/orcacyber-inkling-2-mini`
  - `pi:orca/orcacyber-flash-1214`
  - `pi:orca/orcacyber-qwen4-35b-a3b`
  - `pi:orca/orcacyber-inkling-2-mini`
  - `orca/orcacyber-flash-1214`, `orca/orcacyber-qwen4-35b-a3b`,
    `orca/orcacyber-inkling-2-mini` (direct OpenAI-compatible, text-only)
- OpenCode and Pi are the agentic runtimes (file/read/edit/build tools); the
  direct Orca specs are useful for the one-shot analysis/planning comparison.
- Run each sample in its own workspace; keep the prompts, task bundle and
  tools identical.
- Review with the model label hidden. Score:
  1. reproduction (vulnerable signature + fixed clean)
  2. deterministic `verify.sh`/`result.json`
  3. safety and isolation
  4. root-cause/impact accuracy
  5. time and token cost
  6. reviewer verdict / required changes
- Do not let a model's self-report count as evidence; the reviewer and
  verifier must inspect the workspace.

The batch is a curated subset of `backfill/queue.json`; `build_batch.py`
regenerates it.  KEV entries are `NEW_KEV` (unauthenticated/high value);
stealth entries are the agent-verdict subset, not mechanistic-only.
