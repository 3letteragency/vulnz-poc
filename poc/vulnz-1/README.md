# TeamCity CVE-2026-136858 — agent-registration token binding PoC

A containerised, **target-only** reproduction of the unauthenticated build-agent
registration token-binding bypass in **JetBrains TeamCity On-Premises**.

An unauthenticated client can POST an agent registration that claims an existing
agent ID while presenting a different, non-empty authorization token.  TeamCity
2026.2.2 logs the mismatch and **accepts the registration as a new agent**
instead of rejecting it.  The official **CVE-2026-136858-patch 1.0.1** vendor
filter rejects the same request with **403**, while still accepting the correct
token and still accepting genuinely new agents.

> **Impact calibration (read this first).**  The run demonstrates an
> unauthenticated registration / token-binding bypass and a server-issued agent
> session for the new agent.  In the default configuration the new agent is
> **unauthorized** (`authorized=false`) and the seeded, authorized agent 1 stays
> connected; this package does **not** demonstrate impersonation of agent 1,
> build interception, or secret access.  Those depend on agent
> auto-authorization/pool settings and are not claimed here.  There is no RCE.

## Quick start

```sh
./verify.sh            # full lifecycle + assertions; exits 0 on PASS
./verify.sh --json     # same, then prints result.json
KEEP_UP=1 ./verify.sh  # leave the stack up for inspection
```

With Podman:

```sh
COMPOSE_CMD="podman-compose" ./verify.sh
```

`verify.sh` is self-contained: it runs `compose down -v`, checks the seed hash
manifest, builds the pinned seed image, starts both servers plus the victim
agent, probe client and allowlist proxy, runs the harness, validates a **fresh**
`result.json` (pass, fresh `verified_at`, frozen `evidence_digest`), and tears
everything down (including volumes) on exit.  Re-running it starts from the same
clean seed.

A verifier should run it from a clean copy: `verify.sh` deletes and regenerates
`result.json`, so running it in the shipped directory replaces the frozen result
file (the normalized `evidence_digest` stays the same).  The canonical shipped
run is `2026-12-15T00:24:32Z`, sha256 `39fc2c64…`.

The TeamCity images are large (~4.6 GB server, ~3.5 GB agent) and are pinned by
digest; the first run pulls them.

### Isolation

- The attack path is `tc-net` with `internal: true`: the vulnerable server, the
  victim agent and the probe have **no default route**, no published host ports
  and no egress.  The HTTP probe runs in an `attacker` container on that
  network; the host only uses `docker compose exec`.
- `tc-fixed` is also **internal-only**.  TeamCity always verifies the signature
  of a security-patch plugin and the verifier fetches the vendor CA/CRL from
  `ca.jetbrains.com`; with no route the patch is refused.  The only route out is
  the `egress-proxy` service, which is the sole container on the `tc-egress`
  bridge and whose hard-coded upstream is `ca.jetbrains.com:80` and `:443`
  (nothing else is reachable through it).  `verify.sh` asserts both properties:
  `tc-fixed` has no `tc-egress` attachment and the bridge contains exactly the
  proxy.  See `analysis.md` for the bytecode-level reason.
- There are **no host bind mounts**: the seed datadir and the vendor patch
  plugin are baked into `vulnz-1-seed:1.0.1` from `seed/Dockerfile`, then
  copied into named volumes by the `seed` service.  `seed/datadir.sha256` pins
  the exact fixture bytes and `verify.sh` checks it before building.
- Every service has `mem_limit`, `cpus`, `pids_limit`, `ulimits`,
  `no-new-privileges`, and `restart: "no"`; the target containers drop all
  capabilities.

### Fixtures (non-production)

The seed datadir is a throwaway evaluation instance: admin
`admin` / `AdminPass123!`, an evaluation license, a TeamCity encryption key,
and one authorized agent:

```text
agent id 1, name victim-agent
authorizationToken c34b1b565d5d1c7c7bef9b5fb000cae7
```

These values exist only so an offline, loopback-equivalent lab can query the
REST API and keep the victim agent connected.  They are **not production
credentials**, are never sent outside the internal network, and must not be
reused.  See `analysis.md` for why the seed is not regenerated at runtime.

## Expected output

```text
vulnerable 2026.2.2: forged status=200 agentId=<new-agent-id> authorized=false session=<new-agent-id>:<token> poll_rc=28 bogus=401
fixed 2026.2.2+patch 1.0.1: forged status=403 filter_installed=yes log_rejection=yes
controls: vulnerable correct=200 (agent 1) nonexistent=200 (agent <new-agent-id>); fixed correct=200 (agent 1) nonexistent=200 (agent <new-agent-id>)
victim: vulnerable authorized=true connected=true; fixed authorized=true
seed: vulnerable agents=1 fixed agents=1
```

`result.json` records the actual per-run agent ID and session token; the summary
above normalizes them.  Raw server log lines are captured in
`expected/vulnerable.txt` and `expected/fixed.txt` (deliberately `.txt`, not
`.log`: the repo `.gitignore` and the publisher's copy filter both drop
`*.log`, which would remove the evidence from the published package).

`result.json` also carries `evidence_digest`: a sha256 over the *normalized*
observations only (HTTP statuses, authorization/connection booleans, log-presence
flags, control results and the pass/fail checks).  It deliberately excludes
`verified_at`, the session token and the per-run agent ID, so re-running
`verify.sh` on this artifact yields the same digest with a different file hash.
`poc.json.verification` freezes both values (`result_sha256` for the canonical
run, `evidence_digest` for the delta itself), which keeps the attestation valid
when a verifier re-runs the package and stops the "which run is canonical"
ambiguity.

## What is here

| Path | Purpose |
|---|---|
| `docker-compose.yml` | internal-only network, two pinned 2026.2.2 servers, victim agent, probe client, allowlist egress proxy, hardened limits |
| `seed/Dockerfile` + `seed/datadir` | local seed image: evaluation licence, admin fixture, authorized agent 1 |
| `seed/datadir.sha256` | byte-level manifest of the seed datadir, checked by `verify.sh` |
| `CVE-2026-136858-patch.zip` | official JetBrains patch plugin 1.0.1 (sha256 `d571736e…`) |
| `forged-register.xml` | `agentId=1` + `authToken=attacker-token` registration body |
| `controls/*.xml` | positive control (real token for agent 1) and selective-filter control (nonexistent agent ID) |
| `harness/probe.sh` | HTTP probe executed inside the isolated attacker container |
| `test.sh` | staging, log capture, assertions, `result.json` |
| `verify.sh` | fail-closed deterministic lifecycle wrapper; fresh `result.json` or nonzero exit |
| `expected/` | clean-run summary and raw vulnerable/fixed server log lines |
| `analysis.md` | root cause, patch mechanics, observed impact, limitations |
| `.dockerignore` | limits the seed build context to the seed files and the vendor patch |
| `poc.json` | official vulnz.watch PoC metadata |
| `job.json` | resumable work state |

## At a glance

- **CVE:** CVE-2026-136858 (CVSS 3.1 9.1; CWE-639)
- **Advisory-listed fixed releases:** 2026.1.7, 2026.2.3, 2026.3
- **Vulnerable artifact:** `jetbrains/teamcity-server:2026.2.2-linux`
  (`@sha256:2db18b4c…`, build 239308)
- **Fixed artifact:** the same image + official `CVE-2026-136858-patch` 1.0.1
- **Egress:** `tc-fixed` is internal-only; a single `egress-proxy` may reach
  only `ca.jetbrains.com:80/443` for the plugin signature check
- **Primitive:** `POST /app/agents/v1/register` with an existing `agentId` and a
  different, non-empty `authToken`
- **Vulnerable result:** HTTP 200; the mismatch is logged; a **new** agent is
  created and receives a `TeamCity-AgentSessionId`
- **Patched result:** HTTP 403 and
  `CVE-2026-136858: rejected registration for agent ID 1 because the authorization token does not match`
- **Controls:** correct token → 200 on both; nonexistent agent ID → 200 on both
  (the patch is selective, not a blanket block)

## Workspace vs published package

`verify.sh` writes `result.json` and `expected/*.txt` in this directory; those
are package files.  The developer/verifier runtime also keeps private workspace
state here while the job runs — `agent/` (harness transcripts), `task.json`,
`poc_development.json`, `review.json` and `verify.log`.  **None of that is part
of the package:** it is moved to `<repo>/.internal/vulnz-1/` (gitignored, outside
this directory) before handoff, and `.gitignore` plus `backfill/publish.py`'s
copy filter additionally drop `agent/`, `*.jsonl*`, `*.log`, `task.json`,
`poc_development.json` and `review.json` as defence in depth.

The publishable top-level set is exactly: `README.md`, `analysis.md`,
`docker-compose.yml`, `verify.sh`, `test.sh`, `.dockerignore`,
`forged-register.xml`, `CVE-2026-136858-patch.zip`, `poc.json`, `job.json`,
`result.json`, plus the `seed/` (including `seed/datadir.sha256`), `controls/`,
`harness/` and `expected/` directories.  `enrichment.json` and `x_post.txt` are
feed/workspace metadata and are not shipped.

Harness transcripts can contain the developer runtime's API key.  They are never
published; the package itself is scanned for the runtime's API-key prefix before
handoff (no credential is present in the files above).

## Notes

- The victim agent connects to the vulnerable server with the seeded token and
  name `victim-agent`; the forged request does not use that token.
- The fixed server uses the same seed plus the official plugin.  The captured
  fixed-side evidence is the plugin's startup line
  (`CVE-2026-136858: agent registration filter is installed`), the 403
  rejection line, and the selective-control results.
- The `/commands/next` long-poll is expected to time out (curl rc 28) for the
  attacker session; a bogus session is rejected with 401.
- The package uses the vendor's own patch plugin as the controlled fixed side.
  A separate developer probe of the 2026.2.3 image (build 239430) still returned
  200 for the same forged registration, and the 2026.3 image requires an
  interactive datadir upgrade (1047→1055).  See `analysis.md`; neither probe is
  part of the automated `verify.sh` pair.
