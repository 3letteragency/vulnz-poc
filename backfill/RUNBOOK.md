# Backfill runner runbook

Status: provisional.  The VULNZ site worker's agent pipeline is the source of
truth once it lands; use its final sandbox limits and scheduling primitives.
This runbook defines the sizing/parallelism model the PoC queue expects.

## Job profiles

| Profile | Examples | vCPU | RAM | Disk | Wall time |
|---|---|---:|---:|---:|---:|
| `static` | schema/vet/LLM review | 1 | 1 GB | 10 GB | minutes |
| `service-light` | Ktor + LDAP, Nextcloud + SQLite | 2 | 4 GB | 20 GB | 30–60 min |
| `service-heavy` | TeamCity server + agent | 2–4 | 6 GB | 40 GB | 30–90 min |
| `build-heavy` | FFmpeg ASan, Gradle/Java builds | 4 | 8 GB | 40 GB | 1–3 h |

A job may run two or three containers (target, vulnerable, fixed).  Apply the
limits per job with cgroup v2, not just per container.

## Sizing formula

Safe mixed-workload slots:

```text
slots = min(
  floor(vCPU / 2),
  floor(RAM_GB / 6),
  floor(Disk_GB / 30),
  agent_limit
)
news_slots = max(1, floor(slots / 8))
backfill_slots = slots - news_slots
```

Examples:

| Box | Slots | News reserve | Backfill |
|---|---:|---:|---:|
| 16 vCPU / 64 GB / 500 GB | 8 | 1 | 7 |
| 32 vCPU / 128 GB / 1 TB | 16 | 2 | 14 |
| 8 vCPU / 32 GB / 250 GB | 4 | 1 | 3 |

A `build-heavy` job consumes two slots (or run it on a dedicated heavy queue).
Do not size to 100% of RAM: image builds, page cache and the host agent need
headroom.

## Droplet / host notes

- Prefer a dedicated-CPU droplet or bare metal if Kata/Firecracker is used;
  confirm `/dev/kvm` is exposed.  gVisor `runsc` does not require nested KVM
  but is slower for build-heavy jobs.
- Rootless Podman with cgroup v2 is the default for PoC containers.  Use a
  dedicated user and subordinate UIDs; no Docker socket in the agent sandbox.
- 500 GB–1 TB NVMe for image layers and build caches.  TeamCity images are
  multi-GB; FFmpeg ASan builds are large.  Keep a shared read-only image cache
  and a per-job overlay; prune completed job layers on a schedule.
- Build egress is allowed (apt/git/npm), but the trigger run is target-only.
  No host network, no host mounts, no secrets in the sandbox; the host
  orchestrator holds the GitHub token and LLM keys.
- Allocate ports dynamically per job; do not use fixed 18xxx host ports.

## Parallel agents

- One agent = one job slot.  The orchestrator assigns `poc_id`s from the queue,
  holds the lease, and records `agent` in `job.json`.
- Reserve `news_slots` for `NEW_KEV`/`STEALTH`; backfill uses
  `backfill_slots`.  If the news queue is longer than the reserve, pause
  backfill jobs at the next checkpoint.
- Never preempt mid-write.  The agent writes `job.json` atomically after each
  step; a preempted job is safe to resume on another slot.
- Cap retries: 3 attempts per job, then `blocked` with a note.  Distinguish
  `not_reproduced` (valid scientific result) from `blocked` (environment or
  feed gap).

## Box topology

Two equal DigitalOcean droplets (`s-4vcpu-8gb`, 4 vCPU / 8 GiB) keep the two
workloads from starving each other:

| role | unit | work |
|---|---|---|
| `analysis` | `dotwatch-agentd` | diff-analyst verdicts, gVisor diff-prep |
| `poc` | `dotwatch-poc-agent` | developer/reviewer loop + publisher checkout |

Both boxes have **zero public inbound**: TCP/22 and UDP/41641 are closed, and
Tailscale reaches them over DERP relays (`ssh root@<100.x>`).  A fresh box opens
TCP/22 only to the operator's bootstrap IP, joins the tailnet, and the provision
script removes that rule.

Both are built only by scripts and cloud-init:

```sh
# 1. droplet + firewall + cloud-init (Docker, gVisor, Node, opencode, pi,
#    agent-browser, Tailscale)
./scripts/provision-agent-box.sh --role poc --tailscale-authkey tskey-...

# 2. dotwatch binaries, units, prompts, repo checkout, queue sync timer
./scripts/deploy-agents.sh root@<host> poc
```

The runtime install is `agents/scripts/install-agent-runtime.sh` (idempotent;
also used to converge an existing box).  Nothing is installed by hand.  The PoC
box's queue is refreshed every 15 minutes by `dotwatch-poc-sync.timer` using a
root-only token; the agent itself never sees a repo token.

**Intended, not built yet:** a lightweight provisioner on the analysis box
creates one larger PoC box whenever the queue has runnable rows > 0 and parks it
when the queue drains.  Until that exists the PoC box is always on.

## PoC agent daemon

The developer/reviewer loop is implemented as `agents/cmd/dotwatch-poc-agent`
in the `dotwatch` agents module (it reuses the vulnz harness, prompt/schema
validation and JSONL/compare patterns).  The agent needs only a checkout of the
PoC repo and the public feed; it does **not** hold a repo write token.

```sh
cd agents
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dotwatch-poc-agent ./cmd/dotwatch-poc-agent

POC_REPO_DIR=/srv/vulnz-poc \
POC_FEED_URL=https://vulnz.watch \
POC_AGENT_DEV_HARNESS=agy:gemini-4-neon-xhigh \
POC_AGENT_REVIEW_HARNESS=agy:gemini-4-neon-xhigh \
PROMPTS_DIR=$PWD/prompts SCHEMAS_DIR=$PWD/schemas \
POC_AGENT_CONCURRENCY=1 POC_VERIFY_TIMEOUT=2h POC_LEASE=2h \
./dotwatch-poc-agent
```

`--once` runs one poll cycle.  The worker claims `backfill/queue.json` rows,
writes `job.json`, runs the developer harness, re-runs `verify.sh`, runs the
reviewer harness and leaves `review.json`.  The publisher (`backfill/publish.py`)
is a separate process with the repo-scoped token and a clean checkout.

### Watching a run (Herder Core)

`HARNESS_RUNTIME=herder` runs every opencode/pi/agy invocation inside a Herder
Core terminal (`HERDER_BIN=/usr/local/bin/herdr-core`), with labels
`dotwatch=1`, `job=<poc_id>`, `step=dev|rev`, `attempt=N`:

```sh
hc ls --label dotwatch=1        # live terminals (finished: --all)
hc get <t>                      # name, labels, cwd, state
hc read <t> --lines 200         # screen + history
hc attach <t>                   # live view; ctrl+\ detaches
hc events --label dotwatch=1    # turn/exit events as JSON lines
```

From a laptop, add the box once with `hc machine add root@<box> --install`;
its terminals then show up as `<box>/tN` in `hc ls --all` and can be read or
attached the same way.  The raw event stream is also kept under
`poc/<id>/agent/attempt-NN/{developer,reviewer}.jsonl.gz` and referenced from
`job.json.transcripts` (terminal address, session id, sha256).  Set
`HARNESS_RUNTIME=direct` to fall back to plain child processes.

### Headed companions (current) and the future debug flag

`HARNESS_COMPANION=1` pairs each pipeline run with a headed terminal:

- opencode starts one shared local server; the headless run gets a preassigned
  session id and a TUI opens the same session ~2 s later, so it follows tool
  calls live and can be typed into.
- agy print mode writes a conversation; a TUI resumes it with
  `agy --conversation <id> --settings '{"modelProvider":"gemini"}'` after the
  turn. It is post-hoc; `/fork` is the way to continue it.

The headed terminals are currently named `<job>-<step>-view` and labelled
`view=1`, and they are always on.  **Future change (not implemented):** rename
them to `-debug`/`debug=1` and gate spawning behind `AGENT_DEBUG=true` (or
equivalent) so ordinary backfill runs do not create a TUI.  Keep the headless
run authoritative; companions must never fail the pipeline.

The site worker's Terraform/cloud-init is a good base for the box; add rootless
Podman/build tooling, the PoC repo checkout, the agent binary and the publisher
clone.  The developer's `verify.sh` runs on the host (or a dedicated build
cgroup); the LLM harness itself has no repo token.

## 30-day pilot procedure

1. **Feed prerequisite:** the 351-entry KEV seed is live; the current queue has
   zero `feed_missing`.  Refresh the queue (`build_queue.py --refresh`) every
   5–15 minutes (or before each dispatch) so new KEVs and new diff-analyst
   verdicts are reflected; `job.json` state is preserved.
2. **Warm the cache:** pull the base images for the top profiles; prebuild
   nothing that would bake a target version into a shared layer.
3. **Run:** process `queue.json` newest-first (tier class, then recency, then
   score) and reserve news slots; checkpoint
   after every step.
4. **Capture:** `result.json`, expected logs, image digest, verifier
   attestation, and wall time per tier.
5. **Review after 30 days:** verified/failed/blocked, time per tier, false
   repro, public-upgrade usefulness, and the remaining `feed_missing` count.
6. **Next 30 days:** same queue/job state; authorize the next period.

## Preemption and resume

```sh
# scheduler sees a new KEV and asks a backfill agent to yield
python3 backfill/job_state.py pause --poc-id vulnz-46 --reason "NEW_KEV preempt"
# later, any free slot
python3 backfill/job_state.py resume --poc-id vulnz-46 --agent box-3
```

The job resumes at `job.json.step`; prior checkpoints and artifacts are not
recomputed.  If the container/image cache was pruned, rebuild from the last
checkpoint.
