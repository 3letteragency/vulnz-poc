# vulnz-734 — Grafana signup invitation takeover (CVE-2026-88965)

Official [vulnz.watch](https://vulnz.watch/v/734) reproduction.  A stock
`grafana/grafana` server completes signup for an e-mail address the caller does
not control; when a pending organization invitation exists for that address,
the caller is placed in the inviting org with the invited role and receives an
authenticated session, and the invitation is consumed.

| | |
|---|---|
| Feed entry | [`/v/734`](https://vulnz.watch/v/734) (MULTI_BRANCH batch, primary CVE `CVE-2026-111006`) |
| PoC targets | **CVE-2026-88965** — "Privilege escalation through pending organization invitations in user signup", High 7.4 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`) |
| Bug class | authentication bypass / privilege escalation |
| Vulnerable | 13.0.14, 12.4.16, 13.1.11, 13.2.7, 13.3.2 |
| Fixed | 13.0.15, 12.4.17, 13.1.12, 13.2.8, 13.3.3 |
| Executed pair | `grafana/grafana:13.0.14` → `13.0.15` (digest-pinned) |
| Prerequisite | `users.allow_sign_up = true` (signup is off by default; the advisory notes signup-disabled instances are unaffected) |

### CVE attribution

The feed's multi-branch signal carries the batch's primary CVE
(`CVE-2026-111006`, "Unauthenticated exposure of credentials in preinstalled
plugin URLs"), but the auth-bypass hunk in this release —
`pkg/api/signup.go` / `SignUpStep2` / `verifyUserSignUpEmail` — is
**CVE-2026-88965**.  Both fixes ship in the same 2026-12-08 release train
(13.0.15 / 12.4.17 / 13.1.12 / 13.2.8 / 13.3.3).  `poc.json` records the
targeted CVE in `cve` and the batch primary in `signal_primary_cve`.

## Run it

Requires Docker with the compose plugin, `python3`, and the three pinned
images (two Grafana tags + the python probe; pulled on first run, ~1 GB):

```sh
./verify.sh          # exit 0 only if all 7 checks pass on a fresh stack
./verify.sh --json   # also echo result.json
KEEP_UP=1 ./verify.sh  # leave the stack running for poking around
```

Expected tail:

```text
[PASS] 7/7 checks passed
[+] result.json: 7 checks passed (fresh run)
[+] evidence_digest: sha256:27d6940296c500c1df7203867b917cf78949f586539f960e0d2fb30a18f79bd2
```

`verify.sh` tears the stack down with volumes first, starts four servers on an
internal network (no published ports, no egress), waits for `/api/health`, runs
`poc.py` inside a digest-pinned `python:3.12-alpine` container (script streamed
over stdin — no bind mount), writes `result.json`, and fails closed unless the
fresh observations hash to the `evidence_digest` frozen in `poc.json`.

## What is proven

Four stock servers, same compose network, same requests:

| # | Observation | 13.0.14 (vulnerable) | 13.0.15 (fixed) |
|---|---|---|---|
| A | anonymous `POST /api/user/signup/step2` for `victim@example.test` (pending Editor invite in org 2), body code = junk | `200`, `code=redirect-to-select-org` | `200`, `code=redirect-to-landing-page` |
| A | attacker role in org 2 (`GET /api/user/orgs`) | **Editor** | none (only Viewer in Main Org) |
| A | pending invitations afterwards | **0** (consumed) | 1 (still usable by the real invitee) |
| A2 | `step2` with `" victim@example.test "` (whitespace-padded duplicate) | `200`, shadow account created | `401`, `User with same email address already exists` |
| B | `step2` with a **revoked** invitation code, `verify_email_enabled=true` | `200`, verified account created | `404`, `Invalid email verification code` |
| C | control: intended `POST /api/user/invite/complete` | `200`, Viewer in org 2 | `200`, Viewer in org 2 |

Only `grafana-server` from the official images is exercised; no recompiled
binary and no patched harness.  Full transcripts: `expected/vulnerable.txt`,
`expected/fixed.txt`; machine observations: `result.json`.

## Files

```text
poc.py                HTTP harness: four scenarios, checks, evidence digest
verify.sh             self-contained verifier → result.json, nonzero on FAIL
docker-compose.yml    4× grafana (13.0.14/13.0.15 × verify off/on) + harness
fix-signup.patch      upstream v13.0.14→v13.0.15 diff of pkg/api/signup.go
analysis.md           root cause, fix, reachability, impact, caveats
expected/             captured vulnerable + fixed transcripts
result.json           structured observations of the last verify.sh run
poc.json / job.json   manifest and resumable state
```

## Safety

- Compose network `poc734` is `internal: true`: no default route, no egress, no
  published ports; the probe container is the only client.
- Every Grafana runs `read_only` with a tmpfs data directory, `cap_drop: ALL`,
  `no-new-privileges`, memory/CPU/pid limits; the harness is digest-pinned.
- No host mounts, no privileged mode, no secrets baked into any image; the only
  credentials are the throw-away `admin`/test users created inside tmpfs.
