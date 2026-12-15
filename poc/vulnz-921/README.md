# vulnz-921 — Metabase dashboard-subscription test-send authorization bypass

A regular Metabase user can ask `POST /api/pulse/test` to send a dashboard
subscription test e-mail for a dashboard they cannot read.  On **Metabase
v0.65.8** the endpoint checks the application `:subscription` permission and
the readability of the *cards named in the request*, but not the readability
of the `dashboard_id`.  The send path then renders the private dashboard and
mails it to the attacker-controlled recipient.

The same request is rejected with **403** on **Metabase v0.65.9** (also fixed
in the v0.64.11 and v0.58.45 backports).

- Feed entry: <https://vulnz.watch/v/921>
- Signal: `multibranch:metabase/metabase:2026-12-08`
- Upstream fix: `1b3dfb18e6dfac037408ad6a45478288d4cd09a2` (v65 backport of
  `596757887e1816a5ec66f327b063a5e62214fff2`, "Refine subscription unsubscribe
  behavior")
- Target images (digest-pinned):
  - vulnerable `metabase/metabase:v0.65.8@sha256:6ae46d8f7719fd38098cdd79183ded16efe364a74b877dbccad4557396cb32a4`
  - fixed `metabase/metabase:v0.65.9@sha256:9415620be2ef5d586fb0e3f09ed4c1253ed8ee72e264afd1a97aa606a0a7fd9c`

## Run

```sh
./verify.sh --json
```

`verify.sh` builds a small Python harness image, starts the official Metabase
image for each release on an internal Compose network, and runs the same
harness against both.  The harness provisions a fresh instance over the HTTP
API, creates the fixtures, performs the request as a low-privileged user, and
captures the outgoing SMTP mail in-process.  Full logs are written to
`expected/`; the machine-readable result is `result.json`.

Requirements: Docker with Compose v2, and network access to pull the pinned
images on the first run.  The run takes roughly 3–5 minutes.

Expected result: exit 0, 14/14 checks, and

```text
evidence_digest = sha256:c85f45ed48fec16f629862a49ae3bd3a2570e47bcbbdbae4527d2ef9c75b7fc7
```

## Observed delta

| Observation | v0.65.8 (vulnerable) | v0.65.9 (fixed) |
|---|---|---|
| Attacker `GET /api/dashboard/<private>` | 403 | 403 |
| Attacker `GET /api/card/<readable card>` | 200 | 200 |
| Attacker `POST /api/pulse/test` with private `dashboard_id` | **200** | **403** |
| E-mail delivered to attacker | **yes** | no |
| E-mail contains private dashboard title | **yes** | no |
| E-mail contains private text-card secret | **yes** | no |

The vulnerable e-mail subject is the private dashboard name, and the rendered
body contains the dashboard's text card:

```text
CONFIDENTIAL NIGHTJAR-CONFIDENTIAL-MARKER-7c1d
...
ACQUISITION-TARGET-NIGHTJAR-9f42 — do not share outside the board
```

The fixed endpoint returns `You don't have permissions to do that.` and no
mail is produced.

## Trigger outline

1. The harness sets up a fresh Metabase, creates an admin and a regular user
   in the default `All Users` group, and creates a restricted collection that
   `All Users` cannot read.
2. It creates a readable card (for the endpoint's per-card check), a private
   dashboard in the restricted collection, and a text dashcard holding the
   secret.
3. As the regular user it calls `POST /api/pulse/test` with the private
   `dashboard_id`, the readable card, and an e-mail channel whose recipient is
   the attacker.  It does **not** need the private dashboard's card id.
4. The harness asserts the HTTP status, captures the mail, and checks for the
   dashboard title and text-card secret.  On v0.65.9 the same request must be
   403 and produce no mail.

Controls are part of the verdict: the attacker really cannot read the private
dashboard (403) but can read the control card (200), and a mutated fixed-side
observation must fail the matrix.  The normalized observations and
`evidence_digest` are frozen; ports, timestamps and the raw e-mail context are
not part of the digest.

## Package layout

```text
README.md                    this file
analysis.md                  root cause, fix, reachability, impact
Dockerfile                   harness image (Python stdlib only)
docker-compose.yml           internal-network Metabase + harness lab
poc.py                       API driver and in-process SMTP sink
verify.sh                    vulnerable/fixed runner -> result.json
fix-pulse-test-auth.patch    upstream v65 backport diff (relevant files)
expected/                    captured vulnerable and fixed logs
result.json                  structured observations and checks
poc.json                     schema v1.1 manifest
job.json                     resumable work state
```

## Safety

The lab network is Compose `internal: true`: neither service has a route off
the bridge, there are no published host ports, no host bind mounts, no
privileged mode and no secrets.  The Metabase H2 database lives on a tmpfs and
is recreated for every run.  The harness is read-only, runs as uid 65534, and
keeps captured mail in memory.  All accounts and passwords are throwaway test
fixtures.

This is a confidentiality/authorization bug.  It is not remote code execution
and the PoC does not claim code execution.
