# Nextcloud federated calendar share takeover — stealth PoC

A containerised PoC for the silent federated-calendar access-control fix in
**Nextcloud 35.0.4** (also 34.0.7 / 33.0.12).  No CVE or GHSA was found for this
fix as of 2026-12-14; the cross-branch patch is the pre-disclosure signal.

The bug: an unrelated OCM sender can overwrite the bearer token and permissions
of an already-existing federated calendar share.  The fixed release rejects the
update unless it carries the current token or is signed by the calendar's
hosting server.

## Quick start

```sh
./verify.sh            # brings the pair up, runs the trigger, writes result.json
docker compose down    # clean up
```

`verify.sh` exits non-zero unless the vulnerable build accepts the forged
update (HTTP 201, attacker token, permissions 15) and the fixed build rejects
it (HTTP 403, original token/permissions).  The lower-level trigger can also be
run directly with `docker compose up -d && ./test.sh`.

Podman equivalent (lower-level trigger; `verify.sh` itself uses Docker Compose):

```sh
podman-compose up -d
COMPOSE_CMD=podman-compose ./test.sh
podman-compose down
```

Expected:

```text
vulnerable 35.0.3: initial=201 update=201
fixed      35.0.4: initial=201 update=403
vulnerable db: {"token":"attacker-token","permissions":15}
fixed      db: {"token":"token-one","permissions":1}
[+] PASS: unrelated OCM sender overwrites token/permissions only on 35.0.3
```

## What is here

| Path | Purpose |
|---|---|
| `docker-compose.yml` | Nextcloud 35.0.3 and 35.0.4, SQLite, two HTTP ports |
| `ocm_initial.json` | creates the victim's federated calendar (read-only, token-one) |
| `ocm_update.json` | forged OCM update from `attacker@evil.remote` (attacker-token, read/write) |
| `test.sh` | waits for install, provisions users, sends both shares, compares DB |
| `verify.sh` | deterministic wrapper; emits `result.json`, exits non-zero on FAIL |
| `fix-dav-federation.patch` | upstream fix, commit `b9432418` (17 files, including tests) |
| `analysis.md` | root cause, fix, impact, reachability |
| `enrichment.json` | vulnz signal → patch → PoC enrichment record |
| `x_post.txt` | ≤255-character summary |
| `LICENSE` | AGPL-3.0-or-later (the upstream patch keeps Nextcloud's license) |

Pinned images (by tag and digest):

- `nextcloud:35.0.3-apache` — `sha256:8b59ac6b521409e84ae084429f1cc9e4b381aa39d836ac38f7a03e9fb913fd9f`
- `nextcloud:35.0.4-apache` — `sha256:f5c16074b7ddf0b82f2a66083470067198480dfdf20eb3026b832cb0b70922f0`

## Re-verification (2026-12-14)

This package was originally imported from a legacy artifact and had never been
run by the verifier.  The re-run found and fixed a real harness bug: `test.sh`
used the bash-only `${@:2}` while declaring `#!/bin/sh`, so it aborted before
sending any request.  After the POSIX-sh fix, `./verify.sh --json` exits 0 with
10/10 checks passing.

Independent source checks recorded in `expected/source-check.txt`:

- In the pinned **35.0.3** image, `CalendarFederationProvider.php` has no
  `isPartyToCalendar` and unconditionally calls `setToken()` on an existing row.
- In the pinned **35.0.4** image, the same file contains `isPartyToCalendar`
  twice and returns "Calendar is already shared with the sharee".

The upstream fix commit `b9432418` is the merge base of `v35.0.4`
(0 commits behind, 160 ahead), so it is contained in the fixed release while
`v35.0.3` predates it.

## At a glance

- **Affected:** Nextcloud 35.0.3 and earlier, 34.0.6 and earlier, 33.0.11 and earlier.
- **Fixed:** 35.0.4, 34.0.7, 33.0.12.
- **Fix commit:** `b943241870faa6fab274f9948e99ee31ac34eb4c`
  (`fix(dav): scope federated and public access to shares`).
- **Primitive:** OCM `POST /ocm/shares` for an existing `calendarUrl` updates
  `token` and `permissions` without checking that the sender is party to the
  calendar.
- **PoC result:** 35.0.3 accepts the forged update (token `attacker-token`,
  permissions `15`); 35.0.4 returns 403 and keeps `token-one`, permissions `1`.
- **Impact:** federated share takeover — attacker-chosen bearer token and
  permission change for a victim's federated calendar; can break or redirect
  the victim's calendar access.  Not RCE.
