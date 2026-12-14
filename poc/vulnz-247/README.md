# Nextcloud federated calendar share takeover — stealth PoC

A containerised PoC for the silent federated-calendar access-control fix in
**Nextcloud 35.0.4** (also 34.0.7 / 33.0.12).  The fix has **no CVE and no
GHSA** at the time of writing; the cross-branch patch is the pre-disclosure
signal.

The bug: an unrelated OCM sender can overwrite the bearer token and permissions
of an already-existing federated calendar share.  The fixed release rejects the
update unless it carries the current token or is signed by the calendar's
hosting server.

## Quick start

```sh
docker compose up -d
./test.sh
docker compose down
```

or with Podman:

```sh
podman-compose up -d
./test.sh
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
| `analysis.md` | root cause, fix, impact, reachability |
| `enrichment.json` | vulnz signal → patch → PoC enrichment record |
| `x_post.txt` | ≤255-character summary |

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
