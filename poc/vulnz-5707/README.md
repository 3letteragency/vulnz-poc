# Keycloak delegated admin → realm-admin via group move — PoC

A containerised PoC for **CVE-2026-116468** (Keycloak): a delegated realm
administrator with only `realm-management/manage-users` can move a group they
control under a group that carries `realm-admin` and inherit realm
administration. The incomplete fix of CVE-2026-94000 guarded the dedicated
move endpoint but not the `groups/{id}/children` (`subGroup`) path.

The PoC runs the same Admin REST scenario against a real vulnerable Keycloak
**26.8.2** container and a fixed **26.8.3** distribution.

## Quick start

```sh
docker compose build
./verify.sh            # writes result.json, exits non-zero on FAIL
docker compose down -v
```

Expected (`./verify.sh --json` writes the same to `result.json`):

```text
vulnerable 26.8.2: baseline=403 control=204 attack=204 parent=destination post-clients=200
fixed      26.8.3: baseline=403 control=204 attack=403 parent=ordinary-parent post-clients=403
[+] PASS: CVE-2026-116468 reproduced
```

## What is here

| Path | Purpose |
|---|---|
| `poc.py` | Admin REST scenario (stdlib only), emits a JSON observation block |
| `verify.sh` | builds/starts both servers, runs `poc.py`, asserts the delta, emits `result.json` |
| `docker-compose.yml` | 26.8.2 + 26.8.3 servers and the probe on an internal-only network |
| `Dockerfile.keycloak-fixed` | Keycloak 26.8.3 tarball pinned by SHA-256 |
| `Dockerfile.probe` | Python probe image |
| `fix-keycloak.patch` | upstream fix commit `f82c40cf9d04` (`GroupUtils.checkAdminGroupRoles` before the move) |
| `analysis.md` | root cause, CVE, fix, reachability, impact, caveats |
| `expected/` | captured vulnerable + fixed logs, result and the fixed-version source check |
| `result.json` | machine-readable observations from the last `verify.sh` run |
| `x_post.txt` | ≤255-character summary |

## At a glance

- **CVE:** CVE-2026-116468, "privilege escalation … via group move (incomplete
  fix of CVE-2026-94000)".
- **Affected:** Keycloak 26.8.2 (exercised). Tag 26.4.19 carries no fix either,
  but it was not exercised (no artifact), so it is listed as "not fixed", not
  as "proven exploitable".
- **Fixed:** 26.8.3 (exercised) and 26.6.10 (guard present at the tag).
- **Not fixed:** 26.4.19. Tag `26.4.19` (`15e873c6`) contains no
  `checkAdminGroupRoles` symbol anywhere, its `GroupResource.addChild()` still
  calls `realm.moveGroup(child, group)` with only `requireManage()` checks, and
  `compare/26.4.18-redhat2...26.4.19` has no such commit. Commit
  `4a640a9eb420` is the 26.6 backport, not a 26.4 one.
- **Primitive:** `POST /admin/realms/{realm}/groups/{destination}/children`
  with the caller's `manage-users` token, then re-login.
- **Fix:** `GroupUtils.checkAdminGroupRoles(group, auth)` before
  `realm.moveGroup(child, group)` in `GroupResource.addChild()` (26.8 commit
  `f82c40cf9d04`, 26.6 backport `4a640a9eb420`); the 26.8 commit also guards
  `OrganizationGroupResource.addSubGroup()`.
- **Impact:** realm-admin (full administrative control of the realm). No RCE is
  claimed.

Only 26.8.3 is exercised live, because it is the only fixed release with a
published artifact. Neither 26.4.19 nor 26.6.10 has a GitHub release asset
(`/releases/tags/<tag>` → 404) or a container image (quay.io tags stop at
26.4.7 / 26.6.4), so both are checked in upstream source instead; the captures
are in [`expected/source-inspection.txt`](expected/source-inspection.txt).

The signal was a multi-branch security release with the CVE only in the fix
commit message; there is no public advisory or exploit for this CVE, so the
scenario was derived from the upstream regression test.
