# vulnz-2464 — ClickHouse HTTP Basic external auth: colon user-name identity confusion

A ClickHouse user whose name contains `:` cannot be authenticated safely through
the HTTP **BASIC** external authenticator: `HTTPBasicAuthClient` hands Poco
`base64(user_name + ":" + password)`, and an RFC 7617 server splits that at the
**first** colon. The server therefore verifies a *different* account than the one
ClickHouse authorises, and because `IAccessStorage::authenticateImpl` keeps the
user it resolved by name, a credential that belongs to `a` opens a session as
`a:b` — with `a:b`'s grants.

* **Vulnerable release:** `v26.9.55.4-stable` (also `v26.8.64.6-lts`; the fix is
  cherry-picked to the 26.9 and 26.8 branches)
* **Fixed release:** `v26.9.56.21-stable` (`v26.8.65.19-lts`)
* **Fix commit:** `b9a723720d960ad172060fb4d3582d6901f5a831` — *Refuse a user name
  with a colon in HTTP Basic external authentication*
* **Bug class:** authentication bypass / cross-user identity confusion
  (CWE-287, CWE-706)
* **No CVE / GHSA / advisory** exists for it as of 2026-12-15.

## Run it

```sh
./verify.sh          # builds the image, runs both releases, writes result.json
```

The image bakes two **real, pinned upstream release binaries** (`clickhouse-common-static`,
sha512-verified GitHub release assets, ~2.4 GB image, build ~3 min on a warm
registry, ~80 s runtime). `verify.sh` runs it with `--network=none`, dropped
capabilities and no host mounts.

Expected tail:

```text
[PASS] vulnerable release runs: 26.9.55.4
[PASS] fixed release runs: 26.9.56.21
[PASS] vulnerable: colon user logs in with another user's password: currentUser()='prefix_user:segment' requests=1
[PASS] vulnerable: the colon login built a Basic credential for the auth server: ...
[PASS] vulnerable: HTTP interface has the same bypass: HTTP status=200
[PASS] vulnerable: attacker's own account is denied the protected row: ...
[PASS] vulnerable: escalated session reads the protected row: canary read as prefix_user:segment
[PASS] fixed: colon user login is refused: Code: 516 ... AUTHENTICATION_FAILED
[PASS] fixed: no Basic credential is built or sent for a colon user name: ...
[PASS] fixed: HTTP interface refuses the login: HTTP status=403
[PASS] fixed: escalated session cannot read the protected row: no session is created
[PASS] vulnerable: legit HTTP Basic login of prefix_user still works: currentUser()='prefix_user'
[PASS] vulnerable: colon user's own password method still works: auth_requests_delta=1
[PASS] vulnerable: wrong password still rejected: AUTHENTICATION_FAILED
[PASS] fixed: legit HTTP Basic login of prefix_user still works: currentUser()='prefix_user'
[PASS] fixed: colon user's own password method still works: auth_requests_delta=0
[PASS] fixed: wrong password still rejected: AUTHENTICATION_FAILED
[PASS] normalized observations match the pinned evidence digest: 8f74a09d... vs pinned 8f74a09d...
[PASS] result is fresh (not a reused earlier run): ...

evidence_digest: 8f74a09d70e58b2de1c2dc0dd8f6f5443a7313a7ff5e7b1ae9970f76b4eeb13a
[+] PASS vulnz-2464
```

## The scenario

`poc.py` starts the release's `clickhouse-server` on loopback against a local
mock external authenticator (`/basic_auth`) that implements RFC 7617 exactly as
an nginx/Apache/LDAP gateway would: decode the `Authorization` header and split
at the first colon. It then creates the state used by the upstream regression
test:

```sql
CREATE DATABASE protected;
CREATE TABLE protected.secrets (id UInt8, v String) ENGINE = Memory;
INSERT INTO protected.secrets VALUES (1, 'vulnz-canary-7f3a');

CREATE USER prefix_user            IDENTIFIED WITH HTTP SERVER 'basic_server' SCHEME 'BASIC';
CREATE USER `prefix_user:segment`  IDENTIFIED WITH HTTP SERVER 'basic_server' SCHEME 'BASIC',
                                   sha256_password BY 'local_password';
GRANT SELECT ON protected.secrets TO `prefix_user:segment`;
```

The authenticator accepts exactly (`prefix_user`, `segment:secret`) — that is,
`prefix_user`'s own password. The attacker knows those credentials and wants the
`prefix_user:segment` account, whose password (`local_password`) it does not know.

| Step | v26.9.55.4 | v26.9.56.21 |
|---|---|---|
| `prefix_user` / `segment:secret` → `SELECT currentUser()` | `prefix_user` | `prefix_user` |
| `prefix_user` reads `protected.secrets` | `ACCESS_DENIED` (497) | `ACCESS_DENIED` (497) |
| **`prefix_user:segment` / `secret`** → `currentUser()` | **`prefix_user:segment`** | **`AUTHENTICATION_FAILED` (516)** |
| … via the HTTP interface (`X-ClickHouse-User`) | **200, `prefix_user:segment`** | **403, HTTP 403 + 516** |
| **`prefix_user:segment` reads `protected.secrets`** | **`vulnz-canary-7f3a`** | **no session** |
| external-auth requests made for that login | 1 (`base64("prefix_user:segment:secret")`) | **0** |
| `prefix_user:segment` / `local_password` (own method) | `prefix_user:segment` | `prefix_user:segment` |
| `prefix_user:segment` / wrong password | 516 | 516 |

Why `secret` works on the vulnerable build: ClickHouse sends
`base64("prefix_user" + ":" + "segment:secret" ...)`. Precisely, for the colon
user and password `secret` it sends `base64("prefix_user:segment:secret")`.
The authenticator splits at the first colon → user `prefix_user`,
password `segment:secret` → **accepted**. ClickHouse then keeps the user it
resolved by name (`prefix_user:segment`) and its grants. On the fixed build the
guard returns `false` before any request is built, so the counter never moves.

## Files

| File | Purpose |
|---|---|
| `poc.py` | driver: mock RFC 7617 authenticator + server lifecycle + the scenario above |
| `run.sh` | container entrypoint: vulnerable run, then fixed run |
| `Dockerfile` | pins both release tarballs by sha512 and extracts `clickhouse` |
| `verify.sh` | builds, runs, asserts, writes `result.json`, exits nonzero on FAIL |
| `fix-http-basic-colon-user.patch` | upstream fix commit incl. its integration test |
| `analysis.md` | root cause, reachability, impact, limitations |
| `expected/` | captured PASS log, driver records, pinned evidence digest |
| `result.json` | machine observations emitted by `verify.sh` |

## Determinism

`verify.sh` does not trust prose: it deletes any stale `result.json` first,
re-derives a normalized observation record from both runs, asserts each field,
and cross-checks its sha256 against both `expected/evidence_digest.txt` and
`poc.json.verification.evidence_digest`. It also fails closed on a build
failure, a missing driver log, or a result that predates the run. Timestamps
only appear in `result.json.checked_at`.
Ports, user names, grants and the canary are fixed constants.

## Safety

Loopback-only, `--network=none`, no privileges, no host mounts, no secrets.
The credentials in the scenario are throwaway test values.
