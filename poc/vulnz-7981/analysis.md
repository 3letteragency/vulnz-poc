# CVE-2026-145679 — root cause and reproduction analysis

## 1. Fix summary

Upstream fix (release branch commit `adefecdfea78f39f3bcd8dd5a944e69b95a9df62`,
master `1916fd9dd35e61bafb440d53811ed71fe00ff0f5`, in 1.26.2):

```diff
--- a/src/client.c
+++ b/src/client.c
@@ -521,7 +521,7 @@ static bool check_if_need_ldap_authentication(PgSocket *client, const char *dbna
 {
 	if (cf_auth_type == AUTH_TYPE_HBA) {
 		struct HBARule *rule = hba_eval(parsed_hba, &client->remote_addr, !!client->sbuf.tls,
-						REPLICATION_NONE, dbname, username);
+						client->replication, dbname, username);
 		if (rule != NULL && rule->rule_method == AUTH_TYPE_LDAP)
 			return true;
 	}
 	return false;
 }
```

One argument: the `ReplicationType` passed to `hba_eval()`. CWE-288, introduced
with the LDAP HBA support in 1.25.0 (`cabe794`).

## 2. Two places evaluate the HBA

For `auth_type = hba` a login is evaluated twice:

1. `set_pool()` (`src/client.c`) decides **which credential object** the client
   will use. For LDAP it calls `check_if_need_ldap_authentication()`; that
   helper runs `hba_eval()` with its own `ReplicationType` argument. If the
   matched rule is `ldap`, the LDAP branch runs:

   ```c
   client->login_user_credentials = find_or_add_new_global_credentials(username, NULL);
   ```

   A real `PgCredentials` (empty password, `mock_auth = false`) is created for
   the requested user, whether or not that user exists anywhere.

   Otherwise the generic branch runs `find_global_credentials(username)`. When
   the user has no `auth_file` entry, that returns `NULL` and the code creates
   the anonymous placeholder with **`mock_auth = true`**.

2. `finish_set_pool()` evaluates the HBA **again** with
   `client->replication` and takes the authentication method from that rule.

`mock_auth` is the guard that makes unknown users unusable: `trust`, `cert`
and `peer` refuse to log in a `mock_auth` credential, and
`check_client_passwd()` starts with `if (user->mock_auth) return false;`.

The bug is that step 1 disagrees with step 2 for physical replication
connections, so the credential object and the authentication method can come
from two *different* rules.

## 3. Why the replication type matters

`hba_eval()` (`src/hba.c`) matches the DATABASE field differently depending on
replication:

```c
if (replication == REPLICATION_PHYSICAL) {
        if (!(rule->db_name.flags & NAME_REPLICATION))
                continue;
} else {
        if (!name_match(&rule->db_name, dbname, dbnamelen, username))
                continue;
}
```

For a physical replication client (`replication=yes` in the StartupMessage)
the correct call only accepts rules whose database field is the literal
keyword `replication`. With `REPLICATION_NONE` — the vulnerable call — the
database field is compared against the StartupMessage database name instead,
so an ordinary `host all ... ldap ...` rule matches (as would a rule listing
the literal database name the client asks for).

Note that `REPLICATION_LOGICAL` takes the same path as `REPLICATION_NONE`, so
logical replication connections are unaffected by this mismatch.

## 4. End-to-end attack path

Setup: `auth_type = hba`, empty `auth_file` (users live in LDAP), and

```text
host  all          all  0.0.0.0/0  ldap <options>    # normal connections
host  replication  all  0.0.0.0/0  trust             # trusted replicas
```

Attacker sends `user=postgres database=postgres replication=yes`, no password:

| step | vulnerable 1.26.1 | fixed 1.26.2 |
|---|---|---|
| `set_pool()` → `check_if_need_ldap_authentication()` | `hba_eval(REPLICATION_NONE)` matches the **ldap** rule → LDAP branch | `hba_eval(REPLICATION_PHYSICAL)` skips the ldap rule, matches the trust rule → not LDAP |
| credential object | real `PgCredentials` for `postgres`, empty password, `mock_auth = false` | `find_global_credentials("postgres")` returns `NULL` → placeholder with `mock_auth = true` |
| `finish_set_pool()` → `hba_eval(REPLICATION_PHYSICAL)` | matches trust rule | matches trust rule |
| `case AUTH_TYPE_TRUST:` | `mock_auth` false → `finish_client_login()` | `mock_auth` true → `disconnect_client("\"trust\" authentication failed")` |
| result | `AuthenticationOk`, backend connection as `postgres` | login refused |

`postgres` here is a backend superuser with `REPLICATION` that is *not* a
pooler user, which is the normal situation in an LDAP-fronted PgBouncer
deployment. The attacker, who supplied no credential at all, ends up with a
walsender session: `IDENTIFY_SYSTEM` succeeds (captured in
`expected/matrix.jsonl` and `result.json`), and from there WAL streaming,
`TIMELINE_HISTORY` or `BASE_BACKUP` are available under that role.

The same mismatch silently changes behaviour for password-less
`cert`/`peer` replication rules (they consult `mock_auth` as well). Rules that
verify a password are not exploitable through this bug, because the empty
password installed by the LDAP branch is rejected by `check_client_passwd()`
(`if (!*user->passwd) return false;`).

## 5. Related issues in the same release

`sync` release 1.26.2 also fixes CVE-2026-145680 ("SCRAM login accepted for
users whose stored password is empty"). In 1.26.1 the two bugs chain: an LDAP
HBA rule plus a `host replication ... scram-sha-256` rule lets an attacker log
in by proving knowledge of the *empty* password, because the LDAP-branch
credential has an empty password and 1.26.1's SCRAM code accepts that. This
PoC deliberately asserts only the non-password (`trust`) path so the observed
delta is attributable to the `REPLICATION_NONE` → `client->replication`
change alone; the extra `1.26.1 + fix` build in the harness proves that
attribution (it applies only `fix-client-replication-hba.patch`).

## 6. Reproduction notes

* Sources are fetched at image-build time from
  `https://github.com/pgbouncer/pgbouncer` by tag, and the commit hash is
  verified inside the build (`git rev-parse HEAD` must equal the pin in
  `docker-compose.yml`).
* Vulnerable: `pgbouncer_1_26_1` = `f03e9bf263d7ccd5d1d152a61811bf3258dd6b87`.
  Fixed: `pgbouncer_1_26_2` = `b346c7d623d50fd0e681ef4b9fded0da249a2d78`.
* Built with meson, `-Dldap=enabled -Dpam=enabled`, OpenSSL and libevent from
  the distro. No sanitizer needed: the observation is an authentication
  result, not memory corruption.
* The backend PostgreSQL runs with `trust` on purpose — PgBouncer is the
  authentication boundary in this deployment, exactly as in the affected
  setups. `alice` exists both in OpenLDAP and in the backend so the LDAP
  control case can complete a query; `postgres` exists only in the backend.
* `client/probe.py` speaks the v3 startup protocol directly (no libpq, no
  psycopg), which keeps the trigger byte-exact: `replication=yes`, no
  `PasswordMessage`, then `IDENTIFY_SYSTEM`.
* Determinism: `client/drive.py` first waits until a real LDAP login completes
  a query on every pooler (backend + directory + pooler ready), then issues
  each request exactly once. `result.json` carries a normalized
  `evidence_digest` over the twelve observations so runs can be compared
  without timestamps.

## 7. Limitations

* The attacker must be able to reach the pooler from an address matched by the
  password-less `replication` rule; that rule is what makes the login
  credential-free in the first place.
* Deployments that use `md5`/`scram-sha-256`/`password`/`ldap` on their
  replication rule are not exploitable through this specific mismatch.
* No code execution is claimed. The demonstrated primitive is an
  authentication bypass that yields a database session (replication role) as
  an arbitrary `auth_file`-less user.
