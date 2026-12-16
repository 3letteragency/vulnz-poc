# Analysis — CVE-2026-145678 (PgBouncer NULL `auth_query` password stored as `"md5"`)

## Summary

When PgBouncer's `auth_query` returns a row whose password column is SQL NULL,
`handle_auth_query_response()` copies the three-byte literal string `md5` into
the user's credential buffer. The intent was "an MD5 password with an impossible
value, so that nothing will ever match" (comment in the vulnerable code). That
assumption is wrong: `get_password_type()` only recognises a *35-byte* string
with an `md5` prefix as an MD5 secret, so the 3-byte `md5` is classified as a
**plaintext** password. The `plain`, `md5` and `scram-sha-256` client
verification paths then derive their comparison from that plaintext, and a
client that sends the password `md5` authenticates.

Vulnerable code, `src/client.c` at tag `pgbouncer_1_26_1`
(commit `f03e9bf263d7ccd5d1d152a61811bf3258dd6b87`):

```c
if (length == (uint32_t)-1) {
        /*
         * NULL - set an md5 password with an impossible value,
         * so that nothing will ever match
         */
        password = "md5";
        length = 3;
}
...
client->login_user_credentials = add_dynamic_credentials(client->db, credentials.name, credentials.passwd);
```

The classification, `src/scram.c` (unchanged by the fix):

```c
if (strncmp(shadow_pass, "md5", 3) == 0 &&
    strlen(shadow_pass) == MD5_PASSWD_LEN &&                       /* 35 */
    strspn(shadow_pass + 3, MD5_PASSWD_CHARSET) == MD5_PASSWD_LEN - 3)
        return PASSWORD_TYPE_MD5;
...
return PASSWORD_TYPE_PLAINTEXT;                                    /* "md5" lands here */
```

The md5 comparison path, `check_client_passwd()`:

```c
case AUTH_TYPE_MD5:
        ...
        if (get_password_type(user->passwd) == PASSWORD_TYPE_PLAINTEXT) {
                if (!pg_md5_encrypt(user->passwd, user->name, strlen(user->name), md5))
                        return false;
                stored_passwd = md5;              /* md5(md5("md5"+user)) */
        } else {
                stored_passwd = user->passwd;
        }
        if (!pg_md5_encrypt(stored_passwd + 3, client->tmp_login_salt, 4, md5))
                return false;
        return strcmp(md5, passwd) == 0;          /* client offered "md5" -> match */
```

For `auth_type = plain`, `AUTH_TYPE_PLAIN` compares
`strcmp(user->passwd, passwd)` directly for `PASSWORD_TYPE_PLAINTEXT`, i.e.
`"md5" == "md5"`.

## When `auth_query` returns NULL

The default query in 1.26.1 (`src/main.c`) is the CVE-2025-2291-hardened one:

```sql
SELECT rolname, CASE WHEN rolvaliduntil < now() THEN NULL ELSE rolpassword END
  FROM pg_authid WHERE rolname=$1 AND rolcanlogin
```

Two common, unprivileged states produce NULL:

1. a role created **without a password** (`rolpassword IS NULL`);
2. a role whose password **expired** (`rolvaliduntil < now()`) — the exact case
   CVE-2025-2291 was fixed for.

The sentinel was introduced by `35a8a576` ("auth_user support", 2012) and is
present in every release from 1.6.0 through 1.26.1, so this is not a regression
of a single tag but a long-standing design error in the NULL handling.

## The fix

Upstream fix in 1.26.2, commit `d297aaa800d6a91d5017b9ecd9c0178ec4b89f21`
(`stable-1.26`; master equivalent `bf40512ecb279e5aebdd5dfa080b9157e13d40a4`),
`fix-auth-query-null-password.patch`:

```c
-			password = "md5";
-			length = 3;
+			password = "";
+			length = 0;
```

An empty stored password is rejected by `check_client_passwd()` at its first
check (`if (!*user->passwd) return false;`), so no client password matches for
plain or md5. For SCRAM, 1.26.2's companion commit `8b0b641` ("Reject SCRAM login
with an empty stored password") makes the exchange run the mock path, so a SCRAM
login also fails indistinguishably from a wrong password. Both changes are in
the 1.26.2 tag used here; the `pgb-patched` build (1.26.1 + `d297aaa` only) is
included to attribute the observed delta specifically to the NULL-password
change on the md5 and plain paths.

## Reachability in this PoC

`pgbouncer.ini` (md5 build):

```ini
[databases]
postgres = host=pg port=5432 dbname=postgres auth_user=pswcheck auth_dbname=authdb
authdb  = host=pg port=5432 dbname=authdb auth_user=pswcheck

[pgbouncer]
auth_type = md5
auth_file = /etc/pgbouncer/userlist.txt      ; only "pswcheck"
```

* `nopwuser` and `expireduser` are backend roles with **no** `auth_file` entry,
  so `set_pool()` calls `start_auth_query()` for them.
* The default `auth_query` runs as `pswcheck` on `authdb`; the NULL password
  becomes the sentinel, and the dynamic credential is installed for the client.
* The client answers the md5 challenge with `md5(md5("md5"+user)+salt)`, which
  matches the pooler's derivation from the sentinel, so the login is accepted.
* The pooler then opens a backend connection **as that role** (backend is
  `trust`, the pooler is the authentication boundary) and
  `SELECT current_user, session_user` returns the role name. This proves a real
  session, not just an `AuthenticationOk`.

`pgbouncer-password.ini` repeats the same flow with `auth_type = plain` to show
the second verification path named in the advisory.

## Impact

Authentication bypass as any role that has no password or whose password has
expired, for deployments that authenticate clients through `auth_user` /
`auth_query`. The attacker only needs the role name and the password `md5` —
no credentials, no prior session. Practical severity depends on the privileges
of such roles: this PoC uses unprivileged `LOGIN` roles, but an expired
application or maintenance superuser account would be just as reachable. The
bypass also defeats the CVE-2025-2291 expired-role hardening.

## What the harness asserts

`verify.sh` runs 26 credential probes over five pooler instances and asserts:

* 1.26.1 (md5): `nopwuser` and `expireduser` are admitted with password `md5`
  and get a session as that role; the pooler log shows a backend connection.
* 1.26.1 + `d297aaa` only, and 1.26.2: both are rejected with
  `FATAL: password authentication failed`; the log shows the refusal and no
  backend connection for them.
* 1.26.1 (plain auth): same acceptance; 1.26.2 (plain auth): same rejection.
* Controls: `alice`/`alicepasswd` still authenticates on every build (md5 and
  plain), `alice`/`wrongpasswd` is rejected, `nopwuser`/`notmd5` is rejected,
  and `expireduser`/`expiredpasswd` (the role's own, now-unusable password) is
  rejected everywhere.

`result.json` carries the normalised observations and an `evidence_digest` over
them; three independent runs (in place plus two clean copies in different
directories) produced `sha256:579b159f0ce405c710f043ab9dcc28eaa24a6ec2e63e7209b6b06da44d957c3b`.

## Caveats

* The pooler must be configured with `auth_user` (global or per database) and
  the target role must not be present in `auth_file`; a pure `auth_file`
  deployment is not affected by this particular code path.
* Roles with a usable password are not bypassed: the sentinel only replaces a
  NULL result, and the real password of an expired role no longer matches
  (that was already true before the fix).
* SCRAM is described but not exercised by this harness: the client probe would
  need a full SCRAM implementation, and the fixed SCRAM behaviour additionally
  depends on `8b0b641`. The md5 and plain paths alone demonstrate the bug and
  the fix.
* No sanitizer or crash is involved. The observable is the authentication
  result and the backend session identity.
