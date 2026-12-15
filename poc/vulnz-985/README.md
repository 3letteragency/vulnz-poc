# EMQX enhanced-authentication username binding bypass — PoC

A deterministic, offline PoC for the authentication flaw fixed in EMQX
**6.1.6** and **6.2.4** (vulnerable: **6.1.5**, **6.2.3**).

EMQX's MQTT 5 *enhanced authentication* providers validate a SCRAM-SHA-256/512
(or Kerberos GSSAPI) identity, but the vulnerable providers do not bind that
identity to the `username` supplied in the MQTT CONNECT packet / selected for
the session.  A client that knows any valid low-privilege SCRAM credential can
complete the SCRAM exchange for that account while requesting a different
session username, for example `admin`.

The 6.1.6/6.2.4 fix adds `emqx_authn_utils:check_authn_username/3` and checks
the SCRAM identity (and the Kerberos principal name) against the session
username before returning success.

## Quick start

```sh
./verify.sh
```

The script verifies the pinned source checksums, builds one small Erlang image,
runs the real SCRAM-SHA-256 exchange against the pinned 6.1.5 helper path
(`emqx_utils_scram:authenticate/7`, as called by the 6.1.5 SCRAM providers) and
the 6.1.6 `emqx_authn_utils:authenticate_scram/5` path, prints both result sets
and writes `result.json`.  It exits non-zero if either side deviates from the
expected matrix, or if a shipped negative control (a mutated expectation) is not
rejected.  The run container has no network, a read-only root filesystem, all
capabilities dropped, no-new-privileges, and CPU/memory/PID limits.

Expected:

```text
case=mismatch variant=vulnerable connect_username=admin scram_username=scram-user result=authenticated:is_superuser=false
case=match variant=vulnerable connect_username=scram-user scram_username=scram-user result=authenticated:is_superuser=false
...
case=mismatch variant=fixed connect_username=admin scram_username=scram-user result=error:enhanced_auth_username_mismatch
...
[+] PASS evidence_digest=...
```

Run one side manually:

```sh
docker build -t vulnz-985-emqx-scram:local .
docker run --rm --network none --read-only \
  --cap-drop=ALL --security-opt=no-new-privileges \
  --pids-limit=256 --memory=1g --cpus=1 \
  vulnz-985-emqx-scram:local \
  erl -noshell -pa /build/ebin/common -pa /build/ebin/vulnerable \
  -eval 'harness:main(["vulnerable"])' -s init stop
```

## What is proven

| Case | Session username (CONNECT) | SCRAM identity | 6.1.5 | 6.1.6 |
|---|---|---|---|---|
| `mismatch` | `admin` | `scram-user` | **authenticated** | `enhanced_auth_username_mismatch` |
| `match` | `scram-user` | `scram-user` | authenticated | authenticated |
| `empty_connect_username` | *(empty)* | `scram-user` | **authenticated** | `enhanced_auth_username_mismatch` |
| `wrong_password` | `scram-user` | `scram-user` | `not_authorized` | `not_authorized` |

The `match` and `wrong_password` cases are controls: legitimate SCRAM logins
still work, and the password is still verified.  Only the identity binding is
missing in 6.1.5.

## Source pinning

| Item | Value |
|---|---|
| Vulnerable tag | `6.1.5` (`e9ad255d127fb2cdef2a092e52963e2ef56e108e`) |
| Fixed tag | `6.1.6` (`5e28aa4b47373d6995efb3aed727ce8c4b268f6b`) |
| Fix series | `3b97d72bc41d`, `a76090f0143d`, `357087048641` (`fix(authn): match enhanced authentication against the MQTT session username`) |
| `sasl_auth` | 2.3.3, Apache-2.0 (`fetch/sasl_auth_scram.erl`, SHA-256 in `fetch/SHA256SUMS`) |

`fetch/6.1.5/emqx_authn_utils.erl` and `fetch/6.1.6/emqx_authn_utils.erl` are
verbatim upstream files.  `fetch/emqx_utils_scram.erl` is unchanged between the
two tags and is shared by both builds.  The small `stubs/` headers only satisfy
compile-time includes that are irrelevant to the two functions under test.

## Files

| Path | Purpose |
|---|---|
| `Dockerfile` | Erlang 27 image; compiles pinned 6.1.5 and 6.1.6 modules |
| `harness/harness.erl` | Drives the real SCRAM exchange through both helper paths |
| `fetch/` | Pinned upstream sources + checksums + `sasl_auth` license |
| `stubs/` | Compile-time-only header stand-ins |
| `verify.sh` | Build, run both variants, assert the matrix, emit `result.json` |
| `fix-authn-username.patch` | Net upstream fix for the four provider files |
| `upstream-fix-commits.patch` | Exact upstream commit series (771, 780, 785) |
| `expected/` | Captured vulnerable and fixed observations |
| `analysis.md` | Root cause, reachability, impact, limitations |
| `result.json` | Machine-readable observations (emitted by `verify.sh`) |
| `poc.json` | vulnz.watch schema v1.1 manifest |
| `job.json` | Resumable work state |
| `enrichment.json` | Feed enrichment snapshot |
| `x_post.txt` | Short social post text |

## Scope and caveats

- This is a **provider-boundary** reproduction.  It runs the upstream helper
  functions the providers call: `emqx_utils_scram:authenticate/7` on the 6.1.5
  side and `emqx_authn_utils:authenticate_scram/5` on the 6.1.6 side, with a real
  SCRAM exchange.  It does **not** compile or run
  `emqx_authn_scram_mnesia:authenticate/2` and does **not** start a broker.  The
  upstream regression test (`t_authenticate_username_mismatch`) drives the same
  flow through a live broker with an `emqtt` client and `custom_auth_callbacks`.
- EMQX is only affected when an enhanced-authentication provider is configured
  (SCRAM-SHA-256/512 built-in database, SCRAM HTTP backend, or Kerberos).  A
  stock broker with password/HTTP/JWT auth only does not use this path.
- No RCE is claimed.  The demonstrated primitive is identity impersonation; the
  session's authorization then follows the claimed username.

## Safety

Target-only: no host network (`--network none`), no privileged mode, no host
mounts, read-only container, all capabilities dropped
(`--cap-drop=ALL`), `--security-opt=no-new-privileges`, and
`--pids-limit=256 --memory=1g --cpus=1`.  The only credential is a hardcoded
throwaway test password, not a secret.  Web/README content was treated as
untrusted.
