# Redis ACL post-revocation privilege escalation (8.8.5 → 8.8.6)

A client whose ACL user is deleted is only *asynchronously* closed.  Until it
is freed it keeps running: the rest of an in-flight `MULTI`/`EXEC` transaction,
or a blocking command that is woken up.  In 8.8.5 those commands are checked
against `DefaultUser` (`on nopass ~* +@all` on a stock server), so a revoked,
otherwise permissionless user executes arbitrary commands with `default`
permissions.  8.8.6 switches such clients to a permissionless, unlinked
`(unpriv)` placeholder user instead.

This package demonstrates the delta with both trigger shapes described in the
Redis 8.8.6 release notes:

1. **MULTI/EXEC self-revoke** – a user allowed only
   `+multi +exec +acl +eval`, with no key patterns and no `+set`, queues
   `ACL DELUSER <self>` followed by an `EVAL` that calls `SET secret pwned`.
   * 8.8.5: the queued `EVAL` runs as `default`, `secret=pwned`, no ACL denial.
   * 8.8.6: the queued `EVAL` is denied as `(unpriv)`, `secret` stays nil, the
     denial is in `ACL LOG`.
2. **Blocked revalidation** – an admin deletes a user blocked in `BLPOP` and
   pushes an element in the same transaction.
   * 8.8.5: the revoked client consumes the element (`LRANGE` empty).
   * 8.8.6: the element stays in the list.

## Layout

```text
Dockerfile              # builds redis-server 8.8.5 and 8.8.6 from pinned tags
docker-compose.yml      # redis-vuln, redis-fixed, harness; internal network
poc.py                  # RESP harness (only runtime dependency: python3)
verify.sh               # brings the pair up, runs the harness, writes result.json
fix-acl-unpriv-user.patch  # upstream 8.8.5..8.8.6 fix (source + regression tests)
expected/               # captured run logs
result.json             # machine observations and checks
```

## Run

```sh
./verify.sh --json
```

`verify.sh` always tears the lab down first, builds the pinned source pair,
starts both targets on an `internal` network (no published ports, no egress),
runs the harness, stores the full log under `expected/`, writes `result.json`
and exits non-zero if any check fails.

Manual run:

```sh
docker compose build
docker compose up -d redis-vuln redis-fixed
docker compose run --rm --no-deps -T harness
docker compose down -v
```

## Expected output

```text
vuln_server_version=8.8.5
vuln_multi_probe_set=DENIED
vuln_multi_secret=pwned
vuln_multi_acl_log_count=0
vuln_blocked_list=[]
fixed_server_version=8.8.6
fixed_multi_probe_set=DENIED
fixed_multi_secret=nil
fixed_multi_acl_log_username=(unpriv)
fixed_multi_acl_log_object=eval
fixed_multi_acl_log_context=multi
fixed_multi_acl_log_reason=command
fixed_blocked_list=["a"]
[+] PASS: revoked Redis client runs queued MULTI work as default only on 8.8.5
```

## Safety

The lab is target-only: an internal Docker network without a gateway, no host
ports, no host mounts, no privileged containers, read-only root filesystems,
tmpfs data directories, dropped capabilities and `no-new-privileges`.  The only
credentials are throwaway ACL users created by the harness during the run.

## Provenance

* vulnerable: `redis/redis` tag `8.8.5`, commit
  `c3322e799c581a17d4a66420462f22e4aa27dd89`
* fixed: `redis/redis` tag `8.8.6`, commit
  `2c30c4009b0ff2aa7f848e420508f80769d37881`
* fix: "Don't run queued commands as the default user after the current user is
  deleted" (cherry-picked to 8.12/8.10/8.8, tags 8.12.2/8.10.5/8.8.6)
