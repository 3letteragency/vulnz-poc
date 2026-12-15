# vulnz-5662 — NATS server operator-mode auth callout with an invalid sentinel JWT

Official vulnz.watch PoC for [`/v/5662`](https://vulnz.watch/v/5662)
(`multibranch:nats-io/nats-server:2026-12-15`, stealth, no CVE).

## What it shows

In operator (decentralized JWT) mode, an account can delegate authentication to
an external **auth callout** service. A client selects that flow with a
*sentinel* user JWT issued by the callout account; the server must validate the
JWT and the client's nonce signature before handing anything to the callout.

nats-server **v2.14.10** does not: when a sentinel JWT is structurally valid but
the client cannot sign the server nonce (signature verification fails), the
deferred authentication handler still runs the callout branch. Because the
client was never registered into an account, `c.acc` is the global account, so
the server publishes a full `$SYS.REQ.USER.AUTH` authorization request **in
`$G`** — containing the client-supplied sentinel JWT, username, cleartext
password, nonce and signature — and then parks the connection for
`authorization.timeout` (2 s) waiting for an answer that the AUTH-account
callout service can never see.

nats-server **v2.14.11** rejects the invalid sentinel before any delegation:

```go
// server/auth.go (fixed)
if juc != nil && !authorized {
    s.sendAccountAuthErrorEvent(c, acc, reason)
    return
}
```

with a second guard in `server/auth_callout.go` that refuses to call out when
the client's current account has no external authorization.

### Measured delta (same topology, same inputs)

| Observation | v2.14.10 (vulnerable) | v2.14.11 (fixed) |
|---|---|---|
| Forged sentinel: client result | `Authorization Violation` after **~2000 ms** | `Authorization Violation` after **~2 ms** |
| `$SYS.REQ.USER.AUTH` publishes | **2** (valid control + forged) | **1** (valid control only) |
| Forged request published (JWT + password) | **yes**, in account **`$G`** | no |
| Callout service (AUTH account) requests | 1 (valid control only) | 1 (valid control only) |
| Valid sentinel → callout → APP placement | works | works |
| Valid APP user JWT | works | works |
| No-JWT client | rejected, no callout | rejected, no callout |

The controls matter: the callout service is functional in both runs (a
correctly signed sentinel is delegated and the client is placed into the APP
account), so the fixed binary is not simply "callout broken".

## Layout

```text
Dockerfile                two upstream builds + harness, scratch runtime
verify.sh                 builds, runs isolated, writes result.json
harness/main.go           operator/accounts/JWT generator, callout service, probes
fix-auth-callout.patch    upstream fix (commit 06187b9), applies to v2.14.10
expected/                 vulnerable-server.txt, fixed-server.txt, verify-2026-12-15.txt
result.json               emitted by verify.sh
poc.json                  manifest (schema 1.1)
```

## Run

```sh
./verify.sh          # prints the container log, writes result.json, exit 0 on PASS
```

`verify.sh` builds `vulnz-5662-poc:local` from the pinned tags (commit SHAs are
asserted at build time) and runs it with `--network=none`, `--cap-drop=ALL`,
`--security-opt=no-new-privileges`, no host mounts, no published ports. Both
servers and all clients live inside one container and use loopback only.

## Topology

* operator JWT + system account, `resolver: MEM` preload
* `AUTH` account: external authorization enabled (`auth_users`), allowed to
  place users into `APP`
* `APP` account: target account, also used for the control monitor
* callout service: a `nats.go` client in `AUTH` that subscribes to
  `$SYS.REQ.USER.AUTH` and answers with an APP-bound user JWT signed by the APP
  account for the server-generated user key
* all keys are derived from fixed SHA-256 labels, so the operator, accounts,
  users and sentinel are identical on every run

## Probes

1. `control_app_user` — valid user JWT in APP: connect + pub/sub echo.
2. `control_valid_sentinel` — sentinel JWT with a correct nonce signature:
   delegated to the callout, placed into APP, echo observed by the APP monitor.
3. `forged_sentinel` — same sentinel JWT, nonce signed by a different key:
   local validation fails (`Signature not verified` in both logs).
4. `control_no_jwt` — no JWT at all: rejected without any callout.

## Caveats

* **No account takeover is demonstrated.** In this topology the forged request
  is published in `$G` and the AUTH-account callout never receives it, so
  v2.14.10 still rejects the client. What the PoC proves is the improper
  delegation itself: an unvalidated client's JWT and cleartext credentials are
  published as an authorization request outside the intended account, and the
  connection is held for the callout timeout.
* The delegation would reach the callout service whenever the client is already
  bound to an external-authorization account at delegation time (the code path
  `acc = c.acc` in `processClientOrLeafCallout` supports it, e.g. a
  re-authentication of an existing connection). The harness does not exercise
  that variant; it is not needed for the vulnerable/fixed delta.
* v2.15.3/v2.15.4 contain the same code and the same fix; only the 2.14 pair is
  exercised here.
* The package does not claim an event-routing delta: in this path the failed-auth
  advisory (`$SYS.ACCOUNT.CLIENT.AUTH.ERR`) is published in AUTH on both builds.
  The `c.acc` → JWT-account hunk in the fix applies to a different early return.

## Safety

Throwaway keys and credentials only; no external network at run time; no host
mounts; the servers bind `127.0.0.1` inside the container and are stopped by the
harness before it exits.
