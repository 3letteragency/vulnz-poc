# Analysis — vulnz-5662

Signal: `multibranch:nats-io/nats-server:2026-12-15`
([`/v/5662`](https://vulnz.watch/v/5662)) — branches `2.14`/`2.15`, tags
`v2.14.11` / `v2.15.4` (previous `v2.14.10` / `v2.15.3`).
Diff-analyst verdict: `SECURITY_CONFIRMED`, `auth_bypass`, confidence HIGH.

## Root cause

`processClientOrLeafAuthentication` (`server/auth.go`, v2.14.10 lines 656–…)
authenticates clients and, in a deferred function, decides whether the request
must be handed to an external auth callout. The relevant branch was:

```go
// server/auth.go (v2.14.10, around line 714)
if juc != nil && !acc.hasExternalAuth() {
    if !authorized {
        s.sendAccountAuthErrorEvent(c, c.acc, reason)
    }
    return
}
// ... config-mode checks ...
authorized, reason = s.processClientOrLeafCallout(c, opts, proxyRequired, trustedProxy, ujwt)
```

If the client sent a user JWT (`juc != nil`) whose issuer account **has**
external authorization, a failed local authentication (`authorized == false`)
did not stop the deferred handler. Two consequences:

1. `processClientOrLeafCallout` is entered with `ujwt` = the client-supplied
   sentinel JWT even though the server had already rejected it (nonce signature
   mismatch, revocation, `src` restriction, connect-time window, bad scoped
   permissions — anything that fails after the JWT issuer account was looked up).
2. Inside `processClientOrLeafCallout` (`server/auth_callout.go:63`):

   ```go
   } else {
       acc = c.acc        // not the JWT's account
   }
   ```

   The client was never registered into the JWT's account (registration happens
   only on success), so `c.acc` is the **global account `$G`**. The
   authorization request is therefore published on `$SYS.REQ.USER.AUTH` in
   `$G` (`sendInternalAccountMsgWithReply(acc, AuthCalloutSubject, …)`), and the
   server waits `authorization.timeout` (default 2 s) for a reply subscription
   that also lives in `$G`.

The request JWT contains `connect_opts` with the client's sentinel JWT,
`username`, cleartext `password`/`token`, the server nonce and the client's
signed nonce, plus `client_info` and the server ID/version.

## Fix

Upstream commit `06187b975febc709f640318e219fc4d0ab8dbaba`
(“Fix auth callouts with invalid sentinel”, N. Twigg, 2026-12-07; cherry-picked
to 2.14 and 2.15):

```go
// server/auth.go
if juc != nil && !acc.hasExternalAuth() {
    if !authorized {
        s.sendAccountAuthErrorEvent(c, acc, reason)   // was c.acc
    }
    return
}
// In operator mode, a JWT is a sentinel for the account's auth callout.
// It must pass local validation before any credentials are delegated.
if juc != nil && !authorized {
    s.sendAccountAuthErrorEvent(c, acc, reason)
    return
}
```

```go
// server/auth_callout.go
} else {
    acc = c.acc
    if isOperatorMode && !acc.hasExternalAuth() {
        errStr = fmt.Sprintf("%s not mapped to an external authorization account", c.kindString())
        s.Warnf(errStr)
        return false, errStr
    }
}
```

Upstream regression test: `TestAuthCalloutOperatorModeInvalidSentinelDoesNotCallout`
(`server/auth_callout_test.go`). It presents a sentinel JWT whose subject key is
not the nonce signer, asserts the client fails, that the AUTH-account callout
handler is not invoked, and that no request is observed on the server's internal
global-account subscription.

## Reachability (as built)

```text
client --CONNECT{jwt: sentinel(AUTH), sig: wrong key}--> nats-server
  juc != nil, acc = AUTH (hasExternalAuth)
  nonce verify fails -> authorized = false
  deferred: juc != nil && acc.hasExternalAuth() -> skip early return
            -> processClientOrLeafCallout()
               acc = c.acc = $G
               PUB $SYS.REQ.USER.AUTH ($G) {sentinel JWT, user, cleartext pass, nonce, sig}
               wait auth_timeout (2s)
  -ERR 'Authorization Violation'
```

Nothing subscribes to that subject in `$G` on a stock operator-mode server
(config auth callouts are rejected alongside an operator, `server/jwt.go`), so
the request is dropped and the client is rejected after the timeout. The PoC
therefore demonstrates:

* the auth callout is invoked for a client that failed local authentication
  (the explicit invariant the fix restores: “must pass local validation before
  any credentials are delegated”);
* the request — including the client JWT and cleartext credentials — is
  published outside the intended account, in the cluster-wide global account;
* the connection is held for `authorization.timeout` per attempt (a cheap
  resource-hold amplifier for unauthenticated clients).

The fix also corrects the account used for the failed-auth advisory in the
*first* early-return branch (`c.acc` → the JWT's account). That hunk is **not**
exercised here: in the callout-failure path the event is already published in
the JWT's account (AUTH), and the harness observes the
`$SYS.ACCOUNT.CLIENT.AUTH.ERR` advisory in AUTH on both builds, so the PoC makes
no event-routing delta claim.

It does **not** demonstrate account takeover: the AUTH-account callout service
never receives the forged request, so no authorization response can be produced.
A deployment in which the client is already bound to an external-authorization
account when delegation happens (code path `acc = c.acc`, e.g. re-authentication
of an existing connection) would be the case where a callout that trusts the
server's validation receives and may approve an unvalidated JWT; this variant is
not exercised by the harness.

## Why this bug and not the other cherry-picks

The 2.14.11/2.15.4 batch has 20 cherry-picks (JetStream filestore, scheduler,
OCSP, raft, memstore, leafnodes, multi-operator). The diff-analyst named
`processClientOrLeafAuthentication` first and the release notes list this item
explicitly (“Invalid sentinel JWTs in operator mode are now rejected before the
auth callout, and authentication error events use the account from the JWT”).
It is the only item in the batch with a pre-authentication, credential-handling
delta that can be exercised without JetStream state or cluster orchestration.

## Determinism

* nats-server sources pinned by tag **and** commit SHA in the Dockerfile
  (`v2.14.10` = `d3b938b8e7…`, `v2.14.11` = `a74c7d07bb…`).
* All nkeys are derived from fixed labels (`sha256("vulnz-5662/<label>")` via
  `nkeys.FromRawSeed`), so operator, accounts, users and sentinel never change.
* `result.json` contains only statuses, counts, bounded categories
  (`timeout`/`fast`) and the parsed callout-account name; timestamps, PIDs,
  ports and the two latency values are not part of `evidence_digest`
  (latency is reduced to a bucket in the digest, the raw values stay in the
  checks for human review).
* Two clean container runs and one `./verify.sh` run produced identical
  normalized observations.

## Impact summary

* Class: improper authentication delegation / exposure of unvalidated client
  credentials (CWE-287-adjacent, CWE-522 for the cleartext credential fields).
* Auth required: none (pre-authentication path).
* RCE: no. Availability: per-attempt `auth_timeout` hold.
* Fixed-version behavior: local rejection in milliseconds, no callout request.
