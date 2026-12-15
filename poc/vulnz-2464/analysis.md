# Analysis — ClickHouse HTTP Basic external authentication, colon user names

* Signal: `vulnz.watch` #2464, `multibranch:clickhouse/clickhouse:2026-12-14`
* Bug class: authentication bypass / cross-user identity confusion (CWE-287, CWE-706)
* Fix commit: `b9a723720d960ad172060fb4d3582d6901f5a831`
  (2026-12-13, "Refuse a user name with a colon in HTTP Basic external
  authentication"), cherry-picked to 26.9 and 26.8
* Verified vulnerable: `v26.9.55.4-stable` · verified fixed: `v26.9.56.21-stable`
* Disclosure status: no CVE, no GHSA, no vendor advisory found (2026-12-15)

## 1. Root cause

A user can be authenticated by an external HTTP service with the **BASIC**
scheme:

```sql
CREATE USER u IDENTIFIED WITH HTTP SERVER 'basic_server' SCHEME 'BASIC';
```

`ExternalAuthenticators::checkHTTPBasicCredentials` is the only caller of the
Basic client on the master branch:

```cpp
// src/Access/ExternalAuthenticators.cpp:564 (v26.9.55.4-stable)
bool ExternalAuthenticators::checkHTTPBasicCredentials(
    const String & server, const BasicCredentials & credentials, const ClientInfo & client_info, SettingsChanges & settings) const
{
    auto params = getHTTPAuthenticationParams(server);
    HTTPBasicAuthClient<SettingsAuthResponseParser> client(params);

    auto [is_ok, settings_from_auth_server] =
        client.authenticate(credentials.getUserName(), credentials.getPassword(), client_info.http_headers);
    ...
    return is_ok;
}
```

`HTTPBasicAuthClient::authenticate` (src/Access/HTTPAuthClient.h:102) builds the
request with Poco:

```cpp
Poco::Net::HTTPBasicCredentials basic_credentials{user_name, password};
basic_credentials.authenticate(request);   // base64(user_name + ":" + password), no escaping
```

RFC 7617 gives the user-id no escaping mechanism: a Basic server decodes the
blob and takes **everything before the first colon** as the user-id and the rest
as the password. So for the ClickHouse user `a:b` and password `p`, ClickHouse
sends `base64("a:b:p")` and the server checks the pair (`a`, `b:p`).

The reply carries no identity, and `IAccessStorage::authenticateImpl`
(src/Access/IAccessStorage.cpp:660) resolves the session's user *before* the
method loop:

```cpp
if (auto id = find<User>(credentials.getUserName()))          // looks up "a:b"
{
    if (auto user = tryRead<User>(*id))
    {
        AuthResult auth_result { .user_id = *id, .user_name = credentials.getUserName() };
        ...
        for (const auto & auth_method : user->authentication_methods)
            auto cred_check_result = areCredentialsValid(user->getName(), auth_method, ...);
```

`areCredentialsValid` passes `user->getName()` — i.e. `a:b` — to the external
authenticator. The server validates (`a`, `b:p`) because that is what the
serialized credential means, and ClickHouse then authorises the session as
`a:b`.

**Consequence:** a credential that is valid for `a` (whose password happens to be
`b:p`) authenticates as the unrelated account `a:b`, which keeps its own
grants.

## 2. The fix

```cpp
// src/Access/ExternalAuthenticators.cpp:567 (v26.9.56.21-stable)
/// The server splits Basic credentials at the first colon (RFC 7617), so it would check a user name
/// with a colon as another user.
if (credentials.getUserName().contains(':'))
    return false;
```

Rejection happens **before** any request is built, so the ambiguous credential is
never transmitted. Only the HTTP method fails: the user's other authentication
methods are still tried (the regression test checks that `sha256_password` still
works for the same user), and a password that contains `:` is unaffected because
only the user-id is ambiguous. Rejecting such names at `CREATE USER` was
deliberately left out — it would not protect users that already exist.

## 3. Reachability and preconditions

To turn this into a privilege escalation an attacker needs:

1. a ClickHouse deployment where users authenticate with
   `IDENTIFIED WITH HTTP SERVER '...' SCHEME 'BASIC'` — the external HTTP
   authentication feature (`http_authentication_servers`), which is how
   ClickHouse Cloud-style and enterprise deployments front an LDAP/OIDC/
   htpasswd gateway;
2. a target user whose name contains `:` (legal as a quoted identifier, e.g.
   created by an IdP-driven provisioning flow that prefixes a tenant or realm,
   `tenant:alice`), with the HTTP method and privileges the attacker wants;
3. credentials the external service accepts that serialize to the same blob:
   the account `tenant` with the password `alice:<anything the attacker sends>`.
   Realistically the "prefix" account's password contains a colon — common for
   generated secrets, or for `user:password`-style gateway exports;
4. network access to the ClickHouse native (9000) or HTTP (8432/8123) port.

No authentication is needed to *attempt* the login; the bypass is at the
identity level, not at the transport level. The vulnerable build also exposes the
same path through the HTTP interface (`X-ClickHouse-User` / `X-ClickHouse-Password`),
confirmed in `result.json`.

## 4. Impact

* **Cross-user authentication:** a session is created for a user whose password
  the attacker does not know, and all authorization decisions (`SHOW GRANTS`,
  row policies, quotas, `currentUser()`, audit records) use that identity. The
  PoC reads a table the attacker's own account is denied (`ACCESS_DENIED` 497
  for `prefix_user`, `vulnz-canary-7f3a` for the escalated session).
* **Audit/attribution failure:** the login is recorded as the victim user; the
  external auth server logs the *prefix* account. Two identities, one session.
* **No memory-safety impact** and no RCE: this is an authorization/identity bug,
  not a parser bug. `impact.rce` is `false` in `poc.json` for that reason.

Severity: HIGH when a colon-named, privileged account exists (the vulnz signal
rates it HIGH). Deployments without `:` in user names are not affected.

## 5. What the PoC proves (and how)

Two **real release binaries** are exercised, not re-implementations:

| Build | Binary (sha512-verified GitHub release asset) |
|---|---|
| vulnerable | `clickhouse-common-static-26.9.55.4-amd64.tgz` |
| fixed | `clickhouse-common-static-26.9.56.21-amd64.tgz` |

`poc.py` starts `clickhouse server` with a minimal config that declares
`http_authentication_servers/basic_server` → `http://127.0.0.1:8000/basic_auth`,
plus a local mock of that service. The mock is deliberately faithful to RFC 7617
and to the upstream integration test (`tests/integration/test_external_http_authenticator`):
it decodes the `Authorization` header, splits at the first colon, accepts
(`prefix_user`, `segment:secret`), answers `200` for a match and `401` with
`WWW-Authenticate` otherwise, and counts requests.

Observed (see `expected/`, `result.json`):

* vulnerable: `prefix_user:segment` + `secret` authenticates (`SELECT currentUser()`
  → `prefix_user:segment`, HTTP 200 on the HTTP interface) and reads the canary;
  the mock received `base64("prefix_user:segment:secret")`.
* fixed: the same login returns `Code: 516 AUTHENTICATION_FAILED` (HTTP 403) and
  the mock's request counter does not move for either the colon login or the
  colon user's own-password login — the credential is never built.
* controls on both builds: `prefix_user`/`segment:secret` still logs in; the
  colon user's `sha256_password` method still works; a wrong password still fails.

## 6. Other hunks in the same multi-branch batch (not part of this PoC)

The signal batch contains several independent fixes; this PoC deliberately
reproduces one. The others, for the record:

* `src/Processors/QueryPlan/resolveStorages.cpp` — `checkAccessRights` for
  direct `read` of a serialized query plan / parameterized view (missing
  `SELECT` check).
* `src/Interpreters/InterpreterCreateQuery.cpp` — `NAMED COLLECTION` privilege
  required for `collection_name` of a `Replicated` database.
* `src/Interpreters/Session.cpp` — `EXECUTE AS` user/role handling in reused
  sessions.
* `src/TableFunctions/TableFunctionViewIfPermitted.cpp` — `ELSE` cluster table
  function rejection.
* `src/Dictionaries/readInvalidateQuery.cpp` — constant/sparse column
  conversion.
* `src/Processors/QueryPlan/ReadFromLoopStep.cpp` — header/type conversion for
  re-planned loop tables.

## 7. Limitations

* Only the 26.9 pair is exercised (`v26.9.55.4-stable` → `v26.9.56.21-stable`).
  The upstream commit was cherry-picked to 26.8 as well (`v26.8.64.6-lts` →
  `v26.8.65.19-lts`); that branch was not built here. The 26.10/26.11 release
  tags in the signal are from the same wave but the guard does not appear in
  their feed diff, so no claim is made about them.
* The external authentication server is a mock. It is byte-faithful on the
  RFC 7617 split (the only behaviour that matters) and mirrors the upstream
  integration test, but it is not a specific third-party product. Any BASIC
  authenticator that follows the RFC behaves the same way.
* No memory-safety sanitizer is used because the bug is authorization logic; the
  observable delta is the session identity, the HTTP status and the auth-server
  request count.
* The scenario creates the colon-named account itself. Whether such an account
  exists in a given deployment depends on its provisioning; the PoC demonstrates
  the primitive, not a specific fleet.

## 8. Public-exploit / disclosure check (2026-12-15)

| Source | Result |
|---|---|
| GitHub security advisories (ClickHouse/ClickHouse) | no advisory for this issue (newest listed: 2025) |
| NVD keyword search `ClickHouse HTTP Basic` | 0 results |
| Release notes for `v26.9.56.21-stable` / `v26.9.55.4-stable` | empty bodies; no mention |
| Upstream test added with the fix | describes the exact bypass, commit is public |

So: fixed silently in a stable/lts release pair, no CVE/GHSA, the only public
description is the fix commit itself. `poc.json.cve` is `null`.
