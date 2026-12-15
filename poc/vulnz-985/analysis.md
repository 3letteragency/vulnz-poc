# Analysis — EMQX enhanced-authentication username binding bypass

## Signal

- vulnz.watch signal **985**, `multibranch:emqx/emqx:2026-12-11`
- Branches `6.2`, `6.1`; fixed tags **6.2.4**, **6.1.6**; previous tags
  **6.2.3**, **6.1.5**
- Diff verdict: `SECURITY_CONFIRMED`, class `auth_bypass`, confidence `HIGH`,
  synthesized by `agent:diff-analyst`.
- This PoC reproduces the SCRAM/Kerberos identity-binding hunk.  The same
  release also carries unrelated fixes (MQTT frame size accounting, HTTP auth
  request path dot-segment rejection, management pagination cursors, buffer
  worker retries); they are listed in the feed and are not part of this PoC.
- Disclosure: no CVE or GHSA matches this change.  Upstream documents it as an
  upgrade note in 6.1.6 (PR #20395,
  `changes/ee/fix-20395.en.md`): "clients using SCRAM or Kerberos must prove an
  identity that matches their nonempty MQTT session username".  The absence of
  an advisory does not make the pre-fix behaviour safe; the change is the
  security boundary this PoC exercises.

## Root cause

MQTT 5 enhanced authentication splits the credential into two different names:

- the **MQTT session username** from the CONNECT packet (or a certificate
  mapping, `peer_cert_as_username`), stored in `clientinfo`/`conninfo`; and
- the **SASL identity** carried inside the `Authentication-Data` exchange:
  the `n=` name in a SCRAM client-first message, or the client principal in
  Kerberos GSSAPI.

In 6.1.5, the enhanced-authentication providers returned the SASL result
without comparing the two:

- `apps/emqx_auth_mnesia/src/emqx_authn_scram_mnesia.erl` and
  `apps/emqx_auth_http/src/emqx_authn_scram_restapi.erl` call
  `emqx_utils_scram:authenticate/7`.  That function parses the SCRAM username,
  calls the `retrieve` callback with it, validates the SCRAM proof, and returns
  `{ok, maps:with(ResultKeys, Cache), ServerFinalMessage}`.  The SCRAM
  username is not part of the returned map.
- `apps/emqx_auth_kerberos/src/emqx_authn_kerberos.erl` ignored the client
  principal returned by `sasl_auth` and returned `{ok, #{}, ServerToken}`.

`apps/emqx/src/emqx_channel.erl` merges the auth result into `clientinfo`
(`merge_auth_result/2`).  Because the 6.1.5 SCRAM/Kerberos result contains no
username, the session keeps the CONNECT username.  The relevant shape is:

```erlang
merge_auth_result(ClientInfo0, AuthResult0) ->
    ...
    maps:merge(
        ClientInfo#{client_attrs => Attrs},
        AuthResult#{is_superuser => IsSuperuser, auth_expire_at => ExpireAt}
    ).
```

There is no `username` key in `AuthResult` for SCRAM/Kerberos, so the
`username` already in `ClientInfo0` (the CONNECT name, or the certificate
mapping) survives.  Authorization and username-based ACLs then use that
claimed name.

The result is an identity confusion: the SCRAM/Kerberos credential proves one
identity, while the broker records and authorizes a different one.

The 6.2 branch has the same delta: `emqx_authn_utils.erl` at `6.2.3` has no
`check_authn_username/3` (and no `authenticate_scram/5`), while `6.2.4`
contains both.  This PoC compiles the 6.1 pair; the manifest lists both fixed
branches.

## Fix (6.1.6 / 6.2.4)

The fix landed as a short series ending in:

- `3b97d72bc41dd363a7c939aad8e8760b0f2db685` — check MQTT CONNECT usernames
  against SCRAM and Kerberos identities
- `a76090f0143db6830be4c7ebfc776518ad3d642d` — move the validation into the
  enhanced authenticators (`check_connect_username/3`)
- `357087048641e9a652806b275cb19f0968cbb9f9` — match against the MQTT session
  username (`check_authn_username/3`), including certificate-mapped usernames

Core implementation in `emqx_authn_utils.erl`:

```erlang
authenticate_scram(#{auth_method := Method, auth_data := Data,
                     auth_cache := Cache} = Credential,
                    Config, RetrieveFun, OnErrFun, ResultKeys) ->
    Retrieve = fun(Username) ->
        case RetrieveFun(Username) of
            {ok, UserInfo} -> {ok, UserInfo#{scram_username => Username}};
            Error -> Error
        end
    end,
    case emqx_utils_scram:authenticate(Method, Data, Cache, Config,
                                       Retrieve, OnErrFun, ResultKeys) of
        {ok, _, _} = Success ->
            check_authn_username(Credential,
                                 maps:get(scram_username, Cache, undefined),
                                 Success);
        Other -> Other
    end.

check_authn_username(#{username := Name}, Name, Success)
  when is_binary(Name), Name =/= <<>> -> Success;
check_authn_username(_Credential, _Name, _Success) ->
    {error, enhanced_auth_username_mismatch}.
```

The SCRAM providers now call `authenticate_scram/5`; Kerberos asks
`sasl_auth:server_new/4` for `return_username => true` and runs the returned
principal through the same check.  The final commit also changes
`emqx_channel:do_authenticate/2`: it authenticates with the username already
selected for the session (`clientinfo`, including a certificate-mapped name) and
drops the temporary `connect_username` field that the intermediate commits
threaded through `emqx_access_control`.  Re-authentication therefore checks the
session username, and the final 6.1.6 channel has no `authn_identity` field
(the channel-side `bind_authn_identity/2` from `3b97d72` was removed by
`a76090f`/`3570870`).  A mismatch becomes `enhanced_auth_username_mismatch`,
which the channel maps to `?RC_NOT_AUTHORIZED`.

## Trigger

Preconditions:

1. An MQTT 5 listener.
2. An enhanced-authentication provider: SCRAM-SHA-256/512 against the built-in
   database (`scram:built_in_database`), a SCRAM HTTP backend
   (`scram:http`), or Kerberos GSSAPI.
3. A valid credential for **some** SCRAM user / Kerberos principal that the
   attacker controls.

Wire sequence for the SCRAM case:

1. CONNECT with `username = "admin"`, `Authentication-Method = "SCRAM-SHA-256"`,
   `Authentication-Data = client-first("scram-user")`.
2. Broker returns AUTH continue with `server-first`.
3. AUTH with `client-final` computed from the `scram-user` password.
4. Broker level: 6.1.5 returns CONNACK success and the session
   `clientinfo.username` stays `admin`; 6.1.6 returns CONNACK `not_authorized`
   (the provider returns `enhanced_auth_username_mismatch`, which the channel
   maps to that reason code).  This PoC observes the provider-level decision:
   `authenticated` vs `error:enhanced_auth_username_mismatch`.

The harness performs exactly this exchange with the real
`sasl_auth_scram` implementation.  It models the built-in-database provider
(retrieve callback returns the stored SCRAM keys) and exercises:

- the **6.1.5 helper path**: `emqx_utils_scram:authenticate/7`, called directly
  the same way the 6.1.5 SCRAM providers call it;
- the **6.1.6 helper path**: `emqx_authn_utils:authenticate_scram/5`, the
  function the 6.1.6 providers call.

Both compile the verbatim upstream `emqx_authn_utils.erl` for the respective
tag.  The harness does not compile or invoke
`emqx_authn_scram_mnesia:authenticate/2`, does not start a broker, and does not
exercise Kerberos.  The only non-upstream code is a compile-time header stub and
the harness driver.

## Observed result

`./verify.sh` (also in `expected/` and `result.json`):

```text
case=mismatch variant=vulnerable connect_username=admin scram_username=scram-user result=authenticated:is_superuser=false
case=match variant=vulnerable connect_username=scram-user scram_username=scram-user result=authenticated:is_superuser=false
case=empty_connect_username variant=vulnerable connect_username=empty scram_username=scram-user result=authenticated:is_superuser=false
case=wrong_password variant=vulnerable connect_username=scram-user scram_username=scram-user result=error:not_authorized

case=mismatch variant=fixed connect_username=admin scram_username=scram-user result=error:enhanced_auth_username_mismatch
case=match variant=fixed connect_username=scram-user scram_username=scram-user result=authenticated:is_superuser=false
case=empty_connect_username variant=fixed connect_username=empty scram_username=scram-user result=error:enhanced_auth_username_mismatch
case=wrong_password variant=fixed connect_username=scram-user scram_username=scram-user result=error:not_authorized
```

The `match` and `wrong_password` controls show the fix does not break normal
SCRAM authentication or password verification.

## Reachability and impact

- **Who can trigger:** any client able to reach an MQTT listener with an
  enhanced-authentication provider configured, holding one valid SCRAM or
  Kerberos credential.
- **Impact:** authentication bypass / username impersonation.  The attacker
  chooses the MQTT username that the broker records and uses for authorization.
  Topic ACLs, `acl.conf`/authorization rules, and management/event attribution
  follow the claimed name.  With `peer_cert_as_username`, a certificate-mapped
  identity can likewise be spoofed (the final commit explicitly covers this).
- **Not proven:** RCE, privilege escalation through the `is_superuser` flag
  (that flag still comes from the attacker's own SCRAM user record), or
  bypass of listeners without enhanced auth.
- **Configuration caveat:** the bug is not reachable with only password-file,
  HTTP password, or JWT authentication.  An enhanced-auth provider must be
  enabled, which is the case for deployments using EMQX's SCRAM database/HTTP
  or Kerberos integration.
- **Severity:** high where enhanced auth is used, because the session identity
  is the pivot for all subsequent authorization.

## Why this is a faithful reproduction

- `fetch/6.1.5/emqx_authn_utils.erl` and
  `fetch/6.1.6/emqx_authn_utils.erl` are byte-for-byte upstream files (SHA-256
  in `fetch/SHA256SUMS`).
- The pinned `fetch/6.1.5/emqx_authn_scram_mnesia.erl` and
  `fetch/6.1.6/emqx_authn_scram_mnesia.erl` document the provider call sites;
  they are not compiled or invoked by the harness.
- `emqx_utils_scram.erl` is identical between 6.1.5 and 6.1.6; one copy is used
  for both builds, matching upstream.
- `sasl_auth_scram.erl` is the Apache-2.0 `sasl_auth` 2.3.3 module EMQX pins in
  `mix.exs` (`{:sasl_auth, "2.3.3", override: true}`).
- The harness builds the SCRAM client-first/final messages with the same
  library the server uses, with a real password proof; the only simplification
  is that the retrieve callback returns local keys instead of querying
  Mnesia/HTTP.  That callback is not where the vulnerability lives; the missing
  comparison is after `emqx_utils_scram:authenticate/7` returns success.
- Upstream's own regression test for this fix
  (`apps/emqx_auth_http/test/emqx_authn_scram_restapi_SUITE.erl::
  t_authenticate_username_mismatch`) drives the same mismatch through a live
  broker: `username => <<"different-connect-name">>` with SCRAM callbacks for
  `scram-user`, expecting `{error, {not_authorized, _}}` and an
  `enhanced_auth_username_mismatch` hook event.

## Limitations

- Provider-level rather than full-broker.  The 6.1.5 side calls
  `emqx_utils_scram:authenticate/7` directly (the path its SCRAM providers use)
  and the 6.1.6 side calls `emqx_authn_utils:authenticate_scram/5`; neither side
  compiles or runs `emqx_authn_scram_mnesia:authenticate/2`, and no live broker
  is started.  The channel-side merge that keeps the session username is cited
  from source but is not executed here.
- The Kerberos branch is analysed but not exercised: a live KDC and keytab are
  out of scope for a deterministic offline container.
- SCRAM salts/nonces are random at run time; the harness only prints normalized
  outcomes, and `result.json.evidence_digest` is computed over those normalized
  observations, so verification is deterministic.
- The PoC does not attempt to show topic-level ACL abuse; it stops at the
  authentication decision that makes such abuse possible.

## References

- Upstream compare: <https://github.com/emqx/emqx/compare/6.1.5...6.1.6>
- Fix commit: <https://github.com/emqx/emqx/commit/357087048641e9a652806b275cb19f0968cbb9f9>
- Preceding commits: `3b97d72bc41d`, `a76090f0143d`
- Upstream PR: <https://github.com/emqx/emqx/pull/20395>
- Release upgrade note: <https://github.com/emqx/emqx/releases/tag/6.1.6>
- Feed entry: <https://vulnz.watch/v/985>
- `sasl_auth` SCRAM implementation: <https://github.com/kafka4beam/sasl_auth>
