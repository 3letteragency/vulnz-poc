# Root cause

Toolbox computes the set of auth services verified for a request, then asks the
tool whether it is authorized. In v1.14.0 the server calls the tool's own
`Authorized()` method:

```go
// internal/server/api.go (v1.14.0, toolInvokeHandler)
// Check if any of the specified auth services is verified
isAuthorized := tool.Authorized(verifiedAuthServices)
if !isAuthorized {
    err = fmt.Errorf("tool invocation not authorized. Please make sure you specify correct auth headers")
    ...
    _ = render.Render(w, r, newErrResponse(err, http.StatusUnauthorized))
    return
}
```

The default implementation is correct:

```go
// internal/tools/tools.go (v1.14.0)
func (b BaseTool[T]) Authorized(verifiedAuthServices []string) bool {
    return IsAuthorized(b.Cfg.GetAuthRequired(), verifiedAuthServices)
}

func IsAuthorized(authRequiredSources []string, verifiedAuthServices []string) bool {
    if len(authRequiredSources) == 0 {
        return true
    }
    for _, a := range authRequiredSources {
        if slices.Contains(verifiedAuthServices, a) {
            return true
        }
    }
    return false
}
```

But 25 tool implementations (alloydb*, cloudsql*, Cloud Monitoring, and the
utility `wait` tool) override it with a constant:

```go
// internal/tools/utility/wait/wait.go (v1.14.0)
func (t Tool) Authorized(verifiedAuthServices []string) bool {
    return true
}
```

Because the override ignores `t.Cfg.AuthRequired`, a configured
`authRequired: [privileged-auth]` is accepted at startup and emitted in the tool
manifest (`GET /api/tool/<name>` and the MCP `tools/list` `_meta`), but the
invocation check always passes. An unauthenticated request executes the tool.

The same `tool.Authorized(...)` call is used by every MCP protocol handler
(`internal/server/mcp/v20241105` … `v20260728/method.go`), so the bypass is not
specific to the REST route used by this PoC.

# Fix

Upstream commit `00ce6356a539242ebb94729038efe960c7173387` (PR #4254,
`fix(tools): remove Authorized() from Tool interface to ensure centralized
authRequired check`) removes `Authorized()` from the `Tool` interface and its
`BaseTool` implementation, and changes every call site to:

```go
isAuthorized := tools.IsAuthorized(tool.GetAuthRequired(), verifiedAuthServices)
```

`IsAuthorized` is the same logic as the old default, so tools without
`authRequired` remain public while a required service must now be verified from
the request headers. The commit also adjusts tests and mocks to model
`authRequired` instead of overriding `Authorized`.

# Reachability

* Server endpoint: `POST /api/tool/<tool>/invoke` (REST, requires
  `--enable-api`) and `POST /mcp` JSON-RPC `tools/call` (default MCP surface).
* Caller needs no credentials, no session, and no knowledge of the auth
  service beyond the tool name. Tool discovery (`GET /api/tool/<tool>`, MCP
  `tools/list`) advertises the tool and its `authRequired` list to everyone.
* Preconditions are only that an operator configured `authRequired` on one of
  the affected tool types, which is exactly the documented way to protect a
  privileged tool.

# Impact

Unauthenticated execution of privileged control-plane operations exposed by the
affected tool types, for example:

* Cloud SQL: `cloud-sql-create-instance`, `cloud-sql-clone-instance`,
  `cloud-sql-restore-backup`, `cloud-sql-create-user`, `cloud-sql-create-backup`
* AlloyDB: `alloydb-create-cluster`, `alloydb-create-instance`,
  `alloydb-create-user`
* Cloud Monitoring tool, and the `wait` utility tool

The result is a missing-authentication/authorization bypass (CWE-306, CWE-862)
against downstream Google Cloud resources reachable through the tool's own
service account. This PoC does not demonstrate RCE; it demonstrates that the
tool body runs with no caller authentication (the `wait` tool returns its
normal success result).

# PoC notes and caveats

* `wait` is used as the privileged tool because it is one of the vulnerable
  overrides and has no source/credential dependency, so the only variable
  between the vulnerable and fixed runs is the authorization decision. The
  control tool without `authRequired` proves the fixed server still serves
  legitimate calls.
* The auth service is a `google` type with a placeholder client ID. It
  initializes offline; with no `<name>_token` header it contributes no verified
  services on either build, which is the unauthenticated case.
* The vulnerable and fixed binaries are built from the same pinned v1.14.0 tree;
  the fixed binary applies only the upstream fix commit. This isolates the
  behavior change to the auth check rather than unrelated v1.15.0 development.
* `tools/call` over MCP reaches the same `tool.Authorized` / `IsAuthorized`
  decision; the REST endpoint is used for a deterministic status/body delta.
