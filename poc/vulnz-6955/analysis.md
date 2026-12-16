# Analysis — CVE-2026-152979 (mcp-atlassian 0.22.0 SSE authentication bypass)

## Signal

- Feed entry: <https://vulnz.watch/v/6955> (`cve:CVE-2026-152979`, CRITICAL).
- CNA: VulnCheck; CWE-288 per the CVE record, CWE-306 per GHSA-5j8j-256g-vvp5.
- Advisory: <https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-5j8j-256g-vvp5>
- Affected range: `>= 0.22.0, < 0.23.1`; fixed release `0.23.1`.
- The feed has no cross-branch diff (single Python package), so the PoC compares
  the two published releases directly.

## Root cause

`src/mcp_atlassian/servers/main.py`, `AtlassianMCP.http_app()` (0.22.0):

```python
final_path = path
if transport == "streamable-http":
    configured_path = path or fastmcp_settings.streamable_http_path
    final_path = self._normalize_http_path(configured_path)
    self._active_streamable_http_path = final_path
user_token_mw = Middleware(UserTokenMiddleware, mcp_server_ref=self)
```

Only the `streamable-http` branch records the active path.  `get_streamable_http_path()`
falls back to `fastmcp_settings.streamable_http_path` (`/mcp`), and
`UserTokenMiddleware._should_process_auth()` compares the raw ASGI path to that
value for `POST` requests only:

```python
def _should_process_auth(self, scope):
    if not self.mcp_server_ref or scope.get("method") != "POST":
        return False
    mcp_path = self.mcp_server_ref.get_streamable_http_path()
    request_path = AtlassianMCP._normalize_http_path(scope.get("path", ""))
    return request_path == mcp_path
```

Under `--transport sse` the real endpoints are `GET /sse` and
`POST /messages/?session_id=<sid>`.  Neither equals `/mcp`, so:

1. `_process_authentication_headers()` never runs.  `Authorization: Basic ...`,
   `Bearer ...`, `Token ...` and `X-Atlassian-*` headers are silently dropped and
   `scope.state.user_atlassian_auth_type` is never set.
2. The transport-boundary 401 reject is guarded by
   `and self._should_process_auth(scope_copy)`, so it never fires for SSE.

SSE mode therefore cannot authenticate legitimate clients at all.  Operators who
need SSE to work enable `ALLOW_GLOBAL_CRED_FALLBACK=true` (documented for
single-user deployments); the fetcher gate in `servers/dependencies.py` then
stops refusing and every anonymous request is served with the operator's
environment credentials.  The vulnerable 0.22.0 dependency gate is:

```python
if in_http_context and not is_env_truthy("ALLOW_GLOBAL_CRED_FALLBACK"):
    raise ValueError("... refusing to serve an unauthenticated request ...")
return spec.fetcher_class(config=global_config_fallback)
```

The same process also becomes an operator-credential-forwarding oracle: the
attacker controls the tool arguments (for example the JQL query string), and the
outbound Jira/Confluence request carries the operator's `Authorization` header.

## Fix (0.23.1, commit cb2ceeba)

`http_app()` now computes an explicit `auth_endpoints` set for the selected
transport and passes it to the middleware:

```python
if transport in ("http", "streamable-http"):
    ...
    auth_endpoints = frozenset({("POST", final_path)})
else:
    sse_path = self._normalize_http_path(path or fastmcp_settings.sse_path)
    message_path = self._normalize_http_path(fastmcp_settings.message_path)
    auth_endpoints = frozenset({("GET", sse_path), ("POST", message_path)})
```

`_should_process_auth()` matches `(method, path)` against that set instead of
the hard-coded `/mcp` check.  As a result:

- `GET /sse` and `POST /messages` are authenticated endpoints in SSE mode;
- a caller's `Authorization` header is parsed and used to build a per-user
  fetcher;
- without credentials and with the fallback off (the default), both endpoints
  return HTTP 401 at the transport boundary.

The release notes describe v0.23.1 as a maintenance release cut from v0.23.0
with exactly the SSE auth patch and an unrelated `atlassian-python-api <5` pin.

## Reachability / impact

- Any network attacker who can reach the mcp-atlassian SSE port.  The shipped
  container binds `0.0.0.0` and maps port 8000.
- With `ALLOW_GLOBAL_CRED_FALLBACK=true`, an unauthenticated `tools/call`
  executes with the operator's Jira/Confluence credentials: read, create,
  update and delete through every enabled tool.
- Even when the caller supplies their own Basic credential, the vulnerable
  middleware drops it and the request is served with the operator's credential,
  so the caller cannot be distinguished from the operator.
- No code execution is demonstrated.  `confluence_upload_attachment` can read
  files inside the container CWD, but this PoC only exercises `jira_search`.

## Proof in this package

`harness.py` starts the real `mcp-atlassian` CLI with `--transport sse` from the
selected virtualenv, points `JIRA_URL` at a loopback fake Jira, and performs the
real MCP SSE handshake with a plain HTTP client:

1. `GET /sse` (optional `Authorization` header) and read the `endpoint` event.
2. `POST /messages/?session_id=...` with `initialize`,
   `notifications/initialized`, then `tools/call` for `jira_search`
   (`jql=attacker=payload`).
3. Observe the HTTP statuses, the JSON-RPC tool result, and the method, endpoint
   and decoded identity of every request that reaches the fake Jira.

Both releases are installed side by side, each in its own virtualenv because
0.22.0 requires FastMCP 2.x and 0.23.1 uses FastMCP 3.x.  `verify.sh` normalises
the observations (statuses, endpoint paths, identity labels and tool outcome),
pins the digest in `expected/evidence_digest.txt` and exits nonzero unless every
assertion holds.

### Observed delta

| scenario | 0.22.0 | 0.23.1 |
|---|---|---|
| `default_unauth` | `GET /sse` 200, three POSTs 202, tool reaches the fetcher gate | `GET /sse` 401, `POST /messages` 401, no tool call |
| `default_basic_user` | header dropped, tool refuses global fallback | header parsed, `/myself` + `/search` as the caller |
| `fallback_unauth` | `jira_search` succeeds, `/search` with operator Basic | explicit fallback still selects operator Basic |
| `fallback_basic_user` | header dropped, `/search` with operator Basic | header parsed, `/myself` + `/search` with caller Basic |

## Caveats

- `ALLOW_GLOBAL_CRED_FALLBACK=true` is an explicit operator opt-in.  The 0.23.1
  fix does not remove that opt-in: with the flag set and no caller credential,
  0.23.1 still uses the operator credential.  The security delta is that the
  default configuration now rejects unauthenticated SSE traffic with 401, and
  caller credentials are honoured instead of being discarded.  The advisory's
  workaround is to keep the flag unset.
- The vulnerable release tested is 0.22.0.  The advisory range also covers
  0.23.0; it shares the same middleware.
- The fake Jira returns an empty search result.  The point of the PoC is which
  credential reaches the upstream, not the content returned.
- Only `jira_search` is exercised.  The bypass applies to every tool that
  resolves a fetcher, but one reproducible tool is enough to prove the delta.

## Provenance

- Source: <https://github.com/sooperset/mcp-atlassian>
- Tags: `v0.22.0` (`b041733473f95119dd539542a43c280737a8e460`),
  `v0.23.1` (`5be93a041385e2ba076478787946d93ae02c663f`).
- Auth fix commit: `cb2ceeba74017cd1258c09f195391a04b832c11b`
  (cherry-picked from `456e2f3d6c3917ce87024f749f911b0bff6c2240`).
- PyPI wheels:
  - 0.22.0 `sha256:1c19db7e2eb3ba67d17a4a2fcfbe42abd97f13dd1c7d6d001d803980e0594d89`
  - 0.23.1 `sha256:2c00820dabb6d39d9356025a52689cbc411ec4f7d7dd87a64589099084da471a`
- GHSA: <https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-5j8j-256g-vvp5>
