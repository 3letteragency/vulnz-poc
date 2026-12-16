# mcp-atlassian SSE transport authentication bypass

**vulnz-6955** · signal [`/v/6955`](https://vulnz.watch/v/6955)
**CVE-2026-152979** · GHSA-5j8j-256g-vvp5 · CVSS 10.0 · bug class: authentication bypass (CWE-288 / CWE-306)

| | version |
|---|---|
| vulnerable | mcp-atlassian **0.22.0** |
| fixed | mcp-atlassian **0.23.1** |
| introduction | v0.22.0 `b041733473f95119dd539542a43c280737a8e460` |
| auth fix | `cb2ceeba74017cd1258c09f195391a04b832c11b` — *fix(auth): protect SSE transport endpoints* |
| fixed release | v0.23.1 `5be93a041385e2ba076478787946d93ae02c663f` |

`UserTokenMiddleware` only recorded the streamable-HTTP path.  Under
`--transport sse` the server listens on `GET /sse` and
`POST /messages/?session_id=...`, neither of which equals `/mcp`, so the
middleware skipped authentication for every SSE request:

- the caller's `Authorization` header was silently discarded, and
- the transport-boundary `401` reject never fired.

With `ALLOW_GLOBAL_CRED_FALLBACK=true` (the flag operators enable to make SSE
usable), an unauthenticated caller's `tools/call` reaches the tool handler and
executes with the operator's environment credentials.  The fix passes the real
transport endpoints (`GET /sse`, `POST /messages`) to the middleware so both
header parsing and the 401 gate apply.

## Run

```sh
./verify.sh            # human-readable log; writes result.json
./verify.sh --json     # same, then prints result.json
```

Requires Docker and Python 3.  The verifier builds the pinned image, runs it
with `--network=none`, and drives the real SSE transport of both releases
against a loopback fake Jira.  No host network, no mounts, no privileged mode.

Four scenarios per release:

| scenario | fallback | caller header | purpose |
|---|---|---|---|
| `default_unauth` | off | none | transport-boundary rejection |
| `default_basic_user` | off | Basic user | header parsing under the secure default |
| `fallback_unauth` | on | none | anonymous tool execution as operator |
| `fallback_basic_user` | on | Basic user | caller identity vs operator identity |

Expected (abridged; `result.json` and `expected/` are authoritative):

```
vulnerable 0.22.0
  default_unauth       GET /sse=200  POST /messages=[202,202,202]
                       tool error: refusing to serve an unauthenticated request
  default_basic_user   Authorization dropped, tool stops at the fetcher gate
  fallback_unauth      jira_search executes -> GET /rest/api/2/search as operator
  fallback_basic_user  caller Basic dropped -> upstream sees operator Basic

fixed 0.23.1
  default_unauth       GET /sse=401  POST /messages=401
  default_basic_user   caller Basic parsed -> /rest/api/2/myself + /search as user
  fallback_unauth      explicit opt-in still uses operator credentials
  fallback_basic_user  caller Basic parsed -> upstream sees the caller's Basic
```

## Files

```text
Dockerfile                  pinned Python 3.12 + two virtualenvs
requirements-v220.lock      0.22.0 dependency set (FastMCP 2.x)
requirements-v231.lock      0.23.1 dependency set (FastMCP 3.x)
requirements-mcp220.txt     0.22.0 wheel hash
requirements-mcp231.txt     0.23.1 wheel hash
harness.py                  starts the real CLI in SSE mode and drives the MCP handshake
poc.py                      runs the harness for every version/scenario
verify.sh                   independent assertions -> result.json
fix-sse-auth.patch          upstream fix, v0.22.0..v0.23.1 auth commit
expected/                   captured observations + pinned digest
```

## Safety

The image runs with `--network=none`; the harness starts two `127.0.0.1`
listeners (fake Jira and the MCP server).  Credentials and issue data are
synthetic.  Only the two hash-pinned mcp-atlassian wheels and their pinned
dependencies are fetched at build time.
