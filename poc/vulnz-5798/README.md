# vulnz-5798 — Schmitech ORBIT `/mcp` authentication bypass (CVE-2026-152634)

An unauthenticated remote client can reach ORBIT's `/mcp` mount by sending
`Host: localhost`.  `/mcp` bypasses ORBIT's normal API-key auth, and before
v2.23.1 the only guard was the client-controlled `Host`/`Origin` header, so an
off-host caller could establish an MCP session, enumerate the tool catalogue and
invoke tools.  The fix checks the client IP instead and keeps the Host/Origin
check only as a DNS-rebinding defence.

- Advisory: GHSA-4jqg-h6hg-7wgv, CVE-2026-152634 (CWE-290)
- Vulnerable: ORBIT v2.23.0 (`b6fdff02b76cd0cac6fbf0d3be9e2ed6d546a8e5`)
- Fixed: ORBIT v2.23.1 (`61e6b966430cfc8a2918962c1ba9a988c6e4ebfe`), fix commit `5fe85bc7729c7ab3e8786cd922a555561d8dc457`
- Upstream repo: <https://github.com/schmitech/orbit>

## Run

```sh
./verify.sh            # builds the pin, runs both builds, writes result.json
./verify.sh --json     # machine-readable result only
```

Needs Docker and python3.  The image is built from
`requirements.lock` (fastapi 0.168.1, fastmcp 4.2.6, httpx 0.28.1, mcp 2.3.0)
and run with `--network=none`, all capabilities dropped and a 1 GB memory
limit.  There is no server socket: Starlette's `TestClient` drives the real
ASGI stack in-process and the peer address is set explicitly, exactly as
ORBIT's own regression tests for this advisory do
(`server/tests/test_server/test_mcp_mount.py`, `TestClient(..., client=(...))`).

## What the harness does

`poc.py` builds the same application twice, once per vendored ORBIT source tree:

1. `MiddlewareConfigurator.configure_middleware(app, config, logger)` from the
   vendored tree installs the real `MCPHostValidationMiddleware` (v2.23.0 or
   v2.23.1).
2. Two routes are registered with ORBIT's auth shape: `POST /v1/chat`
   (`Depends(get_api_key)`, mirroring
   `routes/routes_configurator.py::_create_api_key_validator`) and `GET /health`.
3. `FastMCP.from_fastapi(app, name="ORBIT")` is mounted at `/` via
   `http_app(path="/mcp")`, the same wiring as `server/inference_server.py`.

Then it speaks streamable-HTTP MCP at `/mcp` from several client addresses and
records status codes and tool results.  Session ids and timings are dropped, so
the observations are stable and hashable.

## Expected observations (normalized, `expected/observations.json`)

| scenario | ORBIT 2.23.0 | ORBIT 2.23.1 |
|---|---|---|
| remote `203.0.113.7`, `Host: localhost`, `initialize` | **200**, MCP session | **403** `Forbidden` |
| remote, `Host: orbit.attacker.example` | 400 `Invalid Host header` | 403 |
| remote, `Host: localhost` + `X-Forwarded-For: 127.0.0.1` | **200** | 403 |
| remote, `security.mcp.allowed_client_networks: 203.0.113.0/24` | 200 | 200 |
| loopback client, `Host: localhost` | 200 | 200 |
| remote, `api_keys.enabled: false`, MCP `tools/call chat` | `echo: hi` | rejected at `/mcp` (403) |
| direct `POST /v1/chat` without `X-API-Key` | 401 | 401 |

In the vulnerable build the remote client also gets the tool catalogue
(`chat`, `health`), and `tools/call health` returns `{"status":"ok"}` — a real
tool round trip from an unauthenticated off-host client.

## Files

```
verify.sh                        build + run + assert, writes result.json
poc.py                           vulnerable/fixed MCP probe (stdlib + fastapi/fastmcp)
requirements.lock                pinned Python dependencies for the probe image
vendor/orbit-v2.23.0/            real ORBIT 2.23.0 sources under test
vendor/orbit-v2.23.1/            real ORBIT 2.23.1 sources under test
fix-mcp-host-validation.patch    upstream fix (5fe85bc7)
expected/observations.json       normalized observations + sha256 evidence digest
expected/{vulnerable,fixed}.txt  captured harness sections
result.json                      structured observations emitted by verify.sh
```

Vendored files are unmodified copies of
`server/middleware/mcp_host_validation_middleware.py`,
`server/config/middleware_configurator.py`, `server/utils/ip_utils.py` and (fixed
tree only) `server/middleware/forwarded_proto_middleware.py`; hashes and tags
are recorded in `vendor/MANIFEST.json`.

## Scope

This PoC demonstrates the `/mcp` access-control bypass, not remote code
execution.  Tool calls still traverse ORBIT's route layer, so a tool backed by a
credential-checked route fails that check inside the server (the `chat` tool
returns the route's 401 when API keys are enabled); tools backed by routes
without their own credential check execute, as shown with `api_keys.enabled:
false`.  See `analysis.md` for the exact reachability and caveats.
