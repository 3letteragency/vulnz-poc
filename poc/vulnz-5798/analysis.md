# ORBIT `/mcp` authentication bypass — root cause and evidence

## Summary

Schmitech ORBIT is a FastAPI chat/RAG server.  It exposes its FastAPI routes a
second time as Model Context Protocol tools by mounting `FastMCP.from_fastapi(app)`
at `/mcp`; the mount is deliberately outside ORBIT's API-key authentication
(`server/inference_server.py`: "The /mcp mount bypasses ORBIT's normal API-key
auth entirely").  Up to v2.23.0 the only thing protecting that mount was
`MCPHostValidationMiddleware`, which accepted any request whose `Host` (and
optional `Origin`) header named a loopback host.

`Host` is chosen by the client.  An attacker anywhere on the network therefore
sends `Host: localhost` and is treated as a local MCP client: the MCP handshake
succeeds with no credentials, the tool catalogue is served, and tools can be
invoked.

* CVE-2026-152634, GHSA-4jqg-h6hg-7wgv, CWE-290 (authentication bypass by spoofing)
* CVSS 4.0 9.3 `AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N`
* Vulnerable: ORBIT v2.23.0 `b6fdff02b76cd0cac6fbf0d3be9e2ed6d546a8e5`
* Fixed: ORBIT v2.23.1 `61e6b966430cfc8a2918962c1ba9a988c6e4ebfe`
* Fix: commit `5fe85bc7729c7ab3e8786cd922a555561d8dc457` ("GHSA-4jqg-h6hg-7wgv restrict /mcp by client IP")

## Root cause

`server/middleware/mcp_host_validation_middleware.py` (v2.23.0) checks one
thing for `/mcp*`:

```python
if not _host_is_allowed(request.headers.get("host", ""), self._extra_hosts):
    return PlainTextResponse("Invalid Host header", status_code=400)
```

`_host_is_allowed` returns true for `localhost`, `127.0.0.1`, `::1` or any
loopback IP literal.  The request's source address is never consulted, so the
check cannot distinguish a local MCP client from a remote one.  The mount it
guards bypasses API-key auth, so there is no second line of defence at the
`/mcp` boundary.  `MiddlewareConfigurator._configure_mcp_host_validation_middleware`
wires it with only `allowed_hosts` derived from configured CORS origins, and
`InferenceServer` runs Uvicorn with its default `proxy_headers=True`, so even
`X-Forwarded-For` handling belonged to Uvicorn's trusted-peer defaults rather
than to ORBIT's own proxy policy.

## Fix (v2.23.1)

`5fe85bc7` changes the middleware from a Host check to a client-IP check:

* The resolved client address must be loopback or inside the new
  `security.mcp.allowed_client_networks`.
* A request carrying `X-Forwarded-For` / `X-Real-IP` / `Forwarded` is rejected
  (403) unless a trusted proxy supplied a usable address in the chain;
  `extract_ip` now reads the chain right-to-left, skips `trusted_proxies`, and
  normalizes IPv4-mapped IPv6 and CIDRs.
* `Host`/`Origin` validation stays, but only as the DNS-rebinding defence it
  was meant to be.
* Uvicorn runs with `proxy_headers=False`; a new `ForwardedProtoMiddleware`
  restores `X-Forwarded-Proto` from trusted proxies only.
* Docs add an nginx example that blocks `/mcp` at the edge.

## Reproduction

`verify.sh` builds a pinned image and runs `poc.py`, which builds ORBIT's real
middleware stack (`MiddlewareConfigurator.configure_middleware`) and the real
`FastMCP` mount from each vendored tree, then probes `/mcp` from explicit peer
addresses via Starlette's `TestClient`.

Observed delta (see `result.json`, `expected/`):

| probe | 2.23.0 | 2.23.1 |
|---|---|---|
| `initialize`, peer `203.0.113.7`, `Host: localhost` | 200, `mcp-session-id` issued | 403 `Forbidden` |
| `tools/list` on that session | 200, `["chat","health"]` | n/a (session refused) |
| `tools/call health` | 200, `{"status":"ok"}` | n/a |
| `initialize`, peer remote, `Host: orbit.attacker.example` | 400 — Host was the only gate | 403 |
| `initialize`, peer remote, `X-Forwarded-For: 127.0.0.1` | 200 | 403 |
| `initialize`, peer loopback | 200 | 200 (fix is not a blanket deny) |
| `initialize`, peer remote inside `allowed_client_networks` | 200 | 200 (documented opt-in) |
| `tools/call chat` with `api_keys.enabled: false` | `echo: hi` | refused at `/mcp` |
| direct `POST /v1/chat` without key | 401 | 401 |

The vulnerable build is exercised and fails the security assertion (a remote
client without credentials obtains an MCP session and executes a tool); the
fixed build rejects the same requests and still serves loopback clients.

## Impact and limits

The bypass is at the `/mcp` access-control boundary.  Tool calls are proxied
into ORBIT's route layer, which keeps its own checks: with API keys enabled the
`chat` tool's internal call receives the route's 401, so the attacker gains the
MCP session and the tool/route inventory rather than a credential-free chat.
When ORBIT runs with `api_keys.enabled: false` — a supported mode where
`_create_api_key_validator` serves the default collection — the tool call
executes (`echo: hi`), matching the advisory's "invoke /v1/chat without
credentials".  Routes without their own credential check are reachable the same
way, and the tool catalogue discloses the rest of the administrative surface.

No code execution is demonstrated; the denial is an evidence-only claim.  The
synthetic peer address is the same mechanism upstream uses in
`server/tests/test_server/test_mcp_mount.py` (`TestClient(..., client=_REMOTE_PEER)`);
no live socket is needed to exercise the middleware decision.

## Caveats

* The vendored tree is the middleware/config layer, not a full ORBIT install
  (the full dependency set includes LLM, vector-store and provider SDKs).  The
  two files that make the decision — the MCP middleware and its configurator —
  are byte-identical to the tagged sources (`vendor/MANIFEST.json`).
* `expected/observations.json` pins the normalized evidence; `verify.sh`
  recomputes it and checks the sha256 digest, so drift in FastMCP, Starlette or
  the middleware fails the run instead of silently passing.
