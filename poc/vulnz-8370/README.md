# vulnz-8370 — grpc.aio server: non-UTF-8 request path (CVE-2026-149818)

A single unauthenticated HTTP/2 request whose `:path` is not valid UTF-8 makes
a `grpc.aio` server raise `UnicodeDecodeError` inside its serving loop; the
server then stops accepting RPCs. The same request also drops the Python
`RPCState` that backs an armed request-call while gRPC Core still holds
pointers into it (CWE-416), which is how the advisory reaches its RCE claim.

* Vulnerable: `grpcio` **1.86.0**
* Fixed: `grpcio` **1.86.1** (upstream commit `2bed7b3`, PR
  [grpc/grpc#44251](https://github.com/grpc/grpc/pull/44251))
* Advisory: [GHSA-7cp4-9h55-9589](https://github.com/grpc/grpc/security/advisories/GHSA-7cp4-9h55-9589)
* Feed entry: <https://vulnz.watch/v/8370>

The package builds one Docker image that carries both upstream wheels
(sha256-pinned) and runs the identical experiment against each. Nothing is
patched, rebuilt or re-signed: the delta is upstream's.

## Run it

```sh
./verify.sh          # builds the image, runs both builds, writes result.json
```

`verify.sh` exits 0 only when all 13 assertions pass and prints the
`evidence_digest` it computed over the normalized observations.

Requirements: Docker with network access **at build time** (the two wheels and
`typing_extensions` are fetched by exact URL and verified by sha256). The
containers run with `--network=none` — the harness only uses loopback — and
`--cap-drop=ALL`, `no-new-privileges`, no host mounts, no secrets.

Optional compose entry point:

```sh
docker compose build
docker compose run --rm vulnerable   # prints a JSON report
docker compose run --rm fixed
```

## What the experiment does

`harness.py` is one file with five modes (stdlib + grpcio only, no protobuf
codegen). The server registers one method through
`add_registered_method_handlers()` — the shape `grpcio-tools` ≥ 1.64 and
`grpcio-health-checking` generate — plus the same method as a generic handler,
so both server paths are exercised.

| Phase | What happens |
|---|---|
| 1 | Start server. Health probes (registered + generic RPC) → `raw` mode sends a hand-built HTTP/2 request with `:path = /test.EchoService/Echo\xff\xfe`, no credentials, no gRPC client. Health probes again. |
| 2 | Start a second server. `attack` mode repeats the same request through the Python client (`call._method = b"...\xff\xfe"`) and probes health. |
| 3 | `uaf` mode starts a server in-process, arms one extra `grpc_server_request_call` through `server._server._request_call()`, cancels it, and counts `cygrpc.RPCState` objects with `gc.get_objects()`. |

## Observed delta

| | 1.86.0 (vulnerable) | 1.86.1 (fixed) |
|---|---|---|
| Raw request (no client library) | HEADERS `grpc-status 1` + `RST_STREAM` + `GOAWAY` | HEADERS `grpc-status 12` (UNIMPLEMENTED) |
| Server log | `UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff in position 22` | silent |
| RPCs after the request | `UNAVAILABLE` (connection refused); server gone | registered `OK`, generic `OK` |
| Library trigger | `CANCELLED`, server gone | `UNIMPLEMENTED`, server healthy |
| Request-call `RPCState` after cancel | 3 → 2 (collected while Core still armed) | 3 → 3 (kept alive until Core completes it) |

Captured in [`expected/`](expected/): `vulnerable-report.json`,
`fixed-report.json`, and the four raw server logs as `*-server-raw.txt` /
`*-server-lib.txt` (`.txt`, not `.log` — the repository and the publisher both
drop `*.log`, so the captures must not use it). `result.json` holds the
normalized observations and the 13 checks; `evidence_digest` is a sha256 over
them, and repeated clean runs produce the same value.

## Files

| File | Purpose |
|---|---|
| `harness.py` | server, raw HTTP/2 trigger, library trigger, health probes, RPCState probe |
| `run.sh` | runs phases 1–3 for one grpcio version, prints one JSON report |
| `Dockerfile` | `python:3.12-slim-bookworm` pinned by digest + both wheels pinned by sha256 |
| `verify.sh` | builds, runs both builds, asserts the delta, writes `result.json` |
| `docker-compose.yml` | optional two-service entry point |
| `fix-cve-2026-149818.patch` | upstream fix (applies to the 1.86.0 sdist with `patch -p1`) |
| `analysis.md` | root cause, fix, reachability, impact, limitations |
| `expected/` | captured vulnerable and fixed container reports and raw server logs (`.json` + `.txt`) |

## Scope notes

* The denial of service is demonstrated end to end. The **use-after-free is
  demonstrated at object-lifetime level** (the `RPCState` is collected while
  Core still has pointers into it); heap corruption and RCE are *not*
  demonstrated, and this package does not claim them.
* Both builds run the official manylinux wheels for CPython 3.12; nothing is
  compiled from source. `analysis.md` records the check that upstream's fix
  applied to the 1.86.0 sdist reproduces the 1.86.1 aio sources byte for byte.
* Only `grpc.aio` servers are affected; `grpc.server()` (sync) and clients are
  not.
