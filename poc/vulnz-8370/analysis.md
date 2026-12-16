# CVE-2026-149818 — analysis

## 1. Signal and target

| | |
|---|---|
| Signal | vulnz.watch [#8370](https://vulnz.watch/v/8370), `cve:CVE-2026-149818` |
| Advisory | [GHSA-7cp4-9h55-9589](https://github.com/grpc/grpc/security/advisories/GHSA-7cp4-9h55-9589), CVSS 4.0 9.2 (`AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H`) |
| CWE | CWE-416 (use after free), CWE-248 (uncaught exception) |
| Product | `grpcio` — the `grpc.aio` (AsyncIO) server |
| Vulnerable | 1.86.0 (advisory: 1.84.0–1.84.4, 1.85.0–1.85.4, 1.86.0) |
| Fixed | 1.86.1, 1.85.5, 1.84.5 (upstream commit `2bed7b3`, PR [#44251](https://github.com/grpc/grpc/pull/44251)) |
| PoC pair | 1.86.0 vs 1.86.1, official manylinux wheels, sha256-pinned |

Attacker position: any client that can open a TCP connection to a `grpc.aio`
server. The request is handled in Core's server call machinery *before*
interceptors and handlers run, so application authentication is irrelevant.

## 2. The trigger

A request whose HTTP/2 `:path` contains bytes that are not valid UTF-8, e.g.

```
:method  POST
:scheme  http
:path    /test.EchoService/Echo \xff\xfe
```

gRPC resolves the method by taking the raw `:path` bytes and decoding them.
Two things then happen on 1.86.0.

## 3. Root cause A — uncaught `UnicodeDecodeError` (CWE-248, denial of service)

`src/python/grpcio/grpc/_cython/_cygrpc/aio/server.pyx.pxi` (1.86.0), in
`AioServer._server_main_loop()`:

```python
if method_bytes is not None:
    method_name = method_bytes.decode()          # line 1114
else:
    method_name = rpc_state.method().decode()    # line 1115  <-- raises
```

`bytes.decode()` is strict UTF-8, so a malformed `:path` raises
`UnicodeDecodeError` from inside the serving loop. Nothing catches it: the
`for completed in done:` body only handles `_RequestCallError` around
`completed.result()`. The exception leaves `_server_main_loop`, the loop's
`finally` block cancels every pending request-call future, and
`_serving_task_crash_handler()` calls `shutdown(None)`.

`shutdown()` then fails as well, because `_start_shutting_down()` does
`await self._serving_task` and only swallows `_RequestCallError`:

```python
try:
    await self._serving_task
except _RequestCallError:
    pass
```

so the same `UnicodeDecodeError` is re-raised inside the shutdown task.
`grpc_server_shutdown_and_notify()` has already been called, so the listening
socket stops accepting RPCs. Captured log (`expected/vulnerable-server-raw.txt`):

```
Task exception was never retrieved
future: <Task ... exception=UnicodeDecodeError('utf-8', b'/test.EchoService/Echo\xff\xfe', 22, 23, 'invalid start byte')>
Traceback (most recent call last):
  File "src/python/grpcio/grpc/_cython/_cygrpc/aio/server.pyx.pxi", line 1218, in shutdown
  File "src/python/grpcio/grpc/_cython/_cygrpc/aio/server.pyx.pxi", line 1222, in grpc._cython.cygrpc.AioServer.shutdown
  File "src/python/grpcio/grpc/_cython/_cygrpc/aio/server.pyx.pxi", line 1202, in _start_shutting_down
  File "src/python/grpcio/grpc/_cython/_cygrpc/aio/server.pyx.pxi", line 1115, in _server_main_loop
UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff in position 22: invalid start byte
```

The client sees `grpc-status 1` (CANCELLED) plus `RST_STREAM`/`GOAWAY`; every
later RPC is refused (`UNAVAILABLE`: connection refused). One request, one
connection, no credentials.

## 4. Root cause B — request-call `RPCState` freed while Core is armed (CWE-416)

`AioServer._request_call()` (1.86.0, line 1022) allocates the Python-side
storage that Core writes into:

```python
async def _request_call(self):
    cdef RPCState rpc_state = RPCState(self)
    cdef object future = self._loop.create_future()
    cdef CallbackWrapper wrapper = CallbackWrapper(
        future, self._loop, REQUEST_CALL_FAILURE_HANDLER)
    grpc_server_request_call(
        self._server.c_server, &rpc_state.call, &rpc_state.details,
        &rpc_state.request_metadata, ...)
    await future
    return rpc_state
```

`grpc_server_request_call()` stores **C pointers into `rpc_state`**
(`rpc_state.call`, `rpc_state.details`, `rpc_state.request_metadata`) that Core
keeps until the request-call completes. But `CallbackWrapper.__cinit__` keeps
references only to the future and the failure handler:

```python
self._reference_of_future = future
self._reference_of_failure_handler = failure_handler
```

The `RPCState` is owned solely by the coroutine frame. When the crash path
above runs `fut.cancel()` on the pending request-call futures, the
`_request_call()` coroutine is destroyed, the last Python reference to
`rpc_state` disappears, and CPython frees it — while Core still points into it
and will write the next incoming call's `grpc_call*` there. That is the
use-after-free the advisory (and Damian Zgoda's original report) links to
remote code execution when the attacker can also drive traffic into the freed
allocation.

The PoC measures exactly this with `gc.get_objects()` (`uaf` mode):

| | baseline (2 armed request-calls) | after arming one more | after cancelling it | verdict |
|---|---|---|---|---|
| 1.86.0 | 2 | 3 | **2** — collected | UAF window open |
| 1.86.1 | 2 | 3 | **3** — still alive | fixed |

## 5. The fix

Upstream `2bed7b3` (`fix-cve-2026-149818.patch`) does three things:

1. `CallbackWrapper` gains `_reference_of_storage_owner`; `execute_batch` and
   the two request-call paths now pass the object whose storage Core writes
   into (`batch_operation_tag`, `rpc_state`). The wrapper is pinned by Core
   until the callback fires, so the storage outlives the completion.
2. Every server-side decode becomes lenient:
   `decode('utf-8', 'replace')` for the method name, `peer()`,
   `peer_identity()` and `auth_context()`. A malformed `:path` therefore
   becomes an unknown method (UNIMPLEMENTED) instead of an exception.
3. `_start_shutting_down()` catches `Exception`, so a crashed serving task no
   longer turns shutdown into an unhandled failure.

The patch applies cleanly to the grpcio 1.86.0 sdist with `patch -p1`. After
applying only the four `_cygrpc/aio` files, the resulting
`callback_common.pxd.pxi`, `callback_common.pyx.pxi`, `channel.pyx.pxi` and
`server.pyx.pxi` are byte-identical to the 1.86.1 sdist's copies (checked with
`diff -q`), so testing the 1.86.1 wheel is testing exactly this fix.

## 6. Reproduction design

```
docker build  ->  python:3.12-slim-bookworm (digest-pinned)
                  + /opt/grpcio/1.86.0  grpcio manylinux wheel, sha256-verified
                  + /opt/grpcio/1.86.1  grpcio manylinux wheel, sha256-verified
                  + /opt/grpcio/deps    typing_extensions 4.16.0, sha256-verified

docker run --network=none  run.sh 1.86.0   -> vulnerable report
docker run --network=none  run.sh 1.86.1   -> fixed report
```

`harness.py serve` builds the affected shape:

```python
server = grpc.aio.server()
server.add_registered_method_handlers("test.EchoService", {"Echo": handler})
server.add_generic_rpc_handlers((generic_handler,))
```

`raw` mode is a 40-line HTTP/2 client: connection preface, SETTINGS, one
HPACK-encoded HEADERS frame (`:method`, `:scheme`, `:authority`, the raw
`:path`, `te`, `content-type`) and a zero-length gRPC DATA frame with
END_STREAM. It uses a plain socket, so the trigger does not depend on any gRPC
client behaviour or private API. `attack` mode repeats the same request through
`grpc.aio` by assigning bytes to `call._method` (the technique upstream's own
regression test uses) and then probes the server.

Server logs are read from the container; the report (including both logs and
their sha256) is printed as JSON on stdout and shipped under `expected/`.

## 7. Why the observations are stable

* Fixed ports on loopback inside a `--network=none` container; readiness is
  detected by watching the server's own `listening` line, not by sleeping.
* The probe writes one JSON object per mode and exits 0/3/4 by verdict; the
  container report records the raw observations plus exit codes.
* Timings are recorded in the raw logs but the normalized observations
  (`result.json.observations`) contain only statuses, frame types, gRPC status
  codes and object counts. `evidence_digest` is a sha256 over that normalized
  tree. Three clean runs produced
  `sha256:c93bfe2f…f7ce022`, and `result.json` minus `verified_at` is
  byte-identical across runs.

## 8. Impact and what is *not* shown

Demonstrated here:

* Unauthenticated remote denial of service against every `grpc.aio` server,
  whether or not it registers methods, before interceptors/authentication.
* The request-call `RPCState` being freed while gRPC Core still holds raw
  pointers into it — the use-after-free precondition.

Not demonstrated, and not claimed:

* Heap corruption, a controlled write, or code execution. The advisory's RCE
  chain needs the freed `RPCState` allocation to be reused by attacker-shaped
  data and depends on allocator/workload conditions; building that reliably is
  a separate effort. This package stays at "crash-class delta, proven".
* Source-built instrumentation (ASan/UBSan): the wheels are upstream binaries,
  so no sanitizer is involved. The memory-safety claim rests on the
  `RPCState` lifetime measurement, not on a sanitizer report.
* Older vulnerable lines (1.84.0–1.84.4, 1.85.0–1.85.4) are not tested; the
  feed's `< 1.86.1` affected range is coarse, the advisory's per-branch ranges
  are the accurate statement.

## 9. Provenance

| Item | Value |
|---|---|
| Advisory | GHSA-7cp4-9h55-9589 (published 2026-12-15) |
| Fix commit | `2bed7b30629f078bd24d29658aef6d585d754b30` |
| PR | grpc/grpc#44251 (`[Python][AsyncIO] Clean up server callback references and string decoding`) |
| Releases | v1.86.1 (2026-12-14), v1.85.5, v1.84.5 |
| Wheels | `grpcio-1.86.0-cp312-…manylinux_2_17_x86_64.whl` `89c611fe…44cd5c`; `grpcio-1.86.1-…` `9c0c2433…a3bffb5` |
| Public exploit | none found; GitHub issue search returns only dependency bumps to 1.86.1 |
