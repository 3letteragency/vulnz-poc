# CVE-2026-55756 — Aerospike Lua UDF sandbox escape

## Signal and provenance

- `vulnz.watch` signal **#3123** (`cve:CVE-2026-55756`), observed
  2026-12-10T18:08:32Z, ingested 2026-12-14, ingested source `cve.org/github_m`.
- `CVE-2026-55756`, **CWE-94**, CVSS 4.0 **9.3**
  (`AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H`). Published 2026-12-10.
- Advisory **GHSA-6xcw-p55g-prjw**, bulletin **AS-2026-005**. Credit: Bruce Dang
  (Calif.io). CNA: GitHub_M.
- Affected: `>= 3.1.3, < 5.7.0.32`, `>= 7.1.0, < 7.1.0.25`,
  `>= 7.2.0, < 7.2.0.19`, `>= 8.0.0, < 8.0.0.17`, `>= 8.1.0, < 8.1.2.2`.
- Fix commit analysed here:
  `0dbbf31981d9ef8f3f0b2c4a5a3008e30e3b9afb` ("AER-6914 - Remove risky lua
  functions to prevent UDF sandbox escape"); sibling backports
  `5357e79e…`, `59a9d986…`, `970e9c00…`, `b467e4d3…`.
- PoC targets the Community Edition container images `8.1.1.2` (vulnerable)
  and `8.1.2.2` (fixed), both pinned by digest in `poc.json`.

## Root cause

`modules/mod-lua/src/main/mod_lua.c` builds a Lua state for UDF compilation and
execution. Both `create_state()` and `validate()` called `luaL_openlibs()`
without subsequently removing anything, so a UDF chunk sees the complete
standard library:

| Library | Capability |
|---|---|
| `os` | `os.execute()` — arbitrary shell command, inherits `asd` privileges |
| `io` | `io.popen()` — command execution with output capture, file write |
| `debug` | runtime introspection/patching of the state |
| `load`, `loadfile`, `dofile`, `loadstring` | load arbitrary code at runtime |
| `package.loadlib` | load a native `.so`, escaping the interpreter entirely |

`udf_cask.c` (server side) accepted **any** filename extension, so a native
module could be dropped into `/opt/aerospike/usr/udf/lua` and loaded with
`package.loadlib`.

Validation is not a compile-only step: the chunk is executed, so top-level
statements run at `udf-put` time. Combined with the unauthenticated info port
(CE), the whole issue is reachable with a single TCP connection — no record
access, no client library, no query.

## The trigger in this PoC

1. `udf-put:filename=poc.lua;content-len=<n>;content=<base64>` over the info
   protocol (`version=2, type=1`, command terminated by `\n`). The body echoes
   the command and returns `ok` on 8.1.1.2.
2. While validating, mod-lua runs the chunk: `io.popen("id -u")` captures `0`,
   `os.execute("id -u > …/rce_os_exec.lua")` writes a marker file into the UDF
   directory, and `io.open(...)` writes a second marker.
3. `udf-get:filename=rce_os_exec.lua` reads the file from disk and returns it
   base64-encoded: `type=LUA;content=MAo=` → `0\n`. The command output comes
   back over the same unauthenticated channel, which is the RCE proof.

A second check uploads `native.so` (ELF header + marker). 8.1.1.2 accepts it
and logs `UDF module /opt/aerospike/usr/udf/lua/native.so registered`; 8.1.2.2
with the sandbox on answers `error=unsafe_lua_disabled`.

## What the fix actually does

Server side (public, `0dbbf319…`):

- `as/src/base/cfg.c` adds `mod-lua { allow-unsafe-lua <bool> }`, stored as the
  negative flag `unsafe_lua_disabled`. The default is `false` (i.e. **unsafe
  Lua still allowed**) for backwards compatibility, and the server emits

  ```
  WARNING (config): mod-lua: allow-unsafe-lua is true - Lua UDFs have access to
  os/io/debug and can load native .so modules; set allow-unsafe-lua false in the
  mod-lua stanza to harden the UDF sandbox
  ```

  at startup. `8.2.0.0` and later flip the default to hardened.
- `as/src/base/udf_cask.c` adds a positive allowlist: with the sandbox on,
  `udf-put` and SMD-accepted UDFs must end in `.lua` (case-sensitive), so
  `native.so`, `foo.so.1` etc. are refused with
  `error=unsafe_lua_disabled`. It also fixes a log line that printed the wrong
  variable (`udf_type` instead of `content_len`).
- `as/include/base/udf_cask.h` adds `udf_filename_has_ext()`, deliberately
  mirroring mod-lua's byte-exact path handling.
- `modules/mod-lua` is bumped `16da737…` → `1370a970…`; that submodule is where
  `create_state()`/`validate()` stop handing `os`/`io`/`debug`/`load*` to UDF
  chunks. The repository is **not public**, so the PoC cannot build mod-lua
  from source; it exercises the shipped binaries instead.

Net effect: the code change alone is opt-in. On 5.7.0.32 / 7.1.0.25 /
7.2.0.19 / 8.0.0.17 / 8.1.2.2 an operator must set
`mod-lua { allow-unsafe-lua false }` and restart. This is exactly the
"upgrade alone is not enough" caveat in the HOL writeup, and it is demonstrated
empirically by the `fixed-stock` service in this package.

## Verification matrix (`result.json`)

| Observation | 8.1.1.2 stock | 8.1.2.2 hardened | 8.1.2.2 default Lua policy |
|---|---|---|---|
| `build` | `8.1.1.2` | `8.1.2.2` | `8.1.2.2` |
| `udf-put poc.lua` | `ok` | `error=compile_error` — `attempt to index a nil value (global 'io')` (line 2) | `ok` |
| `udf-get rce_os_exec.lua` | `0` | `error=not_found` | `0` |
| `udf-get rce_io_popen.lua` | `0` | `error=not_found` | `0` |
| `udf-put native.so` | `ok` (registered) | `error=unsafe_lua_disabled` | not exercised |

`result.json` is timestamp-free and carries `evidence_digest` (sha256 over the
`evidence_normalized` object that is embedded in the same file, so the digest
is recomputable from the shipped artifact alone) plus the exact `build`
responses it was computed over. Two independent runs can be compared byte for
byte: `sha256:bd5d186a8c3bbaff058a70ea8ac40511cc6e25693fa06d8bc01d496b8323196d`.

**Scope of the fixed-side observation.** Both `udf-put` and `udf-get` are
answered by the info thread, so the fixed-side checks exercise mod-lua's
`validate()` (the compile/execute path used by `udf-put`) and the `udf_cask`
`.lua` allowlist. They do not independently exercise `create_state()` as used
for record-UDF invocation, and the `native.so` check proves that 8.1.1.2 stores
and registers a native module while 8.1.2.2 refuses it before writing — it is
not a weaponised `package.loadlib()` load. For this CVE the validation-time
execution path is the pre-auth path, so the demonstrated delta is the
exploitable one.

## Impact and reachability

- **Unauthenticated RCE** on Community Edition: TCP/3000 reachable ⇒ UDF
  upload ⇒ shell as `asd`, which is **root** in the official container image
  (`docker exec … id` → `uid=0(root)`).
- Enterprise/Federal with security enabled require the `udf-admin` privilege
  (`PERM_UDF_ADMIN`), so the issue is privilege escalation from a
  UDF-management role rather than pre-auth.
- Persistence: the uploaded module is written to the UDF directory and
  registered in SMD (`UDF.smd`), so it survives restarts until removed with
  `udf-remove`. Hardened mode removes the libraries but does not delete
  already-registered files; the HOL writeup recommends auditing `udf-list`
  and stray files on exposed CE nodes.
- The vulnerability is a design/configuration flaw, not memory corruption:
  there is no sanitizer signature and no crash. The machine-checkable
  observation is the command output retrieved with `udf-get`.

## Caveats

- **Fixed ≠ hard by default before 8.2.0.0.** Upgrading to 8.1.2.2 keeps the
  legacy permissive default; only the explicit knob (plus restart) closes the
  hole. Conversely, if the deployment never enables `udf-put` (e.g. the info
  port is firewalled, or `udf-admin` is tightly held), exploitation requires
  that access.
- Hardened mode removes `os`, `io`, `debug`, the `load*` family and
  `package.loadlib`, and rejects native modules/bytecode; legitimate UDFs that
  use them will break, so audit before flipping the flag.
- The stack pins specific images by digest (`…:8.1.1.2@sha256:9fab3e95d4eb…`,
  `…:8.1.2.2@sha256:a2d949adff34…`), so a re-tagged base image cannot silently
  change the evidence. No source build is possible because mod-lua is closed.
- Three target containers separate the vulnerable build, the hardened fixed
  build and the "fixed build with the default permissive Lua policy" caveat.
  They run on an `internal: true` bridge with no default route (verified: the
  host gateway and the internet are both unreachable from inside a target),
  all capabilities dropped except `DAC_OVERRIDE` (needed because `asd` runs as
  root while the UDF directory is owned by the `aerospike` user),
  `no-new-privileges`, and 2 GB / 2 CPU / 512 PID limits. A socat sidecar is
  the only container with published (ephemeral, `127.0.0.1`-bound) ports and
  the only one with an uplink.

## Suggested operator checks

```sh
asinfo -v build                      # 5.7.0.32 / 7.1.0.25 / 7.2.0.19 / 8.0.0.17 / 8.1.2.2 (or 8.2.0.0+)
asinfo -v 'udf-list'                 # unexpected modules / native blobs
```

plus `mod-lua { allow-unsafe-lua false }` in `aerospike.conf` on every node of
the older release lines, and a restart (the option is static).
