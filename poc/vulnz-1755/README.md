# NASA SBN-Client unchecked `MsgSz` stack buffer overflow (CVE-2026-151155)

Self-contained PoC for **CVE-2026-151155** (CWE-121), a stack-based buffer
overflow in NASA's Software Bus Network Client (`nasa/SBN-Client`) up to
`v1.0_cfe_6.7`.

An SBN peer sends a 7-byte SBN header (`uint16 MsgSz`, `uint8 MsgType`,
`uint32 CpuID`) claiming a payload larger than `CFE_SB_MAX_SB_MSG_SIZE`.  Both
receive paths trust `MsgSz` and pass it straight to `read(2)` with a 32 KiB
stack object as the destination:

- `recv_msg()` -> `CFE_SBN_CLIENT_ReadBytes(sockfd, msg[32768], MsgSz)`
  (non-app message types), and
- `recv_msg()` -> `ingest_app_message()` ->
  `CFE_SBN_CLIENT_ReadBytes(sockfd, msg_buffer[32768], MsgSz)` (`SBN_APP_MSG`).

Fixed upstream by commit `0ae2373` ("Fixes for reading bytes based on message
size"), which rejects `MsgSz > CFE_SBN_CLIENT_MAX_MESSAGE_SIZE` inside
`CFE_SBN_Client_ReadBytes()`.

## Quick start

```sh
cd poc/vulnz-1755
./verify.sh            # builds the image, runs both paths, writes result.json
docker build -t vulnz-1755-poc . && docker run --rm --network=none vulnz-1755-poc
```

`verify.sh` exits `0` on PASS and writes `result.json`.  Expected container
output:

```
===== vulnerable / ingest_app_message (rc=134) =====
[*] mode=recv_msg/ingest_app_message MsgType=0x03 MsgSz=65535 stack_buffer=32768 payload=32769
==7==ERROR: AddressSanitizer: stack-buffer-overflow ...
    #1 ... in CFE_SBN_CLIENT_ReadBytes src/vuln/sbn_client_utils.c:78
    #2 ... in ingest_app_message src/vuln/sbn_client_ingest.c:34
    #3 ... in recv_msg src/vuln/sbn_client.c:124
    [128, 32896) 'msg_buffer' (line 31) <== Memory access at offset 32896 overflows this variable
===== vulnerable / recv_msg heartbeat (rc=134) =====
==8==ERROR: AddressSanitizer: stack-buffer-overflow ...
    #1 ... in CFE_SBN_CLIENT_ReadBytes src/vuln/sbn_client_utils.c:78
    #2 ... in recv_msg src/vuln/sbn_client.c:131
===== fixed / ingest_app_message (rc=0) =====
CFE_SBN_Client_ReadBytes: MsgSz (65535) > CFE_SBN_CLIENT_MAX_MESSAGE_SIZE (3276
CFE_SBN_Client_ReadBytes returned a bad status = 0xCA000003
===== fixed / recv_msg heartbeat (rc=0) =====
CFE_SBN_Client_ReadBytes: MsgSz (65535) > CFE_SBN_CLIENT_MAX_MESSAGE_SIZE (3276
[+] recv_msg returned 0xCA000003
[+] PASS: vulnerable crashes on both paths, fixed rejects both
```

## What is here

| Path | Purpose |
|---|---|
| `Dockerfile` | builds the vulnerable + fixed objects with AddressSanitizer |
| `harness.c` | socketpair peer: queues an SBN header with `MsgSz=0xFFFF` and calls `recv_msg()` |
| `run.sh` | runs both receive paths on both builds, checks the delta |
| `verify.sh` | builds/runs the container, emits `result.json`, nonzero on FAIL |
| `shim/` | cFE 6.7 / SBN 1.11 compatible headers (types, constants, `Pack_*`/`Unpack_*`) |
| `src/vuln/` | unmodified `fsw/src` from tag `v1.0_cfe_6.7` (`8ab0cfb`) |
| `src/fixed/` | unmodified `fsw/src` from fix commit `0ae2373` |
| `fix-sbn_client.patch` | upstream `fsw/src` diff, `v1.0_cfe_6.7` -> `0ae2373` |
| `expected/` | captured vulnerable ASan reports and fixed rejections |
| `analysis.md` | root cause, reachability, fix, determinism notes |

Only four translation units are compiled: `sbn_client.c`,
`sbn_client_ingest.c`, `sbn_client_utils.c`, `sbn_client_logger.c`.  The other
files in `src/*/` are the rest of the pinned `fsw/src` snapshot, kept verbatim
for reference.

## Determinism notes

- The harness queues `MsgSz = 0xFFFF` in the header but only
  `32768 + 1` payload bytes.  The vulnerable code asks `read(2)` for 65535
  bytes; the kernel writes the 32769 queued bytes into the 32 KiB stack
  object, and ASan flags the first byte past the object.  Queuing the full
  65535 bytes physically overwrites the rest of the stack frame before the
  sanitizer's post-`read` check runs, which makes the abort itself
  non-deterministic; capping the surplus keeps the report stable.
- Binaries are linked `-no-pie`.  On hosts with `vm.mmap_rnd_bits=32`
  (Ubuntu 24.04 default) PIE + ASan intermittently fails during shadow-memory
  setup and emits `AddressSanitizer:DEADLYSIGNAL` before `main`.  `-no-pie`
  removes that source of flakiness (20/20 clean on the build host).
- `run.sh` sets `ulimit -c 0`; `result.json.evidence_digest` is computed over
  normalized observations only (no addresses, PIDs or timestamps).

## At a glance

- CVE: **CVE-2026-151155** (VulnCheck CNA, CVSS 9.2, CWE-121).
- Vulnerable: `nasa/SBN-Client` `v1.0_cfe_6.7` and earlier (only tag in repo).
- Fixed: commit `0ae2373375d46b7348e1c861d255616f6eadaa75` (2026-04-22); no
  release tag exists after the fix at time of writing.
- Constraint: `CFE_SB_MAX_SB_MSG_SIZE` is 32768 in the cFE 6.7 sample mission
  configuration (`CFE_MISSION_SB_MAX_SB_MSG_SIZE`), while `MsgSz` is a `uint16`
  — so a peer can claim 32769..65535 bytes.
- Impact: remote stack out-of-bounds write in the SBN client receive task;
  crash is demonstrated, code execution is **not** demonstrated.
