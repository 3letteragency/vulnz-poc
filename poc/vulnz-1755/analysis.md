# CVE-2026-151155 — SBN-Client unchecked `MsgSz` stack overflow

## Summary

NASA's SBN Client (SBNC) lets an external process talk to a cFS Software Bus
through the Software Bus Network.  The client's receive task reads a 7-byte SBN
header from its TCP peer, unpacks `MsgSz` (a `uint16`) and then reads `MsgSz`
bytes into a fixed-size stack buffer without ever comparing `MsgSz` with the
buffer size.

Affected code at tag `v1.0_cfe_6.7` (`8ab0cfb`):

`fsw/src/sbn_client.c`
```c
unsigned char msg[CFE_SB_MAX_SB_MSG_SIZE];      /* 32768 */
...
Unpack_Init(&Unpack, sbn_hdr_buffer, SBN_PACKED_HDR_SZ);
Unpack_UInt16(&Unpack, &MsgSz);                 /* attacker controlled */
Unpack_UInt8(&Unpack, &MsgType);
...
case SBN_HEARTBEAT_MSG:
    status = CFE_SBN_CLIENT_ReadBytes(sockfd, msg, MsgSz);   /* no bound */
```

`fsw/src/sbn_client_ingest.c`
```c
unsigned char msg_buffer[CFE_SB_MAX_SB_MSG_SIZE];            /* 32768 */
status = CFE_SBN_CLIENT_ReadBytes(SockFd, msg_buffer, MsgSz); /* no bound */
```

`fsw/src/sbn_client_utils.c`
```c
while (total_bytes_recd != MsgSz) {
    bytes_received = read(sockfd, msg_buffer + total_bytes_recd,
                          MsgSz - total_bytes_recd);         /* writes MsgSz */
```

`CFE_SBN_CLIENT_MAX_MESSAGE_SIZE` is `CFE_SB_MAX_SB_MSG_SIZE`
(`fsw/src/sbn_client_defs.h`), which is
`CFE_MISSION_SB_MAX_SB_MSG_SIZE` = **32768** in the cFE 6.7 sample mission
configuration.  `SBN_MsgSz_t` is `uint16` (SBN 1.11), so a peer can claim any
value from 32769 to 65535 and make the client write 1..32767 bytes past the
stack object.

CWE-121 / stack-based buffer overflow.  The CVE record (VulnCheck CNA) rates it
CVSS 9.2 and names `recv_msg()` and `ingest_app_message()`.

## Wire format

SBN 1.11 packed header (`SBN_PACKED_HDR_SZ = 2 + 1 + 4 = 7`), network order:

| offset | size | field |
|---|---|---|
| 0 | 2 | `MsgSz` (payload bytes) |
| 2 | 1 | `MsgType` (`0x03` = `SBN_APP_MSG`, `0xA0` = `SBN_HEARTBEAT_MSG`) |
| 3 | 4 | `CpuID` |

`MsgSz` counts the payload that follows the header.  Nothing in the receive
path checks it against `CFE_SB_MAX_SB_MSG_SIZE`; the only check in the tree was
on the *send* side (`sbn_client_wrappers.c`).

## Fix

Commit `0ae2373375d46b7348e1c861d255616f6eadaa75` (merge of PR #12, 2026-04-22)
adds the missing bound in `CFE_SBN_Client_ReadBytes()` (renamed from
`CFE_SBN_CLIENT_ReadBytes`):

```c
if (MsgSz > CFE_SBN_CLIENT_MAX_MESSAGE_SIZE) {
    log_message("CFE_SBN_Client_ReadBytes: MsgSz (%u) > CFE_SBN_CLIENT_MAX_MESSAGE_SIZE (%u)",
                MsgSz, CFE_SBN_CLIENT_MAX_MESSAGE_SIZE);
    return CFE_SBN_CLIENT_BAD_ARGUMENT;
}
```

The fix also collapses the duplicated switch cases and routes
`SBN_HEARTBEAT_MSG` through the checked function.  The full upstream diff for
`fsw/src` is in `fix-sbn_client.patch`.

## Reachability

- SBNC connects to an SBN peer (`SBN_CLIENT_IP_ADDR` / `SBN_CLIENT_PORT`, default
  `127.0.0.1:1234`, `fsw/src/sbn_client_defs.h`) and runs a receive thread
  (`SBN_Client_ReceiveMinder`) that calls `recv_msg()` for every SBN header.
- Anything that can speak to that TCP endpoint - a compromised SBN peer, a
  MITM on the SBN link, or a local process that wins the port - controls the
  header.  No authentication or length validation exists in the protocol.
- The client is documented as a ground/standalone library ("not intended for
  flight software"), which bounds the deployment impact but not the bug.

## PoC construction

`harness.c` builds a `socketpair(AF_UNIX, SOCK_STREAM)` pair, queues

```
[7-byte header: MsgSz=0xFFFF, MsgType=APP|HEARTBEAT, CpuID=2]
[32768 + 1 payload bytes]
```

and calls the unmodified `recv_msg(fd)` - exactly the entry point the receive
thread uses.  Two invocations cover both vulnerable frames:

| invocation | path | ASan frame |
|---|---|---|
| `harness-vuln app` | `recv_msg` -> `ingest_app_message` | `msg_buffer` in `sbn_client_ingest.c:31` |
| `harness-vuln heartbeat` | `recv_msg` | `msg` in `sbn_client.c:89` |

Builds:

- `src/vuln/` - `fsw/src` at tag `v1.0_cfe_6.7` (`8ab0cfb`, 2023-02-02).
- `src/fixed/` - `fsw/src` at `0ae2373` (2026-04-22).
- Both compiled with `gcc -no-pie -fsanitize=address -fno-omit-frame-pointer
  -g -O1` and the same `shim/` headers.

### Why the shim

The upstream Makefile expects a full cFE 6.7 / OSAL / PSP / SBN 1.11 source
tree plus generated mission configuration (`cfe_defs/` is empty in the
repository).  `shim/` reproduces only the declarations the four compiled
translation units use:

- `common_types.h`: cFE primitive types, `OS_SUCCESS`, `OS_MAX_API_NAME`.
- `sbn_interfaces.h`: `CFE_SB_*` types from cFE 6.7 (`cfe_sb.h`, `ccsds.h`),
  `CFE_SUCCESS`/`CFE_SB_BAD_ARGUMENT`, `CFE_SB_MAX_SB_MSG_SIZE = 32768`
  (`sample_mission_cfg.h`), SBN 1.11 `SBN_MsgSz_t`, `SBN_PACKED_HDR_SZ` and
  message-type constants (`sbn_interfaces.h`, `sbn_constants.h` at
  `ea45ea4`).
- `sbn_pack.h`: the `Pack_*`/`Unpack_*` inline helpers from SBN 1.11.

No line of `src/vuln/` or `src/fixed/` is modified.

## Observed result

Vulnerable (`MsgSz = 65535`, 32769 bytes queued):

```
WRITE of size 32769 ... in __interceptor_read
  #1 CFE_SBN_CLIENT_ReadBytes src/vuln/sbn_client_utils.c:78
  #2 ingest_app_message       src/vuln/sbn_client_ingest.c:34   (or recv_msg)
  [128, 32896) 'msg_buffer' ... overflow
```

The kernel writes 32769 bytes into the 32768-byte object; the first byte past
the object (`offset 32896`) is in ASan's right redzone, hence
`stack-buffer-overflow`.  The process dies with `SIGABRT` (rc 134).

Fixed:

```
CFE_SBN_Client_ReadBytes: MsgSz (65535) > CFE_SBN_CLIENT_MAX_MESSAGE_SIZE (3276
CFE_SBN_Client_ReadBytes returned a bad status = 0xCA000003
```

No payload byte is read; `ingest_app_message` logs and returns, and
`recv_msg` returns `CFE_SUCCESS` (app) or `0xCA000003` (heartbeat).  rc 0, no
ASan report.

## Impact and limits

- Demonstrated: remote stack out-of-bounds write from an SBN header,
  attacker-controlled length up to 65535 (32767 bytes beyond the object).
- Not demonstrated: code execution.  A full 32767-byte overwrite lands on the
  caller's saved frame; whether that is exploitable depends on the target
  build (canaries, stack layout, cFE task stack).  The PoC only claims a
  crash/overflow.
- `memcpy(PipeTbl[i].Messages[...], msg_buffer, MsgSz)` in
  `ingest_app_message` is a second over-read/over-write once a pipe is
  subscribed; the harness leaves `PipeTbl` empty, so the crash happens earlier
  in `read(2)`.

## Notes on determinism

- Only one byte is queued past the buffer, so the physical overwrite cannot
  clobber unrelated stack state before ASan's post-`read` check.  Queuing the
  full 65535 bytes corrupted the abort path itself (~1 in 5 runs hung or
  spammed `DEADLYSIGNAL` on the build host).
- `-no-pie` avoids an unrelated ASan startup failure seen on hosts with
  `vm.mmap_rnd_bits=32`.
- The container has no network, no capabilities, no host mounts and
  `ulimit -c 0` so a crash cannot stall on a host core-dump helper.
