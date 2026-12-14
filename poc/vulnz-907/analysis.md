# FFmpeg 8.0.4 — silent MACE6 heap overflow

## Signal

- `vulnz.watch` signal **#907**, observed **2026-12-02T01:26:01Z**
  (`FFmpeg/FFmpeg multi-branch patch (n4.4.9, n7.1.6, n8.0.4) [stealth-sec-diff]`).
- Cross-branch tags: `n4.4.9`, `n7.1.6`, `n8.0.4`; previous tags: `n4.4.8`,
  `n7.1.5`, `n8.0.3`.
- `cve_id`: none in the signal; `meta.disclosure_links`: empty.  However, the
  bug is **CVE-2026-66039**, published 2026-07-24, with a VulnCheck advisory
  (CVSS 4.0 8.7).  FFmpeg's security page and the signal metadata did not link
  it.  This is therefore a **stable-branch backport / patch-gap** signal, not a
  true pre-disclosure stealth patch.
- The fix commit `596236ef5615f1f0352a3429617ff6d85f4a6005` is dated
  2026-06-29 on master; the release-branch backport landed in 8.0.4
  (released 2026-12-01).  The cross-branch patch event is the backport.

## CVE

- **CVE-2026-66039** (`CVE-2026-66039`), published 2026-07-24.
- VulnCheck: FFmpeg through 8.1.2, fixed in commit `aafb5c6`; crafted CAF with
  malicious `bytes_per_packet` / `frames_per_packet`; heap OOB write; could
  enable code execution.
- NVD CVSS 4.0: 8.7 (`AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H`);
  CVSS 3.1: 8.8.
- The master fix is `aafb5c6`; the 8.0.4 backport is `596236e`.

## Root cause

`libavcodec/mace.c:mace_decode_frame()` computes the output sample count with
32-bit signed arithmetic:

```c
frame->nb_samples = 3 * (buf_size << (1 - is_mace3)) / channels;
```

`buf_size` is `avpkt->size` (`int`). For MACE6 (`is_mace3 == 0`) with one
channel:

```text
buf_size = 715,827,883 (0x2AAAAAAB)
buf_size << 1 = 1,431,655,766 (0x55555556)
3 * ... = 4,294,967,298 (0x100000002) -> wraps to 2 in int32
```

`ff_get_buffer()` therefore allocates a frame for **2 samples** (ASan reports a
64-byte region). The decode loop still iterates over the whole packet:

```c
for (j = 0; j < buf_size / (channels << is_mace3); j++)
    for (k = 0; k < (1 << is_mace3); k++)
        for (l = 0; l < 3; l++) {
            ...
            chomp6(..., output, ...);   // writes output[0], output[1]
            output += 1 << (1 - is_mace3);
        }
```

For MACE6 this writes 6 samples per input byte — about **4.29 billion**
16-bit writes — starting immediately after the 64-byte buffer.

The first out-of-bounds write is at `mace.c:219` in `chomp6`:

```text
WRITE of size 2
#0 chomp6 libavcodec/mace.c:219
#1 mace_decode_frame libavcodec/mace.c:275
```

## Fix

Upstream commit `596236e` (master) / the release backport in 8.0.4:

```diff
-    frame->nb_samples = 3 * (buf_size << (1 - is_mace3)) / channels;
+    int64_t nb_samples = 3 * ((int64_t)buf_size << (1 - is_mace3)) / channels;
+    if (nb_samples > INT_MAX)
+        return AVERROR_INVALIDDATA;
+    frame->nb_samples = nb_samples;
```

The 64-bit value is 4,294,967,298, which is greater than `INT_MAX`, so the
fixed decoder rejects the packet with `AVERROR_INVALIDDATA` before allocating
the output frame.

## Trigger file

`gen_caf_mace6.py` builds a valid CAF file:

- `desc`: sample rate 22050, format `MAC6`, `bytes_per_packet = 715827883`,
  `frames_per_packet = 2`, 1 channel.
- `pakt`: one constant-size packet.
- `data`: edit-count 0 followed by 715,827,883 sparse zero bytes.

`frames_per_packet = 2` matters: `cafdec.c` clamps a packet to 4096 bytes when
`pkt_size > 0 && pkt_frames == 1`. With `frames_per_packet = 2` the demuxer
passes the full 715 MB packet to the decoder.

The file is 715,827,987 logical bytes but only ~8 KB on disk because the data
chunk is a hole.

## Reproduction result

Vulnerable 8.0.3 (ASan):

```
packet size=715827883
ERROR: AddressSanitizer: heap-buffer-overflow
WRITE of size 2 at ... thread T0
 #0 chomp6 libavcodec/mace.c:219
 #1 mace_decode_frame libavcodec/mace.c:275
0 bytes after 64-byte region
SUMMARY: AddressSanitizer: heap-buffer-overflow libavcodec/mace.c:219 in chomp6
```

Fixed 8.0.4:

```
packet size=715827883
send: -1094995529
```

(`-1094995529` is `AVERROR_INVALIDDATA`; no ASan report.)

## Exploitability

- The overflow is a sequential stream of 16-bit values, not a single
  controlled-size memcpy. The attacker controls the input bytes, and MACE's
  `chomp6` maps each input byte through lookup tables to two 16-bit output
  samples. With heap grooming, the stream can overwrite an adjacent object's
  fields (lengths, pointers, refcounts) and turn the crash into a more useful
  primitive.
- The first write is immediately after a 64-byte `AVBufferRef` data allocation
  from FFmpeg's buffer pool; the pool and the rest of the decoder's heap are
  predictable enough to attempt grooming.
- At minimum this is a remote heap-corruption / DoS in any service that decodes
  untrusted MACE6 audio. The 715 MB logical packet is the main deployment
  constraint; a service must accept a large upload or stream.
- The bug has existed since `0eea21294354` ("Add avcodec_decode_audio4()"),
  so the exposure window is long; the bug was publicly assigned CVE-2026-66039 before the stable backport.

## Files

- `fix-mace.patch` — upstream fix diff.
- `expected/vuln-asan.txt` — full ASan output.
- `expected/fixed.txt` — fixed-build output.
