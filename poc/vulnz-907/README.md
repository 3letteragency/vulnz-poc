# FFmpeg MACE6 heap-buffer-overflow PoC (8.0.3 → 8.0.4)

A self-contained, containerised PoC for **CVE-2026-66039**, the FFmpeg MACE6
sample-count overflow fixed in 8.0.4 (and backported to 7.1.6 / 4.4.9).

The vulnz.watch signal was flagged as `[stealth-sec-diff]`, but the issue had
already been assigned CVE-2026-66039 (published 2026-07-24).  This package is a
stable-branch **backport/patch-gap** PoC, and is also a useful test of the
CVE-by-commit enrichment step in the prompt.

## Quick start

```sh
podman build -t ffmpeg-mace-poc .
podman run --rm ffmpeg-mace-poc
# or: docker build -t ffmpeg-mace-poc . && docker run --rm ffmpeg-mace-poc
```

Expected:

```
[+] vulnerable 8.0.3: ASan heap-buffer-overflow in chomp6 (rc=134)
[+] fixed 8.0.4: AVERROR_INVALIDDATA, no ASan report
[+] PASS: vulnerable crashes, fixed rejects
```

## What is here

| Path | Purpose |
|---|---|
| `Dockerfile` | builds FFmpeg 8.0.3 + 8.0.4 (`caf` demuxer, `mace6` decoder) with ASan |
| `harness.c` | libavformat/libavcodec harness; opens the CAF, reads one packet, decodes |
| `gen_caf_mace6.py` | generates the crafted CAF; the 715 MB data chunk is sparse |
| `run.sh` | runs vulnerable + fixed harnesses and checks the ASan signature |
| `build.sh` | non-container local build helper |
| `fix-mace.patch` | upstream fix commit `596236e` (`avcodec/mace: reject sample counts that overflow int`) |
| `expected/vuln-asan.txt` | captured ASan report |
| `expected/fixed.txt` | captured fixed-build output |
| `analysis.md` | root cause, timeline, reachability, exploitability notes |

## At a glance

- CVE: **CVE-2026-66039** (published 2026-07-24; CVSS 4.0 8.7, VulnCheck).
- Vulnerable: FFmpeg 8.0.3 and earlier (MACE decoder inherited from 2012).
- Fixed: FFmpeg 8.0.4, 7.1.6, 4.4.9 (and newer branches with the backport).
- Primitive: 32-bit `frame->nb_samples` overflow → 64-byte output buffer →
  sequential 16-bit heap writes far past the allocation.
- PoC file: a valid CAF with one MACE6 packet of 715,827,883 bytes and
  `frames_per_packet=2`.
- The CAF is sparse on disk (~8 KB actual), so the repository stays small.

The PoC targets the **decoder**. Any application that decodes untrusted MACE6
audio through libavcodec (media servers, upload scanners, thumbnailers,
conversion pipelines, players) is in scope. The 715 MB logical packet is the
main reachability caveat; a service must accept a large file or stream.
