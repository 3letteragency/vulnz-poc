#!/bin/sh
set -eu

CAF="${TMPDIR:-/tmp}/mace6_overflow.caf"
VULN_LOG="${TMPDIR:-/tmp}/mace6-vuln.log"
FIXED_LOG="${TMPDIR:-/tmp}/mace6-fixed.log"

python3 gen_caf_mace6.py "$CAF"

# Vulnerable FFmpeg 8.0.3: process aborts with an ASan heap-buffer-overflow.
set +e
ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:allocator_may_return_null=1 \
  ./harness-8.0.3 "$CAF" >"$VULN_LOG" 2>&1
vuln_rc=$?
set -e
grep -q "heap-buffer-overflow" "$VULN_LOG"
grep -q "chomp6" "$VULN_LOG"
grep -q "mace.c:219" "$VULN_LOG"
echo "[+] vulnerable 8.0.3: ASan heap-buffer-overflow in chomp6 (rc=$vuln_rc)"

# Fixed FFmpeg 8.0.4: rejects the oversized nb_samples, exits cleanly.
ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:allocator_may_return_null=1 \
  ./harness-8.0.4 "$CAF" >"$FIXED_LOG" 2>&1
grep -q "packet size=715827883" "$FIXED_LOG"
grep -q "send: -1094995529" "$FIXED_LOG"
echo "[+] fixed 8.0.4: AVERROR_INVALIDDATA, no ASan report"

echo "[+] PASS: vulnerable crashes, fixed rejects"
echo "    logs: $VULN_LOG $FIXED_LOG"
