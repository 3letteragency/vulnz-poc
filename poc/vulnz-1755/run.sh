#!/bin/sh
# Exercise both unvalidated-MsgSz receive paths against the pinned vulnerable
# and fixed SBN-Client objects.  Prints machine-matchable marker lines.
set -u

ulimit -c 0 2>/dev/null || true

ASAN_OPTS="abort_on_error=1:detect_leaks=0"
VULN_APP=/tmp/vuln-app.log
VULN_HB=/tmp/vuln-hb.log
FIX_APP=/tmp/fixed-app.log
FIX_HB=/tmp/fixed-hb.log

set +e
ASAN_OPTIONS="$ASAN_OPTS" ./harness-vuln app       >"$VULN_APP" 2>&1
rc_vuln_app=$?
ASAN_OPTIONS="$ASAN_OPTS" ./harness-vuln heartbeat >"$VULN_HB"  2>&1
rc_vuln_hb=$?
set -e

ASAN_OPTIONS="$ASAN_OPTS" ./harness-fixed app       >"$FIX_APP" 2>&1
rc_fix_app=$?
ASAN_OPTIONS="$ASAN_OPTS" ./harness-fixed heartbeat >"$FIX_HB"  2>&1
rc_fix_hb=$?
set -e

echo "===== vulnerable / ingest_app_message (rc=$rc_vuln_app) ====="
cat "$VULN_APP"
echo "===== vulnerable / recv_msg heartbeat (rc=$rc_vuln_hb) ====="
cat "$VULN_HB"
echo "===== fixed / ingest_app_message (rc=$rc_fix_app) ====="
cat "$FIX_APP"
echo "===== fixed / recv_msg heartbeat (rc=$rc_fix_hb) ====="
cat "$FIX_HB"

ok=1
if [ "$rc_vuln_app" -ne 0 ] \
   && grep -q "ERROR: AddressSanitizer: stack-buffer-overflow" "$VULN_APP" \
   && grep -q "in CFE_SBN_CLIENT_ReadBytes" "$VULN_APP" \
   && grep -q "in ingest_app_message" "$VULN_APP"; then
  echo "[+] vulnerable ingest_app_message: ASan stack-buffer-overflow (rc=$rc_vuln_app)"
else
  echo "[-] vulnerable ingest_app_message: expected ASan stack-buffer-overflow"
  ok=0
fi

if [ "$rc_vuln_hb" -ne 0 ] \
   && grep -q "ERROR: AddressSanitizer: stack-buffer-overflow" "$VULN_HB" \
   && grep -q "in CFE_SBN_CLIENT_ReadBytes" "$VULN_HB" \
   && grep -q "in recv_msg" "$VULN_HB"; then
  echo "[+] vulnerable recv_msg: ASan stack-buffer-overflow (rc=$rc_vuln_hb)"
else
  echo "[-] vulnerable recv_msg: expected ASan stack-buffer-overflow"
  ok=0
fi

if [ "$rc_fix_app" -eq 0 ] \
   && ! grep -q "AddressSanitizer" "$FIX_APP" \
   && grep -q "CFE_SBN_Client_ReadBytes: MsgSz (65535) > CFE_SBN_CLIENT_MAX_MESSAGE_SIZE" "$FIX_APP" \
   && grep -q "CFE_SBN_Client_ReadBytes returned a bad status = 0xCA000003" "$FIX_APP"; then
  echo "[+] fixed ingest_app_message: oversized MsgSz rejected, no ASan report (rc=$rc_fix_app)"
else
  echo "[-] fixed ingest_app_message: expected clean MsgSz rejection"
  ok=0
fi

if [ "$rc_fix_hb" -eq 0 ] \
   && ! grep -q "AddressSanitizer" "$FIX_HB" \
   && grep -q "CFE_SBN_Client_ReadBytes: MsgSz (65535) > CFE_SBN_CLIENT_MAX_MESSAGE_SIZE" "$FIX_HB" \
   && grep -q "recv_msg returned 0xCA000003" "$FIX_HB"; then
  echo "[+] fixed recv_msg: oversized MsgSz rejected, no ASan report (rc=$rc_fix_hb)"
else
  echo "[-] fixed recv_msg: expected clean MsgSz rejection"
  ok=0
fi

if [ "$ok" -eq 1 ]; then
  echo "[+] PASS: vulnerable crashes on both paths, fixed rejects both"
  exit 0
fi
echo "[-] FAIL"
exit 1
