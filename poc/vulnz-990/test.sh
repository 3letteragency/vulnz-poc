#!/bin/sh
set -eu

VULN="${VULN:-http://127.0.0.1:18081}"
FIXED="${FIXED:-http://127.0.0.1:18082}"

code() { curl -sS -o /dev/null -w '%{http_code}' -u "$1" "$2/protected"; }

wait_up() {
  i=0
  while [ "$i" -lt 60 ]; do
    if curl -sS -o /dev/null "$1/protected" 2>/dev/null; then return 0; fi
    i=$((i+1)); sleep 1
  done
  echo "[-] $1 did not become ready" >&2
  return 1
}

wait_up "$VULN"
wait_up "$FIXED"

vuln_empty=$(code 'alice:' "$VULN")
vuln_secret=$(code 'alice:secret' "$VULN")
vuln_wrong=$(code 'alice:wrong' "$VULN")
fixed_empty=$(code 'alice:' "$FIXED")
fixed_secret=$(code 'alice:secret' "$FIXED")
fixed_wrong=$(code 'alice:wrong' "$FIXED")

echo "vulnerable 3.6.1: alice:(empty)=$vuln_empty alice:secret=$vuln_secret alice:wrong=$vuln_wrong"
echo "fixed      3.6.2: alice:(empty)=$fixed_empty alice:secret=$fixed_secret alice:wrong=$fixed_wrong"

[ "$vuln_empty" = "200" ]
[ "$vuln_secret" = "200" ]
[ "$vuln_wrong" = "401" ]
[ "$fixed_empty" = "401" ]
[ "$fixed_secret" = "200" ]
[ "$fixed_wrong" = "401" ]
echo "[+] PASS: empty-password bind authenticates only on 3.6.1"
