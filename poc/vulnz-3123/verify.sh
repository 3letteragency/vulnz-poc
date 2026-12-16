#!/bin/sh
# Deterministic verification for CVE-2026-55756 (Aerospike CE Lua UDF sandbox
# escape).  Builds the pinned target images, starts the isolated stack, drives
# the info-protocol trigger from the host, writes result.json and exits
# non-zero on FAIL.
#
#   ./verify.sh            # human readable run, writes result.json
#   ./verify.sh --json     # same (result.json is always machine readable)
#   KEEP=1 ./verify.sh     # leave the compose stack running for inspection
#
# Requires: docker (compose v2), python3.  No host mounts, no host network,
# no privileged containers, no host port apart from an ephemeral loopback one.
#
# Captured evidence lives in expected/*.txt (not .log: the repo .gitignore and
# backfill/publish.py both drop *.log, which would silently strip the evidence
# from a published package).
set -u
cd "$(dirname "$0")"

PROJECT="vulnz-3123"
COMPOSE="docker compose -p $PROJECT"
LOGDIR="expected"
KEEP="${KEEP:-0}"
ERRLOG="${TMPDIR:-/tmp}/vulnz-3123-poc-client.err"

mkdir -p "$LOGDIR"

cleanup() {
	rm -f "$ERRLOG"
	if [ "$KEEP" = "1" ]; then
		echo "[i] KEEP=1 - leaving stack '$PROJECT' running"
		return
	fi
	$COMPOSE down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
	printf '%s\n' "$1" | tee "$LOGDIR/verify.txt"
	printf '{\n  "poc_id": "vulnz-3123",\n  "verifier": "verify.sh",\n  "pass": false,\n  "error": "%s"\n}\n' \
		"$2" > result.json
	exit 1
}

# Always start from a clean project so ports, volumes and UDF files are fresh.
$COMPOSE down -v --remove-orphans >/dev/null 2>&1 || true

echo "[*] building target images (aerospike-server 8.1.1.2 / 8.1.2.2, digest-pinned)"
if ! $COMPOSE build >"$LOGDIR/build.txt" 2>&1; then
	tail -n 40 "$LOGDIR/build.txt"
	fail "[-] FAIL: image build failed (see expected/build.txt)" "build_failed"
fi

echo "[*] starting isolated stack (vulnerable, fixed, fixed-stock)"
if ! timeout 300 $COMPOSE up -d --wait --wait-timeout 180 \
		>"$LOGDIR/up.txt" 2>&1; then
	tail -n 40 "$LOGDIR/up.txt"
	fail "[-] FAIL: targets did not become healthy (see expected/up.txt)" "startup_failed"
fi

port_of() {
	# $1 = container port on the socat sidecar (3000 vulnerable, 3001 fixed,
	# 3002 fixed-stock).  Output "127.0.0.1:32768" -> "32768".
	$COMPOSE port proxy "$1" 2>/dev/null | sed -e 's/.*://' -e 's/[^0-9].*//'
}

VULN_PORT=$(port_of 3000)
FIXED_PORT=$(port_of 3001)
STOCK_PORT=$(port_of 3002)

if [ -z "$VULN_PORT" ] || [ -z "$FIXED_PORT" ] || [ -z "$STOCK_PORT" ]; then
	fail "[-] FAIL: could not resolve published info ports" "port_lookup_failed"
fi

echo "[*] running trigger: unauthenticated udf-put over the info protocol"
echo "    vulnerable=127.0.0.1:$VULN_PORT fixed=127.0.0.1:$FIXED_PORT fixed-stock=127.0.0.1:$STOCK_PORT"

set +e
python3 poc.py \
	--host 127.0.0.1 \
	--vulnerable-port "$VULN_PORT" \
	--fixed-port "$FIXED_PORT" \
	--fixed-stock-port "$STOCK_PORT" \
	>result.json 2>"$ERRLOG"
rc=$?
set -e

# Capture the server-side evidence (including the udf-put validation errors and
# the sandbox warning emitted by the fixed-stock node) before tearing down.
$COMPOSE logs --no-color vulnerable >"$LOGDIR/vulnerable.txt" 2>&1
$COMPOSE logs --no-color fixed >"$LOGDIR/fixed.txt" 2>&1
$COMPOSE logs --no-color fixed-stock >"$LOGDIR/fixed-stock.txt" 2>&1

cat result.json

{
	echo "# verify.sh transcript $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "# host ports: vulnerable=$VULN_PORT fixed=$FIXED_PORT fixed-stock=$STOCK_PORT"
	echo "# poc.py exit code: $rc"
	echo
	echo "## poc.py result.json"
	cat result.json
	echo
	echo "## client stderr"
	cat "$ERRLOG" 2>/dev/null
} >"$LOGDIR/verify.txt"

if [ "$rc" -ne 0 ]; then
	echo "[-] FAIL: vulnerable/fixed delta not observed (result.json pass=false)"
	exit 1
fi

grep -q '"pass": true' result.json || {
	echo "[-] FAIL: result.json does not report pass=true"
	exit 1
}

echo "[+] PASS: unauth os.execute/io.popen through udf-put on 8.1.1.2;"
echo "    refused by 8.1.2.2 with mod-lua { allow-unsafe-lua false }"
exit 0
