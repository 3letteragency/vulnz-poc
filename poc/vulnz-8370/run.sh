#!/bin/sh
# Run the CVE-2026-149818 experiment against one pinned grpcio build.
#
#   run.sh <grpcio-version> <outdir>
#
# Phase 1  raw HTTP/2 request with a non-UTF-8 :path, then health probes
# Phase 2  same request through the gRPC Python client, then health probes
# Phase 3  in-process RPCState lifetime probe (the root cause)
#
# The report is printed on stdout as one JSON document; the per-mode outputs
# and server logs are left in <outdir>.
set -u

VERSION="${1:?usage: run.sh <version> <outdir>}"
OUT="${2:-/tmp/out}"
HARNESS="${HARNESS:-/poc/harness.py}"
export PYTHONPATH="/opt/grpcio/${VERSION}:/opt/grpcio/deps"
mkdir -p "$OUT" || exit 90

log() { echo "[run.sh] $*" >&2; }

wait_listening() {
    port="$1"
    logfile="$2"
    i=0
    while [ "$i" -lt 400 ]; do
        if grep -q '"event": "listening"' "$logfile" 2>/dev/null; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.05
    done
    log "server on port $port did not start"
    return 1
}

stop_server() {
    pid="$1"
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null
    fi
    i=0
    while [ "$i" -lt 100 ] && kill -0 "$pid" 2>/dev/null; do
        i=$((i + 1))
        sleep 0.05
    done
    kill -KILL "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
}

# --------------------------------------------------------------- phase 1
# unauthenticated raw HTTP/2 request, no client library involved
PORT_RAW=50051
python3 "$HARNESS" serve --port "$PORT_RAW" > "$OUT/server_raw.log" 2>&1 &
SRV=$!
wait_listening "$PORT_RAW" "$OUT/server_raw.log" || exit 90

python3 "$HARNESS" health --target "127.0.0.1:$PORT_RAW" \
    --out "$OUT/health_pre.json" > /dev/null 2>&1
HEALTH_PRE=$?
python3 "$HARNESS" raw --target "127.0.0.1:$PORT_RAW" \
    --out "$OUT/raw.json" > /dev/null 2>&1
RAW=$?
sleep 0.5
python3 "$HARNESS" health --target "127.0.0.1:$PORT_RAW" \
    --out "$OUT/health_post.json" > /dev/null 2>&1
HEALTH_POST=$?
sleep 0.5
stop_server "$SRV"
SRV_EXIT=$?

# --------------------------------------------------------------- phase 2
# same request via the gRPC Python client on a second server instance
PORT_LIB=50052
python3 "$HARNESS" serve --port "$PORT_LIB" > "$OUT/server_lib.log" 2>&1 &
SRV2=$!
wait_listening "$PORT_LIB" "$OUT/server_lib.log" || exit 91

python3 "$HARNESS" attack --target "127.0.0.1:$PORT_LIB" \
    --out "$OUT/attack.json" > /dev/null 2>&1
ATTACK=$?
sleep 0.5
stop_server "$SRV2"
SRV2_EXIT=$?

# --------------------------------------------------------------- phase 3
# root cause: who keeps the request-call RPCState alive
python3 "$HARNESS" uaf --out "$OUT/uaf.json" > /dev/null 2>&1
UAF=$?

# --------------------------------------------------------------- report
python3 - "$VERSION" "$OUT" "$HEALTH_PRE" "$RAW" "$HEALTH_POST" "$SRV_EXIT" \
          "$ATTACK" "$SRV2_EXIT" "$UAF" <<'PY'
import hashlib
import json
import os
import sys

(version, out, hp, raw, hpost, srv_exit,
 attack, srv2_exit, uaf_exit) = sys.argv[1:10]


def load(name):
    try:
        with open(os.path.join(out, name)) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def logtext(name):
    try:
        with open(os.path.join(out, name)) as fh:
            return fh.read()
    except OSError:
        return ""


report = {
    "grpcio_version_requested": version,
    "raw": load("raw.json"),
    "health_pre": load("health_pre.json"),
    "health_post": load("health_post.json"),
    "attack": load("attack.json"),
    "uaf": load("uaf.json"),
    "exit_codes": {
        "raw": int(raw),
        "health_pre": int(hp),
        "health_post": int(hpost),
        "server_raw": int(srv_exit),
        "attack": int(attack),
        "server_lib": int(srv2_exit),
        "uaf": int(uaf_exit),
    },
    "logs": {
        "server_raw.log": logtext("server_raw.log"),
        "server_lib.log": logtext("server_lib.log"),
    },
}
report["log_digests"] = {
    name: hashlib.sha256(text.encode()).hexdigest()
    for name, text in report["logs"].items()
}

with open(os.path.join(out, "report.json"), "w") as fh:
    json.dump(report, fh, indent=1, sort_keys=True)
    fh.write("\n")
print(json.dumps(report, indent=1, sort_keys=True))
PY
