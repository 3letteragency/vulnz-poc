#!/bin/sh
# Self-contained verifier for vulnz-734 (CVE-2026-111006, grafana/grafana).
#
#   ./verify.sh          # start the four pinned Grafana servers, run the
#                        # harness, write result.json, exit 0 only on PASS
#   ./verify.sh --json   # also echo the freshly written result.json
#   KEEP_UP=1 ./verify.sh
#   COMPOSE_CMD="podman-compose" ./verify.sh
#
# Nothing from a previous run is reused: result.json is deleted first, the
# stack is torn down with volumes, and every server runs from a tmpfs data
# directory.  The evidence_digest frozen in poc.json must match the freshly
# observed (timestamp-free) observations.
set -u

cd "$(dirname "$0")"

COMPOSE_CMD="${COMPOSE_CMD:-docker compose}"
KEEP_UP="${KEEP_UP:-0}"
JSON=0
[ "${1:-}" = "--json" ] && JSON=1

compose() { $COMPOSE_CMD "$@"; }

LOG_DIR="${TMPDIR:-/tmp}/vulnz-734"
mkdir -p "$LOG_DIR" || exit 1
HARNESS_JSON="$LOG_DIR/harness.json"
HARNESS_LOG="$LOG_DIR/harness.log"

rm -f result.json "$HARNESS_JSON" "$HARNESS_LOG"
START_EPOCH=$(date -u +%s)

cleanup() {
  if [ "$KEEP_UP" != "1" ]; then
    compose down -v --timeout 15 >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT INT TERM

EXPECTED_DIGEST=$(python3 -c 'import json;print(json.load(open("poc.json"))["verification"]["evidence_digest"])' 2>/dev/null || true)
if [ -z "$EXPECTED_DIGEST" ]; then
  echo "[-] poc.json.verification.evidence_digest is missing or unreadable" >&2
  exit 1
fi

fail_closed() {
  # Emit a machine-readable failure instead of leaving no result.json behind.
  python3 - "$1" <<'PY'
import datetime, json, sys
out = {
    "poc_id": "vulnz-734",
    "verifier": "verify.sh",
    "observations": {},
    "checks": [],
    "pass": False,
    "error": sys.argv[1],
    "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open("result.json", "w", encoding="utf-8") as fh:
    json.dump(out, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
  echo "[-] $1" >&2
  exit 1
}

command -v docker >/dev/null 2>&1 || fail_closed "docker is not available"
command -v python3 >/dev/null 2>&1 || fail_closed "python3 is not available"

echo "[*] resetting any previous compose state"
compose down -v --timeout 15 >/dev/null 2>&1 || true

echo "[*] starting grafana 13.0.14 / 13.0.15 servers (internal network, no published ports)"
if ! compose up -d --no-build vuln fixed vuln-verify fixed-verify; then
  fail_closed "compose up failed (are the pinned images available?)"
fi

echo "[*] waiting for /api/health on all four servers"
ready=0
i=0
while [ "$i" -lt 90 ]; do
  ready=1
  for svc in vuln fixed vuln-verify fixed-verify; do
    cid=$(compose ps -q "$svc" 2>/dev/null)
    if [ -z "$cid" ]; then
      ready=0
      continue
    fi
    state=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid" 2>/dev/null)
    [ "$state" = "healthy" ] || ready=0
  done
  [ "$ready" = "1" ] && break
  i=$((i + 1))
  sleep 2
done
if [ "$ready" != "1" ]; then
  compose ps >&2 || true
  fail_closed "targets did not become healthy within 180s"
fi

echo "[*] running harness (poc.py streamed over stdin, no bind mounts)"
compose run --rm -T --no-deps harness <poc.py >"$HARNESS_JSON" 2>"$HARNESS_LOG"
rc=$?
cat "$HARNESS_LOG"

python3 - "$HARNESS_JSON" "$HARNESS_LOG" "$EXPECTED_DIGEST" "$rc" "$START_EPOCH" <<'PY'
import datetime, json, os, sys

harness_path, log_path, expected, rc, start = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])

def write(result):
    result["verifier"] = "verify.sh"
    result["verified_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open("result.json", "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return result

def fail(msg):
    print("[-] verify FAILED: " + msg, file=sys.stderr)
    try:
        with open(harness_path, encoding="utf-8") as fh:
            partial = json.load(fh)
    except Exception:
        partial = {}
    partial.setdefault("poc_id", "vulnz-734")
    partial["pass"] = False
    partial["error"] = msg
    write(partial)
    sys.exit(1)

if not os.path.exists(harness_path):
    fail("harness produced no output")
try:
    with open(harness_path, encoding="utf-8") as fh:
        r = json.load(fh)
except Exception as exc:
    tail = ""
    try:
        tail = open(log_path, encoding="utf-8", errors="replace").read()[-800:]
    except OSError:
        pass
    fail("harness stdout is not valid JSON (%s); log tail: %s" % (exc, tail))

checks = r.get("checks") or []
if not checks:
    fail("result has no checks")
failed = [c for c in checks if c.get("status") != "pass"]
if r.get("pass") is not True or failed:
    for c in failed:
        print("    - %s: expected %s observed %s" % (c.get("name"), c.get("expected"), c.get("observed")), file=sys.stderr)
    fail("%d/%d checks failed (harness rc=%d)" % (len(failed), len(checks), rc))

digest = r.get("evidence_digest")
if digest != expected:
    fail("evidence_digest mismatch: result=%r expected=%r" % (digest, expected))

write(r)
print("[+] result.json: %d checks passed (fresh run)" % len(checks))
print("[+] evidence_digest: %s" % digest)
PY
check_rc=$?

if [ "$JSON" = "1" ] && [ -f result.json ]; then
  cat result.json
fi

if [ "$rc" -ne 0 ] || [ "$check_rc" -ne 0 ]; then
  exit 1
fi
exit 0
