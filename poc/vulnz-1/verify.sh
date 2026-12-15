#!/bin/sh
# Self-contained, fail-closed verifier.
#
#   ./verify.sh          # full lifecycle, exit 0 only on a fresh PASS
#   ./verify.sh --json   # also echo the freshly emitted result.json
#   KEEP_UP=1 ./verify.sh
#   COMPOSE_CMD="podman-compose" ./verify.sh
#
# It tears down any previous state, checks the pinned seed fixture, builds the
# pinned seed image, starts the two TeamCity servers + victim agent + probe
# client + allowlist egress proxy, runs the deterministic harness, and then
# validates the *fresh* result.json before exiting 0.
set -u

cd "$(dirname "$0")"

COMPOSE_CMD="${COMPOSE_CMD:-docker compose}"
KEEP_UP="${KEEP_UP:-0}"
JSON=0
[ "${1:-}" = "--json" ] && JSON=1

compose() { $COMPOSE_CMD "$@"; }

# A stale PASS from an earlier run must never be reused.
rm -f result.json
START_EPOCH=$(date -u +%s)

cleanup() {
  if [ "$KEEP_UP" != "1" ]; then
    compose down -v --timeout 10 >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT INT TERM

# The evidence digest is frozen in the manifest.  A run whose normalized
# observations differ is not this artifact's delta; fail closed.
EXPECTED_DIGEST=$(python3 -c 'import json;print(json.load(open("poc.json"))["verification"]["evidence_digest"])' 2>/dev/null || true)
if [ -z "$EXPECTED_DIGEST" ]; then
  echo "[-] poc.json.verification.evidence_digest is missing" >&2
  exit 1
fi

echo "[*] checking the pinned seed fixture"
if ! sha256sum -c seed/datadir.sha256 >/dev/null 2>&1; then
  echo "[-] seed/datadir does not match seed/datadir.sha256" >&2
  exit 1
fi

echo "[*] resetting any previous compose state"
compose down -v --timeout 10 >/dev/null 2>&1 || true

echo "[*] building the pinned seed image"
if ! compose build; then
  echo "[-] build failed" >&2
  exit 1
fi

echo "[*] starting the isolated stack (internal network, no published ports)"
if ! compose up -d; then
  echo "[-] compose up failed" >&2
  exit 1
fi

set +e
./test.sh
rc=$?
set -e

if [ ! -f result.json ]; then
  python3 - <<'PY'
import datetime, json
out = {
    "poc_id": "vulnz-1",
    "verifier": "verify.sh",
    "error": "test.sh did not emit result.json (stack failed to start or probe failed early)",
    "checks": [],
    "pass": False,
    "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open("result.json", "w", encoding="utf-8") as fh:
    json.dump(out, fh, indent=2)
    fh.write("\n")
PY
  rc=1
fi

python3 - "$START_EPOCH" "$EXPECTED_DIGEST" <<'PY'
import datetime, json, sys
start = int(sys.argv[1])
expected = sys.argv[2]
try:
    with open("result.json", encoding="utf-8") as fh:
        r = json.load(fh)
except Exception as exc:
    print(f"[-] result.json is not valid JSON: {exc}", file=sys.stderr)
    sys.exit(1)

checks = r.get("checks") or []
failed = [c for c in checks if c.get("status") != "pass"]
if r.get("pass") is not True or not checks or failed:
    print("[-] verify FAILED", file=sys.stderr)
    if not checks:
        print("    - result.json has no checks", file=sys.stderr)
    for c in failed:
        print(f"    - {c.get('name')}: expected {c.get('expected')} observed {c.get('observed')}", file=sys.stderr)
    sys.exit(1)

digest = r.get("evidence_digest")
if digest != expected:
    print(f"[-] evidence_digest mismatch: result={digest!r} expected={expected!r}", file=sys.stderr)
    sys.exit(1)

try:
    verified = datetime.datetime.strptime(r.get("verified_at", ""), "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=datetime.timezone.utc)
except ValueError:
    print(f"[-] result.json has no parseable verified_at: {r.get('verified_at')!r}", file=sys.stderr)
    sys.exit(1)
if verified.timestamp() < start - 2:
    print(f"[-] result.json is stale: verified_at={r.get('verified_at')} predates this run", file=sys.stderr)
    sys.exit(1)

print(f"[+] result.json: {len(checks)} checks passed (fresh run)")
print(f"[+] evidence_digest: {digest}")
print(f"[+] verified_at: {r.get('verified_at')}")
PY
check_rc=$?

if [ "$JSON" = "1" ] && [ -f result.json ]; then
  cat result.json
fi

# The harness exit code and the structured validation must both pass.
if [ "$rc" -ne 0 ] || [ "$check_rc" -ne 0 ]; then
  exit 1
fi
exit 0
