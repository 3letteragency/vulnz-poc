#!/bin/sh
# vulnz-350 — deterministic vulnerable/fixed verification.
#
#   ./verify.sh          # build + run, human log, writes result.json
#   ./verify.sh --json   # same, then prints result.json
#
# The container is rebuilt from this directory, started with no network, no
# capabilities and no host mounts.  It runs poc.py, which starts a real
# clickhouse-server of each pinned build in turn, drives one SQL scenario over
# the HTTP interface and prints machine observations.  This script turns those
# observations into result.json and exits non-zero on any failure.
#
# expected/build.txt and expected/verify-run.txt are the frozen evidence of the
# canonical run and are never written here.  Fresh logs of every run go to a
# temporary directory outside the package (override with VERIFY_LOG_DIR), so
# re-running this script does not dirty the shipped package.
set -u
cd "$(dirname "$0")" || exit 1

WANT_JSON=0
[ "${1:-}" = "--json" ] && WANT_JSON=1

IMG="${IMG:-vulnz-350-poc:local}"
RUN_DIR="${VERIFY_LOG_DIR:-${TMPDIR:-/tmp}/vulnz-350-verify.$$}"
mkdir -p "$RUN_DIR" || exit 1
BUILD_LOG="$RUN_DIR/build.txt"
RUN_LOG="$RUN_DIR/verify-run.txt"

if ! command -v docker >/dev/null 2>&1; then
    printf '%s\n' "docker is required to run this PoC" >&2
    exit 1
fi

build_rc=0
docker build -t "$IMG" . >"$BUILD_LOG" 2>&1 || build_rc=$?

run_rc=0
if [ "$build_rc" -eq 0 ]; then
    docker run --rm \
        --network=none \
        --cap-drop=ALL \
        --security-opt=no-new-privileges \
        --pids-limit=4096 \
        --memory=3g \
        "$IMG" >"$RUN_LOG" 2>&1 || run_rc=$?
else
    echo "docker build failed (rc=$build_rc), see $BUILD_LOG" >"$RUN_LOG"
    tail -n 30 "$BUILD_LOG" 2>/dev/null || true
    run_rc=1
fi

cat "$RUN_LOG"

if [ "$WANT_JSON" -eq 1 ]; then
    export VERIFY_NO_SUMMARY=1
fi

python3 - "$run_rc" "$build_rc" "$RUN_LOG" <<'PY'
import datetime
import json
import os
import re
import sys

run_rc = int(sys.argv[1])
build_rc = int(sys.argv[2])
run_log = sys.argv[3]

try:
    log = open(run_log, encoding="utf-8", errors="replace").read()
except OSError:
    log = ""

block = None
m = re.search(r"^POCJSON_BEGIN$\n(.*?)\n^POCJSON_END$", log, re.M | re.S)
if m:
    try:
        block = json.loads(m.group(1))
    except ValueError:
        block = None

obs = {}
for key, value in re.findall(r"^OBS ([a-z0-9_]+)=(.*)$", log, re.M):
    obs[key] = value

if block is None:
    block = {
        "pass": False,
        "checks": [{"name": "poc.py produced machine observations", "status": "fail", "observed": "no JSON block"}],
        "observations": obs,
        "evidence_digest": None,
    }

checks = list(block.get("checks", []))
checks.append(
    {
        "name": "verify.sh: container run exited 0",
        "status": "pass" if run_rc == 0 else "fail",
        "observed": f"rc={run_rc}",
    }
)
checks.append(
    {
        "name": "verify.sh: image built",
        "status": "pass" if build_rc == 0 else "fail",
        "observed": f"rc={build_rc}",
    }
)
passed = bool(block.get("pass")) and run_rc == 0 and build_rc == 0 and all(c["status"] == "pass" for c in checks)

result = {
    "poc_id": "vulnz-350",
    "verifier": "verify.sh",
    "vulnerable": {
        "version": obs.get("vuln_version", ""),
        "package": "clickhouse-common-static-26.11.18.10-amd64.tgz",
        "observation": (
            f"CREATE TABLE poc.copy_url AS poc.url_src succeeded (http {obs.get('vuln_copy_status', '?')}); "
            f"poc_user, limited by row policy to id = 1, read {obs.get('vuln_copy_rows', '') or '-'} from the copy"
        ),
    },
    "fixed": {
        "version": obs.get("fixed_version", ""),
        "package": "clickhouse-common-static-26.11.19.9-amd64.tgz",
        "observation": (
            f"CREATE TABLE poc.copy_url AS poc.url_src refused: {obs.get('fixed_copy_error_code', '?')} "
            f"{obs.get('fixed_copy_error_name', '?')}, row-policy check named: "
            f"{obs.get('fixed_copy_error_row_policy', '?')}; copy created: {obs.get('fixed_copy_created', '?')}"
        ),
    },
    "checks": checks,
    "observations": dict(sorted(block.get("observations", obs).items())),
    "evidence_digest": block.get("evidence_digest"),
    "pass": passed,
    "test_rc": run_rc,
    "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}

with open("result.json", "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, sort_keys=True)
    f.write("\n")

if os.environ.get("VERIFY_NO_SUMMARY") != "1":
    print()
    print("--- result.json ---")
    print(json.dumps(result, indent=2, sort_keys=True))

sys.exit(0 if passed else 1)
PY
rc=$?

if [ "$rc" -eq 0 ] && [ "${VERIFY_KEEP_LOGS:-0}" != "1" ]; then
    rm -rf "$RUN_DIR"
else
    printf 'run logs kept in %s\n' "$RUN_DIR" >&2
fi

if [ "$WANT_JSON" -eq 1 ] && [ -f result.json ]; then
    cat result.json
fi

exit "$rc"
