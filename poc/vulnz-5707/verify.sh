#!/bin/sh
# CVE-2026-116468 (Keycloak): prove that a delegated admin with only
# realm-management/manage-users can escalate to realm-admin by moving a group
# under an administrative group.
#
# Starts pinned Keycloak 26.8.2 (vulnerable image) and 26.8.3 (fixed
# distribution) on an internal compose network and runs the same Admin REST
# scenario against both. The only expected difference is the group-move
# authorization decision and the resulting realm-admin capability.
#
# Writes result.json and exits non-zero unless every assertion holds.
# `--json` prints only the machine-readable result.
set -u
cd "$(dirname "$0")"

QUIET=0
for arg in "$@"; do
    [ "$arg" = "--json" ] && QUIET=1
done

# Fail closed: a previous PASS artifact must never survive a broken run.
rm -f result.json

PROJECT=vulnz5707
LOG="$(mktemp "${TMPDIR:-/tmp}/vulnz-5707-probe.XXXXXX")"

compose() {
    docker compose -p "$PROJECT" -f docker-compose.yml "$@"
}

cleanup() {
    compose down -v --remove-orphans >/dev/null 2>&1 || true
    rm -f "$LOG"
}
trap cleanup EXIT INT TERM

fail() {
    reason="$1"
    echo "[-] FAIL: $reason" >&2
    [ -s "$LOG" ] && tail -n 20 "$LOG" >&2
    python3 - "$reason" <<'PY' >result.json
import json
import sys

print(json.dumps({
    "poc_id": "vulnz-5707",
    "signal_id": 5707,
    "cve": "CVE-2026-116468",
    "verifier": "verify.sh",
    "checks": [{"name": "compose setup", "status": "fail", "detail": sys.argv[1]}],
    "error": sys.argv[1],
    "pass": False,
}, indent=2, sort_keys=True))
PY
    cat result.json
    exit 1
}

# Build the probe and the fixed distribution. The vulnerable image is pulled by
# its pinned digest. All build/up output goes to the log so --json stays clean.
if ! compose build probe keycloak-fixed >"$LOG" 2>&1; then
    fail "docker compose build failed"
fi
if ! compose up -d keycloak-vulnerable keycloak-fixed >>"$LOG" 2>&1; then
    fail "docker compose up failed"
fi

set +e
compose run --rm --no-deps probe >>"$LOG" 2>&1
PROBE_RC=$?
set -e

if [ "$QUIET" -eq 0 ]; then
    cat "$LOG"
fi

set +e
python3 - "$LOG" "$PROBE_RC" <<'PY' >result.json
import hashlib
import json
import re
import sys

log = open(sys.argv[1], encoding="utf-8", errors="replace").read()
probe_rc = int(sys.argv[2])

match = re.search(
    r"===RESULT_JSON_BEGIN===\s*(\{.*?\})\s*===RESULT_JSON_END===", log, re.S
)
raw = None
parse_error = None
if match:
    try:
        raw = json.loads(match.group(1))
    except json.JSONDecodeError as exc:
        parse_error = "invalid probe JSON: %s" % exc
else:
    parse_error = "probe JSON markers not found in output"

KEYS = [
    "version",
    "admin_composite_contains_realm_admin",
    "baseline_clients_status",
    "control_move_status",
    "control_parent_ok",
    "destination_move_status",
    "moved_under_destination",
    "post_move_clients_status",
    "delegated_admin_became_realm_admin",
]

EXPECT = {
    "vulnerable": {
        "version": "26.8.2",
        "admin_composite_contains_realm_admin": True,
        "baseline_clients_status": 403,
        "control_move_status": 204,
        "control_parent_ok": True,
        "destination_move_status": 204,
        "moved_under_destination": True,
        "post_move_clients_status": 200,
        "delegated_admin_became_realm_admin": True,
    },
    "fixed": {
        "version": "26.8.3",
        "admin_composite_contains_realm_admin": True,
        "baseline_clients_status": 403,
        "control_move_status": 204,
        "control_parent_ok": True,
        "destination_move_status": 403,
        "moved_under_destination": False,
        "post_move_clients_status": 403,
        "delegated_admin_became_realm_admin": False,
    },
}


def normalize(run):
    if not isinstance(run, dict):
        return None
    return {key: run.get(key) for key in KEYS}


runs = {
    "vulnerable": normalize(raw.get("vulnerable")) if isinstance(raw, dict) else None,
    "fixed": normalize(raw.get("fixed")) if isinstance(raw, dict) else None,
}

checks = []
for label in ("vulnerable", "fixed"):
    observed = runs[label]
    expected = EXPECT[label]
    if observed is None:
        checks.append({"name": "%s: scenario completed" % label, "status": "fail"})
        continue
    if "error" in (raw.get(label) or {}):
        checks.append({
            "name": "%s: scenario completed" % label,
            "status": "fail",
            "detail": (raw.get(label) or {}).get("error"),
        })
        continue
    checks.append({"name": "%s: scenario completed" % label, "status": "pass"})
    for key, value in expected.items():
        checks.append({
            "name": "%s: %s" % (label, key),
            "status": "pass" if observed.get(key) == value else "fail",
            "expected": value,
            "observed": observed.get(key),
        })

passed = (
    parse_error is None
    and probe_rc == 0
    and all(run is not None for run in runs.values())
    and all(
        run.get(key) == value
        for label in ("vulnerable", "fixed")
        for key, value in EXPECT[label].items()
        for run in [runs[label]]
        if run is not None
    )
    and all(check["status"] == "pass" for check in checks)
)

digest = hashlib.sha256(
    json.dumps(runs, sort_keys=True, separators=(",", ":")).encode()
).hexdigest()

result = {
    "poc_id": "vulnz-5707",
    "signal_id": 5707,
    "cve": "CVE-2026-116468",
    "verifier": "verify.sh",
    "vulnerable": {
        "product": "keycloak",
        "version": "26.8.2",
        "image": "quay.io/keycloak/keycloak:26.8.2@sha256:8671e6d0c04be1cbad611282a4f01180c548af08a2b028686b00245e90c24406",
        "source_commit": "e514445f9dcdabc5bdcf67cab56c1e49655de067",
        **(runs["vulnerable"] or {}),
    },
    "fixed": {
        "product": "keycloak",
        "version": "26.8.3",
        "distribution_sha256": "93c1f35fe34d210332c54f16ce7feb6e01b4da456baa5d6700d18125b98e2641",
        "source_commit": "877a59c2b810b774b743818e805d132983803b0c",
        **(runs["fixed"] or {}),
    },
    "checks": checks,
    "evidence_digest": "sha256:" + digest,
    "probe_rc": probe_rc,
    "parse_error": parse_error,
    "pass": passed,
}

print(json.dumps(result, indent=2, sort_keys=True))
sys.exit(0 if passed else 1)
PY
PYRC=$?
set -e

cat result.json

if [ "$PYRC" -ne 0 ]; then
    echo "[-] FAIL: vulnerable/fixed delta not proven" >&2
    exit 1
fi

if [ "$QUIET" -eq 0 ]; then
    echo "[+] PASS: CVE-2026-116468 reproduced"
fi
exit 0
