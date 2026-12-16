#!/bin/sh
# Deterministic verifier for vulnz-6955
# (CVE-2026-152979: mcp-atlassian SSE transport authentication bypass).
#
# Builds the pinned image, runs mcp-atlassian 0.22.0 (vulnerable) and 0.23.1
# (fixed) in the same container with --network=none, re-checks every
# observation, compares the normalised evidence against the pinned digest and
# writes result.json.  Exit status is 0 only when every assertion holds.
#
#   ./verify.sh          # human-readable log + result.json
#   ./verify.sh --json   # same, then print result.json
#
# Fail-closed: a stale result.json is deleted first; missing docker, a build
# failure, a missing RESULT_JSON line, a digest mismatch or a reused result all
# yield result.json with pass=false and a nonzero exit.
set -u
cd "$(dirname "$0")"

JSON=0
for arg in "$@"; do
    [ "$arg" = "--json" ] && JSON=1
done

IMG=vulnz-6955-poc:local
LOG="$(mktemp "${TMPDIR:-/tmp}/vulnz-6955-run.XXXXXX")"
BUILD_LOG="$(mktemp "${TMPDIR:-/tmp}/vulnz-6955-build.XXXXXX")"
cleanup() { rm -f "$LOG" "$BUILD_LOG"; }
trap cleanup EXIT INT TERM
START_EPOCH=$(date -u +%s)

# A stale PASS from an earlier run must never be reused.
rm -f result.json

emit_failure() {
    reason="$1"
    echo "[-] FAIL: $reason" >&2
    python3 - "$reason" "$START_EPOCH" <<'PY' >result.json
import datetime
import json
import sys

reason = sys.argv[1]
out = {
    "poc_id": "vulnz-6955",
    "signal_id": 6955,
    "cve": "CVE-2026-152979",
    "verifier": "verify.sh",
    "normalized_observations": {},
    "evidence_digest": None,
    "checks": [{"name": "verifier lifecycle", "status": "fail", "detail": reason}],
    "pass": False,
    "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
print(json.dumps(out, indent=2, sort_keys=True))
PY
}

command -v docker >/dev/null 2>&1 || { emit_failure "docker not found"; exit 1; }
command -v python3 >/dev/null 2>&1 || { emit_failure "python3 not found"; exit 1; }

PINNED=$(tr -d '[:space:]' < expected/evidence_digest.txt 2>/dev/null)
if [ -z "$PINNED" ]; then
    emit_failure "expected/evidence_digest.txt is missing or empty"
    exit 1
fi
MANIFEST=$(python3 -c 'import json;print(json.load(open("poc.json"))["verification"].get("evidence_digest",""))' 2>/dev/null || true)
if [ -z "$MANIFEST" ] || [ "$MANIFEST" != "$PINNED" ]; then
    emit_failure "poc.json.verification.evidence_digest is missing or differs from expected/evidence_digest.txt"
    exit 1
fi

echo "[*] building $IMG"
if ! docker build -q -t "$IMG" . >/dev/null 2>"$BUILD_LOG"; then
    echo "[-] docker build failed"
    cat "$BUILD_LOG" >&2
    emit_failure "docker build failed (pinned PyPI wheels must be downloadable)"
    exit 1
fi

rm -f "$LOG"
set +e
docker run --rm \
    --network=none \
    --cap-drop=ALL \
    --security-opt=no-new-privileges \
    --pids-limit=512 \
    --memory=2g \
    "$IMG" >"$LOG" 2>&1
rc=$?
set -e

if [ ! -s "$LOG" ]; then
    echo "[-] the driver produced no output" >&2
    emit_failure "driver container produced no output (docker run rc=$rc)"
    exit 1
fi

cat "$LOG"

set +e
python3 - "$LOG" "$rc" "$PINNED" "$START_EPOCH" <<'PY'
import datetime
import hashlib
import json
import sys

log_path, run_rc, pinned, start_epoch = (
    sys.argv[1],
    int(sys.argv[2]),
    sys.argv[3],
    int(sys.argv[4]),
)
log = open(log_path, encoding="utf-8", errors="replace").read()

record = None
for line in log.splitlines():
    if line.startswith("RESULT_JSON:"):
        record = json.loads(line[len("RESULT_JSON:") :])

SCENARIOS = (
    "default_unauth",
    "default_basic_user",
    "fallback_unauth",
    "fallback_basic_user",
)


def run(name, scenario):
    return ((record or {}).get(name) or {}).get(scenario) or {}


def rec(name, scenario):
    return run(name, scenario).get("record") or {}


def norm_scenario(name, scenario):
    r = rec(name, scenario)
    return {
        "version": r.get("version"),
        "get_sse_status": r.get("get_sse_status"),
        "post_statuses": r.get("post_statuses"),
        "session_established": r.get("session_established"),
        "tool_kind": (r.get("tool") or {}).get("kind"),
        "tool_present": (r.get("tool") or {}).get("present"),
        "upstream": [
            {
                "method": item.get("method"),
                "endpoint": item.get("endpoint"),
                "identity": item.get("identity"),
            }
            for item in (r.get("upstream") or [])
        ],
    }


norm = {
    "vulnerable": {
        "version": rec("vulnerable", "default_unauth").get("version"),
        **{s: norm_scenario("vulnerable", s) for s in SCENARIOS},
    },
    "fixed": {
        "version": rec("fixed", "default_unauth").get("version"),
        **{s: norm_scenario("fixed", s) for s in SCENARIOS},
    },
}
digest = hashlib.sha256(json.dumps(norm, sort_keys=True).encode()).hexdigest()

checks = []


def check(name, condition, detail):
    checks.append(
        {"name": name, "status": "pass" if condition else "fail", "detail": detail}
    )


def harness_ok(name, scenario):
    entry = run(name, scenario)
    return entry.get("rc") == 0 and (entry.get("record") or {}).get("ok") is True


check(
    "all eight harness runs complete",
    all(harness_ok(v, s) for v in ("vulnerable", "fixed") for s in SCENARIOS),
    ", ".join(
        f"{v}/{s}:rc={run(v, s).get('rc')}"
        for v in ("vulnerable", "fixed")
        for s in SCENARIOS
    ),
)

v = norm["vulnerable"]
f = norm["fixed"]

check("vulnerable release is 0.22.0", v["version"] == "0.22.0", str(v["version"]))
check("fixed release is 0.23.1", f["version"] == "0.23.1", str(f["version"]))


def upstream_entries(scenario, key):
    return [
        (item["method"], item["endpoint"], item["identity"])
        for item in scenario["upstream"]
    ]


v_default = v["default_unauth"]
check(
    "vulnerable default: unauthenticated SSE endpoints are not rejected",
    v_default["get_sse_status"] == 200
    and v_default["post_statuses"] == [202, 202, 202]
    and v_default["session_established"] is True,
    json.dumps(v_default),
)
check(
    "vulnerable default: request reaches the tool layer and is stopped only by the fetcher gate",
    v_default["tool_kind"] == "global_fallback_refused"
    and v_default["upstream"] == [],
    f"tool_kind={v_default['tool_kind']} upstream={v_default['upstream']}",
)

f_default = f["default_unauth"]
check(
    "fixed default: unauthenticated GET /sse is rejected at the transport boundary",
    f_default["get_sse_status"] == 401
    and f_default["session_established"] is False,
    f"get_sse_status={f_default['get_sse_status']} session={f_default['session_established']}",
)
check(
    "fixed default: unauthenticated POST /messages is rejected with 401",
    f_default["post_statuses"] == [401]
    and f_default["tool_present"] is False
    and f_default["upstream"] == [],
    json.dumps(f_default),
)

v_basic = v["default_basic_user"]
check(
    "vulnerable default + caller Basic: the Authorization header is dropped",
    v_basic["session_established"] is True
    and v_basic["tool_kind"] == "global_fallback_refused"
    and v_basic["upstream"] == [],
    f"tool_kind={v_basic['tool_kind']} upstream={v_basic['upstream']}",
)

f_basic = f["default_basic_user"]
check(
    "fixed default + caller Basic: the header is parsed and the tool runs as the caller",
    f_basic["session_established"] is True
    and f_basic["tool_kind"] == "ok"
    and upstream_entries(f_basic, "fixed")
    == [
        ("GET", "/rest/api/2/myself", "user"),
        ("GET", "/rest/api/2/search", "user"),
    ],
    f"tool_kind={f_basic['tool_kind']} upstream={f_basic['upstream']}",
)

v_fb = v["fallback_unauth"]
check(
    "vulnerable fallback: an anonymous caller executes jira_search as the operator",
    v_fb["session_established"] is True
    and v_fb["tool_kind"] == "ok"
    and upstream_entries(v_fb, "vulnerable")
    == [("GET", "/rest/api/2/search", "operator")],
    f"tool_kind={v_fb['tool_kind']} upstream={v_fb['upstream']}",
)

f_fb = f["fallback_unauth"]
check(
    "fixed fallback: explicit ALLOW_GLOBAL_CRED_FALLBACK=true still opts into operator credentials",
    f_fb["session_established"] is True
    and f_fb["tool_kind"] == "ok"
    and upstream_entries(f_fb, "fixed")
    == [("GET", "/rest/api/2/search", "operator")],
    f"tool_kind={f_fb['tool_kind']} upstream={f_fb['upstream']}",
)

v_fb_basic = v["fallback_basic_user"]
check(
    "vulnerable fallback + caller Basic: the server uses operator credentials, not the caller's",
    v_fb_basic["session_established"] is True
    and v_fb_basic["tool_kind"] == "ok"
    and upstream_entries(v_fb_basic, "vulnerable")
    == [("GET", "/rest/api/2/search", "operator")],
    f"upstream={v_fb_basic['upstream']}",
)

f_fb_basic = f["fallback_basic_user"]
check(
    "fixed fallback + caller Basic: the server uses the caller's credentials",
    f_fb_basic["session_established"] is True
    and f_fb_basic["tool_kind"] == "ok"
    and upstream_entries(f_fb_basic, "fixed")
    == [
        ("GET", "/rest/api/2/myself", "user"),
        ("GET", "/rest/api/2/search", "user"),
    ],
    f"upstream={f_fb_basic['upstream']}",
)

check(
    "normalized observations match the pinned evidence digest",
    digest == pinned,
    f"{digest} vs pinned {pinned}",
)

checked_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
fresh = datetime.datetime.strptime(checked_at, "%Y-%m-%dT%H:%M:%SZ").replace(
    tzinfo=datetime.timezone.utc
).timestamp() >= start_epoch - 2
check("result is fresh (not a reused earlier run)", fresh, f"checked_at={checked_at}")

passed = run_rc == 0 and all(c["status"] == "pass" for c in checks)

result = {
    "poc_id": "vulnz-6955",
    "signal_id": 6955,
    "cve": "CVE-2026-152979",
    "verifier": "verify.sh",
    "product": {"name": "mcp-atlassian", "vulnerable": "0.22.0", "fixed": "0.23.1"},
    "vulnerable": {
        "default_unauth": "GET /sse 200 and POST /messages 202 with no credentials; transport 401 never fires",
        "default_basic_user": "caller Authorization dropped; tool stops at the global-fallback gate",
        "fallback_unauth": "ALLOW_GLOBAL_CRED_FALLBACK=true: jira_search executes with operator Basic auth",
        "fallback_basic_user": "caller Basic dropped; upstream sees operator Basic auth",
    },
    "fixed": {
        "default_unauth": "GET /sse and POST /messages return 401 without credentials",
        "default_basic_user": "caller Basic parsed; upstream sees the caller's Basic auth",
        "fallback_unauth": "explicit opt-in still uses operator credentials (documented fallback)",
        "fallback_basic_user": "caller Basic parsed; upstream sees the caller's Basic auth",
    },
    "normalized_observations": norm,
    "evidence_digest": digest,
    "checks": checks,
    "pass": passed,
    "container_run_rc": run_rc,
    "checked_at": checked_at,
}
with open("result.json", "w", encoding="utf-8") as handle:
    json.dump(result, handle, indent=2, sort_keys=True)
sys.exit(0 if passed else 1)
PY
rc=$?
if [ "$JSON" = "1" ] && [ -s result.json ]; then
    cat result.json
fi
exit $rc
