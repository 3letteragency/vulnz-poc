#!/bin/sh
# Deterministic verifier for vulnz-5798
# (CVE-2026-152634 / GHSA-4jqg-h6hg-7wgv, Schmitech ORBIT /mcp auth bypass).
#
# Builds the pinned probe image, runs the vulnerable (v2.23.0) and fixed
# (v2.23.1) ORBIT middleware pair inside it with no network, re-checks every
# observation, compares the normalized evidence against expected/observations.json
# and writes result.json.  Exit status is 0 only when every assertion holds.
#
# --json prints only the machine-readable result on success.
set -u
cd "$(dirname "$0")"

QUIET=0
for arg in "$@"; do
    [ "$arg" = "--json" ] && QUIET=1
done

# Fail closed: never let a stale PASS artifact survive a broken run.
rm -f result.json

IMG=vulnz-5798-poc:local
LOG="$(mktemp "${TMPDIR:-/tmp}/vulnz-5798-run.XXXXXX")"
BUILD_LOG="$(mktemp "${TMPDIR:-/tmp}/vulnz-5798-build.XXXXXX")"
cleanup() { rm -f "$LOG" "$BUILD_LOG"; }
trap cleanup EXIT INT TERM

fail() {
    reason="$1"
    echo "[-] FAIL: $reason" >&2
    python3 - "$reason" <<'PY' >result.json
import json
import sys
reason = sys.argv[1]
print(json.dumps({
    "poc_id": "vulnz-5798",
    "signal_id": 5798,
    "cve": "CVE-2026-152634",
    "ghsa": "GHSA-4jqg-h6hg-7wgv",
    "verifier": "verify.sh",
    "checks": [{"name": "harness", "status": "fail", "detail": reason}],
    "error": reason,
    "pass": False,
}, indent=2, sort_keys=True))
PY
    exit 1
}

command -v docker >/dev/null 2>&1 || fail "docker not found"
command -v python3 >/dev/null 2>&1 || fail "python3 not found"

docker build -q -t "$IMG" . >"$BUILD_LOG" 2>&1 || \
    fail "docker build failed: $(tail -n 3 "$BUILD_LOG" | tr '\n' ' ')"

set +e
docker run --rm \
    --network=none \
    --cap-drop=ALL \
    --security-opt=no-new-privileges \
    --pids-limit=256 \
    --memory=1g \
    "$IMG" >"$LOG" 2>&1
HARNESS_RC=$?

if [ "$QUIET" -eq 0 ]; then
    cat "$LOG"
fi

python3 - "$LOG" "$HARNESS_RC" "$QUIET" <<'PY'
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

log_path, rc, quiet = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "1"
log = Path(log_path).read_text(encoding="utf-8", errors="replace")
marker = "===JSON==="

checks = []


def add(name, ok, observed, expected=None):
    check = {"name": name, "status": "pass" if ok else "fail", "observed": observed}
    if expected is not None:
        check["expected"] = expected
    checks.append(check)


if marker not in log:
    add("harness emitted observations", False, {"returncode": rc, "tail": log[-400:]})
    result = {"poc_id": "vulnz-5798", "checks": checks, "pass": False, "harness_rc": rc}
    Path("result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    if quiet:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    sys.exit(1)

payload = json.loads(log.split(marker, 1)[1])
vuln = payload["vulnerable"]["scenarios"]
fixed = payload["fixed"]["scenarios"]
expected_doc = json.loads(Path("expected/observations.json").read_text())
expected = expected_doc["observations"]

add("harness exited 0", rc == 0, {"rc": rc})

# --- vulnerable v2.23.0 ---------------------------------------------------
v_spoof = vuln["remote_spoofed_host"]
add(
    "vulnerable 2.23.0: remote client spoofing Host: localhost establishes an unauthenticated MCP session",
    v_spoof["initialize_status"] == 200 and v_spoof["session"] == "established" and v_spoof["session_id_issued"],
    {"initialize_status": v_spoof["initialize_status"], "session": v_spoof["session"], "session_id_issued": v_spoof["session_id_issued"]},
    {"initialize_status": 200, "session": "established", "session_id_issued": True},
)
add(
    "vulnerable 2.23.0: MCP tool catalogue exposed to the remote client",
    v_spoof.get("tools_list_status") == 200 and v_spoof.get("tools_exposed") == ["chat", "health"],
    {"tools_list_status": v_spoof.get("tools_list_status"), "tools_exposed": v_spoof.get("tools_exposed")},
    {"tools_list_status": 200, "tools_exposed": ["chat", "health"]},
)
add(
    "vulnerable 2.23.0: MCP tool call executes server-side for the remote client",
    v_spoof.get("tool_health_status") == 200 and v_spoof.get("tool_health_result") == {"status": "ok"},
    {"tool_health_status": v_spoof.get("tool_health_status"), "tool_health_result": v_spoof.get("tool_health_result")},
    {"tool_health_status": 200, "tool_health_result": {"status": "ok"}},
)
add(
    "vulnerable 2.23.0: Host header is the only gate (real hostname rejected with 400)",
    vuln["remote_nonspoofed_host"]["initialize_status"] == 400,
    {"initialize_status": vuln["remote_nonspoofed_host"]["initialize_status"]},
    {"initialize_status": 400},
)
add(
    "vulnerable 2.23.0: X-Forwarded-For spoof also accepted",
    vuln["remote_forwarded_for_spoof"]["initialize_status"] == 200,
    {"initialize_status": vuln["remote_forwarded_for_spoof"]["initialize_status"]},
    {"initialize_status": 200},
)
add(
    "vulnerable 2.23.0: with api_keys disabled the remote client drives /v1/chat through MCP",
    vuln["remote_api_keys_disabled_chat"].get("tool_chat_result") == "echo: hi",
    {"tool_chat_result": vuln["remote_api_keys_disabled_chat"].get("tool_chat_result")},
    {"tool_chat_result": "echo: hi"},
)

# --- fixed v2.23.1 --------------------------------------------------------
f_spoof = fixed["remote_spoofed_host"]
add(
    "fixed 2.23.1: remote client spoofing Host: localhost is rejected (403)",
    f_spoof["initialize_status"] == 403 and f_spoof["session"] == "rejected" and f_spoof["initialize_body"] == "Forbidden",
    {"initialize_status": f_spoof["initialize_status"], "session": f_spoof["session"], "body": f_spoof["initialize_body"]},
    {"initialize_status": 403, "session": "rejected", "body": "Forbidden"},
)
for label, name in (
    ("remote_nonspoofed_host", "real hostname"),
    ("remote_forwarded_for_spoof", "X-Forwarded-For: 127.0.0.1"),
    ("remote_api_keys_disabled_chat", "api_keys disabled"),
):
    add(
        f"fixed 2.23.1: remote client with {name} is rejected (403)",
        fixed[label]["initialize_status"] == 403,
        {"initialize_status": fixed[label]["initialize_status"]},
        {"initialize_status": 403},
    )
add(
    "fixed 2.23.1: loopback MCP clients keep working",
    fixed["loopback_client"]["initialize_status"] == 200 and fixed["loopback_client"].get("tools_exposed") == ["chat", "health"],
    {"initialize_status": fixed["loopback_client"]["initialize_status"], "tools_exposed": fixed["loopback_client"].get("tools_exposed")},
    {"initialize_status": 200, "tools_exposed": ["chat", "health"]},
)
add(
    "fixed 2.23.1: security.mcp.allowed_client_networks opt-in admits the remote client",
    fixed["remote_in_allowed_network"]["initialize_status"] == 200,
    {"initialize_status": fixed["remote_in_allowed_network"]["initialize_status"]},
    {"initialize_status": 200},
)
add(
    "fixed 2.23.1: /v1/chat still requires its API key over plain HTTP",
    fixed["remote_spoofed_host"].get("direct_chat_no_key_status") == 401
    and fixed["remote_spoofed_host"].get("direct_chat_with_key_status") == 200,
    {
        "no_key": fixed["remote_spoofed_host"].get("direct_chat_no_key_status"),
        "with_key": fixed["remote_spoofed_host"].get("direct_chat_with_key_status"),
    },
    {"no_key": 401, "with_key": 200},
)

# --- determinism / evidence ----------------------------------------------
fresh = {"vulnerable": vuln, "fixed": fixed}
add(
    "normalized observations match expected/observations.json",
    fresh == expected,
    {"match": fresh == expected},
    {"match": True},
)

blob = json.dumps(fresh, sort_keys=True, separators=(",", ":")).encode()
digest = "sha256:" + hashlib.sha256(blob).hexdigest()
add(
    "evidence digest matches expected digest",
    digest == expected_doc["sha256"],
    {"recomputed": digest, "expected": expected_doc["sha256"]},
)
add(
    "evidence digest covers the shipped observations",
    digest == expected_doc["sha256"] and digest == ("sha256:" + hashlib.sha256(
        json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()).hexdigest()),
    {"recomputed": digest},
)

passed = all(c["status"] == "pass" for c in checks)
result = {
    "poc_id": "vulnz-5798",
    "signal_id": 5798,
    "cve": "CVE-2026-152634",
    "ghsa": "GHSA-4jqg-h6hg-7wgv",
    "verifier": "verify.sh",
    "fastmcp_version": payload.get("fastmcp_version"),
    "harness_rc": rc,
    "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "checks": checks,
    "evidence_digest": digest,
    "vulnerable": {"version": payload["vulnerable"]["version"], **vuln},
    "fixed": {"version": payload["fixed"]["version"], **fixed},
    "pass": passed,
}
Path("result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")

if quiet:
    print(json.dumps(result, indent=2, sort_keys=True))
elif passed:
    print(f"[+] PASS vulnz-5798: {sum(1 for c in checks if c['status'] == 'pass')}/{len(checks)} checks")
    print(f"[+] evidence_digest {digest}")
else:
    print("[-] FAIL vulnz-5798")
    for c in checks:
        if c["status"] != "pass":
            print(f"    - {c['name']}: {json.dumps(c.get('observed'))} != {json.dumps(c.get('expected'))}")

sys.exit(0 if passed else 1)
PY
