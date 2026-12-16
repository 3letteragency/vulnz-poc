#!/bin/sh
# Deterministic verifier for vulnz-6938
# (CVE-2026-152952: mcp-atlassian Confluence download_attachment attachment_id
#  path injection and cross-origin credential forwarding).
#
# Builds the pinned image, runs mcp-atlassian 0.24.0 (vulnerable) and 0.24.1
# (fixed) in the same container with --network=none, re-checks every
# observation, compares the normalised evidence against the pinned digest and
# writes result.json.  Exit status is 0 only when every assertion holds.
#
#   ./verify.sh          # human-readable log + result.json
#   ./verify.sh --json   # same, then print result.json
#
# Fail-closed: a stale result.json is deleted first; missing docker, a build
# failure, missing RESULT_JSON, a digest mismatch or a reused result all yield
# result.json with pass=false and a nonzero exit.
set -u
cd "$(dirname "$0")"

JSON=0
for arg in "$@"; do
    [ "$arg" = "--json" ] && JSON=1
done

IMG=vulnz-6938-poc:local
LOG="$(mktemp "${TMPDIR:-/tmp}/vulnz-6938-run.XXXXXX")"
BUILD_LOG="$(mktemp "${TMPDIR:-/tmp}/vulnz-6938-build.XXXXXX")"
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
    "poc_id": "vulnz-6938",
    "signal_id": 6938,
    "cve": "CVE-2026-152952",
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

log_path, run_rc, pinned, start_epoch = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
log = open(log_path, encoding="utf-8", errors="replace").read()

record = None
for line in log.splitlines():
    if line.startswith("RESULT_JSON:"):
        record = json.loads(line[len("RESULT_JSON:"):])

CANARY_SHA256 = "dbb17d27626b68773385af570c6026262a488230f61b91cc93420a16bab046d7"
CANARY_LEN = 41

def variant(name):
    entry = (record or {}).get(name) or {}
    rec = entry.get("record") or {}
    return entry, rec

def reqs(items):
    return [
        {
            "path": item.get("path"),
            "authorization_expected": bool(item.get("authorization_expected")),
        }
        for item in (items or [])
    ]

def err_text(result):
    return str(((result or {}).get("payload") or {}).get("error") or "")

def norm_variant(name):
    entry, rec = variant(name)
    a = rec.get("case_a") or {}
    b = rec.get("case_b") or {}
    ares = a.get("result") or {}
    bres = b.get("result") or {}
    return {
        "version": rec.get("version"),
        "case_a": {
            "requests": reqs(a.get("requests")),
            "result_kind": ares.get("kind"),
            "error_has_invalid_id": "Invalid attachment ID" in err_text(ares),
        },
        "case_b": {
            "confluence_requests": reqs(b.get("confluence_requests")),
            "attacker_requests": reqs(b.get("attacker_requests")),
            "result_kind": bres.get("kind"),
            "embedded_data_matches": (
                bres.get("data_sha256") == CANARY_SHA256
                and bres.get("data_len") == CANARY_LEN
            ),
            "error_has_failed_download": "Failed to download attachment" in err_text(bres),
        },
    }

def harness_ok(name):
    entry, rec = variant(name)
    return entry.get("rc") == 0 and rec.get("ok") is True

norm = {name: norm_variant(name) for name in ("vulnerable", "fixed")}
digest = hashlib.sha256(json.dumps(norm, sort_keys=True).encode()).hexdigest()

checks = []

def check(name, condition, detail):
    checks.append(
        {"name": name, "status": "pass" if condition else "fail", "detail": detail}
    )

v = norm["vulnerable"]
f = norm["fixed"]

check("vulnerable and fixed harness runs complete", harness_ok("vulnerable") and harness_ok("fixed"),
      f"vulnerable rc={variant('vulnerable')[0].get('rc')}, fixed rc={variant('fixed')[0].get('rc')}")
check("vulnerable release is 0.24.0", v.get("version") == "0.24.0", v.get("version"))
check("fixed release is 0.24.1", f.get("version") == "0.24.1", f.get("version"))

check("vulnerable: injected attachment_id reaches a different authenticated REST endpoint",
      v["case_a"]["requests"] == [
          {"path": "/rest/api/user/current", "authorization_expected": True}
      ],
      json.dumps(v["case_a"]["requests"]))
check("fixed: injected attachment_id is rejected before any HTTP request",
      f["case_a"]["requests"] == [] and f["case_a"]["error_has_invalid_id"] is True,
      f"requests={f['case_a']['requests']} error_has_invalid_id={f['case_a']['error_has_invalid_id']}")

check("vulnerable: valid id is resolved on the Confluence origin",
      v["case_b"]["confluence_requests"] == [
          {"path": "/rest/api/content/att123", "authorization_expected": True}
      ],
      json.dumps(v["case_b"]["confluence_requests"]))
check("vulnerable: cross-origin download link is fetched with the Confluence credential",
      v["case_b"]["attacker_requests"] == [
          {"path": "/steal", "authorization_expected": True}
      ],
      json.dumps(v["case_b"]["attacker_requests"]))
check("vulnerable: the cross-origin payload is returned to the caller",
      v["case_b"]["result_kind"] == "embedded" and v["case_b"]["embedded_data_matches"] is True,
      f"kind={v['case_b']['result_kind']} data_matches={v['case_b']['embedded_data_matches']}")

check("fixed: a valid id still reaches the Confluence origin (regression control)",
      f["case_b"]["confluence_requests"] == [
          {"path": "/rest/api/content/att123", "authorization_expected": True}
      ],
      json.dumps(f["case_b"]["confluence_requests"]))
check("fixed: cross-origin download link is refused and nothing is fetched",
      f["case_b"]["attacker_requests"] == []
      and f["case_b"]["result_kind"] == "text"
      and f["case_b"]["embedded_data_matches"] is False
      and f["case_b"]["error_has_failed_download"] is True,
      f"attacker_requests={f['case_b']['attacker_requests']} kind={f['case_b']['result_kind']}")

check("normalized observations match the pinned evidence digest",
      digest == pinned, f"{digest} vs pinned {pinned}")

checked_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
fresh = datetime.datetime.strptime(checked_at, "%Y-%m-%dT%H:%M:%SZ").replace(
    tzinfo=datetime.timezone.utc).timestamp() >= start_epoch - 2
check("result is fresh (not a reused earlier run)", fresh, f"checked_at={checked_at}")

passed = run_rc == 0 and all(c["status"] == "pass" for c in checks)

result = {
    "poc_id": "vulnz-6938",
    "signal_id": 6938,
    "cve": "CVE-2026-152952",
    "verifier": "verify.sh",
    "product": {"name": "mcp-atlassian", "vulnerable": "0.24.0", "fixed": "0.24.1"},
    "vulnerable": {
        "case_a": "attachment_id=att123/../../user/current -> GET /rest/api/user/current with Basic auth",
        "case_b": "_links.download to another origin -> GET /steal with Basic auth, payload returned",
    },
    "fixed": {
        "case_a": "attachment_id rejected with 'Invalid attachment ID'; no request",
        "case_b": "_ensure_same_origin refuses the cross-origin link; no request, no payload",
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
    handle.write("\n")

print()
for c in checks:
    print(f"[{'PASS' if c['status'] == 'pass' else 'FAIL'}] {c['name']}: {c['detail']}")
print(f"\nevidence_digest: {digest}")
print("[+] PASS vulnz-6938" if passed else "[-] FAIL vulnz-6938")
sys.exit(0 if passed else 1)
PY
status=$?

if [ "$JSON" = "1" ] && [ -f result.json ]; then
    cat result.json
fi

exit $status
