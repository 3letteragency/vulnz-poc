#!/bin/sh
# Deterministic verifier for vulnz-6548
# (CVE-2026-152871: python3-saml metadata signature wrapping via
#  OneLogin_Saml2_Utils.validate_metadata_sign()).
#
# Builds the pinned image, runs the trigger against python3-saml v1.16.0
# (vulnerable) and against v1.16.0 + fix-metadata-signature-wrapping.patch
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

IMG=vulnz-6548-poc:local
LOG="$(mktemp "${TMPDIR:-/tmp}/vulnz-6548-run.XXXXXX")"
BUILD_LOG="$(mktemp "${TMPDIR:-/tmp}/vulnz-6548-build.XXXXXX")"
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
    "poc_id": "vulnz-6548",
    "signal_id": 6548,
    "cve": "CVE-2026-152871",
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
    emit_failure "docker build failed (pinned wheels and the reference patch must apply)"
    exit 1
fi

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

payload = None
for line in log.splitlines():
    if line.startswith("RESULT_JSON:"):
        payload = json.loads(line[len("RESULT_JSON:"):])

REFERENCE_ERROR = (
    "Found a Reference whose URI does not point to an element that contains the signature"
)
CONTROL_ERROR = "Signature validation failed. SAML Response rejected"


def variant(name):
    entry = (payload or {}).get(name) or {}
    return entry, (entry.get("record") or {}).get("observations") or {}


def norm_variant(name):
    entry, obs = variant(name)
    return {
        "fixed_helper_present": (entry.get("record") or {}).get("fixed_helper_present"),
        "genuine_metadata_accepted": obs.get("genuine_metadata_accepted"),
        "aggregate_metadata_accepted": obs.get("aggregate_metadata_accepted"),
        "tampered_metadata_accepted": obs.get("tampered_metadata_accepted"),
        "unsigned_forgery_accepted": obs.get("unsigned_forgery_accepted"),
        "wrapped_metadata_accepted": obs.get("wrapped_metadata_accepted"),
        "wrapped_metadata_error": obs.get("wrapped_metadata_error"),
        "metadata_decision": obs.get("metadata_decision"),
        "idp_entity_id": obs.get("idp_entity_id"),
        "idp_sso_url": obs.get("idp_sso_url"),
        "idp_cert_is_attacker": obs.get("idp_cert_sha256") == obs.get("attacker_cert_sha256"),
        "login_authenticated": obs.get("login_authenticated"),
        "login_nameid": obs.get("login_nameid"),
        "login_attributes": obs.get("login_attributes"),
        "login_error_reason": obs.get("login_error_reason"),
        "control_authenticated": obs.get("control_authenticated"),
        "control_error_reason": obs.get("control_error_reason"),
    }


norm = {name: norm_variant(name) for name in ("vuln", "fixed")}
digest = hashlib.sha256(json.dumps(norm, sort_keys=True).encode()).hexdigest()

checks = []


def check(name, condition, detail):
    checks.append(
        {"name": name, "status": "pass" if condition else "fail", "detail": detail}
    )


def harness_ok(name):
    entry = (payload or {}).get(name) or {}
    return entry.get("rc") == 0 and (entry.get("record") or {}).get("ok") is True


v = norm["vuln"]
f = norm["fixed"]

check("vulnerable and fixed harness runs complete",
      harness_ok("vuln") and harness_ok("fixed"),
      "vuln rc=%s, fixed rc=%s" % ((payload or {}).get("vuln", {}).get("rc"),
                                   (payload or {}).get("fixed", {}).get("rc")))
check("vulnerable tree is unpatched v1.16.0 and fixed tree carries the reference fix",
      v["fixed_helper_present"] is False and f["fixed_helper_present"] is True,
      "vuln helper=%s, fixed helper=%s" % (v["fixed_helper_present"], f["fixed_helper_present"]))

check("both trees still accept the genuinely signed IdP metadata (regression control)",
      v["genuine_metadata_accepted"] is True and f["genuine_metadata_accepted"] is True,
      "vuln=%s fixed=%s" % (v["genuine_metadata_accepted"], f["genuine_metadata_accepted"]))
check("both trees still accept legitimate EntitiesDescriptor-signed metadata (regression control)",
      v["aggregate_metadata_accepted"] is True and f["aggregate_metadata_accepted"] is True,
      "vuln=%s fixed=%s" % (v["aggregate_metadata_accepted"], f["aggregate_metadata_accepted"]))
check("both trees reject tampered signed metadata and unsigned forgeries",
      v["tampered_metadata_accepted"] is False and v["unsigned_forgery_accepted"] is False
      and f["tampered_metadata_accepted"] is False and f["unsigned_forgery_accepted"] is False,
      "vuln tampered=%s unsigned=%s, fixed tampered=%s unsigned=%s"
      % (v["tampered_metadata_accepted"], v["unsigned_forgery_accepted"],
         f["tampered_metadata_accepted"], f["unsigned_forgery_accepted"]))

check("vulnerable: wrapped metadata passes validate_metadata_sign",
      v["wrapped_metadata_accepted"] is True and v["wrapped_metadata_error"] is None,
      "accepted=%s error=%s" % (v["wrapped_metadata_accepted"], v["wrapped_metadata_error"]))
check("vulnerable: the SP imports the forged root descriptor (attacker SSO URL and certificate)",
      v["metadata_decision"] == "accepted-unverified-root"
      and v["idp_entity_id"] == "https://idp.trusted.example/metadata"
      and v["idp_sso_url"] == "https://idp.attacker.example/sso"
      and v["idp_cert_is_attacker"] is True,
      json.dumps({k: v[k] for k in ("metadata_decision", "idp_entity_id", "idp_sso_url", "idp_cert_is_attacker")}))
check("vulnerable: attacker-signed Response logs in as an arbitrary user",
      v["login_authenticated"] is True
      and v["login_nameid"] == "admin@victim.example"
      and v["login_attributes"] == {"Role": ["admin"]},
      "authenticated=%s nameid=%s attributes=%s"
      % (v["login_authenticated"], v["login_nameid"], json.dumps(v["login_attributes"])))

check("fixed: wrapped metadata is rejected by the reference-binding check",
      f["wrapped_metadata_accepted"] is False
      and REFERENCE_ERROR in (f["wrapped_metadata_error"] or ""),
      "accepted=%s error=%s" % (f["wrapped_metadata_accepted"], f["wrapped_metadata_error"]))
check("fixed: the SP keeps the already configured IdP instead of the forged root",
      f["metadata_decision"] == "rejected"
      and f["idp_sso_url"] == "https://idp.trusted.example/sso"
      and f["idp_cert_is_attacker"] is False,
      json.dumps({k: f[k] for k in ("metadata_decision", "idp_sso_url", "idp_cert_is_attacker")}))
check("fixed: the attacker-signed Response is rejected",
      f["login_authenticated"] is False and f["login_nameid"] is None
      and CONTROL_ERROR in (f["login_error_reason"] or ""),
      "authenticated=%s error=%s" % (f["login_authenticated"], f["login_error_reason"]))

check("both: without metadata poisoning the forged Response never validates",
      v["control_authenticated"] is False and f["control_authenticated"] is False
      and CONTROL_ERROR in (v["control_error_reason"] or ""),
      "vuln=%s fixed=%s" % (v["control_authenticated"], f["control_authenticated"]))

check("normalized observations match the pinned evidence digest",
      digest == pinned, "%s vs pinned %s" % (digest, pinned))

checked_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
fresh = datetime.datetime.strptime(checked_at, "%Y-%m-%dT%H:%M:%SZ").replace(
    tzinfo=datetime.timezone.utc).timestamp() >= start_epoch - 2
check("result is fresh (not a reused earlier run)", fresh, "checked_at=%s" % checked_at)

passed = run_rc == 0 and all(c["status"] == "pass" for c in checks)

result = {
    "poc_id": "vulnz-6548",
    "signal_id": 6548,
    "cve": "CVE-2026-152871",
    "verifier": "verify.sh",
    "product": {
        "name": "python3-saml",
        "vulnerable": "1.16.0",
        "fixed": "1.16.0 + fix-metadata-signature-wrapping.patch",
    },
    "vulnerable": {
        "metadata": "a genuinely signed EntityDescriptor is nested inside a forged root; validate_metadata_sign() returns True",
        "consumer": "IdPMetadataParser.parse() takes the forged root: attacker SSO URL and attacker signing certificate",
        "auth": "a Response signed with the attacker key authenticates admin@victim.example with Role=admin",
    },
    "fixed": {
        "metadata": "ds:Reference must point at an element that contains the signature; wrapped metadata is rejected",
        "consumer": "the forged root is not imported, the already configured IdP is kept",
        "auth": "the attacker-signed Response fails signature validation",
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
    print("[%s] %s: %s" % ("PASS" if c["status"] == "pass" else "FAIL", c["name"], c["detail"]))
print("\nevidence_digest: %s" % digest)
print("[+] PASS vulnz-6548" if passed else "[-] FAIL vulnz-6548")
sys.exit(0 if passed else 1)
PY
status=$?

if [ "$JSON" = "1" ] && [ -f result.json ]; then
    cat result.json
fi

exit $status
