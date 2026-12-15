#!/bin/sh
# Deterministic verification for vulnz-2464
# (ClickHouse HTTP Basic external authentication: colon user-name identity
#  confusion, fixed in v26.9.56.21-stable / commit b9a723720d960ad1).
#
# Builds the pinned vulnerable + fixed release image, runs the same scenario
# against both inside one isolated container, and asserts the auth delta.
# Emits result.json; exits nonzero on FAIL.
#
#   ./verify.sh          # human readable + result.json
#   ./verify.sh --json   # same, then echo result.json
#
# Fail-closed: a stale result.json is deleted first; a build failure, a missing
# driver log, a non-fresh result or an evidence-digest mismatch all produce a
# result.json with pass=false and a nonzero exit.
set -u
cd "$(dirname "$0")"

IMG="vulnz-2464-poc:local"
LOG=$(mktemp "${TMPDIR:-/tmp}/vulnz-2464-verify.XXXXXX.log")
BUILD_LOG=$(mktemp "${TMPDIR:-/tmp}/vulnz-2464-build.XXXXXX.log")
trap 'rm -f "$LOG" "$BUILD_LOG"' EXIT HUP INT TERM
JSON=0
[ "${1:-}" = "--json" ] && JSON=1
START_EPOCH=$(date -u +%s)

# A stale PASS from an earlier run must never be reused.
rm -f result.json

emit_failure() {
    python3 - "$1" "$START_EPOCH" <<'PY'
import datetime
import json
import sys

reason = sys.argv[1]
out = {
    "poc_id": "vulnz-2464",
    "verifier": "verify.sh",
    "container_run_rc": None,
    "normalized_observations": {"vulnerable": {}, "fixed": {}},
    "evidence_digest": None,
    "checks": [{
        "name": "verify.sh lifecycle",
        "status": "fail",
        "detail": reason,
    }],
    "pass": False,
    "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open("result.json", "w", encoding="utf-8") as handle:
    json.dump(out, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
}

# The evidence digest is frozen both in the manifest and in expected/.  A run
# whose normalized observations differ is not this artifact's delta.
PINNED=$(tr -d '[:space:]' < expected/evidence_digest.txt 2>/dev/null)
if [ -z "$PINNED" ]; then
    echo "[-] expected/evidence_digest.txt is missing or empty" >&2
    emit_failure "expected/evidence_digest.txt is missing or empty"
    exit 1
fi
MANIFEST=$(python3 -c 'import json;print(json.load(open("poc.json"))["verification"]["evidence_digest"])' 2>/dev/null || true)
if [ -z "$MANIFEST" ] || [ "$MANIFEST" != "$PINNED" ]; then
    echo "[-] poc.json.verification.evidence_digest does not match expected/evidence_digest.txt" >&2
    emit_failure "manifest evidence_digest is missing or differs from expected/evidence_digest.txt"
    exit 1
fi

if ! docker build -q -t "$IMG" . >/dev/null 2>"$BUILD_LOG"; then
    echo "[-] docker build failed"
    cat "$BUILD_LOG" >&2
    emit_failure "docker build failed (pinned release tarballs must be downloadable)"
    exit 1
fi

rm -f "$LOG"
set +e
docker run --rm \
    --network=none \
    --cap-drop=ALL \
    --security-opt=no-new-privileges \
    --pids-limit=512 \
    --memory=3g \
    "$IMG" >"$LOG" 2>&1
rc=$?
set +e

if [ ! -s "$LOG" ]; then
    echo "[-] the driver produced no log" >&2
    emit_failure "the driver container produced no log (docker run rc=$rc)"
    exit 1
fi

cat "$LOG"

python3 - "$LOG" "$rc" "$PINNED" "$START_EPOCH" <<'PY'
import datetime, hashlib, json, sys

log_path, run_rc, pinned, start_epoch = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
log = open(log_path, encoding="utf-8", errors="replace").read()

records = {}
for line in log.splitlines():
    if line.startswith("RESULT_JSON:"):
        rec = json.loads(line[len("RESULT_JSON:"):])
        records[rec["build"]] = rec["observations"]

def get(build, key):
    return records.get(build, {}).get(key, {})

def ok(build, key):
    return get(build, key).get("rc") == 0

def out(build, key):
    return (get(build, key).get("out") or "").strip()

def err(build, key):
    return (get(build, key).get("err") or "").strip()

def delta(build, key):
    return get(build, key).get("auth_requests_delta")

CANARY = "vulnz-canary-7f3a"
COLON_USER = "prefix_user:segment"

def normalize():
    result = {}
    for build in ("vulnerable", "fixed"):
        http = get(build, "colon_login_foreign_password_http")
        result[build] = {
            "version": out(build, "server_version"),
            "baseline_login_ok": ok(build, "baseline_prefix_user_login"),
            "baseline_user": out(build, "baseline_prefix_user_login"),
            "baseline_canary_denied": not ok(build, "baseline_prefix_user_canary_read"),
            "colon_login_ok": ok(build, "colon_login_foreign_password_native"),
            "colon_login_user": out(build, "colon_login_foreign_password_native"),
            "colon_login_requests": delta(build, "colon_login_foreign_password_native"),
            "colon_http_status": http.get("status"),
            "colon_http_ok": http.get("status") == 200 and http.get("body") == COLON_USER,
            "colon_canary_read": out(build, "colon_login_foreign_password_canary_read") == CANARY,
            "own_password_ok": ok(build, "colon_login_own_password"),
            "own_password_requests": delta(build, "colon_login_own_password"),
            "wrong_password_rejected": not ok(build, "colon_login_wrong_password"),
        }
    return result

norm = normalize()
digest = hashlib.sha256(json.dumps(norm, sort_keys=True).encode()).hexdigest()

checks = []
def check(name, condition, detail):
    checks.append({"name": name, "status": "pass" if condition else "fail", "detail": detail})

v, f = norm.get("vulnerable", {}), norm.get("fixed", {})

check("vulnerable release runs", v.get("version") == "26.9.55.4", v.get("version"))
check("fixed release runs", f.get("version") == "26.9.56.21", f.get("version"))

check("vulnerable: colon user logs in with another user's password",
      v.get("colon_login_ok") and v.get("colon_login_user") == COLON_USER,
      f"currentUser()={v.get('colon_login_user')!r} requests={v.get('colon_login_requests')}")
check("vulnerable: the colon login built a Basic credential for the auth server",
      v.get("colon_login_requests") == 1,
      "ClickHouse sent base64('prefix_user:segment:secret'); RFC 7617 split it at the first colon into user=prefix_user password=segment:secret")
check("vulnerable: HTTP interface has the same bypass",
      v.get("colon_http_ok") is True,
      f"HTTP status={v.get('colon_http_status')}")
check("vulnerable: attacker's own account is denied the protected row",
      v.get("baseline_canary_denied") is True,
      "prefix_user -> ACCESS_DENIED on protected.secrets")
check("vulnerable: escalated session reads the protected row",
      v.get("colon_canary_read") is True,
      f"canary read as {COLON_USER}")

check("fixed: colon user login is refused",
      f.get("colon_login_ok") is False and f.get("colon_login_user") == "",
      (err("fixed", "colon_login_foreign_password_native") or "no output").splitlines()[0][:160])
check("fixed: no Basic credential is built or sent for a colon user name",
      f.get("colon_login_requests") == 0 and f.get("own_password_requests") == 0,
      f"colon login auth_requests_delta={f.get('colon_login_requests')}, own-password login auth_requests_delta={f.get('own_password_requests')}")
check("fixed: HTTP interface refuses the login",
      f.get("colon_http_status") == 403 and f.get("colon_http_ok") is False,
      f"HTTP status={f.get('colon_http_status')}")
check("fixed: escalated session cannot read the protected row",
      f.get("colon_canary_read") is False,
      "no session is created")

# Regression controls: the guard must not break legitimate logins.
for name, build in (("vulnerable", v), ("fixed", f)):
    check(f"{name}: legit HTTP Basic login of prefix_user still works",
          build.get("baseline_login_ok") is True and build.get("baseline_user") == "prefix_user",
          f"currentUser()={build.get('baseline_user')!r}")
    check(f"{name}: colon user's own password method still works",
          build.get("own_password_ok") is True,
          f"auth_requests_delta={build.get('own_password_requests')}")
    check(f"{name}: wrong password still rejected",
          build.get("wrong_password_rejected") is True, "AUTHENTICATION_FAILED")

check("normalized observations match the pinned evidence digest",
      digest == pinned, f"{digest} vs pinned {pinned}")

checked_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
fresh = datetime.datetime.strptime(checked_at, "%Y-%m-%dT%H:%M:%SZ").replace(
    tzinfo=datetime.timezone.utc).timestamp() >= start_epoch - 2
check("result is fresh (not a reused earlier run)", fresh, f"checked_at={checked_at}")

passed = run_rc == 0 and all(c["status"] == "pass" for c in checks)

result = {
    "poc_id": "vulnz-2464",
    "verifier": "verify.sh",
    "container_run_rc": run_rc,
    "vulnerable": {
        "release": "v26.9.55.4-stable",
        "version": v.get("version"),
        "observation": f"login as {COLON_USER!r} with the password of 'prefix_user' yielded a session as {v.get('colon_login_user')!r} and read {CANARY!r}",
        "signature": "HTTP 200 + SELECT currentUser() = 'prefix_user:segment' for a colon user name",
    },
    "fixed": {
        "release": "v26.9.56.21-stable",
        "version": f.get("version"),
        "observation": f"the same login is refused (HTTP {f.get('colon_http_status')}, AUTHENTICATION_FAILED, no auth request sent)",
        "signature": "HTTP 403 + Code 516 AUTHENTICATION_FAILED, auth_requests_delta = 0",
    },
    "normalized_observations": norm,
    "evidence_digest": digest,
    "checks": checks,
    "pass": passed,
    "checked_at": checked_at,
}
with open("result.json", "w", encoding="utf-8") as handle:
    json.dump(result, handle, indent=2, sort_keys=True)
    handle.write("\n")

print()
for c in checks:
    print(f"[{'PASS' if c['status'] == 'pass' else 'FAIL'}] {c['name']}: {c['detail']}")
print(f"\nevidence_digest: {digest}")
print("[+] PASS vulnz-2464" if passed else "[-] FAIL vulnz-2464")
sys.exit(0 if passed else 1)
PY
status=$?

if [ "$JSON" = "1" ] && [ -f result.json ]; then
    cat result.json
fi

exit $status
