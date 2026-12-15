#!/bin/sh
# Deterministic verifier for vulnz-5903 (Argo CD implicit bare repository RCE).
#
# Runs poc.py, which reproduces GHSA-32j2-vqvw-hj3m against a vulnerable
# (v3.6.6) and a fixed (v3.6.7) Argo CD builtin git configuration, then
# independently re-checks the observations and writes result.json.
#
# Exit status is 0 only when every assertion holds; result.json is always
# written, including on harness failure.
set -u
cd "$(dirname "$0")"

QUIET=0
for arg in "$@"; do
    [ "$arg" = "--json" ] && QUIET=1
done

# Fail closed: never let a stale PASS artifact survive a broken run.
rm -f result.json

LOG="$(mktemp "${TMPDIR:-/tmp}/vulnz-5903.XXXXXX")"
ERR="$(mktemp "${TMPDIR:-/tmp}/vulnz-5903-err.XXXXXX")"
cleanup() { rm -f "$LOG" "$ERR"; }
trap cleanup EXIT INT TERM

fail() {
    reason="$1"
    echo "[-] FAIL: $reason" >&2
    python3 - "$reason" <<'PY' >result.json
import json
import sys
reason = sys.argv[1]
print(json.dumps({
    "poc_id": "vulnz-5903",
    "signal_id": 5903,
    "cve": None,
    "ghsa": "GHSA-32j2-vqvw-hj3m",
    "verifier": "verify.sh",
    "checks": [{"name": "harness", "status": "fail", "detail": reason}],
    "error": reason,
    "pass": False,
}, indent=2, sort_keys=True))
PY
    exit 1
}

# The harness needs git with safe.bareRepository support (git >= 2.38) and
# python3. Both are checked by the harness itself; surface a clear failure.
command -v python3 >/dev/null 2>&1 || fail "python3 not found"
command -v git >/dev/null 2>&1 || fail "git not found"

set +e
python3 poc.py --json >"$LOG" 2>"$ERR"
HARNESS_RC=$?
set -e

if [ ! -s "$LOG" ]; then
    fail "poc.py produced no JSON (rc=$HARNESS_RC): $(cat "$ERR" 2>/dev/null | tail -n 3 | tr '\n' ' ')"
fi

if [ "$QUIET" -eq 0 ]; then
    cat "$LOG"
    [ -s "$ERR" ] && cat "$ERR" >&2
fi

set +e
python3 - "$LOG" "$HARNESS_RC" <<'PY' >result.json
import json
import sys
import datetime

try:
    harness = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception as exc:  # noqa: BLE001
    harness = {"error": "unparsable harness JSON: %s" % exc}
harness_rc = int(sys.argv[2])

def get(obj, *path, default=None):
    cur = obj
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur

v = get(harness, "vulnerable", "malicious", default={}) or {}
f = get(harness, "fixed", "malicious", default={}) or {}
vb = get(harness, "vulnerable", "benign", default={}) or {}
fb = get(harness, "fixed", "benign", default={}) or {}
vcfg = get(harness, "vulnerable", "builtin_config", default=[]) or []
fcfg = get(harness, "fixed", "builtin_config", default=[]) or []

checks = []

def add(name, ok, observed=None, expected=None):
    entry = {"name": name, "status": "pass" if ok else "fail"}
    if expected is not None:
        entry["expected"] = expected
    if observed is not None:
        entry["observed"] = observed
    checks.append(entry)

add("harness exited 0", harness_rc == 0, {"rc": harness_rc})
add(
    "vulnerable 3.6.6 builtin config omits safe.bareRepository",
    "safe.bareRepository" not in vcfg,
    {"builtin_config": vcfg},
    {"builtin_config": ["gc.autoDetach", "maintenance.autoDetach"]},
)
add(
    "fixed 3.6.7 builtin config sets safe.bareRepository=explicit",
    "safe.bareRepository" in fcfg,
    {"builtin_config": fcfg},
)
add(
    "builtin config delta is exactly safe.bareRepository",
    set(fcfg) - set(vcfg) == {"safe.bareRepository"}
    and not (set(vcfg) - set(fcfg)),
    {"vulnerable": vcfg, "fixed": fcfg},
    {"added": ["safe.bareRepository"], "removed": []},
)
add(
    "vulnerable: remote.origin.uploadpack command executed",
    v.get("sentinel_created") is True
    and v.get("sentinel_matches") is True
    and v.get("outcome") == "attacker_command_ran",
    {
        "sentinel_created": v.get("sentinel_created"),
        "sentinel_matches": v.get("sentinel_matches"),
        "outcome": v.get("outcome"),
    },
    {
        "sentinel_created": True,
        "sentinel_matches": True,
        "outcome": "attacker_command_ran",
    },
)
add(
    "fixed: attacker command not executed",
    f.get("sentinel_created") is False and f.get("sentinel_matches") is False,
    {
        "sentinel_created": f.get("sentinel_created"),
        "sentinel_matches": f.get("sentinel_matches"),
    },
    {"sentinel_created": False, "sentinel_matches": False},
)
add(
    "fixed: git refuses the implicit bare repository",
    f.get("outcome") == "refused_implicit_bare_repository"
    and "cannot use bare repository" in (f.get("fetch_stderr_first_line") or ""),
    {
        "outcome": f.get("outcome"),
        "fetch_stderr_first_line": f.get("fetch_stderr_first_line"),
    },
    {"outcome": "refused_implicit_bare_repository"},
)
add(
    "vulnerable: benign sync still succeeds",
    vb.get("fetch_returncode") == 0 and vb.get("sentinel_created") is False,
    {
        "fetch_returncode": vb.get("fetch_returncode"),
        "sentinel_created": vb.get("sentinel_created"),
    },
)
add(
    "fixed: benign sync still succeeds",
    fb.get("fetch_returncode") == 0 and fb.get("sentinel_created") is False,
    {
        "fetch_returncode": fb.get("fetch_returncode"),
        "sentinel_created": fb.get("sentinel_created"),
    },
)
add(
    "evidence digest present",
    isinstance(harness.get("evidence_digest"), str)
    and harness["evidence_digest"].startswith("sha256:"),
    {"evidence_digest": harness.get("evidence_digest")},
)

# The digest must cover the behaviour, not the ephemeral timestamp.
normalized = {
    "poc_id": harness.get("poc_id"),
    "ghsa": harness.get("ghsa"),
    "vulnerable": harness.get("vulnerable"),
    "fixed": harness.get("fixed"),
    "checks": harness.get("checks"),
}
import hashlib
recomputed = "sha256:" + hashlib.sha256(
    json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode()
).hexdigest()
add(
    "evidence digest matches normalized observations",
    recomputed == harness.get("evidence_digest"),
    {"recomputed": recomputed, "reported": harness.get("evidence_digest")},
)

ok = all(c["status"] == "pass" for c in checks)

out = {
    "poc_id": "vulnz-5903",
    "signal_id": 5903,
    "cve": None,
    "ghsa": "GHSA-32j2-vqvw-hj3m",
    "verifier": "verify.sh",
    "git_version": harness.get("git_version"),
    "vulnerable": {
        "version": get(harness, "vulnerable", "version"),
        "builtin_config": vcfg,
        "malicious": v,
        "benign": vb,
    },
    "fixed": {
        "version": get(harness, "fixed", "version"),
        "builtin_config": fcfg,
        "malicious": f,
        "benign": fb,
    },
    "checks": checks,
    "pass": ok,
    "evidence_digest": harness.get("evidence_digest"),
    "harness_rc": harness_rc,
    "verified_at": datetime.datetime.now(datetime.timezone.utc)
    .strftime("%Y-%m-%dT%H:%M:%SZ"),
}
print(json.dumps(out, indent=2, sort_keys=True))
sys.exit(0 if ok else 1)
PY
RC=$?
set -e

if [ "$QUIET" -eq 0 ]; then
    echo "[+] result.json written (pass=$(python3 -c 'import json;print(json.load(open("result.json"))["pass"])' 2>/dev/null))"
else
    cat result.json
fi

exit "$RC"
