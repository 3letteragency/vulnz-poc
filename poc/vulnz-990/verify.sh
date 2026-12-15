#!/bin/sh
# Deterministic wrapper for the migrated Ktor LDAP package: build+start the
# vulnerable/fixed pair, run the original test.sh, and emit result.json.
set -u
cd "$(dirname "$0")"
LOG="${TMPDIR:-/tmp}/vulnz-990-verify.log"
docker compose up -d --build
set +e
./test.sh >"$LOG" 2>&1
rc=$?
set -e
cat "$LOG"
python3 - "$LOG" "$rc" <<'PY' >result.json
import datetime, json, re, sys
log = open(sys.argv[1], encoding="utf-8", errors="replace").read()
rc = int(sys.argv[2])
def codes(prefix):
    m = re.search(r"^" + prefix + r"[^\n]*alice:\(empty\)=(\d+) alice:secret=(\d+) alice:wrong=(\d+)", log, re.M)
    return tuple(map(int, m.groups())) if m else (None, None, None)
v = codes("vulnerable")
f = codes("fixed")
ok = rc == 0 and v == (200, 200, 401) and f == (401, 200, 401) and "[+] PASS" in log
out = {
    "poc_id": "vulnz-990",
    "verifier": "verify.sh",
    "vulnerable": {"version": "3.6.1", "empty": v[0], "secret": v[1], "wrong": v[2]},
    "fixed": {"version": "3.6.2", "empty": f[0], "secret": f[1], "wrong": f[2]},
    "checks": [
        {"name": "vulnerable accepts empty password", "status": "pass" if v[0] == 200 else "fail"},
        {"name": "fixed rejects empty password", "status": "pass" if f[0] == 401 else "fail"},
        {"name": "correct password still works", "status": "pass" if f[1] == 200 else "fail"},
    ],
    "pass": ok,
    "test_rc": rc,
    "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
print(json.dumps(out, indent=2))
sys.exit(0 if ok else 1)
PY
