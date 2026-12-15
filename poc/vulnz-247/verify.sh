#!/bin/sh
# Deterministic vulnerable/fixed verification for the Nextcloud OCM calendar
# share-update PoC.  Brings up the pinned pair, runs the trigger, keeps the full
# log under expected/, emits result.json, and exits non-zero on any FAIL.
#
#   ./verify.sh          # human log, writes result.json
#   ./verify.sh --json   # same, then prints result.json
set -u
cd "$(dirname "$0")"

WANT_JSON=0
[ "${1:-}" = "--json" ] && WANT_JSON=1

mkdir -p expected
LOG=expected/run-full.txt

docker compose up -d
set +e
./test.sh >"$LOG" 2>&1
rc=$?
set -e

# Deterministic summary (the full log also contains occ setup output).
grep -E '^(vulnerable|fixed|\[\+\])' "$LOG" >expected/run.txt || true
cat "$LOG"

python3 - "$rc" <<'PY'
import datetime, json, re, sys

rc = int(sys.argv[1])
log = open("expected/run-full.txt", encoding="utf-8", errors="replace").read()

v = re.search(r"^vulnerable 35\.0\.3: initial=(\d+) update=(\d+)", log, re.M)
f = re.search(r"^fixed\s+35\.0\.4: initial=(\d+) update=(\d+)", log, re.M)
vdb = re.search(r"^vulnerable db: (.+)$", log, re.M)
fdb = re.search(r"^fixed\s+db: (.+)$", log, re.M)

vi, vu = (int(v.group(1)), int(v.group(2))) if v else (None, None)
fi, fu = (int(f.group(1)), int(f.group(2))) if f else (None, None)
vdb_s = vdb.group(1).strip() if vdb else ""
fdb_s = fdb.group(1).strip() if fdb else ""

checks = [
    ("vulnerable initial share accepted", vi == 201),
    ("vulnerable forged update accepted", vu == 201),
    ("vulnerable row stores attacker token", '"token":"attacker-token"' in vdb_s),
    ("vulnerable row grants read/write permissions", '"permissions":15' in vdb_s),
    ("fixed initial share accepted", fi == 201),
    ("fixed forged update rejected", fu == 403),
    ("fixed row keeps original token", '"token":"token-one"' in fdb_s),
    ("fixed row keeps read-only permissions", '"permissions":1' in fdb_s),
    ("trigger exit status is zero", rc == 0),
    ("test harness reported PASS", "[+] PASS" in log),
]
ok = all(passed for _, passed in checks)

out = {
    "poc_id": "vulnz-247",
    "verifier": "verify.sh",
    "vulnerable": {"version": "35.0.3", "initial": vi, "update": vu, "db": vdb_s},
    "fixed": {"version": "35.0.4", "initial": fi, "update": fu, "db": fdb_s},
    "checks": [{"name": name, "status": "pass" if passed else "fail"} for name, passed in checks],
    "pass": ok,
    "test_rc": rc,
    "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open("result.json", "w", encoding="utf-8") as fh:
    fh.write(json.dumps(out, indent=2) + "\n")

print("[+] PASS: unrelated OCM sender overwrites token/permissions only on 35.0.3" if ok
      else "[-] FAIL: vulnerable/fixed delta not observed")
sys.exit(0 if ok else 1)
PY

if [ "$WANT_JSON" = 1 ]; then
    cat result.json
fi
exit 0
