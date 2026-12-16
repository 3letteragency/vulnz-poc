#!/bin/sh
# vulnz-2425 — deterministic reproduction of CVE-2026-132226 (CAPEv2, CWE-22).
#
# Runs the vendored, commit-pinned vulnerable implementation (5eead011d) and
# the upstream-fixed implementation (3f6a2abff) through the same harness,
# then emits result.json.  Exit code is 0 only when the vulnerable build
# writes outside cape-external and executes the planted module, and the fixed
# build confines the write and never imports it.
set -u
cd "$(dirname "$0")" || exit 2

PY=python3
command -v "$PY" >/dev/null 2>&1 || { echo "FAIL: python3 not found" >&2; exit 2; }

OUT="${TMPDIR:-/tmp}/vulnz-2425-verify"
rm -rf "$OUT"
mkdir -p "$OUT"

"$PY" harness.py --expect vulnerable --json-out "$OUT/vulnerable.json" >"$OUT/vulnerable.log" 2>&1
vrc=$?
"$PY" harness.py --expect fixed --json-out "$OUT/fixed.json" >"$OUT/fixed.log" 2>&1
frc=$?

echo "===== vulnerable (5eead011d) ====="
cat "$OUT/vulnerable.log"
echo "===== fixed (3f6a2abff) ====="
cat "$OUT/fixed.log"

"$PY" - "$OUT/vulnerable.json" "$OUT/fixed.json" "$vrc" "$frc" <<'PY' >result.json
import datetime, hashlib, json, os, sys

vpath, fpath, vrc, frc = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])

def load(p):
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)

v = load(vpath)
f = load(fpath)

checks = [
    {"name": "vulnerable write escapes cape-external", "status": "pass" if v["write_inside_cape_external"] is False else "fail"},
    {"name": "vulnerable plants module under modules/processing", "status": "pass" if v["planted_module"] is True else "fail"},
    {"name": "vulnerable loader executes planted module", "status": "pass" if v["loader_imported_payload"] is True and v["rce_marker"] == "CAPE-2425-RCE-EXECUTED" else "fail"},
    {"name": "fixed write confined to cape-external", "status": "pass" if f["write_inside_cape_external"] is True else "fail"},
    {"name": "fixed never plants module", "status": "pass" if f["planted_module"] is False else "fail"},
    {"name": "fixed loader never executes payload", "status": "pass" if f["loader_imported_payload"] is False else "fail"},
    {"name": "vulnerable harness exit 0", "status": "pass" if vrc == 0 else "fail"},
    {"name": "fixed harness exit 0", "status": "pass" if frc == 0 else "fail"},
]

evidence = {
    "vulnerable": {k: v[k] for k in (
        "source_commit", "request_options", "derived_opt_filename", "details_path",
        "write_inside_cape_external", "planted_module_path", "planted_module",
        "payload_sha256_normalised", "loader_imported_payload", "rce_marker")},
    "fixed": {k: f[k] for k in (
        "source_commit", "request_options", "derived_opt_filename", "details_path",
        "write_inside_cape_external", "planted_module_path", "planted_module",
        "payload_sha256_normalised", "loader_imported_payload", "rce_marker")},
}
digest = hashlib.sha256(json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
ok = all(c["status"] == "pass" for c in checks)

out = {
    "poc_id": "vulnz-2425",
    "cve": "CVE-2026-132226",
    "verifier": "verify.sh",
    "bug_class": "CWE-22 path traversal",
    "source": {
        "vulnerable": "kevoreilly/CAPEv2 5eead011d13d74cf0e8699967d36bf91e1a86db4",
        "fixed": "kevoreilly/CAPEv2 3f6a2abff0eb7420f0bf78386208fe270fc16945",
    },
    "vulnerable": {
        "opt_filename": v["derived_opt_filename"],
        "write_path": v["details_path"],
        "inside_cape_external": v["write_inside_cape_external"],
        "planted_module": f"{v['planted_module_path']}",
        "module_executed": v["loader_imported_payload"],
        "marker": v["rce_marker"],
    },
    "fixed": {
        "opt_filename": f["derived_opt_filename"],
        "write_path": f["details_path"],
        "inside_cape_external": f["write_inside_cape_external"],
        "planted_module": f["planted_module"],
        "module_executed": f["loader_imported_payload"],
        "marker": f["rce_marker"],
    },
    "checks": checks,
    "evidence_digest": digest,
    "pass": ok,
    "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
print(json.dumps(out, indent=2, sort_keys=False))
sys.exit(0 if ok else 1)
PY
rc=$?
echo "result.json emitted (rc=$rc)"
exit "$rc"
