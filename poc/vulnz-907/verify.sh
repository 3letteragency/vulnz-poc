#!/bin/sh
# Deterministic containerized verification for FFmpeg MACE6 heap-buffer-overflow (vulnz-907).
set -u
cd "$(dirname "$0")"
LOG="${TMPDIR:-/tmp}/vulnz-907-verify.log"
IMG="vulnz-907-poc:local"
docker build -q -t "$IMG" . >/dev/null
set +e
docker run --rm --network=none --cap-drop=ALL --security-opt=no-new-privileges \
  --pids-limit=128 --memory=1g "$IMG" >"$LOG" 2>&1
rc=$?
set -e
cat "$LOG"
python3 - "$LOG" "$rc" <<'PY' >result.json
import datetime, json, re, sys
log = open(sys.argv[1], encoding="utf-8", errors="replace").read()
rc = int(sys.argv[2])
v = re.search(r"^\[\+\] vulnerable 8\.0\.3: (.+)$", log, re.M)
f = re.search(r"^\[\+\] fixed 8\.0\.4: (.+)$", log, re.M)
vuln = v.group(1).strip() if v else ""
fixed = f.group(1).strip() if f else ""
ok = rc == 0 and "heap-buffer-overflow" in vuln and "chomp6" in vuln and "AVERROR_INVALIDDATA" in fixed and "[+] PASS" in log
out = {
    "poc_id": "vulnz-907",
    "verifier": "verify.sh",
    "vulnerable": {"version": "8.0.3", "observation": vuln},
    "fixed": {"version": "8.0.4", "observation": fixed},
    "checks": [
        {"name": "vulnerable ASan signature", "status": "pass" if "heap-buffer-overflow" in vuln and "chomp6" in vuln else "fail"},
        {"name": "fixed rejects cleanly", "status": "pass" if "AVERROR_INVALIDDATA" in fixed else "fail"},
    ],
    "pass": ok,
    "test_rc": rc,
    "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
print(json.dumps(out, indent=2))
sys.exit(0 if ok else 1)
PY
