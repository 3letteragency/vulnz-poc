#!/bin/sh
# Deterministic verification for CVE-2026-151155 (NASA SBN-Client unchecked
# MsgSz stack buffer overflow).  Builds the container image, runs both receive
# paths against the pinned vulnerable (v1.0_cfe_6.7) and fixed (0ae2373)
# objects, and emits result.json.  Exit status is nonzero on FAIL.
set -u
cd "$(dirname "$0")"

LOG="${TMPDIR:-/tmp}/vulnz-1755-verify.log"
IMG="vulnz-1755-poc:local"

docker build -q -t "$IMG" . >/dev/null || { echo "[-] docker build failed"; exit 1; }

set +e
docker run --rm --network=none --cap-drop=ALL --security-opt=no-new-privileges \
  --pids-limit=128 --memory=1g "$IMG" >"$LOG" 2>&1
rc=$?
set -e
cat "$LOG"

python3 - "$LOG" "$rc" <<'PY' >result.json
import datetime, hashlib, json, re, sys

log = open(sys.argv[1], encoding="utf-8", errors="replace").read()
rc = int(sys.argv[2])

def section(name):
    m = re.search(r"^===== %s \(rc=(-?\d+)\) =====\n(.*?)(?=^===== (?:vulnerable|fixed) / |\Z)" % re.escape(name),
                  log, re.S | re.M)
    if not m:
        return None, ""
    return int(m.group(1)), m.group(2)

vapp_rc, vapp = section("vulnerable / ingest_app_message")
vhb_rc, vhb = section("vulnerable / recv_msg heartbeat")
fapp_rc, fapp = section("fixed / ingest_app_message")
fhb_rc, fhb = section("fixed / recv_msg heartbeat")

def asan_vuln(text, frame):
    return ("ERROR: AddressSanitizer: stack-buffer-overflow" in text
            and "in CFE_SBN_CLIENT_ReadBytes" in text
            and ("in %s" % frame) in text)

vapp_ok = vapp_rc not in (None, 0) and asan_vuln(vapp, "ingest_app_message")
vhb_ok = vhb_rc not in (None, 0) and asan_vuln(vhb, "recv_msg")
fapp_ok = (fapp_rc == 0 and "AddressSanitizer" not in fapp
           and "CFE_SBN_Client_ReadBytes: MsgSz (65535) > CFE_SBN_CLIENT_MAX_MESSAGE_SIZE" in fapp
           and "CFE_SBN_Client_ReadBytes returned a bad status = 0xCA000003" in fapp)
fhb_ok = (fhb_rc == 0 and "AddressSanitizer" not in fhb
          and "CFE_SBN_Client_ReadBytes: MsgSz (65535) > CFE_SBN_CLIENT_MAX_MESSAGE_SIZE" in fhb
          and "recv_msg returned 0xCA000003" in fhb)

def write_size(text):
    m = re.search(r"WRITE of size (\d+)", text)
    return int(m.group(1)) if m else None

obs = {
    "vulnerable_ingest": {
        "rc": vapp_rc,
        "asan": "stack-buffer-overflow" in vapp,
        "frames": [f for f in ("CFE_SBN_CLIENT_ReadBytes", "ingest_app_message", "recv_msg")
                   if ("in %s" % f) in vapp],
        "write_size": write_size(vapp),
    },
    "vulnerable_recv_msg": {
        "rc": vhb_rc,
        "asan": "stack-buffer-overflow" in vhb,
        "frames": [f for f in ("CFE_SBN_CLIENT_ReadBytes", "recv_msg")
                   if ("in %s" % f) in vhb],
        "write_size": write_size(vhb),
    },
    "fixed_ingest": {
        "rc": fapp_rc,
        "rejected": fapp_ok,
        "status": "0xCA000003" if "0xCA000003" in fapp else None,
    },
    "fixed_recv_msg": {
        "rc": fhb_rc,
        "rejected": fhb_ok,
        "status": "0xCA000003" if "0xCA000003" in fhb else None,
    },
}
canonical = json.dumps({"poc_id": "vulnz-1755", "cve": "CVE-2026-151155",
                        "observations": obs}, sort_keys=True, separators=(",", ":"))
digest = hashlib.sha256(canonical.encode()).hexdigest()
ok = rc == 0 and vapp_ok and vhb_ok and fapp_ok and fhb_ok

out = {
    "poc_id": "vulnz-1755",
    "cve": "CVE-2026-151155",
    "verifier": "verify.sh",
    "product": "NASA SBN-Client (nasa/SBN-Client)",
    "vulnerable": {"version": "v1.0_cfe_6.7", "commit": "8ab0cfb"},
    "fixed": {"commit": "0ae2373375d46b7348e1c861d255616f6eadaa75"},
    "observations": obs,
    "checks": [
        {"name": "vulnerable ingest_app_message ASan stack-buffer-overflow",
         "status": "pass" if vapp_ok else "fail"},
        {"name": "vulnerable recv_msg ASan stack-buffer-overflow",
         "status": "pass" if vhb_ok else "fail"},
        {"name": "fixed ingest_app_message rejects MsgSz>32768",
         "status": "pass" if fapp_ok else "fail"},
        {"name": "fixed recv_msg rejects MsgSz>32768",
         "status": "pass" if fhb_ok else "fail"},
    ],
    "evidence_digest": digest,
    "pass": ok,
    "test_rc": rc,
    "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
print(json.dumps(out, indent=2))
sys.exit(0 if ok else 1)
PY
