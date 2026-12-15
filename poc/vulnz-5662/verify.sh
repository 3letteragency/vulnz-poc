#!/bin/sh
# Deterministic verification for vulnz-5662.
#
# Builds the pinned vulnerable (nats-server v2.14.10) and fixed (v2.14.11)
# binaries plus the Go harness, runs both under an isolated, netless container
# (loopback only), and turns the harness observations into result.json.
set -u
cd "$(dirname "$0")"

IMG="vulnz-5662-poc:local"
LOG="${TMPDIR:-/tmp}/vulnz-5662-verify.log"

docker build -q -t "$IMG" . >/dev/null || {
  echo "docker build failed" >&2
  exit 2
}

set +e
docker run --rm \
  --network=none \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --pids-limit=256 \
  --memory=1g \
  "$IMG" >"$LOG" 2>&1
rc=$?
set -e

cat "$LOG"

python3 - "$LOG" "$rc" <<'PY' >result.json
import datetime
import hashlib
import json
import sys

log_path, rc = sys.argv[1], int(sys.argv[2])
text = open(log_path, encoding="utf-8", errors="replace").read()

obs = None
marker = "[obs] "
idx = text.rfind(marker)
if idx >= 0:
    try:
        obs = json.loads(text[idx + len(marker):])
    except json.JSONDecodeError:
        obs = None

checks = []


def add(name, ok, detail):
    checks.append({"name": name, "status": "pass" if ok else "fail", "detail": detail})


if not isinstance(obs, dict) or "vulnerable" not in obs or "fixed" not in obs:
    out = {
        "poc_id": "vulnz-5662",
        "verifier": "verify.sh",
        "pass": False,
        "test_rc": rc,
        "error": "harness did not emit a parsable [obs] block",
        "checks": [{"name": "harness observations", "status": "fail"}],
        "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    print(json.dumps(out, indent=2))
    sys.exit(1)

v = obs["vulnerable"]
f = obs["fixed"]
vl = v.get("log", {})
fl = f.get("log", {})
vf = v.get("forged_sentinel", {})
ff = f.get("forged_sentinel", {})
vc = v.get("control_valid_sentinel", {})
fc = f.get("control_valid_sentinel", {})
va = v.get("control_app_user", {})
fa = f.get("control_app_user", {})
vn = v.get("control_no_jwt", {})
fn = f.get("control_no_jwt", {})

# Control: the harness itself can authenticate and exchange a message in APP
# on both binaries.
for label, ctl in (("vulnerable", va), ("fixed", fa)):
    add(f"{label}: APP user JWT connects and echoes",
        ctl.get("connected") is True and ctl.get("echo") is True,
        f"connected={ctl.get('connected')} echo={ctl.get('echo')} error={ctl.get('error')!r}")

# Control: a correctly signed sentinel is delegated to the callout service and
# the client lands in APP.  This proves the callout topology works on both.
for label, ctl in (("vulnerable", vc), ("fixed", fc)):
    add(f"{label}: valid sentinel -> callout -> APP placement",
        ctl.get("connected") is True and ctl.get("echo") is True
        and ctl.get("callout_requests") == 1 and ctl.get("app_monitor_messages", 0) >= 1,
        f"connected={ctl.get('connected')} echo={ctl.get('echo')} "
        f"callout_requests={ctl.get('callout_requests')} "
        f"app_monitor_messages={ctl.get('app_monitor_messages')}")

# Control: no JWT in operator mode is rejected before any callout on both.
for label, ctl in (("vulnerable", vn), ("fixed", fn)):
    add(f"{label}: no-JWT client rejected without callout",
        ctl.get("connected") is False and ctl.get("callout_requests") == 0,
        f"connected={ctl.get('connected')} callout_requests={ctl.get('callout_requests')} "
        f"error={ctl.get('error')!r}")

# Both binaries must have failed local JWT validation for the forged sentinel,
# otherwise the delta would be about something else.
for label, lg in (("vulnerable", vl), ("fixed", fl)):
    add(f"{label}: sentinel nonce signature rejected locally",
        lg.get("signature_not_verified") is True,
        f"signature_not_verified={lg.get('signature_not_verified')}")

# Vulnerable: the unvalidated sentinel is still delegated (auth callout request
# emitted in $G, carrying the client JWT and cleartext credentials; the client
# is held for the auth timeout).
add("vulnerable: forged sentinel delegated to the auth callout",
    vf.get("connected") is False
    and "Authorization Violation" in (vf.get("error") or "")
    and vf.get("latency_ms", 0) >= 1500
    and vf.get("callout_requests") == 0
    and vl.get("forged_request_published") is True
    and vl.get("forged_request_sentinel") is True
    and vl.get("callout_timeout_account") == "$G",
    f"connected={vf.get('connected')} latency_ms={vf.get('latency_ms')} "
    f"forged_request_published={vl.get('forged_request_published')} "
    f"forged_request_sentinel={vl.get('forged_request_sentinel')} "
    f"callout_timeout_account={vl.get('callout_timeout_account')!r} "
    f"callout_service_requests={vf.get('callout_requests')}")

# Vulnerable: exactly one extra callout request (the valid-sentinel control
# plus the forged one).
add("vulnerable: forged sentinel adds an auth callout request",
    vl.get("callout_request_count") == 2,
    f"callout_request_count={vl.get('callout_request_count')}")

# Fixed: rejected immediately, no request is emitted at all.
add("fixed: forged sentinel rejected before the auth callout",
    ff.get("connected") is False
    and "Authorization Violation" in (ff.get("error") or "")
    and ff.get("latency_ms", 10**6) <= 750
    and fl.get("forged_request_published") is False
    and fl.get("callout_request_count") == 1
    and not fl.get("callout_timeout_account"),
    f"connected={ff.get('connected')} latency_ms={ff.get('latency_ms')} "
    f"forged_request_published={fl.get('forged_request_published')} "
    f"callout_request_count={fl.get('callout_request_count')} "
    f"callout_timeout_account={fl.get('callout_timeout_account')!r}")

# Differential: the vulnerable rejection waits for the callout timeout, the
# fixed one does not.
add("delta: vulnerable holds the connection for the callout timeout",
    vf.get("latency_ms", 0) - ff.get("latency_ms", 0) >= 1000,
    f"vulnerable_latency_ms={vf.get('latency_ms')} fixed_latency_ms={ff.get('latency_ms')}")

# The forged request must never reach the AUTH-account callout service on
# either binary: this PoC demonstrates improper delegation and credential
# exposure in $G, not an end-to-end authorization bypass.
for label, ctl in (("vulnerable", vc), ("fixed", fc)):
    add(f"{label}: callout service only saw the valid sentinel",
        ctl.get("callout_requests") == 1 and ctl.get("app_monitor_messages", 0) >= 1,
        f"callout_requests={ctl.get('callout_requests')}")

ok = rc == 0 and all(c["status"] == "pass" for c in checks)

normalized = {
    "vulnerable": {
        "control_app_user": {k: va.get(k) for k in ("connected", "echo")},
        "control_valid_sentinel": {k: vc.get(k) for k in ("connected", "echo", "callout_requests", "app_monitor_messages")},
        "forged_sentinel": {k: vf.get(k) for k in ("connected", "error", "callout_requests", "app_monitor_messages")},
        "forged_latency_bucket": "timeout" if vf.get("latency_ms", 0) >= 1500 else "fast",
        "control_no_jwt": {k: vn.get(k) for k in ("connected", "callout_requests")},
        "log": {k: vl.get(k) for k in ("signature_not_verified", "callout_request_count", "forged_request_published", "forged_request_sentinel", "callout_timeout_account")},
    },
    "fixed": {
        "control_app_user": {k: fa.get(k) for k in ("connected", "echo")},
        "control_valid_sentinel": {k: fc.get(k) for k in ("connected", "echo", "callout_requests", "app_monitor_messages")},
        "forged_sentinel": {k: ff.get(k) for k in ("connected", "error", "callout_requests", "app_monitor_messages")},
        "forged_latency_bucket": "timeout" if ff.get("latency_ms", 0) >= 1500 else "fast",
        "control_no_jwt": {k: fn.get(k) for k in ("connected", "callout_requests")},
        "log": {k: fl.get(k) for k in ("signature_not_verified", "callout_request_count", "forged_request_published", "forged_request_sentinel", "callout_timeout_account")},
    },
}
digest = hashlib.sha256(
    json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode()
).hexdigest()

out = {
    "poc_id": "vulnz-5662",
    "verifier": "verify.sh",
    "vulnerable": {
        "version": "v2.14.10",
        "observation": (
            f"forged sentinel rejected after {vf.get('latency_ms')} ms; server published "
            f"{vl.get('callout_request_count')} $SYS.REQ.USER.AUTH requests "
            f"(one in account {vl.get('callout_timeout_account')}) carrying the client JWT "
            f"and cleartext credentials"
        ),
    },
    "fixed": {
        "version": "v2.14.11",
        "observation": (
            f"forged sentinel rejected after {ff.get('latency_ms')} ms; "
            f"{fl.get('callout_request_count')} $SYS.REQ.USER.AUTH request(s), all from the "
            f"valid-sentinel control"
        ),
    },
    "checks": checks,
    "pass": ok,
    "test_rc": rc,
    "evidence_digest": "sha256:" + digest,
    "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
print(json.dumps(out, indent=2))
sys.exit(0 if ok else 1)
PY
