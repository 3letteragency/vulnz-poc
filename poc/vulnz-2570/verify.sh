#!/bin/sh
# Deterministic verification for CVE-2026-115487 (genai-toolbox tool auth bypass).
# Builds the vulnerable and fixed toolbox binaries, runs both, calls an
# authRequired tool with no credentials, and asserts the observed delta.
set -u
cd "$(dirname "$0")"

IMG="vulnz-2570-poc:local"
TMP="${TMPDIR:-/tmp}"
LOG="$TMP/vulnz-2570-run.log"
BUILDLOG="$TMP/vulnz-2570-build.log"
RESULT="$(pwd)/result.json"

docker build -q -t "$IMG" . >"$BUILDLOG" 2>&1 || {
  cat "$BUILDLOG"
  echo "docker build failed" >&2
  exit 2
}

set +e
docker run --rm --network=none --cap-drop=ALL --security-opt=no-new-privileges \
  --pids-limit=256 --memory=2g "$IMG" >"$LOG" 2>&1
rc=$?
set -e

cat "$LOG"

python3 - "$LOG" "$rc" >"$RESULT" <<'PY'
import json
import re
import sys

log = open(sys.argv[1], encoding="utf-8", errors="replace").read()
rc = int(sys.argv[2])

obs = {}
for line in log.splitlines():
    parts = line.split(" ", 4)
    if len(parts) < 4:
        continue
    kind, build, tool, status = parts[0], parts[1], parts[2], parts[3]
    body = parts[4] if len(parts) > 4 else ""
    if kind not in ("MANIFEST", "INVOKE"):
        continue
    # Skip container engine noise before harness output.
    if not status.isdigit():
        continue
    obs[(kind, build, tool)] = {"status": int(status), "body": body}

def get(kind, build, tool):
    return obs.get((kind, build, tool))

v_manifest = get("MANIFEST", "vuln", "privileged_wait") or {"status": 0, "body": ""}
v_priv = get("INVOKE", "vuln", "privileged_wait") or {"status": 0, "body": ""}
f_priv = get("INVOKE", "fixed", "privileged_wait") or {"status": 0, "body": ""}
v_pub = get("INVOKE", "vuln", "public_wait") or {"status": 0, "body": ""}
f_pub = get("INVOKE", "fixed", "public_wait") or {"status": 0, "body": ""}

manifest_auth_required = []
try:
    m = json.loads(v_manifest["body"])
    manifest_auth_required = (
        m.get("tools", {}).get("privileged_wait", {}).get("authRequired", [])
    )
except Exception:
    pass

vuln_ok = (
    v_priv["status"] == 200
    and "completed successfully" in v_priv["body"]
    and manifest_auth_required == ["privileged-auth"]
)
fixed_ok = (
    f_priv["status"] == 401
    and "tool invocation not authorized" in f_priv["body"]
)
control_ok = v_pub["status"] == 200 and f_pub["status"] == 200
harness_ok = rc == 0 and "RESULT PASS" in log

checks = [
    {
        "name": "manifest advertises authRequired for privileged tool",
        "status": "pass" if manifest_auth_required == ["privileged-auth"] else "fail",
        "observed": manifest_auth_required,
    },
    {
        "name": "vulnerable v1.14.0 executes authRequired tool without credentials",
        "status": "pass" if vuln_ok else "fail",
        "observed": v_priv,
    },
    {
        "name": "fixed build rejects unauthenticated invocation (HTTP 401)",
        "status": "pass" if fixed_ok else "fail",
        "observed": f_priv,
    },
    {
        "name": "control tool without authRequired works on both builds",
        "status": "pass" if control_ok else "fail",
        "observed": {"vulnerable": v_pub, "fixed": f_pub},
    },
    {
        "name": "harness completed",
        "status": "pass" if harness_ok else "fail",
    },
]

ok = all(c["status"] == "pass" for c in checks)

out = {
    "poc_id": "vulnz-2570",
    "verifier": "verify.sh",
    "cve": "CVE-2026-115487",
    "target": {
        "product": "genai-toolbox",
        "vulnerable": "v1.14.0 (6b743efff8bf0541d0ec6b204084a6a7ce492adf)",
        "fixed": "v1.14.0 + 00ce6356a539242ebb94729038efe960c7173387",
    },
    "observations": {
        "vulnerable": {
            "manifest_auth_required": manifest_auth_required,
            "invoke_status": v_priv["status"],
            "invoke_body": v_priv["body"][:300],
        },
        "fixed": {
            "invoke_status": f_priv["status"],
            "invoke_body": f_priv["body"][:300],
        },
        "control_public_tool": {
            "vulnerable_status": v_pub["status"],
            "fixed_status": f_pub["status"],
        },
    },
    "checks": checks,
    "pass": ok,
    "test_rc": rc,
}
print(json.dumps(out, indent=2))
sys.exit(0 if ok else 1)
PY
