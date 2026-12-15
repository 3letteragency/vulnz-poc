#!/bin/sh
# Deterministic verifier for the EMQX enhanced-authentication username binding
# flaw.  Builds the pinned 6.1.5 / 6.1.6 emqx_authn_utils code, runs the real
# SCRAM-SHA-256 exchange through the 6.1.5 helper path
# (emqx_utils_scram:authenticate/7) and the 6.1.6 authenticate_scram/5 path,
# and writes result.json.  A live broker and
# emqx_authn_scram_mnesia:authenticate/2 are not run.
#
# The container is the target: no service, no network, no mounts, read-only,
# all capabilities dropped, CPU/memory/PID limits.
set -eu

cd "$(dirname "$0")"
IMAGE="vulnz-985-emqx-scram:local"
TMP="${TMPDIR:-/tmp}/vulnz-985-verify.$$"
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

echo "[*] checking pinned sources"
sha256sum -c fetch/SHA256SUMS >/dev/null

echo "[*] building $IMAGE"
docker build -t "$IMAGE" . >"$TMP/build.log" 2>&1 || {
    cat "$TMP/build.log"
    echo "[!] build failed" >&2
    exit 1
}

run_variant() {
    variant=$1
    ebindir=$2
    echo "[*] running $variant"
    docker run --rm --network none --read-only \
        --cap-drop=ALL --security-opt=no-new-privileges \
        --pids-limit=256 --memory=1g --cpus=1 \
        "$IMAGE" \
        erl -noshell -pa /build/ebin/common -pa "/build/ebin/$ebindir" \
        -eval "harness:main([\"$variant\"])" -s init stop \
        >"$TMP/$variant.txt" 2>&1 || {
            cat "$TMP/$variant.txt"
            echo "[!] $variant harness failed" >&2
            exit 1
        }
    cat "$TMP/$variant.txt"
}

run_variant vulnerable vulnerable
run_variant fixed fixed

python3 - "$TMP/vulnerable.txt" "$TMP/fixed.txt" "$PWD/result.json" <<'PY'
import hashlib
import json
import re
import sys

vuln_path, fixed_path, out_path = sys.argv[1:4]

LINE = re.compile(
    r"^case=(?P<case>\S+) variant=(?P<variant>\S+) "
    r"connect_username=(?P<connect>\S+) scram_username=(?P<scram>\S+) "
    r"result=(?P<result>\S+)$"
)

def parse(path):
    obs = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = LINE.match(line.strip())
            if m:
                obs[m.group("case")] = m.group("result")
    return obs

v = parse(vuln_path)
f = parse(fixed_path)

AUTH = "authenticated:is_superuser=false"
MISMATCH = "error:enhanced_auth_username_mismatch"
DENIED = "error:not_authorized"

expected = {
    "mismatch": (AUTH, MISMATCH),
    "match": (AUTH, AUTH),
    "empty_connect_username": (AUTH, MISMATCH),
    "wrong_password": (DENIED, DENIED),
}

checks = []
for case in ("mismatch", "match", "empty_connect_username", "wrong_password"):
    want_v, want_f = expected[case]
    got_v, got_f = v.get(case), f.get(case)
    ok = got_v == want_v and got_f == want_f
    checks.append({
        "name": case,
        "status": "pass" if ok else "fail",
        "vulnerable_expected": want_v,
        "vulnerable_observed": got_v,
        "fixed_expected": want_f,
        "fixed_observed": got_f,
    })

def canonical(obs):
    return "\n".join(f"{k}={obs[k]}" for k in sorted(obs))

digest = hashlib.sha256(
    (canonical(v) + "\n--\n" + canonical(f)).encode()
).hexdigest()

def matrix_matches(expectations):
    if len(v) != 4 or len(f) != 4:
        return False
    return all(
        v.get(case) == want_v and f.get(case) == want_f
        for case, (want_v, want_f) in expectations.items()
    )

matrix_pass = matrix_matches(expected) and all(c["status"] == "pass" for c in checks)

# Negative control: feed the same comparison a mutated expectation (the fixed
# side is not expected to reject the mismatch). It must report failure, which
# shows the matrix is not vacuously satisfied.
mutated = dict(expected)
mutated["mismatch"] = (AUTH, AUTH)
control_pass = not matrix_matches(mutated)

passed = matrix_pass and control_pass

result = {
    "poc_id": "vulnz-985",
    "verifier": "verify.sh",
    "target": {
        "product": "EMQX",
        "component": "enhanced authentication username binding (SCRAM)",
        "vulnerable_tag": "6.1.5",
        "fixed_tag": "6.1.6",
        "vulnerable_source": "emqx_utils_scram:authenticate/7 via the 6.1.5 SCRAM providers",
        "fixed_source": "emqx_authn_utils:authenticate_scram/5 (6.1.6)",
    },
    "observations": {
        "vulnerable": v,
        "fixed": f,
    },
    "checks": checks,
    "negative_control": {
        "status": "pass" if control_pass else "fail",
        "description": "mutated expectation (fixed side accepts the mismatch) is rejected",
    },
    "evidence_digest": digest,
    "pass": passed,
}

with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(result, fh, indent=2, sort_keys=True)
    fh.write("\n")

if passed:
    print(f"[+] PASS evidence_digest={digest}")
else:
    print(f"[-] FAIL evidence_digest={digest}")
    for c in checks:
        if c["status"] == "fail":
            print(f"    {c['name']}: vuln={c['vulnerable_observed']} "
                  f"fixed={c['fixed_observed']}")
    if not control_pass:
        print("    negative_control: mutated expectation was accepted")
sys.exit(0 if passed else 1)
PY
