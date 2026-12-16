#!/bin/sh
# Deterministic verification for vulnz-8370 (CVE-2026-149818, grpc.aio).
#
# Builds one image carrying grpcio 1.86.0 (vulnerable) and 1.86.1 (fixed from
# upstream commit 2bed7b3 / PR grpc/grpc#44251), runs the same experiment in
# two throwaway containers without network, and asserts the observed delta.
#
# Emits result.json and exits non-zero unless every check passes.
# No host network, no privileged mode, no host mounts, no secrets.
set -u
cd "$(dirname "$0")"

rm -f result.json
IMG="vulnz-8370-grpcio:local"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/vulnz-8370.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT INT TERM

fail() {
    echo "[-] FAIL: $1" >&2
    python3 - "$1" <<'PY' >result.json
import json
import sys
print(json.dumps({
    "poc_id": "vulnz-8370",
    "signal_id": 8370,
    "cve": "CVE-2026-149818",
    "verifier": "verify.sh",
    "checks": [{"name": "harness setup", "status": "fail", "detail": sys.argv[1]}],
    "error": sys.argv[1],
    "pass": False,
}, indent=2, sort_keys=True))
PY
    exit 1
}

command -v docker >/dev/null 2>&1 || fail "docker is not available"

echo "[*] building image (grpcio 1.86.0 + 1.86.1 wheels, sha256-pinned)" >&2
docker build -q -t "$IMG" . >"$WORK/build.log" 2>&1 || {
    tail -40 "$WORK/build.log" >&2
    fail "docker build failed"
}

run_variant() {
    version="$1"
    name="$2"
    echo "[*] running grpcio $version ($name)" >&2
    timeout 600 docker run --rm \
        --network=none --cap-drop=ALL --security-opt=no-new-privileges \
        --pids-limit=256 --memory=1g \
        "$IMG" "$version" "/tmp/out" >"$WORK/$name.json" 2>"$WORK/$name.err"
    echo "$?" >"$WORK/$name.rc"
    if [ -s "$WORK/$name.err" ]; then
        tail -5 "$WORK/$name.err" >&2
    fi
}

run_variant 1.86.0 vulnerable
run_variant 1.86.1 fixed

mkdir -p expected

echo "[*] evaluating assertions" >&2
python3 - "$WORK" "$WORK/vulnerable.json" "$WORK/fixed.json" <<'PY'
import datetime
import hashlib
import json
import os
import shutil
import sys

work, vuln_path, fixed_path = sys.argv[1], sys.argv[2], sys.argv[3]


def load(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError) as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}


def rc(name):
    try:
        with open(os.path.join(work, name + ".rc")) as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


def status(rec):
    if not isinstance(rec, dict):
        return "missing"
    out = rec.get("status", "?")
    if rec.get("code"):
        out += ":" + str(rec["code"])
    return out


def norm(rep):
    if not isinstance(rep, dict) or "raw" not in rep:
        return {"error": rep.get("error", "no report") if isinstance(rep, dict) else "no report"}
    raw = rep.get("raw") or {}
    hp = rep.get("health_pre") or {}
    hpost = rep.get("health_post") or {}
    atk = rep.get("attack") or {}
    uaf = rep.get("uaf") or {}
    logs = rep.get("logs") or {}
    frames = raw.get("response_frames") or []
    heads = [f for f in frames if f.get("type") == "HEADERS"]
    return {
        "grpcio_version_requested": rep.get("grpcio_version_requested"),
        "grpcio_versions_observed": sorted({
            obj.get("grpcio_version")
            for obj in (raw, hp, hpost, atk, uaf)
            if isinstance(obj, dict) and obj.get("grpcio_version")
        }),
        "raw": {
            "connected": raw.get("connected"),
            "response_frame_types": raw.get("response_frame_types"),
            "grpc_status": next((h.get("grpc_status") for h in heads
                                 if h.get("grpc_status")), None),
            "http_status": next((h.get("http_status") for h in heads
                                 if h.get("http_status")), None),
        },
        "health_pre": {
            "registered": status(hp.get("registered")),
            "generic": status(hp.get("generic")),
            "healthy": hp.get("healthy"),
        },
        "health_post": {
            "registered": status(hpost.get("registered")),
            "generic": status(hpost.get("generic")),
            "healthy": hpost.get("healthy"),
        },
        "library_trigger": {
            "malformed": status(atk.get("malformed")),
            "post_registered": status(atk.get("post_registered")),
            "post_generic": status(atk.get("post_generic")),
            "server_healthy_after": atk.get("server_healthy_after"),
        },
        "uaf": {
            "baseline": uaf.get("baseline"),
            "parked": uaf.get("parked"),
            "after_cancel": uaf.get("after_cancel"),
            "after_stop": uaf.get("after_stop"),
            "state_released_while_core_armed":
                uaf.get("state_released_while_core_armed"),
        },
        "logs": {
            "raw_unicode_decode_error": "UnicodeDecodeError" in (logs.get("server_raw.log") or ""),
            "raw_utf8_codec_error":
                "'utf-8' codec can't decode byte 0xff" in (logs.get("server_raw.log") or ""),
            "lib_unicode_decode_error": "UnicodeDecodeError" in (logs.get("server_lib.log") or ""),
        },
        "exit_codes": rep.get("exit_codes") or {},
        "log_digests": rep.get("log_digests") or {},
    }


vuln_rep = load(vuln_path)
fixed_rep = load(fixed_path)
v = norm(vuln_rep)
f = norm(fixed_rep)

problems = []
for name, rep, path in (("vulnerable", v, vuln_path), ("fixed", f, fixed_path)):
    if "error" in rep:
        problems.append("%s report %s: %s" % (name, path, rep["error"]))
    elif not (isinstance(rep.get("raw"), dict)
              and isinstance(rep.get("uaf"), dict)
              and isinstance(rep.get("health_pre"), dict)
              and isinstance(rep.get("health_post"), dict)
              and isinstance(rep.get("library_trigger"), dict)):
        problems.append("%s report %s is incomplete" % (name, path))

if problems:
    broken = {
        "poc_id": "vulnz-8370",
        "signal_id": 8370,
        "cve": "CVE-2026-149818",
        "verifier": "verify.sh",
        "checks": [{"name": "container reports", "status": "fail",
                    "detail": p} for p in problems],
        "error": "; ".join(problems),
        "pass": False,
    }
    print(json.dumps(broken, indent=2, sort_keys=True))
    with open("result.json", "w") as fh:
        json.dump(broken, fh, indent=2, sort_keys=True)
        fh.write("\n")
    sys.exit(1)

checks = []


def check(name, ok, detail=""):
    checks.append({"name": name, "status": "pass" if ok else "fail", "detail": detail})


# --- the two builds are the ones we claim to exercise ----------------------
check("vulnerable build is grpcio 1.86.0",
      v.get("grpcio_version_requested") == "1.86.0"
      and v.get("grpcio_versions_observed") == ["1.86.0"],
      "%s -> %s" % (v.get("grpcio_version_requested"), v.get("grpcio_versions_observed")))
check("fixed build is grpcio 1.86.1",
      f.get("grpcio_version_requested") == "1.86.1"
      and f.get("grpcio_versions_observed") == ["1.86.1"],
      "%s -> %s" % (f.get("grpcio_version_requested"), f.get("grpcio_versions_observed")))

# --- control: both servers serve before the attack -------------------------
check("1.86.0 serves registered and generic RPCs before the trigger",
      v["health_pre"]["registered"] == "OK" and v["health_pre"]["generic"] == "OK"
      and v["health_pre"]["healthy"] is True,
      json.dumps(v["health_pre"], sort_keys=True))
check("1.86.1 serves registered and generic RPCs before the trigger",
      f["health_pre"]["registered"] == "OK" and f["health_pre"]["generic"] == "OK"
      and f["health_pre"]["healthy"] is True,
      json.dumps(f["health_pre"], sort_keys=True))

# --- wire-level trigger (raw HTTP/2, no credentials) -----------------------
check("1.86.0 raw non-UTF-8 :path request is cancelled and the connection is torn down",
      v["raw"]["connected"] is True
      and v["raw"]["grpc_status"] == "1"
      and "GOAWAY" in (v["raw"]["response_frame_types"] or [])
      and "RST_STREAM" in (v["raw"]["response_frame_types"] or []),
      json.dumps(v["raw"], sort_keys=True))
check("1.86.1 handles the same raw request as UNIMPLEMENTED",
      f["raw"]["connected"] is True and f["raw"]["grpc_status"] == "12",
      json.dumps(f["raw"], sort_keys=True))

# --- the denial of service ------------------------------------------------
check("1.86.0 raises UnicodeDecodeError in the serving loop",
      v["logs"]["raw_unicode_decode_error"] and v["logs"]["raw_utf8_codec_error"],
      "server_raw.log digest %s" % v["log_digests"].get("server_raw.log"))
check("1.86.0 stops accepting RPCs after the raw request",
      v["health_post"]["healthy"] is False
      and v["health_post"]["registered"].startswith("RPC_ERROR:UNAVAILABLE")
      and v["exit_codes"].get("health_post") == 3,
      json.dumps(v["health_post"], sort_keys=True))
check("1.86.0 library-level trigger is cancelled and kills the server too",
      v["library_trigger"]["malformed"] == "RPC_ERROR:CANCELLED"
      and v["library_trigger"]["server_healthy_after"] is False
      and v["logs"]["lib_unicode_decode_error"]
      and v["exit_codes"].get("attack") == 3,
      json.dumps(v["library_trigger"], sort_keys=True))
check("1.86.1 keeps serving registered and generic RPCs after both triggers",
      f["health_post"]["healthy"] is True
      and f["health_post"]["registered"] == "OK"
      and f["library_trigger"]["malformed"] == "RPC_ERROR:UNIMPLEMENTED"
      and f["library_trigger"]["server_healthy_after"] is True
      and f["library_trigger"]["post_registered"] == "OK"
      and f["exit_codes"].get("health_post") == 0
      and f["exit_codes"].get("attack") == 0,
      json.dumps({"health_post": f["health_post"],
                  "library_trigger": f["library_trigger"]}, sort_keys=True))
check("1.86.1 logs no decode error",
      not f["logs"]["raw_unicode_decode_error"] and not f["logs"]["lib_unicode_decode_error"],
      "server log digests %s" % json.dumps(f["log_digests"], sort_keys=True))

# --- root cause: RPCState lifetime ---------------------------------------
check("1.86.0 releases the request-call RPCState while Core is still armed (UAF)",
      v["uaf"]["state_released_while_core_armed"] is True
      and v["uaf"]["parked"] == (v["uaf"]["baseline"] or 0) + 1
      and v["uaf"]["after_cancel"] == v["uaf"]["parked"] - 1
      and v["exit_codes"].get("uaf") == 4,
      json.dumps(v["uaf"], sort_keys=True))
check("1.86.1 keeps the request-call RPCState alive until Core completes it",
      f["uaf"]["state_released_while_core_armed"] is False
      and f["uaf"]["after_cancel"] == f["uaf"]["parked"]
      and f["uaf"]["after_stop"] == 0
      and f["exit_codes"].get("uaf") == 0,
      json.dumps(f["uaf"], sort_keys=True))

observations = {
    "vulnerable": {"version": "1.86.0", "observations": v},
    "fixed": {"version": "1.86.1", "observations": f},
}
digest = hashlib.sha256(json.dumps(observations, sort_keys=True,
                                   separators=(",", ":")).encode()).hexdigest()

passed = all(c["status"] == "pass" for c in checks)
result = {
    "poc_id": "vulnz-8370",
    "signal_id": 8370,
    "signal_uid": "cve:CVE-2026-149818",
    "cve": "CVE-2026-149818",
    "verifier": "verify.sh",
    "target": {
        "product": "grpcio / grpc.aio server",
        "vulnerable": "1.86.0",
        "fixed": "1.86.1",
        "fix_commit": "2bed7b30629f078bd24d29658aef6d585d754b30",
        "fix_pr": "https://github.com/grpc/grpc/pull/44251",
    },
    "observations": observations,
    "checks": checks,
    "checks_passed": sum(1 for c in checks if c["status"] == "pass"),
    "checks_total": len(checks),
    "evidence_digest": "sha256:" + digest,
    "pass": passed,
    "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}

# Ship the raw container reports and server logs next to the package.  The
# captures use .txt, not .log: .gitignore and backfill/publish.py both drop
# '*.log', so a .log name would silently vanish from the published package.
for name, prefix in (("vulnerable", "vulnerable"), ("fixed", "fixed")):
    try:
        shutil.copyfile(os.path.join(work, name + ".json"),
                        os.path.join("expected", prefix + "-report.json"))
    except OSError:
        pass
    rep = vuln_rep if name == "vulnerable" else fixed_rep
    for logname, suffix in (("server_raw.log", "server-raw.txt"),
                            ("server_lib.log", "server-lib.txt")):
        text = ((rep.get("logs") or {}).get(logname) or "")
        with open(os.path.join("expected", prefix + "-" + suffix), "w") as fh:
            fh.write(text)

print(json.dumps(result, indent=2, sort_keys=True))
with open("result.json", "w") as fh:
    json.dump(result, fh, indent=2, sort_keys=True)
    fh.write("\n")

for c in checks:
    print("%s %s" % ("[+]" if c["status"] == "pass" else "[-]", c["name"]))
print("%s %d/%d checks, evidence_digest %s"
      % ("PASS" if passed else "FAIL", result["checks_passed"],
         result["checks_total"], result["evidence_digest"]))
sys.exit(0 if passed else 1)
PY
