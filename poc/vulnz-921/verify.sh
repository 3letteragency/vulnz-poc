#!/bin/sh
# vulnz-921 verification: run the same trigger against Metabase v0.65.8
# (vulnerable) and v0.65.9 (fixed), then emit result.json.
#
#   ./verify.sh            # human-readable, writes result.json
#   ./verify.sh --json     # result.json on stdout
#
# Exit code 0 iff both builds behave as expected.  Deterministic: fresh H2
# tmpfs per run, pinned image digests, fixed fixtures and markers; the
# normalized observations and evidence_digest are frozen, only `verified_at`
# changes between runs.
set -u
cd "$(dirname "$0")" || exit 2

VULN_IMAGE="metabase/metabase@sha256:6ae46d8f7719fd38098cdd79183ded16efe364a74b877dbccad4557396cb32a4"  # v0.65.8
FIXED_IMAGE="metabase/metabase@sha256:9415620be2ef5d586fb0e3f09ed4c1253ed8ee72e264afd1a97aa606a0a7fd9c" # v0.65.9

WORK=$(mktemp -d "${TMPDIR:-/tmp}/vulnz-921.XXXXXX") || exit 2
VULN_LOG="$WORK/vulnerable.log"
FIXED_LOG="$WORK/fixed.log"
compose_down() {
  project=$1 image=$2
  METABASE_IMAGE="$image" MB_VERSION=cleanup MB_EXPECT=fixed HARNESS_HOST="$project-harness" \
    docker compose -p "$project" -f docker-compose.yml down -v --remove-orphans >/dev/null 2>&1 || true
  docker rm -f "$project-metabase-1" "$project-harness" >/dev/null 2>&1 || true
  docker network rm "${project}_lab" >/dev/null 2>&1 || true
}

cleanup() {
  compose_down vulnz921-vuln "$VULN_IMAGE"
  compose_down vulnz921-fixed "$FIXED_IMAGE"
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

run_pair() {
  image=$1 version=$2 expect=$3 project=$4 log=$5
  # The harness runs as a one-shot container so its stdout is unprefixed and
  # its exit code is the run result.  It has a fixed container name because a
  # `compose run` container does not receive the service network alias; the
  # target uses that name to reach the harness's SMTP sink.
  HARNESS_HOST="$project-harness"
  compose_down "$project" "$image"
  METABASE_IMAGE="$image" MB_VERSION="$version" MB_EXPECT="$expect" HARNESS_HOST="$HARNESS_HOST" \
    docker compose -p "$project" -f docker-compose.yml up -d --quiet-pull --force-recreate metabase >"$log" 2>&1
  METABASE_IMAGE="$image" MB_VERSION="$version" MB_EXPECT="$expect" HARNESS_HOST="$HARNESS_HOST" \
    docker compose -p "$project" -f docker-compose.yml run --rm --no-deps --name "$HARNESS_HOST" harness >>"$log" 2>&1
  rc=$?
  docker rm -f "$HARNESS_HOST" >/dev/null 2>&1 || true
  compose_down "$project" "$image"
  return $rc
}

echo "[*] building harness image"
if ! docker build -t vulnz-921-harness:local .; then
  echo "[!] harness build failed" >&2
  exit 2
fi

echo "[*] Metabase v0.65.8 (vulnerable) ..."
run_pair "$VULN_IMAGE" "0.65.8" vulnerable vulnz921-vuln "$VULN_LOG"
VULN_RC=$?

echo "[*] Metabase v0.65.9 (fixed) ..."
run_pair "$FIXED_IMAGE" "0.65.9" fixed vulnz921-fixed "$FIXED_LOG"
FIXED_RC=$?

mkdir -p expected
cp "$VULN_LOG" expected/vulnerable.log
cp "$FIXED_LOG" expected/fixed.log

python3 - "$VULN_LOG" "$VULN_RC" "$FIXED_LOG" "$FIXED_RC" "$@" <<'PY'
import datetime, hashlib, json, re, sys

vuln_log, vuln_rc, fixed_log, fixed_rc = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
print_json = "--json" in sys.argv[5:]

def observation(path, rc):
    text = open(path, encoding="utf-8", errors="replace").read()
    lines = [line for line in text.splitlines() if "OBSERVATION " in line]
    if not lines:
        return {"ok": False, "error": "harness produced no OBSERVATION line", "rc": rc}, text
    payload = lines[-1].split("OBSERVATION ", 1)[1].strip()
    try:
        obs = json.loads(payload)
    except Exception as exc:
        return {"ok": False, "error": "bad observation: %r" % (exc,), "rc": rc}, text
    obs["rc"] = rc
    return obs, text

vuln, vuln_text = observation(vuln_log, vuln_rc)
fixed, fixed_text = observation(fixed_log, fixed_rc)

def norm(obs):
    steps = obs.get("steps") or {}
    return {
        "target_version": obs.get("target_version"),
        "attacker_get_dashboard": steps.get("attacker_get_dashboard"),
        "attacker_get_card": steps.get("attacker_get_card"),
        "pulse_test": steps.get("pulse_test"),
        "email_sent": obs.get("email_sent"),
        "email_has_dashboard_title": obs.get("email_has_dashboard_title"),
        "email_has_text_card_secret": obs.get("email_has_text_card_secret"),
        "ok": obs.get("ok"),
        "rc": obs.get("rc"),
    }

checks = [
    {"name": "vulnerable harness exits 0", "status": "pass" if vuln.get("ok") and vuln_rc == 0 else "fail"},
    {"name": "vulnerable server reports v0.65.8", "status": "pass" if (vuln.get("server_version") or {}).get("tag") == "v0.65.8" else "fail"},
    {"name": "vulnerable: no read access to the dashboard (control)", "status": "pass" if vuln.get("steps", {}).get("attacker_get_dashboard") == 403 else "fail"},
    {"name": "vulnerable: readable card (control)", "status": "pass" if vuln.get("steps", {}).get("attacker_get_card") == 200 else "fail"},
    {"name": "vulnerable: POST /api/pulse/test returns 200", "status": "pass" if vuln.get("steps", {}).get("pulse_test") == 200 else "fail"},
    {"name": "vulnerable: email carries the dashboard title", "status": "pass" if vuln.get("email_has_dashboard_title") else "fail"},
    {"name": "vulnerable: email carries the dashboard text card", "status": "pass" if vuln.get("email_has_text_card_secret") else "fail"},
    {"name": "fixed harness exits 0", "status": "pass" if fixed.get("ok") and fixed_rc == 0 else "fail"},
    {"name": "fixed server reports v0.65.9", "status": "pass" if (fixed.get("server_version") or {}).get("tag") == "v0.65.9" else "fail"},
    {"name": "fixed: POST /api/pulse/test returns 403", "status": "pass" if fixed.get("steps", {}).get("pulse_test") == 403 else "fail"},
    {"name": "fixed: no dashboard content in any email", "status": "pass" if not fixed.get("email_has_dashboard_title") and not fixed.get("email_has_text_card_secret") else "fail"},
    {"name": "fixed: dashboard stays unreadable (control)", "status": "pass" if fixed.get("steps", {}).get("attacker_get_dashboard") == 403 else "fail"},
]

# Negative control: the fixed-side assertion must reject a run that leaked the
# text-card secret.  A mutated observation is fed through the same predicate.
def fixed_side_ok(obs):
    return (obs.get("ok") is True
            and fixed_rc == 0
            and (obs.get("steps") or {}).get("pulse_test") == 403
            and (obs.get("steps") or {}).get("attacker_get_dashboard") == 403
            and not obs.get("email_has_dashboard_title")
            and not obs.get("email_has_text_card_secret"))

mutated_fixed = dict(fixed)
mutated_fixed["email_has_text_card_secret"] = True
control_pass = not fixed_side_ok(mutated_fixed)
checks.append({
    "name": "negative control: a leaking fixed observation is rejected",
    "status": "pass" if control_pass else "fail",
})

digest_src = json.dumps({"vulnerable": norm(vuln), "fixed": norm(fixed)}, sort_keys=True).encode()
evidence_digest = "sha256:" + hashlib.sha256(digest_src).hexdigest()

# Frozen normalized-observation baseline.  Ports, timestamps, subjects and
# free-form email context are deliberately outside the digest.
EXPECTED_DIGEST = "sha256:c85f45ed48fec16f629862a49ae3bd3a2570e47bcbbdbae4527d2ef9c75b7fc7"
checks.append({
    "name": "evidence digest matches the frozen baseline",
    "status": "pass" if evidence_digest == EXPECTED_DIGEST else "fail",
    "expected": EXPECTED_DIGEST,
    "observed": evidence_digest,
})
passed = all(c["status"] == "pass" for c in checks)

result = {
    "poc_id": "vulnz-921",
    "signal_id": 921,
    "verifier": "verify.sh",
    "vulnerable": dict(norm(vuln), **{
        "image": "metabase/metabase:v0.65.8",
        "server_version": vuln.get("server_version"),
        "pulse_test_body": (vuln.get("steps") or {}).get("pulse_test_body"),
        "email_subject": vuln.get("email_subject"),
        "email_recipient": vuln.get("email_recipient"),
        "email_dashboard_title_context": vuln.get("email_dashboard_title_context"),
        "email_text_card_context": vuln.get("email_text_card_context"),
    }),
    "fixed": dict(norm(fixed), **{
        "image": "metabase/metabase:v0.65.9",
        "server_version": fixed.get("server_version"),
        "pulse_test_body": (fixed.get("steps") or {}).get("pulse_test_body"),
    }),
    "checks": checks,
    "evidence_digest": evidence_digest,
    "pass": passed,
    "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}

with open("result.json", "w", encoding="utf-8") as fh:
    json.dump(result, fh, indent=2, sort_keys=True)
    fh.write("\n")

if not passed:
    print("---- vulnerable log ----")
    print(vuln_text[-6000:])
    print("---- fixed log ----")
    print(fixed_text[-6000:])
print("[%s] vuln=%s fixed=%s digest=%s" % ("PASS" if passed else "FAIL", norm(vuln), norm(fixed), evidence_digest))
if print_json:
    print(json.dumps(result, indent=2, sort_keys=True))
sys.exit(0 if passed else 1)
PY
