#!/bin/sh
# Deterministic vulnerable/fixed verification for the Redis ACL
# post-revocation privilege escalation (8.8.5 -> 8.8.6).
#
# Builds the pinned pair, brings up one target container per version on an
# internal-only network, runs the RESP harness against both, keeps the full log
# under expected/, writes result.json and exits non-zero on any FAIL.
#
#   ./verify.sh          # human log + result.json
#   ./verify.sh --json   # same, then print result.json
set -u
cd "$(dirname "$0")" || exit 1

WANT_JSON=0
[ "${1:-}" = "--json" ] && WANT_JSON=1

COMPOSE_CMD="${COMPOSE_CMD:-docker compose}"

mkdir -p expected
LOG=expected/run.txt
FULL=expected/run-full.txt
: >"$FULL"

cleanup() { $COMPOSE_CMD down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM

# Always start from empty containers: no state survives a run.
cleanup

up_rc=1
if $COMPOSE_CMD build >expected/compose-build.txt 2>&1; then
  if $COMPOSE_CMD up -d --no-build redis-vuln redis-fixed >expected/compose-up.txt 2>&1; then
    up_rc=0
  fi
fi

rc=1
if [ "$up_rc" -eq 0 ]; then
  $COMPOSE_CMD run --rm --no-deps -T harness >"$LOG" 2>"$FULL"
  rc=$?
else
  echo "docker compose build/up failed, see expected/compose-up.txt" | tee "$LOG"
fi

cat "$LOG"

# Machine observations, one key=value per line, deterministic order.
grep -E '^[a-z0-9_]+=' "$LOG" >expected/observations.txt || true

python3 - "$rc" "$up_rc" <<'PY'
import hashlib
import json
import re

test_rc = int(__import__("sys").argv[1])
up_rc = int(__import__("sys").argv[2])

try:
    log = open("expected/run.txt", encoding="utf-8", errors="replace").read()
except OSError:
    log = ""

obs = {}
order = []
for key, value in re.findall(r"^([a-z0-9_]+)=(.*)$", log, re.M):
    obs[key] = value.strip()
    if key not in order:
        order.append(key)

def get(key, default=None):
    return obs.get(key, default)

def contains(key, needle):
    return needle in (get(key) or "")

def acl_count_positive(key):
    try:
        return int(get(key, "0")) >= 1
    except ValueError:
        return False

vuln = {k[len("vuln_"):]: obs[k] for k in order if k.startswith("vuln_")}
fixed = {k[len("fixed_"):]: obs[k] for k in order if k.startswith("fixed_")}

expected_checks = [
    # pinned pair
    ("vulnerable target runs 8.8.5", get("vuln_server_version") == "8.8.5"),
    ("fixed target runs 8.8.6", get("fixed_server_version") == "8.8.6"),

    # both builds are stock: the low-privileged user really is unprivileged
    ("vulnerable authenticates the low-privileged user", get("vuln_multi_auth") == "ok"),
    ("fixed authenticates the low-privileged user", get("fixed_multi_auth") == "ok"),
    ("vulnerable user cannot SET directly", get("vuln_multi_probe_set") == "DENIED"),
    ("fixed user cannot SET directly", get("fixed_multi_probe_set") == "DENIED"),
    ("vulnerable user cannot SET through EVAL", get("vuln_multi_probe_eval") == "DENIED"),
    ("fixed user cannot SET through EVAL", get("fixed_multi_probe_eval") == "DENIED"),

    # the transaction is accepted and the self-delete is queued on both
    ("vulnerable queues MULTI/EXEC", get("vuln_multi_multi") == '"OK"'),
    ("fixed queues MULTI/EXEC", get("fixed_multi_multi") == '"OK"'),
    ("vulnerable queues the self DELUSER", get("vuln_multi_queued_deluser") == '"QUEUED"'),
    ("fixed queues the self DELUSER", get("fixed_multi_queued_deluser") == '"QUEUED"'),
    ("vulnerable queues the EVAL", get("vuln_multi_queued_eval") == '"QUEUED"'),
    ("fixed queues the EVAL", get("fixed_multi_queued_eval") == '"QUEUED"'),

    # vulnerable delta: revoked client runs queued work as `default`
    ("vulnerable deletes the user", get("vuln_multi_attacker_still_exists") == "false"),
    ("vulnerable EXEC runs the queued EVAL", contains("vuln_multi_exec_reply", "ok") or get("vuln_multi_exec_reply") == "io-error"),
    ("vulnerable writes the forbidden key", get("vuln_multi_secret") == "pwned"),
    ("vulnerable records no ACL denial", get("vuln_multi_acl_log_count") == "0"),

    # fixed delta: revoked client is `(unpriv)`, denial logged, no write
    ("fixed deletes the user", get("fixed_multi_attacker_still_exists") == "false"),
    ("fixed EXEC reports a NOPERM", contains("fixed_multi_exec_reply", "NOPERM") or get("fixed_multi_exec_reply") == "io-error"),
    ("fixed does not write the forbidden key", get("fixed_multi_secret") == "nil"),
    ("fixed records an ACL denial", acl_count_positive("fixed_multi_acl_log_count")),
    ("fixed logs the unprivileged placeholder user", get("fixed_multi_acl_log_username") == "(unpriv)"),
    ("fixed logs the denied EVAL", get("fixed_multi_acl_log_object") == "eval"),
    ("fixed logs the MULTI context", get("fixed_multi_acl_log_context") == "multi"),
    ("fixed log blames the denied command", get("fixed_multi_acl_log_reason") == "command"),

    # blocked-client variant: revoked BLPOP must not consume data
    ("vulnerable blocked client wakes after DELUSER", get("vuln_blocked_blocked") == "yes"),
    ("fixed blocked client wakes after DELUSER", get("fixed_blocked_blocked") == "yes"),
    ("vulnerable revoked BLPOP consumes the pushed element", get("vuln_blocked_list") == "[]"),
    ("fixed revoked BLPOP leaves the element in the list", get("fixed_blocked_list") == '["a"]'),

    # harness health
    ("trigger harness exited zero", test_rc == 0),
    ("target pair came up", up_rc == 0),
    ("trigger harness reported completion", "[+] trigger completed" in log),
]

checks = [{"name": name, "status": "pass" if ok else "fail"} for name, ok in expected_checks]
ok = all(passed for _, passed in expected_checks)

observations = {"vulnerable": vuln, "fixed": fixed}
digest = hashlib.sha256(
    json.dumps(observations, sort_keys=True, separators=(",", ":")).encode()
).hexdigest()

out = {
    "poc_id": "vulnz-241",
    "verifier": "verify.sh",
    "target": {
        "product": "redis/redis",
        "vulnerable": "8.8.5",
        "fixed": "8.8.6",
        "vulnerable_commit": "c3322e799c581a17d4a66420462f22e4aa27dd89",
        "fixed_commit": "2c30c4009b0ff2aa7f848e420508f80769d37881",
        "images": ["vulnz-241-redis:local (redis-server 8.8.5 + 8.8.6)"],
    },
    "vulnerable": vuln,
    "fixed": fixed,
    "checks": checks,
    "evidence_digest": "sha256:" + digest,
    "pass": ok,
    "test_rc": test_rc,
}
with open("result.json", "w", encoding="utf-8") as fh:
    fh.write(json.dumps(out, indent=2) + "\n")

print("[+] PASS: revoked Redis client runs queued MULTI work as default only on 8.8.5"
      if ok else "[-] FAIL: vulnerable/fixed delta not observed")
raise SystemExit(0 if ok else 1)
PY

status=$?

if [ "$WANT_JSON" -eq 1 ] && [ -f result.json ]; then
  cat result.json
fi
exit "$status"
