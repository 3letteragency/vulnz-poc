#!/bin/sh
# Deterministic probe harness.  Assumes `docker compose up -d` has already been
# done (verify.sh does the full lifecycle).  Everything on the wire is sent
# from the `attacker` container inside the internal-only network; the host only
# uses `docker compose exec` (the control plane) to stream the harness in and
# to read server logs.
set -u

cd "$(dirname "$0")"

COMPOSE_CMD="${COMPOSE_CMD:-docker compose}"
ADMIN="${ADMIN:-admin:AdminPass123!}"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p expected

compose() { $COMPOSE_CMD "$@"; }

# Safety observation (host control plane only): the fixed server must be on the
# internal attack network only, and the egress bridge must contain exactly the
# allowlist proxy.  This is checked, not just documented.
nets() { docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$1" 2>/dev/null; }
FIXED_CID=$(compose ps -q tc-fixed 2>/dev/null | head -1)
PROXY_CID=$(compose ps -q egress-proxy 2>/dev/null | head -1)
FIXED_HAS_EGRESS=0
PROXY_ON_EGRESS=0
EGRESS_CONTAINER_COUNT=0
EGRESS_IS_PROXY=0
if [ -n "$FIXED_CID" ]; then
  case "$(nets "$FIXED_CID")" in *tc-egress*) FIXED_HAS_EGRESS=1 ;; esac
fi
if [ -n "$PROXY_CID" ]; then
  case "$(nets "$PROXY_CID")" in *tc-egress*) PROXY_ON_EGRESS=1 ;; esac
fi
EGRESS_NET=$(docker network ls --filter name=tc-egress --format '{{.Name}}' 2>/dev/null \
  | grep 'teamcity-cve-2026-136858' | head -1)
if [ -n "$EGRESS_NET" ]; then
  EGRESS_CONTAINERS=$(docker network inspect "$EGRESS_NET" \
    -f '{{range .Containers}}{{.Name}} {{end}}' 2>/dev/null || true)
  EGRESS_CONTAINER_COUNT=$(printf '%s' "$EGRESS_CONTAINERS" | wc -w | tr -d ' ')
  case "$EGRESS_CONTAINERS" in *egress-proxy*) EGRESS_IS_PROXY=1 ;; esac
fi

val() { sed -n "s/^$1=//p" "$TMP/report.txt" | head -1; }

wait_log() { # $1=service $2=fixed string
  svc=$1
  pat=$2
  i=0
  while [ "$i" -lt 30 ]; do
    line=$(compose exec -T "$svc" grep -F "$pat" /opt/teamcity/logs/teamcity-server.log 2>/dev/null | tail -1 || true)
    if [ -n "$line" ]; then
      printf '%s\n' "$line"
      return 0
    fi
    i=$((i + 1))
    sleep 2
  done
  return 1
}

# `compose up -d` can return while a freshly created container is still
# settling; an exec issued in that window can fail with no output, which would
# silently turn every observation into "missing".  Gate on a trivial exec first.
i=0
while [ "$i" -lt 30 ]; do
  compose exec -T attacker true >/dev/null 2>&1 && break
  i=$((i + 1))
  sleep 2
done

# Stream the probe and request bodies into the attacker container.  No host
# bind mount is used.
stage_ok=0
i=0
while [ "$i" -lt 3 ]; do
  if tar -cf - harness/probe.sh forged-register.xml controls \
    | compose exec -T attacker sh -c 'rm -rf /tmp/h; mkdir -p /tmp/h; tar -C /tmp/h -xf -' \
    >/dev/null 2>&1; then
    stage_ok=1
    break
  fi
  i=$((i + 1))
  sleep 3
done
if [ "$stage_ok" -ne 1 ]; then
  echo "[-] could not stage the harness in the attacker container" >&2
  : > "$TMP/report.txt"
else
  compose exec -T -e "ADMIN=$ADMIN" attacker sh /tmp/h/harness/probe.sh > "$TMP/report.txt" 2>"$TMP/probe.err" || true
  # A probe that produced no observation lines at all is an infrastructure
  # failure, not a negative result: surface its stderr in the verify log
  # instead of failing silently on every check.
  if [ ! -s "$TMP/report.txt" ] && [ -s "$TMP/probe.err" ]; then
    echo "[-] probe produced no observations; stderr follows:" >&2
    sed 's/^/    /' "$TMP/probe.err" >&2
  fi
fi

VULN_UP=$(val VULN_UP)
FIXED_UP=$(val FIXED_UP)
VULN_SEED=$(val VULN_SEED_AGENT_COUNT)
FIXED_SEED=$(val FIXED_SEED_AGENT_COUNT)
VULN_VICTIM_CONNECTED=$(val VULN_VICTIM_CONNECTED)
VULN_STATUS=$(val VULN_FORGED_STATUS)
FIXED_STATUS=$(val FIXED_FORGED_STATUS)
VULN_AGENT=$(val VULN_FORGED_AGENT)
VULN_TOKEN=$(val VULN_FORGED_TOKEN)
VULN_SESSION=$(val VULN_FORGED_SESSION)
VULN_NEW_NAME=$(val VULN_NEW_NAME)
VULN_NEW_AUTH=$(val VULN_NEW_AUTHORIZED)
VULN_NEW_CONN=$(val VULN_NEW_CONNECTED)
VULN_VICTIM_AUTH=$(val VULN_VICTIM_AUTHORIZED)
VULN_VICTIM_STATE_CONN=$(val VULN_VICTIM_STATE_CONNECTED)
FIXED_VICTIM_AUTH=$(val FIXED_VICTIM_AUTHORIZED)
POLL_STATUS=$(val VULN_SESSION_POLL_STATUS)
POLL_RC=$(val VULN_SESSION_POLL_RC)
BOGUS_STATUS=$(val VULN_BOGUS_SESSION_STATUS)
VULN_CORRECT_STATUS=$(val VULN_CORRECT_STATUS)
VULN_CORRECT_AGENT=$(val VULN_CORRECT_AGENT)
VULN_GHOST_STATUS=$(val VULN_GHOST_STATUS)
VULN_GHOST_AGENT=$(val VULN_GHOST_AGENT)
FIXED_CORRECT_STATUS=$(val FIXED_CORRECT_STATUS)
FIXED_CORRECT_AGENT=$(val FIXED_CORRECT_AGENT)
FIXED_GHOST_STATUS=$(val FIXED_GHOST_STATUS)
FIXED_GHOST_AGENT=$(val FIXED_GHOST_AGENT)

# Raw server log evidence.  The mismatch line is written by the vulnerable
# registration path; the rejection line is written by the vendor patch filter.
VULN_LOG=$(wait_log tc-vuln 'has id of the existing agent, but different authorization token' || true)
if [ -n "$VULN_AGENT" ]; then
  UNAUTH_LOG=$(wait_log tc-vuln "{id=$VULN_AGENT} is unauthorized on registration" || true)
else
  UNAUTH_LOG=""
fi
FIXED_LOG=$(wait_log tc-fixed 'CVE-2026-136858: rejected registration for agent ID 1 because the authorization token does not match' || true)
FIXED_INSTALL_LOG=$(wait_log tc-fixed 'CVE-2026-136858: agent registration filter is installed' || true)

# .txt, not .log: the repo .gitignore and the publisher's copy filter both
# drop *.log, which would silently remove the captured evidence on publish.
{
  [ -n "$VULN_LOG" ] && printf '%s\n' "$VULN_LOG"
  [ -n "$UNAUTH_LOG" ] && printf '%s\n' "$UNAUTH_LOG"
} > expected/vulnerable.txt
{
  [ -n "$FIXED_INSTALL_LOG" ] && printf '%s\n' "$FIXED_INSTALL_LOG"
  [ -n "$FIXED_LOG" ] && printf '%s\n' "$FIXED_LOG"
} > expected/fixed.txt

{
  echo "# CVE-2026-136858 clean-run summary (generated by test.sh)"
  echo "# normalized: <new-agent-id> and <token> are per-run values; result.json records them"
  printf 'vulnerable 2026.2.2: forged status=%s agentId=<new-agent-id> authorized=%s session=<new-agent-id>:<token> poll_rc=%s bogus=%s\n' \
    "${VULN_STATUS:-?}" "${VULN_NEW_AUTH:-?}" "${POLL_RC:-?}" "${BOGUS_STATUS:-?}"
  printf 'fixed 2026.2.2+patch 1.0.1: forged status=%s filter_installed=%s log_rejection=%s\n' \
    "${FIXED_STATUS:-?}" "$([ -n "$FIXED_INSTALL_LOG" ] && echo yes || echo no)" \
    "$([ -n "$FIXED_LOG" ] && echo yes || echo no)"
  printf 'controls: vulnerable correct=%s (agent %s) nonexistent=%s (agent <new-agent-id>); fixed correct=%s (agent %s) nonexistent=%s (agent <new-agent-id>)\n' \
    "${VULN_CORRECT_STATUS:-?}" "${VULN_CORRECT_AGENT:-?}" "${VULN_GHOST_STATUS:-?}" \
    "${FIXED_CORRECT_STATUS:-?}" "${FIXED_CORRECT_AGENT:-?}" "${FIXED_GHOST_STATUS:-?}"
  printf 'victim: vulnerable authorized=%s connected=%s; fixed authorized=%s\n' \
    "${VULN_VICTIM_AUTH:-?}" "${VULN_VICTIM_STATE_CONN:-?}" "${FIXED_VICTIM_AUTH:-?}"
  printf 'seed: vulnerable agents=%s fixed agents=%s\n' "${VULN_SEED:-?}" "${FIXED_SEED:-?}"
} > expected/run.txt

cat expected/run.txt

export FIXED_HAS_EGRESS PROXY_ON_EGRESS EGRESS_CONTAINER_COUNT EGRESS_IS_PROXY
export VULN_UP FIXED_UP VULN_SEED FIXED_SEED VULN_VICTIM_CONNECTED \
  VULN_STATUS FIXED_STATUS VULN_AGENT VULN_TOKEN VULN_SESSION VULN_NEW_NAME \
  VULN_NEW_AUTH VULN_NEW_CONN VULN_VICTIM_AUTH VULN_VICTIM_STATE_CONN \
  FIXED_VICTIM_AUTH POLL_STATUS POLL_RC BOGUS_STATUS \
  VULN_CORRECT_STATUS VULN_CORRECT_AGENT VULN_GHOST_STATUS VULN_GHOST_AGENT \
  FIXED_CORRECT_STATUS FIXED_CORRECT_AGENT FIXED_GHOST_STATUS FIXED_GHOST_AGENT \
  VULN_LOG UNAUTH_LOG FIXED_LOG FIXED_INSTALL_LOG

python3 - <<'PY'
import datetime, hashlib, json, os, re, sys

env = os.environ
def s(k): return env.get(k, "").strip()
def i(k):
    v = s(k)
    try: return int(v)
    except ValueError: return None
def b(k):
    v = s(k).lower()
    return v == "true" if v in ("true", "false") else None

def clean(line):
    if not line:
        return ""
    return re.sub(r"^\[[^\]]*\]\s+\w+\s+\[[^\]]*\]\s*-\s*", "", line).strip()

checks = []
def check(name, ok, expected, observed):
    checks.append({
        "name": name,
        "status": "pass" if ok else "fail",
        "expected": expected,
        "observed": observed,
    })
    return ok

vuln_status = i("VULN_STATUS")
fixed_status = i("FIXED_STATUS")
vuln_agent = s("VULN_AGENT")
vuln_token = s("VULN_TOKEN")
vuln_session = s("VULN_SESSION")
poll_rc = i("POLL_RC")
poll_status = i("POLL_STATUS")
bogus = i("BOGUS_STATUS")
vuln_correct_agent = s("VULN_CORRECT_AGENT")
fixed_correct_agent = s("FIXED_CORRECT_AGENT")
vuln_ghost_agent = s("VULN_GHOST_AGENT")
fixed_ghost_agent = s("FIXED_GHOST_AGENT")
vuln_log = s("VULN_LOG")
unauth_log = s("UNAUTH_LOG")
fixed_log = s("FIXED_LOG")
fixed_install_log = s("FIXED_INSTALL_LOG")

all_ok = True
all_ok &= check("the fixed server has no direct egress network",
                s("FIXED_HAS_EGRESS") == "0", "not attached to tc-egress",
                "attached" if s("FIXED_HAS_EGRESS") == "1" else "not attached")
all_ok &= check("the egress bridge contains exactly one container (the allowlist proxy)",
                s("EGRESS_CONTAINER_COUNT") == "1" and s("EGRESS_IS_PROXY") == "1"
                and s("PROXY_ON_EGRESS") == "1",
                "1 container: egress-proxy",
                f"count={s('EGRESS_CONTAINER_COUNT')} is_proxy={s('EGRESS_IS_PROXY')} "
                f"proxy_on_egress={s('PROXY_ON_EGRESS')}")
all_ok &= check("isolated stack is up", s("VULN_UP") == "1" and s("FIXED_UP") == "1",
                "vulnerable=1 fixed=1", f"vulnerable={s('VULN_UP')} fixed={s('FIXED_UP')}")
all_ok &= check("seed starts with exactly one agent on each server",
                s("VULN_SEED") == "1" and s("FIXED_SEED") == "1",
                "1/1", f"{s('VULN_SEED')}/{s('FIXED_SEED')}")
all_ok &= check("victim agent 1 is connected on the vulnerable server",
                s("VULN_VICTIM_CONNECTED") == "1" and b("VULN_VICTIM_STATE_CONN") is True,
                "connected=true", s("VULN_VICTIM_STATE_CONN"))
all_ok &= check("vulnerable accepts the forged registration (agentId=1, different token)",
                vuln_status == 200, 200, vuln_status)
all_ok &= check("vulnerable creates a new agent rather than reusing agent 1",
                bool(vuln_agent) and vuln_agent != "1", "new agent id != 1", vuln_agent)
all_ok &= check("the new agent is unauthorized in the default configuration",
                b("VULN_NEW_AUTH") is False, "authorized=false", s("VULN_NEW_AUTH"))
all_ok &= check("vulnerable logs the mismatched-token decision",
                bool(vuln_log), "mismatch log line present", "present" if vuln_log else "missing")
all_ok &= check("vulnerable logs that the new agent is unauthorized",
                bool(unauth_log), "unauthorized-on-registration log line present",
                "present" if unauth_log else "missing")
all_ok &= check("attacker receives a usable TeamCity-AgentSessionId",
                bool(vuln_session) and vuln_session.startswith(vuln_agent + ":" if vuln_agent else "\0"),
                f"{vuln_agent or '<id>'}:<token>", vuln_session)
all_ok &= check("attacker session is accepted by /commands/next (long-poll or 200)",
                poll_rc == 28 or poll_status == 200, "curl rc 28 (long-poll) or HTTP 200",
                f"rc={poll_rc} status={poll_status}")
all_ok &= check("bogus session is rejected",
                bogus == 401, 401, bogus)
all_ok &= check("vulnerable still accepts the correct token for agent 1",
                i("VULN_CORRECT_STATUS") == 200 and vuln_correct_agent == "1",
                "200 + agent 1", f"{i('VULN_CORRECT_STATUS')} + agent {vuln_correct_agent}")
all_ok &= check("vulnerable still accepts a nonexistent agent ID",
                i("VULN_GHOST_STATUS") == 200 and vuln_ghost_agent not in ("", "1"),
                "200 + new agent", f"{i('VULN_GHOST_STATUS')} + agent {vuln_ghost_agent}")
all_ok &= check("patched server rejects the same forged registration",
                fixed_status == 403, 403, fixed_status)
all_ok &= check("patched server installed the vendor registration filter",
                bool(fixed_install_log), "CVE-2026-136858 filter-installed line present",
                "present" if fixed_install_log else "missing")
all_ok &= check("patched server logs the vendor rejection line",
                bool(fixed_log), "CVE-2026-136858 rejection line present",
                "present" if fixed_log else "missing")
all_ok &= check("patched server still accepts the correct token for agent 1",
                i("FIXED_CORRECT_STATUS") == 200 and fixed_correct_agent == "1",
                "200 + agent 1", f"{i('FIXED_CORRECT_STATUS')} + agent {fixed_correct_agent}")
all_ok &= check("patched server still accepts a nonexistent agent ID (selective filter)",
                i("FIXED_GHOST_STATUS") == 200 and fixed_ghost_agent not in ("", "1"),
                "200 + new agent", f"{i('FIXED_GHOST_STATUS')} + agent {fixed_ghost_agent}")
all_ok &= check("victim agent 1 stays authorized on the patched server",
                b("FIXED_VICTIM_AUTH") is True, "authorized=true", s("FIXED_VICTIM_AUTH"))

out = {
    "poc_id": "vulnz-1",
    "signal_uid": "kev:CVE-2026-136858",
    "verifier": "verify.sh",
    "harness": "test.sh",
    "platform": {
        "network": "attack path internal-only (tc-net, internal: true); tc-fixed is internal-only too",
        "declared_egress": ["egress-proxy only: ca.jetbrains.com:80 and :443 (hard-coded socat upstream)"],
        "published_ports": False,
        "host_mounts": False,
        "images": {
            "server": "jetbrains/teamcity-server:2026.2.2-linux@sha256:2db18b4c24af1b3794a276523a093db7d7d4599afe5c83da3ac7e71ddbfb0845",
            "agent": "jetbrains/teamcity-agent:2026.2.2-linux@sha256:e7aad610e813e06c40f82306f3f168f373b3b221dd40008e359ee415e5d9967a",
            "seed": "alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc",
            "proxy": "alpine/socat:1.8.0.0@sha256:a6be4c0262b339c53ddad723cdd178a1a13271e1137c65e27f90a08c16de02b8",
            "patch": "CVE-2026-136858-patch.zip sha256 d571736e0dd607907be5b24c8f32404956303e532edc74ca59488e2765addb21"
        }
    },
    "vulnerable": {
        "version": "2026.2.2",
        "seed_agent_count": i("VULN_SEED"),
        "forged": {
            "status": vuln_status,
            "agent_id": vuln_agent,
            "agent_name": s("VULN_NEW_NAME"),
            "authorized": b("VULN_NEW_AUTH"),
            "connected": b("VULN_NEW_CONN"),
            "session_id": vuln_session,
            "session_token": vuln_token,
        },
        "logs": {
            "mismatch_present": bool(vuln_log),
            "mismatch_line": clean(vuln_log),
            "unauthorized_present": bool(unauth_log),
            "unauthorized_line": clean(unauth_log),
        },
        "session_check": {
            "poll_status": poll_status,
            "poll_curl_rc": poll_rc,
            "bogus_session_status": bogus,
        },
        "victim": {
            "id": 1,
            "authorized": b("VULN_VICTIM_AUTH"),
            "connected": b("VULN_VICTIM_STATE_CONN"),
        },
        "controls": {
            "correct_token": {"status": i("VULN_CORRECT_STATUS"), "agent_id": vuln_correct_agent},
            "nonexistent_agent": {"status": i("VULN_GHOST_STATUS"), "agent_id": vuln_ghost_agent},
        },
    },
    "fixed": {
        "version": "2026.2.2 + CVE-2026-136858-patch 1.0.1",
        "seed_agent_count": i("FIXED_SEED"),
        "forged": {"status": fixed_status},
        "logs": {
            "filter_installed_present": bool(fixed_install_log),
            "filter_installed_line": clean(fixed_install_log),
            "rejection_present": bool(fixed_log),
            "rejection_line": clean(fixed_log),
        },
        "victim": {"id": 1, "authorized": b("FIXED_VICTIM_AUTH")},
        "controls": {
            "correct_token": {"status": i("FIXED_CORRECT_STATUS"), "agent_id": fixed_correct_agent},
            "nonexistent_agent": {"status": i("FIXED_GHOST_STATUS"), "agent_id": fixed_ghost_agent},
        },
    },
    "checks": checks,
    "pass": bool(all_ok),
    "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}

# Run-invariant identity of the evidence.  verified_at, the session token and the
# per-run new-agent id differ between runs; everything that carries the
# vulnerable/fixed delta does not.  poc.json freezes this digest so a later
# re-run (e.g. the harness verify step) cannot make the attestation stale.
norm = {
    "img": out["platform"]["images"],
    "egress": {
        "fixed_direct": s("FIXED_HAS_EGRESS") == "1",
        "bridge_container_count": s("EGRESS_CONTAINER_COUNT"),
        "bridge_is_proxy": s("EGRESS_IS_PROXY") == "1",
        "proxy_on_egress": s("PROXY_ON_EGRESS") == "1",
    },
    "vuln": {
        "forged_status": vuln_status,
        "new_agent_not_1": bool(vuln_agent) and vuln_agent != "1",
        "new_agent_authorized": b("VULN_NEW_AUTH"),
        "new_agent_connected": b("VULN_NEW_CONN"),
        "mismatch_log": bool(vuln_log),
        "unauthorized_log": bool(unauth_log),
        "poll_rc": poll_rc,
        "poll_status": poll_status,
        "bogus_session": bogus,
        "correct_token": i("VULN_CORRECT_STATUS"),
        "nonexistent_agent": i("VULN_GHOST_STATUS"),
        "seed_agents": i("VULN_SEED"),
        "victim_authorized": b("VULN_VICTIM_AUTH"),
        "victim_connected": b("VULN_VICTIM_STATE_CONN"),
    },
    "fixed": {
        "forged_status": fixed_status,
        "filter_installed_log": bool(fixed_install_log),
        "rejection_log": bool(fixed_log),
        "correct_token": i("FIXED_CORRECT_STATUS"),
        "nonexistent_agent": i("FIXED_GHOST_STATUS"),
        "seed_agents": i("FIXED_SEED"),
        "victim_authorized": b("FIXED_VICTIM_AUTH"),
    },
    "checks": [{"name": c["name"], "status": c["status"]} for c in checks],
    "pass": bool(all_ok),
    "schema": "vulnz.evidence.v1",
}
out["evidence_digest"] = "sha256:" + hashlib.sha256(
    json.dumps(norm, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
out["evidence_digest_note"] = (
    "sha256 over the normalized observations: no verified_at, session token or "
    "per-run agent id.  Invariant across re-runs of verify.sh on this artifact; "
    "poc.json freezes this value as the canonical evidence identity.")

with open("result.json", "w", encoding="utf-8") as fh:
    json.dump(out, fh, indent=2)
    fh.write("\n")

failed = [c["name"] for c in checks if c["status"] != "pass"]
if failed:
    print("[-] FAIL: " + "; ".join(failed), file=sys.stderr)
    sys.exit(1)
print("[+] PASS: forged registration is accepted by 2026.2.2 and rejected by the official patch")
print("    default config: the new agent is unauthorized; impersonation/build interception is not claimed")
print("[+] evidence_digest: " + out["evidence_digest"])
PY
rc=$?
exit $rc
