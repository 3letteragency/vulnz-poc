#!/bin/sh
# Reproduces the Weaviate MCP hybrid cross-reference authorization bypass.
#
# Starts pinned, digest-referenced Weaviate 1.41.1 (vulnerable) and 1.41.2
# (fixed) containers on an internal compose network, then runs the same
# restricted-principal MCP probe against both.  No host ports, volumes,
# privileged mode, external egress or secrets are used.
#
# Writes result.json and exits non-zero unless every assertion holds.
set -u
cd "$(dirname "$0")"

QUIET=0
for arg in "$@"; do
    [ "$arg" = "--json" ] && QUIET=1
done

# Fail closed: a previous PASS artifact must never survive a broken run.
rm -f result.json

LOG="$(mktemp "${TMPDIR:-/tmp}/vulnz-1186-probe.XXXXXX")"
cleanup() {
    docker compose down -v --remove-orphans >/dev/null 2>&1 || true
    rm -f "$LOG"
}
trap cleanup EXIT INT TERM

# Emit a machine-readable failure result and stop.  Used when the compose
# stack cannot even be built or started, so a missing/stale PASS cannot mask it.
fail() {
    echo "[-] FAIL: $1" >&2
    python3 - "$1" <<'PY' >result.json
import json
import sys

reason = sys.argv[1]
print(json.dumps({
    "poc_id": "vulnz-1186",
    "signal_id": 1186,
    "cve": None,
    "verifier": "verify.sh",
    "checks": [{"name": "compose setup", "status": "fail", "detail": reason}],
    "error": reason,
    "pass": False,
}, indent=2, sort_keys=True))
PY
    exit 1
}

if ! docker compose build client >/dev/null 2>&1; then
    fail "docker compose build client failed"
fi
if ! docker compose up -d weaviate-vuln weaviate-fixed >/dev/null 2>&1; then
    fail "docker compose up failed"
fi

set +e
docker compose run --rm --no-deps client >"$LOG" 2>&1
PROBE_RC=$?
set -e

if [ "$QUIET" -eq 0 ]; then
    cat "$LOG"
fi

set +e
python3 - "$LOG" "$PROBE_RC" <<'PY' >result.json
import hashlib
import json
import re
import sys

log = open(sys.argv[1], encoding="utf-8", errors="replace").read()
probe_rc = int(sys.argv[2])
author_cls = "MCPFilterAuthor"

match = re.search(
    r"===RESULT_JSON_BEGIN===\s*(\{.*?\})\s*===RESULT_JSON_END===", log, re.S
)
raw = None
parse_error = None
if match:
    try:
        raw = json.loads(match.group(1))
    except json.JSONDecodeError as exc:
        parse_error = "invalid probe JSON: %s" % exc
else:
    parse_error = "probe JSON markers not found in container output"


def summary(run):
    if not isinstance(run, dict) or "movie_control" not in run:
        return None
    hit = run["xref_hit"]
    miss = run["xref_miss"]
    direct = run["direct_author"]
    plain = run["plain_filter"]
    control = run["movie_control"]

    def blocked(r):
        text = (r.get("text") or "").lower()
        return bool(r.get("is_error")) and "forbidden" in text and author_cls.lower() in text

    version = run.get("version")
    return {
        "version": version if isinstance(version, str) else "",
        "movie_control_ok": (not control.get("is_error")) and control.get("titles") == ["Dune"],
        "plain_filter_ok": (not plain.get("is_error")) and plain.get("titles") == ["Dune"],
        "direct_author_blocked": blocked(direct),
        "xref_hit_leaked": (not hit.get("is_error")) and hit.get("titles") == ["Dune"],
        "xref_hit_blocked": blocked(hit),
        "xref_miss_empty": (not miss.get("is_error")) and miss.get("titles") == [],
        "xref_miss_blocked": blocked(miss),
    }


vuln = summary(raw.get("vulnerable")) if isinstance(raw, dict) else None
fixed = summary(raw.get("fixed")) if isinstance(raw, dict) else None

# Assert the served version too, so a re-tagged image of another release
# cannot satisfy the vulnerable/fixed matrix.
expect_v = {
    "version": "1.41.1",
    "movie_control_ok": True,
    "plain_filter_ok": True,
    "direct_author_blocked": True,
    "xref_hit_leaked": True,
    "xref_hit_blocked": False,
    "xref_miss_empty": True,
    "xref_miss_blocked": False,
}
expect_f = {
    "version": "1.41.2",
    "movie_control_ok": True,
    "plain_filter_ok": True,
    "direct_author_blocked": True,
    "xref_hit_leaked": False,
    "xref_hit_blocked": True,
    "xref_miss_empty": False,
    "xref_miss_blocked": True,
}

checks = []
for label, got, want in (("vulnerable", vuln, expect_v), ("fixed", fixed, expect_f)):
    if got is None:
        checks.append({"name": "%s: probe completed" % label, "status": "fail"})
        continue
    checks.append({
        "name": "%s: probe completed" % label,
        "status": "pass",
        "detail": "version %s" % got.get("version"),
    })
    for key, value in want.items():
        checks.append({
            "name": "%s: %s" % (label, key),
            "status": "pass" if got.get(key) == value else "fail",
            "expected": value,
            "observed": got.get(key),
        })

passed = (
    parse_error is None
    and probe_rc == 0
    and vuln is not None
    and fixed is not None
    and all(vuln.get(k) == v for k, v in expect_v.items())
    and all(fixed.get(k) == v for k, v in expect_f.items())
)

normalized = {
    "vulnerable": None if vuln is None else {k: vuln.get(k) for k in sorted(expect_v)},
    "fixed": None if fixed is None else {k: fixed.get(k) for k in sorted(expect_f)},
}
digest = hashlib.sha256(
    json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode()
).hexdigest()

result = {
    "poc_id": "vulnz-1186",
    "signal_id": 1186,
    "cve": None,
    "verifier": "verify.sh",
    "vulnerable": {
        "product": "weaviate",
        "version": "1.41.1",
        "image": "semitechnologies/weaviate:1.41.1@sha256:a62665bb036f04e23fbc49689e068896e7162e35419d700b955469916ed386eb",
        "source_commit": "f584d64ca4c87f525c9dbbf62fb798a5c8edbb3a",
        **(vuln or {}),
    },
    "fixed": {
        "product": "weaviate",
        "version": "1.41.2",
        "image": "semitechnologies/weaviate:1.41.2@sha256:36badcd1c48d5da6057aa50d73100e5380f6857eb104e13158e237457a33fb5c",
        "source_commit": "3e7e162d69871836e4d4bde97eb31b2bd15db176",
        **(fixed or {}),
    },
    "checks": checks,
    "evidence_digest": "sha256:" + digest,
    "probe_rc": probe_rc,
    "parse_error": parse_error,
    "pass": passed,
}

print(json.dumps(result, indent=2, sort_keys=True))
sys.exit(0 if passed else 1)
PY
VERIFY_RC=$?
set -e

if [ "$QUIET" -eq 1 ]; then
    cat result.json
fi

if [ "$VERIFY_RC" -eq 0 ] && grep -q '"pass": true' result.json; then
    if [ "$QUIET" -eq 0 ]; then
        echo "[+] PASS: vulnerable 1.41.1 leaks a referenced collection through an MCP hybrid filter; fixed 1.41.2 denies it"
    fi
    exit 0
fi
echo "[-] FAIL: see result.json" >&2
exit 1
