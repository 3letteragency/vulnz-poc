#!/usr/bin/env python3
"""CVE-2026-145679 matrix driver.

Wait for every PgBouncer instance (and its LDAP/backend dependencies) to be
ready, then run the same request matrix against the vulnerable, patched and
fixed builds.  One JSON object per probe is printed on stdout; the assertions
live in verify.sh.
"""
import json
import subprocess
import sys
import time

TARGETS = ["pgb-vuln", "pgb-patched", "pgb-fixed"]
READY_TIMEOUT = 180

# (case name, host, replication, user, password, query)
MATRIX = [
    ("vuln_physical_replication_no_password", "pgb-vuln", "yes", "postgres", None, "IDENTIFY_SYSTEM"),
    ("patched_physical_replication_no_password", "pgb-patched", "yes", "postgres", None, "IDENTIFY_SYSTEM"),
    ("fixed_physical_replication_no_password", "pgb-fixed", "yes", "postgres", None, "IDENTIFY_SYSTEM"),
    ("vuln_logical_replication_no_password", "pgb-vuln", "database", "postgres", None, "IDENTIFY_SYSTEM"),
    ("fixed_logical_replication_no_password", "pgb-fixed", "database", "postgres", None, "IDENTIFY_SYSTEM"),
    ("vuln_ldap_login", "pgb-vuln", "no", "alice", "secret", "SELECT 1"),
    ("patched_ldap_login", "pgb-patched", "no", "alice", "secret", "SELECT 1"),
    ("fixed_ldap_login", "pgb-fixed", "no", "alice", "secret", "SELECT 1"),
    ("vuln_ldap_wrong_password", "pgb-vuln", "no", "alice", "wrong", "SELECT 1"),
    ("fixed_ldap_wrong_password", "pgb-fixed", "no", "alice", "wrong", "SELECT 1"),
    ("vuln_normal_login_unknown_user", "pgb-vuln", "no", "postgres", "secret", "SELECT 1"),
    ("fixed_normal_login_unknown_user", "pgb-fixed", "no", "postgres", "secret", "SELECT 1"),
]


def probe(host, replication, user, password, query, timeout=30.0):
    cmd = [sys.executable, "/app/probe.py", "--host", host, "--user", user,
           "--db", "postgres", "--replication", replication,
           "--timeout", str(timeout)]
    if password is not None:
        cmd += ["--password", password]
    if query:
        cmd += ["--query", query]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 20)
    try:
        return json.loads(proc.stdout.strip().splitlines()[-1])
    except Exception:
        return {"outcome": "probe_error", "auth_ok": False,
                "stdout": proc.stdout, "stderr": proc.stderr, "error": "probe_error"}


def wait_ready(name):
    """Ready when a real LDAP login completes a query end to end."""
    deadline = time.time() + READY_TIMEOUT
    last = None
    while time.time() < deadline:
        last = probe(name, "no", "alice", "secret", "SELECT 1", timeout=10.0)
        if last.get("outcome") == "query_ok":
            print(json.dumps({"case": "ready_" + name.replace("-", "_"),
                              "ready": True,
                              "auth_request": last.get("auth_request")},
                             sort_keys=True), flush=True)
            return True
        time.sleep(2)
    print(json.dumps({"case": "ready_" + name.replace("-", "_"), "ready": False,
                      "error": last, "outcome": "not_ready"}, sort_keys=True), flush=True)
    return False


def main():
    for target in TARGETS:
        if not wait_ready(target):
            print(json.dumps({"case": "fatal", "error": "not ready: " + target,
                              "outcome": "not_ready"}, sort_keys=True), flush=True)
            return 1
    for case in MATRIX:
        name, host, replication, user, password, query = case
        out = probe(host, replication, user, password, query)
        out["case"] = name
        print(json.dumps(out, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
