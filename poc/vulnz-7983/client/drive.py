#!/usr/bin/env python3
"""CVE-2026-145678 matrix driver.

Waits for every PgBouncer instance (and the backend/auth_query dependency) to
be ready, then runs the same credential matrix against the vulnerable,
patched and fixed builds and against the cleartext ("password") variant.

One JSON object per probe is printed on stdout; the assertions live in
verify.sh.
"""
import json
import subprocess
import sys
import time

MD5_TARGETS = ["pgb-vuln", "pgb-patched", "pgb-fixed"]
PLAIN_TARGETS = ["pgb-vuln-plain", "pgb-fixed-plain"]
ALL_TARGETS = MD5_TARGETS + PLAIN_TARGETS
READY_TIMEOUT = 240

QUERY = "SELECT current_user, session_user"


def probe(host, user, password, query, timeout=30.0):
    cmd = [sys.executable, "/app/probe.py", "--host", host, "--user", user,
           "--db", "postgres", "--timeout", str(timeout)]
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
    """Ready when a normal md5 login of the control role runs a query."""
    deadline = time.time() + READY_TIMEOUT
    last = None
    while time.time() < deadline:
        last = probe(name, "alice", "alicepasswd", "SELECT 1", timeout=10.0)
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


def short(name):
    return name.replace("pgb-", "").replace("-", "_")


def main():
    for target in ALL_TARGETS:
        if not wait_ready(target):
            print(json.dumps({"case": "fatal", "error": "not ready: " + target,
                              "outcome": "not_ready"}, sort_keys=True), flush=True)
            return 1

    matrix = []
    for target in MD5_TARGETS:
        tag = short(target)
        # The CVE: auth_query returned SQL NULL, the literal "md5" is accepted.
        matrix.append(("%s_passwordless_md5_sentinel" % tag, target, "nopwuser", "md5"))
        matrix.append(("%s_expired_md5_sentinel" % tag, target, "expireduser", "md5"))
        # Control: only the literal sentinel is accepted, not any password.
        matrix.append(("%s_passwordless_other_password" % tag, target, "nopwuser", "notmd5"))
        # Control: the normal md5 path with a real md5 password still works.
        matrix.append(("%s_control_valid_login" % tag, target, "alice", "alicepasswd"))
        matrix.append(("%s_control_wrong_password" % tag, target, "alice", "wrongpasswd"))
        # Control: the role's own (correct) password is not accepted once the
        # role has expired - the pooler has no usable credential for it.
        matrix.append(("%s_expired_real_password" % tag, target, "expireduser", "expiredpasswd"))

    for target in PLAIN_TARGETS:
        tag = short(target)
        matrix.append(("%s_passwordless_md5_sentinel" % tag, target, "nopwuser", "md5"))
        matrix.append(("%s_expired_md5_sentinel" % tag, target, "expireduser", "md5"))
        matrix.append(("%s_passwordless_other_password" % tag, target, "nopwuser", "notmd5"))
        matrix.append(("%s_control_valid_login" % tag, target, "alice", "alicepasswd"))

    for name, host, user, password in matrix:
        out = probe(host, user, password, QUERY)
        out["case"] = name
        print(json.dumps(out, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
