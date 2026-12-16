#!/usr/bin/env python3
"""Driver for vulnz-6548: runs the trigger against both python3-saml trees.

PYTHONPATH selects the library that a child process imports:

    /opt/vuln/src    python3-saml v1.16.0 (vulnerable)
    /opt/fixed/src   v1.16.0 + fix-metadata-signature-wrapping.patch

The two records are printed as one ``RESULT_JSON:`` line; verify.sh validates
them independently.
"""

import json
import os
import subprocess
import sys

TREES = (
    ("vuln", "/opt/vuln/src"),
    ("fixed", "/opt/fixed/src"),
)


def run(variant, tree):
    env = dict(os.environ)
    env["PYTHONPATH"] = tree
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "/poc/harness.py", "--variant", variant],
        capture_output=True, text=True, timeout=300, env=env,
    )
    record = None
    for line in proc.stdout.splitlines():
        if line.startswith("RESULT_JSON:"):
            record = json.loads(line[len("RESULT_JSON:"):])
    return {"rc": proc.returncode, "stdout_tail": proc.stdout[-2000:],
            "stderr_tail": proc.stderr[-2000:], "record": record}


def main():
    results = {}
    for variant, tree in TREES:
        if not os.path.isdir(tree):
            print("[-] missing source tree %s" % tree, file=sys.stderr)
            results[variant] = {"rc": 1, "record": None,
                                "stdout_tail": "", "stderr_tail": "missing %s" % tree}
            continue
        results[variant] = run(variant, tree)

    print("RESULT_JSON:" + json.dumps(results, sort_keys=True))
    return 0 if all(r["rc"] == 0 and r["record"] for r in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
