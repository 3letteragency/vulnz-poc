#!/usr/bin/env python3
"""Run the vulnz-6938 harness against mcp-atlassian 0.24.0 and 0.24.1.

Both releases are installed side by side in the image (see Dockerfile); the
version is selected with PYTHONPATH.  The driver only aggregates the two
``RESULT_JSON:`` lines and prints one combined record for verify.sh.  It does
not decide pass/fail; that is done independently in verify.sh.
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HARNESS = os.path.join(HERE, "harness.py")

VARIANTS = [
    ("vulnerable", "0.24.0", "/opt/mcp240"),
    ("fixed", "0.24.1", "/opt/mcp241"),
]


def run_variant(hint, target):
    env = dict(os.environ)
    env["PYTHONPATH"] = target + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, HARNESS, "--version-hint", hint],
        capture_output=True,
        text=True,
        env=env,
        timeout=180,
    )
    record = None
    for line in proc.stdout.splitlines():
        if line.startswith("RESULT_JSON:"):
            record = json.loads(line[len("RESULT_JSON:") :])
    return {
        "rc": proc.returncode,
        "record": record,
        "stderr_tail": "\n".join(proc.stderr.splitlines()[-8:]),
    }


def main():
    out = {"poc_id": "vulnz-6938"}
    for name, version, target in VARIANTS:
        try:
            out[name] = run_variant(name, target)
        except Exception as exc:  # noqa: BLE001 - reported as data
            out[name] = {
                "rc": None,
                "record": None,
                "stderr_tail": f"{type(exc).__name__}: {exc}",
            }
    print("RESULT_JSON:" + json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
