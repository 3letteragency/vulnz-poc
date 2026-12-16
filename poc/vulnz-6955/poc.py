#!/usr/bin/env python3
"""Run the vulnz-6955 SSE authentication harness against both releases.

Each release is installed in its own virtualenv in the image (0.22.0 needs
FastMCP 2.x, 0.23.1 uses FastMCP 3.x).  This driver only aggregates the
per-scenario ``RESULT_JSON:`` lines; pass/fail is decided independently by
verify.sh.
"""

import json
import subprocess
import sys

HERE = "/poc"
HARNESS = HERE + "/harness.py"

VARIANTS = [
    ("vulnerable", "0.22.0", "/opt/mcp220"),
    ("fixed", "0.23.1", "/opt/mcp231"),
]

SCENARIOS = [
    "default_unauth",
    "default_basic_user",
    "fallback_unauth",
    "fallback_basic_user",
]


def run_one(version, venv, scenario):
    proc = subprocess.run(
        [
            venv + "/bin/python",
            HARNESS,
            "--version",
            version,
            "--venv",
            venv,
            "--scenario",
            scenario,
        ],
        capture_output=True,
        text=True,
        timeout=150,
    )
    record = None
    for line in proc.stdout.splitlines():
        if line.startswith("RESULT_JSON:"):
            record = json.loads(line[len("RESULT_JSON:") :])
    return {
        "rc": proc.returncode,
        "record": record,
        "stderr_tail": "\n".join(proc.stderr.splitlines()[-6:]),
    }


def main():
    out = {"poc_id": "vulnz-6955"}
    for name, version, venv in VARIANTS:
        out[name] = {}
        for scenario in SCENARIOS:
            try:
                out[name][scenario] = run_one(version, venv, scenario)
            except Exception as exc:  # noqa: BLE001 - reported as data
                out[name][scenario] = {
                    "rc": None,
                    "record": None,
                    "stderr_tail": f"{type(exc).__name__}: {exc}",
                }
    print("RESULT_JSON:" + json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
