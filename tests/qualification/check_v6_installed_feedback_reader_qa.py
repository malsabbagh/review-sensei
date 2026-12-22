"""Preserve the prior end-to-end test and extract the precise budgeted reader failure."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ORACLE = ROOT / "tests/qualification/check_v6_installed_targeted_transport_qa.py"
ORACLE_SHA = "d8247b0abf2465abcdcdd05c1bdc586ad0a50d1dd3a2170dcf478153ca7ff5b0"
ERROR = (
    "TypeError: _Wave2BHarness._http_get() got an unexpected keyword argument 'body'"
)
EXPECTED = {"verified_installed_targeted_reply": True, "missing_old_blob_held": True}


def check(args):
    if len(args) != 3 or hashlib.sha256(ORACLE.read_bytes()).hexdigest() != ORACLE_SHA:
        return "blocked", {"reason": "original independent oracle differs"}
    if (
        subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
        != args[0]
    ):
        return "blocked", {"reason": "candidate identity differs"}
    result = subprocess.run(
        [sys.executable, "-I", str(ORACLE), *args],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    rows = [json.loads(line) for line in result.stdout.splitlines() if line]
    if len(rows) != 1 or result.returncode:
        return "blocked", {"reason": "qualified independent checker did not finish"}
    output = rows[0]
    if output["status"] == "failed" and ERROR in result.stderr.splitlines():
        return "failed", {
            "reason": "budgeted feedback GET rejected the read-only body keyword"
        }
    if output["status"] != "passed" or output["observed"] != EXPECTED:
        print("Original oracle verdict:", output["status"], file=sys.stderr)
        print(result.stderr, file=sys.stderr)
        return output["status"], output["observed"]
    return "passed", {"original_installed_targeted_transport_passed": True}


if __name__ == "__main__":
    value, observation = check(sys.argv[1:])
    print(
        json.dumps(
            {"version": 1, "status": value, "observed": observation, "effects": []}
        )
    )
