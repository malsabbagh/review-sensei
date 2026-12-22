"""Verify pinned evidence and recognize the exact budgeted feedback reader failure."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ORACLE = ROOT / "tests/qualification/check_v6_installed_targeted_transport_qa.py"
ORACLE_SHA = "86e746fc2e1b43c875ee292fd61f3beeaf149ca8df5f841ca84f14666c8f81ca"
ERROR = (
    "TypeError: _Wave2BHarness._http_get() got an unexpected keyword argument 'body'"
)
EXPECTED = {"verified_installed_targeted_reply": True, "missing_old_blob_held": True}


def check(args):
    if len(args) != 3 or hashlib.sha256(ORACLE.read_bytes()).hexdigest() != ORACLE_SHA:
        return "blocked", {"reason": "original independent oracle differs"}
    # The pinned checker binds the source and both installed wheels together
    # before setting up the fixture. A mismatched candidate is blocked there.
    result = subprocess.run(
        [sys.executable, "-I", str(ORACLE), *args],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    lines = [line for line in result.stdout.splitlines() if line]
    # A crashed checker cannot attest to a product verdict, even with valid-looking stdout.
    if result.returncode:
        return "blocked", {"reason": "independent checker exited unsuccessfully"}
    if len(lines) != 1:
        return "blocked", {"reason": "qualified independent checker did not finish"}
    try:
        output = json.loads(lines[0])
    except (ValueError, RecursionError):
        return "blocked", {"reason": "invalid independent checker output"}
    if not isinstance(output, dict) or not isinstance(output.get("observed"), dict):
        return "blocked", {"reason": "missing independent checker evidence"}
    status, observed = output.get("status"), output["observed"]
    if status == "failed" and ERROR in result.stderr.splitlines():
        return "failed", {
            "reason": "budgeted feedback GET rejected the read-only body keyword"
        }
    if status in ("failed", "blocked"):
        print("Pinned oracle verdict:", status, file=sys.stderr)
        print(result.stderr, file=sys.stderr)
        return status, observed
    if (
        status != "passed"
        or observed.keys() != EXPECTED.keys()
        or any(observed[key] is not value for key, value in EXPECTED.items())
    ):
        return "blocked", {"reason": "independent checker evidence differs"}
    return "passed", {"original_installed_targeted_transport_passed": True}


if __name__ == "__main__":
    value, observation = check(sys.argv[1:])
    print(
        json.dumps(
            {"version": 1, "status": value, "observed": observation, "effects": []}
        )
    )
