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
    lines = [line for line in result.stdout.splitlines() if line]
    if len(lines) != 1 or result.returncode:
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
        print("Original oracle verdict:", status, file=sys.stderr)
        print(result.stderr, file=sys.stderr)
        # A workflow that exits before the observer starts leaves no trace.
        # Preserve its stderr above and keep scratch paths out of the verdict.
        reason = observed.get("reason")
        if (
            status == "blocked"
            and isinstance(reason, str)
            and reason.startswith("[Errno 2]")
            and "target-http-observed.jsonl" in reason
        ):
            return "blocked", {"reason": "workflow ended without observation evidence"}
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
