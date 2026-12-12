#!/usr/bin/env python3
"""Read the v6 candidate's exact main CI and verify the old signed channel lease."""

import argparse
import json
import sys
from pathlib import Path

import major_tag_gate as gate
from prepare_release import ci_once
from release_channels import latest_jobs


def installed_entry_smoke(run, source):
    """Bind the named successful installed v6 step to the selected CI run."""
    jobs = [
        j
        for j in latest_jobs(run)
        if j["name"] == "Verify distributions outside checkout"
    ]
    if len(jobs) != 1:
        raise ValueError("missing installed v6 candidate job")
    job = jobs[0]
    steps = [
        s
        for s in job["steps"]
        if s["name"] == "Smoke the installed v6 workflow entry points"
    ]
    if (
        job.get("run_id") != run["id"]
        or job.get("head_sha") != source
        or type(job.get("id")) is not int
        or job["id"] < 1
        or len(steps) != 1
        or any(
            item.get("status") != "completed" or item.get("conclusion") != "success"
            for item in (job, steps[0])
        )
    ):
        raise ValueError(
            "installed v6 candidate smoke failed or belongs to another source"
        )
    return {
        "run_id": run["id"],
        "attempt": run["run_attempt"],
        "job_id": job["id"],
        "job_attempt": job["run_attempt"],
    }


def qualify(source, old_object, output):
    receipt = gate.qualify(
        {
            "channel": "v6",
            "mode": "v6-candidate",
            "source_sha": gate.sha(source),
            "tag_object": gate.sha(old_object),
        },
        output,
    )
    if receipt["status"] != "PASS":
        raise ValueError("candidate v6 workflow surface did not qualify")
    run = ci_once(source)
    if run is None or run["status"] != "completed" or run["conclusion"] != "success":
        raise ValueError("v6 candidate requires successful exact-main CI")
    installed = installed_entry_smoke(run, source)
    fresh = ci_once(source)
    if fresh is None or any(
        fresh.get(key) != run[key]
        for key in ("id", "run_attempt", "status", "conclusion")
    ):
        raise ValueError("v6 candidate CI changed during qualification")
    gate.assert_current(receipt, before_move=True)
    receipt["installed_ci"] = installed
    (output / "v6-candidate.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--old-v6-object", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        qualify(args.source, args.old_v6_object, args.output)
    except Exception as error:
        print(
            "v6 candidate held: "
            + (str(error) if isinstance(error, ValueError) else type(error).__name__),
            file=sys.stderr,
        )
        return 1
    print(f"Qualified v6 candidate {args.source} against lease {args.old_v6_object}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
