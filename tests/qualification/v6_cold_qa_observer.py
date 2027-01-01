"""Test-only child tracer for the fixed installed-qualification driver.

This is not the QA command. The signed workflow is executed unchanged and
enters the original driver via its usual isolated fixture shim.
"""

import hashlib
import json
import os
import runpy
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]


def _entry_fields(argv):
    """Only the workflow's separate, unambiguous flag/value pairs are evidence."""
    if len(argv) < 2 or argv[1] != "v6-run" or "--" in argv[2:]:
        raise ValueError("not the pinned v6 entry")
    fields = {}
    for flag in ("--event", "--head-sha", "--require-published-verdict"):
        # Count --flag=value too, so it cannot silently override a pinned pair.
        indices = [
            i for i, arg in enumerate(argv[2:], 2) if arg.partition("=")[0] == flag
        ]
        if len(indices) != 1 or argv[indices[0]] != flag:
            raise ValueError("not the pinned v6 entry")
        if flag == "--require-published-verdict":
            continue
        value = indices[0] + 1
        if value >= len(argv) or not argv[value].strip() or argv[value].startswith("-"):
            raise ValueError("not the pinned v6 entry")
        fields[flag] = argv[value]
    return fields


def traced_driver():
    """Trace the original child: observe real Git replies and the installed console's entry."""
    driver = ROOT / "tests/qualification/v6_qualification_transport.py"
    if len(sys.argv) < 4 or sys.argv[2:4] != ["run", "v6-run"]:
        raise ValueError("expected isolated fixture request, run, and v6-run")
    job = Path(os.environ["RUNNER_TEMP"]).resolve()
    request = job / "request.json"
    if (
        Path(sys.argv[1]).resolve() != request
        or Path(os.environ["FIXTURE_REQUEST"]).resolve() != request
    ):
        raise ValueError("observer request does not belong to the current cold job")
    launcher = str(Path(sys.executable).parent / "review-sensei-github")
    reader = str(driver)
    with (job / "cold-qa-observations.jsonl").open("x", encoding="utf-8") as dest:

        def observe(frame, event, value):
            code = frame.f_code
            if (
                event == "call"
                and code.co_filename == launcher
                and code.co_name == "<module>"
            ):
                fields = _entry_fields(sys.argv)
                print(
                    json.dumps(
                        {
                            "entry": fields,
                            "pid": os.getpid(),
                            "sha": hashlib.sha256(
                                Path(launcher).read_bytes()
                            ).hexdigest(),
                        }
                    ),
                    file=dest,
                )
            elif (
                event == "return"
                and code.co_filename == reader
                and code.co_qualname == "_git_reader.<locals>.read"
                and isinstance(value, tuple)
            ):
                call = frame.f_locals["call"]
                path = urlsplit(call["path"]).path
                if "/compare/" in path or "/git/" in path:
                    # Never copy request headers, body, user text, query parameters or credentials.
                    print(
                        json.dumps(
                            {"method": call["method"], "path": path, "status": value[0]}
                        ),
                        file=dest,
                    )

        sys.argv[0] = str(driver)
        sys.setprofile(observe)
        try:
            runpy.run_path(str(driver), run_name="__main__")
        finally:
            sys.setprofile(None)


if __name__ == "__main__":
    sys.dont_write_bytecode = True

    def offline(name, _args):
        if name.startswith("socket."):
            raise ValueError("no network is permitted for this qualification")

    sys.addaudithook(offline)
    traced_driver()
