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
                argv = sys.argv
                fields = {
                    flag: argv[argv.index(flag) + 1]
                    for flag in ("--event", "--head-sha")
                }
                if "--require-published-verdict" not in argv or argv[1] != "v6-run":
                    raise ValueError("not the pinned v6 entry")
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
