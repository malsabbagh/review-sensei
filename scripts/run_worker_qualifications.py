#!/usr/bin/env python3
"""Run every original Worker qualification in at most two isolated processes."""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

_SHARD_RE = re.compile(r"^([1-9][0-9]*)/([1-9][0-9]*)$")

# Every entry retains the original interpreter flags and module entry point.
# Body and tail wrappers have independent fixtures and no module/class hooks.
# Run the longer journeys first; failures never skip another qualification.
QUALIFICATIONS = (
    (
        "v6-one-writer",
        ("unittest", "tests.qualification.v6_one_writer_worker_qualification"),
        {},
    ),
)


def commands():
    return tuple(
        (
            name,
            (sys.executable, "-W", "error::ResourceWarning", "-m", *modules, "-v"),
            env,
        )
        for name, modules, env in QUALIFICATIONS
    )


def stop(process):
    if process.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.terminate()
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except ProcessLookupError:
            pass
        process.wait()


def parse_shard_spec(raw: str) -> tuple[int, int]:
    """Parse a 1-based ``INDEX/TOTAL`` shard specifier."""
    match = _SHARD_RE.fullmatch(raw.strip())
    if match is None:
        raise ValueError(
            f"Invalid --shard={raw!r}; expected 1-based 'INDEX/TOTAL' (e.g. '1/4')."
        )
    shard_index, total_shards = int(match.group(1)), int(match.group(2))
    if shard_index > total_shards:
        raise ValueError(
            f"Invalid --shard={raw!r}; shard index {shard_index} exceeds total {total_shards}."
        )
    return shard_index, total_shards


def discover_test_ids(module_name: str) -> list[str]:
    """Deterministically discover all unittest IDs in ``module_name``."""
    repo_root = str(Path(__file__).resolve().parents[1])
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromName(module_name)
    if loader.errors:
        raise ValueError(
            f"Test discovery failed for {module_name}:\n" + "\n".join(loader.errors)
        )
    ids: list[str] = []

    def flatten(node):
        for item in node:
            if isinstance(item, unittest.TestSuite):
                flatten(item)
            else:
                ids.append(item.id())

    flatten(suite)
    if not ids or any("._FailedTest." in tid for tid in ids):
        raise ValueError(f"Invalid or empty test discovery for {module_name}")
    return sorted(ids)


def sharded_commands(
    shard_index: int,
    total_shards: int,
    *,
    discover=discover_test_ids,
):
    """Split each qualification module across ``total_shards`` and up to 2 local processes."""
    if shard_index < 1 or total_shards < 1 or shard_index > total_shards:
        raise ValueError("Invalid shard bounds")
    plan = []
    selected_ids: list[str] = []
    for name, modules, env in QUALIFICATIONS:
        if modules[0] != "unittest" or len(modules) != 2:
            raise ValueError(f"Unsupported sharded qualification entry: {name}")
        all_ids = discover(modules[1])
        shard_ids = [
            tid
            for pos, tid in enumerate(all_ids)
            if pos % total_shards == shard_index - 1
        ]
        selected_ids.extend(shard_ids)
        if not shard_ids:
            continue
        # Partition this shard's tests into up to two sub-batches so the existing
        # two-process pool runs them concurrently inside the CI runner.
        batches = (
            [shard_ids[0::2], shard_ids[1::2]] if len(shard_ids) > 1 else [shard_ids]
        )
        for suffix, batch in zip(("a", "b"), batches):
            if not batch:
                continue
            plan.append(
                (
                    f"{name}-s{shard_index}of{total_shards}-{suffix}",
                    (
                        sys.executable,
                        "-W",
                        "error::ResourceWarning",
                        "-m",
                        "unittest",
                        *batch,
                        "-v",
                    ),
                    env,
                )
            )
    if not plan:
        raise ValueError(
            f"Shard {shard_index}/{total_shards} selected zero qualification tests"
        )
    return tuple(plan), selected_ids


def run(plan, report, *, interruption=None, shard_meta=None):
    names = [name for name, _argv, _env in plan]
    if not names or len(names) != len(set(names)):
        raise ValueError("qualification names must be nonempty and unique")
    started = time.monotonic()
    active, results = {}, {}
    stopped = []
    next_index = 0
    try:
        with tempfile.TemporaryDirectory(prefix="worker-qualification-") as directory:
            try:
                while next_index < len(plan) or active:
                    if interruption is not None and interruption[0] is not None:
                        break
                    while next_index < len(plan) and len(active) < 2:
                        if interruption is not None and interruption[0] is not None:
                            break
                        index = next_index
                        next_index += 1
                        name, argv, overrides = plan[index]
                        path = Path(directory) / f"{index}.log"
                        stream = path.open("wb")
                        begin = time.monotonic()
                        print(f"Starting Worker qualification: {name}", flush=True)
                        try:
                            process = subprocess.Popen(
                                argv,
                                env={**os.environ, **overrides},
                                stdout=stream,
                                stderr=subprocess.STDOUT,
                                start_new_session=os.name == "posix",
                            )
                        except OSError as error:
                            stream.close()
                            results[index] = {
                                "name": name,
                                "returncode": None,
                                "launch_error": type(error).__name__,
                                "seconds": 0,
                            }
                        else:
                            active[index] = (process, stream, path, begin)
                    for index, (process, stream, path, begin) in tuple(active.items()):
                        code = process.poll()
                        if code is None:
                            continue
                        stream.close()
                        name = plan[index][0]
                        results[index] = {
                            "name": name,
                            "returncode": code,
                            "seconds": time.monotonic() - begin,
                        }
                        print(f"Worker qualification {name}: exit {code}", flush=True)
                        with path.open(encoding="utf-8", errors="replace") as log:
                            for line in log:
                                print(line, end="")
                        del active[index]
                    if active:
                        time.sleep(0.05)
            finally:
                for index, (process, stream, _path, _begin) in active.items():
                    try:
                        stop(process)
                        stopped.append(
                            {"name": plan[index][0], "returncode": process.returncode}
                        )
                    finally:
                        stream.close()
    finally:
        interrupt_signal = None if interruption is None else interruption[0]
        complete = (
            interrupt_signal is None
            and len(results) == len(plan)
            and all(row["returncode"] is not None for row in results.values())
        )
        document = {
            "schema_version": "worker-qualification-processes-v1",
            "maximum_parallel_processes": 2,
            "source_sha": os.environ.get("GITHUB_SHA"),
            "seconds": time.monotonic() - started,
            "plan": [
                {"name": name, "argv": list(argv), "overrides": env}
                for name, argv, env in plan
            ],
            "results": [results[index] for index in sorted(results)],
            "stopped": stopped,
            "interrupted_signal": interrupt_signal,
            "complete": complete,
            "success": complete
            and all(row["returncode"] == 0 for row in results.values()),
        }
        if shard_meta is not None:
            document.update(shard_meta)
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return 0 if document["success"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument(
        "--shard",
        default=None,
        help="Optional 1-based shard INDEX/TOTAL (e.g. --shard 1/4).",
    )
    args = parser.parse_args()
    shard_meta = None
    if args.shard is not None:
        shard_index, total_shards = parse_shard_spec(args.shard)
        plan, selected_ids = sharded_commands(shard_index, total_shards)
        shard_meta = {
            "shard": {"index": shard_index, "total": total_shards},
            "test_ids": selected_ids,
        }
    else:
        plan = commands()
    interruption = [None]

    def request_stop(signum, _frame):
        # Do not raise from the handler: interruption between Popen and storing
        # its handle could otherwise leave a child outside the cleanup registry.
        if interruption[0] is None:
            interruption[0] = signum

    previous = {}
    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous[signum] = signal.signal(signum, request_stop)
        code = run(plan, args.report, interruption=interruption, shard_meta=shard_meta)
        return code if interruption[0] is None else 128 + interruption[0]
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


if __name__ == "__main__":
    raise SystemExit(main())
