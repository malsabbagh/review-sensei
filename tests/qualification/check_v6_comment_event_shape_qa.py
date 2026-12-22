"""Qualification-only: reject mixed PR actions and issue comments before execution."""

import hashlib
import io
import json
import os
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OLD = ROOT / "tests/qualification/check_v6_cold_issue_comment_qa.py"
OLD_SHA = "9ae97730d432c4587cbb1727338090b2a337f817a9f9f88b7aae4e56e8aa8918"
COMMENT = {"id": 80311, "body": "@reviewsensei rescan", "permission": "write"}
ACTIVE = None


class Blocked(Exception):
    pass


class Early(Exception):
    pass


def observe(event, args):
    # Match the standalone cold oracle even while loading its helper namespace.
    if event.startswith("socket."):
        raise Blocked("network is not part of this fixture")
    if ACTIVE is None:
        return
    root, seen = ACTIVE
    if event == "open" and (len(args) != 3 or type(args[2]) is not int):
        raise Blocked("cannot classify an incomplete open audit event")
    if event in {"subprocess.Popen", "os.posix_spawn", "os.fork", "os.exec"}:
        kind = "child"
    elif event in {
        "os.mkdir",
        "os.rename",
        "os.remove",
        "os.rmdir",
        "os.truncate",
        "os.link",
        "os.symlink",
        "os.chmod",
        "os.utime",
    }:
        kind = "filesystem mutation"
    elif event == "open" and (
        (isinstance(args[1], str) and any(x in args[1] for x in "wax+"))
        or args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
    ):
        kind = "filesystem mutation"
    elif event in {"open", "os.listdir", "os.scandir"}:
        path = args[0]
        if not isinstance(path, (str, bytes)):
            return
        path = os.path.abspath(os.fsdecode(path))
        if path != root and not path.startswith(root + os.sep):
            return
        kind = "synthetic remote"
    else:
        return
    seen.append(kind)
    raise Early(kind)


def mixed_action_rejection(exc, action, expected_type):
    return type(exc) is expected_type and exc.action == action


def invalid(entry, common, remote, action):
    from tests.qualification.v6_qualification_transport import MixedIssueCommentAction

    global ACTIVE
    seen, rejected = [], False
    ACTIVE = (str(remote), seen)
    try:
        try:
            entry(
                **common,
                state_dir=remote,
                issue_comment=COMMENT.copy(),
                event_action=action,
            )
        except Early:
            pass
        except (TypeError, ValueError) as exc:
            rejected = mixed_action_rejection(exc, action, MixedIssueCommentAction)
    finally:
        ACTIVE = None
    if seen:
        raise ValueError(
            f"mixed issue_comment/{action} reached {seen[0]} before rejection"
        )
    if not rejected:
        raise ValueError(
            f"mixed issue_comment/{action} lacked a relevant input rejection"
        )


def load_cold_helpers():
    """Only pin import-safe helpers. Keep argument parsing and effects in __main__."""
    raw = OLD.read_bytes()
    if hashlib.sha256(raw).hexdigest() != OLD_SHA:
        raise Blocked("existing oracle bytes do not match")
    # Use the same locally qualified bytes for execution; no second path
    # resolution, already-imported module, or bytecode cache is authoritative.
    namespace = {"__name__": "_pinned_cold_qa", "__file__": str(OLD)}
    exec(compile(raw, str(OLD), "exec"), namespace)
    return namespace


def run(source, core, hosted, explicit_created=False):
    helpers = load_cold_helpers()
    sys.path.insert(0, str(ROOT))
    from tests.qualification.qualify_v6_installed_convergence import (
        BASE,
        InstalledPRCase,
    )
    from tests.qualification.v6_qualification_transport import run_installed

    pins = {"review-sensei": core, "review-sensei-github": hosted}
    try:
        helpers["bind"](source, pins)
    except helpers["Blocked"] as exc:
        raise Blocked(str(exc)) from exc
    c = InstalledPRCase()
    c.setUp()
    try:
        head = c.commit(BASE + "\nunits = 2\n", "Public mixed-event qualification")
        common = {
            "launcher": c.launcher,
            "repo": c.repo,
            "head": head,
            "base": c.base,
            "run_id": 80562,
            "scenario": {},
            "workflow_sha": source,
            "candidate_archives": pins,
        }
        errors = []
        for action in ("closed", "opened", "synchronize"):
            try:
                invalid(run_installed, common, c.state / ("reject-" + action), action)
            except ValueError as exc:
                errors.append(str(exc))
        if errors:
            print(json.dumps({"invalid_action_observations": errors}), file=sys.stderr)
            raise ValueError("mixed PR actions were not rejected before work")
        accepted = [
            ("pull-opened", {"event_action": "opened"}),
            ("comment-default", {"issue_comment": COMMENT.copy()}),
        ]
        if explicit_created:
            accepted.append(
                (
                    "comment-created",
                    {"issue_comment": COMMENT.copy(), "event_action": "created"},
                )
            )
        for label, kwargs in accepted:
            try:
                out = run_installed(**common, state_dir=c.state / label, **kwargs)
            except (ValueError, TypeError, subprocess.CalledProcessError):
                raise ValueError(f"valid {label} was refused") from None
            if (
                out["rc"] != 0
                or out["outcome"]["status"] != "completed"
                or out["plan"]["head_sha"] != head
            ):
                raise ValueError(f"valid {label} did not complete on its frozen head")
            try:
                c.assert_verdict(out, head, eligible=True)
                if "issue_comment" in kwargs:
                    helpers["native_effect"](out, head)
            except (AssertionError, ValueError):
                raise ValueError(
                    f"valid {label} lacks the matching native review"
                ) from None
        # The original frozen observer verifies the real permission denial. Also
        # prove the simulated remote retained no files at unexpected locations.
        denied = c.state / "read-only-no-writes"
        try:
            run_installed(
                **common,
                state_dir=denied,
                issue_comment={**COMMENT, "permission": "read"},
            )
        except subprocess.CalledProcessError:
            pass
        else:
            raise ValueError("read-only comment unexpectedly completed")
        if denied.exists() and any(denied.iterdir()):
            raise ValueError("read-only planner left files in the synthetic remote")
    finally:
        with redirect_stdout(io.StringIO()):
            c.doCleanups()


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.addaudithook(observe)
    try:
        if len(sys.argv) not in (4, 5) or (
            len(sys.argv) == 5 and sys.argv[4] != "--explicit-created"
        ):
            raise Blocked(
                "expected SOURCE CORE_WHEEL HOSTED_WHEEL [--explicit-created]"
            )
        run(*sys.argv[1:4], explicit_created=len(sys.argv) == 5)
    except (Blocked, ImportError, FileNotFoundError) as exc:
        status, observed = "blocked", {"reason": str(exc)}
    except ValueError as exc:
        status, observed = "failed", {"reason": str(exc)}
    except (OSError, subprocess.SubprocessError) as exc:
        status = "blocked"
        observed = {
            "reason": f"qualification execution unavailable: {type(exc).__name__}"
        }
    except Exception as exc:
        status, observed = "failed", {"reason": f"unexpected {type(exc).__name__}"}
    else:
        status, observed = "passed", {"mixed_event_actions_verified": True}
    print(
        json.dumps(
            {"version": 1, "status": status, "observed": observed, "effects": []}
        )
    )
