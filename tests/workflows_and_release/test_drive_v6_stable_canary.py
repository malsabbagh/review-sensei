"""Exercise the isolated v6-stable canary driver without network or real tokens."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import call, patch

from tests.support.stable_canary import approval

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import drive_v6_stable_canary as driver
finally:
    sys.path.pop(0)

SOURCE = "2" * 40
OBJECT = "7" * 40
MAIN_SHA = "1" * 40
CLEAN_OLD = "3" * 40
REQ_OLD = "4" * 40

CALLER_TEMPLATE = (
    "jobs:\n"
    "  review:\n"
    "    uses: malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@{ref}\n"
    "    with:\n"
    "      repository: ${{{{ github.repository }}}}\n"
)


def prior_approval():
    return driver.Approval(CLEAN_OLD, CLEAN_OLD, "2026-12-23T17:32:32Z")


def _http_raw(
    status: int,
    body: dict | list | None = None,
    *,
    headers: dict[str, str] | None = None,
) -> str:
    header_lines = [f"HTTP/2.0 {status} Status"]
    for key, value in (headers or {}).items():
        header_lines.append(f"{key}: {value}")
    payload = json.dumps(body) if body is not None else ""
    return "\r\n".join(header_lines) + "\r\n\r\n" + payload


class DriveCanaryTests(unittest.TestCase):
    def test_verify_canary_only_token_accepts_single_canary_repo(self):
        payload = {
            "total_count": 1,
            "repositories": [
                {
                    "id": driver.canary.REPOSITORY_ID,
                    "full_name": driver.canary.REPOSITORY,
                }
            ],
        }
        with patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 0, json.dumps(payload), ""),
        ) as run:
            driver.verify_canary_only_token("tok", auth_mode="app")
        self.assertEqual(run.call_args.kwargs["env"]["GH_TOKEN"], "tok")

    def test_verify_canary_only_token_pat_accepts_fine_grained_canary_only(self):
        canary_ok = _http_raw(
            200,
            {
                "id": driver.canary.REPOSITORY_ID,
                "full_name": driver.canary.REPOSITORY,
                "permissions": {"push": True, "pull": True},
            },
        )
        private_empty = _http_raw(200, [])
        with patch.object(
            subprocess,
            "run",
            side_effect=[
                subprocess.CompletedProcess([], 0, canary_ok, ""),
                subprocess.CompletedProcess([], 0, private_empty, ""),
            ],
        ) as run:
            driver.verify_canary_only_token("github_pat_testtoken", auth_mode="pat")
        self.assertEqual(run.call_count, 2)
        self.assertIn(
            f"repos/{driver.canary.REPOSITORY}", run.call_args_list[0].args[0]
        )
        self.assertIn(
            "user/repos?visibility=private&per_page=2", run.call_args_list[1].args[0]
        )
        self.assertEqual(
            run.call_args_list[0].kwargs["env"]["GH_TOKEN"], "github_pat_testtoken"
        )

    def test_verify_canary_only_token_pat_rejects_classic_broad_or_readonly(self):
        canary_ok = _http_raw(
            200,
            {
                "id": driver.canary.REPOSITORY_ID,
                "full_name": driver.canary.REPOSITORY,
                "permissions": {"push": True},
            },
        )
        # Reject non-fine-grained prefixes before any API call.
        for bad_token in ("ghp_classic", "gho_oauth", "REPLACE_ME"):
            with (
                self.subTest(bad_token=bad_token),
                self.assertRaises(driver.CanaryDriveError),
            ):
                driver.verify_canary_only_token(bad_token, auth_mode="pat")

        cases = [
            # Classic PAT (X-OAuth-Scopes present on canary check)
            [
                _http_raw(
                    200,
                    {
                        "id": driver.canary.REPOSITORY_ID,
                        "full_name": driver.canary.REPOSITORY,
                        "permissions": {"push": True},
                    },
                    headers={"X-OAuth-Scopes": "repo, workflow"},
                )
            ],
            # Read-only canary PAT
            [
                _http_raw(
                    200,
                    {
                        "id": driver.canary.REPOSITORY_ID,
                        "full_name": driver.canary.REPOSITORY,
                        "permissions": {"push": False},
                    },
                )
            ],
            # Wrong repo ID
            [
                _http_raw(
                    200,
                    {
                        "id": 999,
                        "full_name": driver.canary.REPOSITORY,
                        "permissions": {"push": True},
                    },
                )
            ],
            # Non-200 on canary repo
            [_http_raw(401, {"message": "Bad credentials"})],
            # Private repo accessible (non-empty list)
            [canary_ok, _http_raw(200, [{"id": 1, "full_name": "malsabbagh/private"}])],
            # Pagination Link header on private repo listing
            [
                canary_ok,
                _http_raw(
                    200,
                    [],
                    headers={
                        "Link": '<https://api.github.com/user/repos?page=2>; rel="next"'
                    },
                ),
            ],
            # X-OAuth-Scopes present on private listing
            [canary_ok, _http_raw(200, [], headers={"X-OAuth-Scopes": "repo"})],
            # Non-200 on private repo listing
            [canary_ok, _http_raw(403, {"message": "Forbidden"})],
        ]
        for responses in cases:
            with (
                self.subTest(case=responses[-1][:60]),
                patch.object(
                    subprocess,
                    "run",
                    side_effect=[
                        subprocess.CompletedProcess([], 0, raw, "") for raw in responses
                    ],
                ),
                self.assertRaises(driver.CanaryDriveError),
            ):
                driver.verify_canary_only_token("github_pat_badtoken", auth_mode="pat")

        with self.assertRaises(driver.CanaryDriveError):
            driver.verify_canary_only_token("github_pat_testtoken", auth_mode="unknown")

    def test_verify_canary_only_token_rejects_broad_or_wrong_scope(self):
        for payload in (
            {"total_count": 0, "repositories": []},
            {
                "total_count": 2,
                "repositories": [
                    {
                        "id": driver.canary.REPOSITORY_ID,
                        "full_name": driver.canary.REPOSITORY,
                    },
                    {"id": 1336322077, "full_name": "malsabbagh/review-sensei"},
                ],
            },
            {
                "total_count": 1,
                "repositories": [
                    {"id": 1336322077, "full_name": "malsabbagh/review-sensei"}
                ],
            },
            {
                "total_count": 1,
                "repositories": [{"id": 999, "full_name": driver.canary.REPOSITORY}],
            },
        ):
            with (
                self.subTest(payload=payload),
                patch.object(
                    subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(
                        [], 0, json.dumps(payload), ""
                    ),
                ),
                self.assertRaises(driver.CanaryDriveError),
            ):
                driver.verify_canary_only_token("tok", auth_mode="app")

        with self.assertRaises(driver.CanaryDriveError):
            driver.verify_canary_only_token("")

    def test_rewrite_caller_ref_enforces_exact_match_and_mode(self):
        updated = driver.rewrite_caller_ref(
            CALLER_TEMPLATE.format(ref="v6-stable"),
            "v1.2.3",
            mode="pre-promotion",
        )
        self.assertEqual(updated, CALLER_TEMPLATE.format(ref="v1.2.3"))

        restored = driver.rewrite_caller_ref(
            updated,
            "v6-stable",
            mode="post-promotion",
        )
        self.assertEqual(restored, CALLER_TEMPLATE.format(ref="v6-stable"))

        for bad_ref, mode in (
            ("v6-stable", "pre-promotion"),
            ("v6", "pre-promotion"),
            ("v1.2.3-rc.1", "pre-promotion"),
            ("main", "pre-promotion"),
            ("v1.2.3", "post-promotion"),
            ("v6", "post-promotion"),
        ):
            with (
                self.subTest(bad_ref=bad_ref, mode=mode),
                self.assertRaises(driver.CanaryDriveError),
            ):
                driver.rewrite_caller_ref(
                    CALLER_TEMPLATE.format(ref="v6-stable"),
                    bad_ref,
                    mode=mode,
                )

        # Missing or duplicate reusable workflow lines must fail closed.
        for bad_content in (
            "jobs:\n  review:\n    uses: other/repo/.github/workflows/x.yml@v1.0.0\n",
            CALLER_TEMPLATE.format(ref="v6-stable")
            + CALLER_TEMPLATE.format(ref="v1.2.3"),
        ):
            with self.assertRaises(driver.CanaryDriveError):
                driver.rewrite_caller_ref(bad_content, "v1.2.3", mode="pre-promotion")

    def test_fixture_duration_source_appends_exact_function(self):
        base = '"""doc"""\n\ndef minutes_to_seconds(minutes: int) -> int:\n    return minutes * 60\n'
        rendered = driver.fixture_duration_source(base, 3600)
        self.assertTrue(rendered.startswith(base.rstrip("\n")))
        self.assertIn("def hours_to_seconds(hours: int) -> int:", rendered)
        self.assertIn("return hours * 3600", rendered)

        with self.assertRaises(driver.CanaryDriveError):
            driver.fixture_duration_source(base, 999)
        with self.assertRaises(driver.CanaryDriveError):
            driver.fixture_duration_source(rendered, 60)

    def test_refresh_canary_repo_updates_caller_and_leased_branches(self):
        self._exercise_refresh("success")

    def test_rejected_lease_or_changed_head_never_dismisses_an_approval(self):
        for outcome in ("rejected", "changed"):
            with self.subTest(outcome=outcome):
                self._exercise_refresh(outcome)

    def test_racing_approval_on_old_head_blocks_before_any_dismissal(self):
        for outcome in ("late_old", "late_old_without_prior"):
            with self.subTest(outcome=outcome):
                self._exercise_refresh(outcome)

    def test_only_the_old_head_is_polled_while_the_remote_stays_exact(self):
        for change in (
            "ready",
            "other",
            "branch",
            "closed",
            "draft",
            "fork",
            "number",
            "malformed",
            "uppercase",
            "short",
            "moved",
            "advanced",
            "wrong-ref",
            "git_timeout",
            "api_timeout",
            "final_timeout",
            "late",
            "slow",
            "expired",
            "timeout",
        ):
            with self.subTest(change=change):
                self._exercise_visibility(change)

    def _exercise_visibility(self, change):
        clock = [0.0]
        reads = []
        refs = []
        sleeps = []
        timeouts = []
        branch = "smoke/clean"
        expected = "b" * 40
        ref = f"refs/heads/{branch}"

        def sleep(seconds):
            self.assertGreater(seconds, 0)
            sleeps.append(seconds)
            clock[0] += seconds

        def remote(repo, *args, **kwargs):
            self.assertIn("ls-remote", args)
            self.assertEqual(args[-2:], (driver.CANARY_ORIGIN, ref))
            refs.append(args)
            timeouts.append(kwargs["timeout"])
            if change == "expired":
                clock[0] += 30
            elif change == "slow" and len(refs) == 1:
                clock[0] += 24
            if change == "moved" and len(refs) == 2:
                return f"{CLEAN_OLD}\t{ref}"
            if change == "advanced" and len(refs) == 2:
                return f"{'f' * 40}\t{ref}"
            if change == "git_timeout" or (
                change == "final_timeout" and len(refs) == 2
            ):
                raise subprocess.TimeoutExpired("git", kwargs["timeout"])
            if change == "wrong-ref":
                return f"{expected}\t{ref}-other"
            return f"{expected}\t{ref}"

        def read(path, **kwargs):
            self.assertEqual(path, "pulls/4")
            reads.append(path)
            timeouts.append(kwargs["timeout"])
            if change == "api_timeout":
                raise subprocess.TimeoutExpired("gh", kwargs["timeout"])
            old = change == "timeout" or (
                change in ("ready", "moved") and len(reads) == 1
            )
            head = {
                "ref": branch,
                "sha": CLEAN_OLD if old else expected,
                "repo": {"id": driver.canary.REPOSITORY_ID},
            }
            pr = {
                "number": 4,
                "state": "open",
                "draft": False,
                "head": head,
                "base": {"ref": "main", "repo": {"id": driver.canary.REPOSITORY_ID}},
            }
            if change == "other":
                head["sha"] = "f" * 40
            elif change == "branch":
                head["ref"] = "another"
            elif change == "closed":
                pr["state"] = "closed"
            elif change == "draft":
                pr["draft"] = True
            elif change == "fork":
                head["repo"] = {"id": 0}
            elif change == "number":
                pr["number"] = 5
            elif change == "malformed":
                head["sha"] = "bogus"
            elif change == "uppercase":
                head["sha"] = expected.upper()
            elif change == "short":
                head["sha"] = expected[:12]
            elif change == "slow":
                clock[0] += 5
            elif change == "late":
                clock[0] += 31
            return pr

        with (
            patch.object(driver, "_git_run", side_effect=remote),
            patch.object(driver.canary, "api", side_effect=read),
            patch.object(driver.time, "monotonic", side_effect=lambda: clock[0]),
            patch.object(driver.time, "sleep", side_effect=sleep),
        ):
            args = (ROOT, 4, branch, CLEAN_OLD, expected, {})
            if change == "ready":
                driver._wait_for_pushed_head(*args)
                self.assertEqual(len(reads), 2)
                self.assertEqual(len(sleeps), 1)
            elif change == "slow":
                driver._wait_for_pushed_head(*args)
                self.assertEqual(timeouts, [30, 6, 1])
            elif change == "expired":
                with self.assertRaisesRegex(driver.CanaryDriveError, "timed out"):
                    driver._wait_for_pushed_head(*args)
                self.assertEqual(timeouts, [30])
                self.assertEqual(reads, [])
            elif change == "timeout":
                with self.assertRaisesRegex(driver.CanaryDriveError, "timed out"):
                    driver._wait_for_pushed_head(*args)
                self.assertEqual(clock[0], 30)
                self.assertEqual(len(reads), 30)
            else:
                if change in ("moved", "advanced", "wrong-ref"):
                    reason = "^canary remote branch changed after push$"
                elif change in ("branch", "number"):
                    reason = "PR identity changed"
                elif change == "other":
                    reason = "PR head changed"
                elif change == "late" or change.endswith("_timeout"):
                    reason = "^timed out waiting for the pushed canary PR head$"
                else:
                    reason = "invalid canary PR"
                with self.assertRaisesRegex(driver.CanaryDriveError, reason):
                    driver._wait_for_pushed_head(*args)
                if change in ("wrong-ref", "git_timeout"):
                    self.assertEqual((len(refs), len(reads)), (1, 0))
                elif change in ("moved", "advanced", "final_timeout"):
                    self.assertEqual((len(refs), len(reads)), (2, 1))
                else:
                    self.assertEqual((len(refs), len(reads)), (1, 1))
                self.assertEqual(sleeps, [])

    def test_lag_on_either_fixture_never_repeats_a_push(self):
        for mode in ("pre-promotion", "post-promotion"):
            with self.subTest(mode=mode):
                self._exercise_refresh("lag", mode)

    def test_unconfirmed_heads_hold_without_repeating_writes(self):
        for outcome in ("remote_moved", "stuck", "required_changed"):
            with self.subTest(outcome=outcome):
                self._exercise_refresh(outcome)

    def _exercise_refresh(self, outcome, mode="pre-promotion"):
        repo_meta = {"id": driver.canary.REPOSITORY_ID}
        pr_data = {
            "pulls/4": {
                "number": 4,
                "head": {"ref": "smoke/clean", "sha": CLEAN_OLD, "repo": repo_meta},
                "base": {"ref": "main", "sha": MAIN_SHA, "repo": repo_meta},
                "draft": False,
                "state": "open",
            },
            "pulls/4/files?per_page=2": [
                {
                    "filename": "duration.py",
                    "deletions": 0,
                    "patch": '@@ -1 +1,3 @@\n+def hours_to_seconds(hours: int) -> int:\n+    """Convert whole hours to seconds."""\n+    return hours * 3600',
                }
            ],
            "pulls/4/reviews?per_page=100": [
                approval(501, CLEAN_OLD),
                {
                    "id": 502,
                    "state": "COMMENTED",
                    "user": {"login": driver.canary.APP, "type": "Bot"},
                },
                {
                    "id": 503,
                    "state": "APPROVED",
                    "user": {"login": "human-reviewer", "type": "User"},
                },
            ],
            "pulls/5": {
                "number": 5,
                "head": {"ref": "smoke/required", "sha": REQ_OLD, "repo": repo_meta},
                "base": {"ref": "main", "sha": MAIN_SHA, "repo": repo_meta},
                "draft": False,
                "state": "open",
            },
            "pulls/5/files?per_page=2": [
                {
                    "filename": "duration.py",
                    "deletions": 0,
                    "patch": '@@ -1 +1,3 @@\n+def hours_to_seconds(hours: int) -> int:\n+    """Convert whole hours to seconds."""\n+    return hours * 60',
                }
            ],
            "pulls/5/reviews?per_page=100": [
                {
                    "id": 504,
                    "state": "APPROVED",
                    "user": {"login": driver.canary.APP, "type": "Bot"},
                }
            ],
        }
        if outcome == "late_old_without_prior":
            pr_data["pulls/4/reviews?per_page=100"].clear()
        pushes: list[list[str]] = []
        dismissals: list[list[str]] = []
        events: list[str] = []
        state = {"sha": MAIN_SHA}
        remote = {}
        clock = [0.0]
        seen = set()
        observations = []

        def read(path, **kwargs):
            response = deepcopy(pr_data[path])
            if path in ("pulls/4", "pulls/5"):
                branch = "refs/heads/" + response["head"]["ref"]
                if branch in remote:
                    if (outcome == "changed" and path == "pulls/4") or (
                        outcome == "required_changed" and path == "pulls/5"
                    ):
                        response["head"]["sha"] = "d" * 40
                    elif outcome != "stuck" and (outcome != "lag" or path in seen):
                        response["head"]["sha"] = (
                            "b" * 40 if path == "pulls/4" else "c" * 40
                        )
                    observations.append((path, response["head"]["sha"]))
                    seen.add(path)
            return response

        def sleep(seconds):
            clock[0] += seconds

        def fake_subprocess(args, **kwargs):
            if "clone" in args:
                target = Path(args[-1])
                (target / driver.CALLER_PATH).parent.mkdir(parents=True)
                (target / driver.CALLER_PATH).write_text(
                    CALLER_TEMPLATE.format(
                        ref="v6-stable" if mode == "pre-promotion" else "v1.2.3"
                    ),
                    encoding="utf-8",
                )
                (target / driver.DURATION_PATH).write_text(
                    "def minutes_to_seconds(minutes: int) -> int:\n    return minutes * 60\n",
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(args, 0, "", "")
            if "rev-parse" in args:
                return subprocess.CompletedProcess(args, 0, state["sha"] + "\n", "")
            if "commit" in args:
                state["sha"] = {
                    MAIN_SHA: "a" * 40,
                    "a" * 40: "b" * 40,
                    "b" * 40: "c" * 40,
                }[state["sha"]]
                return subprocess.CompletedProcess(args, 0, "", "")
            if "ls-remote" in args:
                ref = args[-1]
                value = CLEAN_OLD if outcome == "remote_moved" else remote[ref]
                return subprocess.CompletedProcess(args, 0, f"{value}\t{ref}\n", "")
            if "PUT" in args:
                self.assertEqual(observations[-1], ("pulls/4", "b" * 40))
                self.assertEqual(kwargs["env"]["GH_TOKEN"], "canary-tok")
                dismissals.append(args)
                events.append(f"dismiss:{args[args.index('PUT') + 1]}")
                pr_data["pulls/4/reviews?per_page=100"][0]["state"] = "DISMISSED"
                return subprocess.CompletedProcess(
                    args,
                    0,
                    _http_raw(200, {"id": 501, "state": "DISMISSED"}),
                    "",
                )
            if "push" in args:
                self.assertEqual(kwargs["env"]["GH_TOKEN"], "canary-tok")
                remote[args[-1].removeprefix("HEAD:")] = state["sha"]
                pushes.append(args)
                events.append(f"push:{args[-1]}")
                if args[-1] == "HEAD:refs/heads/smoke/clean":
                    if outcome == "rejected":
                        raise subprocess.CalledProcessError(1, args)
                    # An approval can race the leased push on either commit.
                    reviews = pr_data["pulls/4/reviews?per_page=100"]
                    reviews.append(
                        approval(
                            505,
                            CLEAN_OLD
                            if outcome.startswith("late_old")
                            else state["sha"],
                        )
                    )
                return subprocess.CompletedProcess(args, 0, "", "")
            return subprocess.CompletedProcess(args, 0, "", "")

        with (
            patch.object(driver.canary, "api", side_effect=read),
            patch.object(driver.time, "monotonic", side_effect=lambda: clock[0]),
            patch.object(driver.time, "sleep", side_effect=sleep),
            patch.object(subprocess, "run", side_effect=fake_subprocess),
        ):
            kwargs = dict(
                token="canary-tok",
                target_ref="v1.2.3",
                source_sha=SOURCE,
                mode="pre-promotion",
                clean_pr=4,
                required_pr=5,
            )

            if outcome not in ("success", "lag"):
                expected = (
                    subprocess.CalledProcessError
                    if outcome == "rejected"
                    else driver.CanaryDriveError
                )
                with self.assertRaises(expected) as raised:
                    driver.refresh_canary_repo(**kwargs)
                if outcome in ("changed", "required_changed"):
                    changed = "pulls/5" if outcome == "required_changed" else "pulls/4"
                    self.assertEqual(observations[-1], (changed, "d" * 40))
                    self.assertEqual(
                        str(raised.exception), "canary PR head changed after push"
                    )
                    self.assertEqual(clock[0], 0)
                if outcome == "stuck":
                    self.assertIn("timed out", str(raised.exception))
                    self.assertEqual(clock[0], 30)
                if outcome.startswith("late_old"):
                    self.assertEqual(
                        str(raised.exception),
                        "unexpected prior canary approval after push",
                    )
                self.assertEqual(len(pushes), 3 if outcome == "required_changed" else 2)
                self.assertEqual(len(dismissals), int(outcome == "required_changed"))
                return
            if outcome == "lag":
                env = dict(
                    STABLE_CANARY_TOKEN="canary-tok",
                    RELEASE_TAG="v1.2.3",
                    RELEASE_SOURCE=SOURCE,
                    CLEAN_PR="4",
                    REQUIRED_PR="5",
                    STABLE_OBJECT=OBJECT,
                    CONFIRMED="2026-12-23T10:00:00Z",
                )
                with (
                    patch.dict(os.environ, env, clear=True),
                    patch.object(sys, "argv", ["drive_v6_stable_canary.py", mode]),
                    patch.object(driver, "verify_canary_only_token"),
                    patch.object(
                        driver, "signed_identity", return_value=(OBJECT, SOURCE)
                    ),
                    patch.object(
                        driver, "wait_for_pre_promotion_runs", return_value=(1, 2)
                    ) as wait,
                    redirect_stdout(io.StringIO()) as output,
                ):
                    self.assertEqual(driver.main(), 0)
                result = json.loads(output.getvalue())
                self.assertEqual(result["operation"], mode)
                if mode == "pre-promotion":
                    self.assertEqual(wait.call_args.args[0], ("b" * 40, "c" * 40))
                else:
                    wait.assert_not_called()
            else:
                result = driver.refresh_canary_repo(**kwargs)

        self.assertEqual(seen, {"pulls/4", "pulls/5"})
        if outcome == "lag":
            self.assertEqual(
                observations,
                [
                    ("pulls/4", CLEAN_OLD),
                    ("pulls/4", "b" * 40),
                    ("pulls/5", REQ_OLD),
                    ("pulls/5", "c" * 40),
                ],
            )
        self.assertEqual(clock[0], 2 if outcome == "lag" else 0)
        self.assertEqual(result["main_sha"], "a" * 40)
        self.assertEqual(result["clean_head"], "b" * 40)
        self.assertEqual(result["required_head"], "c" * 40)
        self.assertEqual(len(pushes), 3)
        self.assertEqual(len(dismissals), 1)
        self.assertIn(
            f"repos/{driver.canary.REPOSITORY}/pulls/4/reviews/501/dismissals",
            dismissals[0],
        )
        self.assertEqual(
            events,
            [
                "push:HEAD:refs/heads/main",
                "push:HEAD:refs/heads/smoke/clean",
                f"dismiss:repos/{driver.canary.REPOSITORY}/pulls/4/reviews/501/dismissals",
                "push:HEAD:refs/heads/smoke/required",
            ],
        )
        self.assertIn(f"--force-with-lease=refs/heads/main:{MAIN_SHA}", pushes[0])
        self.assertIn(
            f"--force-with-lease=refs/heads/smoke/clean:{CLEAN_OLD}", pushes[1]
        )
        self.assertIn(
            f"--force-with-lease=refs/heads/smoke/required:{REQ_OLD}", pushes[2]
        )

    def _retire(self, old, rows, *, final=None, timeout=None):
        new = "b" * 40
        reply = _http_raw(200, {"id": old["id"], "state": "DISMISSED"})
        with (
            patch.object(
                driver.canary, "list_pr_reviews", side_effect=[[old], rows, final or []]
            ),
            patch.object(
                subprocess,
                "run",
                side_effect=timeout,
                return_value=subprocess.CompletedProcess([], 0, reply, ""),
            ) as write,
        ):
            self.write = write
            prior = driver._app_approvals(4)
            return driver._dismiss_prior_app_approvals(
                4, "test", prior=prior, new_head=new, reason="refresh"
            )

    def test_retargeted_prior_survives_multiple_refreshes_and_preserves_fresh(self):
        new = "b" * 40
        fresh = approval(302, new)
        for rest in (CLEAN_OLD, "a" * 40):
            with self.subTest(rest=rest):
                old = {**approval(301, CLEAN_OLD), "commit_id": rest}
                moved = {**old, "commit_id": new}
                self.assertEqual(
                    self._retire(
                        old,
                        [fresh, moved],
                        final=[fresh, {**moved, "state": "DISMISSED"}],
                    ),
                    [301],
                )
                self.write.assert_called_once()
                self.assertIn(
                    "reviews/301/dismissals", " ".join(self.write.call_args.args[0])
                )

    def test_reversed_rest_retarget_never_retires_a_new_head_approval(self):
        fresh = approval(301, "b" * 40)
        reversed_head = {**fresh, "commit_id": CLEAN_OLD}
        for prior in (fresh, reversed_head):
            with self.subTest(prior_rest=prior["commit_id"]):
                with self.assertRaisesRegex(
                    driver.CanaryDriveError, "identity changed"
                ):
                    self._retire(prior, [reversed_head])
                self.write.assert_not_called()

    def test_invalid_submission_time_is_rejected_before_any_write(self):
        old = approval(301, CLEAN_OLD)
        missing = {k: v for k, v in old.items() if k != "submitted_at"}
        for row in (
            missing,
            {**old, "submitted_at": "not a time"},
            {**old, "submitted_at": "2026-02-30T17:32:32Z"},
        ):
            with self.subTest(submitted=row.get("submitted_at")):
                with self.assertRaisesRegex(
                    driver.CanaryDriveError, "invalid canary approval evidence"
                ):
                    self._retire(old, [row])
                self.write.assert_not_called()

    def test_known_dismissal_requires_the_original_approval_evidence(self):
        old = approval(301, CLEAN_OLD)
        closed = {**old, "state": "DISMISSED", "commit_id": "b" * 40}
        self.assertEqual(self._retire(old, [closed]), [])
        self.write.assert_not_called()
        for change in (
            {"body": old["body"] + " edited"},
            {"body": approval(301, "f" * 40)["body"]},
            {"submitted_at": "2026-12-23T17:32:33Z"},
            {"submitted_at": "2026-02-30T17:32:32Z"},
            {"user": {**old["user"], "id": 1}},
            {"commit_id": "a" * 40},
        ):
            bad = {**closed, **change}
            with self.subTest(field=list(change), phase="before"):
                with self.assertRaises(driver.CanaryDriveError):
                    self._retire(old, [bad])
                self.write.assert_not_called()
            with self.subTest(field=list(change), phase="after"):
                with self.assertRaises(driver.CanaryDriveError):
                    self._retire(old, [old], final=[bad])
                self.write.assert_called_once()
        with self.assertRaisesRegex(driver.CanaryDriveError, "missing.*dismissal"):
            self._retire(old, [old], final=[])
        self.write.assert_called_once()

    def test_observed_dismissal_cannot_disappear_or_become_a_write_target(self):
        first = approval(301, CLEAN_OLD)
        second = approval(302, CLEAN_OLD)
        external = {**first, "state": "DISMISSED"}
        retired = {**second, "state": "DISMISSED"}
        reply = _http_raw(200, {"id": 302, "state": "DISMISSED"})
        for final in ([retired, external], [retired], [retired, first]):
            with (
                self.subTest(final_ids=[(r["id"], r["state"]) for r in final]),
                patch.object(
                    driver.canary,
                    "list_pr_reviews",
                    side_effect=[
                        [first, second],
                        [external, second],
                        final,
                    ],
                ),
                patch.object(
                    subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, reply, ""),
                ) as write,
            ):
                prior = driver._app_approvals(4)

                def retire():
                    return driver._dismiss_prior_app_approvals(
                        4, "test", prior=prior, new_head="b" * 40, reason="refresh"
                    )

                if external in final:
                    self.assertEqual(retire(), [302])
                else:
                    with self.assertRaisesRegex(
                        driver.CanaryDriveError, "after dismissal"
                    ):
                        retire()
                write.assert_called_once()
                self.assertIn(
                    "reviews/302/dismissals", " ".join(write.call_args.args[0])
                )

    def test_previous_refresh_rest_head_is_distinct_from_the_next_push(self):
        # The previous refresh carried the original approval to the leased
        # branch tip. The next commit is generated locally after that tip.
        carried = {**approval(301, CLEAN_OLD), "commit_id": "a" * 40}
        self.assertEqual(
            self._retire(carried, [carried], final=[{**carried, "state": "DISMISSED"}]),
            [301],
        )
        self.write.assert_called_once()
        # An inventory already naming our unpushed commit contradicts the lease.
        unexpected = {**carried, "commit_id": "b" * 40}
        with self.assertRaisesRegex(driver.CanaryDriveError, "identity changed"):
            self._retire(unexpected, [unexpected])
        self.write.assert_not_called()

    def test_approval_provenance_must_survive_the_push(self):
        old = approval(301, CLEAN_OLD)
        new = "b" * 40
        for update in (
            {"body": old["body"] + " changed"},
            {"body": approval(301, "f" * 40)["body"]},
            {"submitted_at": "2026-12-23T17:32:33Z"},
            {"submitted_at": None},
            {"user": {**old["user"], "id": 1}},
            {"user": {**old["user"], "login": "other"}},
            {"user": {**old["user"], "type": "User"}},
            {"commit_id": "a" * 40},
            {"commit_id": new, "body": approval(301, new)["body"]},
            {"id": 302, "commit_id": new},
        ):
            with self.subTest(keys=list(update)):
                with self.assertRaises(ValueError):
                    self._retire(old, [{**old, **update}])
                self.write.assert_not_called()
        for extra in (
            approval(303, "d" * 40),
            {**approval(303, CLEAN_OLD), "commit_id": new},
        ):
            with self.subTest(rest=extra["commit_id"]):
                with self.assertRaises(ValueError):
                    self._retire(old, [old, extra])
                self.write.assert_not_called()

    def test_timeout_does_not_retry_dismissal_or_guess_at_an_inventory(self):
        old = approval(301, CLEAN_OLD)
        timeout = subprocess.TimeoutExpired("gh", 30)
        with self.assertRaises(subprocess.TimeoutExpired):
            self._retire(old, timeout)
        self.write.assert_not_called()
        with self.assertRaises(subprocess.TimeoutExpired):
            self._retire(old, [old], timeout=timeout)
        self.write.assert_called_once()
        with self.assertRaises(subprocess.TimeoutExpired):
            self._retire(old, [old], final=timeout)
        self.write.assert_called_once()

    def test_revalidate_all_remaining_ids_before_another_dismissal(self):
        first = approval(301, CLEAN_OLD)
        second = approval(302, CLEAN_OLD)
        reply = _http_raw(200, {"id": 301, "state": "DISMISSED"})
        with (
            patch.object(
                driver.canary,
                "list_pr_reviews",
                side_effect=[
                    [first, second],
                    [first, second],
                    [
                        {**first, "state": "DISMISSED"},
                        {**second, "submitted_at": "2026-12-23T17:32:33Z"},
                    ],
                ],
            ),
            patch.object(
                subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, reply, ""),
            ) as write,
        ):
            prior = driver._app_approvals(4)
            with self.assertRaisesRegex(driver.CanaryDriveError, "identity changed"):
                driver._dismiss_prior_app_approvals(
                    4, "test", prior=prior, new_head="b" * 40, reason="refresh"
                )
        write.assert_called_once()

    def test_duplicate_or_already_current_id_cannot_be_retired(self):
        old = approval(301, CLEAN_OLD)
        new = "b" * 40
        for prior, rows in (
            (old, [old, {**old, "state": "DISMISSED"}]),
            (approval(301, new), [approval(301, new)]),
            ({**approval(301, new), "commit_id": CLEAN_OLD}, [approval(301, new)]),
        ):
            with self.subTest(prior_head=prior["commit_id"]):
                with self.assertRaises(driver.CanaryDriveError):
                    self._retire(prior, rows)
                self.write.assert_not_called()

    def test_dismiss_prior_app_approvals_paginates_and_filters_strictly(self):
        page_1 = [
            {
                "id": i,
                "state": "COMMENTED",
                "user": {"login": driver.canary.APP, "type": "Bot"},
            }
            for i in range(1, 100)
        ]
        page_1.append(approval(201, CLEAN_OLD))
        page_2 = [
            {
                "id": 202,
                "state": "DISMISSED",
                "user": {"login": driver.canary.APP, "type": "Bot"},
            },
            {
                "id": 203,
                "state": "CHANGES_REQUESTED",
                "user": {"login": driver.canary.APP, "type": "Bot"},
            },
            {
                "id": 204,
                "state": "APPROVED",
                "user": {"login": "human", "type": "User"},
            },
            {
                "id": 205,
                "state": "APPROVED",
                "user": None,
            },
            approval(206, CLEAN_OLD),
        ]
        pages = {
            "pulls/4/reviews?per_page=100": page_1,
            "pulls/4/reviews?per_page=100&page=2": page_2,
        }
        dismissed_ids: list[int] = []

        def fake_put(args, **kwargs):
            endpoint = args[args.index("PUT") + 1]
            rid = int(endpoint.split("/")[-2])
            dismissed_ids.append(rid)
            self.assertEqual(kwargs["env"]["GH_TOKEN"], "canary-tok")
            for row in page_1 + page_2:
                if row["id"] == rid:
                    row["state"] = "DISMISSED"
            return subprocess.CompletedProcess(
                args, 0, _http_raw(200, {"id": rid, "state": "DISMISSED"}), ""
            )

        with (
            patch.object(
                driver.canary, "api", side_effect=pages.__getitem__
            ) as mock_api,
            patch.object(subprocess, "run", side_effect=fake_put),
        ):
            result = driver._dismiss_prior_app_approvals(
                4,
                "canary-tok",
                reason="fresh approval required",
                prior={201: prior_approval(), 206: prior_approval()},
                new_head="b" * 40,
            )
        self.assertEqual(result, [201, 206])
        self.assertEqual(dismissed_ids, [201, 206])
        self.assertEqual(
            mock_api.call_args_list,
            [
                call("pulls/4/reviews?per_page=100"),
                call("pulls/4/reviews?per_page=100&page=2"),
            ]
            * 3,
        )

    def test_dismissal_rechecks_stale_and_rebound_approvals_without_retry(self):
        old = approval(301, CLEAN_OLD)
        fresh = approval(302, "b" * 40)
        reply = _http_raw(200, {"id": old["id"], "state": "DISMISSED"})
        for last in (old, {**old, "id": 303}, {**fresh, "id": old["id"]}):
            with (
                self.subTest(last=last),
                patch.object(
                    driver.canary, "list_pr_reviews", side_effect=[[old], [fresh, last]]
                ) as reads,
                patch.object(
                    subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, reply, ""),
                ) as write,
            ):
                with self.assertRaisesRegex(driver.CanaryDriveError, "after dismissal"):
                    driver._dismiss_prior_app_approvals(
                        4,
                        "canary-tok",
                        prior={old["id"]: prior_approval()},
                        new_head=fresh["commit_id"],
                        reason="refresh",
                    )
                self.assertEqual(reads.call_args_list, [call(4), call(4)])
                write.assert_called_once()

    def test_approval_snapshot_rejects_rebound_ids_and_preserves_fresh_reviews(self):
        def row(commit):
            return {**approval(301, commit or CLEAN_OLD), "commit_id": commit}

        new = "b" * 40
        for rows, error in (
            ([row("a" * 40)], "canary approval identity changed"),
            ([row(new)], "canary approval identity changed"),
            ([row(None)], "invalid canary approval commit"),
            ([row(CLEAN_OLD)] * 2, "invalid canary review ID"),
            ([], None),
            ([{**row(new), "id": 302}], None),
        ):
            with (
                self.subTest(rows=rows),
                patch.object(driver.canary, "list_pr_reviews", return_value=rows),
                patch.object(subprocess, "run") as write,
            ):

                def dismiss():
                    return driver._dismiss_prior_app_approvals(
                        4,
                        "canary-tok",
                        prior={301: prior_approval()},
                        new_head=new,
                        reason="refresh",
                    )

                if error:
                    with self.assertRaisesRegex(driver.CanaryDriveError, error):
                        dismiss()
                else:
                    self.assertEqual(dismiss(), [])
                write.assert_not_called()

    def test_dismiss_prior_app_approvals_fails_closed_without_leaking_token(self):
        valid_review = [approval(301, CLEAN_OLD)]
        # A malformed later approval invalidates the entire inventory.
        for user in (
            {"login": driver.canary.APP},
            {"login": driver.canary.APP, "type": "User"},
        ):
            with (
                self.subTest(user=user),
                patch.object(
                    driver.canary,
                    "list_pr_reviews",
                    return_value=[
                        *valid_review,
                        {"id": 302, "state": "APPROVED", "user": user},
                    ],
                ),
                patch.object(subprocess, "run") as write,
                self.assertRaisesRegex(
                    driver.CanaryDriveError, "unexpected canary App identity"
                ),
            ):
                driver._dismiss_prior_app_approvals(
                    4,
                    "secret-tok",
                    prior={301: prior_approval(), 302: prior_approval()},
                    new_head="b" * 40,
                    reason="refresh",
                )
            write.assert_not_called()

        # Invalid review ID
        for bad_id in (0, -1, "301", True, None):
            with (
                self.subTest(bad_id=bad_id),
                patch.object(
                    driver.canary,
                    "api",
                    return_value=[{**valid_review[0], "id": bad_id}],
                ),
                self.assertRaisesRegex(
                    driver.CanaryDriveError, "invalid canary review ID"
                ),
            ):
                driver._dismiss_prior_app_approvals(
                    4,
                    "secret-tok",
                    prior={301: prior_approval()},
                    new_head="b" * 40,
                    reason="refresh",
                )

        # HTTP / body / size / transport failures
        bad_results = [
            subprocess.CompletedProcess([], 1, "", "secret-tok failure"),
            subprocess.CompletedProcess(
                [], 1, _http_raw(200, {"id": 301, "state": "DISMISSED"}), ""
            ),
            subprocess.CompletedProcess(
                [], 0, _http_raw(403, {"message": "Forbidden"}), ""
            ),
            subprocess.CompletedProcess(
                [], 0, _http_raw(404, {"message": "Not Found"}), ""
            ),
            subprocess.CompletedProcess(
                [], 0, _http_raw(200, {"id": 301, "state": "APPROVED"}), ""
            ),
            subprocess.CompletedProcess(
                [], 0, _http_raw(200, {"id": 999, "state": "DISMISSED"}), ""
            ),
            subprocess.CompletedProcess([], 0, "x" * (128 * 1024 + 1), ""),
        ]
        for proc in bad_results:
            with (
                self.subTest(rc=proc.returncode, stdout_len=len(proc.stdout)),
                patch.object(driver.canary, "api", return_value=valid_review),
                patch.object(subprocess, "run", return_value=proc),
                self.assertRaises(driver.CanaryDriveError) as ctx,
            ):
                driver._dismiss_prior_app_approvals(
                    4,
                    "secret-tok",
                    prior={301: prior_approval()},
                    new_head="b" * 40,
                    reason="refresh",
                )
            self.assertNotIn("secret-tok", str(ctx.exception))

        # Non-dict review returned directly by list_pr_reviews fails closed.
        with (
            patch.object(driver.canary, "list_pr_reviews", return_value=["bad-entry"]),
            self.assertRaisesRegex(
                driver.CanaryDriveError, "unexpected canary review payload"
            ),
        ):
            driver._dismiss_prior_app_approvals(
                4,
                "secret-tok",
                prior={301: prior_approval()},
                new_head="b" * 40,
                reason="refresh",
            )

        # Empty, whitespace-only, or oversized reason fails closed before any API call.
        for bad_reason in ("", "   \n\t", "a" * 1025):
            with (
                self.subTest(bad_reason_len=len(bad_reason)),
                patch.object(driver.canary, "list_pr_reviews") as mock_list,
                self.assertRaisesRegex(
                    driver.CanaryDriveError, "invalid canary review dismissal reason"
                ),
            ):
                driver._dismiss_prior_app_approvals(
                    4,
                    "secret-tok",
                    prior={301: prior_approval()},
                    new_head="b" * 40,
                    reason=bad_reason,
                )
            mock_list.assert_not_called()

        # Control characters and newlines are stripped from dismissal reason.
        with (
            patch.object(
                driver.canary,
                "list_pr_reviews",
                side_effect=[valid_review, [{**valid_review[0], "state": "DISMISSED"}]],
            ),
            patch.object(
                subprocess,
                "run",
                return_value=subprocess.CompletedProcess(
                    [], 0, _http_raw(200, {"id": 301, "state": "DISMISSED"}), ""
                ),
            ) as mock_run,
        ):
            driver._dismiss_prior_app_approvals(
                4,
                "secret-tok",
                prior={301: prior_approval()},
                new_head="b" * 40,
                reason="line1\nline2\x00",
            )
        self.assertIn("message=line1line2", mock_run.call_args.args[0])

        # Non-int or non-positive PR numbers fail closed at entry before subprocess calls.
        for bad_pr in (True, 0, -1):
            with (
                self.subTest(bad_pr=bad_pr),
                patch.object(subprocess, "run") as mock_run,
                self.assertRaisesRegex(
                    driver.CanaryDriveError, "positive canary PR number required"
                ),
            ):
                driver.refresh_canary_repo(
                    token="secret-tok",
                    target_ref="v1.2.3",
                    source_sha=SOURCE,
                    mode="pre-promotion",
                    clean_pr=bad_pr,
                    required_pr=5,
                )
            mock_run.assert_not_called()

    def test_refresh_canary_repo_detects_concurrent_branch_modification(self):
        repo_meta = {"id": driver.canary.REPOSITORY_ID}
        calls = {"pulls/4": 0}

        def api(path):
            if path == "pulls/4/reviews?per_page=100":
                return []
            if path == "pulls/4":
                calls["pulls/4"] += 1
                sha_val = CLEAN_OLD if calls["pulls/4"] == 1 else "f" * 40
                return {
                    "head": {"ref": "smoke/clean", "sha": sha_val, "repo": repo_meta},
                    "base": {"ref": "main", "sha": MAIN_SHA, "repo": repo_meta},
                    "draft": False,
                    "state": "open",
                }
            if path == "pulls/4/files?per_page=2":
                return [
                    {
                        "filename": "duration.py",
                        "deletions": 0,
                        "patch": '@@ -1 +1,3 @@\n+def hours_to_seconds(hours: int) -> int:\n+    """Convert whole hours to seconds."""\n+    return hours * 3600',
                    }
                ]
            if path == "pulls/5":
                return {
                    "head": {
                        "ref": "smoke/required",
                        "sha": REQ_OLD,
                        "repo": repo_meta,
                    },
                    "base": {"ref": "main", "sha": MAIN_SHA, "repo": repo_meta},
                    "draft": False,
                    "state": "open",
                }
            return [
                {
                    "filename": "duration.py",
                    "deletions": 0,
                    "patch": '@@ -1 +1,3 @@\n+def hours_to_seconds(hours: int) -> int:\n+    """Convert whole hours to seconds."""\n+    return hours * 60',
                }
            ]

        def fake_subprocess(args, **kwargs):
            if "clone" in args:
                target = Path(args[-1])
                (target / driver.CALLER_PATH).parent.mkdir(parents=True)
                (target / driver.CALLER_PATH).write_text(
                    CALLER_TEMPLATE.format(ref="v6-stable"), encoding="utf-8"
                )
                (target / driver.DURATION_PATH).write_text(
                    "def minutes_to_seconds(minutes: int) -> int:\n    return minutes * 60\n",
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(args, 0, "", "")
            if "rev-parse" in args:
                return subprocess.CompletedProcess(args, 0, MAIN_SHA + "\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")

        with (
            patch.object(driver.canary, "api", side_effect=api),
            patch.object(subprocess, "run", side_effect=fake_subprocess),
            self.assertRaisesRegex(
                driver.CanaryDriveError, "canary PR branch was concurrently modified"
            ),
        ):
            driver.refresh_canary_repo(
                token="canary-tok",
                target_ref="v1.2.3",
                source_sha=SOURCE,
                mode="pre-promotion",
                clean_pr=4,
                required_pr=5,
            )

    def test_wait_for_pre_promotion_runs_filters_by_time_and_completion(self):
        pushed_at = "2026-12-23T10:00:00+00:00"
        clean_head = "b" * 40
        req_head = "c" * 40
        responses = {
            f"actions/workflows/review-sensei-review.yml/runs?event=pull_request&head_sha={clean_head}&created=>=2026-12-23&per_page=100": {
                "total_count": 2,
                "workflow_runs": [
                    {
                        "id": 100,
                        "head_sha": clean_head,
                        "event": "pull_request",
                        "path": driver.CALLER_PATH,
                        "created_at": "2026-12-23T09:00:00Z",
                        "status": "completed",
                    },
                    {
                        "id": 201,
                        "head_sha": clean_head,
                        "event": "pull_request",
                        "path": driver.CALLER_PATH,
                        "created_at": "2026-12-23T10:00:05Z",
                        "status": "completed",
                    },
                ],
            },
            f"actions/workflows/review-sensei-review.yml/runs?event=pull_request&head_sha={req_head}&created=>=2026-12-23&per_page=100": {
                "total_count": 1,
                "workflow_runs": [
                    {
                        "id": 202,
                        "head_sha": req_head,
                        "event": "pull_request",
                        "path": driver.CALLER_PATH,
                        "created_at": "2026-12-23T10:00:06Z",
                        "status": "completed",
                    }
                ],
            },
        }
        with patch.object(driver.canary, "api", side_effect=lambda p: responses[p]):
            self.assertEqual(
                driver.wait_for_pre_promotion_runs(
                    (clean_head, req_head), pushed_at, polls=1, interval=0
                ),
                (201, 202),
            )

        with (
            patch.object(
                driver.canary,
                "api",
                return_value={"total_count": 0, "workflow_runs": []},
            ),
            self.assertRaises(driver.CanaryDriveError),
        ):
            driver.wait_for_pre_promotion_runs(
                (clean_head, req_head), pushed_at, polls=1, interval=0
            )

    def test_main_post_promotion_verifies_signed_readback_and_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out"
            env = {
                "GH_TOKEN": "read-only",
                "STABLE_CANARY_TOKEN": "super-secret-canary-token",
                "RELEASE_SOURCE": SOURCE,
                "CLEAN_PR": "4",
                "REQUIRED_PR": "5",
                "STABLE_OBJECT": OBJECT,
                "CONFIRMED": datetime.now(timezone.utc).isoformat(),
                "GITHUB_OUTPUT": str(output),
            }
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(driver, "verify_canary_only_token") as verify,
                patch.object(driver, "signed_identity", return_value=(OBJECT, SOURCE)),
                patch.object(
                    driver,
                    "refresh_canary_repo",
                    return_value={
                        "main_sha": MAIN_SHA,
                        "clean_head": "b" * 40,
                        "required_head": "c" * 40,
                        "pushed_at": env["CONFIRMED"],
                    },
                ) as refresh,
                patch.object(
                    sys, "argv", ["drive_v6_stable_canary.py", "post-promotion"]
                ),
            ):
                self.assertEqual(driver.main(), 0)
            verify.assert_called_once_with("super-secret-canary-token", auth_mode="pat")
            refresh.assert_called_once()
            written = output.read_text(encoding="utf-8")
            self.assertIn(f"main_sha={MAIN_SHA}", written)
            self.assertNotIn("super-secret-canary-token", written)

            stderr = io.StringIO()
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(
                    driver,
                    "verify_canary_only_token",
                    side_effect=ValueError("super-secret-canary-token"),
                ),
                patch.object(
                    sys, "argv", ["drive_v6_stable_canary.py", "post-promotion"]
                ),
                redirect_stderr(stderr),
            ):
                self.assertEqual(driver.main(), 1)
            self.assertNotIn("super-secret-canary-token", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
