"""Offline fresh V6 source inventory, before provider requests or native writes."""

from __future__ import annotations

import hashlib
import io
import json
import re
import unittest
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest.mock import patch as mock_patch

from review_sensei_github.v6_credential_matrix import WORKFLOW_READ_ONLY_SCOPES
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6FreshAnalysisError,
    execute_v6_batch,
    prepare_v6_fresh_analysis_context,
    verify_expected_hunks_reviewed,
)

from review_sensei.diff import analyze_diff, analyze_materialized_file_diff
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewRequest
from review_sensei.service import ReviewService, Stage
from tests.github.test_v6_one_writer_runner import HEAD_A, OWNER, PR_NUMBER, REPO
from tests.github.test_v6_restartable_batching_and_delivery import (
    BASE_SHA,
    _DictGitTransport,
)
from tests.support.provider_common_flow_contract import assert_transport_admission

PATH = "atlas.txt"
HEADER = f"diff --git a/{PATH} b/{PATH}\n--- a/{PATH}\n+++ b/{PATH}\n"
EOF = "\\ No newline at end of file\n"


def plan(
    base: str, head: str, patch: str, *, batch_prompt_bytes: int | None = None
) -> V6FreshAnalysisContext:
    trees = {}
    blobs = {}
    for revision, source in ((BASE_SHA, base), (HEAD_A, head)):
        raw = source.encode()
        sha = hashlib.sha1(
            f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False
        ).hexdigest()
        blobs[sha] = raw
        trees[revision, True] = {
            "truncated": False,
            "tree": [{"path": PATH, "type": "blob", "mode": "100644", "sha": sha}],
        }

    def compare(
        _path: str, headers: Mapping[str, str]
    ) -> tuple[int, dict[str, str], Any]:
        if "v3.diff" in headers.get("Accept", ""):
            return 200, {}, HEADER + patch if patch else ""
        return (
            200,
            {},
            {
                "merge_base_commit": {"sha": BASE_SHA},
                "files": [
                    {"filename": PATH, "status": "modified", "patch": patch},
                ],
            },
        )

    transport = _DictGitTransport(
        commits={}, trees=trees, blobs=blobs, compare_handler=compare
    )
    with TemporaryDirectory() as policy:
        (Path(policy) / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\n",
            encoding="utf-8",
        )
        context = prepare_v6_fresh_analysis_context(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            workflow_token_transport=transport,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            policy_root=Path(policy),
            batch_prompt_bytes=batch_prompt_bytes,
        )
    assert all(method == "GET" for method, _ in transport.calls)
    return context


def _record_posts(bodies: list[bytes]):
    def respond(req, **_):
        assert_transport_admission(req)
        bodies.append(req.data)
        return io.BytesIO(
            json.dumps(
                {
                    "model": json.loads(req.data)["model"],
                    "response": '{"summary":"Reviewed","comments":[]}',
                    "done": True,
                    "done_reason": "stop",
                    "eval_count": 1,
                }
            ).encode()
        )

    return respond


class BlobEvidenceTests(unittest.TestCase):
    def test_multi_hunk_rejects_wrong_head_coordinate_and_rebuilds_from_blobs(
        self,
    ) -> None:
        gap = "".join(f"unchanged {n}\n" for n in range(16))
        base, head = f"first\n{gap}last\n", f"first!\n{gap}last!\n"
        patch = "@@ -1 +1 @@\n-first\n+first!\n@@ -18 +18 @@\n-last\n+last!\n"
        for described_head, expected in (
            (18, "compare_reconciled"),
            (19, "blob_unified_diff"),
        ):
            with self.subTest(head_line=described_head):
                ctx = plan(base, head, patch.replace("+18 @@", f"+{described_head} @@"))
                self.assertEqual(ctx.inventory[0]["reason"], expected)
                (batch,) = ctx.planned_batches
                self.assertEqual(
                    analyze_diff(batch.diff_text).changed_lines[PATH], {1, 18}
                )
                self.assertEqual(len(ctx.all_expected_hunk_ids), 2)
                verify_expected_hunks_reviewed(ctx, ctx.all_expected_hunk_ids)
                with self.assertRaises(ReviewInputError) as missing:
                    verify_expected_hunks_reviewed(ctx, ctx.all_expected_hunk_ids[:1])
                self.assertEqual(
                    missing.exception.diagnostic, "v6_batch_incomplete_coverage"
                )

    def test_preserves_physical_git_lines_and_eof_in_compare_and_blob_fallback(
        self,
    ) -> None:
        # A Unicode separator is part of a physical source line. CR changes
        # and a final LF are edits too, even when the other text is identical.
        cases = (
            (
                "one\u2028two\n",
                "one\u2028tŵo",
                "@@ -1 +1 @@\n-one\u2028two\n+one\u2028tŵo\n" + EOF,
            ),
            (
                "one\r\ntwo\r\n",
                "one\ntwo\r\n",
                "@@ -1,2 +1,2 @@\n-one\r\n+one\n two\r\n",
            ),
            ("one", "one\n", "@@ -1 +1 @@\n-one\n" + EOF + "+one\n"),
            ("\n", "\r", "@@ -1 +1 @@\n-\n+\r\n" + EOF),
        )
        for base, head, correct in cases:
            for remote, reason in (
                (correct, "compare_reconciled"),
                ("", "blob_unified_diff"),
            ):
                with self.subTest(base=base, remote=bool(remote)):
                    ctx = plan(base, head, remote)
                    self.assertEqual(ctx.inventory[0]["reason"], reason)
                    self.assertFalse(ctx.has_unsupported)
                    self.assertEqual(ctx.planned_batches[0].diff_text, HEADER + correct)

    def test_malformed_eof_framing_is_not_sufficient_evidence(self) -> None:
        correct = "@@ -1 +1 @@\n-old\n+new\n" + EOF
        for wrong in (
            correct.removesuffix(EOF),
            correct + EOF,
            correct.replace("-old\n", "-old\n" + EOF),
        ):
            with self.subTest(patch=wrong):
                ctx = plan("old\n", "new", wrong)
                self.assertEqual(ctx.inventory[0]["reason"], "blob_unified_diff")
                self.assertEqual(ctx.planned_batches[0].diff_text, HEADER + correct)

    def test_empty_ranges_use_git_boundary_coordinates(self) -> None:
        for old, new, patch in (
            ("x\ny\n", "x\nmiddle\ny\n", "@@ -1,0 +2 @@\n+middle\n"),
            ("new\nx\n", "x\n", "@@ -1 +0,0 @@\n-new\n"),
            ("x\n", "x\nnew\n", "@@ -1,0 +2 @@\n+new\n"),
        ):
            with self.subTest(patch=patch):
                ctx = plan(old, new, patch)
                self.assertEqual(ctx.inventory[0]["reason"], "compare_reconciled")
                self.assertEqual(ctx.planned_batches[0].diff_text, HEADER + patch)

    def test_materialized_file_mode_remains_strict_and_single_file(self) -> None:
        patch = "@@ -1 +1 @@\n-old\n+new\n"
        for incorrect in (
            HEADER + "@@ -1 +1,2 @@\n-old\n+new\n",
            HEADER + "@@ -1 +99999999999999999 @@\n-old\n+new\n",
            HEADER + patch + HEADER.replace(PATH, "second.txt") + patch,
        ):
            with self.subTest(diff=incorrect), self.assertRaises(ReviewInputError):
                analyze_materialized_file_diff(incorrect)

    def test_legacy_indivisible_line_admission_includes_json_escaping(self) -> None:
        # Both raw lines clear the old 64 KiB cap and fit the new diff target.
        # Only the escaped line exceeds the complete request window.
        allowed = plan("old\n", "x" * 70_000 + "\n", "")
        self.assertFalse(allowed.has_unsupported)
        (admitted,) = allowed.planned_batches
        self.assertIn("+" + "x" * 70_000 + "\n", admitted.diff_text)
        held = plan("old\n", "é" * 50_000 + "\n", "")
        self.assertTrue(held.has_unsupported)
        (oversized,) = held.non_text_changes[0]["unsupported_hunks"]
        self.assertEqual(oversized["reason"], "single-line-oversized")
        self.assertTrue(
            all("é" not in batch.diff_text for batch in held.planned_batches)
        )

        tighter = plan("old\n", "x" * 70_000 + "\n", "", batch_prompt_bytes=49_152)
        self.assertTrue(tighter.has_unsupported)
        self.assertEqual(tighter.inventory[0]["disposition"], "partial_text")
        (change,) = tighter.non_text_changes
        self.assertEqual(change["path"], tighter.inventory[0]["path"])
        (oversized,) = change["unsupported_hunks"]
        self.assertEqual(oversized["reason"], "single-line-oversized")
        self.assertIn(oversized["parent_hunk_id"], tighter.inventory[0]["hunk_ids"])
        self.assertTrue(
            all("+x" not in batch.diff_text for batch in tighter.planned_batches)
        )

    def test_legacy_default_window_includes_the_full_encoded_post(self) -> None:
        def single_post(width: int) -> bytes:
            ctx = plan("old\n", "x" * width + "\n", "")
            self.assertFalse(ctx.has_unsupported)
            (batch,) = ctx.planned_batches
            bodies = []
            with mock_patch.object(
                ctx.service.provider, "_opener", _record_posts(bodies)
            ):
                execute_v6_batch(ctx, batch, remaining_provider_calls=1)
            (body,) = bodies
            self.assertIn("+" + "x" * width, json.loads(body)["prompt"])
            return body

        # Vary a single ASCII line so one extra character costs one POST byte.
        overhead = len(single_post(1)) - 1
        width = 262_144 - overhead
        self.assertEqual(len(single_post(width - 1)), 262_143)
        self.assertEqual(len(single_post(width)), 262_144)
        held = plan("old\n", "x" * (width + 1) + "\n", "")
        self.assertTrue(held.has_unsupported)
        self.assertEqual(len(held.non_text_changes[0]["unsupported_hunks"]), 1)

    def test_legacy_window_covers_largest_encoded_stage_in_either_order(self) -> None:
        ctx = plan("old\n", "new\n", "")
        request = ReviewRequest(
            diff=ctx.planned_batches[0].diff_text, model=ctx.model_name
        )
        # Fewer rendered bytes, but a larger escaped body than the ASCII stage.
        escaped = Stage("escaped", "é" * 1_000 + "{diff}", ("summary", "comments"))
        plain = Stage("plain", "x" * 3_000 + "{diff}", ("summary", "comments"))
        bodies = []

        provider = ctx.service.provider
        service = ReviewService(provider, stages=(escaped, plain))
        with mock_patch.object(provider, "_opener", _record_posts(bodies)):
            run = service.run(request)
        self.assertEqual(run.outcome.provider_calls, 2)
        self.assertGreater(len(bodies[0]), len(bodies[1]))
        largest = len(bodies[0])
        for stages in ((escaped, plain), (plain, escaped)):
            service = ReviewService(provider, stages=stages)
            _, size = service.admit_legacy_batch(request, window=largest)
            self.assertEqual(size, largest)
            _, overflow = service.admit_legacy_batch(request, window=largest - 1)
            self.assertGreater(overflow, largest - 1)

    def test_legacy_batches_fit_the_encoded_post_and_recheck_at_dispatch(self) -> None:
        for override, width in ((None, 25_000), (32_768, 3_500)):
            with self.subTest(override=override):
                ceiling = override or 262_144
                lines = ["é" * width, "ñ" * width]
                source = "\n".join(lines) + "\n"
                # The raw diff fits in one batch. JSON escaping alone exceeds its window.
                self.assertLess(len(source.encode()), ceiling)
                self.assertGreater(len(json.dumps(source).encode()), ceiling)
                ctx = plan("old\n", source, "", batch_prompt_bytes=override)
                self.assertEqual(ctx.service.work_budgets.mode, "legacy")
                self.assertIsNone(ctx.request_window_bytes)
                self.assertFalse(ctx.has_unsupported)
                self.assertEqual(len(ctx.planned_batches), 2)
                posts = []

                with mock_patch.object(
                    ctx.service.provider, "_opener", _record_posts(posts)
                ):
                    for batch in ctx.planned_batches:
                        self.assertIsNone(batch.input_window_bytes)
                        execute_v6_batch(ctx, batch, remaining_provider_calls=1)
                    self.assertEqual(len(posts), 2)
                    for line, body in zip(lines, posts, strict=True):
                        self.assertLessEqual(len(body), ceiling)
                        self.assertGreater(len(body), ceiling // 2)
                        self.assertIn("+" + line, json.loads(body)["prompt"])
                    if override:
                        # A late instruction still fits as text but overflows the actual POST.
                        larger = replace(ctx, instructions="é" * 3_000)
                        with self.assertRaises(V6FreshAnalysisError) as held:
                            execute_v6_batch(
                                larger,
                                ctx.planned_batches[0],
                                remaining_provider_calls=1,
                            )
                        self.assertEqual(held.exception.diagnostic, "prompt_budget")
                        self.assertEqual(held.exception.provider_calls, 0)
                        self.assertEqual(len(posts), 2)

    def test_more_than_one_request_of_one_file_materializes_in_order(self) -> None:
        before, after, patch = [], [], []
        for number in range(40):
            start = number * 8 + 1
            prefix = [f"before {number}:{i}\n" for i in range(3)]
            suffix = [f"after {number}:{i}\n" for i in range(4)]
            body = f"{number} " + "é" * 7_000
            old, new = body + "a\n", body + "b\n"
            before.extend([*prefix, old, *suffix])
            after.extend([*prefix, new, *suffix])
            patch.append(
                f"@@ -{start},7 +{start},7 @@\n"
                + "".join(" " + line for line in prefix)
                + "-"
                + old
                + "+"
                + new
                + "".join(" " + line for line in suffix[:3])
            )
        unified = "".join(patch)
        self.assertGreater(len(unified.encode()), 1024 * 1024)
        for remote in (unified, ""):
            with self.subTest(compare_supplied=bool(remote)):
                ctx = plan("".join(before), "".join(after), remote)
                self.assertFalse(ctx.has_unsupported)
                self.assertGreater(len(ctx.planned_batches), 1)
                # The Compare fast path retains its bounded response parser.
                # This file is rebuilt from immutable blobs in either case.
                self.assertEqual(ctx.inventory[0]["reason"], "blob_unified_diff")
                actual = [
                    h.text
                    for b in ctx.planned_batches
                    for h in analyze_diff(b.diff_text).hunk_records
                ]
                self.assertEqual(actual, patch)
                ids = tuple(
                    hid for b in ctx.planned_batches for hid in b.primary_hunk_ids
                )
                self.assertEqual(len(set(ids)), len(patch))
                verify_expected_hunks_reviewed(ctx, ids)
                with self.assertRaises(ReviewInputError) as missing:
                    verify_expected_hunks_reviewed(ctx, (*ids[:20], *ids[21:]))
                self.assertEqual(
                    missing.exception.diagnostic, "v6_batch_incomplete_coverage"
                )
        # Running the same unsplit input as a *single request* must still refuse it.
        with self.assertRaises(ReviewInputError):
            analyze_diff(HEADER + unified)

    def test_one_giant_hunk_reassembles_by_exact_utf8_offsets(self) -> None:
        before = [f"{n} " + "é" * 3_100 + "a\n" for n in range(90)]
        after = [line[:-2] + "b\n" for line in before]
        body = (
            "".join("-" + line for line in before)
            + "".join("+" + line for line in after)
        ).encode()
        self.assertGreater(len(body), 1024 * 1024)
        source_hash = hashlib.sha256(b"@@ -1,90 +1,90 @@\n" + body).hexdigest()
        ctx = plan("".join(before), "".join(after), "")
        self.assertFalse(ctx.has_unsupported)
        cursor = 0
        ids = []
        for batch in ctx.planned_batches:
            ids.extend(batch.primary_hunk_ids)
            for rec in analyze_diff(batch.diff_text).file_records:
                marker = re.search(
                    r"canonical-hunk-segment source=(\w+) body-bytes=(\d+):(\d+)/(\d+)\n",
                    rec.header,
                )
                self.assertIsNotNone(marker)
                assert marker is not None
                start, end, total = map(int, marker.groups()[1:])
                self.assertEqual(
                    (marker[1], start, total), (source_hash, cursor, len(body))
                )
                (hunk,) = rec.hunks
                piece = hunk.text.partition("\n")[2].encode()
                self.assertGreater(end, start)
                self.assertEqual(piece, body[start:end])
                cursor = end
        self.assertEqual(cursor, len(body))
        self.assertGreater(len(ctx.planned_batches), 1)
        verify_expected_hunks_reviewed(ctx, ids)
        (parent,) = ctx.sub_hunks_by_parent
        # Neither a parent label nor the adjacent fragments cover the missing middle.
        self.assertGreater(len(ids), 2)
        middle = len(ids) // 2
        with self.assertRaises(ReviewInputError) as missing:
            verify_expected_hunks_reviewed(
                ctx, (*ids[:middle], parent, *ids[middle + 1 :])
            )
        self.assertEqual(missing.exception.diagnostic, "v6_batch_incomplete_coverage")
