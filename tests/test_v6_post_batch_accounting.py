"""Operation cost witnesses for verification after the last sealed batch."""

import unittest
from dataclasses import replace

from review_sensei_github.v6_recovery_engine import (
    _CollectedLedger,
    _split_v6_binding_tags,
    _summarize_operation_provider_calls,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchDispatchRecord,
    ResultManifestRecord,
    UnresolvedResultRecord,
    canonical_sha256,
)

OP = "v6:7:12:review:abc"
HEAD = "a" * 40
SHA = "b" * 64
PREFIX = "v6:post_batch_provider_calls:"


class PostBatchAccounting(unittest.TestCase):
    def setUp(self):
        self.ledger = _CollectedLedger(
            owners=(),
            intents=(),
            receipts=(),
            non_submissions=(),
            holds=(),
            unresolved_results=(),
            hints=(),
            app_marker_comments=(),
            review_writers={},
            anchor_comment_id=None,
            comment_ids_by_record_id={},
            owner_comment_ids_by_generation={},
        )
        payload = (
            {"finding_classification": "validated-inputs-v1", "prior_head_sha": HEAD},
        )
        self.inline = UnresolvedResultRecord(
            "result:" + OP + ":logical",
            OP,
            HEAD,
            canonical_sha256(payload),
            payload,
            (PREFIX + "2",),
        )
        self.root = ResultManifestRecord(
            "result-manifest:" + OP + ":logical",
            OP,
            HEAD,
            self.inline.payload_sha256,
            ("part",),
            (42,),
            {"parts": []},
            self.inline.required_evidence_digests,
        )

    def summarize(self, **rows):
        return _summarize_operation_provider_calls(
            replace(self.ledger, **rows), operation_id=OP
        )

    def test_inline_or_partition_root_counts_once_and_only_for_its_operation(self):
        for rows in [
            {"unresolved_results": (self.inline,)},
            {"result_manifests": (self.root,)},
            {
                "unresolved_results": (
                    self.inline,
                    self.inline,
                    replace(self.inline, operation_id="other"),
                ),
                "result_manifests": (self.root,),
            },
        ]:
            with self.subTest(rows=tuple(rows)):
                self.assertEqual(self.summarize(**rows), (2, False, 2))

    def test_conflicting_or_missing_cost_is_unknown_not_zero(self):
        self.assertEqual(
            self.summarize(
                unresolved_results=(self.inline,),
                result_manifests=(
                    replace(self.root, required_evidence_digests=(PREFIX + "1",)),
                ),
            ),
            (None, True, 2),
        )
        for tags in [(), (PREFIX + "-1",), (PREFIX + "2", PREFIX + "2")]:
            with self.subTest(tags=tags):
                self.assertEqual(
                    self.summarize(
                        unresolved_results=(
                            replace(self.inline, required_evidence_digests=tags),
                        )
                    )[:2],
                    (None, True),
                )

    def test_an_orphan_dispatch_does_not_lose_verified_cost_or_become_cleared(self):
        dispatch = BatchDispatchRecord("dispatch:1", OP, "s1", 1, SHA, SHA, 1)
        self.assertEqual(
            self.summarize(
                batch_dispatches=(dispatch,), unresolved_results=(self.inline,)
            ),
            (None, True, 3),
        )

    def test_cost_is_not_an_external_evidence_requirement(self):
        self.assertEqual(
            _split_v6_binding_tags(
                (PREFIX + "2", "diff:sha256:abc", "v6:base:" + HEAD)
            ),
            ({"base": HEAD}, ("diff:sha256:abc",)),
        )
