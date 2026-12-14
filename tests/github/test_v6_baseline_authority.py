"""GitHub-resident baseline evidence must survive a cold, cross-head read."""

import hashlib
import json
import subprocess
import sys
import unittest
from dataclasses import replace
from types import SimpleNamespace

from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_finding_history import load_prior_finding_history
from review_sensei_github.v6_fresh_analysis import _review_result_to_unresolved_payload
from review_sensei_github.v6_post_delivery import (
    V6ReviewBinding,
    load_latest_v6_review_envelope,
)
from review_sensei_github.v6_recovery_engine import (
    _evidence_binding_for_request,
    _partition_storage_id,
)
from review_sensei_github.v6_recovery_ledger import (
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    canonical_sha256,
    extract_v6_record_markers,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.bounded_evidence import evidence_manifest, partition_evidence
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.errors import ReviewInputError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment, ReviewResult
from tests.github.test_v6_finding_history import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    _app_issue_comment,
    _HistoryGitTransport,
    _publication,
)

HEAD, NEXT, BASE = ("a" * 40, "b" * 40, "c" * 40)


def digest(namespace, i=0):
    return hashlib.sha256(f"{namespace}:{i}".encode()).hexdigest()


def path(i):
    prefix = ("src/cache", "src/解析/層/持続/上一代", "lib/café", "data/模型/叶")[i % 4]
    return f"{prefix}/{i}.py"


class Baseline:
    def __init__(self, size, *, head=HEAD, first=1000, binding_override=None):
        self.head = head
        op = f"v6:{REPO_ID}:{PR_NUMBER}:{head[:12]}:pr_review_publish"
        self.findings = tuple(
            ReviewComment(
                path(i),
                None,
                f"Verify the {i} transition.",
                side="FILE",
                severity=("high", "low", "medium")[i % 3],
                blocking=i % 3 == 0,
                effective_blocking=i % 3 == 0,
                needs_human=i % 3 == 1,
                symbol=f"update_{i}",
                defect_kind=f"transition-{i % 7}",
                evidence_id=digest("evidence", i),
            )
            for i in range(size)
        )
        inventory = [
            dict(
                path=path(i),
                status="modified",
                disposition="text",
                reason="blob_unified_diff",
                hunk_ids=[digest(f"hunk-{j}", i) for j in range(1 + i % 5)],
            )
            for i in range(500)
        ]
        self.inputs = dict(
            base_sha=BASE,
            merge_base_sha=BASE,
            policy_digest=digest("policy"),
            configuration_digest=digest("configuration"),
            inventory_sha256=canonical_sha256(inventory),
        )
        request = SimpleNamespace(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            expected_app_id=APP_ID,
            **self.inputs,
        )
        binding = _evidence_binding_for_request(request, pr_head_sha=head)
        binding.update(binding_override or {})
        self.payloads, tags = _review_result_to_unresolved_payload(
            ReviewResult(
                "Checked transitions.",
                self.findings,
                "synthetic",
                model="fixture",
                review_status="complete",
            ),
            diff_sha256=digest("diff"),
            file_inventory=inventory,
            binding_metadata=self.inputs,
        )
        body = {"findings_payload": list(self.payloads)}
        payload_hash = canonical_sha256(self.payloads)
        chunks = partition_evidence(body, binding=binding, item_count=1)
        ids = tuple(f"result-part:{op}:{head[:12]}:{i:03}" for i in range(len(chunks)))
        cids = tuple(range(first, first + len(chunks)))
        self.parts = [
            _app_issue_comment(
                comment_id=cid,
                record=ResultPartRecord(
                    record_id=rid,
                    operation_id=op,
                    pr_head_sha=head,
                    payload_sha256=payload_hash,
                    part_index=i,
                    part_count=len(chunks),
                    part_sha256=canonical_sha256(chunk),
                    part_payload=chunk,
                ),
            )
            for i, (cid, rid, chunk) in enumerate(zip(cids, ids, chunks, strict=True))
        ]
        self.root = _app_issue_comment(
            comment_id=first + 500,
            record=ResultManifestRecord(
                record_id=f"result-manifest:{op}:{head[:12]}",
                operation_id=op,
                pr_head_sha=head,
                payload_sha256=payload_hash,
                required_evidence_digests=tuple(tags),
                part_record_ids=ids,
                part_comment_ids=cids,
                manifest=evidence_manifest(
                    body,
                    binding=binding,
                    item_count=1,
                    parts=chunks,
                    storage_ids=tuple(
                        _partition_storage_id(i, rid) for i, rid in enumerate(ids)
                    ),
                ),
            ),
        )
        result = UnresolvedResultRecord(
            record_id="fixture",
            operation_id=op,
            pr_head_sha=head,
            payload_sha256=payload_hash,
            findings_payload=tuple(self.payloads),
            required_evidence_digests=tuple(tags),
        )
        self.proof, self.review = _publication(result, first + 600)
        self.comments = [*self.parts, self.root, *self.proof]

    def transport(self, *, comments=None, reviews=None):
        return _HistoryGitTransport(
            commits={},
            trees={},
            blobs={},
            pr_base_sha=BASE,
            pr_head_sha=NEXT,
            issue_comments=self.comments if comments is None else comments,
            pr_reviews=[self.review] if reviews is None else reviews,
        )

    def current(self, **options):
        return load_latest_v6_review_envelope(
            dual_client=DualCredentialGitHubClient(
                workflow_token_transport=self.transport(),
                broker_app_transport=self.transport(),
            ),
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            head_sha=self.head,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            comments=options.pop("comments", self.comments),
            reviews=[self.review],
            current_binding=options.pop(
                "binding",
                V6ReviewBinding(
                    BASE,
                    self.inputs["policy_digest"],
                    self.inputs["configuration_digest"],
                ),
            ),
        )

    def successor(self, *, comments=None, reviews=None):
        return read_successor(self.transport(comments=comments, reviews=reviews))


def read_successor(transport):
    return load_prior_finding_history(
        owner=OWNER,
        repo=REPO,
        pull_request=PR_NUMBER,
        current_head_sha=NEXT,
        repository_id=REPO_ID,
        expected_app_id=APP_ID,
        expected_bot_login=BOT_LOGIN,
        expected_bot_user_id=BOT_USER_ID,
        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
        workflow_token_transport=transport,
    )


def cold_snapshot():
    snapshot = json.load(sys.stdin)
    transport = _HistoryGitTransport(
        commits={},
        trees={},
        blobs={},
        pr_base_sha=BASE,
        pr_head_sha=NEXT,
        issue_comments=snapshot["comments"],
        pr_reviews=snapshot["reviews"],
    )
    history = read_successor(transport)
    print(json.dumps([p.instance for p in history.prior_findings]))


class RichBaselineAuthority(unittest.TestCase):
    def test_installed_readers_roundtrip_full_inventory(self):
        for size in (12, 21, 50, 100, 250):
            with self.subTest(size=size):
                baseline = Baseline(size)
                self.assertGreater(len(baseline.parts), 1)
                for c in [*baseline.comments, baseline.review]:
                    self.assertLessEqual(len(c["body"].encode()), 65536)
                envelopes, inv = baseline.current()
                self.assertEqual(
                    canonical_sha256(envelopes), canonical_sha256(baseline.payloads)
                )
                self.assertEqual(inv, baseline.inputs["inventory_sha256"])
                restored = baseline.successor()
                self.assertEqual(restored.prior_head_sha, HEAD)
                self.assertCountEqual(
                    [
                        (
                            p.instance,
                            p.fingerprint,
                            p.path,
                            p.evidence_id,
                            p.blocks_approval,
                            p.needs_human,
                        )
                        for p in restored.prior_findings
                    ],
                    [
                        (
                            finding_instance_fingerprint(c),
                            finding_lifecycle_for_comment(c).fingerprint,
                            c.path,
                            c.evidence_id,
                            c.blocks_approval,
                            c.needs_human,
                        )
                        for c in baseline.findings
                    ],
                )

    def test_damaged_published_prior_is_not_replaced_with_older_clean_result(self):
        old, baseline = Baseline(0, head="d" * 40, first=100), Baseline(12)
        part, *rest = baseline.parts
        (rec,) = extract_v6_record_markers(part["body"], strict=True)
        damaged = _app_issue_comment(
            comment_id=part["id"], record=replace(rec, part_sha256=digest("changed"))
        )
        for reason, pieces in {
            "missing": rest,
            "changed": [damaged, *rest],
            "relocated": [{**part, "id": 98765}, *rest],
            "duplicate": [part, {**part, "id": 98765}, *rest],
            "wrong_author": [
                {
                    **part,
                    "user": {"id": 3, "type": "User", "login": "person"},
                    "performed_via_github_app": None,
                },
                *rest,
            ],
        }.items():
            with self.subTest(reason=reason):
                with self.assertRaises(ReviewInputError) as exc:
                    baseline.successor(
                        comments=[
                            *old.comments,
                            *pieces,
                            baseline.root,
                            *baseline.proof,
                        ],
                        reviews=[old.review, baseline.review],
                    )
                self.assertEqual(
                    exc.exception.diagnostic, "v6_prior_inventory_unverified"
                )

    def test_orphan_stage_does_not_block_unrelated_new_push(self):
        old, baseline = Baseline(12, head="d" * 40, first=100), Baseline(21)
        history = baseline.successor(
            comments=[*old.comments, *baseline.parts], reviews=[old.review]
        )
        self.assertEqual(history.prior_head_sha, old.head)
        self.assertEqual(len(history.prior_findings), 12)

    def test_missing_activated_manifest_is_not_an_empty_baseline(self):
        baseline = Baseline(21)
        with self.assertRaises(ReviewInputError) as exc:
            baseline.successor(comments=[*baseline.parts, *baseline.proof])
        self.assertEqual(exc.exception.diagnostic, "v6_prior_inventory_unverified")
        # A legacy receipt without any declared partitioned result does not
        # prove that this new format ever existed.
        self.assertIsNone(baseline.successor(comments=baseline.proof).prior_head_sha)

    def test_retained_inputs_and_independent_author_are_not_interchangeable(self):
        for key, value in (
            ("repository_id", REPO_ID + 1),
            ("producer", "github-bot:999"),
            ("head_sha", NEXT),
            ("base_sha", NEXT),
            ("policy_digest", digest("other")),
            ("configuration_digest", digest("other")),
            ("purpose", "queue"),
        ):
            with self.subTest(key=key):
                baseline = Baseline(12, binding_override={key: value})
                with self.assertRaises(ReviewInputError) as err:
                    baseline.successor()
                self.assertEqual(
                    err.exception.diagnostic, "v6_prior_inventory_unverified"
                )

    def test_current_head_stale_policy_cannot_reuse_a_completed_result(self):
        baseline = Baseline(21)
        with self.assertRaises(ReviewInputError) as err:
            baseline.current(
                binding=V6ReviewBinding(
                    BASE, digest("new-policy"), baseline.inputs["configuration_digest"]
                )
            )
        self.assertEqual(err.exception.diagnostic, "v6_review_binding_changed")

    def test_cold_reader_needs_only_active_pr_records_after_unreferenced_stage_disappears(
        self,
    ):
        active, abandoned = Baseline(250), Baseline(12, head="e" * 40, first=1800)
        before = active.successor(comments=[*active.comments, *abandoned.parts])
        expected = sorted(finding_instance_fingerprint(c) for c in active.findings)
        self.assertEqual(sorted(p.instance for p in before.prior_findings), expected)
        # The next interpreter has neither cached rows nor the orphaned stage.
        # The fixture supplies only GitHub comments and reviews, not a sidecar.
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "from tests.github.test_v6_baseline_authority import cold_snapshot; cold_snapshot()",
            ],
            input=json.dumps({"comments": active.comments, "reviews": [active.review]}),
            text=True,
            capture_output=True,
            check=True,
            timeout=30,
        )
        self.assertEqual(sorted(json.loads(result.stdout)), expected)

    def test_same_head_replay_refuses_relocated_newest_result_over_older_clean(self):
        old, latest = Baseline(0, first=100), Baseline(12)
        first, *rest = latest.parts
        with self.assertRaises(ReviewInputError) as err:
            latest.current(
                comments=[
                    *old.comments,
                    {**first, "id": 99999},
                    *rest,
                    latest.root,
                    *latest.proof,
                ]
            )
        self.assertEqual(err.exception.diagnostic, "approval_review_result_unverified")

    def test_read_contradictory_tags_from_existing_wire_root(self):
        baseline = Baseline(12)
        (root,) = extract_v6_record_markers(baseline.root["body"], strict=True)

        def history_with_tags(tags):
            changed = _app_issue_comment(
                comment_id=baseline.root["id"],
                record=replace(root, required_evidence_digests=tags),
            )
            return baseline.successor(
                comments=[*baseline.parts, changed, *baseline.proof]
            )

        with self.assertRaises(ReviewInputError) as err:
            history_with_tags((*root.required_evidence_digests, f"v6:base:{NEXT}"))
        self.assertEqual(err.exception.diagnostic, "v6_prior_inventory_unverified")
        # Historical records can omit the newer binding tags; tokens that aren't
        # complete tag prefixes are not an independent assertion about the base.
        history = history_with_tags((f"diff:sha256:{digest('diff')}", "v6:base"))
        self.assertEqual(len(history.prior_findings), 12)
