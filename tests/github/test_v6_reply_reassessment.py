"""Unit tests for v6 evidence-backed human reply reassessment (Gap #9 / ADR 0061)."""

from __future__ import annotations

import io
import json
import os
import unittest
from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace
from typing import Any
from unittest import mock

from review_sensei_github.conversation import PreparedConversation
from review_sensei_github.http import GitHubHttp
from review_sensei_github.v6_credential_matrix import GitHubEventKind
from review_sensei_github.v6_finding_markers import (
    finding_instance_marker,
    finding_marker,
)
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisError,
    _review_result_to_unresolved_payload,
)
from review_sensei_github.v6_recovery_ledger import (
    RECORD_MARKER_PREFIX,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    canonical_sha256,
    format_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_reply_reassessment import (
    V6PendingFinding,
    V6ReassessmentContext,
    V6ReassessmentOutcome,
    V6TargetedInventory,
    load_v6_reassessment_context,
    reassess_v6_human_reply,
)
from review_sensei_github.v6_workflow_event import (
    WorkflowOperation,
    analyze_mention,
    resolve_workflow_event,
)

from review_sensei.bounded_evidence import evidence_manifest, partition_evidence
from review_sensei.configuration import ProductConfiguration, default_configuration
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.feedback import FeedbackReference, FeedbackSelection, FeedbackSource
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import (
    ConversationContext,
    ConversationReply,
    ProviderResponse,
    ReviewComment,
    ReviewResult,
)
from review_sensei.outbound_privacy import outbound_privacy_scope
from review_sensei.providers.ollama import OllamaProvider
from tests.support.provider_common_flow_contract import ollama_recording_opener

OWNER = "octo"
REPO = "repo"
REPOSITORY = f"{OWNER}/{REPO}"
REPO_ID = 101
PR_NUMBER = 42
BASE_SHA = "1" * 40
OLD_HEAD_SHA = "2" * 40
HEAD_SHA = "3" * 40
APP_ID = 777
BOT_USER_ID = 888
BOT_LOGIN = "reviewsensei[bot]"
MAINTAINER_ID = 5001
MAINTAINER_LOGIN = "maintainer"


class _FakeHTTPResponse:
    def __init__(self, status: int, body: Any) -> None:
        self.status = status
        self._raw = json.dumps(body).encode("utf-8")
        self._bio = io.BytesIO(self._raw)
        self.headers: dict[str, str] = {}

    def read(self, n: int = -1) -> bytes:
        return self._bio.read(n)

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _FakeGitHubServer:
    """In-memory GitHub REST fixture for v6 reply reassessment tests."""

    def __init__(
        self,
        *,
        head_sha: str = HEAD_SHA,
        base_sha: str = BASE_SHA,
        issue_comments: list[dict[str, Any]] | None = None,
        review_comments: list[dict[str, Any]] | None = None,
        reviews: list[dict[str, Any]] | None = None,
        files: list[dict[str, Any]] | None = None,
    ) -> None:
        self.head_sha = head_sha
        self.base_sha = base_sha
        self.issue_comments = list(issue_comments or [])
        self.review_comments = list(review_comments or [])
        self.reviews = list(reviews or [])
        self.files = list(files or [])
        self.requests: list[tuple[str, str]] = []

    def http(self) -> GitHubHttp:
        def opener(req: Any, *, timeout: float = 30.0) -> _FakeHTTPResponse:
            method = req.get_method()
            url = str(req.full_url)
            self.requests.append((method, url))
            path = url.split("https://api.github.com", 1)[-1]
            base_path = path.split("?", 1)[0]

            if base_path == f"/repos/{REPOSITORY}/pulls/{PR_NUMBER}":
                return _FakeHTTPResponse(
                    200,
                    {
                        "number": PR_NUMBER,
                        "state": "open",
                        "draft": False,
                        "title": "Fix auth validation",
                        "body": "Updates token check",
                        "head": {
                            "sha": self.head_sha,
                            "ref": "feat/fix",
                            "repo": {
                                "id": REPO_ID,
                                "full_name": REPOSITORY,
                                "fork": False,
                            },
                        },
                        "base": {
                            "sha": self.base_sha,
                            "ref": "main",
                            "repo": {
                                "id": REPO_ID,
                                "full_name": REPOSITORY,
                                "fork": False,
                            },
                        },
                    },
                )
            if base_path == f"/repos/{REPOSITORY}/issues/{PR_NUMBER}/comments":
                return _FakeHTTPResponse(
                    200, self._paginate_slice(self.issue_comments, path)
                )
            if base_path.startswith(f"/repos/{REPOSITORY}/issues/comments/"):
                cid = int(base_path.rsplit("/", 1)[-1])
                for item in self.issue_comments:
                    if item.get("id") == cid:
                        return _FakeHTTPResponse(200, item)
                return _FakeHTTPResponse(404, {"message": "Not Found"})
            if base_path == f"/repos/{REPOSITORY}/pulls/{PR_NUMBER}/comments":
                return _FakeHTTPResponse(
                    200, self._paginate_slice(self.review_comments, path)
                )
            if base_path.startswith(f"/repos/{REPOSITORY}/pulls/comments/"):
                cid = int(base_path.rsplit("/", 1)[-1])
                for item in self.review_comments:
                    if item.get("id") == cid:
                        return _FakeHTTPResponse(200, item)
                return _FakeHTTPResponse(404, {"message": "Not Found"})
            if base_path == f"/repos/{REPOSITORY}/pulls/{PR_NUMBER}/reviews":
                return _FakeHTTPResponse(200, self._paginate_slice(self.reviews, path))
            if base_path == f"/repos/{REPOSITORY}/pulls/{PR_NUMBER}/files":
                return _FakeHTTPResponse(200, self._paginate_slice(self.files, path))
            if base_path.startswith(f"/repos/{REPOSITORY}/contents/"):
                return _FakeHTTPResponse(404, {"message": "Not Found"})
            return _FakeHTTPResponse(404, {"message": f"Unhandled path {base_path}"})

        return GitHubHttp(api_url="https://api.github.com", opener=opener)

    @staticmethod
    def _paginate_slice(items: list[dict[str, Any]], path: str) -> list[dict[str, Any]]:
        if "?" not in path:
            return items
        query = path.split("?", 1)[1]
        params = dict(part.split("=", 1) for part in query.split("&") if "=" in part)
        page = int(params.get("page", "1"))
        per_page = int(params.get("per_page", "100"))
        start = (page - 1) * per_page
        return items[start : start + per_page]


def _app_issue_comment(
    comment_id: int,
    record: UnresolvedResultRecord | ResultPartRecord | ResultManifestRecord,
    *,
    created_at: str = "2026-11-29T00:00:00Z",
) -> dict[str, Any]:
    return {
        "id": comment_id,
        "body": format_v6_record_marker(record),
        "created_at": created_at,
        "issue_url": f"https://api.github.com/repos/{REPOSITORY}/issues/{PR_NUMBER}",
        "performed_via_github_app": {"id": APP_ID, "slug": "reviewsensei"},
        "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
    }


def _human_issue_comment(
    comment_id: int,
    body: str,
    *,
    updated_at: str = "2026-11-29T01:00:00Z",
) -> dict[str, Any]:
    return {
        "id": comment_id,
        "body": body,
        "created_at": updated_at,
        "updated_at": updated_at,
        "issue_url": f"https://api.github.com/repos/{REPOSITORY}/issues/{PR_NUMBER}",
        "author_association": "OWNER",
        "performed_via_github_app": None,
        "user": {"id": MAINTAINER_ID, "login": MAINTAINER_LOGIN, "type": "User"},
    }


def _make_unresolved_record(
    *,
    head_sha: str,
    comments: tuple[ReviewComment, ...],
    record_id: str = "res-1",
    operation_id: str = "op-1",
    resolved_fingerprints: tuple[str, ...] = (),
) -> UnresolvedResultRecord:
    result = ReviewResult(
        summary="Review complete",
        comments=comments,
        provider="openai-compatible",
        model="gpt-4o-mini",
        review_status="complete",
    )
    payloads, digests = _review_result_to_unresolved_payload(
        result,
        diff_sha256="d" * 64,
        resolved_finding_fingerprints=resolved_fingerprints,
    )
    return UnresolvedResultRecord(
        record_id=record_id,
        operation_id=operation_id,
        pr_head_sha=head_sha,
        payload_sha256=canonical_sha256(payloads),
        findings_payload=tuple(dict(p) for p in payloads),
        required_evidence_digests=tuple(digests),
    )


def _issue_operation(
    server: _FakeGitHubServer, human_comment: dict[str, Any]
) -> WorkflowOperation:
    return resolve_workflow_event(
        event=GitHubEventKind.ISSUE_COMMENT,
        payload={
            "action": "created",
            "repository": {
                "id": REPO_ID,
                "full_name": REPOSITORY,
                "fork": False,
                "default_branch": "main",
            },
            "issue": {"number": PR_NUMBER, "pull_request": {"url": "..."}},
            "comment": human_comment,
            "sender": human_comment["user"],
        },
        repository=REPOSITORY,
        repository_id=REPO_ID,
        pull_request=PR_NUMBER,
        expected_head=HEAD_SHA,
        ref="refs/heads/main",
        http=server.http(),
        token="ghs_readonly",
    )


def _partitioned_result(
    result: UnresolvedResultRecord,
) -> tuple[ResultPartRecord, ResultManifestRecord]:
    binding = {
        "repository": REPOSITORY,
        "repository_id": REPO_ID,
        "pull_request": PR_NUMBER,
        "head_sha": result.pr_head_sha,
        "base_sha": BASE_SHA,
        "generation": 0,
        "policy_digest": "4" * 64,
        "configuration_digest": "5" * 64,
        "producer": f"github-bot:{APP_ID}",
        "purpose": "evidence",
        "schema_version": "1.0",
    }
    document = {"findings_payload": record_to_dict(result)["findings_payload"]}
    (chunk,) = partition_evidence(document, binding=binding, item_count=1)
    part = ResultPartRecord(
        record_id=f"result-part:{result.operation_id}:000",
        operation_id=result.operation_id,
        pr_head_sha=result.pr_head_sha,
        payload_sha256=result.payload_sha256,
        part_index=0,
        part_count=1,
        part_sha256=canonical_sha256(chunk),
        part_payload=chunk,
    )
    manifest = ResultManifestRecord(
        record_id=f"manifest:{result.operation_id}",
        operation_id=result.operation_id,
        pr_head_sha=result.pr_head_sha,
        payload_sha256=result.payload_sha256,
        required_evidence_digests=result.required_evidence_digests,
        part_record_ids=(part.record_id,),
        part_comment_ids=(1002,),
        manifest=evidence_manifest(
            document,
            binding=binding,
            item_count=1,
            parts=(chunk,),
            storage_ids=("part_000_fixture",),
        ),
    )
    return part, manifest


def _damaged_manifest_comment(
    comment_id: int,
    manifest: ResultManifestRecord,
) -> dict[str, Any]:
    # Keep the wire digest valid but damage the manifest's part references.
    payload = record_to_dict(manifest)
    payload["part_comment_ids"] = []
    digest = canonical_sha256(payload)
    body = f"{RECORD_MARKER_PREFIX}sha256={digest} payload={json.dumps(payload)} -->"
    return {**_app_issue_comment(comment_id, manifest), "body": body}


def _config_with_mentions() -> ProductConfiguration:
    cfg = default_configuration()
    return replace(
        cfg,
        github=replace(
            cfg.github,
            operation_entry="enabled",
            writes=True,
            mentions=True,
            reviews="auto-approve",
        ),
    )


class _FakeProvider:
    def __init__(self, responses: list[str]) -> None:
        self.name = "openai-compatible"
        self.model = "gpt-4o-mini"
        self._responses = list(responses)
        self.requests: list[Any] = []

    def complete(self, request: Any) -> ProviderResponse:
        self.requests.append(request)
        text = self._responses.pop(0)
        return ProviderResponse(text=text, provider=self.name, model=self.model)


class V6ReplyReassessmentTests(unittest.TestCase):
    def test_privacy_refused_mention_handoffs_retain_completed_calls(self) -> None:
        fingerprint = "e" * 64
        reply_text = "The current code now rejects empty values."
        added_line = "+    return len(value) > 0"
        file_diff = "@@ -1 +1 @@\n-    return True\n" + added_line + "\n"
        finding = V6PendingFinding(fingerprint, "src/checks.py", "Check empty values.")
        context = V6ReassessmentContext(
            head_sha=HEAD_SHA,
            base_sha=BASE_SHA,
            pending_findings=(finding,),
            file_diffs={finding.path: file_diff},
            human_reply=reply_text,
        )
        reference = FeedbackReference("issue", 18, "2026-11-29T00:00:00Z")
        feedback = FeedbackSelection(
            REPOSITORY,
            PR_NUMBER,
            BASE_SHA,
            HEAD_SHA,
            reference,
            (
                FeedbackSource(
                    reference,
                    MAINTAINER_LOGIN,
                    MAINTAINER_ID,
                    "MEMBER",
                    f"@sensei reassess finding RS-eeeeee commit {HEAD_SHA}\n{reply_text}",
                ),
            ),
            target_ids=(fingerprint,),
        )
        targeted = replace(
            context,
            targeted_inventory=V6TargetedInventory(
                fingerprint, "b" * 64, (fingerprint,)
            ),
        )
        conversation = PreparedConversation(
            ConversationContext(pull_request_number=PR_NUMBER, head_sha=HEAD_SHA),
            "issue",
            reference.comment_id,
            reference.updated_at,
            HEAD_SHA,
            reference.comment_id,
        )
        operation = WorkflowOperation(
            head_sha=HEAD_SHA,
            operation="issue_reply",
            verify=lambda: None,
            source_id=reference.comment_id,
            root_id=reference.comment_id,
            source_digest="d" * 64,
            conversation=lambda: conversation,
        )
        targeted_operation = replace(
            operation,
            targeted_reassessment=True,
            reassessment_context=lambda: targeted,
            targeted_feedback=lambda _instance, _tracker: (feedback, lambda: None),
        )
        reassessment_response = {
            "reply_body": "The issue has been addressed.",
            "assessments": [
                {
                    "fingerprint": fingerprint,
                    "disposition": "addressed",
                    "rationale": "The new check rejects empty values.",
                    "reply_excerpt": reply_text,
                    "diff_excerpt": added_line,
                }
            ],
        }
        configuration = _config_with_mentions()
        configuration = replace(
            configuration,
            inference=replace(
                configuration.inference, backend="local-ollama", model="fixture:1"
            ),
        )
        for name, selected, reassessment_ctx, answer, expected_reply in (
            (
                "reply",
                operation,
                None,
                {"body": "The warning describes an empty input.", "resolve": False},
                "The warning describes an empty input.",
            ),
            (
                "reassessment",
                operation,
                context,
                reassessment_response,
                "The issue has been addressed.",
            ),
            (
                "targeted",
                targeted_operation,
                None,
                reassessment_response,
                f"Reassessed `RS-EEEEEE` on `{HEAD_SHA[:12]}`: cleared. "
                "0 human finding(s) remain pending on this commit. "
                "The other findings were not reassessed. All approval requirements still apply.",
            ),
        ):
            expected_handoff = None
            for deny in (False, True):
                with self.subTest(handoff=name, deny=deny):
                    provider = OllamaProvider(model="fixture:1")
                    response = _FakeHTTPResponse(
                        200,
                        {
                            "response": json.dumps(answer),
                            "model": provider.model,
                            "done": True,
                            "done_reason": "stop",
                            "eval_count": 1,
                        },
                    )
                    handoff = mock.Mock()

                    def require_clean(packet, *, policy, native_action):
                        if packet["surface"] == "hosted_mention_handoff":
                            handoff(packet["body"])
                            if deny and packet["body"] == expected_handoff:
                                raise ValueError("synthetic refusal")

                    with (
                        mock.patch.dict(os.environ, {}, clear=True),
                        mock.patch.object(
                            provider._safe_opener, "open", return_value=response
                        ) as opener,
                        mock.patch(
                            "review_sensei_github.v6_workflow_event.default_registry"
                        ) as registry,
                        outbound_privacy_scope(
                            nullcontext(
                                SimpleNamespace(sanitize=lambda packet, **_: packet)
                            ),
                            require_clean=require_clean,
                            policy=("synthetic",),
                            destinations={provider.endpoint},
                            grant_is_current=lambda _: True,
                        ),
                    ):
                        registry.return_value.create.return_value = provider
                        arguments = {
                            "expected_plan_sha": "",
                            "reassessment_context": reassessment_ctx,
                        }
                        if deny:
                            with self.assertRaises(V6FreshAnalysisError) as refused:
                                analyze_mention(selected, configuration, **arguments)
                            self.assertEqual(
                                refused.exception.diagnostic, "sanitization_unavailable"
                            )
                            self.assertEqual(refused.exception.provider_calls, 1)
                            self.assertNotIn(
                                "synthetic refusal", str(refused.exception)
                            )
                        else:
                            payloads, digests = analyze_mention(
                                selected, configuration, **arguments
                            )
                            (payload,) = payloads
                            self.assertEqual(digests, (selected.source_digest,))
                            self.assertEqual(payload["provider_calls"], 1)
                            self.assertEqual(payload["body"], expected_reply)
                            self.assertIs(payload["resolve"], False)
                            if name == "reply":
                                self.assertNotIn("reassessment", payload)
                            else:
                                assessment = payload["reassessment"]
                                self.assertEqual(assessment["head_sha"], HEAD_SHA)
                                self.assertEqual(
                                    assessment["cleared_fingerprints"], [fingerprint]
                                )
                                self.assertEqual(
                                    assessment["remaining_pending_fingerprints"], []
                                )
                                self.assertIs(assessment["all_pending_cleared"], True)
                                self.assertEqual(
                                    assessment["assessments"],
                                    [
                                        {
                                            **reassessment_response["assessments"][0],
                                            "path": finding.path,
                                        }
                                    ],
                                )
                                if name == "targeted":
                                    self.assertEqual(
                                        assessment["target"],
                                        {
                                            "instance": fingerprint,
                                            "base_sha": BASE_SHA,
                                            "authority_sha256": "b" * 64,
                                            "selection_sha256": feedback.digest,
                                            "file_evidence_sha256": canonical_sha256(
                                                [finding.path, file_diff]
                                            ),
                                        },
                                    )
                                else:
                                    self.assertNotIn("target", assessment)
                            # The verifier receives JSON. Targeted replies are
                            # screened as a batch, ordinary replies individually.
                            returned = payloads if name == "targeted" else payload
                            expected_handoff = json.loads(json.dumps(returned))
                    opener.assert_called_once()
                    handoff.assert_called_once_with(expected_handoff)

    def test_dataclass_defaults_are_isolated_across_instances(self) -> None:
        c1 = V6ReassessmentContext(head_sha=HEAD_SHA)
        c2 = V6ReassessmentContext(head_sha=HEAD_SHA)
        self.assertIsNot(c1.file_diffs, c2.file_diffs)
        o1 = V6ReassessmentOutcome(head_sha=HEAD_SHA)
        o2 = V6ReassessmentOutcome(head_sha=HEAD_SHA)
        self.assertEqual(o1.assessments, ())
        self.assertEqual(o2.cleared_fingerprints, ())

    def test_authorized_reply_with_literal_evidence_clears_pending_finding(
        self,
    ) -> None:
        finding_comment = ReviewComment(
            path="src/auth.py",
            line=12,
            side="RIGHT",
            body="Verify token expiry is checked before returning claims.",
            blocking=False,
            needs_human=True,
        )
        fp = finding_instance_fingerprint(finding_comment)
        record = _make_unresolved_record(head_sha=HEAD_SHA, comments=(finding_comment,))

        human_reply_text = "@sensei I updated decode_token to enforce exp validation before returning claims."
        live_diff = (
            "@@ -10,4 +10,6 @@ def decode_token(tok):\n"
            "-    return jwt.decode(tok, verify_exp=False)\n"
            "+    return jwt.decode(tok, options={'verify_exp': True})\n"
        )
        human_comment = _human_issue_comment(9001, human_reply_text)
        server = _FakeGitHubServer(
            issue_comments=[_app_issue_comment(1001, record), human_comment],
            files=[{"filename": "src/auth.py", "patch": live_diff}],
        )

        operation = _issue_operation(server, human_comment)

        reply_excerpt = (
            "I updated decode_token to enforce exp validation before returning claims."
        )
        diff_excerpt = "+    return jwt.decode(tok, options={'verify_exp': True})"
        provider = _FakeProvider(
            [
                json.dumps(
                    {
                        "reply_body": "Verified in the current diff that `verify_exp` is enabled.",
                        "assessments": [
                            {
                                "fingerprint": fp,
                                "disposition": "addressed",
                                "rationale": "The maintainer confirmed exp validation and the live diff enables verify_exp.",
                                "reply_excerpt": reply_excerpt,
                                "diff_excerpt": diff_excerpt,
                            }
                        ],
                    }
                )
            ]
        )

        with (
            mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}, clear=False),
            mock.patch(
                "review_sensei_github.v6_workflow_event.default_registry"
            ) as reg_mock,
        ):
            reg_mock.return_value.create.return_value = provider
            payloads, digests = analyze_mention(
                operation,
                _config_with_mentions(),
                provider="openai-compatible",
                model="gpt-4o-mini",
                allow_custom_endpoint=True,
                expected_plan_sha="",
            )

        self.assertEqual(len(digests), 1)
        self.assertEqual(len(payloads), 1)
        payload = payloads[0]
        self.assertEqual(payload["schema"], "reviewsensei:v6:mention-reply:v1")
        self.assertEqual(payload["provider_calls"], 1)
        self.assertIs(payload["resolve"], False)
        self.assertEqual(payload["resolved_finding_fingerprints"], [fp])

        reassessment = payload["reassessment"]
        self.assertEqual(reassessment["head_sha"], HEAD_SHA)
        self.assertEqual(reassessment["cleared_fingerprints"], [fp])
        self.assertEqual(reassessment["remaining_pending_fingerprints"], [])
        self.assertIs(reassessment["all_pending_cleared"], True)
        self.assertEqual(len(reassessment["assessments"]), 1)
        self.assertEqual(reassessment["assessments"][0]["disposition"], "addressed")
        self.assertEqual(reassessment["assessments"][0]["reply_excerpt"], reply_excerpt)
        self.assertEqual(reassessment["assessments"][0]["diff_excerpt"], diff_excerpt)

    def test_unverifiable_newer_inventory_does_not_fall_back_to_older_inventory_or_chat(
        self,
    ) -> None:
        old = _make_unresolved_record(head_sha=HEAD_SHA, comments=())
        finding = ReviewComment(
            "units.py", 4, "Confirm the units used for output.", needs_human=True
        )
        newer = _make_unresolved_record(
            head_sha=HEAD_SHA, comments=(finding,), operation_id="new"
        )
        part, manifest = _partitioned_result(newer)
        human = _human_issue_comment(9001, "@sensei Please reassess the output units.")
        ack = ({"schema": "reviewsensei:v6:mention-reply:v1", "body": "Thanks."},)
        mention = replace(
            old, findings_payload=ack, payload_sha256=canonical_sha256(ack)
        )
        for case, records in (
            ("missing part", (old, manifest)),
            ("damaged part", (old, replace(part, part_sha256="0" * 64), manifest)),
            ("no older inventory", (manifest,)),
            (
                "mismatched inner part count",
                (
                    old,
                    part,
                    replace(manifest, manifest={**manifest.manifest, "parts": []}),
                ),
            ),
            ("missing manifest", (old, part)),
            ("later discussion does not replace review", (old, manifest, mention)),
            (
                "manifest names another comment",
                (old, part, replace(manifest, part_comment_ids=(1010,))),
            ),
        ):
            with self.subTest(case=case):
                server = _FakeGitHubServer(
                    issue_comments=[
                        *(
                            _app_issue_comment(i, rec)
                            for i, rec in enumerate(records, 1001)
                        ),
                        human,
                    ]
                )
                operation = _issue_operation(server, human)
                with (
                    mock.patch.dict(os.environ, {"OPENAI_API_KEY": "unused"}),
                    mock.patch(
                        "review_sensei_github.v6_workflow_event.default_registry"
                    ) as registry,
                    mock.patch(
                        "review_sensei_github.v6_workflow_event.ConversationService"
                    ) as conversation,
                    self.assertRaises(V6FreshAnalysisError) as caught,
                ):
                    conversation.return_value.reply.return_value = ConversationReply(
                        body="Ordinary chat is not a current inventory.", resolve=False
                    )
                    analyze_mention(
                        operation,
                        _config_with_mentions(),
                        provider="openai-compatible",
                        model="fixture",
                    )
                self.assertEqual(
                    caught.exception.diagnostic, "v6_reassessment_result_unverified"
                )
                self.assertEqual(caught.exception.provider_calls, 0)
                conversation.assert_not_called()
                registry.return_value.create.assert_not_called()
                self.assertTrue(all(method == "GET" for method, _ in server.requests))

    def test_reassessment_uses_complete_partition_or_subsequent_current_review(
        self,
    ) -> None:
        finding = ReviewComment(
            "units.py", 4, "Confirm the units used for output.", needs_human=True
        )
        result = _make_unresolved_record(head_sha=HEAD_SHA, comments=(finding,))
        part, manifest = _partitioned_result(result)
        historical = replace(manifest, pr_head_sha=OLD_HEAD_SHA)
        for case, records in (
            ("complete partition", (part, manifest)),
            ("new complete review after incomplete partition", (manifest, result)),
            ("other head missing part is irrelevant", (result, historical)),
            (
                "batch checkpoint does not claim a new inventory",
                (result, replace(part, record_id="batch-part:fixture:000")),
            ),
        ):
            with self.subTest(case=case):
                server = _FakeGitHubServer(
                    issue_comments=[
                        _app_issue_comment(i, record)
                        for i, record in enumerate(records, 1002)
                    ]
                )
                context = load_v6_reassessment_context(
                    http=server.http(),
                    token="read",
                    repository=REPOSITORY,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_SHA,
                    include_published_reviews=False,
                )
                self.assertEqual(
                    tuple(f.fingerprint for f in context.pending_findings),
                    (finding_instance_fingerprint(finding),),
                )

    def test_unreadable_current_manifest_is_not_silently_dropped(self) -> None:
        old = _make_unresolved_record(head_sha=HEAD_SHA, comments=())
        current = _make_unresolved_record(
            head_sha=HEAD_SHA, comments=(), operation_id="current"
        )
        _, manifest = _partitioned_result(current)
        damaged = _damaged_manifest_comment(1003, manifest)
        later_damaged = {
            **damaged,
            "body": f"{format_v6_record_marker(old)}\n\n{damaged['body']}",
        }
        human = _human_issue_comment(9001, "@sensei Please reassess the review.")
        for case, comments in (
            ("no prior inventory", [damaged]),
            ("older inventory", [_app_issue_comment(1001, old), damaged]),
            ("older inventory in same comment", [later_damaged]),
        ):
            with self.subTest(case=case):
                server = _FakeGitHubServer(issue_comments=[*comments, human])
                operation = _issue_operation(server, human)
                with (
                    mock.patch.dict(os.environ, {"OPENAI_API_KEY": "unused"}),
                    mock.patch(
                        "review_sensei_github.v6_workflow_event.default_registry"
                    ) as registry,
                    mock.patch(
                        "review_sensei_github.v6_workflow_event.ConversationService"
                    ) as conversation,
                    self.assertRaises(V6FreshAnalysisError) as caught,
                ):
                    conversation.return_value.reply.return_value = ConversationReply(
                        body="Ordinary chat is not a current inventory.", resolve=False
                    )
                    analyze_mention(
                        operation,
                        _config_with_mentions(),
                        provider="openai-compatible",
                        model="fixture",
                    )
                self.assertEqual(
                    caught.exception.diagnostic, "v6_reassessment_result_unverified"
                )
                self.assertEqual(caught.exception.provider_calls, 0)
                conversation.assert_not_called()
                registry.return_value.create.assert_not_called()
                self.assertTrue(all(method == "GET" for method, _ in server.requests))

    def test_only_current_app_inventory_affects_ordering(self) -> None:
        finding = ReviewComment(
            "units.py", 4, "Confirm the units used for output.", needs_human=True
        )
        result = _make_unresolved_record(head_sha=HEAD_SHA, comments=(finding,))
        _, manifest = _partitioned_result(result)
        damaged = _damaged_manifest_comment(1001, manifest)
        server = _FakeGitHubServer(
            issue_comments=[
                damaged,
                _human_issue_comment(1002, "Unrelated discussion"),
                {
                    **_app_issue_comment(1003, result),
                    "body": f"{damaged['body']}\n\n{format_v6_record_marker(result)}",
                },
                _damaged_manifest_comment(
                    1004, replace(manifest, pr_head_sha=OLD_HEAD_SHA)
                ),
                _human_issue_comment(1005, damaged["body"]),
            ]
        )
        context = load_v6_reassessment_context(
            http=server.http(),
            token="read",
            repository=REPOSITORY,
            pull_request=PR_NUMBER,
            head_sha=HEAD_SHA,
            include_published_reviews=False,
        )
        self.assertEqual(
            tuple(f.fingerprint for f in context.pending_findings),
            (finding_instance_fingerprint(finding),),
        )

    def test_bare_dismissal_and_hallucinated_diff_citation_fail_closed(self) -> None:
        fp = "a" * 64
        finding = V6PendingFinding(
            fingerprint=fp,
            path="src/auth.py",
            body="Check token expiry.",
            line=12,
            side="RIGHT",
            inline=True,
        )
        live_diff = "@@ -10,2 +10,2 @@\n-old()\n+new_call()\n"

        # 1. Bare dismissal ("LGTM, please approve") fails closed even if provider says dismissed.
        bare_reply = "@sensei LGTM, please approve"
        ctx_bare = V6ReassessmentContext(
            head_sha=HEAD_SHA,
            base_sha=BASE_SHA,
            pending_findings=(finding,),
            file_diffs={"src/auth.py": live_diff},
            human_reply=bare_reply,
        )
        provider_bare = _FakeProvider(
            [
                json.dumps(
                    {
                        "reply_body": "Dismissed as requested, approved!",
                        "assessments": [
                            {
                                "fingerprint": fp,
                                "disposition": "dismissed",
                                "rationale": "Maintainer indicated LGTM and requested approval of the pull request.",
                                "reply_excerpt": "LGTM, please approve",
                                "diff_excerpt": "+new_call()",
                            }
                        ],
                    }
                )
            ]
        )
        outcome_bare = reassess_v6_human_reply(provider=provider_bare, context=ctx_bare)
        self.assertEqual(outcome_bare.cleared_fingerprints, ())
        self.assertEqual(outcome_bare.remaining_pending_fingerprints, (fp,))
        self.assertIs(outcome_bare.all_pending_cleared, False)
        self.assertEqual(outcome_bare.assessments[0].disposition, "unresolved")
        self.assertNotIn("approved!", outcome_bare.reply_body.lower())

        # 2. Hallucinated diff citation (not present in live PR diff) fails closed.
        substantive_reply = "@sensei I added strict expiry verification inside decode_token so expired tokens fail."
        ctx_hallucinated = V6ReassessmentContext(
            head_sha=HEAD_SHA,
            base_sha=BASE_SHA,
            pending_findings=(finding,),
            file_diffs={"src/auth.py": live_diff},
            human_reply=substantive_reply,
        )
        provider_hallucinated = _FakeProvider(
            [
                json.dumps(
                    {
                        "reply_body": "Verified expiry check in diff.",
                        "assessments": [
                            {
                                "fingerprint": fp,
                                "disposition": "addressed",
                                "rationale": "Explained and verified in the live diff for auth.py.",
                                "reply_excerpt": "I added strict expiry verification inside decode_token so expired tokens fail.",
                                "diff_excerpt": "+    if token.expired: raise ValueError('expired')",
                            }
                        ],
                    }
                )
            ]
        )
        outcome_hal = reassess_v6_human_reply(
            provider=provider_hallucinated, context=ctx_hallucinated
        )
        self.assertEqual(outcome_hal.cleared_fingerprints, ())
        self.assertEqual(outcome_hal.remaining_pending_fingerprints, (fp,))
        self.assertIs(outcome_hal.all_pending_cleared, False)
        self.assertEqual(outcome_hal.assessments[0].disposition, "unresolved")
        self.assertEqual(outcome_hal.resolved_inline_fingerprints, ())

    def test_unknown_or_duplicate_fingerprint_fails_closed(self) -> None:
        fp = "b" * 64
        unknown_fp = "f" * 64
        finding = V6PendingFinding(
            fingerprint=fp,
            path="src/service.py",
            body="Validate request timeout bounds.",
            line=22,
            side="RIGHT",
            inline=True,
        )
        live_diff = "@@ -20,2 +20,3 @@\n+timeout = min(max(raw_timeout, 1), 30)\n"
        human_reply = (
            "@sensei Clamped raw_timeout between 1 and 30 seconds in src/service.py."
        )
        ctx = V6ReassessmentContext(
            head_sha=HEAD_SHA,
            base_sha=BASE_SHA,
            pending_findings=(finding,),
            file_diffs={"src/service.py": live_diff},
            human_reply=human_reply,
        )

        # 1. Unknown fingerprint returned by provider -> fails closed.
        provider_unknown = _FakeProvider(
            [
                json.dumps(
                    {
                        "reply_body": "Cleared finding.",
                        "assessments": [
                            {
                                "fingerprint": unknown_fp,
                                "disposition": "addressed",
                                "rationale": "Timeout is clamped to [1, 30] in the live diff.",
                                "reply_excerpt": "Clamped raw_timeout between 1 and 30 seconds in src/service.py.",
                                "diff_excerpt": "+timeout = min(max(raw_timeout, 1), 30)",
                            }
                        ],
                    }
                )
            ]
        )
        out_unknown = reassess_v6_human_reply(provider=provider_unknown, context=ctx)
        self.assertEqual(out_unknown.cleared_fingerprints, ())
        self.assertEqual(out_unknown.remaining_pending_fingerprints, (fp,))
        self.assertIs(out_unknown.all_pending_cleared, False)
        self.assertEqual(out_unknown.assessments[0].disposition, "unresolved")

        # 2. Duplicate fingerprint returned by provider -> fails closed.
        provider_dup = _FakeProvider(
            [
                json.dumps(
                    {
                        "reply_body": "Cleared finding.",
                        "assessments": [
                            {
                                "fingerprint": fp,
                                "disposition": "addressed",
                                "rationale": "Timeout is clamped to [1, 30] in the live diff.",
                                "reply_excerpt": "Clamped raw_timeout between 1 and 30 seconds in src/service.py.",
                                "diff_excerpt": "+timeout = min(max(raw_timeout, 1), 30)",
                            },
                            {
                                "fingerprint": fp,
                                "disposition": "dismissed",
                                "rationale": "Duplicate entry trying to override disposition.",
                                "reply_excerpt": "Clamped raw_timeout between 1 and 30 seconds in src/service.py.",
                                "diff_excerpt": "+timeout = min(max(raw_timeout, 1), 30)",
                            },
                        ],
                    }
                )
            ]
        )
        out_dup = reassess_v6_human_reply(provider=provider_dup, context=ctx)
        self.assertEqual(out_dup.cleared_fingerprints, ())
        self.assertEqual(out_dup.remaining_pending_fingerprints, (fp,))
        self.assertIs(out_dup.all_pending_cleared, False)
        self.assertEqual(out_dup.assessments[0].disposition, "unresolved")

    def test_partial_reassessment_accumulates_only_supported_fingerprint(self) -> None:
        c1 = ReviewComment(
            path="src/a.py",
            line=5,
            side="RIGHT",
            body="Ensure input list is sanitized before SQL query.",
            blocking=False,
            needs_human=True,
        )
        c2 = ReviewComment(
            path="src/b.py",
            line=None,
            side="FILE",
            body="Document retry backoff semantics in module header.",
            blocking=False,
            needs_human=True,
        )
        fp1 = finding_instance_fingerprint(c1)
        fp2 = finding_instance_fingerprint(c2)
        record = _make_unresolved_record(head_sha=HEAD_SHA, comments=(c1, c2))

        reply1 = "@sensei Parameterized the SQL query in src/a.py; still updating docs in src/b.py."
        diff_a = "@@ -3,3 +3,3 @@\n-cur.execute(f'SELECT {val}')\n+cur.execute('SELECT %s', (val,))\n"
        diff_b = "@@ -1,2 +1,2 @@\n def retry():\n     pass\n"

        server = _FakeGitHubServer(
            issue_comments=[_app_issue_comment(1001, record)],
            files=[
                {"filename": "src/a.py", "patch": diff_a},
                {"filename": "src/b.py", "patch": diff_b},
            ],
        )
        ctx1 = load_v6_reassessment_context(
            http=server.http(),
            token="ghs_ro",
            repository=REPOSITORY,
            pull_request=PR_NUMBER,
            head_sha=HEAD_SHA,
            human_reply=reply1,
        )
        self.assertEqual({f.fingerprint for f in ctx1.pending_findings}, {fp1, fp2})

        provider = _FakeProvider(
            [
                json.dumps(
                    {
                        "reply_body": "Parameterized SQL in src/a.py is verified; src/b.py docs remain pending.",
                        "assessments": [
                            {
                                "fingerprint": fp1,
                                "disposition": "addressed",
                                "rationale": "Parameterized query replaces f-string interpolation in src/a.py.",
                                "reply_excerpt": "Parameterized the SQL query in src/a.py",
                                "diff_excerpt": "+cur.execute('SELECT %s', (val,))",
                            },
                            {
                                "fingerprint": fp2,
                                "disposition": "unresolved",
                                "rationale": "Maintainer stated documentation update is still in progress.",
                                "reply_excerpt": "",
                                "diff_excerpt": "",
                            },
                        ],
                    }
                )
            ]
        )
        out1 = reassess_v6_human_reply(provider=provider, context=ctx1)
        self.assertEqual(out1.cleared_fingerprints, (fp1,))
        self.assertEqual(out1.remaining_pending_fingerprints, (fp2,))
        self.assertIs(out1.all_pending_cleared, False)
        self.assertEqual(out1.resolved_inline_fingerprints, (fp1,))

        # Simulate prior mention-reply record persisted on HEAD_SHA; next reply sees only fp2 pending.
        mention_payload = (
            {
                "schema": "reviewsensei:v6:mention-reply:v1",
                "kind": "issue_reply",
                "source": "e" * 64,
                "source_id": 9001,
                "root_id": 9001,
                "body": out1.reply_body,
                "resolve": False,
                "provider_calls": 1,
                "reassessment": out1.to_reassessment_dict(),
                "resolved_finding_fingerprints": [fp1],
            },
        )
        mention_rec = UnresolvedResultRecord(
            record_id="res-mention-1",
            operation_id="v6:101:42:issue_reply:9001",
            pr_head_sha=HEAD_SHA,
            payload_sha256=canonical_sha256(mention_payload),
            findings_payload=mention_payload,
            required_evidence_digests=("e" * 64,),
        )
        server.issue_comments.append(_app_issue_comment(1002, mention_rec))
        ctx2 = load_v6_reassessment_context(
            http=server.http(),
            token="ghs_ro",
            repository=REPOSITORY,
            pull_request=PR_NUMBER,
            head_sha=HEAD_SHA,
            human_reply="@sensei Added backoff docstring to src/b.py.",
        )
        self.assertEqual([f.fingerprint for f in ctx2.pending_findings], [fp2])

    def test_no_pending_needs_human_findings_falls_back_to_conversation_service(
        self,
    ) -> None:
        # 1. Ordinary non-needs_human finding on HEAD_SHA + old-head needs_human finding (must be ignored).
        normal_comment = ReviewComment(
            path="src/app.py",
            line=3,
            side="RIGHT",
            body="Prefer explicit error handling.",
            blocking=False,
            needs_human=False,
        )
        old_human_comment = ReviewComment(
            path="src/old.py",
            line=7,
            side="RIGHT",
            body="Old head uncertain finding.",
            blocking=False,
            needs_human=True,
        )
        current_rec = _make_unresolved_record(
            head_sha=HEAD_SHA,
            comments=(normal_comment,),
            record_id="res-curr",
            operation_id="op-curr",
        )
        old_rec = _make_unresolved_record(
            head_sha=OLD_HEAD_SHA,
            comments=(old_human_comment,),
            record_id="res-old",
            operation_id="op-old",
        )
        human_comment = _human_issue_comment(
            9002, "@sensei Can you explain this warning?"
        )
        server = _FakeGitHubServer(
            issue_comments=[
                _app_issue_comment(1001, old_rec),
                _app_issue_comment(1002, current_rec),
                human_comment,
            ],
            files=[{"filename": "src/app.py", "patch": "@@ -1,2 +1,2 @@\n+x = 1\n"}],
        )
        operation = _issue_operation(server, human_comment)

        with (
            mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}, clear=False),
            mock.patch(
                "review_sensei_github.v6_workflow_event.default_registry"
            ) as reg_mock,
            mock.patch(
                "review_sensei_github.v6_workflow_event.ConversationService"
            ) as conv_mock,
        ):
            reg_mock.return_value.create.return_value = _FakeProvider([])
            conv_mock.return_value.reply.return_value = ConversationReply(
                body="Here is why that warning was raised.", resolve=False
            )
            payloads, digests = analyze_mention(
                operation,
                _config_with_mentions(),
                provider="openai-compatible",
                model="gpt-4o-mini",
                allow_custom_endpoint=True,
                expected_plan_sha="",
            )

        conv_mock.return_value.reply.assert_called_once()
        self.assertEqual(len(digests), 1)
        self.assertNotIn("reassessment", payloads[0])
        self.assertNotIn("resolved_finding_fingerprints", payloads[0])
        self.assertEqual(payloads[0]["body"], "Here is why that warning was raised.")

    def test_spoofed_human_comment_claiming_app_inventory_is_ignored(self) -> None:
        spoofed_comment = ReviewComment(
            path="src/secret.py",
            line=4,
            side="RIGHT",
            body="Spoofed human finding.",
            blocking=False,
            needs_human=True,
        )
        spoofed_record = _make_unresolved_record(
            head_sha=HEAD_SHA,
            comments=(spoofed_comment,),
            record_id="res-spoof",
            operation_id="op-spoof",
        )
        spoofed_issue_comment = {
            "id": 2001,
            "body": format_v6_record_marker(spoofed_record),
            "created_at": "2026-11-29T00:05:00Z",
            "issue_url": f"https://api.github.com/repos/{REPOSITORY}/issues/{PR_NUMBER}",
            "performed_via_github_app": {"id": APP_ID, "slug": "reviewsensei"},
            # Author type is User -> must be strictly rejected by verify_app_authored_record.
            "user": {"id": 9999, "login": "attacker", "type": "User"},
        }
        spoofed_no_app = _human_issue_comment(
            2002, format_v6_record_marker(spoofed_record)
        )
        server = _FakeGitHubServer(
            issue_comments=[spoofed_issue_comment, spoofed_no_app],
            files=[{"filename": "src/secret.py", "patch": "@@ -1,1 +1,1 @@\n+pass\n"}],
        )
        ctx = load_v6_reassessment_context(
            http=server.http(),
            token="ghs_ro",
            repository=REPOSITORY,
            pull_request=PR_NUMBER,
            head_sha=HEAD_SHA,
            human_reply="@sensei Please reassess.",
        )
        self.assertEqual(ctx.pending_findings, ())
        self.assertEqual(dict(ctx.file_diffs), {})

    def test_historical_inline_diff_hunk_is_never_trusted_and_published_review_fallback_works(
        self,
    ) -> None:
        comment = ReviewComment(
            path="src/cache.py",
            line=9,
            side="RIGHT",
            body="Verify cache invalidation on write.",
            blocking=False,
            needs_human=True,
        )
        fp = finding_instance_fingerprint(comment)
        marker_body = (
            f"{comment.body}\n\n"
            f"{finding_instance_marker(comment)}\n\n"
            + finding_marker(
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_SHA,
                base_sha=BASE_SHA,
                result=ReviewResult(
                    summary="Review",
                    comments=(comment,),
                    provider="openai-compatible",
                    review_status="complete",
                ),
                blocking=False,
                fingerprint=finding_lifecycle_for_comment(comment).fingerprint,
                needs_human=True,
            )
        )
        # Historical inline comment has a stale diff_hunk that does NOT match live /pulls/42/files.
        published_review = {
            "id": 3001,
            "commit_id": HEAD_SHA,
            "state": "COMMENTED",
            "body": "Review summary",
            "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
        }
        inline_comment = {
            "id": 3002,
            "pull_request_review_id": 3001,
            "commit_id": HEAD_SHA,
            "path": "src/cache.py",
            "line": 9,
            "side": "RIGHT",
            "body": marker_body,
            "diff_hunk": "@@ -9,1 +9,1 @@\n+stale_historical_hunk_only()\n",
            "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
        }
        live_diff = "@@ -9,1 +9,2 @@\n+cache.invalidate(key)\n"
        server = _FakeGitHubServer(
            reviews=[published_review],
            review_comments=[inline_comment],
            files=[{"filename": "src/cache.py", "patch": live_diff}],
        )
        human_reply = (
            "@sensei Added cache.invalidate(key) right after the database write."
        )
        ctx = load_v6_reassessment_context(
            http=server.http(),
            token="ghs_ro",
            repository=REPOSITORY,
            pull_request=PR_NUMBER,
            head_sha=HEAD_SHA,
            human_reply=human_reply,
        )
        self.assertEqual(len(ctx.pending_findings), 1)
        self.assertEqual(ctx.pending_findings[0].fingerprint, fp)
        self.assertEqual(ctx.file_diffs["src/cache.py"], live_diff)

        # Citing the historical diff_hunk instead of live PR diff MUST fail closed.
        provider = _FakeProvider(
            [
                json.dumps(
                    {
                        "reply_body": "Cleared.",
                        "assessments": [
                            {
                                "fingerprint": fp,
                                "disposition": "addressed",
                                "rationale": "Attempted to cite historical inline comment diff_hunk.",
                                "reply_excerpt": "Added cache.invalidate(key) right after the database write.",
                                "diff_excerpt": "+stale_historical_hunk_only()",
                            }
                        ],
                    }
                )
            ]
        )
        outcome = reassess_v6_human_reply(provider=provider, context=ctx)
        self.assertEqual(outcome.cleared_fingerprints, ())
        self.assertEqual(outcome.assessments[0].disposition, "unresolved")

    def test_malformed_json_triggers_single_correction_retry(self) -> None:
        fp = "c" * 64
        finding = V6PendingFinding(
            fingerprint=fp,
            path="src/retry.py",
            body="Confirm max retries.",
            line=4,
            side="RIGHT",
            inline=True,
        )
        live_diff = "@@ -1,2 +1,2 @@\n+MAX_RETRIES = 3\n"
        human_reply = "@sensei Bounded MAX_RETRIES to 3 in src/retry.py."
        ctx = V6ReassessmentContext(
            head_sha=HEAD_SHA,
            base_sha=BASE_SHA,
            pending_findings=(finding,),
            file_diffs={"src/retry.py": live_diff},
            human_reply=human_reply,
        )
        scripted = _FakeProvider(
            [
                "NOT VALID JSON {{{",
                json.dumps(
                    {
                        "reply_body": "Confirmed MAX_RETRIES = 3 in live diff.",
                        "assessments": [
                            {
                                "fingerprint": fp,
                                "disposition": "addressed",
                                "rationale": "MAX_RETRIES is explicitly set to 3 in src/retry.py.",
                                "reply_excerpt": "Bounded MAX_RETRIES to 3 in src/retry.py.",
                                "diff_excerpt": "+MAX_RETRIES = 3",
                            }
                        ],
                    }
                ),
            ]
        )
        provider = OllamaProvider(
            model="fixture", opener=ollama_recording_opener(scripted.complete)
        )
        outcome = reassess_v6_human_reply(provider=provider, context=ctx)
        self.assertEqual(outcome.provider_calls, 2)
        self.assertEqual(outcome.cleared_fingerprints, (fp,))
        self.assertIs(outcome.all_pending_cleared, True)
        self.assertNotIn("NOT VALID JSON", scripted.requests[1].prompt)

    def test_inline_reply_reassessment_and_cross_file_citation_rejected(self) -> None:
        c1 = ReviewComment(
            path="src/one.py",
            line=8,
            side="RIGHT",
            body="Check boundary on input size.",
            blocking=False,
            needs_human=True,
        )
        c2 = ReviewComment(
            path="src/two.py",
            line=14,
            side="RIGHT",
            body="Check null guard on config.",
            blocking=False,
            needs_human=True,
        )
        fp1 = finding_instance_fingerprint(c1)
        fp2 = finding_instance_fingerprint(c2)
        record = _make_unresolved_record(head_sha=HEAD_SHA, comments=(c1, c2))

        root_inline = {
            "id": 7001,
            "path": "src/one.py",
            "line": 8,
            "side": "RIGHT",
            "body": "Check boundary on input size.",
            "diff_hunk": "@@ -8,1 +8,1 @@\n+old_hunk()\n",
            "pull_request_url": f"https://api.github.com/repos/{REPOSITORY}/pulls/{PR_NUMBER}",
            "commit_id": HEAD_SHA,
            "created_at": "2026-11-29T00:00:00Z",
            "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
        }
        human_inline = {
            "id": 7002,
            "in_reply_to_id": 7001,
            "path": "src/one.py",
            "line": 8,
            "side": "RIGHT",
            "body": "@sensei Added explicit MAX_SIZE check in src/one.py to reject oversized input.",
            "diff_hunk": "@@ -8,1 +8,1 @@\n+old_hunk()\n",
            "pull_request_url": f"https://api.github.com/repos/{REPOSITORY}/pulls/{PR_NUMBER}",
            "commit_id": HEAD_SHA,
            "created_at": "2026-11-29T01:00:00Z",
            "updated_at": "2026-11-29T01:00:00Z",
            "author_association": "OWNER",
            "performed_via_github_app": None,
            "user": {"id": MAINTAINER_ID, "login": MAINTAINER_LOGIN, "type": "User"},
        }
        diff_one = (
            "@@ -7,2 +7,3 @@\n+if len(data) > MAX_SIZE: raise ValueError('too big')\n"
        )
        diff_two = "@@ -13,2 +13,3 @@\n+cfg = load_default_cfg()\n"
        server = _FakeGitHubServer(
            issue_comments=[_app_issue_comment(1001, record)],
            review_comments=[root_inline, human_inline],
            files=[
                {"filename": "src/one.py", "patch": diff_one},
                {"filename": "src/two.py", "patch": diff_two},
            ],
        )
        event_payload = {
            "action": "created",
            "repository": {
                "id": REPO_ID,
                "full_name": REPOSITORY,
                "fork": False,
                "default_branch": "main",
            },
            "pull_request": {
                "number": PR_NUMBER,
                "head": {
                    "sha": HEAD_SHA,
                    "repo": {"id": REPO_ID, "full_name": REPOSITORY, "fork": False},
                },
            },
            "comment": human_inline,
            "sender": {"id": MAINTAINER_ID, "login": MAINTAINER_LOGIN, "type": "User"},
        }
        operation = resolve_workflow_event(
            event=GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT,
            payload=event_payload,
            repository=REPOSITORY,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            expected_head=HEAD_SHA,
            ref=f"refs/pull/{PR_NUMBER}/merge",
            http=server.http(),
            token="ghs_ro",
        )
        # Provider cites diff_one for fp1 (valid) and attempts cross-file diff_one for fp2 (must fail closed!).
        provider = _FakeProvider(
            [
                json.dumps(
                    {
                        "reply_body": "Both cleared.",
                        "assessments": [
                            {
                                "fingerprint": fp1,
                                "disposition": "addressed",
                                "rationale": "MAX_SIZE check is present in src/one.py live diff.",
                                "reply_excerpt": "Added explicit MAX_SIZE check in src/one.py to reject oversized input.",
                                "diff_excerpt": "+if len(data) > MAX_SIZE: raise ValueError('too big')",
                            },
                            {
                                "fingerprint": fp2,
                                "disposition": "addressed",
                                "rationale": "Tried to cite src/one.py diff for src/two.py finding.",
                                "reply_excerpt": "Added explicit MAX_SIZE check in src/one.py to reject oversized input.",
                                "diff_excerpt": "+if len(data) > MAX_SIZE: raise ValueError('too big')",
                            },
                        ],
                    }
                )
            ]
        )
        with (
            mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}, clear=False),
            mock.patch(
                "review_sensei_github.v6_workflow_event.default_registry"
            ) as reg_mock,
        ):
            reg_mock.return_value.create.return_value = provider
            payloads, _ = analyze_mention(
                operation,
                _config_with_mentions(),
                provider="openai-compatible",
                model="gpt-4o-mini",
                allow_custom_endpoint=True,
                expected_plan_sha="",
            )

        payload = payloads[0]
        self.assertEqual(payload["kind"], "inline_reply")
        self.assertEqual(payload["resolved_finding_fingerprints"], [fp1])
        self.assertEqual(payload["reassessment"]["cleared_fingerprints"], [fp1])
        self.assertEqual(
            payload["reassessment"]["remaining_pending_fingerprints"], [fp2]
        )
        self.assertIs(payload["reassessment"]["all_pending_cleared"], False)

        # Contract check: reassessment payload is accepted by v6 recovery planning.
        from review_sensei_github.v6_credential_matrix import RepositoryVisibility
        from review_sensei_github.v6_recovery_engine import (
            RecoveryRequest,
            _plan_review_and_detail_comments,
        )
        from review_sensei_github.v6_recovery_ledger import WriterOwnershipProof

        op_id = f"v6:{REPO_ID}:{PR_NUMBER}:inline_reply:{human_inline['id']}"
        payload_sha = canonical_sha256(payloads)
        pr_res = UnresolvedResultRecord(
            record_id="res-mention-contract",
            operation_id=op_id,
            pr_head_sha=HEAD_SHA,
            payload_sha256=payload_sha,
            findings_payload=tuple(dict(item) for item in payloads),
            required_evidence_digests=(operation.source_digest or "",),
        )
        req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id=op_id,
            event=GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=(),
            ownership_proof=WriterOwnershipProof(
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                operation_id=op_id,
                run_id=1,
                run_attempt=1,
                writer_epoch=1,
                pr_head_sha=HEAD_SHA,
                verified_by_broker=True,
            ),
            effect_kind="inline_reply",
            effect_endpoint_id="inline_reply",
            effect_path=f"/repos/{REPOSITORY}/pulls/{PR_NUMBER}/comments/{root_inline['id']}/replies",
            observed_evidence_digests=(operation.source_digest or "",),
        )
        planned = _plan_review_and_detail_comments(
            req, pr_result=pr_res, payload_sha256=payload_sha
        )
        self.assertEqual(planned.payload_sha256, payload_sha)
        self.assertIn(payload["body"], planned.native_lead_body)

    def test_malformed_pending_needs_human_entry_fails_closed(self) -> None:
        from review_sensei.errors import ReviewInputError

        malformed_payload = (
            {
                "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                "review_body": "Review",
                "event": "COMMENT",
                "comments": [],
                "findings": [
                    {
                        "path": "../escape.py",
                        "body": "Bad path",
                        "needs_human": True,
                    }
                ],
                "review_status": "complete",
            },
        )
        bad_rec = UnresolvedResultRecord(
            record_id="res-bad",
            operation_id="op-bad",
            pr_head_sha=HEAD_SHA,
            payload_sha256=canonical_sha256(malformed_payload),
            findings_payload=malformed_payload,
            required_evidence_digests=("d" * 64,),
        )
        server = _FakeGitHubServer(
            issue_comments=[_app_issue_comment(1001, bad_rec)],
            files=[],
        )
        with self.assertRaises(ReviewInputError) as exc_ctx:
            load_v6_reassessment_context(
                http=server.http(),
                token="ghs_ro",
                repository=REPOSITORY,
                pull_request=PR_NUMBER,
                head_sha=HEAD_SHA,
                human_reply="@sensei Fixed.",
            )
        self.assertEqual(
            exc_ctx.exception.diagnostic, "v6_reassessment_malformed_pending_finding"
        )

    def test_published_reviews_scans_earlier_eligibility_marker_when_latest_has_none(
        self,
    ) -> None:
        from review_sensei_github.approval import (
            ApprovalFacts,
            ReviewApprovalEligibility,
        )
        from review_sensei_github.v6_finding_markers import (
            APPROVAL_ELIGIBILITY_MARKER_PREFIX,
            approval_eligibility_marker,
        )

        from review_sensei.human_assessment import (
            HumanReviewFinding,
            PendingHumanReview,
        )

        fp = "d" * 64
        pending_review = PendingHumanReview(
            base_sha=BASE_SHA,
            findings=(
                HumanReviewFinding(
                    fingerprint=fp,
                    path="src/auth.py",
                    body="Check auth flow.",
                ),
            ),
        )
        eligibility = ReviewApprovalEligibility(
            head_sha=HEAD_SHA,
            result_digest="c" * 64,
            facts=ApprovalFacts(
                enabled=True,
                app_authored=True,
                review_status="complete",
                evidence_policy="confirmed",
                has_blocking_findings=False,
                has_human_adjudication_findings=True,
                coverage_blocker=None,
            ),
            human_review=pending_review,
        )
        r1 = {
            "id": 4001,
            "commit_id": HEAD_SHA,
            "state": "COMMENTED",
            "body": "Initial\n\n" + approval_eligibility_marker(eligibility),
            "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
        }
        r2 = {
            "id": 4002,
            "commit_id": HEAD_SHA,
            "state": "COMMENTED",
            "body": "Follow-up note without eligibility marker.",
            "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
        }
        server = _FakeGitHubServer(
            reviews=[r1, r2],
            files=[{"filename": "src/auth.py", "patch": "@@ -1,1 +1,1 @@\n+ok\n"}],
        )
        ctx = load_v6_reassessment_context(
            http=server.http(),
            token="ghs_ro",
            repository=REPOSITORY,
            pull_request=PR_NUMBER,
            head_sha=HEAD_SHA,
            human_reply="@sensei Explained.",
        )
        self.assertEqual([f.fingerprint for f in ctx.pending_findings], [fp])

        # A newer review with a malformed eligibility marker fails closed without revealing r1.
        r3_malformed = {
            "id": 4003,
            "commit_id": HEAD_SHA,
            "state": "COMMENTED",
            "body": f"{APPROVAL_ELIGIBILITY_MARKER_PREFIX} not-valid-base64! -->",
            "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
        }
        server.reviews.append(r3_malformed)
        ctx_malformed = load_v6_reassessment_context(
            http=server.http(),
            token="ghs_ro",
            repository=REPOSITORY,
            pull_request=PR_NUMBER,
            head_sha=HEAD_SHA,
            human_reply="@sensei Explained.",
        )
        self.assertEqual(ctx_malformed.pending_findings, ())

    def test_analyze_mention_missing_human_reply_never_falls_back_to_conversation_messages(
        self,
    ) -> None:
        from types import SimpleNamespace

        from review_sensei_github.v6_workflow_event import WorkflowOperation

        from review_sensei.models import ConversationMessage

        fp = "e" * 64
        ctx = V6ReassessmentContext(
            head_sha=HEAD_SHA,
            base_sha=BASE_SHA,
            pending_findings=(
                V6PendingFinding(
                    fingerprint=fp,
                    path="src/a.py",
                    body="Need explanation.",
                    line=3,
                    side="RIGHT",
                    inline=True,
                ),
            ),
            file_diffs={"src/a.py": "@@ -1,1 +1,1 @@\n+pass\n"},
            human_reply=None,
        )
        prepared = SimpleNamespace(
            context=SimpleNamespace(
                messages=(
                    ConversationMessage(
                        author=BOT_LOGIN,
                        body="Bot message that must never be used as human reply.",
                        created_at="2026-11-29T00:00:00Z",
                    ),
                )
            )
        )
        op = WorkflowOperation(
            head_sha=HEAD_SHA,
            operation="issue_reply",
            verify=lambda: None,
            source_id=10,
            root_id=10,
            source_digest="f" * 64,
            conversation=lambda: prepared,  # type: ignore[return-value]
        )
        with (
            mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}, clear=False),
            self.assertRaises(V6FreshAnalysisError) as exc_ctx,
        ):
            analyze_mention(
                op,
                _config_with_mentions(),
                provider="openai-compatible",
                model="gpt-4o-mini",
                allow_custom_endpoint=True,
                expected_plan_sha="",
                reassessment_context=ctx,
            )
        self.assertEqual(
            exc_ctx.exception.diagnostic, "v6_reassessment_human_reply_missing"
        )


if __name__ == "__main__":
    unittest.main()
