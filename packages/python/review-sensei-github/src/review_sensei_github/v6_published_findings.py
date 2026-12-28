"""Read the original publication of an open finding, including partial delivery."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import replace
from typing import Any

from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.errors import ReviewInputError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.presentation import render_markdown_finding

from .thread_resolution import graphql_app_author
from .v6_credential_matrix import GitHubEventKind, RepositoryVisibility
from .v6_finding_history import (
    PriorFinding,
    _reconstruct_partitioned_unresolved_record,
    fixed_prior_rows,
)
from .v6_finding_markers import finding_publication_scope
from .v6_fresh_analysis import (
    require_classified_review_findings,
    serialize_v6_finding,
    v6_inline_comment_body,
)
from .v6_post_delivery import (
    _complete_visible_review_details,
    _completed_effect_id,
    _completed_finding_review,
    _has_detail_records,
    _owned_native_review,
    _receipted_inline_findings,
    _reconstruct_review_result,
    _review_intent_bot_id,
    _ReviewEvidence,
    _scan_review_threads,
)
from .v6_recovery_engine import (
    _effect_tag,
    _format_overflow_finding_section,
    confirmed_continued_review_body,
)
from .v6_recovery_ledger import (
    CompletionReceiptRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_comment,
    format_v6_record_marker,
    verify_app_authored_record,
)
from .v6_review_details import verified_detail_count
from .v6_review_presentation import (
    ICON_SECTION_BREAK,
    PLAIN_SECTION_BREAK,
    ReviewStyle,
    github_markdown_finding,
)
from .v6_transport import DualCredentialGitHubClient

_DETAIL_HEADER = re.compile(r"## ReviewSensei Detail \(([1-9]\d*)/([1-9]\d*)\)\n\n")


def _confirmed_detail_text(
    record: UnresolvedResultRecord,
    records: Sequence[V6LedgerRecord],
    comments: Mapping[int, str],
    path: str,
) -> list[str]:
    """A detail has its own intent/receipt, even if its parent review never lands."""
    bodies = []
    for receipt in records:
        if not isinstance(receipt, CompletionReceiptRecord):
            continue
        prefix = f"{record.operation_id}:detail:"
        if not receipt.operation_id.startswith(prefix):
            continue
        effect = _completed_effect_id(
            records,
            receipt.operation_id,
            record.pr_head_sha,
            receipt.payload_sha256,
            "issue_comment",
            path,
        )
        body = comments.get(effect) if effect is not None else None
        if (
            body
            and verified_detail_count(
                body,
                operation_id=receipt.operation_id,
                head_sha=record.pr_head_sha,
                payload_sha256=receipt.payload_sha256,
            )
            is not None
        ):
            bodies.append(
                (
                    int(receipt.operation_id.rsplit(":", 1)[1]),
                    body.rpartition("\n\n")[0],
                )
            )
    return [body for _, body in sorted(bodies)]


def _original_threads(
    nodes: Sequence[Mapping[str, Any]],
    originals: Mapping[tuple[str, int, str, str], ReviewComment | None],
    review_id: int | None,
    origin: str,
    login: str,
) -> dict[str, list[Mapping[str, Any]]]:
    threads: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for node in nodes:
        comments = node.get("comments")
        roots = comments.get("nodes") if isinstance(comments, Mapping) else None
        if (
            not isinstance(roots, list)
            or not roots
            or not isinstance(roots[0], Mapping)
        ):
            raise ReviewInputError(
                "Missing prior thread root.", diagnostic="v6_prior_threads_unverified"
            )
        root = roots[0]
        if not graphql_app_author(root.get("author"), login):
            continue
        parent, original = root.get("pullRequestReview"), root.get("originalCommit")
        commit = parent.get("commit") if isinstance(parent, Mapping) else None
        if not (
            isinstance(parent, Mapping)
            and parent.get("databaseId") == review_id
            and isinstance(commit, Mapping)
            and commit.get("oid") == origin
            and isinstance(original, Mapping)
            and original.get("oid") == origin
        ):
            continue
        path, line, side, body = (
            node.get("path"),
            node.get("originalLine"),
            node.get("diffSide"),
            root.get("body"),
        )
        if (
            isinstance(path, str)
            and type(line) is int
            and isinstance(side, str)
            and isinstance(body, str)
        ):
            finding = originals.get((path, line, side, body))
            if finding is not None:
                threads[finding_instance_fingerprint(finding)].append(node)
    return threads


def _in_overflow(
    comment: ReviewComment,
    review: ReviewResult,
    native_rows: Sequence[Mapping[str, Any]],
    sections: set[str],
    repository_id: int | None,
    pull_request: int,
    origin: str,
    *,
    style: ReviewStyle = ReviewStyle.PLAIN,
) -> bool:
    for index, raw in enumerate(native_rows):
        if not isinstance(raw, Mapping) or (
            raw.get("path"),
            raw.get("line"),
            raw.get("side"),
        ) != (comment.path, comment.line, comment.side):
            continue
        scope = finding_publication_scope(raw.get("body"))
        if scope and scope[:3] != (repository_id, pull_request, origin):
            continue
        if raw.get("body") == v6_inline_comment_body(
            comment, review, scope[:4] if scope else None, style=style
        ):
            if _format_overflow_finding_section(index, raw).rstrip() in sections:
                return True
    return False


def published_prior_findings(
    *,
    owner: str,
    repo: str,
    repository_id: int | None,
    pull_request: int,
    head_sha: str,
    read_client: DualCredentialGitHubClient,
    read_collection: Callable[[str, str], list[Mapping[str, Any]]],
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    now: float,
    app_id: int | None,
    bot_login: str | None,
    bot_user_id: int | None,
    resolved_out: list[PriorFinding] | None = None,
) -> tuple[str | None, tuple[PriorFinding, ...]]:
    repository = f"{owner}/{repo}"
    root_path = f"/repos/{repository}"
    detail_path = f"{root_path}/issues/{pull_request}/comments"
    review_path = f"{root_path}/pulls/{pull_request}/reviews"
    comments = read_collection("pr_issue_comments", detail_path)
    physical_parts: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    records: list[V6LedgerRecord] = []
    detail_bodies: dict[int, str] = {}
    for item in comments:
        body = item.get("body")
        if not isinstance(body, str) or not verify_app_authored_record(
            item,
            expected_app_id=app_id,
            expected_bot_login=bot_login,
            expected_bot_user_id=bot_user_id,
        ):
            continue
        if body.startswith("<!-- reviewsensei:v6:record "):
            markers = extract_v6_record_markers(body, strict=False)
            if len(markers) == 1 and (
                body == format_v6_record_marker(markers[0])
                or body == format_v6_record_comment(markers[0])
            ):
                record = markers[0]
                records.append(record)
                cid = item.get("id")
                if (
                    isinstance(record, ResultPartRecord)
                    and type(cid) is int
                    and cid > 0
                ):
                    physical_parts[
                        record.operation_id, record.payload_sha256, record.record_id
                    ].append(cid)
        elif type(item.get("id")) is int and _DETAIL_HEADER.match(body):
            detail_bodies[item["id"]] = body

    if not any(isinstance(r, CompletionReceiptRecord) for r in records):
        return None, ()
    results: list[UnresolvedResultRecord] = []
    parts = [r for r in records if isinstance(r, ResultPartRecord)]
    invalid_manifests: set[tuple[str, str, str]] = set()
    admitted_manifests: Counter[tuple[str, str, str]] = Counter()
    for record in records:
        if isinstance(record, UnresolvedResultRecord):
            results.append(record)
        elif isinstance(record, ResultManifestRecord):
            restored = _reconstruct_partitioned_unresolved_record(
                owner=owner,
                repo=repo,
                pull_request=pull_request,
                manifest_rec=record,
                result_parts=parts,
                physical_parts=physical_parts,
                repository_id=repository_id,
                expected_app_id=app_id,
            )
            if restored is not None:
                admitted_manifests[
                    record.operation_id, record.pr_head_sha, record.payload_sha256
                ] += 1
                results.append(restored)
            else:
                invalid_manifests.add(
                    (record.operation_id, record.pr_head_sha, record.payload_sha256)
                )

    # A receipt is not the baseline itself. Only enforce this for operations
    # which actually declare a partitioned result and published a native review.
    # An abandoned staging attempt or an untracked historical review cannot
    # block the new head.
    declared = {
        (r.operation_id, r.pr_head_sha, r.payload_sha256)
        for r in records
        if isinstance(r, (ResultPartRecord, ResultManifestRecord))
        and r.pr_head_sha != head_sha
    }
    by_op = Counter(r.operation_id for r in results)
    for op, origin, digest in declared:
        if (
            (op, origin, digest) in invalid_manifests
            or admitted_manifests[op, origin, digest] != 1
            or by_op[op] != 1
        ) and _completed_effect_id(
            records, op, origin, digest, "pr_review_publish", review_path
        ) is not None:
            raise ReviewInputError(
                "A published prior review's finding inventory could not be verified.",
                diagnostic="v6_prior_inventory_unverified",
            )

    login = bot_login or "reviewsensei[bot]"
    reviews: dict[int, Mapping[str, Any]] | None = None
    evidence: _ReviewEvidence | None = None
    nodes: list[Mapping[str, Any]] | None = None
    active: dict[tuple[str, str, str | None], PriorFinding] = {}
    resolved_threads: dict[tuple[str, str, str], PriorFinding] = {}
    published_threads: dict[tuple[str, str, str], str] = {}
    body_fixes: set[tuple[str, str, str]] = set()
    linked: list[tuple[Mapping[str, Any], str, PriorFinding]] = []
    latest: str | None = None
    for result in results:
        origin = result.pr_head_sha
        if (
            origin == head_sha
            or by_op[result.operation_id] != 1
            or canonical_sha256(result.findings_payload) != result.payload_sha256
            or len(result.findings_payload) != 1
        ):
            continue
        env = result.findings_payload[0]
        completed = _completed_finding_review(records, result, review_path)
        review_id = completed[0] if completed else None
        details = (
            _confirmed_detail_text(result, records, detail_bodies, detail_path)
            if detail_bodies
            else []
        )
        native = None
        if completed is not None:
            if reviews is None:
                rows = read_collection("pr_reviews", review_path)
                reviews = {r["id"]: r for r in rows if type(r.get("id")) is int}
                if len(reviews) == len(rows):
                    evidence = _ReviewEvidence(
                        repository=repository,
                        repository_id=repository_id or 0,
                        pull_request=pull_request,
                        head_sha=head_sha,
                        app_id=app_id,
                        app_slug=login,
                        configured_bot_id=bot_user_id,
                        expected_bot_login=bot_login,
                        fetch_comments=lambda: comments,
                        fetch_reviews=lambda: rows,
                    )
            candidate = reviews.get(completed[0])
            if (
                candidate
                and _owned_native_review(
                    candidate,
                    app_id,
                    login,
                    bot_user_id
                    or _review_intent_bot_id(
                        comments,
                        app_id=app_id,
                        bot_login=login,
                        review_path=review_path,
                        head_sha=origin,
                    ),
                )
                and candidate.get("commit_id") == origin
                and candidate.get("state") == completed[1].finding_review_state
                and (
                    str(candidate.get("body") or "")
                    .rstrip()
                    .endswith(_effect_tag(result.operation_id, result.payload_sha256))
                )
            ):
                native = candidate
        if (
            native is None
            and review_id is not None
            and _has_detail_records(records, result.operation_id)
        ):
            raise ReviewInputError(
                "The native review for a completed prior continuation set is missing or unverified.",
                diagnostic="v6_prior_inventory_unverified",
            )
        if native is None and not details:
            continue
        review, valid = _reconstruct_review_result(result.findings_payload)
        if not valid:
            continue
        require_classified_review_findings(env)
        latest = origin
        if native is not None:
            if not _complete_visible_review_details(
                record=result,
                review=native,
                records=records,
                comments=comments,
                repository=repository,
                pull_request=pull_request,
                app_id=app_id,
                bot_login=bot_login,
                bot_user_id=bot_user_id,
            ):
                raise ReviewInputError(
                    "A published prior review's visible continuations could not be verified.",
                    diagnostic="v6_prior_inventory_unverified",
                )
            for fixed in fixed_prior_rows(env, origin).values():
                # A native thread stays active until GitHub confirms its resolution.
                if fixed.get("thread_id") is None:
                    body_fixes.add(
                        (
                            fixed["prior_head_sha"],
                            fixed["instance"],
                            fixed["fingerprint"],
                        )
                    )
        # Strip the writer's tag before matching whole classified display rows.
        native_text = (
            str(native["body"])
            .rstrip()
            .removesuffix(_effect_tag(result.operation_id, result.payload_sha256))
            .rstrip()
            if native
            else ""
        )
        published_text = [*details, native_text]
        if details and native is not None:
            if logical := confirmed_continued_review_body(result, native_text, details):
                published_text.append(logical)
        style = ReviewStyle.from_envelope(env)
        section_break = (
            ICON_SECTION_BREAK if style is ReviewStyle.METADATA else PLAIN_SECTION_BREAK
        )
        sections = {
            section.rstrip()
            for body in published_text
            for part in body.split("\n\n---\n\n")
            for section in section_break.split(part)
        }
        threads: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        if native is not None and env.get("comments"):
            if nodes is None:
                nodes = _scan_review_threads(
                    read_client,
                    owner=owner,
                    repo=repo,
                    pull_request=pull_request,
                    event=event,
                    visibility=visibility,
                    granted_scopes=granted_scopes,
                    now_epoch=now,
                    expected_head=head_sha,
                )
                if nodes is None:
                    raise ReviewInputError(
                        "Prior thread inventory is incomplete.",
                        diagnostic="v6_prior_threads_unverified",
                    )
            originals = _receipted_inline_findings(
                repository=repository,
                repository_id=repository_id or 0,
                pull_request=pull_request,
                review=native,
                records=records,
                comments=comments,
                expected_app_id=app_id,
                expected_bot_login=bot_login,
                expected_bot_user_id=bot_user_id,
            )
            threads = _original_threads(nodes, originals, review_id, origin, login)
        native_rows = env.get("comments") or []
        associations: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        for row in env.get("prior_finding_dispositions", ()):
            if (
                isinstance(row, Mapping)
                and row.get("head_sha") == origin
                and row.get("status") == "still_present"
                and isinstance(row.get("new_finding_id"), str)
                and isinstance(row.get("thread_id"), str)
                and row.get("evidence_excerpt")
                and row.get("reason")
            ):
                associations[row["new_finding_id"]].append(row)
        render_row = (
            github_markdown_finding
            if style is ReviewStyle.METADATA
            else render_markdown_finding
        )
        for comment in review.comments:
            instance = finding_instance_fingerprint(comment)
            pf = PriorFinding.from_mapping(
                {
                    **serialize_v6_finding(comment),
                    "fingerprint": finding_lifecycle_for_comment(comment).fingerprint,
                },
                prior_head_sha=origin,
            )
            if pf is None:
                continue
            matches = threads.get(instance, [])
            if matches:
                open_matches = [
                    node for node in matches if node.get("isResolved") is False
                ]
                thread_id = (
                    open_matches[0].get("id") if len(open_matches) == 1 else None
                )
                if (
                    len(open_matches) == 1
                    and isinstance(thread_id, str)
                    and thread_id.strip()
                    and evidence is not None
                    and review_id is not None
                    and not pf.needs_human
                    and review.review_status == "partial"
                    and evidence.superseded_partial(
                        review_id, instance, thread_id=thread_id
                    )
                ):
                    continue
                for node in matches:
                    published_threads[origin, instance, node["id"]] = pf.fingerprint
                    if node["isResolved"] is False:
                        active[origin, instance, node["id"]] = replace(
                            pf, thread_id=node["id"]
                        )
                    elif node["isResolved"] is True:
                        resolved_threads[origin, instance, node["id"]] = replace(
                            pf, thread_id=node["id"]
                        )
            elif render_row(comment).rstrip() in sections or _in_overflow(
                comment,
                review,
                native_rows,
                sections,
                repository_id,
                pull_request,
                origin,
                style=style,
            ):
                active[origin, instance, None] = pf
                if len(associations[instance]) == 1 and native is not None:
                    linked.append((associations[instance][0], origin, pf))
            elif native is not None and details:
                # Bare staged rows are not publication evidence. A parent that
                # completed a split review must not silently lose an obligation
                # if its row cannot be proved in the authenticated display.
                raise ReviewInputError(
                    "Not every finding in the published prior inventory can be verified.",
                    diagnostic="v6_prior_inventory_unverified",
                )

    for row, origin, current in linked:
        original_head, original_instance, thread = (
            row.get("prior_head_sha"),
            row.get("instance"),
            row.get("thread_id"),
        )
        if not (
            isinstance(original_head, str)
            and isinstance(original_instance, str)
            and isinstance(thread, str)
        ):
            continue
        key = (original_head, original_instance, thread)
        if key not in published_threads or published_threads[key] != row.get(
            "fingerprint"
        ):
            continue
        active.pop((origin, current.instance, None), None)
        if target := active.get(key):
            active[key] = replace(
                target,
                effective_blocking=target.blocks_approval or current.blocks_approval,
                needs_human=target.needs_human or current.needs_human,
            )

    # All active rows come from earlier heads. Accepting risk on one of
    # those heads is not proof of a fix on this one. Leave current-head
    # dispositions to delivery and retire body rows only on verified fixes.
    for fixed_head, fixed_instance, fingerprint in body_fixes:
        finding = active.get((fixed_head, fixed_instance, None))
        if finding and not finding.needs_human and finding.fingerprint == fingerprint:
            active.pop((fixed_head, fixed_instance, None))
    if resolved_out is not None:
        resolved_out.extend(
            pf for key, pf in resolved_threads.items() if key not in active
        )
    return latest, tuple(active.values())
