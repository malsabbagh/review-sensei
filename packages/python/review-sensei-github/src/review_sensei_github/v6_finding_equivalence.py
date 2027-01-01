"""Bind closed-choice Decision API associations to original threads and current code."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING

from review_sensei.budgets import MAX_TOTAL_OUTPUT_BYTES
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_execution import DecisionExecution
from review_sensei.decision_provider import canonical
from review_sensei.diff import analyze_diff
from review_sensei.errors import ReviewSenseiError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.request_packing import (
    PlannedRequest,
    dispatch_decision,
    pack_decision,
    plan_atomic_batches,
)
from review_sensei.review_decision_contract import (
    ReviewDecisionProvider,
    ReviewDecisionQuestion,
    ReviewDecisionRequest,
)
from review_sensei.sanitization import sanitization_scope

from .v6_exception_policy import verified_open_link_claims
from .v6_finding_history import (
    PriorFinding,
    PriorFindingResolution,
    exact_prior_thread_key,
)

if TYPE_CHECKING:
    from .v6_fresh_analysis import V6FreshAnalysisContext, V6PlannedBatch

_BATCH_SIZE = 6


def _current_excerpt(comment: ReviewComment, batches: Sequence[V6PlannedBatch]) -> str:
    """A line can locate current code. Only the decision model judges equivalence."""
    if comment.line is None or comment.side != "RIGHT":
        return ""
    for batch in batches:
        if comment.path not in batch.paths:
            continue
        for hunk in analyze_diff(batch.diff_text, allow_incomplete=True).hunk_records:
            if hunk.new_path != comment.path:
                continue
            line = comment.line
            if not hunk.new_start <= line < hunk.new_start + hunk.new_count:
                continue
            current = [
                row[1:]
                for row in hunk.text.splitlines()[1:]
                if row.startswith((" ", "+"))
            ]
            index = line - hunk.new_start
            excerpt = "\n".join(current[max(0, index - 2) : index + 3]).strip()
            if (
                10 <= len(excerpt.encode()) <= 512
                and "<!-- reviewsensei:" not in excerpt
                and any(
                    row.strip()
                    and not row.strip().startswith(
                        ("#", "//", "/*", "*", "import ", "from ")
                    )
                    for row in excerpt.splitlines()
                )
            ):
                return excerpt
    return ""


def _association_batches(
    context: V6FreshAnalysisContext,
    comment: ReviewComment,
    new_id: str,
    excerpt: str,
    witnesses: dict[str, str],
    provider: ReviewDecisionProvider,
    work: DecisionExecution,
) -> Iterator[tuple[dict[str, PriorFinding], ReviewDecisionRequest, PlannedRequest]]:
    def admit(
        group: tuple[PriorFinding, ...],
    ) -> tuple[
        tuple[dict[str, PriorFinding], ReviewDecisionRequest, PlannedRequest] | None,
        str | None,
    ]:
        if len(group) > _BATCH_SIZE:
            return None, "comparison_count"
        subjects = {f"old{j}": pf for j, pf in enumerate(group)}
        state = {
            "repository": f"{context.owner}/{context.repo}",
            "pull_request": context.pull_request,
            "head_sha": context.head_sha,
            "new_finding": {
                "id": new_id,
                "path": comment.path,
                "line": comment.line,
                "claim": comment.body,
                "current_code": excerpt,
                "witnesses": witnesses,
            },
            "prior_findings": {
                key: {
                    "id": pf.fingerprint,
                    "instance": pf.instance,
                    "claim": pf.body,
                    "path": pf.path,
                    "line": pf.line,
                    "thread_id": pf.thread_id,
                    "prior_head_sha": pf.prior_head_sha,
                }
                for key, pf in subjects.items()
            },
        }
        try:
            request = ReviewDecisionRequest(
                canonical(state),
                tuple(
                    ReviewDecisionQuestion(
                        key,
                        key,
                        f"Do new_finding and {key} share the same operation, failure, and consequence (not just path/line)? Select its witness from new_finding.witnesses if shown, distinct_operations if clearly different, or uncertain if unshown code/callee leaves it unclear.",
                        (*witnesses, "distinct_operations", "uncertain"),
                    )
                    for key in subjects
                ),
                work.settings.provider or "",
                work.settings.model or "",
            )
            packed = pack_decision(
                provider,
                request,
                window=work.remaining_input_bytes(),
                evidence_ids=tuple(pf.instance for pf in group),
                require_wire=context.request_window_bytes is not None,
            )
        except (ReviewSenseiError, OSError, TypeError, ValueError):
            return None, "comparison_unavailable"
        return (subjects, request, packed), None

    for _, admitted, _ in plan_atomic_batches(context.prior_findings, admit):
        if (
            work.calls >= work.settings.max_calls
            or work.call_limit_reached(decision_api=True)
            or work.remaining_seconds() <= 0
        ):
            break
        # One unavailable candidate cannot establish uniqueness. The caller
        # still requires comparisons against the full original inventory.
        if admitted is not None:
            yield admitted


def assess_associations(
    context: V6FreshAnalysisContext,
    result: ReviewResult,
    verified: Mapping[str, PriorFindingResolution],
    *,
    remaining_calls: int,
    timeout_seconds: float,
    partial_link_only: bool = False,
    tracker: ResourceBudgetTracker | None = None,
    total_input_limit: int | None = None,
    total_output_limit: int = MAX_TOTAL_OUTPUT_BYTES,
) -> tuple[dict[str, PriorFindingResolution], int]:
    prior = context.prior_findings
    if not prior or not result.comments:
        return dict(verified), 0
    exact_verified = {
        key: verified[key]
        for pf in prior
        if (key := exact_prior_thread_key(pf, context.head_sha)) is not None
        and key in verified
    }
    exact_fixed_keys = {
        key for key, res in exact_verified.items() if res.status == "fixed"
    }
    # An unresolved comparison can contradict a proposed fix. It never hides
    # either original obligation or a new finding from the review.
    retained = {
        pf.fingerprint: PriorFindingResolution(
            pf.fingerprint,
            context.head_sha,
            "uncertain",
            "Equivalence to the new findings could not be established uniquely.",
        )
        for pf in prior
    }
    retained.update(exact_verified)
    # Exhaustive matching still compares competitors; link-only mode cannot
    # settle old findings or use a partial-primary/legacy/unknown receipt.
    partial_claims = (
        verified_open_link_claims(result, context.head_sha)
        if partial_link_only
        and context.exception_eligible
        and not context.has_unsupported
        and result.review_status == "partial"
        else frozenset()
    )
    settings = getattr(context.service, "decision_configuration", None)
    provider = getattr(context.service, "decision_provider", None)
    if equivalence := getattr(context, "equivalence", None):
        settings, provider = equivalence
    if (
        (result.review_status != "complete" and not partial_claims)
        or not isinstance(settings, DecisionConfiguration)
        or not settings.enabled
        or provider is None
        or not settings.model
        or (provider.name, provider.model) != (settings.provider, settings.model)
        or settings.model == context.model_name
        or (
            remaining_calls <= 0
            and (tracker is None or tracker.count_decision_api_against_call_limit)
        )
        or timeout_seconds <= 0
    ):
        return retained, 0
    budget = getattr(context.service, "budget", None)
    if not isinstance(budget, ResourceBudget):
        return retained, 0
    if timeout_seconds < 0.001:
        return retained, 0
    tracker = tracker or ResourceBudgetTracker(
        replace(budget, timeout_ms=min(budget.timeout_ms, int(timeout_seconds * 1000)))
    )
    work = DecisionExecution(
        tracker,
        settings,
        min(
            tracker.metered_provider_calls + remaining_calls,
            tracker.budget.max_provider_calls,
        ),
        total_input_limit=total_input_limit,
        total_output_limit=total_output_limit,
    )
    if context.request_window_bytes is not None:
        work.tracker.request_window_bytes = tracker.input_window(
            context.request_window_bytes
        )
    previous = result.decision_pass or {}
    counters = {
        key: previous.get(key, 0)
        for key in (
            "calls",
            "input_bytes",
            "output_bytes",
            "output_reserved",
            "elapsed_ms",
        )
    }
    for key, value in counters.items():
        if type(value) is not int or value < 0:
            return retained, 0
        if key == "elapsed_ms":
            work.started_ms -= value
        else:
            setattr(work, key, value)
    initial_calls = work.calls
    old_counts = Counter(p.fingerprint for p in prior)
    new_counts = Counter(finding_instance_fingerprint(c) for c in result.comments)
    thread_counts = Counter(p.thread_id for p in prior if p.thread_id)
    targets = [pf for pf in prior if old_counts[pf.fingerprint] == 1]
    if not targets:
        return retained, 0
    # A missing comparison cannot make a competing assignment unique.
    distinct: dict[str, set[str]] = defaultdict(set)
    assessed_old: dict[str, set[str]] = defaultdict(set)
    assessed_publications = Counter[str]()
    links: dict[str, list[PriorFindingResolution]] = defaultdict(list)
    claimed = Counter[str]()
    contradicted_exact: set[str] = set()
    for comment in result.comments:
        if work.calls >= settings.max_calls or work.call_limit_reached(
            decision_api=True
        ):
            break
        new_id = finding_instance_fingerprint(comment)
        if new_counts[new_id] != 1:
            continue
        try:
            excerpt = _current_excerpt(comment, context.planned_batches)
        except ReviewSenseiError:
            continue
        # The closed choices bind a positive decision to one concrete line of the
        # supplied current code. A model cannot invent a witness or a target ID.
        witnesses = {
            f"same_at_{index}": line.strip()
            for index, line in enumerate(excerpt.splitlines(), 1)
            if len(line.strip()) >= 10
            and not line.strip().startswith(("#", "//", "/*", "*", "import ", "from "))
        }
        if not witnesses:
            continue
        with sanitization_scope(
            task_id=f"v6-equivalence:{context.head_sha}",
            surface="decision",
        ):
            for subjects, request, packed in _association_batches(
                context, comment, new_id, excerpt, witnesses, provider, work
            ):
                before = work.calls
                try:
                    response = dispatch_decision(
                        provider,
                        request,
                        work,
                        plan=packed,
                        require_wire=context.request_window_bytes is not None,
                        # Association evidence requires one actual debit below.
                        allow_cache=False,
                    )
                    response.validate(request)
                    if (
                        work.calls != before + 1
                        or response.actual_model == context.model_name
                    ):
                        break
                except (ReviewSenseiError, OSError, TypeError, ValueError):
                    continue
                for answer in response.answers:
                    pf = subjects[answer.name]
                    if answer.choice == "uncertain":
                        continue
                    # Each question identifies a publication, not just a concern digest.
                    # A digest collision cannot be a link target, but either original
                    # can contradict a proposed link to a different thread.
                    assessed_publications[new_id] += 1
                    if answer.choice != "distinct_operations":
                        claimed[new_id] += 1
                        exact_key = exact_prior_thread_key(pf, context.head_sha)
                        if exact_key is not None and exact_key in exact_fixed_keys:
                            contradicted_exact.add(exact_key)
                            retained.pop(exact_key, None)
                    if old_counts[pf.fingerprint] != 1:
                        continue
                    assessed_old[pf.fingerprint].add(new_id)
                    if answer.choice == "distinct_operations":
                        distinct[pf.fingerprint].add(new_id)
                    else:
                        links[pf.fingerprint].append(
                            PriorFindingResolution(
                                pf.fingerprint,
                                context.head_sha,
                                "still_present",
                                f"The current operation {witnesses[answer.choice]!r} exhibits the reported failure: {comment.body}",
                                comment.path,
                                excerpt,
                                new_id,
                            )
                        )
    for pf in targets:
        fp = pf.fingerprint
        exact_key = exact_prior_thread_key(pf, context.head_sha)
        if exact_key in exact_fixed_keys and exact_key not in contradicted_exact:
            continue
        # A distinct comparison cannot settle a retained obligation on a partial review.
        if (
            not partial_claims
            and len(distinct[fp]) == len(result.comments)
            and fp in verified
        ):
            retained[fp] = verified[fp]
        elif len(links[fp]) == 1 and len(assessed_old[fp]) == len(result.comments):
            association = links[fp][0]
            linked_id = association.new_finding_id
            if (
                pf.thread_id
                and thread_counts[pf.thread_id] == 1
                and linked_id is not None
                and (not partial_claims or linked_id in partial_claims)
                and claimed[linked_id] == 1
                and assessed_publications[linked_id] == len(prior)
            ):
                retained[fp] = association
    return retained, work.calls - initial_calls
