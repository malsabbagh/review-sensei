"""One stable ReviewSensei check-run gate bound to the App and reviewed head."""

from __future__ import annotations

from dataclasses import dataclass

from review_sensei.configuration import REVIEW_POLICIES
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewResult
from review_sensei.review_verdict import ReviewVerdict

from .approval import has_blocking_findings, has_human_adjudication_findings
from .approval import has_uncertain_findings as _result_has_uncertain_findings

REVIEW_CHECK_NAME = "ReviewSensei"
REVIEW_CHECK_EXTERNAL_ID = "reviewsensei-review-v1"
REVIEW_POLICY_MODES = frozenset(REVIEW_POLICIES)
COMPLETED_CONCLUSIONS = frozenset(
    {"success", "failure", "neutral", "cancelled", "timed_out", "action_required"}
)
MAX_CHECK_TITLE_CHARS = 255
MAX_CHECK_SUMMARY_CHARS = 4096
MALFORMED_COVERAGE_EVIDENCE_SUMMARY = (
    "Approval withheld because saved coverage evidence is malformed."
)
MAX_CHECK_PAGE_SIZE = 100


@dataclass(frozen=True)
class CheckOutcome:
    """One bounded check conclusion with its reader-facing output."""

    conclusion: str
    title: str
    summary: str


@dataclass(frozen=True)
class CheckPublicationResult:
    status: str
    check_run_id: int | None = None
    diagnostic: str | None = None
    failure: object | None = None


def required_check_identity(*, app_slug: str) -> dict[str, str]:
    """Return the expected required-check identity for administrator setup."""

    if not isinstance(app_slug, str) or not app_slug.strip():
        raise ReviewInputError("check producer slug is required")
    return {"name": REVIEW_CHECK_NAME, "producer": app_slug}


def review_check_outcome(
    *,
    policy: str,
    review_status: str,
    required_fixes: bool,
    required_decisions: bool = False,
    has_uncertain_findings: bool = False,
    mixed_coverage_satisfied: bool = False,
    coverage_uncertainty_accepted: bool = False,
    review_verdict: ReviewVerdict | None = None,
) -> CheckOutcome:
    """Map one review outcome onto the documented gate conclusions."""

    if policy not in REVIEW_POLICY_MODES:
        raise ReviewInputError("review policy mode is invalid")
    if review_status not in {"complete", "partial", "incomplete", "summary-only"}:
        raise ReviewInputError("review status is invalid")
    if review_verdict is not None and not isinstance(review_verdict, ReviewVerdict):
        raise ReviewInputError("check outcome review verdict is invalid")
    unselected_fixes = bool(
        review_verdict and review_verdict.unselected_blocking_defect
    )
    unselected_decisions = bool(
        review_verdict and review_verdict.unselected_human_decision
    )
    bounded_required = required_fixes is True or unselected_fixes
    bounded_decisions = required_decisions is True or unselected_decisions
    required_guidance = (
        (
            "Published findings are listed in the ReviewSensei review comments. "
            if required_fixes is True or required_decisions is True
            else ""
        )
        + "A qualifying review must establish that these requirements are satisfied."
        if unselected_fixes or unselected_decisions
        else "They are listed in the ReviewSensei review comments."
    )
    bounded_mixed = mixed_coverage_satisfied is True
    bounded_coverage_accepted = coverage_uncertainty_accepted is True
    if policy == "advisory":
        detail = (
            "Required fixes were reported but enforcement is disabled by "
            "github.reviews: advisory."
            if bounded_required
            else (
                "Findings requiring a human decision were reported, but "
                "enforcement is disabled by github.reviews: advisory."
                if bounded_decisions
                else "ReviewSensei does not impose a merge gate in advisory mode."
            )
        )
        return CheckOutcome(
            conclusion="neutral",
            title="Advisory review — not enforced",
            summary=detail,
        )
    effective_complete = (
        review_status == "complete"
        or (review_status == "partial" and bounded_mixed)
        or (review_status == "partial" and bounded_coverage_accepted)
    )
    if not effective_complete:
        return CheckOutcome(
            conclusion="action_required",
            title="Review incomplete",
            summary=(
                "This review did not establish complete evidence for the "
                "reviewed head, so the check stays non-passing until an "
                "eligible review completes."
            ),
        )
    if bounded_required:
        if bounded_decisions:
            return CheckOutcome(
                conclusion="failure",
                title="Required fixes and human decisions remain",
                summary=(
                    "The completed review reported required fixes and findings "
                    "that require a human decision for this head. " + required_guidance
                ),
            )
        return CheckOutcome(
            conclusion="failure",
            title="Required fixes remain",
            summary=(
                "The completed review reported required fixes for this head. "
                + required_guidance
            ),
        )
    if bounded_decisions:
        return CheckOutcome(
            conclusion="action_required",
            title="Human decision required",
            summary=(
                "The completed review reported findings that require a human "
                "decision before approval."
                + (" " + required_guidance if unselected_decisions else "")
            ),
        )
    if has_uncertain_findings is True:
        return CheckOutcome(
            conclusion="action_required",
            title="Review requires attention",
            summary=(
                "The completed review left prior findings with uncertain "
                "resolution status, so the check stays non-passing until "
                "resolved."
            ),
        )
    if review_status == "partial" and bounded_mixed:
        return CheckOutcome(
            conclusion="success",
            title="No required fixes",
            summary=(
                "AI-reviewed text and human-confirmed non-text coverage "
                "satisfied the review gate for this head (AI review status "
                "remains partial)."
            ),
        )
    if review_status == "partial" and bounded_coverage_accepted:
        return CheckOutcome(
            conclusion="success",
            title="Coverage uncertainty accepted by maintainer",
            summary=(
                "Incomplete AI coverage was explicitly accepted by a maintainer "
                "for this head (AI review status remains partial)."
            ),
        )
    return CheckOutcome(
        conclusion="success",
        title="No required fixes",
        summary="The completed review reported no required fixes for this head.",
    )


def review_check_outcome_for_publication_failure(
    *, policy: str, transient: bool
) -> CheckOutcome:
    """Map a failed publication attempt onto a non-passing check conclusion."""

    if policy not in REVIEW_POLICY_MODES:
        raise ReviewInputError("review policy mode is invalid")
    if policy == "advisory":
        return CheckOutcome(
            conclusion="neutral",
            title="Advisory review — publication failed",
            summary=(
                "ReviewSensei could not publish its review for this head. "
                "Advisory mode does not impose a merge gate."
            ),
        )
    return CheckOutcome(
        conclusion="action_required",
        title="Review publication failed",
        summary=(
            "ReviewSensei could not publish its review for this head"
            + (" (temporary failure; rerun the review)." if transient else ".")
        ),
    )


def _coverage_recovery_guidance(result: ReviewResult) -> str:
    coverage = result.coverage
    if coverage is None:
        return ""
    uncovered = [entry for entry in coverage.files if entry.outcome != "reviewed"]
    if not uncovered and coverage.enumeration_complete:
        if not coverage.fully_reviewed:
            return " Unreviewed hunks remain. Recovery: rescan to complete coverage."
        return ""
    if uncovered:
        from review_sensei.human_file_review import is_human_confirmable_file

        entries: list[str] = []
        for entry in uncovered[:10]:
            reason = entry.reason or entry.outcome
            action = (
                "confirm human file review"
                if result.review_status == "partial"
                and coverage.enumeration_complete
                and is_human_confirmable_file(entry)
                else "rescan to complete coverage"
            )
            entries.append(f"{entry.path} ({reason}: {action})")
        listed = "; ".join(entries)
        if len(uncovered) > 10:
            listed += f"; +{len(uncovered) - 10} more"
        if not coverage.enumeration_complete:
            listed += "; diff enumeration incomplete (rescan to complete coverage)"
        return f" Uncovered files: {listed}."
    return " Diff enumeration was incomplete. Recovery: rescan to complete coverage."


def check_outcome_for_result(
    result: ReviewResult,
    *,
    policy: str,
    required_fixes: bool | None = None,
    required_decisions: bool | None = None,
    has_uncertain_findings: bool | None = None,
    mixed_coverage_satisfied: bool = False,
) -> CheckOutcome:
    """Map one validated review result onto the gate conclusions."""

    if not isinstance(result, ReviewResult):
        raise ReviewInputError("check outcome requires a validated review result")
    status = result.review_status
    if (
        status == "complete"
        and result.coverage is not None
        and not result.coverage.fully_reviewed
    ):
        # Recovered coverage can contradict a saved completion label. Do not
        # turn that conflict into a partial result eligible for a media exception.
        status = "incomplete"
    outcome = review_check_outcome(
        policy=policy,
        review_status=status,
        required_fixes=(
            has_blocking_findings(result) if required_fixes is None else required_fixes
        ),
        required_decisions=(
            has_human_adjudication_findings(result)
            if required_decisions is None
            else required_decisions
        ),
        has_uncertain_findings=(
            _result_has_uncertain_findings(result)
            if has_uncertain_findings is None
            else has_uncertain_findings
        ),
        mixed_coverage_satisfied=mixed_coverage_satisfied,
        review_verdict=result.review_verdict,
    )
    if (
        policy != "advisory"
        and result.review_status == "incomplete"
        and result.summary == MALFORMED_COVERAGE_EVIDENCE_SUMMARY
        and outcome.conclusion == "action_required"
    ):
        return CheckOutcome(
            conclusion=outcome.conclusion,
            title=outcome.title,
            summary=result.summary[:MAX_CHECK_SUMMARY_CHARS],
        )
    if (
        policy != "advisory"
        and result.review_status == "partial"
        and result.coverage is None
        and result.persistence_status is None
        and mixed_coverage_satisfied is not True
        and outcome.conclusion == "action_required"
    ):
        guidance = (
            " Approval withheld because the saved review lacks file and hunk "
            "coverage evidence. Comment `@reviewsensei rescan` to run an "
            "authorized fresh review. `@reviewsensei verify` only replays a "
            "review that already has that evidence."
        )
        summary = outcome.summary + guidance
        return CheckOutcome(
            conclusion=outcome.conclusion,
            title=outcome.title,
            summary=summary[:MAX_CHECK_SUMMARY_CHARS],
        )
    if result.persistence_status == "capacity-exceeded":
        detail = "Analysis completed, but complete evidence could not fit the durable baseline. Publication retains the full validated finding inventory."
        if policy == "advisory":
            detail += " This advisory policy does not request automatic approval or impose a merge gate."
        else:
            detail += " Approval is withheld. Fix findings to reduce open items within the persistence limit or split the PR, then push an updated commit."
        if any(comment.needs_human for comment in result.comments):
            detail += " Human assessment obligations remain open independently."
        return CheckOutcome(
            conclusion=outcome.conclusion,
            title="Analysis complete — baseline capacity exceeded"
            + (" (approval withheld)" if policy != "advisory" else ""),
            summary=detail,
        )
    if (
        status != "complete"
        and not (status == "partial" and mixed_coverage_satisfied is True)
        and result.coverage is not None
    ):
        guidance = _coverage_recovery_guidance(result)
        if guidance:
            if len(outcome.summary) + len(guidance) <= MAX_CHECK_SUMMARY_CHARS:
                summary = outcome.summary + guidance
            else:
                head_limit = max(0, MAX_CHECK_SUMMARY_CHARS - len(guidance))
                summary = (outcome.summary[:head_limit] + guidance)[
                    :MAX_CHECK_SUMMARY_CHARS
                ]
            return CheckOutcome(
                conclusion=outcome.conclusion,
                title=outcome.title,
                summary=summary,
            )
    return outcome


__all__ = [
    "COMPLETED_CONCLUSIONS",
    "CheckOutcome",
    "CheckPublicationResult",
    "REVIEW_CHECK_NAME",
    "REVIEW_POLICY_MODES",
    "check_outcome_for_result",
    "required_check_identity",
    "review_check_outcome",
    "review_check_outcome_for_publication_failure",
]


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
