# ADR 0154: Maintainer-triggered fork pull request reviews in v6

Status: Proposed

Date: 2026-12-21

Decision owner: ReviewSensei maintainers

## Context

External contributors routinely open pull requests from forked repositories
against public repositories using ReviewSensei v6. GitHub Actions withholds
repository secrets on fork `pull_request` and `pull_request_review_comment`
events, and automatic reviews on untrusted forks would expose API quota to
arbitrary callers.

Previously, ReviewSensei v6 refused fork PR heads unconditionally across the
reusable workflow, `v6_workflow_event.py`, `conversation.py`,
`v6_feedback_sources.py`, and `V6PrCoordinator`. Yet v6 never checks out or
executes PR-head code: policy is read exclusively from the trusted default
branch (`policy_root`), the runner is installed from the pinned upstream
workflow commit, and diffs/files are fetched strictly as text via the GitHub
API.

## Decision

Permit maintainer-triggered v6 reviews, commands, and top-level mention replies
on open, non-draft fork pull requests targeting a non-fork base repository:

1. **Trusted trigger events only:** Allow fork PR heads only on
   `issue_comment` (with `@reviewsensei`/`@sensei`) and `workflow_dispatch`
   executing from `refs/heads/<default_branch>`. Keep automatic `pull_request`
   and inline `pull_request_review_comment` fork events rejected before any
   OIDC exchange, coordinator write lease, or provider call. Do not introduce
   `pull_request_target`.
2. **Live maintainer authorization at both boundaries:** Require live
   repository collaborator permission (`admin`, `maintain`, or `write`) bound
   to the triggering actor ID/login in both `v6_workflow_event.py` (including
   re-checks on `verify_head()`) and `V6PrCoordinator` (`handleAcquire`,
   `handleStatus` with `analysis_head_sha`, and `handleClaimAnalysis` for
   authenticated rescans). Fail closed on any lookup error or non-default
   branch ref.
3. **Strict head/base identity:** Require a valid non-fork base repository
   matching `repository` and `repository_id` everywhere (including the token
   broker and App setup). Require `head.repo` to be a valid present repository
   object (reject deleted forks where `head.repo` is `null` or malformed). On
   `workflow_dispatch`, validate that a non-empty `head_repository` input
   matches the live PR's `head.repo.full_name`.
4. **Policy and isolation preserved:** Enabled by default for authorized
   maintainers with no new `.reviewsensei.yml` opt-in key. Honor the base
   repository's trusted `github.reviews` policy (including `auto-approve`).
   Never execute PR-head code or load configuration/learnings from the fork
   head. Keep `learning_pr.py` skipping fork PRs (`skipped_fork`).
5. **Caller compatibility:** Existing v6 callers
   (`.github/workflows/review-sensei-review.yml`) already forward
   `workflow_dispatch` and maintainer `issue_comment` events while retaining
   fork guards on `pull_request` and `pull_request_review_comment`, so no
   caller workflow migration is required.

## Alternatives and limitations

- **Automatic fork reviews via `pull_request_target`:** Rejected due to secret
  and quota abuse risk on public repositories.
- **Separate `.reviewsensei.yml` opt-in flag:** Rejected by maintainer
  decision; requiring an explicit maintainer trigger provides the access and
  spend boundary.
- **Mandatory downgrade from `auto-approve`:** Rejected by maintainer
  decision; repositories retain their configured trusted `github.reviews`
  policy for maintainer-initiated fork reviews.
- **Operational note:** Live activation requires merging this change,
  deploying the updated Cloudflare Worker coordinator, and updating the
  consumed reusable workflow channel (`@v6` / `@v6-stable`).
