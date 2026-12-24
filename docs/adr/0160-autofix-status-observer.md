# ADR 0160. Observe explicit application through independent GitHub reads

Status: Proposed

Date: 2026-12-22

Decision owner: ReviewSensei maintainers

Issue: [#823](https://github.com/malsabbagh/review-sensei/issues/823)

## Context

A CodeSensei publication receipt identifies one effect. A successful provider
call, tested tree or workflow alone cannot demonstrate that the new PR head
received fresh, independent approval. GitHub can associate one commit with
several PRs. CI can run on a generated merge commit.

## Decision

Provide a separate, read-only [status command](../autofix-status.md). The
trusted host pins the original request, independent verification, human or
delegated authorization and authenticated publication against an external
enrollment digest. A dedicated private receipt key verifies the publisher
record. It stays outside the evidence directory and away from PR code.
A different GitHub identity supplies read-only observations.

Read the current PR, peer inventory and independent gates twice and finish
with another PR read. Require the exact branch and parent, tested tree,
author, committer, signature policy, authorized trailers and original push.
Read native verdicts and the original App check independently. Bind every
required CI or QA check to its workflow, suite, PR and tested commit. Require
the actual base and head as the two parents of a generated test commit.
Hold missing, conflicting or stale evidence.

## Scope

Use the five repositories, owner and App identities of the separate
[named preflight](../named-approval-preflight.md) for same-repository PRs
targeting `main`. Keep the standalone script usable without installing a
package. This observer supports single-PR merge candidates. Complex or
unreadable queue groups remain unverified. No new grant, workflow, required
check, event handler or publisher follows from this decision.

## Consequences

Running status again spends no inference and makes no new publication.
Synthetic transcripts cannot earn a live success exit. A real read is a
point-in-time observation. GitHub protections and human decisions still
apply at merge time. Unavailable private events and partial histories can
leave an otherwise successful publication on hold.

## Alternatives considered

An apply-time report would precede asynchronous review and CI. Reusing the
publisher token would mix authority with independent verification. A single
commit check could be shared across different PRs and would need its own
reviewed writer.

## Validation

Match the standalone preflight within its supported scope. Replay the
original CodeSensei receipt through installed CLI and module entrypoints.
Exercise missing approvals, native change requests, stale or shared commits,
partial checks, blocked Actions, mismatched candidate parents, changed heads,
unreadable evidence and interrupted acknowledgements. Record actual
[local evidence and limits](../autofix-status.md#local-qualification).

## Rollout and rollback

Observation is explicitly invoked. No automatic action follows any state.
To disable it, stop invoking the command and withdraw the separate reader
configuration. Preserve original receipts and uncertain operations for
reconciliation. Do not issue a replacement push.

## Follow-up work

Qualify one explicitly approved live application and a separate negative
control. Verify the exact installed builds, caller, runner, signing, DCO,
attribution and all independent GitHub gates before considering automation.
