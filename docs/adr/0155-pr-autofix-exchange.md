# ADR 0155 — A private, versioned PR repair preview

Status: Proposed

Date: 2026-12-22

Decision owner: ReviewSensei and CodeSensei maintainers

Issue: [#815](https://github.com/malsabbagh/review-sensei/issues/815) under [#814](https://github.com/malsabbagh/review-sensei/issues/814)

## Context

A short finding label, an unverified comment and a patch hash can each refer
to multiple situations. A review can be stale or disputed before the request
arrives. Standalone CodeSensei already has its own operation ledger and
manual proposal lifecycle. Reusing that runtime without giving it authority
over reviews keeps ordinary review installations independent.

## Decision

Propose the [v1 exchange and operator grammar](../autofix-exchange.md).
ReviewSensei owns admission and the authenticated private preview. It calls
the standalone CodeSensei executable directly. CodeSensei owns keyed
implementation, isolated comparison with a frozen independent check and
retained run evidence. Both sides refuse unknown versions and validate their
own inputs. A digest is a selector. Only the trusted host can authenticate
the whole record, recheck current authority and separately request a write.

Keep the integration disabled by default. Require an authorized human and
an explicitly enabled mode. The initial mode produces suggestions for manual
inspection. Maintainer acceptance of the grammar, eligible roles and any
departure from manual review remains pending. A publisher, independent
hosted credentials and one-command mode each need separate qualification.

## Scope

One exact current confirmed finding, one immutable head, one predeclared
behavior and a bounded change to existing regular files. Exclude automatic
dispositions, new dependencies between distributions, background triggers,
automatic merge, permission expansion and head-code execution by a trusted
host. Escalate a planning question to the human before any new plan.

## Consequences

The host retains sensitive evidence outside the repository. Losing the
private seal key or original run can make a preview unusable. Exact path
equality deliberately excludes some good fixes. The operator must approve
new scope and a new task. Replay cannot silently buy another attempt.

## Alternatives considered

- Embedding a coding SDK couples independent installs and changes credential
  exposure for reviewers.
- Sending every task to a manager duplicates the scope already present in a
  localized finding.
- A hash of patch bytes alone allows evidence from a different target to be
  substituted. Operating on a branch name alone loses concurrency protection.

## Validation

Run the public schema validator and contract tests against the synthetic
fixtures. Cross-check canonical bytes with the independent Code reader.
Change actor, head, evidence, binaries, policy, patch or check while retaining
the other fields. Reject each substitution. The [historical controls](https://github.com/malsabbagh/review-sensei/issues/816)
and installed trial are separate milestones.

## Rollout and rollback

Ship the contract without enabling any route. Qualify preview on an installed
pair before hosted use. Disable admission and revoke eligibility immediately
on policy change. Retain prior receipts, unresolved effects and budget holds.
An actual published change would need a normal separately authorized revert.

## Follow-up work

Track admission, real installed qualification, hosted recovery, publication,
independent review, automation and evaluation in the [epic](https://github.com/malsabbagh/review-sensei/issues/814).
Record the eventual maintainer decision and the exact compatible builds.
