# ADR 0168 — Pinned advisory architecture audits

- Status: Proposed
- Date: 2026-12-25
- Reviewers: ReviewSensei maintainers and Manager, QA and Code contract owners
- Issue: [#879](https://github.com/malsabbagh/review-sensei/issues/879)
- PR: pending

## Context

A diff can omit one end of an architectural relationship. Review needs read-only
whole-tree evidence without importing a coordinator or assigning a fake PR.

## Decision and scope

Expose a closed v1 baseline, request and report. Separate operator approval
from policy bytes, identify the precise Git objects and evaluate exceptions
at an explicit instant. Reuse repository document admission, lens selection,
provider registry and local sanitization. Independently traverse import and
contract evidence after partitioning primary work. Permit an optional local
cache of complete raw checks, reapplying disposition for each invocation.

## Consequences and alternatives considered

The PR planner and its keys carry diff and publication assumptions. Sharing
those keys or letting each consumer audit independently would obscure coverage
and ownership. A separate inventory costs a Git tree read even on cache hits.
Consumers must retain approved digests, original requests and receipts.
An unsupported obligation withholds alignment.

## Validation

Exercise closed schemas, replay, multi-package and cross-repository Git
fixtures, full comparison, expiry, installed Python and native npm dispatch.
Hosted review qualification remains independent.

## Rollout and rollback

Manual opt-in only. Disable the command and discard optional caches on rollback.
Retain immutable receipts with their original tool and schema versions.
No PR migration or scheduling change is needed.

## Follow-up work

Qualify compatible installed consumers jointly and evaluate additional language
adapters with their own negative controls.
