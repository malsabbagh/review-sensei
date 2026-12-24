# Delegation evidence for hosted Autofix

[One-command repair](https://github.com/malsabbagh/review-sensei/issues/824) is
off by default. The loader accepts only the credential-free synthetic hosted
route in an enabled `apply` scope. A passing fixture exercises the protocol.
Live delegation remains disabled, including for an otherwise enrolled publisher.

## What the trusted operator supplies

Use a separate private `delegation/` directory in the Review control root,
outside the checkout and Code State. The Review seal authenticates
`control.json` and the saved instruction in `delegated.json`. The publisher
loads this same Review seal as its proposal key. It verifies the authorization
and receipt key fingerprints against its private controls on both active
and historical reads. Delegation uses those verified fingerprints to preserve
the original publisher identity. The binding covers the publisher, committer,
co-author, DCO and signature requirements. The publisher may be the committer.
The human requester is checked separately against the opted-in actor. Expiry
and enablement gate new work without changing the historical identity.

The authorization and receipt roles are separate from the Review seal.
The delegation control pins the dedicated `delegation.key` and the canonical
bytes of three distinct records. The key must differ from the proposal,
authorization and receipt keys. A command, a PR file and a successful check
cannot enroll themselves.

| Record | Required evidence |
| --- | --- |
| `accepted-design.json` | Accepted design digest, reviewer identity and decision time. |
| `explicit-qualification.json` | A prior, explicit hosted apply by the enrolled actor, its authenticated confirmation and publisher receipt, and a matching [independent observation](https://github.com/malsabbagh/review-sensei/issues/823). The synthetic record requires `live_qualified=false`, `canary_qualified=false` and no authorized effects in the observation. |
| `owner-opt-in.json` | A separate, time-limited owner decision pinning both earlier records and permitting exactly `propose` and `publish`. |

All three identify the same actor, repository, exact policy, enrollment,
controller, publisher, Review and GitHub adapter builds, Code build and Code
configuration through a common binding digest. The policy binds the current
PR, head, review, finding, path, allowed reads, behavior and frozen check.
The prior observation must match its own published commit and include push,
fresh native approval, workflow, App check, CI, thread, protection and applicable
human review evidence. A delegated publication cannot qualify another repair.

These are private operator assertions. The loader neither authenticates a
real account nor reads Code grants. It cannot establish real design acceptance,
waive manual review for unrelated tasks, supply a signature or DCO consent,
approve a PR, or merge it. The test helper `install_synthetic_delegation` in
`tests/github/test_autofix_delegation_control.py` creates fixture records only.
The direct handler tests and `tests/qualification/qualify_autofix_direct.py`
share that helper from the same trusted test tree. The installed handler does
not import it or accept a fixture supplied by a PR.

## Revocation and recovery

Call `load_delegation(root, enrollment=publisher)` before starting and again
before publication. Recheck current permissions, finding, head and the retained
delegation at the corresponding admission and publication boundaries. Any
changed binding or missing record holds the operation.

Before reserving a dispatch, the publisher readiness check loads the current
delegation from the enrolled control root. It verifies the delegated
authorization against the original instruction, proposal and active policy.
The same role check runs again at invocation. The publisher acknowledgement
alone cannot authorize a delegated send, even if it names that exact handoff.

Create `delegation/disabled` and keep it in place to stop new effects.
The handler checks at admission, before each initial record and at later
effect boundaries. It cannot detect a marker created and removed between
checks or recall an operation already sent. Preserve all records, keys,
the original publisher identity and the existing operation journal. With that
retained publisher enrollment, `read_only=True` authenticates historical evidence
after disablement, expiry or removal of active scope policy. Its returned
policy is always disabled. Reconcile the original operation without submitting
another proposal or replaying a write. If the original keys or evidence cannot
be verified, keep the hold.

Reconciliation checks the hosted fixture route even without a new event.
Only the original delegated event can select an attempt by its trigger
alone. Explicit apply and command-line reconciliation require the proposal
digest. Historical observation never re-enters the active readiness check.

The loader reports `autofix_delegation_control_unavailable` for both ineligible
and unreadable private controls. Inspect the original records locally. Do not
expose their contents or treat an unavailable control as a reason to retry.
