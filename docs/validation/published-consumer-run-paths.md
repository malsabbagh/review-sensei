# Published consumer entry contracts

The default published and stable paths run six suites. The signed release
checkout supplies the stable harness. The published CLI workflow takes its
harness from the trusted workflow checkout. Both install the selected engine
and GitHub adapter wheels in a fresh environment. Test code comes from the
checkout. Neither runtime source tree is added to the import path.

## Current v6 operation contracts

The two hosted suites invoke the installed CLI and exercise its underlying
adapters with simulated GitHub, coordinator and provider transports. They
block outbound connections. Each suite runs in an isolated child process
and checks installed files against both selected wheels. Reply cases load
the registered `review-sensei-github` console entry point.
Counts below refer to unittest methods, including
parameterized cases, not the number of hosted requests.

| Suite | Cases | Expected behavior |
| --- | ---: | --- |
| `operations` | 14 | Select only the configured provider for reviews and mentions. Enforce entry, authorization, policy, credential and write restrictions. |
| `operations` | 46 | Require one active writer. Recover sparse owner generations and omit non-owner anchors on early holds. Refuse stale or ambiguous ownership and incomplete readback. Resume recorded operations, reconcile lost writes and conserve provider calls. |
| `operation_state` | 5 | Recover interrupted batches and native reviews or mentions from the PR ledger. Withhold incomplete coverage and reject unrelated legacy effects. |
| `operation_state` | 3 | Retain the unknown first transport attempt, preserve usage across same-head replay and rescan, and keep oversized reporting independent of native publication. |
| `operation_state` | 73 | Check review receipts, review and thread pagination, historical findings, pause and continue, approval readback and published verdicts. |
| `operation_state` | 3 | Rebuild an opt-in workspace from PR evidence, keep same-line finding instances distinct and withhold the approval observation when the native verdict, check, batch history or coordinator disagrees. |
| `operation_state` | 5 | Start an independent runner with only serialized remote state after losing a native review response. Require one original provider request, zero on deterministic recovery or verification, one review and one approval. Refuse changed effects or a conflicting approval receipt. Withhold verification on a missing review receipt. Recover a lost approval receipt only from confirmed native evidence. |
| `operation_state` | 3 | Preserve complete ASCII, multibyte and escaped human replies through 32 KiB. Reject one byte over before inference. Reuse a matching native reply receipt on replay and hold a conflicting interrupted write without another provider request. |

The fresh runner uses `v6-run --analyze-fresh-pr --require-published-verdict`.
A successful `@reviewsensei verify` command may still report
`action_required`. The negative control checks that conclusion and the missing
approval ID. The complete case must reuse the same approval. These are offline
contracts. A live deployment and both live canary results require separate
evidence.

The launcher stages only the declared v6 fixtures, verifies their hashes
before each suite and checks them again at completion. It compares loaded,
executed and reported test identities with the declared classes in `scripts/qualify_published_cli.py`. A failed suite or a changed operation fixture blocks
qualification. The artifact includes per-suite stderr, available results and
the summary even on failure. A missing receipt has no test count.

The four-suite bare `v6` source check does not load these hosted fixtures.
Only the full six-suite run can satisfy the installed portion of stable
promotion. The former v5 `review-run` and `reply-run` harness and its
[scenario mapping](https://github.com/malsabbagh/review-sensei/blob/1bf6fbc50a7aead0c69443245b3c597c27b9e907/docs/validation/published-consumer-run-paths.md)
describe retired entry points.

## Historical major-validator baseline

`--historical-baseline` is an explicit regression mode restricted to exactly
engine `0.6.23`, adapter `0.1.1`, both existing pinned wheel digests, and the five
explicit original suites. Invalid combinations refuse before installation. It
selects the three preserved fixtures below.

- `historical_operations.py` SHA-256 `e42b435753425f9a055ac9a14fc3c2b5bba2f17a0541c3af9458e009685b84d9`.
- `historical_operation_state.py` SHA-256 `8d4c960afed34f61bb9e701424060dc8cc97148d8ed891e6221ebd055d2e3589`.
- `operation_child.py` SHA-256 `e9b5f50e1ff777c342031d768fef9e18d9ab718ffb462624808e78f442bd587a`.

Receipts record the mode and fixture identities. Default current qualification
never auto-detects an old version or falls back after a failure. The current
published-consumer workflow has no baseline-mode flag. The historical baseline
does not assert current lifecycle support for immutable old packages.

## Historical v5 recovery procedure

The original failed run `40358649231` remains failed evidence. After normal
review and merge of the corrected harness, only the sole publisher dispatches
`published-cli.yml` once for the same immutable `0.8.14` / `0.3.20` pair. All six
suites must pass on all four platform/Python lanes under their existing bounds.
Each installed wheel hash must match the retained original publication proof.
The manual dispatch gate does not repeat the automatic signed-tag/publication
checks; join its corrected-harness source and receipts to the original signed
source, tag objects, successful publisher attempts and verified PyPI provenance.
Neither a local fixture pass nor this harness correction proves historical PR32
recovery, live provider quality, Worker activation or release cutover completion.

For the `0.8.22` / `0.3.28` pair, [run 44623795304](https://github.com/malsabbagh/review-sensei/actions/runs/44623795304)
remains the original failed evidence. The two sparse-history operation assertions
failed on all four lanes. The 3.14 lifecycle receipts contained all 567 methods;
the 3.11 runs retained output from 17 of 22 contracts before the suite deadline,
not a complete 126-test receipt. The qualifier changes no wheel or runtime budget.
Use the same recovery rule above: one authorized, corrected-harness run for the
existing immutable pair; require all four exact-wheel lanes and preserve both the
original publication evidence and the independent npm qualification status.

The corrected pagination harness on [run 44692762789, attempt 2](https://github.com/malsabbagh/review-sensei/actions/runs/44692762789/attempts/2)
passed publication and three installed lanes. macOS / Python 3.11 again timed
out at 300 seconds with 17 canonical summaries (529 methods) but no lifecycle
receipt. That prefix does not identify a stuck worker. Complete local timings
for the same wheels showed that the override-metadata group was much more
expensive on Python 3.11 and dispatched third; that interpreter's test-only
frame observer was inspecting irrelevant profiler events. Scheduling and
observer fixes must still be requalified remotely against the unchanged pair.

[Run 44771708199](https://github.com/malsabbagh/review-sensei/actions/runs/44771708199)
again passed publication and three installed lanes. The macOS / Python 3.11
trace shows the override contract passed in 208.9 seconds, other contracts still
running at cutoff, and no pool-exit or receipt-write marker. This was work
against the 300-second ceiling, not an established stuck override or receipt.
Provider deadline took about 43 seconds on both hosted macOS interpreters,
versus under eight seconds on hosted Linux 3.11. Its nine synthetic
numeric-loopback listeners previously called the stdlib's reverse name lookup
during bind. The fixture keeps the real TCP listener and cold CLI requests
without the unused lookup. An injected resolver delay reproduces that source of
overhead locally; it does not prove which resolver delay occurred on a hosted
runner. The same pair still requires all four real hosted receipts.
