# Cold v6 recovery around a native GitHub write (#245)

This qualifies the native write and head-change slice of [#245](https://github.com/malsabbagh/review-sensei/issues/245). The test runs the actual v6 planner and workflow step through the two installed wheels. It uses a synthetic GitHub PR and coordinator with `github.artifacts: none`. Only those remote effects and slot metadata survive a run. Each successor uses a new process and clean runner directory. There is no live GitHub, Worker, or model traffic.

| Interruption | Required result |
| --- | --- |
| GitHub stores the validated result, before any publication intent | The next runner uses that result with zero additional inference. A clean result gets exactly one review, check and approval; a blocking result retains its original inline finding, failing check and **no** approval. A second redelivery writes nothing. |
| GitHub stores the intent to publish a review, check or approval, but no corresponding native effect or receipt is visible | Each case holds (`unproved_non_submission_after_intent`). Repeated delivery does not submit the missing mutation, duplicate earlier effects, start inference or approve. The original call total remains visible. |
| GitHub accepts the review `COMMENT` before the runner can see its response | A new job records a receipt for the original review ID. No second review or inference. The operation total still includes the original model call. |
| GitHub accepts the check before the runner sees its response | A new job adopts the original check ID and can approve only after normal exact-head gates. No second check or inference. |
| GitHub accepts `APPROVE` before the runner sees its response | A new job records a receipt for the original approval ID. No replacement approval, review, check, or inference. |
| A new commit arrives during the drained predecessor's native check readback | The obsolete job returns `v6_pr_head_mismatch` before acquiring a new lease. It makes no write and starts no inference. The new head gets its own review and blocking check for the new defect; the old success check does not approve it. |

The write-boundary tests send a real `SIGKILL` after the synthetic GitHub service commits the selected ledger comment or native effect, before the client receives its response. Only the injector knows exactly when it killed the process. A successor cannot infer from an intent and an empty readback that the old request was never sent; that is why the intent-only case holds rather than retries. The test checks exact IDs, App authorship, original generation and payload digests, zero duplicate native effects, immutable ledger records, and original provider accounting. An additional same-head delivery after each successful recovery emits zero writes and zero provider calls.

Before this change, the accepted-`COMMENT` recovery on main `34bebda1` reused the native review and made **zero** new calls correctly, but it reported **zero** calls for the whole operation instead of the **one** authenticated call already recorded on the PR. The new-head refusal after takeover likewise lost the old operation's known total. The fix reports the retained count without granting more work or changing the approval gates. An uncertain provider dispatch still reports `unknown` and holds rather than claiming zero.

## Reproduce

Use the [installed-candidate command](v6-installed-acceptance-2026-12-02.md#repeat-a-candidate-not-a-different-build-with-the-same-version) with `--check-contract ledger` and the exact two candidate archive digests. Add `--cold-write-recovery-only` to run just this publication-recovery suite, as the installed-wheel CI job does. The full ledger mode still includes them; the historical release profile is unchanged. A POSIX environment is required for the actual kill cases.

This does not qualify the entire issue: process kills between provider dispatch and durable output, between individual evidence parts and root activation, competing reply/command writers, and recovery on a deployed hosted service are outside these cases. GitHub does not supply an atomic compare-and-publish; this fixture proves the listed interleavings, not universal exactly-once delivery.

A [separate same-head contention rehearsal](v6-same-head-assessment-contention.md) covers two competing replies and a competing verify command on either side of an assessment write. It explicitly redelivers held events; it does not cover live scheduling.


## Manual replay after a rate limit beyond the in-job window

Run `python -m unittest tests.test_v6_workflow_throttle_resume` without live
credentials. A fake GitHub two-hour throttle exercises three cases through
`v6-run` with the same run ID and successive attempt numbers:

- With a complete saved result, a higher attempt one second early neither
  sleeps nor calls a model or changes the PR. At the saved time a later
  attempt delivers the original result with zero new model calls. Another
  attempt on the same run keeps its native review, check and approval IDs.
- If only batch 1 of 2 was saved, the run is admitted at the same time but
  holds with `deadline_exceeded`, retains the original model-call total of 1,
  and dispatches no work. The retry time is not a deadline credit.
- If token clearance cannot be confirmed, the Actions outcome does not offer
  an original-job rerun even though the pause comment is visible on the PR.

The operator guidance distinguishes these cases without changing policy. To
resume missing inference after a long throttle, [#245](https://github.com/malsabbagh/review-sensei/issues/245)
still needs a separately reviewed deadline policy. Its regression should keep
the two-hour partial case and test exact same-run higher-attempt admission,
authenticated pause evidence, no repeated deadline credit, and no recharging
the saved batch. This fixture does not qualify automatic delivery after a
runner exits or execute any live rerun.
