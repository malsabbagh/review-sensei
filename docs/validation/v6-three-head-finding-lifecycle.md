# V6 finding lifecycle across three pushes

This deterministic installed qualification covers [issue #557](https://github.com/malsabbagh/review-sensei/issues/557). It exercises the candidate workflow step, installed wheel code and actual Git commits with simulated PR, coordinator and provider transports. Each delivery starts a new planner and runner process. It neither posts to GitHub nor calls a model.

| Scenario | Required observable result |
| --- | --- |
| Push A publishes a price finding; push B separately publishes a stock finding. Push C fixes the price and edits the still-wrong stock calculation. | C's verifier receives both published originals but returns current-code evidence only for A. Only A's original thread resolves. B remains uncertain, blocking, with its original thread and no native approval. Replaying C starts no model call and changes no native or ledger object. |
| The current review rewords and moves a prior finding; a second, independently published thread is a competitor. | Compare both original thread IDs. One supported association plus a distinct competitor reuses the original thread without resolving it. Two supported associations keep both originals open and publish the current finding separately. |
| B exists in completed analysis but was never published, or its native review has only a user-attributed completion record. | Neither is a published input to C's verifier. Authenticated A is still verified; omission alone cannot clear it. |
| The verifier returns an earlier head, or a push lands after the original thread scan but before the next write check. | A stale response clears nothing. A newly advanced head prevents native thread mutation even if the old head's submitted evidence was correct. |
| Trusted policy classifies a finding as requiring a human. A later commit actually corrects the arithmetic, without human clearance. | The model is not asked to clear it. The original thread stays open, the check reports action required, and there is no approval. |

The **Verify distributions outside checkout** CI job runs this lane on the exact built wheel pair. To reproduce locally, follow the [candidate wheel build and installation instructions](v6-installed-acceptance-2026-12-02.md#repeat-a-candidate-not-a-different-build-with-the-same-version). Add `--finding-lifecycle-only` to the documented `--check-contract ledger` invocation. The launcher verifies both wheel digests, installed product files and their Git source.

A green run proves these transitions for scripted responses and the modeled event order. It does not establish real-provider judgment, qualify the deployed App, or make GitHub's final read/write interval atomic. Live qualification remains separate; this test does not close #557 on its own.

For a separately authorized disposable GitHub run, use the [A/B/C hosted observation protocol](v6-hosted-finding-lifecycle.md). Its offline checker does not attest that the App ran.
