# Two writers reach the same PR head (#245)

A maintainer's reply supplies evidence for finding A. Before the reply job
finishes recording its assessment, another run receives either
`@reviewsensei verify` or separate inline evidence for finding B. Can the
second run publish too early, lose A, or create a second approval?

The four offline cases in
[`test_v6_assessment_writer_contention.py`](../../tests/test_v6_assessment_writer_contention.py)
passed on **both** the published `0.9.2 / 0.3.37` wheels and the locally
built wheels from [`d8740da7`](https://github.com/malsabbagh/review-sensei/commit/d8740da7a64901c644ca18ec46095bdc523cecd1).
No runtime change was needed for these orderings.

| Where the first writer waits | What the contender sees | Result for either contender |
| --- | --- | --- |
| Just before the simulated GitHub accepts A's assessment POST | A is not on the PR | The active owner keeps its lease; the contender returns `v6_lease_predecessor_not_terminal`. |
| Just after acceptance, before the first writer sees the response | A is already readable on the PR, but the owner is still active | Same hold. Seeing A is not permission to start another writer. |

In both rows the test invokes the public `v6-run` CLI again with a separate
run ID and event file on the same PR/head. It checks the held run starts
**zero** model calls, never reaches the App transport and does not acquire a
lease. Then it checks what a redelivery can actually do:

1. The original writer finishes. Only A's thread closes. A fresh `verify`
   returns the *same* action-required check ID without new inference or
   approval. B stays open.
2. A distinct inline reply supplies supported evidence for B. Its assessment
   preserves A, closes B, and produces exactly one native `APPROVE` for the
   same head. The two assessments together used two simulated provider calls.
3. Redelivering that inline reply preserves the assessment, reply, review and
   check IDs. No third model call and no replacement approval.

## Reproduce

With the two wheels installed in a Python 3.11+ venv, from the checkout
containing the tests:

```sh
python -m unittest tests.test_v6_assessment_writer_contention
```

The
[release handoff](v6-0.9.2-release-main-handoff.md#reproduce) lists the hashes
of the published wheels; those exact archives were used here. The separately
built main wheels have identical version labels but different SHA-256 hashes:
core `3e6770341c280b8f995a7a81201eb61ec8138f82f61d31ddc68bfc8ae0518aae`;
GitHub adapter `39512e82cc8ce76c08b0057e8b2395bf5883d514101f4ae4f03b7c5b3767aadc`.
Both runs loaded the installed distributions, not source-path imports.

This is a deterministic interleaving in one Python process with simulated
GitHub, coordinator and model transports. A separate Cloudflare unit test
checks the Worker-side refusal: from `deploy/cloudflare`, run
`npm test -- -t 'enforces predecessor terminal check on /drain'`.
The fixture **explicitly redelivers** the held event; it does not test
whether Actions will schedule a retry. It is not live qualification, an
atomic GitHub compare-and-write guarantee, a provider-dispatch or split-root
crash test, or a reason to close [#245](https://github.com/malsabbagh/review-sensei/issues/245)
or [#146](https://github.com/malsabbagh/review-sensei/issues/146).
