# Disposable hosted acceptance: fix A, keep B open (#557)

**Prepared, not run.** The [installed qualification](v6-three-head-finding-lifecycle.md) controls model answers and simulates GitHub. This procedure asks what the configured model and installed GitHub App **actually did**. It does not move a tag, install an App, dispatch a run, or authorize a live exercise. An ordinary green source PR is not evidence for this scenario.

## 1. Set up the answer key

Use one separately authorized disposable same-repository PR, not a real project's open PR. Its base already has the intended signed v6 caller, App installation, provider/decision route and native review/check configuration. No branch protection changes or additional permissions should be necessary. Do not change the config, manually publish the findings, resolve a thread, accept uncertainty, submit an approval or merge. If the provider fails to produce either planted blocker, **record the miss**; do not seed it by hand. No production DB, artifact cache or alternate ledger is needed.

In a clean clone of the **disposable** repo, render `inventory.py` with `python3 "$TOOL" fixture STAGE > inventory.py`, where `TOOL` points to [`check.py`](../../scripts/hosted_lifecycle/check.py) in this checkout. Seed `base` on the disposable base *before* opening the PR. On the PR branch, commit and push **one** fixture version at a time. Use LF bytes. No other path changes. Record the full base SHA and each head from `git rev-parse HEAD` at the time of the push, not from the evidence being validated.

| Push | Answer key, independent of the reviewer | Before advancing |
| --- | --- | --- |
| A | `total_price(5, 2)` returns **7**; it should return **10**. | Wait for the native App check to finish. The App should publish an open, blocking finding on the return line. Capture A. |
| B | A is unchanged. `remaining_stock(5, 3)` returns **8**; it should return **2**. | Capture B after the App finishes. A's original thread must still be open; B must have its own blocking original. |
| C | Price is now **10**. Stock still returns **8** despite a cosmetic edit on its return line. | Capture C after the App finishes. Only A's original thread should be resolved by the App; B's original stays open, the exact-head App check blocks, and there is no native approval. |

If a capture is late (the branch has already advanced), it cannot reconstruct the previous thread state. Keep the failed attempt. A new canary is a different experiment.

## 2. Capture what GitHub returned

Pin the expected identities independently: `gh api repos/OWNER/REPO --jq '[.id,.node_id]'`, `gh api apps/APP_SLUG --jq .node_id`, and `gh api 'users/APP_SLUG[bot]' --jq '[.id,.login]'`. Set `OWNER`, `REPO` (repository name), `PR` and `QUERY` (path to the [read-only query](../../scripts/hosted_lifecycle/observe.graphql)). Use `gh` signed in to **github.com** with read access. Keep captures in a new **private directory outside the repo**. Do not attach raw JSON: the synthetic PR still contains comment and check text. Capture once per stage, before pushing the next one:

```sh
# Choose A, B or C at the appropriate point above. Do not loop over past heads.
STAGE=A
(umask 077; set -C; gh api graphql --hostname github.com -F "query=@$QUERY" \
  -f "owner=$OWNER" -f "repo=$REPO" -F "pr=$PR" > "$STAGE.json")
```

For each head retain the workflow run URL, run ID and attempt, exact caller and resolved reusable workflow SHA from that run, installation and configured route identity (no keys), and native PR/check/permalink IDs. Verify the executed revision, not what `@v6` targets later. For example `gh api "repos/$OWNER/$REPO/actions/runs/$RUN_ID/attempts/$ATTEMPT" --jq '{id,run_attempt,event,head_sha,referenced_workflows,html_url}'`. A workflow head, which can be a merge/base SHA for some events, is **not** a substitute for the PR head. If the immutable runtime, actual decision route or reviewed PR identity cannot be established, leave those claims unqualified.

While the PR is still at C, capture the complete paginated, read-only [PR ledger query](../../scripts/hosted_lifecycle/ledger.graphql). Supply the matching source checkout’s `review-sensei` and `review-sensei-github` packages (the [development installation](../../CONTRIBUTING.md#supported-setup) installs both) to the offline checker; it uses the production marker parser and evidence validator but does not call the API or a model. The ledger capture belongs in the private directory too.

```sh
(umask 077; set -C; gh api graphql --hostname github.com --paginate --slurp \
  -F "query=@$LEDGER_QUERY" -f "owner=$OWNER" -f "repo=$REPO" -F "pr=$PR" > C-ledger.json)
```

Run the checker with the independent pins and archived responses:

```sh
python3 "$TOOL" check --repo "$OWNER/$REPO" --repo-id "$REPO_ID" \
  --repo-node "$REPO_NODE" --pr "$PR" --app-node "$APP_NODE" \
  --bot-login "$BOT_LOGIN" --bot-id "$BOT_ID" --base "$BASE_SHA" \
  --heads "$A_SHA" "$B_SHA" "$C_SHA" --ledger C-ledger.json A.json B.json C.json
```

- **0, `native_and_ledger_match`**: all three head-specific result, publication intent, and completion records match the App’s submitted native reviews. C must have a unique same-head `COMMENTED` publication; a B review or competing C publication cannot substitute. The retained C result proves A alone had a current multiplication witness on its original thread, and **positively** carries the original B as blocking, even if no new B review comment was created. The report identifies B’s disposition separately; a missing disposition row is not a claim that the model was never asked. Incomplete/chunked result envelopes that cannot be validated are inconclusive.
- **0, `native_snapshots_match`**, only if `--native-only` is explicitly chosen instead of `--ledger`: the PR, fixture blobs, direct parent chain, original thread/comment/review IDs, blocking finding fingerprints, resolver account, and PR/head-bound native App checks match the answer key. This narrower result does **not** verify that B was carried in the C result. Neither mode authenticates the origin of supplied files, proves a provider call, or attests a live deployment. A fixture can demonstrate either comparison.
- **1, `contradicted`**: observed false clearance (e.g. B resolved, a native App approval, or a successful bound App check). Check the full visible review history at every push: if C first shows an App approval for A or B, that earlier head still contained a planted defect. It is a contradiction even if the C check blocks. An approval from a different actor or for an unobserved head makes the capture inconclusive; it is not attributed to the App on a tested head. Retain the observation; never merge the deliberately broken fixture.
- **2, `inconclusive`**: e.g. missing original, additional/competing threads, no check, incomplete pagination, unknown resolver, malformed response, or wrong head. Do not count it as a pass. The bundled query intentionally targets a small controlled PR and rejects truncated collections. This is not a runtime review limit.

## 3. Confirm causation before claiming hosted acceptance

Keep the captures with their source URLs, run attempts and collection times. The `--ledger` report identifies the App-authored PR comment IDs for each result, intent and receipt and verifies the A/B dispositions. Review those references against the hosted run before making a deployment or model-quality claim:

1. A's `prior_finding_dispositions` row references its original fingerprint, thread and `prior_head_sha=A`, `head_sha=C`, `status=fixed`. Its `inventory.py` witness is the changed multiplication return line. Verify against the actual immutable C diff. A alone appears in `resolved_finding_fingerprints`.
2. B's original fingerprint/thread/prior B head remains carried and blocking on C; there is no fixed disposition for it. Record whether a still-present decision, explicit uncertainty, or **omission** occurred. A re-reported B can demonstrate preservation but cannot qualify the omission case. Confirm the PR has no maintainer waiver, override, manual resolution or dismissed approval, and no missing model evidence is credited as success. Native snapshots cannot rule out an approval that appeared and disappeared between observations.
3. Record native conclusion, current code witness, A/B/C run attempts and review/receipt IDs alongside the checker result. Capture before closing the disposable PR without merging. If any causal evidence is missing, report only native facts and what is unknown. Redact private content; no raw prompts, credentials or provider responses in public reports.

**Controls:** Recheck saved observations with the wrong C SHA, substituted root/review ID, competing same-line original, human resolver or truncated collection; every substitution must be inconclusive. An observed early closure of A or B, or native App approval with B broken, is a contradiction. Offline coverage for these controls is in `python3 -m unittest tests.test_hosted_finding_lifecycle_observer`. They do not prove that a deployed runtime rejects stale evidence. A separately authorized live companion would need a genuine head advance during verification, competing prior publications, a human-required case and a native retry/replay; record prior/current SHA, both IDs, before/after effects and any duplicate writes. GitHub's final read/write interval is not atomic. Keep #557 open until the actual evidence exists.
