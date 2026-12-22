# Qualify installed v6 indivisible reassessment

From the source checkout, use a Python environment with core and hosted installed from their exact local wheel archives. Keep those archives at their installation paths. The qualifier verifies their hashes, their installed bytes, their package contents against the exact requested Git commit, and the origins of the imported packages.

```sh
python -m tests.qualification.qualify_v6_installed_indivisible \
  --source "$(git rev-parse HEAD)" \
  --core-sha256 "$CORE_WHEEL_SHA256" --hosted-sha256 "$HOSTED_WHEEL_SHA256"
```

One disposable Git head changes a stock calculation and a single-line warehouse snapshot. One real installed review publishes a pending stock question. Its receipt and unresolved thread must be present when the workflow reports `v6_published_verdict_unverified`. Each arm starts with a byte-identical copy of that same PR and coordinator state, on the same immutable base and head, with the same finding, exact thread, factual reply, and comment ID.

- **Target only:** the maintainer requests reassessment of the stock calculation. One local fixture request receives its complete changed hunk and resolves that thread. Remaining coverage keeps the check at `action_required` and prevents approval.
- **Joint evidence:** the only change in the maintainer command is an explicit `Evidence paths:` line selecting the snapshot as required as well. The installed command must return `v6_reassessment_diff_does_not_fit` with no model request, prefix review, recorded clearance, or approval.

An identical small-case event is replayed in a new process. The qualifier checks the actual review, issue-comment, inline-comment, thread and check-run state, as well as the transport: the only writes allowed on replay are the transient processing reaction and its removal. A GitHub check run is not a reaction.

The JSON report records the immutable subjects, blob and finding identities, seed receipt, native terminal diagnostic, and observed effects (including the replay reaction pair). Keep both wheel archives, the checkout test helpers and both package source roots unchanged. Exit 0 means the qualification passed. Exit 1 indicates a failed scenario, including a mismatch in the synthetic Git fixture. Exit 2 indicates a blocked prerequisite, such as an unverifiable source commit, dirty package or test files, incorrect wheel digest or unexpected import origin. This is an opt-in, offline installed-workflow test, not a GitHub-hosted approval or a live model evaluation. Its Git objects and installed command are real; GitHub, the coordinator, and the model transport are local test doubles. It does not change workflow or release defaults.
