# Replay the installed reassessment qualification

This optional local check exercises a real installed ReviewSensei against a disposable Git repository and simulated GitHub and model endpoints. It verifies two findings on the same changeset: a RIGHT-side question on a two-hunk edited rename and a LEFT-side question on a deleted rule. No paid provider, GitHub repository or release is touched.

Build and install both wheels from the exact, clean source commit using the [installed candidate setup](v6-three-head-finding-lifecycle.md). Run the following from that checkout, with its separately installed Python:

```sh
"$INSTALLED_PYTHON" -m tests.qualification.qualify_v6_installed_candidate \
  --source "$SOURCE_COMMIT" --core-sha256 "$CORE_WHEEL_SHA256" \
  --hosted-sha256 "$HOSTED_WHEEL_SHA256" --check-contract ledger \
  --reassessment-edges-only --edge-proof-dir "$NEW_DIRECTORY"
```

The proof directory must not exist; omit it to discard the synthetic records when the run finishes. Capture the exit status. A pass prints the exact source and observed case counts; a missing or mismatched prerequisite is not a pass.

1. The ordinary installed review first publishes both genuine inline questions while their GitHub-style patches expose anchor lines. They belong to the same original review on the same immutable synthetic head.
2. Before reassessment the *fixture only* suppresses the per-file REST patch for the deletion through `.git/info/attributes`. No tracked bytes, commit or blob changes. The complete hunk can still be recovered from the immutable source. Two independent text hunks in the edited rename and one in the deletion are compared line by line with `git diff --text -M`. An unmatched scripted response cannot resolve a root.
3. Separate restored copies of the ordinary PR state run both single-file targeted comments and explicit two-file grouped comments: once against the original rename root and once against the original deletion root. The qualifier compares the actual single-file `current_file_diffs` and grouped `literal_patches` to Git without substituting one evidence format for the other. A correctly bound synthetic answer with witnesses from **both** files must resolve exactly the selected native thread, not the other or the PR. When the old deleted blob returns an actual simulated HTTP 404, the installed entrypoint must refuse, with no inference and both threads open.
4. Replaying each successful authenticated comment in a separate installed process must not run inference again or change durable reviews, checks or threads. The processing reaction may be added and removed. The receipt includes the Git fixture, the stock installed transport’s HTTP and provider observations, both original IDs, original and synthetic heads, wheel hashes, actual workflow outcomes and all three hunk sets. The exported repository has no private origin and no test-only REST rendering override. The runner does not install a Python profiler; an independent observer may verify the subprocess and physical calls.

5. The same command runs a separate synthetic PR for three rule files. All three are changed at one head, and all have their per-file REST patch withheld. Starting with the same authentic pending thread, event ID, and human explanation, the three comments differ only in their explicit evidence path. The UTF-8 text case must physically fetch both rule blobs, pass the exact rule and code hunks to one simulated inference, clear that thread and replay without duplicate work. A NUL or invalid UTF-8 byte instead must yield `v6_reassessment_diff_unverified` after physically fetching the available blob, with no inference, thread resolution or change to the review. The separate `rule-repo` and `rule-evidence.json` preserve the exact immutable bytes and observed HTTP, provider and review records. These are deliberately **not** HTTP 404 cases.

This is installed behavior with controlled transports, not a claim about a real hosted PR or model accuracy. The original fixture's LEFT anchor deliberately remains visible for ordinary publication; an opaque *initial* REST patch is not evidence that GitHub published an inline root.
