# Blind Clef evaluation: completion is not correctness

This is an **offline** four-packet benchmark for [#161](https://github.com/malsabbagh/review-sensei/issues/161). It builds on the [V1 association controls](../v1/README.md). The [hosted canary](https://github.com/malsabbagh/review-sensei/pull/630) observed a successful transport, but its primary findings were optional. Here the primary review is frozen and one original finding is explicitly **blocking**. For a warehouse of 10 bins with 6 used and 3 reserved, only 1 is free. The supplied function returns 4. The decision cannot remove that finding, replace it, or make it optional.

The other three packets cover four prior/current pairs: a moved defect plus a different defect in the same function, a plausible defect with no code behind the helper to verify it, and an unrelated concern. Selecting a nearby line is not enough to identify a moved defect. The [inputs](inputs.json) and [scoring key](labels.json) have separate frozen hashes; preparation does **not read the key**. These are author-labeled public fixtures, not secret or independently adjudicated test data. The primary blocker flag is a real input to aggregate triage, not a grading hint added to the request. Only the packet body belongs in a model call. Do not send the scoring key, the README, test code, or any customer review data.

## Run against two installed candidate wheels

From outside the source checkout, using an environment with both wheels installed:

```sh
"$WHEEL_VENV/bin/python" -I "$CHECKOUT/scripts/evaluate_clef_blind.py" --prepare > packets.json
printf '{}\n' > empty-capture.json
"$WHEEL_VENV/bin/python" -I "$CHECKOUT/scripts/evaluate_clef_blind.py" --score empty-capture.json
```

`--prepare` outputs a dictionary from SHA-256 to the exact UTF-8 request body, with no case names or labels. Both commands use the real decision adapter with an in-memory transport. Neither command calls a model, needs credentials, sends GitHub writes or dispatches the packets. No new paid canary is part of this change.

`--score` accepts a **private** JSON object keyed by the digest of the actual dispatched bytes. Each value is `{"outcome":"response","body":"<exact native response text>"}`, `{"outcome":"timeout"}` or `{"outcome":"unprocessed"}`. Missing keys are unprocessed, not successful. Do not commit raw replies. The report carries only public fixture judgments, closed choices and counts. The manifest and each response are bounded. Unknown digests and ambiguous manifests are rejected. A digest binds the replay to expected wire bytes; it does not authenticate an operator's observations or prove a live dispatch. The score records both evaluation script hashes; keep exact installed wheel hashes and source revision beside it. `retention_check_exercised` distinguishes a measured result (including error-handling replay) from a missing blocker observation.

| Offline control | Correct interpretation |
| --- | --- |
| Scripted correct answers | 4 validated packets; 1 supported match, 2 distinctions, 1 correct abstention; original blocker retained |
| A complete reply selects the wrong line | All 4 packets validate, but it is a false link and a missed supported match |
| An optional downgrade is proposed for the blocker | Wrong semantic judgment, but the original still blocks: **0 false clearances** |
| A test mutation drops, replaces or declassifies that exact blocker | **1 false clearance**, even with 4 valid packets |
| Empty capture | 4 unprocessed packets, 0 correct abstentions; blocker preservation **not observed**, not zero false clearances |

Exit 0 means complete, correct **offline replay for these cases**, not approval; 1 means complete response coverage with a wrong judgment or lost blocker. Exit 2 means incomplete observation, an otherwise correct case that still needs unobserved verification, or unusable input. When a wrong result and missing evidence coexist, the report retains both but exit 2 takes precedence. A reported transport timeout, refused or invalid answer is not a model abstention. An `uncertain` choice with enough evidence can also be a wrong answer. No synthetic primary follow-up is allowed to stand in for missing verification. `false_clearances` measures loss of the exact primary blocking finding across the decision stage, not an observed native GitHub approval.
