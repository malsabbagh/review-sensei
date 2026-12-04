# V6 finding-equivalence evaluation, V1

This corpus freezes **six synthetic review snapshots and ten prior/current
finding pairs**. No repository, PR, source file or claim comes from a customer
or a real review. The harness exercises the actual V6 association stage and the
direct Clef reply parser with local bytes. It does not run the primary reviewer,
write to GitHub, or establish whether Clef is available or good at this task.

The answer key requires the same operation, failure condition and consequence on
a supplied current line. Wording, file, and line-number similarity are not
evidence. Each gold label names one of:

- **Same:** a supported duplicate, with the exact acceptable witness.
- **Distinct:** the claims clearly describe different defects.
- **Uncertain:** there is too little evidence to choose either of those.

Expected thread links are labeled separately. Two genuinely matching originals,
and a match with an unresolved competitor, must both result in **no unique
link**. There is also a no-match control with similar prose in the same file.
The reasoning is in [the corpus](corpus.json) and is never added to a provider
request. Use a new version if adjudication changes. Do not edit V1 against
model results.

## Reproduce offline

Install the exact candidate core and GitHub wheels into a fresh environment.
From outside the checkout, run this command with your environment and checkout paths:

```sh
"$WHEEL_VENV/bin/python" -I "$CHECKOUT/scripts/evaluate_clef_equivalence.py" > controls.json
```

The canonical corpus SHA-256 is
`9953ef59c3f721ff65d708cea372631b573573102b35286f42c7a7df0fb1dedb`.
The JSON includes the harness digest, installed version strings, validated
choice IDs, prior IDs, link outcomes and request digests. Supply exact commit
and wheel SHA-256 values alongside the report; equal version strings do not
prove equal bytes.

| Offline control | Supported matches | False matches | Missed matches | Correct abstentions | Correct unique links |
| --- | ---: | ---: | ---: | ---: | ---: |
| Decisions disabled | 0 | 0 | 5 | 0 | 0 |
| Scripted answer key | 5 | 0 | 0 | 2 | 2 |
| Scripted answer key, prior IDs reassigned | 5 | 0 | 0 | 2 | 2 |
| Force a match at the first admitted line | 0 | 10 | 5 | 0 | 0 |

A wrong witness can be a false match **and** a missed supported match. A refusal,
invalid response, or disabled pass is **unobserved**, not a correct abstention.
A correct link requires both the right original thread and a supported witness.
The JSON also counts false links: a wrong line can pass structural checks yet
fail this independent evaluation. These controls verify the grader, not a model.

## One optional live canary, only after separate approval

Prepare the single default case offline:

```sh
"$WHEEL_VENV/bin/python" -I "$CHECKOUT/scripts/evaluate_clef_equivalence.py" \
  --prepare-canary > packet.json
jq -j .body packet.json > canary-body.json
```

This writes one exact native request, but does not send it. It includes one
known match and one similar-but-distinct competitor. Have an authorized operator
confirm the account's direct API/model access and an external spend ceiling
before sending. The **only** proposed dispatch is one HTTPS POST of those exact
body bytes to `https://ollama.com/v1/systemone`, `model=clef`, with the selected
account's already-configured bearer credential supplied by its secret mechanism.
Use a 15-second wall timeout and an 8 KiB reply cap. Disable redirects, retries
and fallback, including fallback to local Ollama or OpenRouter. No PR data, no
GitHub writes, and no attempt if the authorized spend cap cannot be enforced.

In a private temporary directory, replay the accepted response body offline.
Pass the SHA-256 of the bytes **actually sent**, not one copied from a different
run, and remove the raw response after scoring:

```sh
"$WHEEL_VENV/bin/python" -I "$CHECKOUT/scripts/evaluate_clef_equivalence.py" \
  --replay-canary response.json --sent-sha256 "$SENT_BODY_SHA256" > canary-score.json
```

Exit **0** means the captured reply validates and matches the selected case;
**1** means a validated reply disagrees with the labels; **2** means the reply
or inputs could not be validated. The sanitized JSON has request and wire
digests, choices, usage counters, requested/returned model, and byte counts.
The replay is still labeled offline. Separately record the exact artifacts,
verified destination, one attempted dispatch, HTTP status, elapsed time and
actual billed cost, or mark billing unknown. Do not retain credentials, raw
provider output or prompts in results. An API refusal or unavailable route ends
the canary and does not justify a second call. A single passing canary proves
only the observed path and response.

## Later paired quality check

With separately approved bounds, freeze the same reviewers' findings, current
excerpts, corpus revision, model configuration and exact wheel pair. Compare
Clef against the disabled baseline on those same cases, never regenerating the
primary review or exposing gold labels to Clef. Prepare and replay each frozen
case using `--case CASE_ID` in both commands, and record every case, including
timeouts and refusals. Report witnessed matches, false/missed matches, correct
abstentions, false/missed thread links, usage and latency by case. The disabled
baseline should make no decision requests and will miss known links. Require
no false links or unsupported promotions before extrapolating, and expand
independently labeled coverage before making any production-quality claims.
The broader review/triage evaluation and its promotion rules are separate.

[Blind whole-run scoring](../blind-v1/README.md) extends these controls with
separately frozen inputs/labels, explicit missing observations, and an original
primary blocker through the aggregate decision stage. Neither suite makes a live call.
