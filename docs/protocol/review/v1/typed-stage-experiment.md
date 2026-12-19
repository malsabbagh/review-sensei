# Offline typed candidate intake experiment

[Review #682](https://github.com/malsabbagh/review-sensei/issues/682) needs one
independent review that can prove where its finding set came from. This
checkout-only experiment exercises that seam with a **single full-text stage
and the local fixture provider**. It is not an installed option, support for
a live route, a new public import profile, a publisher, or proof of settlement.

The harness opts in by replacing the stage response parser for a single
native CLI call. It still uses the native request, stage selection, bounded
dispatch, result validation, outcome, coverage and exit semantics. It
checks that the local fixture call received the admitted raw diff and active
lenses. The stage must explicitly return a native candidate array, even if
empty; missing, null, invalid and extra fields hold. Accepted stage bytes
are retained **before** projection into the native comment type. Coverage
comes from the original CLI run, not from the length of the candidate array
or the output of the finding verifier.

## Retained evidence and readback

The private capture directory contains:

| File | Evidence |
| --- | --- |
| `stage-prompt.utf8`, `typed-stage.json` | Exact prompt at the local fixture boundary and the complete typed stage response. The reader rechecks the exact admitted diff within the prompt and native usage separately. |
| `result.json`, `outcome.json` | Original native CLI files, retaining the legacy label, independently measured invocation usage and complete ordered coverage. |
| `verified-result.json`, `verification.json` | The distinct native deterministic verification result and decisions against the admitted snapshot and changed lines; no copied coverage. |
| `capture.json` | Fixture-only `review-sensei.typed-stage-fixture/1.0` record: original invocation, admission and operation, request/coverage/stage-plan and artifact digests, outcome exit, candidate count and observation state. |

The runner must retain original admitted inputs and the raw capture digest
outside the packet. Replay requires both pins, rechecks every original
artifact and reproduces the verifier output without calling the CLI or a
provider. Failed verification can retain both observations while the
capture is held. An unsupported plan, unrepresented selection, conflicting
coverage, lost artifacts or interruption never proves completion. An
existing capture directory cannot be reused. This is a fixture operation,
not durable dispatch accounting for a live runner.

These private artifacts can contain source and fixture output. Never upload
real prompt, context, snapshot or provider response bytes to Git or PR
comments. Nothing in this evidence format advertises live eligibility; the
fixture report always has `acceptance_eligible: false`.

## Run against the installed core

Install the approved [0.9.4 wheel](../../../validation/review-0.9.4.md)
independently. From a trusted checkout of this experiment, set `WHEEL` to the
original wheel path:

```sh
umask 077
D="$(mktemp -d)" || exit 1
N=tests/fixtures/review-correspondence/v1
Q=tests/fixtures/review-protocol/v1
cp "$N"/candidate.json "$N"/candidate.patch "$N"/inventory.json "$D/"
cp "$Q"/request.json "$Q"/config.yml "$Q"/context.json "$Q"/snapshot.json "$D/"
printf '%s\n' '{"summary":"Synthetic review","candidates":[]}' > "$D/stage.json"
STAGE_SHA="$(shasum -a 256 "$D/stage.json" | cut -d ' ' -f 1)"
REQUEST_SHA=85502e236c212fce8d2e5ed613e1261f981802304c2624892c56edfc03100d72
python -m tests.qualification.typed_stage_fixture \
  --wheel "$WHEEL" --bundle "$D" --request-sha256 "$REQUEST_SHA" \
  capture-fixture --stage "$D/stage.json" --stage-sha256 "$STAGE_SHA" \
  --capture "$D/first"
```

Expect `observed`, zero candidates, no live calls and no acceptance. Save the
reported `capture_sha256` in a trusted note independently of the capture.
Run the same command prefix with
`replay-fixture --capture "$D/first" --capture-sha256 "$CAPTURE_SHA"`, using
that saved digest. Expect the same report and no repeated submission. The
[tests](../../../../tests/qualification/test_typed_stage_fixture.py) also
exercise a typed advisory, a finding that cannot be verified, a missing
collection, stale/mismatched evidence and incomplete readback.

## Before starting the live pilot

Move this intake into an explicitly approved Review-owned stage format,
including a pinned plan for the required scope and effective route. The
experiment only handles one local stage, complete ordered text coverage
and a frozen snapshot. Do not infer an activated typed stage from a legacy
result or silently expand to batching, incremental/resumed work or a new
provider. Independently qualify the resulting installed producer build and
approved provider/model with exact invocation, budget and effect accounting,
original and derived artifacts plus lossless candidate/disposition closure.
Code and Manager must verify the trusted capture before they admit that
build. Only a separately authorized #682 run can provide the actual
independent CLI and GitHub App evidence on the same change.
