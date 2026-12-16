# Review evidence, protocol v1

**An exit code is not an approval.** The [clean example](../../../../tests/fixtures/review-protocol/v1/review.json)
and the [advisory](../../../../tests/fixtures/review-protocol/v1/finding/review.json)
both exit zero. The second still owes a finding decision. Neither is live
evidence. Both use the same five native files except for the advisory's result.

This [#681](https://github.com/malsabbagh/review-sensei/issues/681) catalog
maps [`sensei.review.request/1.0`](request.schema.json) to a native
`ReviewRequest` and [`sensei.review/1.0`](review.schema.json) to exact
CLI evidence. These closed Draft 2020-12 schemas describe the shape.
The [reference adapter](../../../../tests/qualification/qualify_review_protocol.py)
checks the relationships and native semantics. Neither schema is input to
the released CLI. No Review package, hosted action or new authority is installed.

## Trust boundary

1. Before dispatch, the trusted Manager independently approves the operation,
   full candidate, reviewed base, route, effective configuration, categories,
   context, policy, budgets and required coverage. Retain its admitted
   **request bytes and SHA-256** separately. A task or contributor cannot
   supply those pins. Use the [qualified release](../../../validation/review-0.9.4.md)
   and verify its archive, installed payload and inventory capability first.
2. Run only `review-sensei plan --diff candidate.patch --json --diff-inventory-only`
   to capture the original inventory. This is not a second review. The
   authorized Manager runner owns any single review invocation, its identity,
   explicit `--exit-semantics review`, observations, execution accounting and
   retention. Record the **review bytes and SHA-256** in its trusted journal.
3. The importer must authenticate the runner and both pins through that
   journal, check they belong to the outstanding operation, and verify the
   retained bytes and native semantics. Never take pins from the packet being
   checked, an untrusted PR or a contributor's command line. A digest proves
   equality, not origin. The examples below use **public fixture pins only**.
4. The check returns consistency facts, not a signature, authorization, QA
   assessment, GitHub approval or permission to settle an operation. A
   qualification example cannot satisfy an independent live review. A missing
   or uncertain receipt holds; never infer completion or dispatch again on
   import. Review owns batching, recovery and PR writes.

## What the 0.9.4 producer can prove

The [analysis CLI](../../../review-pipelines.md#verification-and-approval-are-separate-boundaries)
emits **legacy** results. The qualified wheel and inventory operation do
not qualify that result for live import. This version of the checker always
holds `independent-cli`, even with complete coverage, a provider submission
and a claimed confirmed result. Only qualification examples can be consistent.

The [installed proof](../../../../tests/qualification/test_review_protocol.py)
runs that CLI with a fixture response, pins the original result and outcome
separately, and exercises the public `prepare_publishable_review` verifier
without another submission. A separately retained, typed candidate matches
the exact snapshot, changed line, selected comment, verdict and recorded
verification decision. That verifies **one finding**, not the review:

- An empty candidate sequence produces no verification decisions. A
  publication policy label cannot establish that the input set was complete.
- The derived publication result carries no file or hunk coverage. Never
  replace the original result, copy its coverage onto the derivative or
  parse legacy prose into invented candidate records.

A qualified producer or trusted integration still needs to attest the
**complete** candidate input set (including an explicit empty set), bind it
to the original invocation, snapshot and coverage, and retain the original
and derived bytes plus all decisions and omissions under independent pins.
That proof is absent in the released CLI. This mapping does not add it.
See [the installed boundary and proposed producer prerequisite](producer-provenance.md)
before scheduling #682.

## Reproduce without inference

Use the independently installed 0.9.4 core, its original qualified wheel
(`WHEEL`) and an approved checkout of this adapter. No hosted package or
provider is required for this command. From the repository root:

```sh
N=tests/fixtures/review-correspondence/v1
Q=tests/fixtures/review-protocol/v1
# Check the catalog's exact native bytes and linked sidecars before copying.
python -m unittest tests.qualification.test_review_protocol.ProtocolTests.test_catalog_original_and_normalized_digests || exit 1
D="$(mktemp -d)" || exit 1
cp "$N"/candidate.json "$N"/candidate.patch "$N"/inventory.json "$N"/result.json "$N"/outcome.json "$D/"
cp "$Q"/request.json "$Q"/review.json "$Q"/config.yml "$Q"/context.json "$Q"/snapshot.json "$D/"
python -I tests/qualification/qualify_review_protocol.py \
  --wheel "$WHEEL" --bundle "$D" \
  --request-sha256 85502e236c212fce8d2e5ed613e1261f981802304c2624892c56edfc03100d72 \
  --review-sha256 958d7c461468e0958cf1a5132c19fad8385ba724bba3a5f5e1ef33fc3ca0b835
```

Expect exit 0, `status: consistent`, `purpose: qualification` and zero provider
calls. A second run returns the same report without changing any files.
Overlay `cp "$Q"/finding/*.json "$D/"` and repeat with review digest
`3cde73b4d2cb9360e011486f933eccb4893e6282353ed895afd4bc26100a93a4`.
Expect exit 2, `held`, one confirmed advisory and one open obligation. Other
invalid or unsupported evidence, missing report or an unexpected exit must
also hold. The checker does not execute Git, read network data or run a model.

## Mapping

All fields in each schema object are required. Nullable means explicitly
unknown or absent, not an invitation to synthesize a default.

| Request fact | Source and comparison |
| --- | --- |
| `purpose`, `admission_id`, `operation_id`, `invocation_id` | Distinct Manager admission, Manager operation and Review invocation identifiers. Do not infer a Review invocation from a workflow ID. |
| `producer` | [#680 lock](../../../validation/review-0.9.4.lock.json), exact archive and installed package members except install-rewritten RECORD. Verify inventory support, never trust version alone. |
| `candidate`, `candidate_sha256` | Exact clean `sensei.candidate/1.0` in `candidate.json`. Its repository identity is native data, **never** a path to follow. Its `diff_sha256` covers untouched `candidate.patch`. |
| `base_sha`, `merge_base_sha`, repository and PR | Pin both branch base and unique merge base. Native request and outcome use the candidate's base commit (merge base) and commit (head). GitHub repository and PR must both be present or both null for local CLI. Verify the actual Git relationship separately via [#733](../../../review-correspondence.md). |
| `generation_profile`, `inventory`, `inventory_sha256`, `required_coverage` | Git text diff and its ordered native `inventory.json`. Rebuild using the released inventory parser. Ordered path list and original global 1-based `{index,path}` hunk keys must match. Only full coverage can qualify. |
| `route`, `categories` | Build native model and ordered active category IDs. Fixture maps to fixture/fixture-v1 for qualification only. The independent CLI profiles describe local-ollama → ollama/loopback (no cloud model) and deep-verification → cloud-ollama → ollama at https://ollama.com/api using deepseek-v4.1-flash:cloud. Profile support is not live qualification. |
| `config_sha256`, `context_sha256`, `policy_sha256`, `evidence_policy` | Pin effective trusted config bytes (`config.yml`), context data (`context.json`), native verdict policy digest and required evidence level separately. No task text becomes policy. This offline reader does not interpret YAML, resolve credentials or authorize egress. The runner must verify effective settings. |
| `budget` | Native work-call and prompt byte ceilings; separately bound total observed calls, prompt bytes and elapsed milliseconds. The runner enforces each request deadline and actual submissions. A one-shot outcome alone cannot prove per-request timing. |
| `snapshot_sha256` | Null for no snapshot, or exact `snapshot.json` containing the changed text post-images. Check paths and Git index IDs as consistency hints. Trust comes from the full independently admitted bytes, not abbreviated IDs. |

| Review fact | Source and comparison |
| --- | --- |
| `request_sha256`, `invocation_id` | Exact request bytes and the observed invocation ID. One-shot capture; reformatting JSON changes the raw identity. |
| `result_sha256`, `outcome_sha256`, `exit_code` | Retain original `result.json`, `outcome.json` and runner exit separately. Validate native schemas, `ReviewResult`, `RunOutcome`, route, stage completion, usage and subject. A lost result can use nulls only as a hold. |
| `coverage_sha256`, `verdict_sha256` | Normalized hashes of the native result's `coverage` and `review_verdict` subdocuments, **not** replacements for the original bytes. Match ordered enumerated paths and hunks plus exactly one reviewed file summary per path; summaries themselves may be sorted. Require the selected-comment binding, admission string, both unselected flags and matching policy. Use Review's native exit precedence. |
| `evidence_policy`, `findings` | In selected order retain raw `finding-N.json` (`CandidateFinding`) and `verification-N.json` (`VerificationResult`), N starting at 1. Bind lifecycle fingerprint and exact instance separately. Replay the native verifier on the pinned snapshot and changed lines; compare decision bytes semantically and require host-derived completion, not a claimed boolean. The v1 reader checks new, confirmed selected findings under high-signal publication policy. Other mappings hold. Even an advisory awaits disposition. |
| `execution_effect`, `publication`, `recovery`, `obligations` | Preserve the original runner's confirmed/not_sent/unknown execution, independent publication state, none/resumable/paused/held recovery state and outstanding obligation IDs. Only confirmed execution, not_requested publication and no remaining work can be clean on this non-publishing route. Unknown usage stays null. |

A legacy empty review, missing native verdict, partial coverage, unrepresented
decision, unsupported lifecycle, pending publication or unknown effect cannot
qualify. No native result is upgraded. A provider count is not a CLI invocation
count. The test exercising the actual local CLI with a fixture backend records
one **simulated** submission and legacy evidence, which holds.

## Portable fixtures and limits

The [catalog](../../../../tests/fixtures/review-protocol/v1/catalog.json)
pins both schemas and examples. The catalog pins each review envelope; the advisory envelope in turn
pins `finding-1.json` and `verification-1.json` by their original bytes.
The five original files are shared with
[#758](../../../../tests/fixtures/review-correspondence/v1/). Its two private
qualification wrappers remain unchanged and are **not** v1 envelopes. Keep
the original UTF-8 bytes. Normalized hashes alone use sorted keys, ASCII
escapes, compact separators, no nonfinite numbers and no trailing newline.
Only the two nested digests above and explicitly labeled normalized hashes
use this convention. Reject duplicate JSON keys and unknown fields. Wire
counts are integers, not booleans or decimals.

Bundle names are fixed; no data supplies a filesystem path. Use isolated
trusted directories. The adapter admits nonempty, regular, non-symlink files
up to 1 MiB each (2 MiB for the result), 8 MiB per bundle read and 4 MiB for
the wheel, plus native limits. Keep real evidence private: it includes source,
paths and context. The report contains only digests, states and counts.

[31 cases](../../../../tests/fixtures/review-protocol/v1/cases.json) specify
dot-separated field replacements on the clean sample, including zero-based
array indices. The [executable recipe](../../../../tests/qualification/test_review_protocol.py)
re-pins changed test inputs and their dependent digests so semantic refusals
are exercised separately from missing or altered bytes. For the full offline
suite install the paired hosted test dependency and run:

```sh
python -m pytest tests/qualification/test_review_protocol.py \
  tests/qualification/test_review_correspondence.py tests/core/test_plan_diff_inventory.py
```

[Manager #8](https://github.com/malsabbagh/manager-sensei/issues/8) owns
the joint catalog. [Manager #9](https://github.com/malsabbagh/manager-sensei/issues/9)
and [Code #74](https://github.com/malsabbagh/code-sensei/issues/74) own trusted
dispatch/import. [Review #682](https://github.com/malsabbagh/review-sensei/issues/682)
owns the separate live proof. See [ADR 0152](../../../adr/0152-review-protocol.md).
