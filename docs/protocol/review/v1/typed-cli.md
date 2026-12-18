# Opt-in local evidence (experimental)

The [published 0.9.5 core](../../../validation/review-0.9.5.md) supports this
option. The 0.9.4 wheel lacks it. This is a private
runner-to-CLI format, not an extension of the public review-result schema,
a release qualification, or a way to import a review into Code. The existing
protocol checker still holds independent CLI acceptance.

Use a fresh, private directory and the exact options below. The runner must
authorize and pin the executable, policy, immutable base and candidate, original
diff and snapshot *before* launch. No input is discovered in a checkout.
The configuration must be the literal UTF-8 bytes `schema: 1\n` (one LF).
There is one full text unit, one correctness stage and at most one call.
No custom stages, transaction, learning, enrichment, publication, decision
pass, retry, background dispatch, fallback or remote provider.

```sh
review-sensei --diff input.diff --config config.yml \
  --base-sha "$BASE" --head-sha "$HEAD" \
  --provider fixture --model fixture-v1 --fixture-response fixture.json \
  --format json --exit-semantics review --no-learning-proposals \
  --output result.json --outcome outcome.json \
  --evidence-request request.json --review-evidence evidence.json
```

The deterministic fixture stage accepts, for example,
`{"summary":"Checked the changed arithmetic.","candidates":[]}`.
For a separately authorized local invocation only, replace the provider line
with `--provider local-ollama --model LOCAL_MODEL` and adjust the admission.
The endpoint is fixed to the ordinary loopback Ollama API, with no API key,
a fixed model, a 4,096-token output ceiling and mandatory completion metadata.
The full snapshot is **not** placed in the prompt. The diff and snapshot
digest are. Only the fixture and simulated local transport have been tested;
this is not a qualification of a live model, its privacy, or its accuracy.

## Frozen request

`request.json` is one object with exactly these fields:

- `schema`: `review-sensei.evidence-request/1`; `invocation_id`: 64 lowercase
  hex digits from the trusted runner's unique admission. Never reuse it.
- `base_sha` and `head_sha`: distinct full lowercase Git SHA-1s. `diff_sha256`
  and `config_sha256` are hashes of the exact supplied bytes.
- `provider`, `model`: exactly the CLI selection. `fixture_sha256` is the
  digest of the exact fixture response or JSON null on the local route.
- `snapshot`: map of all postimage paths in the diff to complete UTF-8 Git
  blob text at the admitted head. No deleted paths or unrelated files.
  A deleted file is present in the **diff, inventory and coverage**; it
  has no head blob. Including its old contents (even with a recomputed
  snapshot digest) invalidates the request.
  `snapshot_sha256` is SHA-256 over compact, key-sorted, ASCII-escaped
  JSON (`json.dumps(snapshot, sort_keys=True, separators=(",", ":"))`).
  Review checks paths, bounds and hunk postimages. Only the runner can
  authenticate unchanged content, the base and the actual Git object IDs.

The stage must supply an explicit summary and an ordered `candidates` list
of [native candidate findings](../../../../src/review_sensei/schemas/candidate-finding.schema.json).
Absent, null, malformed, duplicate-key or extra collections fail closed. The
runner must preserve the distinction between no evidence and an empty list.

## Capture and recovery

Each document is at most 1 MiB. Use a private filesystem supporting hard
links. Each complete file is published create-only; the three paths are
**not** one atomic transaction. After verification, the CLI writes
`result.json`, the extra evidence and finally `outcome.json`. An interrupted
write can leave earlier files. A failed native stage can emit a failed
outcome alone for accounting. Even `reviewed` refers to analysis, not a clean
verifier result or a successful process exit. The additional
`review-sensei.evidence/1` record contains:

- `admission` (the exact request fields except the source snapshot),
  original `inventory`, original `coverage`, `stage` (`typed-correctness-v1`),
  the digest of the exact intake text (`response_sha256`), and the
  complete validated `stage_output` before deduplication with its canonical
  SHA-256 (`stage_output_sha256`, same JSON encoding as the snapshot);
- `verification`: unchanged derived `result` (without coverage), native
  `decisions` in candidate order, `policy_sha256` and `unpublished`.
  The last count includes provisional comments replaced in the derived
  result, not only rejected candidates;
- SHA-256 of the original files (`result_sha256`, `outcome_sha256`) and the
  intended review `exit_code`. An unresolved or rejected finding cannot
  become a clean empty set. Even a zero exit may have advisory findings.

A trusted runner captures the **actual** process exit and all three byte
strings atomically in its own journal. No output file proves a process
terminated. Recheck all pins, ordered original file and hunk coverage,
execution counters, findings, decisions and actual exit on replay.
Any missing or contradictory evidence is a hold, not permission to
redispatch, approve, publish or infer a clean review. Retain the original
observation on rollback; stop making new admissions. Treat all files as
private source-bearing material, never as workflow logs or PR artifacts.

## Reproduce the offline controls

Use a fresh virtual environment containing the **built** wheel and its pinned
runtime dependencies. From outside the repository, with `SRC` pointing to
the checkout and `VENV` to that environment:

```sh
"$VENV/bin/python" -I -m unittest discover -s "$SRC/tests/qualification" \
    -p test_cli_review_evidence.py -v
```

The tests use the installed CLI entry point, synthetic Git text and no live
provider. They additionally stub the loopback transport and replace parts of
the native service to exercise incomplete results. The fixture must receive
the full original diff as the final prompt section, not just a subset with a
matching inventory. Reading a sidecar in a consumer is **not** tested by
these producer controls: that requires a separate installed runner and an
observed process exit.
