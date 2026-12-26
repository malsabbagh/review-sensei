# ReviewSensei evaluation corpus v1

This directory contains the CC0-1.0 synthetic corpus used by ReviewSensei's
deterministic fixture evaluation. All source files, diffs, provider responses,
and expected results are synthetic and intentionally contain no private,
production, personal, or secret material.

Run the corpus validator:

```bash
python scripts/validate_evaluation_corpus.py
```

Run the deterministic fixture evaluation:

```bash
python -m review_sensei evaluate --mode fixture --corpus evaluation/v1/corpus.json
```

Run from the checkout root with the matching ReviewSensei version and
`jq` installed. Select `--format json` explicitly. A `.json` file extension
alone leaves the output in plain text. The comparison requires a complete
review with full coverage and checks the six fields in the expected fixture.
Additional runtime fields can vary. A match prints `true` and exits with
status 0.

```bash
review-sensei --provider fixture \
  --fixture-response evaluation/v1/responses/off-by-one.json \
  --diff evaluation/v1/diffs/off-by-one.patch \
  --model fixture-v1 \
  --no-learning-proposals \
  --format json \
  --output /tmp/review-sensei-off-by-one.json

jq -e --slurpfile expected evaluation/v1/expected/off-by-one.review.json \
  '.review_status == "complete" and .coverage.fully_reviewed == true and
   ({summary, comments, provider, model, learning_proposals, evidence_policy} == $expected[0])' \
  /tmp/review-sensei-off-by-one.json
```

The manifest in `corpus.json` must list every file in this directory. Adding,
removing, renaming, or changing an expectation is a corpus change and must be
reviewed like any contract or threshold change.
