# Comparing three ways to repair a finding

[Issue #825](https://github.com/malsabbagh/review-sensei/issues/825) asks whether
integrated preview improves repairs or saves human work at acceptable cost.
**No held-out trial has run.** The examples below test the scorer using invented
case labels and outcomes. They contain no performance measurements.

## Replay the public controls

From the source tree, use Python 3.11 or newer. The
[scorer](../../tests/qualification/compare_autofix.py) uses the standard library.
It reads two local JSON documents and its own source. It never loads a provider,
uses GitHub, executes a patch or writes a branch.

```sh
scorer=tests/qualification/compare_autofix.py
data=tests/fixtures/autofix-comparison
python -IB "$scorer" freeze "$data/synthetic-plan.json"
python -IB "$scorer" score "$data/synthetic-plan.json" "$data/synthetic-observations.json" \
  --registration-sha256 98f00f856ec5854800d2078abecc10125a44389024db63e94d522e05931edeb2 \
  --observations-sha256 e7ca5ef2a9a6bf2d9bd0f219d642a5f75227869573d87e30f09715f4eb38e0b6
```

Exit 0 means scoring completed. Check `recommendation` and `holds` separately.
Exit 2 means the scorer refused the inputs. Preserve the files and diagnose the
mismatch. Do not spend another model call to repeat scoring.

| Synthetic case | Direct model and manual edit | Standalone CodeSensei | Integrated preview | Integrated vs direct | Integrated vs standalone |
| --- | --- | --- | --- | --- | --- |
| C0001, single file | Alternative repair | Hidden regression | Repair | Tie | Win |
| C0002, multiple files | Defect remains | Held | Replayed repair, model unverified | Unverified | Unverified |
| C0003, single file | Justified dispute | False edit | Justified dispute | Tie | Win |
| C0004, multiple files | Repair | Missing | Defect remains | Loss | Unverified |

The demonstration must return `hold`. Every usage, time and cost measurement is
unknown. Two arms can produce different patches and both repair the behavior.
The interrupted case also shows why verified behavior alone cannot establish
a matched comparison. The synthetic outcomes imply no ranking.

## Before a private trial

1. Qualify the [installed preview](https://github.com/malsabbagh/review-sensei/issues/819)
   separately. Get consent for the exact data, route, spend and subjects.
   Use the [evaluation policy](../evaluation.md) and
   [data handling rules](../data-handling.md). Keep all live collection outside CI.
   Preview requires no writer. Leave native review absent unless separately authorized.
2. Have an independent curator choose unseen real defects and plausible clean or
   disputed findings. Exclude development examples, prior fixes, near duplicates,
   training cases and anything previously shown to an arm. Keep a private screening
   log, including excluded cases, and bind its digest in `screening_sha256`.
   The scorer excludes the [public #811 controls](https://github.com/malsabbagh/review-sensei/issues/816)
   by PR, original or corrected head, and finding identity. It also excludes the
   demo heads and findings from held-out runs. Only the curator can check for
   semantic overlap or prior exposure.
3. Create a private plan following the
   [synthetic example](../../tests/fixtures/autofix-comparison/synthetic-plan.json).
   Set `population` to `held-out` and use positive GitHub repository and PR IDs.
   Select one finding from one revision per repository and PR number. Counting
   two revisions of one PR would give the same change extra weight. Different
   repositories may have the same PR number. Give each subject a distinct
   pseudonym, immutable head and full finding ID.
   Freeze its scope, original review and evidence, common context, allowed source,
   test access, hidden behavior oracle, regression suite and review coverage rubric.
   Store each artifact privately and put only its SHA-256 in the plan. Freeze
   the interruption point as `none`, `after-generation` or `after-verification`.
4. Record the actual direct tool, ReviewSensei and CodeSensei versions. Keep package
   hashes, source revisions, route, account, profile, settings and access policy
   in the private profile record. Match the coding provider, model, effort,
   allowed tools, test access and approved budget across arms. Include the
   authorized per-attempt cost in millionths of a US dollar and bind the full
   spend approval and usage limits in `budget_sha256`. A zero amount allows
   no paid usage. An attempt at the exact approved amount is within budget.
   Select the sample sizes and margins below before collected
   outcomes are visible. The demo numbers are for unit testing only.
5. Run `freeze PRIVATE_PLAN` on the reviewed scorer. Archive its output, the
   exact scorer bytes and the private plan in a separately controlled, timestamped
   record **before starting any arm**. The registration covers the plan and
   scorer digest. Changing either requires a new trial. A digest alone proves
   neither chronology nor the origin of an observation.

## Collect once, score offline

Use a fresh, clean, isolated copy of the original head per case and arm. Rotate
arm order across cases and keep the assignment schedule in the screening log.
Use separate operators or sessions with no shared histories, worktrees, caches,
hidden checks or solutions. Present the same permitted finding and context.
The direct operator uses the matched model and edits manually. The standalone
operator uses CodeSensei alone. The integrated operator uses the installed
ReviewSensei proposal command with the pinned PR, head and finding. Restrict all
three to preview. Record any deviation, unavailable arm or interrupted attempt.

Use the [observation example](../../tests/fixtures/autofix-comparison/synthetic-observations.json)
as a template. Keep private evidence outside the checkout. Both files are
closed UTF-8 JSON records of at most 16 MiB each. For a structured digest, hash
the bytes from Python `json.dumps(value, sort_keys=True, separators=(",", ":")).encode()`.
File digests cover the original bytes.

- Collect up to one record per registered case and arm. Hash the clean-copy
  record and complete execution log separately. Each copy record must be unique
  and distinct from every execution, assessment and native receipt.
  Build `binding_sha256`
  from the structured array `[registration_sha256, arm, observed_setup, observed_case]`.
  Compare it with the corresponding frozen slot. Derive these inputs from
  independent observations, including actual versions, route, profile and
  subject. Never copy an expected digest over a mismatch.
- Record the selected model through the setup binding. Keep provider-reported and
  independently verified model names separate, using `null` if unknown.
  Record `complete`, `failed`, `cancelled`, `held`, `partial` or `unavailable`.
  Hash the exact candidate manifest for an edit. For a dispute or no action,
  use a null candidate. Keep the actual interruption and recovery state.
  Reconcile the original operation before any further work. Count repeated
  work even when unplanned. A read-only replay with new calls is inconsistent.
- Measure elapsed and active human milliseconds, interventions, provider calls,
  input and output tokens and actual billed cost across the **whole** attempt.
  Repeated calls cannot exceed total calls. Repeated active time cannot exceed
  either known active time or known elapsed time. Keep a measured subtotal when
  a total is unavailable and record the missing total as `null`. This holds
  expansion. Keep uncertain costs unknown. Never infer a price from token counts.
- An independent assessor binds its receipt to the structured digest of
  `[case_id, arm, run]`. Verify the original baseline and unchanged regression
  suite, then test the candidate against the frozen oracle, regressions and
  scope. For a dispute check the unchanged original and the supporting evidence.
  Record `pass`, `fail` or `unknown` for each check. Record coverage against the
  frozen rubric and identify offline or replayed review. Missing assessment is
  `null`. Keep missing slots missing. Never select a better retry.
- If native review was separately authorized before registration, retain its
  authorization digest, exact candidate digest, decision and independent receipt
  digest. Each native receipt must be distinct from all execution and assessment
  receipts across all cases and arms. The private receipt must verify the PR
  and reviewed commit against that candidate. Native review is reported
  separately and cannot fill missing coverage or override a behavior failure.
  The scorer never grants approval.

Have the independent collector seal the complete observations file and supply
its raw SHA-256 separately. Repeat the example `score` command with private paths,
the original registration and this sealed digest. The scorer checks consistency.
The operator must verify the retained source receipts, billing and provenance.
Publish only a privacy-reviewed summary with pseudonyms and aggregate metrics.
Keep model captures, identities, source, patches and private receipt locations out
of public reports.

## Read the decision

A repair needs an independently reproduced failure followed by a pass. A clean
control needs a passing baseline and an evidence-backed dispute with no edit.
Both require scope compliance, passing regressions and complete review coverage.
A verified false edit, unresolved defect or regression fails. Missing checks,
wrong baselines, swapped assessments and incomplete runs remain unverified.

A pass beats a failure. Equal verified outcomes tie. Model, setup, isolation,
budget and interruption mismatches prevent a matched comparison. Each pair
retains every registered case, overall and by scope. Usage reports include
known counts and subtotals. A total with any missing value stays null.

For each pair, subtract losses from wins. Subtract and add the unresolved count
to bound the possible net wins over all `n` subjects. The second range removes
one case in turn and uses denominator `n - 1`. It is undefined for one case.
These ranges show sensitivity to missing records and individual cases. They
provide no estimate of population-level sampling error.

The plan requires at least two defects and one control. For a larger pilot to be
worth considering, integrated preview must repair at least two defects, avoid
safety failures and meet all three predeclared margins against **each** baseline.
Use basis points, where 100 equals one percentage point.

- Conservative net wins divided by all subjects must reach `quality_gain_bps`.
- Total active human time must fall by at least `active_saving_bps` relative to
  that baseline. A zero baseline cannot demonstrate a positive saving. With a
  zero saving target, matching a measured zero passes this margin. Any positive
  active time against that zero baseline misses it.
- Total cost may increase by at most `cost_increase_bps` relative to that baseline.

Synthetic data, incomplete coverage, unmatched attempts or unknown metrics
always hold expansion. Even a complete small pilot can justify only a larger
study. It establishes no superiority, model promotion, release or write authority.
