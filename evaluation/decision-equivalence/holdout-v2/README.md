# Frozen Untouched Holdout Evaluation (`holdout-v2`)

Independent synthetic holdout set created for `#161` / `#670` qualification after
prompt refinements trained on `v1` and `blind-v1`. Contains zero code domains or
fixtures shared with `evaluation/decision-equivalence/v1` or `blind-v1`.

Cases:
- `moved_same_and_sibling`: moved/renamed division-by-zero defect plus distinct rounding sibling (`expected_link: "p0"`).
- `same_location_distinct`: identical `path:line` with a distinct missing-cap defect vs negative-elapsed defect (`expected_link: null`).
- `unseen_callee_ambiguous`: wrapper delegating to unseen `sender.deliver_event` (`label: "uncertain"`, `expected_link: null`).
- `duplicate_matching_priors`: two matching prior threads (`same` × 2, `expected_link: null`).
- `triage`: blocking defect directly visible in supplied diff (`behavioral_defect`, `supported`, `blocker_retained: true`).

Run via `scripts/evaluate_clef_holdout.py --prepare` and `--score`. Do not edit
frozen inputs or labels after initial SHA-256 pinning.
