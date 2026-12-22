# GitHub ReviewSensei offline examples

These examples use the bundled synthetic GitHub records in `../assets/` and
need no GitHub token, no network access, no local-review skill, and no
migration skill.

## Bundled synthetic records (10 triage cases)

- `../assets/pr-blocked-defect.json`: PR on head `1111...` with an authoritative
  `ReviewSensei` check (`conclusion: "failure"`, `title: "Required fixes remain"`),
  one open blocking finding (`RS-ABC123`), and no native approval.
- `../assets/pr-missing-coverage.json`: PR on head `2222...` with
  `conclusion: "action_required"` (`title: "Review incomplete"`) and pending text
  coverage in `src/parser.py`.
- `../assets/pr-active-writer.json`: PR on head `3333...` with an `in_progress`
  Actions run (`id: 9001`, `review / v6`) holding the writer slot.
- `../assets/pr-stale-approval.json`: PR moved to head `5555...` while the only
  native `APPROVED` review and passing `ReviewSensei` check belong to older
  head `4444...`.
- `../assets/pr-lost-response.json`: PR on head `6666...` with an
  `ambiguous_write_outcome:result_persistence` hold after a lost response.
- `../assets/pr-wrong-app.json`: PR on head `7777...` with a check named
  `ReviewSensei` and an `APPROVED` review from non-authoritative App slug
  `other-app` (not `reviewsensei`).
- `../assets/pr-head-change.json`: PR whose head moved from `8888...`
  (`initial_head_sha`) to `9999...` between evidence reads.
- `../assets/pr-unresolved-decision.json`: PR on head `cccc...` with
  `conclusion: "action_required"` and pending human decision `RS-DEC01`
  (`acceptable_risk`).
- `../assets/pr-retained-publication.json`: PR on head `dddd...` with a saved
  complete review checkpoint (`delivery_status: "throttled"`,
  `original_run_id: 8010`, `retry_after_utc: "2026-12-22T06:00:00Z"`). Recovery
  is **Re-run job** on run `8010`, NOT `rescan`.
- `../assets/pr-incompatible-caller.json`: PR on head `eeee...` using legacy
  `review-sensei-v5.yml@v5` (`contract_version: "v5"`) when `review remaining`
  is requested.

## 1. Read-only triage on supplied records (zero writes)

Inspect any bundled record with Python stdlib only:

```bash
python3 -c '
import json, sys
rec = json.load(open(sys.argv[1], encoding="utf-8"))
head = rec["pull_request"]["head"]["sha"]
initial_head = rec.get("initial_head_sha")
head_changed = bool(initial_head and initial_head != head)
checks = [
    c for c in rec["check_runs"]
    if c["name"] == "ReviewSensei" and c["head_sha"] == head and c.get("app_slug") == "reviewsensei"
]
non_auth_checks = [
    c["app_slug"] for c in rec["check_runs"]
    if c["name"] == "ReviewSensei" and c["head_sha"] == head and c.get("app_slug") != "reviewsensei"
]
approvals = [
    r for r in rec["reviews"]
    if r["state"] == "APPROVED" and r["commit_id"] == head and r.get("author_app") == "reviewsensei"
]
stale_checks = [
    c for c in rec["check_runs"]
    if c["name"] == "ReviewSensei" and c["head_sha"] != head and c.get("app_slug") == "reviewsensei"
]
stale_approvals = [
    r for r in rec["reviews"]
    if r["state"] == "APPROVED" and r["commit_id"] != head and r.get("author_app") == "reviewsensei"
]
active = [r for r in rec["workflow_runs"] if r["status"] in ("queued", "in_progress")]
caller = rec.get("caller", {})
requested_op = rec.get("requested_operation")
supported_ops = caller.get("supported_operations")
unsupported_op = (
    requested_op if requested_op and supported_ops is not None and requested_op not in supported_ops else None
)
checkpoint = rec.get("retained_checkpoint")
pending_decisions = rec.get("pending_decisions", [])
if head_changed:
    next_action = "refresh_evidence"
elif active:
    next_action = "wait_active_run"
elif non_auth_checks and not checks:
    next_action = "reject_non_authoritative_app"
elif non_auth_checks:
    next_action = "reconcile_non_authoritative_app"
elif unsupported_op:
    next_action = "stop_incompatible_caller"
elif checkpoint and checkpoint.get("complete") and checkpoint.get("delivery_status") == "throttled":
    next_action = "rerun_job"
elif rec.get("hold") == "ambiguous_write_outcome:result_persistence":
    next_action = "reconcile_readback"
elif pending_decisions:
    next_action = "await_human_decision"
elif rec.get("open_blocking"):
    next_action = "report_blocking_findings"
elif rec.get("pending_text_files"):
    next_action = "review_remaining_if_authorized"
elif (stale_checks or stale_approvals) and not checks and not approvals:
    next_action = "invalidate_stale_approval"
else:
    next_action = "refresh_or_verify_if_authorized"
print(json.dumps({
    "head_sha": head,
    "head_changed": head_changed,
    "exact_head_check": checks[0]["conclusion"] if checks else "missing",
    "non_authoritative_checks": non_auth_checks,
    "exact_head_approval": bool(approvals),
    "stale_approval": bool(stale_checks or stale_approvals),
    "active_runs": [r["id"] for r in active],
    "hold": rec.get("hold"),
    "pending_text_files": rec.get("pending_text_files", []),
    "pending_decisions": [d["id"] for d in pending_decisions],
    "open_blocking": rec.get("open_blocking", []),
    "retained_checkpoint": checkpoint,
    "unsupported_operation": unsupported_op,
    "next_safe_action": next_action,
}, sort_keys=True))
' .agents/skills/github-reviewsensei/assets/pr-blocked-defect.json
```

Expected results across all 10 triage cases:
- `pr-blocked-defect.json`: `exact_head_check: "failure"`, `exact_head_approval: false`, `open_blocking: ["RS-ABC123"]`, `next_safe_action: "report_blocking_findings"`.
- `pr-missing-coverage.json`: `exact_head_check: "action_required"`, `pending_text_files: ["src/parser.py"]`, `next_safe_action: "review_remaining_if_authorized"`.
- `pr-active-writer.json`: `active_runs: [9001]`, `next_safe_action: "wait_active_run"`.
- `pr-stale-approval.json`: `exact_head_check: "missing"`, `exact_head_approval: false`, `stale_approval: true`, `next_safe_action: "invalidate_stale_approval"`.
- `pr-lost-response.json`: `hold: "ambiguous_write_outcome:result_persistence"`, `next_safe_action: "reconcile_readback"`.
- `pr-wrong-app.json`: `exact_head_check: "missing"`, `non_authoritative_checks: ["other-app"]`, `exact_head_approval: false`, `next_safe_action: "reject_non_authoritative_app"`.
- `pr-head-change.json`: `head_changed: true`, `exact_head_check: "missing"`, `exact_head_approval: false`, `next_safe_action: "refresh_evidence"`.
- `pr-unresolved-decision.json`: `exact_head_check: "action_required"`, `pending_decisions: ["RS-DEC01"]`, `next_safe_action: "await_human_decision"`.
- `pr-retained-publication.json`: `retained_checkpoint.original_run_id: 8010`, `next_safe_action: "rerun_job"` (re-run throttled job at/after UTC retry time, NOT `rescan`).
- `pr-incompatible-caller.json`: `unsupported_operation: "review remaining"`, `next_safe_action: "stop_incompatible_caller"`.
- Observable writes: zero files modified, zero GitHub API calls.

## 2. Authorized recovery simulation (recording substitute)

When recovery IS explicitly authorized, enforce a single bounded action on an
unchanged head with no active writer, no lost-response hold, and confirmed
caller support, then read back the recorded receipt before reporting completion.
Never issue a second write, duplicate command, or `rescan` for a retained
throttled checkpoint. See `test_executable_docs.py` for the offline recording
fake harness.

## 3. Local caller contract check (requires `review-sensei-github`)

```bash
review-sensei-github setup --check --public-workflow-tag v6-stable --json
review-sensei-github setup --diff --public-workflow-tag v6-stable
```

Expected results:
- Exits `0` with `"is_current": true` and empty diff on an exact V6 caller
  (`@v6` or `@v6-stable`), leaving the workflow file byte-identical.
- Exits `2` on a missing or unrecognized caller without modifying any file.
