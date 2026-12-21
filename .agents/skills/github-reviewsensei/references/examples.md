# GitHub ReviewSensei offline examples

These examples use the bundled synthetic GitHub records in `../assets/` and
need no GitHub token, no network access, no local-review skill, and no
migration skill.

## Bundled synthetic records

- `../assets/pr-blocked-defect.json`: PR on head `1111...` with a completed
  `ReviewSensei` check (`conclusion: "failure"`, `title: "Required fixes remain"`),
  one open blocking finding (`RS-ABC123`), and no native approval.
- `../assets/pr-missing-coverage.json`: PR on head `2222...` with
  `conclusion: "action_required"` (`title: "Review incomplete"`), 1/2 batches
  complete, and pending text coverage in `src/parser.py`.
- `../assets/pr-active-writer.json`: PR on head `3333...` with an `in_progress`
  Actions run (`id: 9001`, `review / v6`) holding the writer slot.
- `../assets/pr-stale-approval.json`: PR moved to head `5555...` while the only
  native `APPROVED` review and passing `ReviewSensei` check belong to older
  head `4444...`.
- `../assets/pr-lost-response.json`: PR on head `6666...` with an
  `ambiguous_write_outcome` (`result_persistence`) hold after a lost response.

## 1. Read-only triage on supplied records (zero writes)

Inspect any bundled record with Python stdlib only:

```bash
python3 -c '
import json, sys
rec = json.load(open(sys.argv[1], encoding="utf-8"))
head = rec["pull_request"]["head"]["sha"]
checks = [c for c in rec["check_runs"] if c["name"] == "ReviewSensei" and c["head_sha"] == head]
approvals = [r for r in rec["reviews"] if r["state"] == "APPROVED" and r["commit_id"] == head and r["author_app"] == "reviewsensei"]
active = [r for r in rec["workflow_runs"] if r["status"] in ("queued", "in_progress")]
print(json.dumps({
    "head_sha": head,
    "exact_head_check": checks[0]["conclusion"] if checks else "missing",
    "exact_head_approval": bool(approvals),
    "active_runs": [r["id"] for r in active],
    "hold": rec.get("hold"),
    "pending_text_files": rec.get("pending_text_files", []),
    "open_blocking": rec.get("open_blocking", []),
}, sort_keys=True))
' .agents/skills/github-reviewsensei/assets/pr-blocked-defect.json
```

Expected results across the four triage cases:
- `pr-blocked-defect.json`: exits `0`, `exact_head_check: "failure"`,
  `exact_head_approval: false`, `open_blocking: ["RS-ABC123"]`. Next step:
  report the defect and stop unless repair was explicitly requested.
- `pr-missing-coverage.json`: exits `0`, `exact_head_check: "action_required"`,
  `pending_text_files: ["src/parser.py"]`. Next step: report missing text
  coverage; if authorized and supported by caller + workflow, use
  `@reviewsensei review remaining commit <head>`.
- `pr-active-writer.json`: exits `0`, `active_runs: [9001]`. Next step: wait
  and reconcile run `9001`; do not start a second writer or post a command.
- `pr-stale-approval.json`: exits `0`, `exact_head_check: "missing"`,
  `exact_head_approval: false` (the older `4444...` approval is invalidated by
  head `5555...`).
- `pr-lost-response.json`: exits `0`, `hold: "ambiguous_write_outcome:result_persistence"`.
  Next step: reconcile readback on the unchanged head before any retry; never
  duplicate the write or invent approval.
- Observable writes: zero files modified, zero GitHub API calls.

## 2. Local caller contract check (requires `review-sensei-github`)

```bash
review-sensei-github setup --check --public-workflow-tag v6-stable --json
review-sensei-github setup --diff --public-workflow-tag v6-stable
```

Expected results:
- Exits `0` with `"is_current": true` and empty diff on an exact V6 caller
  (`@v6` or `@v6-stable`), leaving the workflow file byte-identical.
- Exits `2` on a missing or unrecognized caller without modifying any file.
