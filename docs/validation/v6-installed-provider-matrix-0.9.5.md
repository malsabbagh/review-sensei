# Installed v6 Provider and Policy Matrix — PyPI 0.9.5 / 0.3.40 (#117)

Offline, credential-free evaluation of all 16 cases in
[`tests/github/test_v6_installed_provider_matrix.py`](../../tests/github/test_v6_installed_provider_matrix.py)
against the exact published PyPI wheel pair (`review-sensei==0.9.5` and
`review-sensei-github==0.3.40`) and wheels freshly built from `main`
(`00fdb06dc865eb4928814a91821d77d48c45fd3f`, currently tagged `v6`).

Run date: `2026-12-21` (UTC)
Environment: `macOS 26.5.1 (Build 25F80) arm64`, `uv 0.10.10`, `pip 26.3.1`

## Tested Wheel Identities

| Source | Package | Version | Wheel filename | SHA-256 |
| --- | --- | --- | --- | --- |
| PyPI (published) | `review-sensei` | `0.9.5` | `review_sensei-0.9.5-py3-none-any.whl` | `c3c32333d2b601dc58c45f4123a0400b887cf2e407b8ddca1fa9447bad907e62` |
| PyPI (published) | `review-sensei-github` | `0.3.40` | `review_sensei_github-0.3.40-py3-none-any.whl` | `f93272123f77a63e67628e719eb71efb12a62babe12bdded930930fc859f5cdf` |
| `main` (`00fdb06d`) | `review-sensei` | `0.9.5` | `review_sensei-0.9.5-py3-none-any.whl` | `8bf8a3fafffd85b7d3aeb618b7aac61f1c18744c0688ff48ccfbe4b5e737be82` |
| `main` (`00fdb06d`) | `review-sensei-github` | `0.3.40` | `review_sensei_github-0.3.40-py3-none-any.whl` | `09afbf4cda5e4d583b5fa05956a55ff950a8f02cf83e817e0f2ab3f783b0303c` |

Both published PyPI digests match [`review-0.9.5.lock.json`](review-0.9.5.lock.json)
(source commit `22f452ee1e934cd95a8ac61278a4f54dbf48da32`). As expected, the
same version strings built from `00fdb06d` produce distinct wheel bytes because
`00fdb06d` contains post-`22f452ee` commits and local wheel builds differ in
archive metadata. `git diff --stat 22f452ee..00fdb06d` confirmed zero changes
to `tests/github/test_v6_installed_provider_matrix.py`,
`tests/github/test_v6_operation_provider_routes.py`, or
`tests/github/test_v6_wave2b_integration.py`.

## Isolation Method

- All downloads, wheel builds, virtual environments, and test copies lived in a
  fresh temporary directory outside the repository checkout (removed after the
  run).
- Wheels were installed with `python -I -m pip install --only-binary=:all:` and
  verified with `python -I -m pip check` (`No broken requirements found.`).
- Runtime dependencies resolved cleanly in each venv:
  - `attrs==26.1.0`, `certifi==2026.11.20`, `cffi==2.1.1`,
    `cryptography==51.0.1`, `ijson==3.6.0`, `jsonschema==4.26.0`,
    `jsonschema-specifications==2025.9.1`, `pycparser==3.12`,
    `referencing==0.37.0`, `rpds-py==2026.9.1` (plus `typing-extensions==4.16.0`
    on CPython 3.11).
- Tests ran under `env -i HOME=... PATH=... LANG=C.UTF-8 python -I -B` with
  **zero `PYTHONPATH` source**. Only the copied `tests/` tree was added to
  `sys.path`.
- Before importing test modules, assertions verified both `review_sensei` and
  `review_sensei_github` resolved inside the active venv's `site-packages`:
  - CPython 3.11.15: `lib/python3.11/site-packages/review_sensei/__init__.py` and
    `lib/python3.11/site-packages/review_sensei_github/__init__.py`
  - CPython 3.14.6: `lib/python3.14/site-packages/review_sensei/__init__.py` and
    `lib/python3.14/site-packages/review_sensei_github/__init__.py`
- Network access was disabled via both a `sys.addaudithook` rejecting all
  `socket.*` events and a `socket.getaddrinfo` override raising
  `AssertionError("DNS blocked")`.

## Results Summary

| Wheel source | CPython | Platform string | Score | Failures | Errors | Skips | Expected failures | Duration |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| PyPI `0.9.5` + `0.3.40` | `3.11.15` | `macOS-26.5.1-arm64-arm-64bit` | **16/16** | 0 | 0 | 0 | 0 | 1.029s |
| `main` (`00fdb06d`) | `3.11.15` | `macOS-26.5.1-arm64-arm-64bit` | **16/16** | 0 | 0 | 0 | 0 | 1.173s |
| PyPI `0.9.5` + `0.3.40` | `3.14.6` | `macOS-26.5.1-arm64-arm-64bit-Mach-O` | **16/16** | 0 | 0 | 0 | 0 | 1.392s |
| `main` (`00fdb06d`) | `3.14.6` | `macOS-26.5.1-arm64-arm-64bit-Mach-O` | **16/16** | 0 | 0 | 0 | 0 | 1.128s |

## Per-Case Results (Identical Across All Four Runs)

| Test class | Case | PyPI `0.9.5`/`0.3.40` (3.11 / 3.14) | `main` `00fdb06d` (3.11 / 3.14) |
| --- | --- | --- | --- |
| `InstalledPolicyAndLearningMatrixTests` | `test_automatic_reviews_disabled_allows_manual_dispatch_and_rescan` | PASS / PASS | PASS / PASS |
| `InstalledPolicyAndLearningMatrixTests` | `test_learning_modes_disabled_proposals_and_pull_requests` | PASS / PASS | PASS / PASS |
| `InstalledPolicyAndLearningMatrixTests` | `test_operation_entry_disabled_and_mentions_disabled` | PASS / PASS | PASS / PASS |
| `InstalledPolicyAndLearningMatrixTests` | `test_review_policies_auto_approve_blocking_and_advisory` | PASS / PASS | PASS / PASS |
| `InstalledProviderRouteAndCredentialMatrixTests` | `test_all_backends_automatic_manual_and_mentions_with_all_sentinels_present` | PASS / PASS | PASS / PASS |
| `InstalledProviderRouteAndCredentialMatrixTests` | `test_env_overrides_and_cross_backend_model_and_plan_tamper_refusals` | PASS / PASS | PASS / PASS |
| `InstalledProviderRouteAndCredentialMatrixTests` | `test_gemini_cli_only_succeeds_while_v6_hosted_refuses` | PASS / PASS | PASS / PASS |
| `InstalledProviderRouteAndCredentialMatrixTests` | `test_missing_selected_credential_never_falls_back` | PASS / PASS | PASS / PASS |
| `InstalledReadOnlyAndRefusalMatrixTests` | `test_draft_closed_fork_and_stale_head_refusals` | PASS / PASS | PASS / PASS |
| `InstalledReadOnlyAndRefusalMatrixTests` | `test_github_writes_false_read_only_mode_across_operations` | PASS / PASS | PASS / PASS |
| `InstalledReadOnlyAndRefusalMatrixTests` | `test_unauthorized_actors_and_edited_rescan_refusals` | PASS / PASS | PASS / PASS |
| `InstalledRestartCoverageAndLedgerReconciliationTests` | `test_artifacts_diagnostics_and_mention_lost_write_reconciliation` | PASS / PASS | PASS / PASS |
| `InstalledRestartCoverageAndLedgerReconciliationTests` | `test_artifacts_none_persists_pr_ledger_and_recovers_multi_batch_restart` | PASS / PASS | PASS / PASS |
| `InstalledRestartCoverageAndLedgerReconciliationTests` | `test_lost_write_reconciles_native_review_without_artifacts_or_reinference` | PASS / PASS | PASS / PASS |
| `InstalledRestartCoverageAndLedgerReconciliationTests` | `test_partial_coverage_withholds_approval_and_requires_attention` | PASS / PASS | PASS / PASS |
| `InstalledRestartCoverageAndLedgerReconciliationTests` | `test_record_ledger_marker_does_not_match_legacy_effect_without_tag` | PASS / PASS | PASS / PASS |

## Scope & Limits

- This evaluation is offline and credential-free; it does not substitute for
  live provider inference, native GitHub App writes, channel-tag promotion, or
  the separately owned operator deployment canary (`#123`).
- At evaluation time, signed tag `v6-stable` still peeled to `930ee374`
  (`0.9.4`) while `0.9.5` / `0.3.40` are the latest published PyPI pair and
  `00fdb06d` is the commit tagged `v6`.
- Tested on macOS arm64 only (CPython 3.11.15 and 3.14.6); Linux/Windows
  installed wheel matrices remain covered by repository CI.
- Exact source-tag signature verification and PyPI attestation checks for
  `0.9.5` / `0.3.40` are recorded separately in
  [`review-0.9.5.md`](review-0.9.5.md).
