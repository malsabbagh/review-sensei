# Published typed ReviewSensei wheel for Code and Manager

On 2026-12-18 UTC the [offline comparison](../../tests/published_cli/compare_review_wheels.py)
qualified PyPI `review-sensei==0.9.5` for [Review #680](https://github.com/malsabbagh/review-sensei/issues/680).
[Code #74](https://github.com/malsabbagh/code-sensei/issues/74) and
[Manager #7](https://github.com/malsabbagh/manager-sensei/issues/7) should both
require the [locked](review-0.9.5.lock.json) core SHA-256
`c3c32333d2b601dc58c45f4123a0400b887cf2e407b8ddca1fa9447bad907e62`.
Use `review-sensei-github==0.3.40` for hosted tests. Its metadata requires
that exact core version. Local clients need only the core.

Stop before dispatch on a provenance, byte, policy, inventory or capability
mismatch. A rebuild from source, the [previous pair](review-0.9.4.md) and
the two historical controls are ineligible substitutes. Consumer settlement,
live provider behavior and native GitHub approval require separate evidence.

## Identity

The [core](https://github.com/malsabbagh/review-sensei/actions/runs/50099605914/attempts/1)
and [hosted](https://github.com/malsabbagh/review-sensei/actions/runs/50099614863/attempts/1)
publishers succeeded on [22f452ee](https://github.com/malsabbagh/review-sensei/commit/22f452ee1e934cd95a8ac61278a4f54dbf48da32).
Both signed tags peel to that prepared tree. Its parent `40916777` introduced
the [typed route](../protocol/review/v1/typed-cli.md). All four annotated
tags verified locally against the release fingerprint in the previous lock.
PyPI Trusted Publishing attestations verified for all four archives with
matching repository, workflow, tag, commit and run. The core also matched
[SHA256SUMS](https://github.com/malsabbagh/review-sensei/releases/download/v0.9.5/SHA256SUMS)
and its GitHub build attestation.

All six fresh installs on macOS 26.5.1 arm64 (25F80) passed `python -m pip check`.
For each version we used `uv venv --offline --python X.Y ENV` with uv 0.10.10,
cached runtime dependencies and pip 26.3.1. Neither setuptools nor wheel was
installed. Both interpreters installed the same downloaded archive bytes by
path, without rebuilding. Resolved interpreter executable SHA-256 values were

- 3.11.15 `493ad32b1020ad9d3bb76e230451f694464d6723cc6c31ed26eb3d2634895a5c`
- 3.14.6 `07919b0fbf82742c24420d7dcadbd459f61bc1feb638eca02b81dccab2daf4d5`

Only the target included the hosted package. The probe checked local
archive SHA-256, pip origin, signed Git package trees and installed members
except rewritten RECORD. A changed ZIP comment alone failed the hash check.
Origins under each environment were `bin/python`, `bin/review-sensei` and
`lib/pythonX.Y/site-packages/review_sensei/__init__.py`, plus the corresponding
`bin/review-sensei-github` and `review_sensei_github/__init__.py` on target.
Only tests and synthetic data came from the signed checkout. Socket access
was denied during comparison.

## Installed results

| CPython | Provider and policy | Verdict | Inventory | Typed CLI |
| --- | ---: | ---: | ---: | ---: |
| 3.11.15 | 16/16 | 16/16 | 9/9 | 13/13 |
| 3.14.6 | 16/16 | 16/16 | 9/9 | 13/13 |

No skips or expected failures. The [matrix](https://github.com/malsabbagh/review-sensei/blob/22f452ee1e934cd95a8ac61278a4f54dbf48da32/tests/github/test_v6_installed_provider_matrix.py)
includes both [#117](https://github.com/malsabbagh/review-sensei/issues/117)
recovery regressions, read-only and authorization controls, credential routing,
learning and partial coverage. The release removed six legacy v5 verdict
tests in [#732](https://github.com/malsabbagh/review-sensei/pull/732).
The old 0.9.4 probe still requires 22 verdict tests. The new
[typed tests](https://github.com/malsabbagh/review-sensei/blob/22f452ee1e934cd95a8ac61278a4f54dbf48da32/tests/qualification/test_cli_review_evidence.py)
invoke the installed CLI function with synthetic or stubbed transports.
Explicit empty and advisory findings exit 0, a verified high finding exits 1,
and rejected or duplicate candidates retain decisions and exit 2. Missing
intake, stale admission and partial analysis cannot establish a clean result.

The same console script inputs and [flags](review-0.9.4.md#same-input-different-versions)
produced the following results on both interpreters. The lock binds the
goldens, including the original text diff and exact inventory.

| Case | 0.8.8 | 0.9.0 | 0.9.5 |
| --- | --- | --- | --- |
| Clean | 0 complete / reviewed | same | same |
| Blocker | 1 complete / reviewed, one new blocker | same | same |
| Binary, empty findings | 2 partial / partial | same | same |
| Injected timeout, no result | 2 budget_exhausted, transport_retry_exhausted (3) | same | 2 budget_exhausted, output_budget (1) |
| Five paths, six hunks including deletion and Unicode | 2 invalid input, no documents | 0 complete / reviewed | same as 0.9.0 |
| `plan --diff candidate.patch --json --diff-inventory-only` | 2 unsupported | 2 unsupported | 0 exact inventory, zero inference |

`result.json` supplies status, lifecycles and CoverageManifest. Complete cases
match all ordered paths and hunk IDs. The binary has complete enumeration
but lacks full coverage. `outcome.json` binds base, head, calls, stages and
diagnostics. Timeout counts above are simulated attempts. The comparison
oracle rejected missing result, changed head and changed diff. Legacy fixture
results omit `review_verdict` even on versions with a verdict schema (0.9.x).
Absence grants no approval. The model-only plan resolved qualified Ollama
`deep-verification`, `deepseek-v4.1-flash:cloud`, `https://ollama.com/api`,
900 seconds, no credential, no enabled Decision, zero calls and zero writes.

## Reproduction

Use the [signed-tag and download procedure](review-0.9.4.md#reproduction)
from a full clone with a trusted release key. Set `lock` to
`$PWD/docs/validation/review-0.9.5.lock.json` and the detached `release` tree
to `22f452ee1e934cd95a8ac61278a4f54dbf48da32`. Run the four tag, archive and
PyPI checks there against this lock. Replace the GitHub verification and
installation loop with the following commands for each interpreter, using
a new work directory each time. Keep the variables from that setup in the
same shell. `work` is the absolute temporary root with `release`, `wheels`
and `home`. `probe` is the absolute path to `tests/published_cli/compare_review_wheels.py`
in the **checkout containing this receipt**, outside the signed release tree.
Use an unmodified release test tree. The positional version is the installed
wheel. It must match `--target` or be one of the two historical controls.

```sh
set -eu
: "${work:?set work during setup}" "${probe:?set probe during setup}"
cd "$work"
gh attestation verify wheels/review_sensei-0.9.5-*.whl -R malsabbagh/review-sensei \
  --signer-workflow malsabbagh/review-sensei/.github/workflows/release.yml \
  --source-ref refs/tags/v0.9.5 --source-digest 22f452ee1e934cd95a8ac61278a4f54dbf48da32 \
  --deny-self-hosted-runners
for v in 0.8.8 0.9.0 0.9.5; do
  python3 -m venv "env-$v"
  py="$work/env-$v/bin/python"
  set -- "$work"/wheels/review_sensei-"$v"-*.whl
  if [ "$v" = 0.9.5 ]; then set -- "$@" "$work"/wheels/review_sensei_github-0.3.40-*.whl; fi
  "$py" -I -m pip install --only-binary=:all: "$@"
  "$py" -I -m pip check
  env -i HOME="$work/home" PATH="$PATH" LANG=C.UTF-8 "$py" -I -B "$probe" \
    "$work/release" "$work/wheels" "$v" --target 0.9.5
done
```
