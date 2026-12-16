# One published ReviewSensei wheel for Code and Manager

**2026-12-16 UTC · [Review #680](https://github.com/malsabbagh/review-sensei/issues/680).**
Select PyPI **review-sensei 0.9.4** for both
[Code #74](https://github.com/malsabbagh/code-sensei/issues/74) and
[Manager #7](https://github.com/malsabbagh/manager-sensei/issues/7).
Use `core.sha256` in the [immutable lock](review-0.9.4.lock.json):
`83f64f830198ebb7f708762f9f2c8500353d978ea6f011d202c4056c16f21264`.
The matching hosted runner is **review-sensei-github 0.3.39**; its metadata
requires exactly `review-sensei==0.9.4`. The hosted package is for the
installed provider/policy matrix, not a new dependency for local consumers.

If a tag, provenance, archive, installed bytes, route or inventory check
fails, stop before review. Do not fall back to the two comparison versions,
a source rebuild, the current main branch, or a moving channel tag. No live
inference, deployment, native App approval or release rollout is established
by this receipt.

## What was verified

- The lock records the four exact archives, tag objects and source commits.
  All four annotated tags verified via GitHub and local GPG against the same
  public signing fingerprint. Both target tags peel to
  [930ee374](https://github.com/malsabbagh/review-sensei/commit/930ee374ad1d2f64174fa66f77d02735ea453b77),
  the prepared release commit. Its parent and preparation receipt identify
  `2ca4b487` as the base. Do not substitute that parent for the built tree.
- PyPI Trusted Publishing attestations verified for all four wheels. Their
  certificates bind the repository, tag, commit and publication workflow.
  Both target runs succeeded:
  [core](https://github.com/malsabbagh/review-sensei/actions/runs/49084050263/attempts/1),
  [hosted](https://github.com/malsabbagh/review-sensei/actions/runs/49084052648/attempts/1).
  The core also matched the [release](https://github.com/malsabbagh/review-sensei/releases/tag/v0.9.4)
  SHA256SUMS and GitHub build attestation. The hosted publisher supplies the
  PyPI attestation; no separate GitHub build attestation was found for it.
- A clean virtual environment per row passed `pip check`. Each archive's
  runtime package tree matched its signed commit. Every installed wheel
  member except pip's rewritten RECORD matched the archive. A ZIP-comment
  change with the same name, version and member bytes failed the digest gate.
  Only signed test helpers were loaded from the release checkout. The
  interpreter was `<env>/bin/python`; console scripts resolved under
  `<env>/bin/{review-sensei,review-sensei-github}` and packages under
  `<env>/lib/pythonX.Y/site-packages/{review_sensei,review_sensei_github}/__init__.py`.
  Historical rows installed only core.

| Platform | CPython | Core / hosted | Installed matrix | Verdict tests |
| --- | --- | --- | ---: | ---: |
| macOS arm64 | 3.11.15 | 0.9.4 / 0.3.39 | 16/16 | 22/22 |
| macOS arm64 | 3.14.6 | 0.9.4 / 0.3.39 | 16/16 | 22/22 |
| Linux x86_64 | 3.11.18 | 0.9.4 / 0.3.39 | 16/16 | 22/22 |
| Linux x86_64 | 3.14.11 | 0.9.4 / 0.3.39 | 16/16 | 22/22 |
| macOS arm64 | 3.11.15 and 3.14.6 (separate installs) | 0.8.8; 0.9.0 | CLI comparison only | not run |

The [16-case matrix](https://github.com/malsabbagh/review-sensei/blob/930ee374ad1d2f64174fa66f77d02735ea453b77/tests/test_v6_installed_provider_matrix.py)
ran with no skips and socket/DNS access forbidden. It covers credential
selection and denial, automatic/manual/mention routes, learning, publication
policies, read-only mode, authorization, partial coverage, restart, ledger
and lost-write reconciliation, including the two issue-reply regressions
reported in [#117](https://github.com/malsabbagh/review-sensei/issues/117).
The separate 22 tests exercise hosted verdict and obligation preservation.
On both macOS interpreters the release's [nine inventory tests](https://github.com/malsabbagh/review-sensei/blob/930ee374ad1d2f64174fa66f77d02735ea453b77/tests/test_plan_diff_inventory.py)
also passed, including the guard against selecting a provider registry during planning.
These are installed offline observations, not an Actions run or a substitute
for the separate full release, native, npm or live-provider gates.

## Same input, different versions

The [probe](../../tests/published_cli/compare_review_wheels.py) uses
`--diff candidate.patch --config config.yml --base-sha <40 a> --head-sha <40 b>
--format json --exit-semantics review --no-learning-proposals
--output result.json --outcome outcome.json`. Normal cases add
`--provider fixture --model fixture-v1 --fixture-response response.json`.
The lock contains the SHA-256 of every frozen input. `result.json` carries
review status, findings and coverage; `outcome.json` carries the subject,
stage status, call counts and diagnostics. An exit is not itself a verdict.

| Probe | 0.8.8 | 0.9.0 | 0.9.4 |
| --- | --- | --- | --- |
| Clean on the same pagination patch | 0, complete / reviewed | same | same |
| Blocking on that patch | 1, complete / reviewed, one new blocker | same | same |
| Empty comments, binary file | 2, partial / partial, binary unsupported | same | same |
| Deterministic transport timeout | 2, budget_exhausted, transport_retry_exhausted (3) | same | 2, budget_exhausted, output_budget (1) |
| Five paths, six hunks, deletion, spaces, Unicode and U+2028 | 2, invalid input, no documents | 0, complete / reviewed | 0, complete / reviewed |
| `plan --diff candidate.patch --json --diff-inventory-only` | 2, unsupported | 2, unsupported | 0, exact golden inventory |
| `review_verdict` schema | absent | present | present |
| `continuation_scope_digest` in fixture results | absent | present | present |

Timeout injects `TimeoutError` at the HTTP opener on
`--provider local-ollama --profile local-private`. Parentheses count mocked
attempts. No version produced a result for that case. The probe separately
removes the clean result, changes the expected head and changes the retained
diff bytes; each fails the fixture comparison. This tests the oracle, **not**
a downstream importer.

All complete reviews have a v1 CoverageManifest with complete enumeration,
fully reviewed files and hunks. Compare the ordered `enumerated_paths` and
`(index, path)` hunk sequence, not the order of `files`, which is sorted.
The binary case has a complete default stage and no findings, but coverage
is not fully reviewed. The blocker has lifecycle `new` with fingerprint
`852d68f835f61644de9485512f7d4d437d5ef1ba7dc4b06e158f09b3ada1bdc6`.
These standalone `legacy` fixtures emit **no** `review_verdict`; absence
does not mean a verified approval or clear an outstanding obligation.

On every wheel, `plan --diff candidate.patch --json --config config.yml
--provider cloud-ollama --profile deep-verification --model deepseek-v4.1-flash:cloud`
reported qualified `ollama`, remote inference at `https://ollama.com/api`,
900 seconds, credential absent, no provider calls or writes. Decision
configuration is absent in 0.8.8 and disabled on both 0.9.x versions.
This tests policy resolution, not the model or provider.

## Reproduction

Start at the root of a full clone with release tags, on a POSIX host with
Python 3.11 or 3.14. Verify the lock and release signer independently before
running its helpers. Use a pre-trusted keyring for `git verify-tag`,
the GitHub CLI and `pypi-attestations` outside the test environments.
Fetch artifacts during setup only; never provide model credentials.

```sh
set -eu
probe="$PWD/tests/published_cli/compare_review_wheels.py"
lock="$PWD/docs/validation/review-0.9.4.lock.json"
work=$(cd "$(mktemp -d)" && pwd -P)  # pip records this path in direct_url.json
git worktree add --detach "$work/release" 930ee374ad1d2f64174fa66f77d02735ea453b77
cd "$work"
mkdir wheels home
python3 -I - "$lock" <<'PY'
import hashlib, json, pathlib, subprocess, sys
lock = json.load(open(sys.argv[1]))
for row in [lock["core"], lock["hosted"], *lock["comparison_only"]]:
    def git(*args):
        return subprocess.check_output(["git", "-C", "release", *args]).decode().strip()
    assert git("rev-parse", row["tag"]) == row["tag_object"]
    assert git("rev-parse", row["tag"] + "^{}") == row["commit"]
    sig = subprocess.run(["git", "-C", "release", "verify-tag", "--raw", row["tag"]],
                         stderr=subprocess.PIPE, check=True).stderr.decode()
    assert "VALIDSIG " + lock["signing_fingerprint"] + " " in sig
    subprocess.run([sys.executable, "-m", "pip", "download", "--only-binary=:all:",
                    "--no-deps", "-d", "wheels", row["name"] + "==" + row["version"]], check=True)
    assert hashlib.sha256((pathlib.Path("wheels") / row["filename"]).read_bytes()).hexdigest() == row["sha256"]
PY
for f in wheels/*.whl; do
  pypi-attestations verify pypi --repository https://github.com/malsabbagh/review-sensei "$f"
done
gh attestation verify wheels/review_sensei-0.9.4-*.whl -R malsabbagh/review-sensei \
  --signer-workflow malsabbagh/review-sensei/.github/workflows/release.yml \
  --source-ref refs/tags/v0.9.4 --source-digest 930ee374ad1d2f64174fa66f77d02735ea453b77 \
  --deny-self-hosted-runners
for v in 0.8.8 0.9.0 0.9.4; do
  python3 -m venv "env-$v"
  py="$work/env-$v/bin/python"
  set -- "$work"/wheels/review_sensei-"$v"-*.whl
  if [ "$v" = 0.9.4 ]; then set -- "$@" "$work"/wheels/review_sensei_github-0.3.39-*.whl; fi
  "$py" -I -m pip install --only-binary=:all: "$@"
  "$py" -I -m pip check
  env -i HOME="$work/home" PATH="$PATH" LANG=C.UTF-8 "$py" -I -B "$probe" "$work/release" "$work/wheels" "$v"
done
```
