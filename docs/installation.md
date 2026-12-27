# Installation

## First review on GitHub

ReviewSensei separates **analysis** from **publication**. By default,
installing the GitHub App runs in **read-only mode**: reviews appear solely in
your GitHub Actions job summary so you can evaluate signal quality and runner
latency before posting comments on teammate pull requests.

### Step 1: Install the GitHub App (Zero PR Noise)

1. Select your repository in the
   [ReviewSensei GitHub App](https://github.com/apps/reviewsensei) to open an
   automated setup pull request.
2. Verify the generated caller (`.github/workflows/review-sensei-review.yml`)
   uses `review-sensei-v6.yml@v6-stable` (use the moving `@v6` dev/source
   channel only if you specifically need unreleased fixes from `main` or are
   keeping an existing bare-`@v6` caller; see
   [workflow channel references](review-channel-references.md)) and commits a
   zero-write root `.reviewsensei.yml`:

```yaml
# .reviewsensei.yml — Safe read-only default
schema: 1
inference:
  backend: local-ollama
github:
  automatic_reviews: true
  writes: false
```

3. **Provision your model endpoint:**
   - **Self-hosted local Ollama (default):** Attach a runner labeled
     `self-hosted`, `linux`, `x64`, `ollama` with `ollama pull qwen3.5:4b`. No
     API keys required.
   - **Hosted provider:** Set `inference.backend` in `.reviewsensei.yml` and
     add the matching repository Actions secret (`OLLAMA_API_KEY`,
     `OPENROUTER_API_KEY`, or `OPENAI_API_KEY`). The repository owner supplies
     runner capacity and pays for inference.
4. Merge the setup PR and open a small **non-draft PR from the same
   repository**. Open the **ReviewSensei review** Actions run summary to inspect
   your first **ReviewSensei read-only review** tied to the exact PR head SHA.

> **Migrations & legacy setups:** Standard `@v6-stable` installs need no
> enrollment receipt or waiting period. For receipt-gated V6 callers, the
> opt-in `@v6` dev channel, manual `@v5` Actions setup, or fast failure triage,
> see the [Operator Runbook](operations-and-migration.md).

### Step 2: Enable PR Comments & Choose Your Merge Policy

Once you are satisfied with read-only output in Actions summaries, enable PR
publication in `.reviewsensei.yml` using the policy level that matches your
team's workflow:

```yaml
schema: 1
inference:
  backend: local-ollama
github:
  automatic_reviews: true
  writes: true
  reviews: advisory # Options: advisory | blocking | auto-approve
```

| Policy Mode (`github.reviews`) | Inline Comments & Summary | Merge Gate Behavior | Best For |
| --- | --- | --- | --- |
| `advisory` | Published | Neutral check run; never blocks or auto-approves | Initial team rollout and signal tuning |
| `blocking` | Published | Enforces via the `ReviewSensei` check run; never auto-approves | Teams requiring human approval alongside automated defect gating |
| `auto-approve` (default) | Published | Enforces via the `ReviewSensei` check run; approves clean, fully covered heads and withholds approval on partial coverage or unresolved findings | High-velocity repos with strict deterministic coverage rules |

### Step 3: Advanced Capabilities (Opt-In)

Keep your root `.reviewsensei.yml` minimal; enable additional surfaces only when
needed:

| Setting | Default | Behavior When Enabled |
| --- | --- | --- |
| `github.mentions` | `true` | Enables bounded thread replies to authorized `@reviewsensei` questions when `github.writes: true`. Maintainer operational commands (`@reviewsensei review status\|pause\|continue\|reenroll`, `@reviewsensei verify`, `@reviewsensei dismiss\|defer\|accept-risk`) stay active whenever writes are enabled, re-authorized against the broker-attested actor. |
| `github.learning` | `disabled` | `proposals` emits candidate learnings in `review.json`; `pull-requests` opens or updates a maintainer-reviewed draft learning PR on the default branch. |
| `github.artifacts` | `none` | `diagnostics` uploads `review.json` as a retained GitHub Actions workflow artifact. |

## Copy agent skills into another repository

From a reviewed ReviewSensei source commit containing these skills, copy
either complete folder into the target repository's agent skill directory.
For an agent that discovers repository skills under `.agents/skills/`, the
paths are:

- Local CLI: copy `.agents/skills/local-reviewsensei/` to
  `<target>/.agents/skills/local-reviewsensei/`.
- GitHub App and Actions: copy `.agents/skills/github-reviewsensei/` to
  `<target>/.agents/skills/github-reviewsensei/`. Keep its `references/`
  directory alongside `SKILL.md`.

Each folder works independently. Copying the GitHub skill does not copy the
official V6 caller template or require installing the migration skill. Review
rather than blindly overwrite any existing copy.
Copying the folder only installs agent guidance; it does not install Python
packages or a GitHub App, create workflows, set secrets, or run reviews. The
pinned upstream links describe reviewed examples. Check the target's installed
CLI version and resolved workflow commit before applying any example.

## Manual setup for a complex V6 caller

If an approved App installation does not produce a setup PR that fits your
repository, obtain the [official V6 example](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/.agents/skills/migrate-reviewsensei-v6/resources/review-sensei-review-v6.yml)
directly from reviewed upstream ReviewSensei source, not from the copied skill
folder. The pinned link is a reviewed example; compare it with the contract at
the target's exact qualified workflow commit and use the matching upstream
template. Replace its bare `@v6` workflow ref with
`review-sensei-v6.yml@v6-stable` for production setups; keep `@v6` only if you
intentionally want the moving `main` dev/source-built channel for unreleased
fixes. Prepare the caller in a normal setup PR. Keep the reusable call,
trusted policy, same-repository
non-draft guard, named secrets, and OIDC permissions. A manual caller does
not install the App or bypass coordinator admission. Use only declared
inputs; `with.hosted_runner` takes one trusted Linux runner label for the
planner and hosted review, not a provider or a replacement for the local
Ollama runner labels. See the
[GitHub setup skill](../.agents/skills/github-reviewsensei/references/setup.md)
for the exact checks, owner actions, and first-review smoke procedure.

## From npm (launcher)

Node.js 22+ is required. The launcher introduced by this change is a thin, shell-free
`npx` entry point for the existing ReviewSensei Python engine; it does not
contain a JavaScript engine, system-Python fallback, runtime downloader, or
install lifecycle hook. An external `git` executable is also required for
`prepare-diff`.

<!-- release-installation:package-npm-1:start -->
```bash
npx --yes @reviewsensei/cli@0.9.11 --version
npx --yes @reviewsensei/cli@0.9.11 prepare-diff \
  --repository . --base-ref main --head-ref feature --output pr.patch
```
<!-- release-installation:package-npm-1:end -->

The launcher and all optional platform packages use one exact version from
`pyproject.toml` and the signed `vX.Y.Z` tag. Supported targets are macOS
arm64/x64, Linux arm64/x64 with glibc 2.36 or newer, and Windows x64. Linux
musl and unsupported architectures fail before any executable is spawned.
Provider flags and configuration variables are the same as the Python CLI,
including explicit local versus Ollama Cloud mode.

If npm reports that the optional package is missing or has a version mismatch,
reinstall the exact launcher version; do not run a downloader or fall back to
system Python. For a release incident, use a higher patch version rather than
overwriting an npm tarball or moving a tag.

## Diagnose installation and preview a review

Offline doctor never opens sockets, mints tokens, or calls a model:

```bash
review-sensei doctor --json
```

Repair actions:

| Check | Typical repair |
| --- | --- |
| `package` action | Reinstall the exact `review-sensei` version; do not mix checkout `src/` with a wheel. |
| `packaged-assets` action | Reinstall the package so default stages/categories are present. |
| `stages`/`categories` action | Point `--stages-dir`/`--categories-dir` at trusted-base directories that contain valid JSON, not a PR-head copy. |
| `provider-mode` action | Select `inference.backend` in `.reviewsensei.yml` (`local-ollama`, `cloud-ollama`, `openrouter`, or `openai-compatible`). |
| `endpoint` action | Start local Ollama, or check the configured `advanced.endpoint.base_url` against the selected backend. |
| `model` action | For `local-ollama`, run `ollama pull <model>` on the Ollama runner; for `cloud-ollama`, `openrouter`, or `openai-compatible`, set a valid `inference.model` (or `REVIEWSENSEI_MODEL`) and configure the backend's API key (`OLLAMA_API_KEY`, `OPENROUTER_API_KEY`, or `OPENAI_API_KEY`). |
| `repository-metadata` action | Use a read-only `GITHUB_TOKEN` you already have; doctor never mints a broker token. |
| `compatibility` action | Supply a validated compatibility manifest path. |

Optional `--network` probes are read-only GETs. By default,
`review-sensei doctor --json` checks **local workstation readiness** and exits
`0` when package, packaged assets, provider configuration, credential presence,
and configured directory checks pass. Pass `--session` or `--ci` (or supply
`--session-ledger` / `REVIEWSENSEI_SESSION_LEDGER`) to also evaluate
session-backed PR automation admission (`automation-admission`), which exits
`2` if no ready session ledger exists. `review-gate` reports `pass` as
guidance that the gate contract is understood, not as proof that branch
protection is configured. See [`docs/diagnostics.md`](diagnostics.md) for the
exit-code contract and [`docs/operations-and-migration.md`](operations-and-migration.md)
for failure triage.

Preview a review without provider or GitHub writes:

```bash
review-sensei plan --diff pr.patch --json
```

The plan always reports `provider_calls=0` and `github_writes=0`. See
[`docs/diagnostics.md`](diagnostics.md) for exit codes.

## Optional PR autofix preview

The [private preview commands](autofix-preview.md) require separate,
pinned ReviewSensei, GitHub adapter and CodeSensei installations.
Run `review-sensei autofix doctor --enrollment "$CONTROL" --json` to
check one enrolled coding route without submitting an implementation.
An ordinary review installation needs no CodeSensei or ManagerSensei.

## From source

```bash
git clone https://github.com/malsabbagh/review-sensei.git
cd review-sensei
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
```

This installs the core CLI from the checked-out revision. Follow
[Review a local branch](../README.md#review-a-local-branch) to prepare the
diff and produce `review.json`. A published pip or npm install uses the
release version. For the GitHub V6 runner, the callable builds both
`review-sensei` and `review-sensei-github` from the same executing workflow
commit and installs the resulting wheels into its own virtual environment.

### Try the V6 source wheels locally

From a ReviewSensei checkout at the desired commit, use Bash and Python 3.11
to build the same two projects. `git archive` selects committed files even if
the checkout has other edits. Pip can fetch build tools and third-party
dependencies. Both ReviewSensei packages come from the selected source.

```bash
source_sha=$(git rev-parse HEAD)
work=$(mktemp -d)
mkdir -p "$work/source" "$work/wheels"
git archive "$source_sha" | tar -x -C "$work/source"
python3.11 -m venv "$work/consumer"
python_bin="$work/consumer/bin/python"
"$python_bin" -m pip wheel --no-deps --wheel-dir "$work/wheels" \
  "$work/source" "$work/source/packages/python/review-sensei-github"
"$python_bin" -m pip install "$work"/wheels/*.whl
"$python_bin" -m pip check
```

Use `"$work/consumer/bin/review-sensei"` for a local branch review. On GitHub,
the v6 caller supplies a verified PR event, trusted default-branch policy,
and Actions OIDC to the installed planner and `review-sensei-github v6-run`.
The [installed first-review test](../tests/v6_one_writer_worker_qualification.py)
exercises those entry points with a local Worker, simulated GitHub and
scripted provider. A hosted first review also needs the App proposal,
repository enrollment, runner and model described above.

## Distribution test contract

The package job (and the local commands below) prove that tests load only
packaged or generated assets. After `python -m build --outdir dist`, record
`sha256sum dist/*.tar.gz dist/*.whl`, install **only** the wheel into a clean
virtualenv, extract the sdist, and run the dist-safe suite from that unpacked
`tests/` tree with `REVIEWSENSEI_DIST_SAFE_LANE=1` and
`REVIEWSENSEI_CHECKOUT_ROOT` pointing at the developer checkout.

The import guard is armed by default, so it cannot be lost by forgetting a
variable: `review_sensei.__file__` must resolve under `sys.prefix`, meaning an
editable install or an unrelated checkout cannot stand in for the wheel you just
built. `REVIEWSENSEI_CHECKOUT_ROOT` adds the stricter rule that the package must
not resolve under that checkout's `src/`, and must name a directory containing
`src/` so a typo fails closed. `REVIEWSENSEI_DIST_SAFE_LANE=1` marks the suite as
the packaged one so checkout-only modules are asserted absent. Set
`REVIEWSENSEI_ALLOW_CHECKOUT_IMPORT=1` only to opt out deliberately.

```bash
python -m build --outdir dist
sha256sum dist/*.tar.gz dist/*.whl
python -m venv /tmp/review-sensei-wheel-venv
/tmp/review-sensei-wheel-venv/bin/python -m pip install dist/*.whl
sdist_root=/tmp/review-sensei-sdist
rm -rf "$sdist_root"
mkdir -p "$sdist_root"
tar -xzf dist/*.tar.gz -C "$sdist_root"
suite="$(printf '%s\n' "$sdist_root"/review_sensei-*/tests | head -n 1)"
export REVIEWSENSEI_CHECKOUT_ROOT="$PWD"
export REVIEWSENSEI_DIST_SAFE_LANE=1
/tmp/review-sensei-wheel-venv/bin/python -I -m unittest discover -s "$suite/dist_safe" -v
/tmp/review-sensei-wheel-venv/bin/python -I -m unittest discover -s "$suite/downstream" -v
```

Checkout-only tests (`scripts/`, `.github/`, `packages/`, `deploy/`, and the
broader `tests/test_*.py` modules) stay in the developer checkout lane:
`python -m unittest discover -s tests -v`. The live downstream canary workflow
is operator-gated and is not a required CI job.

## Configuration

A repository records review policy in root `.reviewsensei.yml`; `--config`
selects another path. Local builds also read root `.sensei.yml` for shared
routing. Without an explicit provider and model in the supported sources,
live inference fails before calling a provider. Unrelated policy defaults remain:

| Field | Default | Purpose |
| --- | --- | --- |
| `inference.backend` | none | `local-ollama`, `cloud-ollama`, `openrouter`, `openai`, `openai-compatible`, or [`gemini` in the core CLI](gemini.md) |
| `inference.model` | none | Model slug; a slug of the wrong shape for the selected backend fails closed |
| `github.automatic_reviews` | `true` | Automatic review of eligible pull requests |
| `github.writes` | `false` | Publication of the validated result to GitHub |
| `github.reviews` | `auto-approve` | Review policy: `auto-approve`, `blocking`, or `advisory` |
| `github.mentions` | `true` | Authorized `@reviewsensei` conversation |
| `github.learning` | `disabled` | Learning mode: `disabled`, `proposals`, or `pull-requests` |
| `github.artifacts` | `none` | Artifact mode: `none` or `diagnostics` |
| `github.publication_inventory` | `legacy` | `legacy` emits at most 64 findings; `complete` permits up to 250 within existing byte/path limits after every reader has been upgraded. See [rollout and recovery](validation/default-publication-recovery.md). |
| `github.operation_entry` | `enabled` | Shared operation routing and receipts. `disabled` does not disable mandatory result retention for identity-bound GitHub session-ledger publications. The measured P1 profile does not fit 60 ordinary dispatches (#267). Caps stay 60/64 and 60 seconds. |

Local resolution checks explicit flags, stage environment variables, Review
tool variables, global variables, `.sensei.yml`, then native routing in
`.reviewsensei.yml`. See the [routing matrix](explicit-llm-routing.md).
`REVIEWSENSEI_PROVIDER` and `REVIEWSENSEI_MODEL` are primary-stage aliases
locally and remain the two overrides handled by the existing signed workflow.
The older provider-mode and backend-specific model variables do not select routes.
`review-sensei config validate` checks the file and the effective
provider/model combination, and `review-sensei config show [--explain]` prints
the effective configuration with optional provenance.

Common adapter choices and example model IDs (not fallback models):

| `inference.backend` | Where it runs | Credential | Example model |
| --- | --- | --- | --- |
| `local-ollama` | Self-hosted runner labelled `ollama`, loopback API | none required | `qwen3.5:4b` |
| `cloud-ollama` | `ubuntu-latest` + Ollama Cloud | `OLLAMA_API_KEY` | `deepseek-v4.1-flash:cloud` |
| `openrouter` | `ubuntu-latest` + OpenRouter | `OPENROUTER_API_KEY` | `deepseek/deepseek-v4.1-flash` |
| `openai` | First-party OpenAI Chat Completions | `OPENAI_API_KEY` | `gpt-5.4-mini-2026-03-17` |
| `openai-compatible` | First-party by default or an approved gateway | `OPENAI_API_KEY` for first-party, `OPENAI_COMPATIBLE_API_KEY` for a hosted gateway | `gpt-5.4-mini-2026-03-17` on the first-party endpoint |

Both first-party examples use a [published Chat snapshot](https://developers.openai.com/api/docs/models/gpt-5.4-mini)
with no reasoning override. Hosted reviews require the returned model ID
to match the requested ID exactly. An alias can resolve to a different ID
and leave a review on hold. For a gateway, use its own exact model ID.

An explicit `local-ollama` route does not require `OLLAMA_API_KEY`.
Cloud egress is explicit opt-in: select `cloud-ollama` and provide
`OLLAMA_API_KEY`. A custom gateway is declared in `.reviewsensei.yml` under
`advanced.endpoint` with `allow_custom_endpoint: true`, the gateway `base_url`,
and the name of the environment variable that holds its credential. YAML-only
permission reaches the adapter for that endpoint. A different CLI `--base-url`
requires `--allow-custom-endpoint`; named profiles retain their fixed endpoints.
Hosted review and reply resolve permission from the frozen trusted default-branch
policy commit. For the v6 source candidate, a custom gateway requires its
own key and an [operator-managed caller mapping](explicit-llm-routing.md#choosing-a-chat-endpoint).
Keep `OPENAI_API_KEY` on the first-party origin. The model
slug must match the selected backend shape (Ollama slugs for local/cloud,
`vendor/model` slugs for OpenRouter); a cross-backend value fails closed before
any provider call.

The signed GitHub workflow still uses its current trusted
`.reviewsensei.yml` policy snapshot and existing environment bridge. New
local resolution settings do not expand hosted provider or credential authority.
`REVIEWSENSEI_PROVIDER_MODE` is retired and cannot select a backend.

Endpoint, timeout, and credential selection come from the selected canonical
configuration, command line flags
(`--base-url`, `--allow-custom-endpoint`, `--timeout-seconds`, `--api-key-env`)
or the selected backend's documented defaults; no other environment variable
moves a review's endpoint or timeout. A backend that requires no credential
never receives one implicitly: an exported cloud key does not travel to a local
endpoint unless `--api-key-env` names it.

A review that finds a retired provider variable still exported prints one
`review-sensei: warning:` line on stderr naming its replacement, so an upgraded
script or installed workflow is never silently redirected. The warned names are
`REVIEWSENSEI_PROVIDER_MODE`, `OLLAMA_MODEL`, `REVIEWSENSEI_LOCAL_MODEL`,
`REVIEWSENSEI_CLOUD_MODEL`, `OPENROUTER_MODEL`, `OLLAMA_BASE_URL`,
`OPENAI_BASE_URL`, `OPENROUTER_BASE_URL`, `OLLAMA_TIMEOUT_SECONDS`,
`OPENAI_TIMEOUT_SECONDS`, `REVIEWSENSEI_OPENAI_TIMEOUT_SECONDS`,
`OPENROUTER_TIMEOUT_SECONDS`, and `REVIEWSENSEI_OPENROUTER_TIMEOUT_SECONDS`.
The review still runs with the canonical resolution above.

Optional GitHub App-identity publication uses `GITHUB_APP_PRIVATE_KEY` by
default through `EnvPrivateKeySource`. The App id is passed when constructing
`GitHubAppAuth`. See [`docs/github-app-auth.md`](github-app-auth.md) for
registration and secrets guidance.

Optional CLI `--profile` selects a named preset (`local-private`,
`fast-triage`, `deep-verification`, `openrouter-sonnet`, `openrouter-gpt`)
without changing the configuration file. A profile fixes the destination,
credentials policy, and allowed model membership. You must explicitly select
a model through the normal routing hierarchy. Any value that disagrees with the
qualified profile fails closed. Installed
GitHub workflows never pass `--profile`. `fast-triage` is an explicit CLI/OpenAI
path and requires `OPENAI_API_KEY`; it is not enabled by the reusable workflow.
Hosted OpenRouter accepts only the published allowlist in
`provider_config.HOSTED_OPENROUTER_DEFAULTS` (`deepseek/deepseek-v4.1-flash`, `anthropic/claude-3.5-sonnet`, and
`openai/gpt-4o-mini`; none is selected automatically).

OpenRouter credentials and routing (used with `--provider openrouter`, the
`openrouter-sonnet` / `openrouter-gpt` profiles, and hosted workflow lanes):

| Variable | Default | Purpose |
| --- | --- | --- |
| `OPENROUTER_API_KEY` | empty | Required bearer credential for OpenRouter modes |
| `OPENROUTER_BASE_URL` | `https://openrouter.ai/api/v1` | Allowlisted OpenRouter API root |
| `OPENROUTER_MODEL` | retired | Use an explicit route or `--model` |
| `OPENROUTER_TIMEOUT_SECONDS` | `120` | Request timeout |
| `REVIEWSENSEI_OPENROUTER_TIMEOUT_SECONDS` | unset | Overrides `OPENROUTER_TIMEOUT_SECONDS` when set |

A local `--provider openrouter` review fixes its API root at
`https://openrouter.ai/api/v1` and its timeout at the documented backend
default: `OPENROUTER_BASE_URL`, `OPENROUTER_MODEL`,
`OPENROUTER_TIMEOUT_SECONDS`, and `REVIEWSENSEI_OPENROUTER_TIMEOUT_SECONDS`
are not consulted by it. Pass `--base-url`, `--model`, or `--timeout-seconds`
explicitly instead.

`doctor` and `plan` report credential presence only; they never print the key.
OpenRouter CLI profiles start `unqualified` and require
`--allow-unqualified-profile` for live review until separate qualification
evidence exists. Hosted workflows reject `allow_unqualified_profile=true` and
do not forward `--allow-unqualified-profile`; use the CLI for unqualified
profile runs. Hosted OpenRouter runs the provider arguments the resolved plan
emitted (`--provider`, `--base-url`, `--model`) and derives the upstream
provider from the hosted OpenRouter model allowlist in `provider_config.py`;
upstream routing is declared in `.reviewsensei.yml` under
`advanced.routing.upstream_provider`, and the retired
`OPENROUTER_UPSTREAM_PROVIDER` variable is reported by `review-sensei config`.
Every OpenRouter request includes `provider.data_collection=deny` (plus
no fallbacks and zero-data-retention) through the typed routing policy.

To roll back from OpenRouter, set `inference.backend` back to `local-ollama` or
`cloud-ollama` in `.reviewsensei.yml`, and remove `OPENROUTER_API_KEY` when it
is no longer needed.

## GitHub workflow example

The setup-v5 caller example in
[`examples/github-actions/review-sensei-review.yml`](../examples/github-actions/review-sensei-review.yml)
uses the operator-managed `v5` git tag directly. The Worker validates that tag
during installation/reconciliation, and the broker resolves the same tag when
authorizing a run (using the public Git ref advertisement before a bounded REST
fallback on GitHub.com). That workflow
installs the exact release its workflow commit belongs to (the version its
`pyproject.toml` declares) from PyPI in a separate `RUNNER_TEMP` environment;
no repository variable selects it. The published hosted 0.3.13 workflow uses
its executing commit as source fallback when an exact distribution is unavailable;
network and authentication failures remain fatal.

The **hosted 0.3.14 workflow introduces the registry-only core contract**.
Confirm its qualified signed source and channel activation before expecting this
behavior from `v5`; updating a checkout does not update an installed workflow.
Every runtime lane in this contract requires the exact published `review-sensei` core from PyPI. Missing distribution,
network/authentication failure or installed-version mismatch stops installation;
there is no core Git source fallback or alternate version. The separately pinned
`review-sensei-github` package retains fallback to its own signed workflow source,
without replacing the exact installed core. See
[ADR 0109](adr/archive/0109-registry-bound-core-installation.md).

If exact core installation fails, inspect the publication and registry
availability for the selected version. Do not trigger new PR analysis, change
credentials or substitute `latest`. Publication and installed-consumer checks
must pass before activating a release. A hosted-only release can reuse the
original signed core publication without rebuilding its README metadata from
the later workflow checkout.

Both paths must prove the intended release identity against a validated
compatibility manifest through `prove_release_identity`, which checks the
executing workflow commit, every manifest artifact digest, and Worker
compatibility range membership. The reusable workflow still performs the
version-string and executing-SHA checks; digest/manifest verification is the
implemented release contract in `review_sensei.release_manifest` and is not
satisfied by fetching a checksum beside an untrusted artifact. Live
disposable-repository canary evidence from #34 is operator-only; fixture
downstream tests bind the exact manifest digest before any workflow-channel promotion.
It then checks out only trusted base content, validates refs, and computes a
bounded diff without installing or executing the
head branch.

The App creates no repository variables: every behavioral decision is a field
of `.reviewsensei.yml`, and the generated setup contains 3 generated files:
`.github/workflows/review-sensei-review.yml`,
`.github/workflows/review-sensei-uninstall.yml`, and the root
`.reviewsensei.yml` the operator owns from the first install on. The only two
optional Actions overrides the product consumes are `REVIEWSENSEI_PROVIDER`
(`inference.backend`) and `REVIEWSENSEI_MODEL` (`inference.model`); the
reusable workflow maps them once from the trusted policy commit, and no other
variable, boolean, or path reaches a run. A repository that still carries a
retired managed variable sees it reported with its `.reviewsensei.yml`
replacement on each run and otherwise ignored; the complete list and the
separately authorized cleanup are in Retiring old repository variables below.

### Retiring old repository variables

The reviewed replacement keeps every behavioral decision in `.reviewsensei.yml`,
and no run reads an obsolete managed variable as configuration: a retired
variable has no dual-read precedence to outlive the transition. A hosted run
reports each retired variable it still sees, once, with the replacement that
carries its meaning now, and reads nothing else from it. Removal is a separate,
authorized cleanup that the operator performs after reviewing the list below
against the repository's own settings; no setup, App, or workflow run deletes a
repository variable, and no credential or unrelated repository setting is
touched.

The complete list of managed repository variables this cleanup may delete, each
with the replacement a run reports for it, is:

| Retired variable | Reported replacement |
| --- | --- |
| `REVIEWSENSEI_PROVIDER_MODE` | select `inference.backend` ('local-ollama' or 'cloud-ollama') or set `REVIEWSENSEI_PROVIDER` |
| `REVIEWSENSEI_PROVIDER_PROFILE` | select `inference.backend` and set the `advanced.endpoint` fields in `.reviewsensei.yml` |
| `REVIEWSENSEI_LOCAL_MODEL` | set `inference.model` in `.reviewsensei.yml` or `REVIEWSENSEI_MODEL` |
| `REVIEWSENSEI_CLOUD_MODEL` | set `inference.model` in `.reviewsensei.yml` or `REVIEWSENSEI_MODEL` |
| `REVIEWSENSEI_REVIEW_MODE` | one evidence-focused pipeline is the only engine; set `github.reviews` |
| `REVIEWSENSEI_AUTO_REVIEW` | set `github.automatic_reviews` in `.reviewsensei.yml` |
| `REVIEWSENSEI_GITHUB_WRITES` | set `github.writes` in `.reviewsensei.yml` |
| `REVIEWSENSEI_AUTO_APPROVE` | set `github.reviews` in `.reviewsensei.yml` |
| `REVIEWSENSEI_MENTION_REPLIES` | set `github.mentions` in `.reviewsensei.yml` |
| `REVIEWSENSEI_LEARNING_PROPOSALS` | set `github.learning` in `.reviewsensei.yml` |
| `REVIEWSENSEI_LEARNING_PRS` | set `github.learning: pull-requests` in `.reviewsensei.yml` |
| `REVIEWSENSEI_UPLOAD_ARTIFACTS` | set `github.artifacts: diagnostics` in `.reviewsensei.yml` |
| `REVIEWSENSEI_STAGES_DIR` | place stage JSON files under `.reviewsensei/stages/` |
| `REVIEWSENSEI_CATEGORIES_DIR` | place category JSON files under `.reviewsensei/categories/` |
| `REVIEWSENSEI_VERSION` | release/installer identity; remove it |

After that review, the cleanup is exactly these repository-variable deletions:

```bash
gh variable delete REVIEWSENSEI_PROVIDER_MODE
gh variable delete REVIEWSENSEI_PROVIDER_PROFILE
gh variable delete REVIEWSENSEI_LOCAL_MODEL
gh variable delete REVIEWSENSEI_CLOUD_MODEL
gh variable delete REVIEWSENSEI_REVIEW_MODE
gh variable delete REVIEWSENSEI_AUTO_REVIEW
gh variable delete REVIEWSENSEI_GITHUB_WRITES
gh variable delete REVIEWSENSEI_AUTO_APPROVE
gh variable delete REVIEWSENSEI_MENTION_REPLIES
gh variable delete REVIEWSENSEI_LEARNING_PROPOSALS
gh variable delete REVIEWSENSEI_LEARNING_PRS
gh variable delete REVIEWSENSEI_UPLOAD_ARTIFACTS
gh variable delete REVIEWSENSEI_STAGES_DIR
gh variable delete REVIEWSENSEI_CATEGORIES_DIR
gh variable delete REVIEWSENSEI_VERSION
```

Two variables are deliberately absent. `REVIEWSENSEI_PROVIDER`
(`inference.backend`) and `REVIEWSENSEI_MODEL` (`inference.model`) are the only
supported Actions overrides and remain supported, so they are not retired and
must not be deleted. Credentials are secrets, not variables: nothing here
deletes `OLLAMA_API_KEY`, `OPENROUTER_API_KEY`, `OPENAI_API_KEY`, or an App
private key, and no `gh secret delete` command belongs to this cleanup.
Unscoped process settings such as `AUTO_REVIEW`, `AUTO_APPROVE`,
`GITHUB_WRITES`, `MENTION_REPLIES`, `OLLAMA_MODEL`, and
`OPENROUTER_UPSTREAM_PROVIDER` are reported by `review-sensei config` and are
not repository variables, so they are not part of this cleanup either.

Stage and category documents live in the conventional directories
`.reviewsensei/stages/` and `.reviewsensei/categories/` beside the
configuration root of the trusted base commit; the retired
`REVIEWSENSEI_STAGES_DIR` and `REVIEWSENSEI_CATEGORIES_DIR` variables are
reported with that replacement. Pull-request head edits to custom stage or
category JSON cannot change the instructions used for that review. A stage
whose lenses are all inactive for the diff makes zero provider calls; a
category-less independent-output stage still runs once.

The 3 generated files are byte-addressed and are migrated only when their
managed content matches exactly. Editing a generated file makes the
installation custom (`unknown`) and prevents automatic overwrites, in both
historical and current setup versions; reconcile custom files manually rather
than weakening managed-file recognition, and configure behavior in
`.reviewsensei.yml`. The App requests no Variables permission, does not create
a placeholder secret, and never creates the customer-owned provider secrets.

The v5 hosted review uses a trusted session ledger for admission
and duplicate suppression. Its workflow passes the broker-attested
`--github-session-ledger` option. A configured setup-v5 installation completes
reviews without any additional ledger provisioning. The analysis job and the
publication job of one run resolve the same broker-attested comment ledger, so
rounds, baselines, and dispositions recorded by one job are visible to the next
instead of living on a runner filesystem no later job can read; the first job
of a fresh installation enrolls the marker when the broker reports no prior
session. The ledger requirement applies to session-backed PR automation: running
`review-sensei doctor --session` (or `--ci`) or `review-sensei github review`
without `--session-ledger` / `--github-session-ledger` reports
`automation-admission: action` (exit `2`), and `plan` lists
`session-ledger-required`. An unadmitted round is skipped with zero provider
calls rather than silently downgraded. Default `review-sensei doctor` checks
local workstation readiness only. See [`docs/diagnostics.md`](diagnostics.md)
and
[ADR 0055](adr/archive/0055-merge-focused-default-and-legacy-retirement.md).

To enable automatic same-repository analysis, set
`github.automatic_reviews: true` (the default). Draft pull requests skip that
automatic run until they are marked ready for review. The v5 review jobs also
require `github.writes: true` for the durable PR session. An admitted v6
caller can run read-only analysis with writes disabled. Model-
generated learning proposals require `github.learning: proposals`, and
`github.learning: pull-requests` additionally publishes those proposals as
draft PRs. `github.writes: true` also exposes the maintainer command
surface, independently of `github.mentions`. An authorized human
`OWNER`, `MEMBER`, or `COLLABORATOR` may post `@reviewsensei review
status|pause|continue`, `@reviewsensei verify`, or `@reviewsensei
dismiss|defer <fingerprint> --reason <text>` on a pull request, while
elevated risk and budget decisions (`@reviewsensei accept-risk <fingerprint> --reason <text>`,
`@reviewsensei override <id...> [acceptable risk]`, `@reviewsensei <id...> is|are acceptable risk`,
`@reviewsensei [review] accept-coverage-uncertainty --reason <text>`,
`@reviewsensei I reviewed the media files and I approve`, and `@reviewsensei review reenroll`)
require `maintain` or `admin` permission (`OWNER` or `MEMBER` when live repository permission is not loaded);
those comments take the command path whenever writes are enabled, while
`github.mentions` continues to control only conversational
replies. The command path is the pull-request conversation: an inline review
comment on a diff line always resolves as a conversational reply and therefore
still requires `github.mentions`. The caller workflow's `@reviewsensei`
and association checks are routing gates, not the authorization decision: every
mutation is re-authorized inside the reusable workflow against the
broker-attested actor and the durable session ledger before any write.
`inference.backend: cloud-ollama` runs on `ubuntu-latest`
and requires the customer-owned `OLLAMA_API_KEY` under Repository Settings →
Secrets and variables → Actions. `inference.backend: local-ollama` runs the
same review path on the labelled self-hosted runner.
`inference.backend: openrouter` runs on `ubuntu-latest` with
`OPENROUTER_API_KEY` and the resolved model. All backends reject automatic
and inline fork heads before provider or broker access and can publish one
exact-head App review with valid inline comments and a validated summary. In v6,
maintainers with `admin`, `maintain`, or `write` permission may explicitly
trigger a review on an open, non-draft fork PR via `issue_comment`
(`@reviewsensei review`, `@reviewsensei review commit <sha>`,
`@reviewsensei rescan commit <sha>`) or `workflow_dispatch` from the default
branch (ADR 0154); PR-head code is never executed and the repository's
configured `github.reviews` policy applies.

With automatic review and GitHub writes enabled, `github.reviews: auto-approve`
submits Changes requested when required fixes remain and approves a clean
eligible head. Set
`github.reviews: blocking` (publish and enforce, never automatically approve)
or `github.reviews: advisory` (no ReviewSensei merge gate and no approval) in
`.reviewsensei.yml` to select another policy instead. Enforcement is
one stable `ReviewSensei` check run bound to the reviewed head and to the App
that produced it; mark it required in branch protection (an administrator
action - ReviewSensei requests no Administration permission and never changes
branch protection, and `doctor` reports the check identity and producing App)
for it to gate merges in `blocking` mode. A completed `auto-approve` review
publishes `success` whether or not required fixes remain, and uses Changes
requested or Approve as the pull request decision. `blocking` publishes
`success` when a complete review has no required fixes and `failure` when
required fixes remain, with those findings as comments. `action_required`
covers a partial, incomplete, or unpublished review in `auto-approve` and
`blocking`. `advisory` publishes `neutral` and never fails the check.
`cancelled` is a run that ended without a conclusion. The App needs
`Checks: write`. A shared
idempotent finalizer may then emit `APPROVE` once no unresolved ReviewSensei
root is classified blocking.
Non-blocking ReviewSensei follow-ups and human threads may remain open. An
unclassified ReviewSensei root, partial/incomplete/summary-only result,
incomplete/error thread response, or stale/closed/App-authored/unverified-fork
target withholds approval or fails closed before writing, with a bounded diagnostic.
Missing check permission leaves the merge gate unpublished and reports
`check_capability_unavailable`, while otherwise eligible reviews can still be approved.
Publication reserves space for a concise gate warning within the complete-body
limit. The review includes a full or concise warning in the summary when it fits;
when the summary budget is full, the concise warning remains visible as review
framing within the same complete-body limit.
All `@reviewsensei` replies remain ordinary comments.

The approval marker deduplicates the `APPROVED` state per exact head. The
finalizer runs immediately after review publication and after an AI reply
successfully resolves a blocking root. A maintainer resolving a blocking root
manually still needs to rerun **ReviewSensei review** (supplying the current
exact PR head and base) or push a new head because GitHub Actions does not start
a run for thread resolution alone. Classification metadata
(blocking, severity, fix effort, and lens) controls the approval boundary:
explicit `false` does not prevent approval, while an omitted flag is
blocking only for case-insensitive `critical` or `high` severity; missing,
lower-severity, and legacy free-form values are non-blocking. See
[ADR 0032](adr/archive/0032-blocking-finding-classification-for-approvals.md)
for the full criteria and rollback procedure.

For local Ollama, install and pull `qwen3.5:4b` on the labelled self-hosted
runner. Automatic reviews, manual reviews, learning proposals, artifact upload,
and authorized `@reviewsensei` replies are available in both provider modes. A cloud
reply sends its bounded thread and review context to Ollama Cloud; local mode
keeps that context on the configured local service.
`review.json` is uploaded only when `github.artifacts: diagnostics` is set in
`.reviewsensei.yml`; there is no separate version artifact. The generated
**Remove ReviewSensei setup** workflow opens a cleanup PR and leaves learnings
and repository secrets for explicit operator review.

If the GitHub App was already installed before a setup version change, do not
remove the generated files manually. Deploy the updated Worker, then accept a
pending App permission update or remove and re-add the repository to generate a
fresh setup delivery. The bootstrap identifies older generated files, including
a byte-exact managed v3 workflow (including its older SHA pin), and opens a
migration PR that updates only those files to setup-v5. It also migrates a
managed v4/v5 caller that follows an older tag. It skips custom or future
versions for manual review, preserves learnings and repository secrets, and
never creates, reads, or rewrites a repository variable.

## Session state: upgrade, rollback, and in-flight runs

Review state persists in the session ledger record carried by the
broker-attested comment (or the local session file) and the repository
learnings under `.github/review-sensei/learnings`. `DeliveryLedger` and
`BrokerLedger` are removed. The Worker stores nothing. No upgrade or rollback
deletes learnings or review evidence. The Worker procedure in
[`deploy/cloudflare/README.md`](../deploy/cloudflare/README.md) redeploys a
known commit. Multi-repository setup uses a signed cursor and stops if a
continuation request is lost; redeliver the webhook to run setup again.

### Upgrading a running installation

The current engine reads every record vintage of the durable ledger, including
records that predate the convergence envelope, and the next checkpoint rewrites
a loaded record in the current shape. A local operator-ledger file still in the
bounded v0.1 legacy shape migrates on load; a GitHub-carried marker whose shape
is not recognized fails closed rather than being reinterpreted. Missing history
is never read as success; the transition rules are:

- **A record without `convergence_history`** loads, and its next checkpoint
  adds the integrity-covered envelope in place
  (`test_legacy_record_gains_a_covered_history_in_place`).
- **An F2 three-finding envelope** stays read-compatible; a later checkpoint
  rewrites the two-finding/three-marker projection, and an integrity-valid
  record is never truncated at load (`test_f2_three_finding_history_remains_read_compatible`).
- **Completed counters at any value**, including past the retired 8/32
  thresholds, are diagnostic history: no count gate refuses a round, a session
  that was paused for exhaustion is admitted on the next eligible trigger, and
  a manual pause keeps blocking until continued
  (`test_old_exhausted_session_admits_a_changed_head_resume`,
  `test_manual_pause_and_dispositions_survive_the_upgrade`). The session keeps
  its identity: a later head starts the same logical review, not a fresh one.
- **Retained continuation grants** are kept verbatim as inert evidence, bounded
  and digest-protected; no command grants new allowances
  (`test_retained_continuation_grants_round_trip_verbatim`).
- **Findings, dispositions, and the baseline** are retained: the persisted
  baseline feeds the next round's classification, dispositions remain
  authoritative for approval eligibility, and the transaction record keeps its
  phase and result digest while never storing the result body
  (`test_checkpoint_persists_completed_baseline_for_a_fresh_ledger`).
- **An expired, witness-only, or integrity-failed record** fails closed and
  names `@reviewsensei review reenroll`; established but lost state requires that
  repair and is never reinitialized into an empty clean review
  (`test_expired_established_history_never_reopens_an_initial_allowance`).

### Rolling back

A rollback rolls the engine version back; it never edits or deletes persisted
state, and it never authorizes publishing from a record that failed the current
integrity or shape checks. Compatibility holds in one direction only, and the
engine keeps it:

- A reader released before a writer change still reads what the current engine
  writes: an F2 reader accepts the F3 projection, and a reader released before
  the narrowed path projection treats a narrowed record as an incomplete
  baseline and plans a fallback-full pass
  (`test_narrowed_path_projection_requires_a_fallback_full_pass`).
- A narrowed record never authorizes publishing from the narrowed scope under
  any reader. When the envelope bound forces the writer to drop persisted path
  evidence, it clears both completeness flags, so the stored baseline reports
  itself incomplete instead of reading as a complete reviewed scope
  (`test_narrowed_projection_never_reads_a_dropped_path_as_unreviewed`).
- `publication_suppressed` is terminal for that transaction: a retry returns
  the handoff with its transaction identity and performs no new inference, and
  only a later head or an authenticated reenrollment creates the new
  transaction (`test_publication_suppression_is_terminal_and_idempotent`).
- Rolling the code back does not reset counters, grants, or identity, and it
  does not reintroduce the retired count policy; that requires a forward
  version change ([ADR 0056](adr/archive/0056-remove-pr-wide-review-count-caps.md)).

### In-flight runs

A run executes the release identity it started with: the reusable workflow
installs the version its own workflow commit declares and proves that identity
against the compatibility manifest, so moving a channel tag does not
retroactively change an in-flight or rerun job. A job whose broker or identity
check cannot be satisfied fails closed - retrying the same stale event does not
pass, and a fresh triggering event is the supported recovery. When a
write-channel tag moves during a run, the default is fail-closed retry; bounded
grace exists only as an explicit in-memory authorized record for that run.
Because the ledger lives in the broker-attested comment, a job that dies
mid-transaction leaves the transaction record behind: the next run resumes from
the record instead of starting clean, a completed analysis continues from
`publication_pending`, publication failures stay retryable, and a suppressed
transaction hands off terminally as above. A Worker deploy during in-flight
runs is safe by the same rule: the broker accepts both channel targets across a
migration, and an existing run's accepted identity state is preserved.

Package publication, public channel movement, App permission acceptance,
Worker deployment, production settings changes, and paid live inference remain
explicit operator operations. No upgrade, rollback, or cleanup step in this
guide performs any of them.

## Reconciling a prior gate state

Releases before this change published blocking findings as a `REQUEST_CHANGES`
review (ADR 0035, superseded by
[ADR 0057](adr/0057-one-check-run-as-the-single-merge-authority.md)). GitHub
keeps that change request as the pull request's review decision until the
reviewer approves or the review is dismissed, and a later `COMMENT` review does
not clear it. The request is not bound to the head it reviewed either: it
outlives the execution that created it, can sit behind a newer head, and
competes with the App's own approval. Current releases
publish every review as `COMMENT` and enforce through the one head-bound
`ReviewSensei` check, so an installation upgraded from an earlier release can
carry two kinds of obsolete host state:

- App-authored change requests left by the previous release on pull requests
  that are still open; and
- a required-check rule for a check name the installation no longer publishes.

Both are reconciled by an authorized operator with the operator's own
credentials. ReviewSensei does not reconcile, dismiss, or re-require anything
for you.

### The App requests no dismissal or administration permission

The broker issues exactly the capabilities in the
[capability table](github-app-auth.md#issue-64-worker-capability-broker), and
none of them is a review-dismissal or branch-protection capability; the product
never calls GitHub's review-dismissal endpoint. Nothing in this section requires
granting the App dismissal, `Administration`, or branch-protection permission,
and the App's installation token is never used for the dismissal below: an
operator with repository write access performs it with the operator's own
credentials. Maintaining branch protection is a separate repository
administrator action that the App also does not request.

### Clearing obsolete App-authored change requests

Dismissal here is bounded to the App's own stale review. Never dismiss a human
review, and never dismiss every change request on a pull request: the App login
is the producer `doctor` reports (`reviewsensei[bot]` in this setup), and only a
review authored by that login is part of this reconciliation.

List the open pull requests whose review decision is still changes-requested:

```bash
gh pr list --state open --limit 200 --json number,reviewDecision --jq '.[] | select(.reviewDecision == "CHANGES_REQUESTED") | .number'
```

For each pull request, list its change-request reviews with their authors, and
keep only the rows whose author is the App login:

```bash
gh api "repos/OWNER/REPO/pulls/NUMBER/reviews" --paginate --jq '.[] | select(.state == "CHANGES_REQUESTED") | "\(.id) \(.user.login)"'
```

Dismiss exactly that review, by its id:

```bash
gh api --method POST "repos/OWNER/REPO/pulls/NUMBER/reviews/REVIEW_ID/dismissals" -f message="Obsolete change request: the head-bound ReviewSensei check is the merge authority (ADR 0057)."
```

A dismissal clears the obsolete review decision only. The review, its inline
threads, its findings, and its dispositions stay, no human review is touched,
and a later `auto-approve` review submits Changes requested again only when
required fixes remain. `blocking` posts comments and fails the check while
required fixes remain. `advisory` posts comments and does not fail the check.
Human approval requirements are
unaffected; branch protection still applies exactly as configured.

### Reconciling required-check state

YAML cannot make a check required and ReviewSensei never changes the
requirement: an administrator marks the check in branch protection or a
ruleset, and `doctor` reports the identity to require. Read back what is
currently required before changing anything:

```bash
gh api "repos/OWNER/REPO/branches/BRANCH/protection" --jq '.required_status_checks.contexts[]'
```

```bash
gh api "repos/OWNER/REPO/rules/branches/BRANCH" --jq '.[] | select(.type == "required_status_checks") | .parameters.required_status_checks[].context'
```

A `404` from either read means that surface carries no rule for the branch.

Reconcile the rule when the installation no longer publishes a required check,
because a required check that is never reported leaves every pull request
waiting on it:

- With `github.writes: false` nothing is published, so a required
  `ReviewSensei` never appears; restore writes, or remove the requirement.
- A rollback to a release that does not publish the check has the same effect;
  keep the release that publishes it, or remove the requirement before rolling
  back.
- `github.reviews: advisory` still publishes the check, and the `neutral`
  conclusion it writes satisfies a required check; advisory mode is the
  explicit choice to keep the requirement while removing enforcement.

Remove or re-add the requirement in the branch protection rule or ruleset that
`doctor`'s identity points at. An installation that never marked
`ReviewSensei` required has nothing to reconcile here: the check is
informative, and no merge waits on it.

## Setup-v5 and tag-based reusable workflow

The current generated setup is version 5. The caller is a thin bootstrap: it
resolves the pull-request trigger from the trusted default branch, passes only
bounded event inputs to the public `malsabbagh/review-sensei` reusable workflow
at the operator-managed `v5` git tag, and reads no repository variables. It
requests `contents: read`, `pull-requests: read`, `issues: read`, and
`id-token: write`; whether anything is published is `github.writes` in
`.reviewsensei.yml`, and each write is authorized by the broker for that
operation rather than by a permission the caller grants.
The reusable workflow resolves the trusted configuration plan once and derives
the backend, endpoint, model, and credential name from it. Cloud review and
reply operations run on `ubuntu-latest`; local review and reply operations run
on `[self-hosted, linux, x64, ollama]`. Both modes support automatic review,
manual review, validated review publication, learning draft PRs, optional
artifacts, and authorized `@reviewsensei` conversations. An authorized
mention receives 👀 while the response is being generated, and the reaction is
removed after the reply or another terminal outcome. The provider may include
`resolve: true` in its validated reply when the current exact-head context
shows that a ReviewSensei-authored inline finding is fully addressed; the
publisher then resolves only that thread through a bounded GraphQL mutation.
Issue comments and human-authored roots remain open. Add another standalone
`@reviewsensei` mention in the same thread to continue the bounded conversation. A
successful AI resolution automatically causes one fresh same-head review pass;
approval still requires the ordinary no-blocker and all-threads-resolved gates.

The generated caller declares the three optional provider secrets by name only:
`OLLAMA_API_KEY: ${{ secrets.OLLAMA_API_KEY }}`,
`OPENROUTER_API_KEY: ${{ secrets.OPENROUTER_API_KEY }}`, and
`OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}`. These are literal name-only
mappings: they do not read secret values during setup, and the App never
creates, retrieves, logs, persists, or interpolates a secret value into
generated output. Add the customer-owned secret for the backend you select
(`OLLAMA_API_KEY` for `cloud-ollama`, `OPENROUTER_API_KEY` for `openrouter`,
`OPENAI_API_KEY` for first-party Chat) and leave the others unset. A backend
whose credential is required fails closed before any provider call when its
secret is not available to the workflow.

The v6 planning step resolves the selected credential name without reading
the provider key. Remote Decision uses that same name and provider origin.
The [offline inspection for independent Decision routing](validation/hosted-decision-roles.md)
requires no secrets and grants no access. Adding another repository secret
cannot enable mixed-origin execution.

Setup reconciliation is PR-only and changes only the three generated paths.
`installation.created` (including reinstall),
`installation.new_permissions_accepted`, and
`installation_repositories.added` inspect absent, legacy, and v2 clients.
They reuse an existing open setup PR and produce at most one deterministic
`review-sensei/setup-v5-<base12>-<tag>` PR for the exact base and update
channel. Open setup PRs from an earlier setup version are not recognized,
because lookup matches the current v5 branch name; a delivery after a version
change therefore opens the v5 migration PR alongside an unresolved
`review-sensei/setup-v4-...` PR, and operators should close the superseded
one. Current tag-following setup-v5 is a no-op. A byte-exact
managed v3/v4 workflow or a managed v5 workflow following another valid tag is
stale and is migrated; custom,
malformed, and future versions are skipped without writes. A deployment alone
does not replay old events.

Released pre-marker and setup-v2 clients are recognized from exact historical
generated bytes. Present setup-v3 files must exactly match generated files; a
review workflow that exactly matches its own older valid public workflow SHA is
recognized as managed stale content, while retained markers do not make edited
content migratable. The current setup-v5 workflow contains exactly one valid
tagged reusable-workflow reference; the byte-exact previously released two-job
v4 caller remains recognizable only for managed migration. Setup branches are
create-only and bind the base
and update channel in their names. Existing branches are reused only after App-author, exact-parent,
canonical-content, and generated-path checks. A pre-existing or concurrent
collision reports `skipped_branch_conflict`; the App never force-moves a ref.
The broker resolves the configured tag at capability exchange time and requires
the runtime workflow SHA to match that resolution; a caller using another ref
is rejected.

The release order is: merge the implementation; publish the audited public
snapshot; set Worker `PUBLIC_WORKFLOW_TAG` only; deploy the Worker; move the
public `v5` tag to that same snapshot; update and accept
App permissions or reinstall/re-add the App;
verify setup PR reconciliation; merge desired setup PRs; enable repository
opt-ins; and only then run hosted acceptance. Rollback is a code-only
revert/redeploy that preserves delivery and broker ledger migrations; close or
revert unmerged setup PRs rather than writing the default branch directly.


## Replying to human-review findings (0.6.14)

When ReviewSensei withholds approval for human assessment, an authorized
repository owner, member or collaborator can reply with `@reviewsensei` and a concrete
explanation addressing those findings. A human assessment with a valid diff line
is published as an inline thread. Closing that thread in GitHub does not record
the assessment. Body findings can be addressed in a PR conversation comment.
ReviewSensei checks the
explanation against the current diff and records only supported resolutions or
dismissals. A bare dismissal, thanks, unrelated text or request to approve does
not settle a concern.

Approval follows only when every pending human concern is assessed, no blocking
finding or blocking App thread remains, coverage and qualification are complete
and the published policy permits auto-approval. Partial assessments keep the
remaining findings pending. Source edits, head/base changes or a newer review
require fresh evidence. The `github.writes` and `github.mentions` switches still
apply; ordinary unmentioned replies do not invoke this flow.

An older pending review needs a fresh 0.6.14 review to record the bounded finding
inventory. Missing or oversized inventories keep approval withheld. A later
source review may reopen a concern; permanent explicit dispositions continue to
use the documented maintainer-command contract. See
[ADR 0061](adr/archive/0061-human-reply-reassessment.md) for evidence bounds and races.

## Canonical mention handle and caller upgrades

Use `@reviewsensei` (including `@ReviewSensei`) for conversations, re-scans, and
maintainer commands. The supported legacy alias `@sensei` is retained. New-handle
matching is ASCII case-insensitive; legacy conversations stay case-insensitive,
while legacy command and re-scan gates keep requiring lowercase `@sensei`.
See [the caller rollout guide](mention-handle-rollout.md): a reusable-workflow
channel update cannot change an installed caller's event filter or inline resolver.


### Discuss, verify, or request fresh analysis

Choose the action that matches the work:

| Goal | What to post | Effect |
| --- | --- | --- |
| Discuss a finding or explain a fix | Reply in the finding thread with `@reviewsensei` and your question or exact fix commit; name the RS-id in a PR comment for a body-only finding | May generate an AI reply and verify the claim against the current head; does not request fresh review analysis or grant approval |
| Inspect the saved review | A new standalone PR comment: `@reviewsensei review status` | Reports the saved review state without starting analysis. |
| Recheck approval | A new standalone PR comment: `@reviewsensei verify` | Rechecks an authenticated, complete current review without new inference. If the saved review is partial or no complete current result exists, v6 can start a fresh review within the existing budgets. A failed authentication still withholds approval. For retained media confirmations, use the original media command's supported replay to evaluate mixed coverage. |
| Request a full review or fresh analysis (default) | A new standalone PR comment: `@reviewsensei review` (or alias `@reviewsensei rescan`) | Requests a new AI review within existing budgets and authority checks; does not replace required human decisions |
| Record a maintainer assessment | Use the exact media-approval or finding-override command printed on the review | Records the authorized person's assessment for the current commit; an engineering explanation alone is not that assessment |

An explicit analysis command may optionally name the current head:
`@reviewsensei review commit <sha>` (or `@reviewsensei rescan commit <sha>`),
using its full SHA or a prefix of 7-40 hexadecimal characters. The legacy
lowercase `@sensei` alias and standalone `rescan` / `re-scan` / `re scan`
spellings remain supported. The command mention must start
at index 0, with no leading whitespace. Trailing ASCII spaces, tabs, CR and LF
are accepted. Prefixes such as “please,” trailing prose, quotes, code fences and
malformed commit selectors do not request fresh analysis. Tokens within the
command must be separated by ASCII spaces or tabs, without CR or LF.

Commands must be newly created, unedited comments of at most 4,096 UTF-8 bytes,
including surrounding whitespace. Editing a comment does not trigger another
run. Oversized explicit analysis commands fail in trigger resolution with a size
error, before hosted analysis; they are not reported as permission loss. Keep
long reports in ordinary comments without a bot mention and send a short link
separately. Mentioning an earlier rescan in prose remains discussion.

Rollout requires the updated caller as well as the relevant package release.
The setup service recognizes the exact previously released keyword-matching v5
caller and proposes its replacement; operator edits remain operator-owned.
Updating the reusable-workflow tag alone cannot replace another repository's
installed caller. No package publication, tag promotion or Worker deployment is
performed by this parser change itself.
