# ReviewSensei

**Deterministic guardrails for AI code review. Your models. Your runners. Your merge gates.**

ReviewSensei is an open-source, provider-neutral PR review engine that runs
locally or inside your own GitHub Actions runners. Instead of piping a raw
`git diff` into a single opaque prompt, ReviewSensei decomposes review into
focused specialist stages — **Correctness, Architecture, Security, and
Performance** — and validates every output against versioned JSON schemas,
diff-line bounds, and explicit per-file coverage contracts before anything
touches your pull request.

## Why Platform & Security Teams Choose ReviewSensei

- **Execution and inference stay under your control:** Run completely offline
  with local [Ollama](https://ollama.com) (`qwen3.5:4b`), or explicitly select
  Ollama Cloud, OpenRouter (Zero Data Retention, upstream pinned, silent
  fallbacks disabled), Google Gemini (core CLI), or OpenAI-compatible
  endpoints. The core engine never persists raw prompts or raw provider
  responses.
- **No silent partial approvals:** Large diffs and token-budget limits produce
  explicit per-file coverage states (`reviewed`, `partially-reviewed`,
  `excluded-by-policy`, `unsupported`, `budget-exhausted`). Incomplete coverage
  automatically withholds PR approval rather than emitting a fabricated
  confidence score.
- **Stateful finding lifecycles:** Stable finding fingerprints track defects
  across commits (`new`, `still-present`, `fixed`, `outdated`, `uncertain`).
  Clicking "Resolve conversation" on GitHub or getting an omission from a later
  LLM call never silently marks an unpatched bug as fixed.
- **Git-native team memory:** Approved review learnings live as versioned files
  in your repository via maintainer-reviewed draft PRs — never locked inside a
  third-party SaaS database.
- **Zero-write previews:** Inspect execution plans, active stages, and budgets
  offline via `review-sensei plan` before enabling a single provider call or
  GitHub write.

## 60-Second Local Quickstart (Zero Writes, Zero API Keys)

Prerequisite: Local [Ollama](https://ollama.com) running with
`ollama pull qwen3.5:4b`, plus Node.js 22+ (or Python 3.11–3.14) and `git`.

<!-- release-installation:package-npm-1:start -->
```bash
npx --yes @reviewsensei/cli@0.9.12 --version
npx --yes @reviewsensei/cli@0.9.12 --help
npx --yes @reviewsensei/cli@0.9.12 prepare-diff \
  --repository . \
  --base-ref main \
  --head-ref HEAD \
  --output pr.patch
npx --yes @reviewsensei/cli@0.9.12 plan --diff pr.patch --json
npx --yes @reviewsensei/cli@0.9.12 --diff pr.patch --format json --output review.json
```
<!-- release-installation:package-npm-1:end -->

Exit codes follow strict automation semantics: `0` (clean / no required fixes
or decisions), `1` (required fixes remain), `2` (incomplete coverage, invalid
input, or human decision required).

The `@reviewsensei/cli` launcher selects one of the five native packages
(macOS arm64/x64, glibc Linux arm64/x64, or Windows x64), forwards arguments
unchanged, and contains no JavaScript review engine or install/download hook.
The package version matches the Python project and release tag. See
[`docs/installation.md`](docs/installation.md),
[`docs/releasing.md`](docs/releasing.md), and
[ADR 0031](docs/adr/0031-npm-launcher-and-standalone-platform-packages.md).

### Review a local branch

For coding agents: see [Agent skills](docs/skills.md) for the standalone
[local CLI skill](.agents/skills/local-reviewsensei/SKILL.md),
[GitHub skill](.agents/skills/github-reviewsensei/SKILL.md), and
[V6 migration skill](.agents/skills/migrate-reviewsensei-v6/SKILL.md), including
single-folder installation from a reviewed commit.

Use Python 3.11 through 3.14 and Git. To install the published CLI, use the
[versioned pip or npm commands](https://reviewsensei.dev/getting-started/#panel-cli).
To install the core CLI from source, run these commands at the root of a
ReviewSensei checkout:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
review-sensei --version
```

In a repository with a committed branch against `main` (and local Ollama
running `qwen3.5:4b`):

```bash
review-sensei prepare-diff --repository . --base-ref main --head-ref HEAD --output pr.patch
review-sensei plan --diff pr.patch --provider local-ollama --model qwen3.5:4b --json
review-sensei --diff pr.patch --provider local-ollama --model qwen3.5:4b --format json --output review.json
```

Verify local workstation readiness offline with `review-sensei doctor --json`
(exits `0` when package, packaged assets, and configured provider checks pass;
pass `--session` or `--ci` to inspect session-backed PR automation admission).
See [`docs/public-contracts.md#cli-contract`](docs/public-contracts.md#cli-contract)
and [`docs/diagnostics.md`](docs/diagnostics.md).

## GitHub Quickstart (Read-Only First)

Install the [ReviewSensei GitHub App](https://github.com/apps/reviewsensei) on
your repository and follow the default **read-only-first `@v6-stable` path** in
[`docs/installation.md#first-review-on-github`](docs/installation.md#first-review-on-github):
reviews appear only in the GitHub Actions job summary until you opt into PR
writes in `.reviewsensei.yml`.

- **Migrations, legacy `@v5`, receipt-gated rollouts & failure triage:**
  [`docs/operations-and-migration.md`](docs/operations-and-migration.md)
- **Verification layers & trust boundaries:**
  [`docs/security-and-guarantees.md`](docs/security-and-guarantees.md)
- **Workflow channels (`@v6-stable` production, `@v6` dev/source, legacy `@v5`):**
  [`docs/review-channel-references.md`](docs/review-channel-references.md)
- **Pipelines, limits & merge-conflict behavior:**
  [`docs/review-pipelines.md`](docs/review-pipelines.md),
  [`docs/review-merge-conflicts.md`](docs/review-merge-conflicts.md)

## Quick configuration

A repository can select its backend and read-only default in a root
`.reviewsensei.yml` file:

```yaml
schema: 1

inference:
  backend: local-ollama

github:
  automatic_reviews: true
  writes: false
```

Hosted `v6` runs use GitHub-governed, PR-resident recovery
([ADR 0144](docs/adr/0144-github-governed-recovery.md)) and per-invocation
`advanced.resources` limits (`max_provider_calls`, `review_deadline_seconds`,
`timeout_seconds`) rather than a fixed caller HTTP allowance. Legacy `@v5`
callers still honor `api_request_limit` (default `512`; see
[the accounting decision](docs/adr/archive/0111-caller-api-work-allowance.md)).

Select a backend on the command line when one run needs a different one:

```bash
review-sensei --diff pr.patch --provider local-ollama --model qwen3.5:4b
review-sensei --diff pr.patch --provider local-ollama --model qwen3.5:8b
```

Hosted backends are explicit, and each one requires its own credential:

```bash
OLLAMA_API_KEY="your-key" review-sensei --diff pr.patch --provider cloud-ollama --model deepseek-v4.1-flash:cloud
OPENROUTER_API_KEY="your-key" review-sensei --diff pr.patch --provider openrouter --model deepseek/deepseek-v4.1-flash
OPENAI_API_KEY="your-key" review-sensei --diff pr.patch --provider openai-compatible --model gpt-4o-mini
```

A backend that needs no credential never receives one implicitly: a key
exported for another backend does not travel to `local-ollama`.

Live review requires an explicitly configured provider and model. Local
ReviewSensei supports shared repo routing in `.sensei.yml`, with higher priority
than native inference fields when both files exist. Explicit CLI options and
stage, tool, or global environment variables take precedence over both files.
See the [routing matrix](docs/explicit-llm-routing.md) for local stage support
and the separate GitHub Actions contract.

Repository context, learnings, and an explicit change identity are optional.

```bash
review-sensei prepare-diff \
  --repository . \
  --base-ref main \
  --head-ref feature \
  --output pr.patch
review-sensei doctor
review-sensei plan --diff pr.patch --repository owner/repository --pull-request 42
review-sensei \
  --diff pr.patch \
  --repository owner/repository \
  --pull-request 42 \
  --title "Reviewable change" \
  --learning-root /path/to/target-branch-checkout \
  --context-root /path/to/target-branch-checkout \
  --format json \
  --output review.json
```

The default output is readable terminal text. `--format markdown` and
`--format json` are explicit, and only the selected format is written to
stdout or `--output` while warnings, diagnostics, and the final status and
reason lines stay on stderr. The JSON format
is the validated `review-result` document containing `summary`, `comments`,
`provider`, `model`, and `learning_proposals`; learning proposals are not
stored or used automatically.

The [0.9.5 wheel](docs/validation/review-0.9.5.md) supports an experimental
[opt-in review evidence
record](docs/protocol/review/v1/typed-cli.md) for a trusted local runner.
It distinguishes an explicit empty typed finding list from a missing list.
Ordinary reviews and GitHub approval do not use this route.

Python hosts can opt one review job into
[final outbound privacy verification](docs/data-handling.md#optional-final-outbound-verification)
before invoking the local CLI entry point. Ordinary shell invocations use
the built-in local sanitizer.

The local `review-sensei` CLI uses these exit codes for scripts.

| Code | Meaning |
| --- | --- |
| `0` | The review completed and no required fixes remain |
| `1` | The review completed with required fixes remaining |
| `2` | The review could not complete, the input was invalid, or a human decision is required |

A non-zero exit prints a `review-sensei: reason=<token>` line naming the cause,
and the exit codes are unchanged by the selected output format. Hosts and
launchers that select a lane from the historical 0/1 contract pass
`--exit-semantics operational`.

The v6 GitHub Actions review job exits `0` once ReviewSensei verifies
exact-head publication for any reportable review outcome. Its recorded
`published_review_verdict` is `0` for clean, `1` for `auto-approve` required
fixes with a submitted native `REQUEST_CHANGES` review and failing
`ReviewSensei` check, and `2` for verified reportable comment-bearing outcomes
(all three verified verdicts exit `0`). Verdict `2` covers both outcomes paired
with a non-success gate check (`action_required` or `failure`, or `neutral` in
`advisory` mode) — such as human decisions including open inline human-decision
threads (`approval_human_thread_open`), `blocking`/`advisory` required fixes,
and published partial coverage — and outcomes that can legitimately accompany a
`success` check: policy-withheld approvals (`app_authored`,
`qualification_unverified`, `auto_approval_disabled`) or partial coverage with
accepted uncertainty / mixed coverage. Open human-decision threads paired with a
`success` check do not qualify and fail closed. Operational, publication, or
verification errors (such as provider or credential errors, denied writes, a
changed head, or an unconfirmed write/readback) leave `published_review_verdict`
unset and fail the Actions job so fixing the cause and restarting the job can
succeed. A replay verifies the recorded review and check on GitHub. If a
previous workflow already posted a comment-only review for required fixes, an
authorized `@reviewsensei rescan` starts a fresh review operation.

A local review is a bounded one-shot and needs no GitHub identity, OIDC token,
broker, or hosted state. `--local-session` is the one explicit
persistent-local-session operation: it keeps the durable session ledger in the
platform's per-user state directory (`~/Library/Application Support/review-sensei`
on macOS, `%LOCALAPPDATA%\review-sensei` on Windows, and
`$XDG_STATE_HOME/review-sensei` or `~/.local/state/review-sensei` elsewhere) so
repeated runs of the same change reuse one session, and `--session-ledger`
still overrides that location.

The published schema files live under `src/review_sensei/schemas/` and are
included in the installed package. Public compatibility rules, CLI flags, error
categories, and provider protocol expectations are documented in
[`docs/public-contracts.md`](docs/public-contracts.md).

The package also includes the repository contract schemas
[`review-category.schema.json`](src/review_sensei/schemas/review-category.schema.json),
[`review-stage.schema.json`](src/review_sensei/schemas/review-stage.schema.json),
and [`learning-entry.schema.json`](src/review_sensei/schemas/learning-entry.schema.json)
used by the repository contract validator. Runtime loaders remain the semantic
authority after structural validation.

## Standalone architecture audit

Use [review-sensei architecture-audit](docs/architecture-audit.md) to inspect a pinned Git tree, plan module coverage and compare approved boundaries without opening a pull request. The default is local and advisory.

## Offline evaluation

The repository includes a synthetic, CC0-1.0 corpus that runs without network
access or provider credentials:

```bash
python scripts/validate_evaluation_corpus.py
review-sensei evaluate --mode fixture --corpus evaluation/v1/corpus.json \
  --output evaluation-report.json
```

Fixture evaluation is a deterministic regression signal, not a broad model
benchmark. See [`docs/evaluation.md`](docs/evaluation.md) for live-provider
acknowledgements, privacy limits, metrics, and approval policy.

The corpus also documents an exact standalone fixture-provider check. Use the
pinned `fixture-v1` model when comparing the output to the off-by-one oracle;
the normal CLI default is `qwen3.5:4b` in local mode.

## Bounded review contract

All diff text, paths, source comments, repository context, model output, and
configured metadata are untrusted. The provider-neutral core validates them
before a provider call and validates the complete result before a publisher can
consume it. The public defaults are a hard ceiling; an embedding application
may only tighten them:

```python
from review_sensei import ReviewLimits, ReviewRequest

limits = ReviewLimits(max_diff_bytes=256_000, max_comments=40)
request = ReviewRequest(diff=diff_text, limits=limits)
```

The default profile is: diff 1,048,576 bytes, 50,000 lines, 500 files, and
5,000 hunks; repository metadata 512 bytes; title 4,096 bytes; instructions
65,536 bytes; 64 metadata pairs with 128-byte keys and 4,096-byte values;
model identifiers 256 bytes; 100 learning entries; 64 active categories; 64
lens contexts; rendered prompts 4,194,304 bytes; provider response envelopes
1,048,576 bytes; summary 32,768 bytes; 250 comments with 16,384-byte bodies;
100 learning proposals with 16,384 bytes per serialized proposal and 262,144
bytes for the compact UTF-8 serialization of the complete proposal array
(including brackets and separators); 2,097,152 bytes per publisher-facing
result; and line numbers up to 2,147,483,647. These are byte limits unless a
unit is stated otherwise.

Every changed file in a review result receives an explicit coverage outcome
(`reviewed`, `partially-reviewed`, `excluded-by-policy`, `unsupported`, or
`budget-exhausted`). Incomplete enumeration is never reported as fully
reviewed. Finding locations may bind to a right-side added line (the legacy
default), a left-side deleted line, or a file-level concern. Per-request
limits stay in place; opt-in `--orchestrate-large-changes` adds a separate
total-work budget so larger diffs can be chunked without silent truncation or
unbounded provider calls.

Full review and tagged human reassessment can opt into the same evidence planner
and bounded executor with `advanced.review_work.mode: unified`. This is an
experimental work mechanism; existing routing remains the default. It batches
complete required file patches for replies, and whole files or exhaustive parsed
hunks for discovery. Missing or oversized evidence and failed batches stay
pending and withhold approval. See [shared review work](docs/shared-review-work.md)
for budgets, provider qualification and reader-safe rollout.

In unified mode, `advanced.resources.max_provider_calls` sets the whole-review
call budget and derives the default Decision allowance. [Decision budget defaults](docs/review-decisions.md#shared-review-budget)

Npm `package-lock.json` and `npm-shrinkwrap.json` changes are reviewed as
material dependency input. Every original hunk remains in the request; a
bounded aid identifies visible dependency members with exact diff hashes and
left/right line references. This is patch evidence, not a validated full
dependency graph or an integrity/security audit of downloaded packages. The
lockfile version and owning package may be unknown in isolated hunks.

For a text `Cargo.lock` change, the reviewer sees the original diff hunks,
including any version, source and checksum lines in the patch. It does not
parse the full Rust dependency graph or download crates to verify checksums.
Other recognized lockfile formats report `unsupported` with reason
`lockfile-format`. Generated non-lockfile exclusions still report `generated`.

Validated partial results with explicit complete enumeration and evidence of
some reviewed work can be checkpointed and published. Their findings and
coverage limitations remain visible; approval is withheld, and enforcement
modes keep the check at `action_required`. Publication success means the
findings were delivered, not that review coverage became complete. Missing
coverage, incomplete enumeration, summary-only results, and total analysis
failure still cannot enter the partial identity-bound publication path. Legacy
complete artifacts without coverage retain checkpoint/publication compatibility;
their existing compatibility behavior is unchanged. The default
review exit is `2` for a partial result; workflow `operational` exit semantics
allow safe checkpointed findings to reach publication. Existing publisher
diff-size and location-validation limits still apply.

Repository paths are strict canonical NFC UTF-8, `/`-separated, relative paths:
no empty, dot, parent, absolute, drive/UNC, backslash, surrounding whitespace,
control/format/surrogate, or silently normalized forms are accepted. Glob
tokens are allowed only in pattern fields; real Git paths may contain literal
glob characters and are preserved without being interpreted. Git C-quoted
paths are decoded as strict bytes before the same path checks. Exact duplicate
comments identified by `(path, line, body)` use stable first-wins ordering;
comments that differ in body remain distinct. Across heads, findings also carry
a stable fingerprint from path, symbol, defect kind, and optional evidence id
so a moved or rephrased concern does not open a duplicate ReviewSensei thread,
and a later pass that omits a finding is not treated as a fix. Expected failures are sanitized
and never include a prompt, diff, provider body, credential, or supplied secret
marker. A repairable primary response can receive up to three fresh corrections
after the initial request. Each correction spends a call and uses the original
evidence. The runner discards rejected responses. Invalid output after the last
attempt leaves the work incomplete. [Retry limits and scope](docs/shared-review-work.md#primary-output-corrections)

Migration is code-free: canonicalize paths before constructing requests, replace
context-source `path: "."` with explicit root-level files/directories, and split
inputs that exceed a hard ceiling. Rollback is also code-only: revert the
limits/validation integration and restore the prior parser, constructors, and
provider read boundary; no stored data migration is required.

## Structured review stages

Pass `--stages-dir` to replace the packaged default stage with an ordered set of
JSON stage files. Reusable review categories—also called lenses—can live in a
separate directory with one JSON file per category:

```json
{
  "id": "correctness",
  "title": "Correctness",
  "focus": [
    "Incorrect behavior and invalid assumptions",
    "Boundary conditions and error handling"
  ],
  "applies_to": ["src/**", "tests/**"]
}
```

Stages reference the stable category ids:

```json
{
  "name": "Correctness and security",
  "outputs": ["comments"],
  "category_ids": ["correctness", "security"],
  "prompt_template": "Examine every focus item below. Use only its id as a comment category.\n<review-categories>\n{review_categories}\n</review-categories>\n<pull-request-diff>\n{diff}\n</pull-request-diff>"
}
```

Run it with:

```bash
review-sensei --diff pr.patch --stages-dir examples/stages \
  --categories-dir examples/categories \
  --context-root /path/to/target-branch-checkout
```

`--categories-dir` requires `--stages-dir`. Category files are loaded into a
validated catalog, and each stage's `category_ids` are resolved in the declared
order. An unknown or duplicate id fails before any provider call. For a small,
self-contained stage, the original inline `categories` array remains supported;
a stage cannot use inline categories and `category_ids` together.

Supported outputs are `summary`, `comments`, and `learning_proposals`.
Available placeholders are `{diff}`, `{repository}`, `{pull_request}`, `{title}`,
`{instructions}`, `{learnings}`, `{context_text}`, `{proposal_instruction}`,
`{review_categories}`, and `{review_context}`. A stage that declares categories
must include `{review_categories}`. If any of its categories declares context,
the stage must also include `{review_context}`. If the provider assigns a
category to a comment, it must use one of the active stage ids; classification
is optional for compatibility. If multiple stages reuse an id, the entire lens
definition must be identical.

Inline findings may also carry independent `blocking`, `severity`
(`critical`, `high`, `medium`, or `low`), and `fix_effort` (`trivial`, `small`,
`moderate`, `large`, or `unknown`) labels. `blocking` controls whether the
finding prevents approval; `false` identifies an optional follow-up.
If it is omitted, only case-insensitive canonical `critical` and `high`
severity values block approval. Missing, lower-severity, and legacy free-form
severity values are non-blocking.
Severity describes likely impact, while fix effort describes remediation scope
rather than a time estimate. The existing `category` id is the lens source and
is shown as a human-readable lens label; no composite priority score or second
`lens` field is emitted. When present, the same labels appear on inline GitHub
comments and deterministic blocking/severity/lens/quick-win counts appear in
the review summary. Labels are validated as printable, bounded provider text
and Markdown-escaped before publication so untrusted output cannot inject
structure or exceed the configured comment-body limit.
The formatted summary is checked against `max_summary_bytes`, and the complete
framed GitHub review body is bounded to 65,536 bytes before publication.

Stage files are trusted operator configuration because they control the model's
instructions. Category files have the same trust boundary. Load both from a
reviewed target-branch checkout or deployment bundle, never from an untrusted
pull-request head. Empty directories, duplicate ids or stage names, symlinked
files, oversized configurations, malformed categories, unknown fields or
references, and unknown placeholders fail before a provider is called. See
[`examples/categories`](examples/categories) and
[`examples/stages`](examples/stages) for a reusable catalog and three-stage
pipeline.

### Lens applicability and context

Each lens applies to the whole diff by default. Set `applies_to` to activate it
only when at least one changed repository path matches. `*` matches within one
path segment and `**` matches zero or more complete segments, so `src/**`
includes arbitrarily nested source files. Deleted paths and both sides of a
rename participate in lens selection. A lens can also select approved learning
categories and explicit document sources:

```json
{
  "id": "architecture",
  "title": "Architecture",
  "focus": [
    "Layer boundaries and dependency direction",
    "Consistency with architecture documents and decision records"
  ],
  "applies_to": ["**"],
  "context": {
    "learnings": {
      "categories": ["architecture"],
      "include_uncategorized": true
    },
    "documents": [
      {"path": "AGENTS.md"},
      {"path": "docs/architecture.md"},
      {"path": "docs/architecture", "include": ["**/*.md"]},
      {"path": "docs/adr", "include": ["**/*.md"], "exclude": ["drafts/**"]}
    ]
  }
}
```

`--context-root` identifies the trusted target-branch checkout. When omitted it
falls back to `--learning-root`; when neither is supplied, optional document
sources are skipped and required ones fail. ReviewSensei never scans the current
working directory implicitly. To intentionally select root-level Markdown files,
declare each root-level file or an explicit canonical directory (for example
`"path": "docs"`) with an `include` pattern. The root shorthand `"path": "."`
is intentionally rejected.

Document selection is deterministic and rejects traversal, symlinks, secret-like
filenames, unsupported formats, unreadable text, and oversized context. Each
document is sent with its repository-relative path and SHA-256 digest. The
packaged default pipeline includes an architecture lens whose optional sources
are `AGENTS.md`, `docs/architecture.md`, `docs/architecture/**/*.md`, and
`docs/adr/**/*.md`.

### Opt-in symbol-aware source context

By default, reviews do **not** load related source files. That keeps the
trusted context boundary at configured documents and approved learnings.
Operators may opt in to bounded Python symbol-aware context from the same
trusted base checkout:

```bash
review-sensei --diff pr.patch \
  --context-root /path/to/target-branch-checkout \
  --enable-symbol-context \
  --base-sha <trusted-base-commit-sha>
```

`--enable-symbol-context` can also be set with
`REVIEWSENSEI_ENABLE_SYMBOL_CONTEXT=true`. `--base-sha` is required when the
selector is enabled and identifies the immutable trusted-base snapshot. Optional
`--head-sha` is recorded only as untrusted coverage metadata; head trees, build
scripts, hooks, tests, and package installers are never checked out or
executed for this context.

The documented language set is Python. The selector uses static AST parsing
for enclosing functions/classes, local imports, Protocol/ABC interfaces,
same-directory callers, and conventional associated tests. JavaScript and
TypeScript files may be included as a whole-file fallback and are reported as
`unsupported-language`. Canonical path, traversal, symlink, file-type, and
secret-sensitive-file protections apply. Identical snapshot and policy inputs
produce identical excerpts and outcome ordering.

Each excerpt records path, base commit SHA, Git blob object id, line range,
selection reason, and SHA-256 digest. Ambiguous parses, excluded paths,
unsupported languages, and exhausted budgets appear in result
`source_context` coverage; they are not presented as complete understanding.
Bounded relationship expansion names the bound it reached, using
`directory-truncated` for a capped caller-directory listing and
`relations-truncated` for a capped import or caller candidate set.
When the opt-in policy is enabled, exhausting the configured file or byte
budget fails closed. Evaluation under
[#33](https://github.com/malsabbagh/review-sensei/issues/33) is required
before this selector can become the default.

## Repository-local learnings

Durable repository knowledge lives in the reviewed repository under
`.github/review-sensei/learnings/`, with one JSON object per file. These files are
normal repository content, so their history, review, merge, and rollback are
visible to maintainers.

```json
{
  "id": "provider-boundary",
  "title": "Keep provider calls behind adapters",
  "rule": "Review business logic must not import provider SDKs.",
  "scope": ["src/**"],
  "rationale": "Provider changes should not alter review behavior.",
  "category": "architecture",
  "source": "https://github.com/owner/repository/pull/123"
}
```

Only `active` entries are loaded. Scope patterns are matched against changed
repository paths; use `["*"]` for a repository-wide rule. The learning root
must be a checkout of the target branch or target commit, not the untrusted
head checkout. This prevents a pull request from changing its own review
context before it is merged.

Existing files may omit lifecycle metadata. Optional bounded fields include
`owner`, `provenance`, `reviewed_at`, `expires_at`, `supersedes`, and
`superseded_by`. Status may be `active`, `retired`, or `superseded`.
Superseded and retired entries stay on disk for provenance and Git rollback,
but they are not selected for later prompts. Diagnostics for stale,
conflicting, missing-superseder, or cyclic entries are advisory; ReviewSensei
never deletes or rewrites approved knowledge automatically.

```bash
review-sensei learnings diagnose --learning-root /path/to/target-branch --json
```

Opt-in finding feedback is a separate `learning-feedback` document with
outcomes `useful`, `incorrect`, `obsolete`, and `unverified`. Absence of
feedback is not approval, and feedback never becomes trusted review context.

Fixture evaluation can compare the same cases with and without selected
approved learnings. The report records precision/recall/false-positive deltas
as estimates, not causal proof:

```bash
review-sensei evaluate --mode fixture --corpus evaluation/v1/corpus.json \
  --compare-learnings --learning-root /path/to/target-branch
```

See [ADR 0036](docs/adr/archive/0036-learning-lifecycle-diagnostics-and-feedback.md).

## Local Ollama

The `local-ollama` backend needs no credential. Configure both the backend and
model in `.reviewsensei.yml` if you do not use a shared or environment route:

```yaml
schema: 1

inference:
  backend: local-ollama
  model: qwen3.5:4b
```

```bash
review-sensei --diff pr.patch
```

Select the backend and model explicitly when you need to
(`--provider local-ollama --model qwen3.5:8b`, or `REVIEWSENSEI_PROVIDER` and
`REVIEWSENSEI_MODEL`). A backend that requires no credential never receives one
implicitly, so an exported `OLLAMA_API_KEY` is not attached to loopback
requests unless `--api-key-env` names it.

## Providers

Local Ollama (`qwen3.5:4b`) is one selectable CLI primary reviewer. The core
registry adapters are `ollama`, `openai-compatible`, `openrouter`, `gemini`,
and the `fixture` test seam. Canonical backends — `local-ollama`,
`cloud-ollama`, `openai-compatible`, `openrouter`, `gemini`, and `fixture` — are
what `--provider`, `REVIEWSENSEI_PROVIDER`, and inference configuration name.
Decision providers (`local-ollama`, `cloud-ollama` `clef`, `openai-compatible`,
`openrouter`, and `gemini`) are opt-in
([`docs/review-decisions.md`](docs/review-decisions.md)); `clef` is enabled only
in this repository's `.reviewsensei.yml`. For `gemini`, both primary review and
native decision roles are available in the core CLI
([`docs/gemini.md`](docs/gemini.md)) and are `not-routed` in the current signed
`v6` GitHub workflow snapshot.
Operator defaults, workflow modes, named profiles, credentials, and hosted
OpenRouter allowlists are documented in [`docs/installation.md`](docs/installation.md).
The release-aware public matrix lives at
[reviewsensei.dev/providers/](https://reviewsensei.dev/providers/).

The core depends on this small interface:

```python
class ReviewProvider(Protocol):
    name: str
    model: str | None

    def complete(self, request: ProviderRequest) -> ProviderResponse: ...
```

Registering another provider means translating `ProviderRequest` into that
provider's API and returning `ProviderResponse`. The review service, diff
validation, output schema, and GitHub-independent behavior remain unchanged.
See [the architecture guide](docs/architecture.md).

The OpenAI-compatible adapter is restricted to `https://api.openai.com` by
default and rejects redirects so its bearer token cannot be silently forwarded
to another host. An explicitly trusted private or compatible service may be
selected from Python with `allow_custom_endpoint=True`; this is an operator
acknowledgement of data egress and still requires a non-empty API key. Custom
openers own their transport and redirect policy, while the built-in opener uses
the system CA store (or an explicitly configured, regular `SSL_CERT_FILE`) and
reuses one verified TLS context for the provider lifetime. Local Ollama and
Ollama Cloud remain separate provider profiles; selecting Cloud is the explicit
network egress path for Ollama deployments.

## GitHub integration

### GitHub App v6 integration (standard)

V6 uses two independently promoted channels (see
[workflow channel references](docs/review-channel-references.md)):

- **`@v6-stable`** (`malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@v6-stable`)
  moves with signed library releases. It installs only the verified packages
  published from its executing workflow commit and does not fall back to source
  or a newer registry version. Because promotion requires signed canary and
  smoke verification, `@v6-stable` can temporarily trail the latest published
  library release tag.
- **`@v6`** (`malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@v6`)
  is the opt-in dev/source-built channel that moves with each qualified `main`
  merge and runs source-built wheels. Use `@v6-stable` for normal production
  setups; use `@v6` only when you specifically need unreleased fixes from
  `main` (or are keeping an existing bare-`@v6` setup).

Check the live GitHub `v6` and `v6-stable` tags to see the exact commit each
channel currently serves.

Under `v6`, the pull request holds the durable review and recovery ledger
(findings, intents, receipts, and holds; Actions artifacts remain optional)
([ADR 0144](docs/adr/0144-github-governed-recovery.md)). Bulk reads run on the
workflow's read-only `GITHUB_TOKEN`, while GitHub mutations and narrow `O(1)`
checks stay behind the per-PR `V6PrCoordinator` writer fence
([ADR 0145](docs/adr/0145-v6-one-writer-per-pr-coordinator.md)), which stores
only per-PR lease-fencing state without fixed `v5` read/page ceilings.

Optional App-identity publication is documented in
[`docs/github-app-auth.md`](docs/github-app-auth.md): it is a narrow
authentication adapter for GitHub App JWTs and installation access tokens, not
a hosted review service, webhook receiver, or durable delivery store.

### Legacy `@v5` / `setup-v5` (being sunset)

Legacy `@v5` (`malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@v5`,
which installs the exact core package from PyPI and falls back to its own source
only on package-not-found) is being sunset; its workflows and runtime have been
removed from `main`. Unmigrated `setup-v5` callers and receipt-gated migrations
continue referencing the operator-managed `v5` git tag only until they move to
v6. New setups should use `@v6-stable`. See [`docs/installation.md`](docs/installation.md)
and [`docs/github-app-registration.md`](docs/github-app-registration.md) for v6
first-review, migration, and broker details.

Setup creates no repository variables and manages 3 generated files: the
caller, the uninstall workflow, and the root `.reviewsensei.yml` that lists the
initial review settings and belongs to the operator from the first install on.
The only two optional Actions overrides the product consumes are
`REVIEWSENSEI_PROVIDER` (`inference.backend`) and `REVIEWSENSEI_MODEL`
(`inference.model`); the reusable workflow maps them once from the trusted
policy commit. Every other policy decision is a field of `.reviewsensei.yml`:
`github.automatic_reviews` defaults to `true`, `github.writes` to `false`,
`github.reviews` to `auto-approve`, `github.mentions` to `true`,
`github.learning` to `disabled`, and `github.artifacts` to `none`. The App
requests no Variables permission and never creates or persists the customer-owned
`OLLAMA_API_KEY` secret (Cloudflare does not run the review engine or send
prompts to the model provider).

The optional `review.quality` field accepts `current`, `balanced`, or
`high-signal`. Omission keeps `current` behavior; `balanced` currently retains
those completion rules. With `high-signal`, completed duplicate filtering,
rejected excerpts checked against available source, and out-of-diff filtering
do not alone make a review incomplete or add candidate counts to its summary.
Missing or invalid evidence and unfinished review coverage still withhold
approval. A new optional observation does not become a human decision solely
because the prior baseline is incompatible; existing and ambiguous concerns
remain held. This setting is YAML-only, appears in `config show --explain`,
and is bound to the review policy used by analysis and publication. Each new
high-signal review runs full discovery within the existing work budgets, which
can cost more than an incremental pass. Exact partial continuations reuse their
authenticated completed work and preserve required current-review verdicts.

Reusable-workflow callers can optionally set `with.hosted_runner` to one
Ubuntu-compatible Linux runner label, such as `ubicloud-standard-2` or an
operator-owned label. Omitted and empty inputs use `ubuntu-latest`. Labels must
contain 1-128 letters, digits, dots, underscores, or hyphens and start with a
letter or digit; JSON arrays, runner groups, spaces, and expressions are not
supported. The read-only bootstrap stays on `ubuntu-latest` and validates the
input before scheduling preflight, command, and hosted-provider jobs on that
runner. The local Ollama job keeps `[self-hosted, linux, x64, ollama]`; this
infrastructure input does not select an inference backend or grant permissions.
ReviewSensei's own repository workflows retain their existing runner routing.

On legacy `@v5` (being sunset), callers that already use a workflow tag with
this input can opt into Ubicloud with their existing repository variable:

```yml
    with:
      hosted_runner: ${{ vars.ENABLE_UBICLOUD_HOSTED == 'true' && 'ubicloud-standard-2' || 'ubuntu-latest' }}
      # Keep the caller's existing invocation inputs and named secrets.
```

Do not add this argument to a caller of an older reusable workflow that does
not declare it: GitHub rejects unknown workflow inputs. Updating `main` alone
does not activate tag-pinned callers; new installations should migrate to `@v6-stable`
rather than targeting `@v5`. No setup variable or credential is created by this
feature.

When explicitly enabled, same-repository pull requests can run automatic review
with either provider mode: cloud on a GitHub-hosted runner or local Ollama on
the labelled self-hosted runner. ReviewSensei checks out only trusted base
content, constructs a bounded diff without executing head code, validates the
model result, and publishes one exact-head App-authored review containing its
summary and valid inline changed-line comments. Learning proposals are separate
draft PRs. Their historical candidate discovery retains the 1,000-PR bound but
starts with 20-item pages and retries the same item offset with 10, 5, then 1
item only when the transport reports an oversized response. The 512 KiB
transport ceiling remains unchanged. Fork pull requests fail closed before
provider or broker access.

When automatic review and GitHub writes are enabled, automatic approval is on by
default; `github.reviews: blocking` (publish and enforce, never automatically
approve) or `github.reviews: advisory` (no ReviewSensei merge gate and no
approval) in `.reviewsensei.yml` selects another policy.
ReviewSensei publishes one exact-head finding review with its summary and
valid inline comments. The v6 workflow uses `REQUEST_CHANGES` in auto-approve
mode for a complete verdict with required fixes and `COMMENT` for other
finding reviews. Blocking and advisory policies select comment publication.
Verified reportable comment-bearing outcomes (including `blocking`/`advisory`
required fixes, human decisions including open inline human threads, withheld
approvals, and published partial coverage) record `published_review_verdict: 2`
and let the v6 Actions job exit `0`; non-zero exit is reserved for operational,
publication, or verification errors. ReviewSensei enforces through one stable `ReviewSensei` check run
bound to that head and to the App that produced it: `success` for a complete
review with no required fixes or unresolved required human decisions,
`failure` when required fixes remain, and `action_required` for a complete
review with unresolved required human decisions or for a partial, incomplete,
or unpublished review. An earlier
conclusion on the same head is superseded by a pending `in_progress` write, so
a finished review cannot stand in for one that is still running. A repository administrator must
mark `ReviewSensei` required for it to gate merges; `review-sensei doctor`
reports the check identity and producing App, and nothing reads or changes
branch protection.

The same mode also runs one shared, idempotent approval finalizer. It emits
`APPROVE` for an eligible exact head whose review is complete and qualified and
whose bounded thread sweep finds no unresolved blocking ReviewSensei root.
Unresolved non-blocking ReviewSensei findings and human threads do not withhold
approval. An unclassified ReviewSensei root, malformed or incomplete thread
data, an unverified configuration, or a draft/closed/fork/stale/App-authored PR
fails closed or reports why approval was withheld. The finalizer runs after
review publication and after the AI resolves a blocking ReviewSensei thread;
`@reviewsensei` replies themselves remain ordinary comments. Existing approval markers
prevent duplicate approvals, and ReviewSensei never calls a merge endpoint or
enables auto-merge.

The approval policy is deliberately conservative: explicit blocking metadata,
or an unclassified canonical `critical`/`high` severity, blocks approval.
Resolving a thread manually does not start GitHub Actions, so rerun the review
workflow (or push a new head) if a manually resolved blocking root was the last
blocker. See
[ADR 0032](docs/adr/archive/0032-blocking-finding-classification-for-approvals.md)
for the criteria and rollback path.

Manual review and authorized `@reviewsensei` replies use the same selected provider
mode. Generated `github reply` commands use the same inference configuration
and CLI overrides as normal reviews, including `cloud-ollama` and
`local-ollama`. Run from the trusted policy checkout or pass `--config` with
its trusted configuration. A local backend receives no ambient cloud key;
an explicitly named `--api-key-env` remains an operator opt-in.
The canonical handle is `@reviewsensei`; `@ReviewSensei` and other ASCII case
variants work too. `@sensei` remains supported, with its existing case behavior.
Both handles use the same authorization, publication policy, and bounded context.
For concrete factual replies, verified operator commands, human-inventory
boundaries and the complete-feedback API's current integration status, see
[human assessment workflows](docs/human-assessment.md).

The local, opt-in [human file review library](docs/human-file-review.md) records
explicit selected binary-file confirmations with exact snapshot/content and
live reviewer checks. AI coverage stays unsupported; text findings remain open.
Confirmation defaults off, and released CLI/mention routing and automatic
approval are not enabled by this library change.
Existing installations need a caller update as well as the matching runtime and
broker update; see [the caller rollout guide](docs/mention-handle-rollout.md).

Each authorized mention receives a temporary 👀 reaction while the reply
is generated; ReviewSensei removes it after the reply or another terminal
outcome. Follow-up mentions in the same inline or PR conversation include the
bounded prior thread, diff context, findings, and trusted-base learnings. Cloud
mode sends that bounded conversation context to Ollama Cloud; local mode keeps
it on the configured local service. Published review summaries and inline
findings also tell readers to reply with @reviewsensei followed by their question,
and they include the maintainer commands for approving media and overriding a
finding by its `RS-` id. Up to 10 IDs can be named in the same comment,
separated by spaces or commas. An override
re-checks approval on this commit without a new AI review. To inspect the saved
review without starting analysis, use `@reviewsensei review status`.
In v6, `@reviewsensei verify` can start a fresh bounded review if the saved result
is partial or there is no complete current review to recheck. An override
applies to the current commit only. A new push needs a
new override. Cumulative `review remaining` windows require core 0.8.12 / hosted
0.3.13 or a compatible later pair, a qualified activated runner, and caller
migration. Package publication alone does not activate an installed workflow.
See the [bounded approval recovery guide](docs/approval-recovery.md)
for batching, retained evidence, thread retries and actual native approval receipts;
its version applicability distinguishes released behavior from pending repairs.
`review.json` is uploaded only when
`github.artifacts: diagnostics` is set in `.reviewsensei.yml`; legacy
`setup-v5` (being sunset) does not create a separate version artifact. See
[installation and migration](docs/installation.md) and the historical
[`setup-v5 example`](examples/github-actions/review-sensei-review.yml).

### Retry a published incomplete review

After resolving the cause of incomplete analysis, a maintainer can request a new
manual workflow dispatch for the PR or comment `@reviewsensei rescan` (optionally
`commit <current-head-sha>`). The hosted runtime verifies the current human
authorization and publication, then admits one fresh full analysis on that same
head. Re-running the same Actions run or delivering the same comment again does
not authorize another attempt. A failed analysis requires a new explicit request
and still consumes the existing per-head failure budget. A publication failure
requires recovery of its original result and contexts.

A rescan never marks policy-excluded files reviewed. If the same exclusion or
provider limit remains, the result can remain partial and approval stays withheld.
`review continue` unpauses; `verify` rechecks an authenticated complete current
review without inference, but can start bounded fresh analysis otherwise. Use
`review status` for inspection only. `review reenroll` is only for expired or
missing sessions. Complete reviews retain ordinary duplicate suppression. See
[ADR 0080](docs/adr/archive/0080-explicit-incomplete-review-rescans.md).

## Concurrency policy

Hosts that run more than one review worker can reuse the same deterministic
policy:

```python
from review_sensei import ProviderAdmission, ReviewConcurrencyPlan, ReviewService

plan = ReviewService(provider).concurrency_plan(request)
# Enforce plan.workflow in the run scheduler.
# Enforce plan.provider in the provider-stage scheduler.
admission = ProviderAdmission(plan.provider)
with admission.acquire():
    result = ReviewService(provider).review(request)
```

The workflow group is keyed by repository and pull request and is latest-wins.
The provider group uses the same pull-request identity, admits one active
provider stage, and does not cancel the active stage. Different pull requests
therefore remain independent. `ReviewConcurrencyPlan.for_non_review_trigger()`
creates an isolated workflow group with no provider slot for triggers that do
not request a review.

GitHub-hosted runs enforce this with native workflow `concurrency` groups
(`max_active=1`, cancel-in-progress for reviews). Local hosts and tests can
use `ProviderAdmission` to enforce the same bound in-process, including lease
release after cancellation or failure and a hard cap on waiters. ReviewSensei
does not own durable queue state, a global cross-repository lock, or
cross-process cancellation.

## Data handling

ReviewSensei sends the prompt and full diff to the selected provider. With the
workflow's default local base URL, those values stay on the configured local
Ollama service; with a cloud base URL, the diff and selected context are sent to
that provider explicitly. The engine does not promise provider retention,
training, or deletion behavior. Read the provider's current terms before
sending private or regulated source code.

See [data handling](docs/data-handling.md) for the complete contract.

## Development

```bash
python -m pip install -r requirements/ci.txt
python -m pip install -e .
python scripts/check_action_pins.py
python scripts/validate_json_contracts.py
python -m ruff format --check setup.py src tests scripts
python -m ruff check setup.py src tests scripts
python -m mypy src
python -m compileall -q src
python -m pytest -n auto --cov=review_sensei --cov-branch --cov-report=term-missing --cov-fail-under=80
python -m pytest -n auto
python -m build
git diff --check
review-sensei --help
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and
[SUPPORT.md](SUPPORT.md) before opening an issue or pull request.

## License

ReviewSensei is released under the [MIT License](LICENSE). The synthetic
evaluation corpus under `evaluation/v1/` is CC0-1.0. For the ownership
inventory, trademark usage, contribution licensing (DCO; no CLA), and
Community / Managed / Enterprise boundary, see
[`docs/ownership-and-licensing.md`](docs/ownership-and-licensing.md),
[`TRADEMARKS.md`](TRADEMARKS.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), and
[ADR 0040](docs/adr/0040-community-managed-enterprise-boundary.md).
