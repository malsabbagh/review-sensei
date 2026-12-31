# Data handling

## Data sent to a provider

The selected provider receives:

- The unified pull-request diff.
- Active, path-scoped repository learnings selected from the target branch, when
  supplied by the caller.
- Explicitly configured, lens-specific text documents selected from the trusted
  target-branch checkout, including their repository-relative paths and SHA-256
  digests.
- Optional repository name, pull-request number, title, and reviewer
  instructions.
- The selected model name and provider-specific request options.

The prompt tells the model to treat source code, comments, learnings, and lens
documents as untrusted data. The engine does not execute code from the diff or
from context documents.

## Local sanitize-and-continue before model calls

Before wire encoding, cache-key derivation, or provider dispatch, ReviewSensei
runs local, offline, pure-stdlib sanitization (`review_sensei.sanitization`,
[ADR 0165](adr/0165-local-model-bound-sanitization.md)) across every
model-bound surface:

- Primary review batches, structural retries/repairs, repository learnings,
  reviewer instructions, and supplemental lens documents.
- Decision passes (`review_decision`, deferred Decision, finding equivalence).
- Evidence follow-up verification (`verify_primary`, prior-finding
  verification).
- Targeted human-review reassessment (`human_assessment`,
  `v6_reply_reassessment`).
- Mention conversations (`conversation`).
- Autofix request envelopes (`autofix.admission`), preserving immutable local
  repository/PR/commit/diff/policy/finding identities.
- Hosted v6 runners (`v6_pilot_runner` and companion v6 modules).

Detected categories include PEM private key blocks (replaced line-by-line in
unified diffs to preserve line counts and `+`/`-`/` ` hunk prefixes), known
tokens/API keys/cloud keys/JWTs/bearer headers/credential URLs, structured JSON
and key-value sensitive fields (replaced as whole field values), and conservative
personal-data patterns (emails excluding decorators/mentions/SCP git URLs, US
SSNs, Luhn-valid payment cards, and formatted phone numbers). Anti-false-positive
guards preserve 40-hex Git SHAs, 64-hex SHA-256 digests, UUIDs, RFC-3339
timestamps, version strings, loopback addresses (`127.0.0.1`, `::1`),
repository slugs, and already-issued `<RS_...>` placeholders.

Repeated values inside one task scope map consistently to the same opaque
placeholder (`<RS_KEY_001>`, `<RS_TOKEN_001>`, `<RS_EMAIL_001>`,
`<RS_FIELD_001>`, etc.); distinct tasks do not share mappings. The
placeholder-to-original map remains strictly in memory and is never serialized
into model payloads, logs, `RunOutcome`, decision receipts, or
`sensei.review.stage-receipt/1.0` stage receipts.

Non-sensitive `SanitizationProvenance` records track `sanitizer_version`,
`policy_id`, `surface`, `outcome` (`clean`, `sanitized`, or `field_replaced`),
`categories_detected`, replacement counts, separate `original_context_sha256`
and `sanitized_context_sha256` digests, and a static limitations notice. Clean
inputs stay byte-identical. If sanitization fails or cannot preserve required
byte bounds, the call fails closed (`sanitization_unavailable` /
`SanitizationUnavailableError` / `DecisionUnavailable`) and never transmits
raw text.

Heuristic pattern-based sanitization is **not** a claim of perfect secret or
PII detection: novel secret formats, encoded or fragmented payloads, and
free-form personal identifiers may produce false negatives, and structured text
resembling sensitive patterns may produce false positives. Host integrations
such as Daybreak can compose an additional qualified `LocalTextSanitizer` via
`sanitization_scope(..., sanitizer=..., extra_sanitizers=...)` without inner
scopes bypassing outer restrictions. External offline engines (for example
Presidio, `detect-secrets`, or Gitleaks) remain future qualification
candidates rather than runtime dependencies; see
[the local detector evaluation](privacy-library-evaluation.md). Both the
`review-sensei` and `review-sensei-github` CLI `main()` entrypoints open a
fresh per-invocation `sanitization_scope` (without overriding inner stage
surfaces) so placeholder mappings stay isolated per invocation while composing
any outer Daybreak sanitizer.

## Optional final outbound verification

An embedding host can open a fresh, context-managed privacy session around one
invocation of `review_sensei.cli.main` or the corresponding in-process analysis
API. There is no shell flag, package discovery or implicit activation.

```python
from review_sensei.cli import main
from review_sensei.outbound_privacy import outbound_privacy_scope

# The host supplies all four bindings before admitting this job.
with outbound_privacy_scope(
    new_local_session(),
    require_clean=local_require_clean,
    policy=approved_immutable_policy,
    destinations={"http://127.0.0.1:11434/api/generate"},
    grant_is_current=check_host_grant,
):
    exit_code = main(["--diff", "review.patch", "--output", "review.json", "--format", "json"])
```

Use a separate session per job and clear its pseudonyms on exit.
`sanitize(packet, *, native_action="continue")` returns sanitized JSON or
raises. `require_clean(packet, *, policy=None, native_action="continue")`
returns `None` without changing a clean packet and raises on refusal.
`grant_is_current(endpoint)` must return `True` for the exact destination.
Omit the scope for new standalone jobs. Existing jobs keep their policy
until completion or grant revocation.

For a one-use native HTTP grant, also pass
`combined_send_is_current(endpoint, dispatch_grant)` to the scope.
ReviewSensei checks the individual grants at admission. At the final send,
the host callback must return `True` for both grants in one decision for
this job and endpoint. If the callback is missing, ReviewSensei stops
before claiming the grant. A denied or unavailable decision prevents the POST.
The host must also synchronously revoke the
[grant's local fence](native-cli-review.md#embed-one-explicitly-granted-primary-call)
when withdrawing the one-use grant. ReviewSensei rechecks that fence after
the final callback.

| Surface | Verification point |
| --- | --- |
| Ollama HTTP, OpenAI-compatible, OpenRouter and Gemini text review | Assembled POST and non-authentication headers before the opener. Includes original review passes, PR metadata, diff hunks, summaries, conversations, follow-ups and corrections using these adapters. |
| Ollama, Ollama Cloud, OpenRouter, OpenAI and Gemini HTTP Decision | Assembled POST after nested state expansion for inspection. Projected bytes count against the Decision allowance. |
| Local reports and run outcomes | Validated result, rendered review and Actions summary screened before their respective writes. |
| Hosted fresh and mention analysis | The same checks on model calls, plus separate verification before returning in-memory findings or reply handoffs. |
| Autofix admission | Verify the final validated proposal request before handing it back to the caller. |
| Native CLI providers, opaque callbacks, tool and attachment requests | Refuse before a provider process or request. The HTTP contract admits inline text and structured Decision state. |
| One-use native HTTP dispatch | The local `DispatchJournal` persists the claim and its accounting state even when the privacy scope is active. Preserve it and its continuity record for reconciliation. |
| Hosted publication and its persisted review journals, workspace and transactional CLI paths | Refuse early when selected under the opt-in scope. |

Only the built-in HTTP opener is supported. ReviewSensei rechecks the
exact bytes and destination after verification. Changed grants or bytes,
unsupported fields, recognizer errors and budget overruns stop the attempt.
The native transport handles authentication. Responses and exports each
require screening. The scope bypasses provider-response caches.
ReviewSensei validates findings against the original source and retains
coverage, disposition and approval decisions. The host controls any other
outputs or subprocesses.

## Architecture audit

[Architecture audits](architecture-audit.md) read local Git objects without checking out source. Planning and static checks are offline. Only explicit semantic routing sends sanitized scoped source, paths, module identity and approved context to the selected provider. Reports and optional private caches contain path, rule, dependency and evidence identifiers. Keep them private and delete caches when no longer needed. Never publish source, prompts or raw responses as receipts.

## Storage and logging

The v6 Actions runner streams workflow-token reads in chunks. While paginating,
it keeps offsets in memory and decoded GitHub records in a private temporary
file on the runner. The file closes when the scan releases its last record.
The runner spools each raw Git blob to a private file and checks its Git object
ID before decoding text. It hashes during transfer when GitHub supplies a
length and rereads the file to hash a chunked response. NUL-containing blobs
require only chunk buffers in memory. For text, memory use also includes the
decoded strings and line sequences needed to compare the base and head files.
The scratch files stay local to the job and are excluded from artifacts, logs
and recovery state.

The library does not persist review prompts or raw provider responses. The CLI
writes the selected result document to stdout, or to `--output` when supplied
(readable terminal text by default; `--format markdown` or `--format json` to
select another form), and the structured `RunOutcome` when `--outcome` or
GitHub Actions summary/output files are present. An identity-bound
`RecoveryArtifact` is written only when `--recovery-artifact` is explicit; it
expires automatically, contains only a publisher-validated result, and is not
uploaded unless the existing `upload_artifacts` opt-in is enabled. Repository
learnings are ordinary files owned and retained by the repository; publication
recovery never writes them.
Unified review work may explicitly retain exact file patches and normalized
validated batch receipts in `WorkRecoveryStore`. This private diagnostics store
requires a host key and directory, verifies HMAC authentication and current
identity/semantics on reuse, and retains no prompts or raw provider responses.
Both CLI paths require paired recovery options and diagnostics policy. Its
limits are 2 MiB per artifact, eight artifacts/8 MiB per run directory, and
six-hour default/24-hour maximum reuse expiry. Expiry does not delete files;
the host owns cleanup and any separate upload/retention policy. It writes
nothing by default and never adds evidence to the public session ledger.

The separate G17 `RecoveryContextStore` retains only authenticated original-context
identity/digest bundles, not raw diffs, prompts, provider prose or credentials.
It is opt-in under paired directory/key paths and `artifacts: diagnostics`.
Private storage currently requires POSIX ownership/mode enforcement: Windows and
other non-POSIX hosts refuse this opt-in before reading the key or creating a
handoff directory. Unconfigured review/recovery remains unchanged. `chmod` on
Windows is not treated as proof of a private ACL; a qualified ACL mechanism is
still required before enabling this private-store feature there.

Selected malformed or unauthenticated bundles fail closed. Pruning skips and
preserves unrelated malformed/unreadable files, including forged expiry metadata;
only an authenticated current-version envelope with a valid bounded, elapsed TTL
can be removed. Directory scans admit at most 32 entries, and each envelope read
is bounded to the existing 8,192-byte ceiling plus one overflow sentinel before
JSON parsing. Invalid evidence still occupies its existing storage allowance;
pruning does not reset accounting, enlarge capacity or authorize recovery.

The bounded finding-lifecycle candidate retains normalized validated finding
prose, internal admission flags, hidden obligations, native identity/body
commitments and pending effect intents in the existing session evidence carrier.
It does not retain prompts, raw provider responses or credentials, and does not
capture additional raw source context. Hosted evidence comments have the
repository's existing visibility; compression is not encryption. Public status
summaries do not enumerate deferred findings, but repository readers can access
the underlying evidence. The existing finite retention, response and request
limits continue to apply. See
[finding and artifact lifecycle](finding-and-artifact-lifecycle.md) for the
carrier, restart and migration boundaries. No new storage destination or access
grant is introduced.

Lens documents are read only for the current review and are not persisted by
the core. The optional in-memory `ReviewContextCache` stores only bounded
metadata such as coverage mode and generation; it is repository/PR-scoped,
integrity-checked by base/engine/model/profile/stage/context/learning
digests, deletable via `invalidate`/`clear`, and never a hosted service.
Applications embedding the library are responsible for their own logs,
queues, databases, and retention policies.

Do not log prompts, diffs, API keys, private keys, or raw provider responses.
Run outcomes record only closed diagnostic tokens, identities, and counters.

## GitHub App authentication

If you enable optional GitHub App-identity comments or reviews, the
`review_sensei_github` auth adapter handles App JWTs and installation
access tokens. The private key is loaded through an injectable
`PrivateKeySource` and is never read from committed configuration. JWTs,
installation tokens, authorization headers, and API bodies are redacted from
errors. The adapter does not persist keys or tokens; cache entries are
in-memory and scoped by installation, repository, and permission. See
[`docs/github-app-auth.md`](github-app-auth.md) for registration, key rotation,
and emergency revocation.

## Ollama configurations

- `http://127.0.0.1:11434/api` is the default local Ollama configuration. Data
  stays on the configured local service, and the default local review selects
  it without requiring an Ollama key.
- A backend that requires no credential never receives one implicitly: with the
  local Ollama backend an exported `OLLAMA_API_KEY` or another provider key is
  not attached to requests unless `--api-key-env` names it.
- `https://ollama.com/api` is explicit cloud opt-in and sends source data to
  Ollama Cloud.
- `ollama-cli` sends the sanitized review prompt or Decision state to the
  selected local executable through stdin. The executable uses a loopback
  daemon. A Cloud-tagged model forwards data to Ollama Cloud using the daemon's
  existing sign-in. ReviewSensei does not attach an HTTP credential to the
  CLI invocation.
- Any other private service URL sends source data to that configured service
  instead.

## OpenRouter configurations

- `https://openrouter.ai/api/v1` is the only allowlisted OpenRouter endpoint.
  Review data and the `OPENROUTER_API_KEY` bearer credential leave the machine
  for remote inference even when the CLI runs locally.
- Named profiles (`openrouter-sonnet`, `openrouter-gpt`) embed an immutable
  `OpenRouterRoutingPolicy` (upstream provider slug, no fallbacks, deny data
  collection, ZDR). Unprofiled `--provider openrouter` uses
  `OPENROUTER_UPSTREAM_PROVIDER` (default `morph`) for the routing policy.
- `doctor` and `plan` report execution location (local CLI process) versus
  inference location (remote for OpenRouter) and credential presence only.
- `inference.backend: cloud-ollama` (or the `REVIEWSENSEI_PROVIDER=cloud-ollama`
  override) means Ollama Cloud only. Hosted OpenRouter is selected with
  `inference.backend: openrouter` and `inference.model` (or the
  `REVIEWSENSEI_PROVIDER`/`REVIEWSENSEI_MODEL` overrides); that backend choice
  is the operator egress acknowledgement.
  The reusable workflow rejects `allow_unqualified_profile=true`, does not
  forward `--allow-unqualified-profile`, and only runs allowlisted models. The
  generated caller forwards `OPENROUTER_API_KEY` by name and never reads its
  value during setup.

ReviewSensei does not make claims about provider retention, model training,
subprocessors, residency, or deletion. Review the provider's current terms and
configure the endpoint deliberately before using private or regulated code.

## Portable GitHub Actions workflow

The generated caller in
[`examples/github-actions/review-sensei-review.yml`](../examples/github-actions/review-sensei-review.yml)
is the primary open-source path. It is a read-only bootstrap: it checks out
only the repository default branch with no persisted credentials, holds only
`contents: read`, `pull-requests: read`, `issues: read`, and `id-token: write`,
and calls the public reusable workflow at the configured tag. The reusable
workflow checks out only the repository
default branch, requires `base_ref` to match that default branch, installs the
exact requested `review-sensei==X.Y.Z` package from PyPI first, and falls back
to the executing workflow commit SHA only when that exact distribution is
unavailable; other PyPI failures remain fatal. It then computes a bounded diff
with `review-sensei prepare-diff`, without checking out or executing the head
branch. Local backends run on the operator's self-hosted runner (labelled
`ollama` in the example) and must have Ollama on
`http://127.0.0.1:11434`.

Provider data egress is explicit. The default local backend uses
`http://127.0.0.1:11434/api` with no API key. If an operator selects a cloud
backend in the trusted configuration (`inference.backend: cloud-ollama` or
`openrouter`, or the `REVIEWSENSEI_PROVIDER` override), review and conversation
steps send their bounded diff, selected context, and authorized thread context
to that backend's fixed allowlisted endpoint — Ollama Cloud by default with
`deepseek-v4.1-flash:cloud`, requiring `OLLAMA_API_KEY` from secrets. The
workflow does not accept an arbitrary provider URL input, so a
dispatch-supplied URL cannot redirect the provider credential. Installed
workflows do not pass `--profile`, and only the credential the selected backend
names is ever attached to provider requests: the generated caller forwards the
three declared secret names, and the reusable workflow fails closed if the
trusted plan names a credential outside them.

The workflow uploads `review.json`, `outcome.json`, the recovery artifact,
the publication outcome when available, the reviewed diff, and trusted
configuration/admission contexts as the `review-sensei-diagnostics` GitHub
artifact only when the trusted
configuration enables diagnostics uploads, with a seven-day retention window.
After successful analysis, this opted-in bundle is also uploaded on publication
failure so a retry can reuse the original identity-bound result. It contains
source-bearing diff/review data and credential-free configuration identities.
With diagnostics enabled, `checkpoint-evidence.json` retains the full validated
result before the durable checkpoint, even if checkpointing subsequently fails.
Its `publishable: false` envelope is diagnostic evidence, not a publication or
recovery authorization. The evidence retains the pre-checkpoint status; on
overflow its digest differs from the post-fallback partial result bound to the
ledger. Publication retries
use `review.json` and trusted contexts instead. `checkpoint-diagnostics.json`,
when present, contains only fixed overflow reason labels, counts, lengths and
actual byte limits;
the same sanitized document is logged on overflow. The opted-in bundle is
uploaded on checkpoint failure when the evidence file exists. It retains the
existing seven-day window and does not opt a repository into content uploads.
CLI operators opt in with `--checkpoint-evidence-output` and
`--checkpoint-diagnostics-output` during an identity-bound transaction.
The workflow does not add provider/GitHub authentication credentials, raw prompts,
or raw provider responses. Reviewed repository content can itself contain
sensitive data, so enable diagnostic uploads only when that content is suitable
for GitHub artifact retention and access. With
`artifacts: none`, no recovery bundle is uploaded and the ledger alone cannot
reconstruct those bytes. Artifact retention is controlled by the workflow, not
by ReviewSensei. Automatic `pull_request` and inline `pull_request_review_comment`
fork pull request heads are rejected before any provider call. The reusable
workflow's earlier `authoritative-preflight` job checks routing input syntax only;
it does not authenticate live PR state. Per ADR 0154, a repository maintainer
(`admin`, `maintain`, or `write`) may explicitly trigger a v6 review, command,
or top-level mention reply on an open, non-draft fork PR via `issue_comment` or
`workflow_dispatch` from the trusted default branch; PR-head code is never checked
out or executed, and repository secrets are never exposed to fork workflows.
Enabling automatic fork-triggered review would require a separate security review
of secrets, untrusted head behavior, and provider data egress.

## Hosted routing inputs

In the [v6 source candidate](explicit-llm-routing.md#hosted-v6-candidate),
treat caller repository variables and shared route files as public settings.
Keep keys, tokens, private URLs and prompts out of them. The workflow passes
only named route variables and a bounded stage map. The planner emits a plan
digest and a symbolic credential name. Only the admitted credential is
available to the provider factory. Decision cannot request a second key or
another origin. Recovery compares route identities without storing key values.
The [optional gateway mapping](explicit-llm-routing.md#choosing-a-chat-endpoint)
belongs to an operator-managed caller. Neither the generated caller nor the
planning job receives an additional credential by default.

## Optional review decisions

The decision pass is disabled by default. When enabled, it sends bounded
candidate finding descriptions, relevant reviewed diff hunks, and closed-choice
questions to the selected decision provider. The v6 cross-push check can also
send bounded excerpts of current code, references to prior findings and
threads, and repository, pull request, and commit identifiers.

Decision provider selection is separate from primary review provider selection
and runner placement. Even on a local CLI or self-hosted runner, selecting a
remote decision provider sends this data to its service:

- `cloud-ollama`: direct Ollama Cloud at `https://ollama.com/v1/systemone`.
- `openrouter`: OpenRouter at `https://openrouter.ai/api/v1/systemone`, with an
  explicit upstream and privacy routing policy.
- `openai`: native OpenAI Decisions at `https://api.openai.com/v1/decisions`,
  separate from the OpenAI-compatible review adapter below.

These remote routes require explicit remote permission and a named API key.
The local `ollama` decision route instead uses literal loopback without
credentials or environment proxies. See [review decision setup](review-decisions.md)
for configuration and hosted runner restrictions.

An explicitly selected exception verdict mode can provide additional, bounded
excerpts from the reviewed commit to the configured decision and verification
routes. These can include a relevant symbol, caller, test, or hunk outside the
original excerpt. The host selects evidence from immutable repository data
under the read budgets and the symbol-context allowed-path globs. When those
globs are unset, the evidence matcher uses `**`; set an explicit allowlist
before opting in if only some source paths can leave the runner. Hidden and
known secret-like path components are rejected, and fetchers read ordinary
committed files rather than following symlinks or submodules. These checks do
not detect every sensitive value in ordinary files. The model receives neither
GitHub credentials nor direct filesystem or network access. Treat the added
excerpts as separate data egress even if the decision provider is unchanged.

Shadow evaluation uses its own bounded inference allowance and cannot modify
the real review, check, approval, or finding status. Durable receipts retain
provenance such as paths, line ranges, digests, and validated outcomes. They
do not retain fetched source text, prompts, or raw provider replies.

The decision receipt records choices, hashes, model identities, and usage
metadata rather than source packets or raw provider responses. Provider-side
data handling depends on the selected service and account terms; review them
before sending private or regulated code.

## OpenAI-compatible adapter

The `openai` selector, the default `openai-compatible` route and the
`fast-triage` profile send the same
provider-facing review payload to `https://api.openai.com/v1` using a bearer
token from the caller-supplied `OPENAI_API_KEY` value. The adapter rejects
redirects, requires HTTPS, and does not fall back to Ollama. Custom hosts
require an explicit `allow_custom_endpoint` opt-in at the Python boundary and
are rejected for named profiles. The unprofiled CLI accepts an explicit flag or
YAML permission bound to the declared endpoint. Hosted review and reply consume
only the frozen trusted policy commit, so PR head configuration cannot redirect
the provider credential. Review the current OpenAI retention, training,
residency, and deletion terms before selecting this profile.

Hosted gateways require a dedicated `OPENAI_COMPATIBLE_API_KEY` and an
explicit trusted HTTPS endpoint. Chat failure warnings contain only a
category, an optional HTTP status, recognized finish and error codes and
bounded token counters. They exclude headers, URLs, prompts, model text,
credential values and raw error bodies. The adapter leaves rejected HTTP
bodies unread. Either hosted Chat endpoint can return HTTP 5xx after a
submission. A custom gateway can also return an error such as HTTP 429
after forwarding the request. ReviewSensei keeps the reservation for all
hosted 5xx responses and all custom gateway errors, with no automatic
retry. First-party rate-limit retries require a complete status line and
headers from the active request. Malformed or truncated headers keep the
reservation. Reported usage cannot release a reservation for uncertain output.

For a journaled dispatch, Ollama, Gemini and OpenRouter treat redirects and
HTTP 5xx responses as uncertain. The journal keeps the attempt pending until
reconciliation. Outside journaled dispatch, a direct HTTP 503 before the body
opens permits a metered retry. An HTTP 504 may follow upstream acceptance and
never authorizes an automatic retry.

## Google Gemini Developer API

Selecting Gemini in the core CLI sends the primary review prompt or the bounded
decision packet to Google's fixed HTTPS API. The decision configuration names
its credential and requires explicit remote permission. The adapters use text
requests without tools, file uploads or persistent conversation handles.
[Gemini configuration](gemini.md).

Google's data-use terms depend on service tier and region. Under the paid
service terms, Google excludes prompts and responses from product improvement
and may store them in countries where it or its agents operate. The unpaid
service terms can permit product improvement and human review. Google's abuse
monitoring policy gives a 55-day retention period. Provider-side retention,
deletion and residency are governed by Google and project settings. The CLI
does not request a regional endpoint or zero retention.
[Gemini API terms](https://aistudio.google.com/docs/terms),
[abuse monitoring](https://aistudio.google.com/docs/usage-policies), and
[retention controls](https://aistudio.google.com/docs/zdr).

## Bounded transfer and failure contract

`ReviewLimits` is the provider-neutral, downward-only profile shared by request,
diff, transport, and result validation. Defaults cap the diff at 1,048,576
bytes/50,000 lines/500 files/5,000 hunks; repository metadata at 512 bytes,
title at 4,096 bytes, instructions at 65,536 bytes, model ids at 256 bytes;
metadata at 64 pairs (128-byte keys and 4,096-byte values); learning entries at
100; active categories and lens contexts at 64; prompts at 4,194,304 bytes;
provider response envelopes at 1,048,576 bytes; summaries at 32,768 bytes;
comments at 250 with 16,384-byte bodies; proposals at 100 (16,384 bytes each,
262,144 bytes for the compact UTF-8 serialization of the complete proposal
array, including brackets and separators); results at 2,097,152 bytes; and line numbers at
2,147,483,647. Consumers may pass a lower profile through `ReviewRequest` but
cannot raise a hard ceiling.

Repository paths are strict NFC UTF-8 and `/`-separated. The core rejects
empty/dot/parent segments, absolute/drive/UNC forms, backslashes,
surrounding whitespace, control/format/surrogate code points, and non-NFC text
without normalizing it. Git C-quoted paths are decoded as strict bytes first.
Exact comment duplicates `(path, line, body)` use stable first-wins ordering;
different bodies remain distinct. Literal glob characters in real Git paths are
preserved without being interpreted. The Ollama adapter reads at most
`max_response_bytes + 1` bytes before strict decoding and envelope validation.
Expected failures never include prompts, diffs, provider bodies, credentials, or
secret markers.

Migration is code-free: replace non-canonical paths and context-source
`path: "."` with explicit canonical files/directories and split oversized
inputs. Rollback is code-only: revert the limits/validation integration and
restore the prior parser, constructors, and provider read boundary. No stored
review or learning data needs migration or rollback.

## Evaluation corpus and reports

The versioned evaluation corpus under `evaluation/v1/` is synthetic and
CC0-1.0. The loader requires a complete regular-file inventory, canonical
paths, bounded UTF-8 files, declared provenance, and rejects private-key,
token, bearer, non-reserved email, symlink, traversal, and size violations.
Reports contain only digests, statuses, aggregate metrics, and non-secret
provider metadata; they never contain diffs, prompts, responses, credentials,
environment values, or monetary cost claims.

Fixture evaluation performs no network access and does not read the Ollama API
key environment variable. Live evaluation requires `--allow-live-model`; any
non-loopback endpoint additionally requires `--allow-data-egress` before a
provider is constructed.

## Future integrations

Every provider adapter must document its endpoint, authentication, retention,
training, residency, and deletion behavior. If ReviewSensei later supports
GitHub App-identity comments or reviews, that adapter must explain installation
scope, repository permissions, uninstall behavior, and the exact GitHub data it
forwards to a model provider. Any future learning PR path must keep proposals
unmerged until maintainer review and load future learnings from the target
branch rather than the PR head.

## Setup-v4 and broker boundary

The issue-64 setup-v4 path keeps review execution in the customer repository.
The Worker receives only bounded webhook metadata and a short-lived Actions
OIDC assertion for capability issuance. `DeliveryLedger` and `BrokerLedger`
are removed. The Worker stores nothing: no replay set, no rate counter, no
webhook deduplication row, and no setup cursor. Public JWKS keys are cached
briefly in Worker memory. An assertion older than five minutes is refused.
Session grants are HMAC-signed and expire after ten minutes; one-use is
recorded on GitHub, not in the Worker. A Cloudflare WAF rate-limiting rule on
`/github/token` and `/github/session-grant` is configured in the Cloudflare
dashboard, outside this repository. The Worker does not depend on that rule
to be correct. The Worker never stores source, diffs, prompts, results,
replies, provider credentials, assertions, or installation-token values.
Worker responses are `no-store`, the token route does not support CORS, and
errors are sanitized. Setup failure logs contain only a delivery id, an error
code, and a failure count.

The generated workflow may reference the existing customer-owned secret by
name only (`secrets.OLLAMA_API_KEY`) when invoking the tagged public reusable
workflow. The App and setup bootstrap never create, retrieve, reveal, log,
persist, or interpolate its value into generated files. Cloud provider egress
is explicit and limited to the configured provider steps; local mode uses the
operator's Ollama runner. The App-authored 👀 reaction is transient GitHub
metadata: it is added only after mention authorization and removed after the
reply or another terminal outcome. Review results and replies are reconstructed
and validated,
including exact diff locations and reply bounds, before any App-authored write.

## Optional autofix evidence

The [proposed exchange](autofix-exchange.md) includes source-derived
behavior, file identities, actor and PR identifiers, candidate bytes and
independent observations. Keep them in a private host store outside the
checkout. Restrict access to authorized operators and the selected,
approved runtime's minimum inputs. Never send the seal key, a publisher
credential, private logs or unrelated context to that runtime. Never log
raw source, private file locations, tokens or provider transcripts. An
expired or revoked preview cannot authorize a write. Preserve minimal
reconciliation evidence for pending effects when purging private data.
