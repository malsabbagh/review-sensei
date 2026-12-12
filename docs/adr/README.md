# Architecture Decision Records

Project: ReviewSensei
Last updated: 2026-12-12

ADRs capture durable architecture decisions for this repository. Use `docs/adr/NNNN-short-title.md` for individual records.

Process: `docs/process/adr-process.md`

## Index

| ADR | Status | Decision | Related issue | Notes |
| --- | --- | --- | --- | --- |
| [0150](0150-hosted-provider-call-reserve.md) | Proposed | Allow a bounded, opt-in reserve for hosted primary calls | [#727](https://github.com/malsabbagh/review-sensei/pull/727) | Preserve retry, byte, deadline and Decision limits across recovery |
| [0149](0149-remove-unqualified-48k-prompt-ceiling.md) | Proposed | Remove the 48 KiB prompt ceiling and set 256 KiB built-in limits | PR #692 review hold | Amends 0061/0067/0076/0137/0147; configured targets may still go lower; no provider qualification |
| [0148](0148-v6-stable-release-channel.md) | Proposed | Separate published-only stable releases from source-built V6 | V6 stable channel | Qualified wheel pair and public canary; no existing caller migration |
| [0146](0146-review-by-exception.md) | Proposed | Settle verified claims for an exact head and escalate exceptions | Review-by-exception v2 | Opt-in only; isolated shadow, bounded evidence, no merge or live promotion |
| [0147](0147-serialized-review-request-admission.md) | Proposed | Bind exact serialized review requests to the original route and budget | Unified request packing | Keep joint evidence and unknown attempts pending |
| [0145](0145-v6-one-writer-per-pr-coordinator.md) | Proposed | Authorize narrow `V6PrCoordinator` Durable Object for per-PR fencing & token escrow | v6 one-writer-per-PR architecture | Amends ADR 0020/0073/0144; PR stays sole recovery ledger; `v5` pinned & untouched |
| [0144](0144-github-governed-recovery.md) | Proposed | Adopt GitHub-governed v6 recovery without fixed read caps | v6 recovery architecture | Dual credentials with 5-read App allowlist, exclusive writer ownership, stability-verified pagination, PR-resident results, `v5` pinned until release gate passes |
| [0143](0143-asynchronous-npm-release.md) | Proposed | Qualify Python and signed v5 independently of asynchronous npm | User-directed release policy correction | Exact Python and installed qualification, protected OIDC npm and independent Pages |
| [0142](0142-prospective-pre-entry-abort-close-witness.md) | Proposed | Match one original paid pre-entry abort close to exact native storage | G29; follow-up to PR #468 | Unconnected candidate; no dispatch, settlement or admission authority |
| [0141](0141-cold-namespace-deadline-ceiling.md) | Proposed | Enforce a narrower future deadline representation in the original cold namespace | Issue pending; PR #462 | Existing receipts, funding and bounds unchanged; no execution authority |
| [0140](0140-self-contained-lifecycle-prefix-codec.md) | Proposed | Self-contained immutable lifecycle prefix with independently bounded suffix | Issue pending; PR #462 | Pure codec only; runtime custody and activation remain pending |
| [0139](0139-finite-grouped-publication-declarations.md) | Proposed | Preserve finite grouped publication declarations without dispatch authority | [PR #462](https://github.com/malsabbagh/review-sensei/pull/462) | Explicit v3, unchanged v2 and bounds; writer issuance remains disabled |
| [0138](0138-bounded-shared-base-lifecycle-checkpoints.md) | Proposed | Compress complete pending lifecycle checkpoints against an authenticated immutable base | User-directed G10/G14/G16 qualification | No recursive bases, lost history, capacity increase or activation; exact-head qualification pending |
| [0130](0130-known-check-rejection-accounting.md) | Proposed | Close fresh publication accounting after a confirmed check rejection | User-directed lifecycle qualification; PR pending | Original dispatch/negative response, unchanged caller guards, failed gate and exit 1; no historical recovery |
| [0129](0129-bounded-pull-request-lookup-diagnostics.md) | Proposed | Preserve closed PR lookup failure evidence | User-directed broker diagnosis | Additive observations only; no retry, deployment identity fabrication or recovery authority |
| [0128](0128-unconnected-recovery-authority-candidate.md) | Proposed | Qualify an unconnected canonical authority and forwarding candidate | User-directed recovery-gap work; issue/PR pending | Local SQLite plus explicit host frontier; no runtime integration, settlement or activation |
| [0127](0127-observed-action-result-ancestry.md) | Proposed | Authenticate bounded observed action-result ancestry | User-directed recovery qualification; issue/PR pending | Native anchor, original archive/result bindings and shared budget; no settlement, writer or recovery activation |
| [0126](0126-prospective-action-result-reader.md) | Proposed | Read prospective one-part action results without enabling writes | User-directed G34 qualification; issue/PR pending | V1/V2 wire stability; explicit bounded current-root reader; no writer or recovery activation |
| [0124](0124-review-engine-decision-providers.md) | Proposed | Opt-in aggregate review decisions with bounded independent adapters | #161 | Disabled by default; live qualification and recovery companion pending |
| [0123](0123-review-lifecycle-diagnostics.md) | Proposed | Observe hosted lifecycle outcomes without granting completion | #161; follow-up to #403 | Bounded local stderr; no completion, recovery or approval authority |
| [0121](0121-proposal-only-comment-intent.md) | Proposed | Proposal-only comment intent and typed closed choices | #161 | No provider dispatch, source authority or activation; exact current-head/evidence bindings |
| [0120](0120-controlled-serialized-restart.md) | Proposed | Admit one isolated code-only restart while retaining historical uncertainty | [#238](https://github.com/malsabbagh/review-sensei/issues/238), PR387 | Empty registry; no deployment, activation or historical settlement |
| [0119](0119-high-signal-review-verdict.md) | Proposed | Preserve high-signal completion and required review verdicts across selection and replay | User-directed strict publication policy | Opt-in quality and durable verdict slice; numeric cap, occupancy and native reuse remain unfinished |
| [0118](0118-finite-recovery-accounting-and-snapshot-batches.md) | Proposed | Preserve finite caller accounting and preflight lossless decision batches | User-directed recovery capacity correction | Monotone per-owner funding, complete activation reads, production v1 retained; unchanged storage/census limits |
| [0116](0116-published-tail-quarantine.md) | Proposed | Isolate an incomplete published review and its discussion executions | User-directed PR37 recovery | Two independent published origins, source-qualified finite native exposure and permanent capacity reserves |
| [0113](0113-archive-backed-provider-narrative-excerpts.md) | Proposed | Confirm retained narrative before publishing a labelled excerpt | PR #380 | Minimum prevention integrated with recovery; historical PR obligations remain independent |
| [0115](0115-quarantined-review-lineage.md) | Proposed | Isolate an unresolved review predecessor in a separately authenticated ledger | User-authorized PR387 correction | One registered creation slot, preserved accounting and independent historical holds; local qualification only |
| [0114](0114-historical-publication-completion.md) | Proposed | Confirm historical publication separately from fresh-run eligibility | ReviewSensei recovery | Original root/charges preserved; versioned transition and original startup bounds |
| [0111](0111-caller-api-work-allowance.md) | Proposed | Separate one run-wide caller API allowance from Worker internal bounds | User-directed API-work redesign | First-block checkpoint; full runtime integration and qualification pending |
| [0112](0112-retained-published-rescan-inventory.md) | Proposed | Authenticate retained published inventory for explicit full rescans | TaskAlong PR29 | Read-only source admission; no transaction restoration or budget changes |
| [0109](0109-registry-bound-core-installation.md) | Proposed | Bind core installation to its verified registry publication | Hosted-only release scope | Introduced with hosted 0.3.14; closed reviewed workflow bytes; exact core required; historical equivalence retained |
| [0108](0108-finalization-operational-failures.md) | Proposed | Observe operational finalization failures without changing authority | TaskAlong PR #25 diagnosis | Published in hosted 0.3.14; closed per-phase first failures, original budget facts and explicit request-attempt uncertainty |
| [0106](0106-durable-decision-snapshots-and-metadata-phases.md) | Proposed | Complete bounded decision snapshots and explicit metadata phases | User-requested approval liveness repair | Retained authority, original command limits, coordinated reader/writer release |
| [0104](0104-published-npm-consumer-verification.md) | Proposed | Verify published npm consumers before channel completion | User-requested npm integration follow-up | Five isolated native registry installs; read-only verification retries and unchanged publication proofs |
| [0102](0102-bind-partial-continuation-to-review-input.md) | Proposed | Bind reusable partial coverage to complete review input | PR [#342](https://github.com/malsabbagh/review-sensei/pull/342) | Persisted bounded provenance, unchanged v1 content digests and authority/budgets |
| [0101](0101-bounded-broker-request-lifetime.md) | Proposed | Bound broker execution and retain safe failure facts | PR [#341](https://github.com/malsabbagh/review-sensei/pull/341); supports #340 | Request-owned cancellation, completed JWKS cache and unchanged authority/accounting |
| [0100](0100-independent-release-channel-runs.md) | Proposed | Independent Python/npm runs from one Marshal signed source | User-requested future release split | Exact artifacts, separate retry/results and owner npm identity migration hold |
| [0099](0099-confirmed-publication-cleanup-progress.md) | Proposed | Complete durable publication before optional old-thread cleanup | #246, #269; PR #316 | Current approval guards remain mandatory; exact retries resume bounded cleanup |
| [0097](0097-explicit-trusted-publication-recovery.md) | Proposed | Explicit manual publication recovery from original trusted context | #246; PR #316 | No inference, exact reservation/context proofs, original budget and managed caller parity |
| [0096](0096-bounded-hosted-history-readers.md) | Proposed | Recover oversized hosted histories within original read envelopes | #238, #240, #246, #267, #269; PR #316 | Complete lossless readers and presealed fence sizing |
| [0094](0094-default-human-inventory-reference.md) | Proposed | Complete default human inventory references | #238, #246, #267; PR #316 | Transaction-bound admitted evidence, ordinary approval gates and bounded recovery |
| [0093](0093-default-publication-retention.md) | Proposed | Bounded default publication and transaction-bound result retention | #238, #246, #267; PR #316 | Reader-first gated emission, existing result-part storage and no inference retry |
| [0090](0090-coalesced-initial-assessment-tail.md) | Proposed | Coalesce owned reservation and complete admission under one consumed grant | #240, #242, #243, #244, #245, #269 | Original handle/deadline/liability and owned readback; no CLI activation |
| [0089](0089-trusted-host-partitioned-review-publication.md) | Proposed | Explicit trusted-host complete partitioned review publication | #240, #241, #242, #244, #269 | Finite serialized local initial/partial-resolution profiles; default writer, full approval and deployed activation remain separate |
| [0088](0088-broker-physical-dispatch-control.md) | Proposed | Enforce caller-funded broker internal liability and original deadline | #240, #242, #243, #244, #245, #269 | Explicit opt-in receipt; unchanged legacy protocol; no CLI activation or deployment |
| [0087](0087-selected-assessment-context-and-owned-page-readback.md) | Proposed | Explicit selected assessment preparation and exact owned page readback before complete report confirmation | #240, #242, #244, #269 | Cold local-library 100 findings with 0/100/250 discussion comments; original budgets and all final fences |
| [0086](0086-original-selected-operation-context.md) | Proposed | Expose original hosted operation context with bounded wall time | #240, #242, #243, #244, #245, #269 | Actual retained handles and complete identity; selected CLI/control accounting remain unqualified |
| [0085](0085-bounded-complete-selected-feedback-reports.md) | Proposed | Bound complete selected-feedback reports with explicit shared guidance and exact-inventory queue references | #240, #242, #243, #244, #269 | Trusted-library opt-ins, unchanged budgets and no deployed activation |
| [0084](0084-packed-assessment-queue-carrier.md) | Proposed | Retain a bounded lossless packed queue state carrier | #240, #242, #243, #269 | Independent decoded and encoded limits, original authority and accounting preserved |
| [0083](0083-trusted-runtime-openrouter-qualification.md) | Proposed | Bind runtime OpenRouter approval to retained evidence and independent effective identity | #115 | Bounded receipts, versioned provider facts, fail-closed delayed finalization and legacy migration |
| [0081](0081-openrouter-response-metadata-and-routing.md) | Proposed | Separate reported provider metadata and exact routing identifiers | #118–#121 | Optional bounded telemetry, hosted eligibility and unchanged qualification gates |
| [0082](0082-separate-live-quality-from-deterministic-conformance.md) | Proposed | Separate live quality from exact deterministic fixture conformance | #118, #119, #120, #122 | Preserve thresholds; synthetic evaluator acceptance does not qualify a provider |
| [0080](0080-explicit-incomplete-review-rescans.md) | Proposed | Explicit incomplete-review rescans | Maintainer-authorized bug fix | Durable request replay protection and unchanged approval gates |
| [0072](0072-lossless-inline-review-evidence.md) | Proposed | Lossless inline review evidence with lifecycle capacity | User-authorized PR #231 recovery | Complete bounded inventories, reader-first rollout and distinct capacity status |
| [0071](0071-generated-release-notes.md) | Proposed | Generate missing release notes from exact first-parent merged-source history | Maintainer-requested Release Marshal correction | Existing direct App commit, exact tag/source provenance and unchanged publication gates |
| [0070](0070-bounded-checkpoint-overflow.md) | Proposed | Preserve full finding publication as partial when durable baseline metadata cannot fit | User-authorized PR #231 recovery | Exact sanitized limits, unchanged bounded history, withheld approval and opt-in failure evidence |
| [0069](0069-verified-draft-github-release.md) | Proposed | Prepare exact verified GitHub Release drafts before package approval | User-requested release process | Reviewed notes, attested assets, retry reconciliation and preserved publication gates |
| [0068](0068-dedicated-release-key-and-publication-approval.md) | Proposed | Sign prepared release tags with a dedicated GPG key and retain Mo's publication approvals | User-requested automation | User-run setup; no personal key, new App permission or tag bypass |
| [0067](0067-shared-review-work-mechanics.md) | Proposed | Share discovery and human reassessment planning, evidence and execution | User-authorized implementation | Opt-in routing, complete evidence groups, bounded continuation and reader-first rollout |
| [0065](0065-complete-human-inventory-and-approval-retry.md) | Proposed | Persist complete human inventories and retry exact-head approval | PR #216; [PR #222](https://github.com/malsabbagh/review-sensei/pull/222) | Distinct collision identities, bounded pending-patch priority, safe diagnostics and preserved approval gates |
| [0063](0063-authenticated-reservation-recovery.md) | Proposed | Recover abandoned analysis through authenticated live run evidence | Pending triage | Owned cleanup, constrained legacy proof and preserved session budgets |
| [0062](0062-optional-hosted-runner-label.md) | Proposed | Allow one trusted hosted runner label | PR #212 | Validated label, GitHub default, preserved local lane and channel dependency |
| [0061](0061-human-reply-reassessment.md) | Proposed | Reassess human-review findings from authorized replies | Release 0.6.14 | Exact-head evidence, complete concern inventory and preserved approval gates |
| [0060](0060-stale-baseline-full-review-recovery.md) | Proposed | Recover valid stale baselines through bounded full review | Sanitized 0.6.13 reproduction | Exact-context idempotency, preserved history and human gates |
| [0058](0058-budgeted-document-context.md) | Proposed | Rank and budget supplemental documents across active lenses | Pending triage | Full mandatory guidance, deterministic verbatim excerpts, visible omissions |
| [0001](0001-provider-neutral-review-engine.md) | Accepted | Keep review behavior behind a provider-neutral service and protocol | Initial architecture | GitHub and model transports remain adapters |
| [0059](0059-dependency-review-and-partial-publication.md) | Proposed | Review raw dependency changes and safely publish validated partial work | PR #203 reproduction | Completeness, identity and approval remain fenced |
| [0002](0002-repository-local-review-learnings.md) | Accepted | Store approved learnings in the reviewed repository | #1 | Only target/base content is trusted |
| [0003](0003-review-concurrency-policy.md) | Accepted | Expose deterministic concurrency policy for host enforcement | Initial architecture, #27 | Amended 2026-08-09, 2026-09-16 |
| [0004](0004-structured-review-stages.md) | Accepted | Configure ordered stages and reusable review categories | #2 | Operator-controlled configuration |
| [0005](0005-lens-context-sources.md) | Accepted | Select bounded supplemental context per review lens | #2 | Explicit trusted context root |
| [0006](0006-hosted-github-app-architecture.md) | Superseded | Hosted GitHub App as one release-unit modular service | #6 | Retained for history; open-source-first target does not include a hosted service |
| [0007](0007-bound-untrusted-review-inputs-and-publisher-outputs.md) | Accepted | Bound untrusted review inputs and publisher outputs | #7 | Security boundary, configuration, migration, and rollback |
| [0008](0008-versioned-public-schemas-and-compatibility.md) | Proposed | Version public JSON schemas and compatibility guarantees | #10 | Schema `$id`, deprecation, migration, and rollback policy |
| [0009](0009-ci-quality-supply-chain-gates.md) | Accepted | Establish CI quality and supply-chain gates | #3 | GitHub-hosted runners, pinned Actions, package/schema checks, CodeQL, and required checks; amended 2026-09-16, 2026-09-18 |
| [0010](0010-secure-package-release-engineering-and-provenance.md) | Proposed | Secure package release engineering and provenance | #4 | Release workflow, package validation, trusted publishing, and rollback policy |
| [0011](0011-portable-immutable-github-actions-workflow.md) | Proposed | Portable immutable manual GitHub Actions workflow | #15 | PyPI-first package install with pinned source fallback, local-first provider defaults, bounded prepare-diff |
| [0012](0012-privacy-safe-review-quality-evaluation.md) | Accepted | Keep synthetic evaluation offline by default with explicit live egress | #9 | Versioned corpus/report schemas and deterministic fixture CI |
| [0013](0013-github-app-jwt-installation-auth.md) | Proposed | GitHub App JWT and installation-scoped authentication | #12 | Narrow App-identity auth outside the review core; no hosted service |
| [0014](0014-github-app-setup-bootstrap.md) | Proposed | GitHub App setup bootstrap | #37 | Signature-verified, idempotent, no-secret setup PR creation |
| [0015](0015-oidc-installation-token-broker.md) | Proposed | OIDC-protected installation-token broker | #38 | Issuance-only backend reusing App auth; no review content |
| [0016](0016-product-identity-rename-to-reviewsensei.md) | Proposed | Product identity rename to ReviewSensei | #44 | Preserve internal repo slug and historical records |
| [0019](0019-reviewsensei-dev-landing-page.md) | Proposed | ReviewSensei.dev canonical landing page | #47 | Static HTML under docs/site deployed via GitHub Pages |
| [0020](0020-cloudflare-github-app-package.md) | Proposed | Cloudflare Worker-only + SQLite Durable Object package | #37 | Free-tier installation bootstrap ingress; no hosted review engine |
| [0021](0021-versioned-github-app-setup-migrations.md) | Proposed | Version generated setup files and migrate older installations through PRs | #37 | Bounded inspection; unknown or future files are left untouched |
| [0022](0022-actions-publication-learning-and-conversations.md) | Proposed | Tagged setup-v4 publication, deterministic learning PRs, and authorized conversations | #64 | Exact-head App writes behind an issuance-only OIDC capability broker |
| [0023](0023-pypi-first-github-package-fallback.md) | Proposed | Prefer PyPI and fall back to the executing-SHA public GitHub package source | #37 | Missing-release compatibility without unverified refs or masked install failures |
| [0024](0024-tag-only-setup-v4-channel.md) | Proposed | Operator-managed workflow channel for setup-v4 (currently `v5`; `v4` accepted during migration) | #64 | Worker validates the write tag; broker resolves it and checks the runtime SHA |
| [0025](0025-cloud-local-feature-parity-and-conversation-reactions.md) | Proposed | Keep cloud and local feature-complete with ephemeral conversation reactions | #64 | One provider-neutral caller; symmetric review/reply operations |
| [0026](0026-stable-reviewsensei-learning-pull-request-identity-and-reconciliation.md) | Proposed | Stable ReviewSensei learning pull-request identity and reconciliation | #97 | Stable learning-PR lifecycle, safe refresh, and proposal provenance |
| [0027](0027-opt-in-app-approvals-for-clean-pull-request-reviews.md) | Superseded | Historical App approvals for clean pull-request reviews | #96 | Clean-review approval policy superseded by ADR 0030 |
| [0028](0028-bounded-review-output-recovery.md) | Proposed | Recover once from invalid provider structure and page GitHub history within response bounds | Not configured | Transactional provider retry and 20-item learning-PR discovery pages |
| [0029](0029-finding-classification-and-lens-presentation.md) | Proposed | Independent severity, fix effort, and lens-aware finding presentation | Not configured | Additive v1 classification metadata and deterministic publisher rendering |
| [0030](0030-gate-app-approvals-on-resolved-review-threads-and-exact-head-review-safety.md) | Superseded | Gate App approvals on resolved review threads and exact-head review safety | not configured | Superseded by ADR 0032. |
| [0031](0031-npm-launcher-and-standalone-platform-packages.md) | Proposed | Thin npx launcher with five native standalone platform packages | #103 | Exact target selection, public-source provenance, protected npm publication, registry readback, and version-forward rollback |
| [0032](0032-blocking-finding-classification-for-approvals.md) | Proposed | Classify blocking findings for approvals | not configured | Explicit blocking controls approval; a shared finalizer ignores open non-blocking and human threads, while unknown ReviewSensei roots fail closed. |
| [0033](0033-protection-and-findings-gates.md) | Proposed | Protection drift and deterministic findings gates | #26, #32 | Read-only ruleset contract, JS/TS CodeQL, SARIF baseline gate |
| [0034](0034-ai-decided-review-thread-resolution.md) | Proposed | Let ReviewSensei decide whether its addressed inline thread can be resolved | not configured | Typed resolve decision with exact-head and ReviewSensei-root guards; a blocking resolution invokes the shared finalizer. |
| [0035](0035-request-changes-for-blocking-findings.md) | Superseded | Request changes for unresolved blocking findings | #86 | Superseded by ADR 0057; enforcement is the head-bound `ReviewSensei` check run and reviews stay `COMMENT`. |
| [0036](0036-learning-lifecycle-diagnostics-and-feedback.md) | Proposed | Learning lifecycle diagnostics and opt-in finding feedback | #41 | Advisory stale/conflict signals; feedback is not trusted review context |
| [0037](0037-symbol-aware-source-context.md) | Proposed | Opt-in deterministic bounded symbol-aware source context from trusted base | #40 | Python AST selector; default remains documents/learnings; #33 evaluation required before default enablement |
| [0038](0038-release-compatibility-manifest.md) | Proposed | Bind workflow, package, schema, and Worker releases in a compatibility manifest | #35 | Exact digests, PyPI/executing-commit identity, canary binding, and audited workflow-channel promotion/rollback |
| [0039](0039-verify-candidate-findings-before-publication.md) | Proposed | Verify candidate findings against snapshot evidence before publication | #37 | Legacy single-pass remains default; confirmed policy publishes only deterministic evidence-backed findings. |
| [0040](0040-community-managed-enterprise-boundary.md) | Proposed | Community / Managed / Enterprise product boundary | #89 | Preserve MIT Community source; official ops ≠ proprietary code; future commercial layer is separate |
| [0041](0041-production-provider-adapters-and-per-stage-profiles.md) | Proposed | Production adapters, per-stage profiles, and shared conformance | #42 | openai-compatible remains the additional production adapter; local runs cannot select remote stage profiles |
| [0042](0042-incremental-reviews-and-finding-lifecycle.md) | Proposed | Incremental reviews and stable finding lifecycle identities | #38 | Coverage modes, fingerprint lifecycle, optional in-memory cache, no omission-as-fixed |
| [0043](0043-structured-run-outcomes-budgets-and-publication-recovery.md) | Proposed | Structured run outcomes, resource budgets, and publication-only recovery | #36 | Machine-readable outcomes, hard admission budgets, publication-only recovery |
| [0044](0044-bounded-large-change-coverage-and-deletion-aware-findings.md) | Proposed | Bounded large-change coverage, deletion-aware locations, and opt-in chunk orchestration | #39 | Per-request limits stay; total-work budgets and explicit coverage outcomes are added. |
| [0045](0045-openrouter-trusted-configuration.md) | Proposed | OpenRouter trusted configuration, CLI profiles, and zero-write diagnostics | #97 | `--provider openrouter`, named profiles, doctor/plan policy summary; workflow wiring in #98 |
| [0046](0046-evidence-based-blocker-admission-and-review-loop-convergence.md) | Proposed | Evidence-based blocker admission and bounded review-loop policy | #136 | C1 contract plus C2 publication wiring; `legacy` unchanged; amended 2026-09-26 |
| [0047](0047-durable-review-session-ledger.md) | Proposed | Durable PR-wide review-session ledger | #136 | Local and GitHub-backed adapters; CAS/expiry; no publication refusal |
| [0048](0048-baseline-aware-verification.md) | Proposed | Baseline-aware verification scope and late-finding classification | #136 | Reuses ADR 0042 plans and related paths; omission is not a fix |
| [0049](0049-automation-admission-and-handoff.md) | Proposed | Enforce PR-wide round admission before inference and publication | #136 | Pause/duplicate/no-progress/continuation; cap never mints approval; amended 2026-09-26 |
| [0050](0050-maintainer-disposition-and-handoff-status.md) | Proposed | Authenticated maintainer commands and non-passing handoff status | #136 | Human dispositions are not verified fixes; skipped is not a handoff; amended 2026-09-26 |
| [0051](0051-sequential-evaluation-and-shadowing.md) | Proposed | Sequential evaluation and observation-only shadowing | #136 | Default publication stays `legacy`; shadow never skips GitHub events |
| [0052](0052-logical-review-transaction-across-analysis-and-publication.md) | Proposed | Logical review transaction across analysis and publication | #146 | F1 logical review transaction and publication recovery; PR223 retry/retention amendment 2026-10-06 |
| [0053](0053-bounded-durable-convergence-history.md) | Proposed | Bounded durable convergence history | #146 F2 | Integrity-covered bounded baseline metadata in the existing session ledger; amended 2026-09-26 |
| [0054](0054-observed-convergence-acceptance-evidence.md) | Proposed | Observed convergence acceptance evidence | #146 F6 | Real internal seams, bounded fixture edges, explicit unknown metrics |
| [0055](0055-merge-focused-default-and-legacy-retirement.md) | Proposed | Make merge-focused the default and retire live legacy selection | #146 F7 | Existing legacy state migrates explicitly; release remains operator-controlled |
| [0056](0056-remove-pr-wide-review-count-caps.md) | Proposed | Remove the PR-wide review count cap | #181 C | Rounds are uncapped; only live causes refuse; counters are diagnostic history |
| [0056](0056-host-fact-placement-and-honest-approval-presentation.md) | Proposed | Host-fact placement and honest approval presentation | #181 D | Conversation resolution is host authority; approval only from an eligible admitted artifact |
| [0057](0057-one-check-run-as-the-single-merge-authority.md) | Proposed | One head-bound `ReviewSensei` check run as the only merge authority, with evidence-bound default approval | #181 F | Review events stay `COMMENT`; required-check setup and stale change-request reconciliation remain administrator/transition work |

| [0073](0073-authenticated-feedback-mutation-grants.md) | Proposed | Authenticate complete human feedback as a distinct session mutation source | #238, #242, #243, #245 | Live numeric actor/source authorization; version-1 compatibility; original-attempt and whole-budget composition remain activation gates |
| [0074](0074-durable-original-attempt-accounting.md) | Superseded by ADR 0076 (GitHub operation record) | Retain original accounting and unknown transitions without renewing an allowance | #238, #240, #242, #245 | Historical only. The live store is the GitHub operation record, not the removed SQLite journal |
| [0075](0075-complete-provider-response-contract.md) | Proposed | Refuse unsafe completion metadata and bind exact qualified adapter endpoints | #238, #244, #245 | Strict library contract remains opt-in; no model qualification, producer adoption or writer activation |
| [0076](0076-pr253-gap-closure-contracts.md) | Proposed | Freeze PR253 context, producer, check, unchanged-file, mixed-coverage, bootstrap and acceptance-store contracts | #238, #253 | Uninterrupted bootstrap only; writers stay opt-in until P1 and maintainer acceptance |
| [0077](0077-explicit-human-file-review.md) | Proposed | Record explicit human review of unsupported binary files without treating AI coverage as complete | #253 | Confirmation is audit; mixed APPROVE waives only the binary blocker |
| [0078](0078-review-sensei-github-split.md) | Proposed | Ship the GitHub Actions runtime as review-sensei-github | User-authorized split | Engine must not import the host; v5 moves only after the hosted package is published |
| [0079](0079-reservation-leak-prevention-and-admission-self-heal.md) | Proposed | Prevent reservation leaks and self-heal at admission | Pending triage | Supersedes ADR 0063's explicit-continue rule; pause is never auto-cleared |
| [0095](0095-pypi-qualified-major-channel.md) | Proposed | Qualify v5 from verified engine and hosted PyPI publication independently of npm | User-requested next-release policy | Preserve signed engine source, provenance, approvals and downstream gates |
| [0105](0105-hosted-only-python-release-sources.md) | Proposed | Bind hosted-only releases to independent verified Python sources with recognized core build-input equivalence | User-requested release scope | No core/npm bump for unchanged core; immutable provenance and fallback safety remain required |

| [0098](0098-operation-local-admitted-inventory-handoff.md) | Proposed | Reuse same-operation admitted inventory context with complete fresh fences | PR #316 composed-publication budget evidence | No response or authority cache; all mutable storage and prose checks remain fresh |

| [0103](0103-bounded-hosted-media-confirmation.md) | Proposed | Compose retained media confirmation within the original hosted budget | User-authorized media command repair | Grouped v1 parts, fresh authority and exact source audit; no limit increase |

## Policy

| [0117](0117-bounded-native-inline-publication-groups.md) | Proposed | Bound complete inline publication with confirmed COMMENT groups and one union-aware authority frame | PR #390 | Full physical walk/caller admission and installed qualification required before activation |


New proposal: [0084 - Lossless packed assessment queue carrier](0084-packed-assessment-queue-carrier.md)
qualifies bounded trusted-library continuation without enabling CLI/Worker writers.

Publication-control ADRs 0017 and 0018 are internal-only and are excluded from
the public publication tree together with the publication workflow and operator
runbook.

Create or update an ADR for changes that affect:

- public APIs, events, schemas, or cross-module contracts
- data model, persistence, migrations, retention, or backfills
- authentication, authorization, secrets, privacy, or security posture
- deployment topology, infrastructure, queues, caching, or operational ownership
- dependency direction, package boundaries, or long-lived architectural patterns
- irreversible or expensive-to-reverse decisions

Use `.project-ai/templates/adr.md.tmpl` as the starter template.
