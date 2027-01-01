import {
  generateOnboardingReceipt, readV6Onboarding, requireV6Admission, v6OnboardingFencesV5, V6_STABLE_CANARY_ID, V6_STABLE_CANARY_REPOSITORY,
} from "../src/v6-onboarding";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it, vi } from "vitest";
import contract from "../../../src/review_sensei/schemas/v6-coordinator-contract.json";
import reviewCommandParity from "../../../tests/fixtures/issue-review-command-parity.json";
import type { WorkerEnv } from "../src/env";
import {
  GitHubApi,
  type IssueCommentsScanOptions,
  type LiveCheckRun,
  type LiveIssueComment,
  type LiveIssueCommentPage,
  type LivePullRequestReview,
  type LivePullRequestReviewComment,
  type PullRequestBinding,
  type RevocationResult,
  type WorkflowRunAttemptInfo,
} from "../src/github-api";
import { resetOidcJwksCacheForTesting, type OidcClaims } from "../src/oidc";
import { TokenBroker } from "../src/token-broker";
import {
  V6_ATTESTATION_HKDF_INFO,
  V6_ATTESTATION_HKDF_SALT,
  V6_ESCROW_HKDF_INFO,
  V6_ESCROW_HKDF_SALT,
  V6_ESCROW_IV_BYTES,
  V6EscrowCrypto,
  canonicalJsonString,
  escapeHtmlCommentJson,
  redactSensitiveText,
  sha256Hex,
} from "../src/v6-escrow-crypto";
import {
  DurableObjectSqlV6CoordinatorStore,
  InMemoryV6CoordinatorStore,
  GitHubV6ProviderAdapter,
  V6_MINTING_STALE_MS,
  V6_RESERVED_STALE_MS,
  V6PrCoordinator,
  V6PrCoordinatorEngine,
  buildCanonicalSlotKey,
  canonicalSlotHost,
  isAllowedFirstPrCapabilities,
  parseAndVerifyPrLedgerMarker,
  serializeV6RouteResponseBody,
  type V6AuditEvent,
  type V6Clock,
  type V6ProviderAdapter,
  type V6RouteResult,
} from "../src/v6-pr-coordinator";
import worker from "../src/worker";

const SIGNING_KEY = "test-v6-signing-key-material-32-bytes";
const WORKFLOW_SHA = "a".repeat(40);
const HEAD_SHA_1 = "1".repeat(40);
const HEAD_SHA_2 = "2".repeat(40);
const HEAD_SHA_3 = "3".repeat(40);
const PILOT_REPO = "acme/pilot-repo";
const NON_PILOT_REPO = "acme/regular-repo";
const WORKFLOW_REF =
  "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6-pilot";

function baseEnv(overrides: Partial<WorkerEnv> = {}): WorkerEnv {
  return {
    GITHUB_APP_ID: "12345",
    GITHUB_APP_PRIVATE_KEY: "unused-by-mock-provider",
    GITHUB_APP_WEBHOOK_SECRET: "whsec",
    PUBLIC_WORKFLOW_TAG: "v5",
    REVIEWSENSEI_SIGNING_KEY: SIGNING_KEY,
    V6_PILOT_REPOSITORIES: PILOT_REPO,
    V6_PILOT_WORKFLOW_REF: WORKFLOW_REF,
    ...overrides,
  };
}

function makeClaims(overrides: Partial<OidcClaims> = {}): OidcClaims {
  return {
    iss: "https://token.actions.githubusercontent.com",
    aud: "sts.reviewsensei.dev",
    exp: 1_795_000_600,
    iat: 1_795_000_000,
    sub: `repo:${PILOT_REPO}:pull_request`,
    jti: "jti-1",
    repository: PILOT_REPO,
    repository_owner: "acme",
    repository_id: 987654321,
    actor: "octocat",
    actor_id: 42,
    event_name: "pull_request",
    workflow: "ReviewSensei v6",
    workflow_ref: `${PILOT_REPO}/.github/workflows/caller.yml@refs/heads/main`,
    workflow_sha: "c".repeat(40),
    job_workflow_ref: WORKFLOW_REF,
    job_workflow_sha: WORKFLOW_SHA,
    ref: "refs/pull/42/merge",
    sha: HEAD_SHA_1,
    run_id: "10001",
    run_number: "1",
    run_attempt: "1",
    runner_environment: "github-hosted",
    ...overrides,
  };
}

class MutableClock implements V6Clock {
  constructor(
    public now = 1_795_000_000_000,
    public trusted = true,
  ) {}

  nowMs(): number {
    return this.now;
  }

  isTrusted(): boolean {
    return this.trusted;
  }
}

interface FakeProviderCalls {
  mints: number;
  revocations: Array<{ token: string }>;
  prReads: number;
  commentReads: number;
  runAttemptReads: number;
  writes: number;
}

class FakeV6Provider implements V6ProviderAdapter {
  readonly calls: FakeProviderCalls = {
    mints: 0,
    revocations: [],
    prReads: 0,
    commentReads: 0,
    commentListReads: 0,
    runAttemptReads: 0,
    writes: 0,
  };

  claimsByToken = new Map<string, OidcClaims>();
  installationId: number | null = 67890;
  repoInfo: { id: number; fork: boolean; default_branch?: string } | null = { id: 987654321, fork: false, default_branch: "main" };
  prBindings = new Map<number, PullRequestBinding | null>();
  runAttempts = new Map<string, WorkflowRunAttemptInfo | null>();
  comments = new Map<number, LiveIssueComment | null>();
  reviews = new Map<number, LivePullRequestReview | null>();
  reviewComments = new Map<number, LivePullRequestReviewComment | null>();
  checkRuns = new Map<number, LiveCheckRun | null>();
  commentsSinceOverride: LiveIssueCommentPage | null = null;
  reviewsCompleteOverride: boolean | null = null;
  reviewCommentsCompleteOverride: boolean | null = null;
  checkRunsCompleteOverride: boolean | null = null;
  issueCommentsSinceArgs: string[] = [];
  issueCommentsSinceOptions: Array<IssueCommentsScanOptions | undefined> = [];
  readOnlyTokenScopes: Array<string | undefined> = [];
  checkRunTokens: string[] = [];
  mintedPermissionsHistory: Array<Record<string, "read" | "write">> = [];
  commentCreatedAtMs = new Map<number, number>();
  botLogin = "reviewsensei[bot]";
  maintainerActorResult: boolean | Error = true;
  verifyReadOnlyRescanResult = true;
  mintQueue: Array<() => Promise<{ token: string; permissions: Record<string, string>; expiresAt: string; expiresAtMs: number }>> = [];
  revokeQueue: Array<(token: string) => Promise<RevocationResult>> = [];
  prReadHook: ((pr: number) => Promise<void>) | undefined;
  private tokenSeq = 0;

  constructor(private readonly clock: MutableClock) {
    this.prBindings.set(42, {
      head_sha: HEAD_SHA_1,
      base_repo_id: 987654321,
      state: "open",
      head_repo_id: 987654321,
      is_fork_pr: false,
    });
    this.prBindings.set(43, {
      head_sha: HEAD_SHA_1,
      base_repo_id: 987654321,
      state: "open",
      head_repo_id: 987654321,
      is_fork_pr: false,
    });
  }

  registerOidc(token: string, claims: OidcClaims): string {
    this.claimsByToken.set(token, claims);
    return token;
  }

  async verifyOidc(token: string): Promise<OidcClaims> {
    const found = this.claimsByToken.get(token);
    if (!found) {
      throw new Error("oidc_signature_invalid");
    }
    return found;
  }

  async appBotLogin(): Promise<string> {
    return this.botLogin;
  }

  async verifyMaintainerActor(): Promise<boolean> {
    if (this.maintainerActorResult instanceof Error) {
      throw this.maintainerActorResult;
    }
    return this.maintainerActorResult;
  }

  async verifyReadOnlyRescan(): Promise<boolean> {
    return this.verifyReadOnlyRescanResult;
  }

  async installationFor(): Promise<number | null> {
    return this.installationId;
  }

  async readOnlyToken(
    _installationId: number,
    _repository: string,
    scope?: "status" | "actions" | "checks",
  ): Promise<string> {
    this.readOnlyTokenScopes.push(scope);
    return scope === "checks"
      ? "ghs_internal_checks_readonly_never_disclosed"
      : "ghs_internal_readonly_never_disclosed";
  }

  async repositoryInfo(): Promise<{ id: number; fork: boolean } | null> {
    return this.repoInfo;
  }

  async pullRequestBinding(_repo: string, pullRequest: number): Promise<PullRequestBinding | null> {
    this.calls.prReads += 1;
    if (this.prReadHook) {
      await this.prReadHook(pullRequest);
    }
    return this.prBindings.get(pullRequest) ?? null;
  }

  async workflowRunAttempt(
    _repo: string,
    runId: string,
    attempt: string,
  ): Promise<WorkflowRunAttemptInfo | null> {
    this.calls.runAttemptReads += 1;
    const key = `${runId}:${attempt}`;
    if (this.runAttempts.has(key)) {
      return this.runAttempts.get(key) ?? null;
    }
    return {
      run_id: runId,
      run_attempt: Number(attempt),
      status: "in_progress",
      conclusion: null,
      head_sha: HEAD_SHA_1,
    };
  }

  async issueComment(
    _repo: string,
    _pullRequest: number,
    commentId: number,
  ): Promise<LiveIssueComment | null> {
    this.calls.commentReads += 1;
    return this.comments.get(commentId) ?? null;
  }

  async issueCommentsSince(
    _repo: string,
    _pullRequest: number,
    sinceIso: string,
    _token: string,
    options?: IssueCommentsScanOptions,
  ): Promise<LiveIssueCommentPage> {
    this.calls.commentListReads += 1;
    this.issueCommentsSinceArgs.push(sinceIso);
    this.issueCommentsSinceOptions.push(options);
    if (this.commentsSinceOverride !== null) {
      return this.commentsSinceOverride;
    }
    const sinceMs = Date.parse(sinceIso);
    const list: LiveIssueComment[] = [];
    for (const [id, comment] of this.comments.entries()) {
      if (comment !== null) {
        const createdAtMs = this.commentCreatedAtMs.get(id);
        if (createdAtMs !== undefined && Number.isFinite(sinceMs) && createdAtMs < sinceMs) {
          continue;
        }
        list.push({ ...comment, id });
      }
    }
    return { comments: list, truncated: false };
  }

  async pullRequestReview(
    _repo: string,
    _pullRequest: number,
    reviewId: number,
  ): Promise<LivePullRequestReview | null> {
    return this.reviews.get(reviewId) ?? null;
  }

  async pullRequestReviews(): Promise<{ reviews: LivePullRequestReview[]; complete: boolean }> {
    if (this.reviewsCompleteOverride === false) {
      return { reviews: [], complete: false };
    }
    const list: LivePullRequestReview[] = [];
    for (const [id, review] of this.reviews.entries()) {
      if (review !== null) {
        list.push({ ...review, id });
      }
    }
    return { reviews: list, complete: true };
  }

  async pullRequestReviewComment(
    _repo: string,
    _pullRequest: number,
    commentId: number,
  ): Promise<LivePullRequestReviewComment | null> {
    return this.reviewComments.get(commentId) ?? null;
  }

  async pullRequestReviewComments(): Promise<{
    comments: LivePullRequestReviewComment[];
    complete: boolean;
  }> {
    if (this.reviewCommentsCompleteOverride === false) {
      return { comments: [], complete: false };
    }
    const list: LivePullRequestReviewComment[] = [];
    for (const [id, comment] of this.reviewComments.entries()) {
      if (comment !== null) {
        list.push({ ...comment, id });
      }
    }
    return { comments: list, complete: true };
  }

  async checkRun(_repo: string, checkRunId: number, token: string): Promise<LiveCheckRun | null> {
    this.checkRunTokens.push(token);
    return this.checkRuns.get(checkRunId) ?? null;
  }

  async commitCheckRuns(
    _repo: string,
    headSha: string,
    token: string,
  ): Promise<{ checkRuns: LiveCheckRun[]; complete: boolean }> {
    this.checkRunTokens.push(token);
    if (this.checkRunsCompleteOverride === false) {
      return { checkRuns: [], complete: false };
    }
    const list: LiveCheckRun[] = [];
    for (const [id, run] of this.checkRuns.entries()) {
      if (run !== null && run.head_sha === headSha) {
        list.push({ ...run, id });
      }
    }
    return { checkRuns: list, complete: true };
  }

  async mintInstallationToken(
    _installationId: number,
    _repository: string,
    permissions: Record<string, "read" | "write">,
  ) {
    this.calls.mints += 1;
    this.mintedPermissionsHistory.push({ ...permissions });
    const scripted = this.mintQueue.shift();
    if (scripted) {
      return scripted();
    }
    this.tokenSeq += 1;
    const expiresAtMs = this.clock.nowMs() + 3_600_000;
    return {
      token: `ghs_minted_secret_token_${this.tokenSeq}`,
      permissions: { metadata: "read", ...permissions },
      expiresAt: new Date(expiresAtMs).toISOString(),
      expiresAtMs,
    };
  }

  async revokeInstallationToken(token: string): Promise<RevocationResult> {
    this.calls.revocations.push({ token });
    const scripted = this.revokeQueue.shift();
    if (scripted) {
      return scripted(token);
    }
    return {
      status: 204,
      kind: "http_204",
      retryAfterSeconds: null,
      rateLimitResetEpoch: null,
      isRateLimit: false,
    };
  }
}

function createHarness(envOverrides: Partial<WorkerEnv> = {}) {
  const env = baseEnv(envOverrides);
  const clock = new MutableClock();
  const store = new InMemoryV6CoordinatorStore();
  const provider = new FakeV6Provider(clock);
  const auditEvents: V6AuditEvent[] = [];
  let resSeq = 0;

  const makeEngine = () =>
    new V6PrCoordinatorEngine({
      store,
      provider,
      clock,
      sleep: async (ms) => {
        clock.now += ms;
      },
      audit: {
        emit(event) {
          auditEvents.push(event);
        },
      },
      generateReservationId: () => {
        resSeq += 1;
        return `res-${resSeq}`;
      },
    });

  const engine = makeEngine();
  provider.registerOidc("oidc-run-1", makeClaims({ run_id: "10001", run_attempt: "1" }));
  provider.registerOidc("oidc-run-1-att2", makeClaims({ run_id: "10001", run_attempt: "2" }));
  provider.registerOidc("oidc-run-2", makeClaims({ run_id: "20002", run_attempt: "1" }));

  const slotKey42 = buildCanonicalSlotKey({
    host: "github.com",
    appId: 12345,
    installationId: 67890,
    baseRepoId: 987654321,
    pullRequest: 42,
  });

  return { env, clock, store, provider, engine, makeEngine, auditEvents, slotKey42 };
}

async function buildLedgerComment(
  crypto: V6EscrowCrypto,
  payload: Record<string, unknown>,
  login = "reviewsensei[bot]",
  userType = "Bot",
): Promise<LiveIssueComment> {
  const canonical = canonicalJsonString(payload);
  const sha = await sha256Hex(canonical);
  const encoded = escapeHtmlCommentJson(canonical);
  return {
    id: 9001,
    body: `<!-- reviewsensei:v6:record sha256=${sha} payload=${encoded} -->`,
    login,
    userType,
    association: "NONE",
  };
}

function assertZeroPlaintextSecrets(
  store: InMemoryV6CoordinatorStore,
  auditEvents: V6AuditEvent[],
  disclosedTokens: string[],
  nonAuthorizedResponses: Array<V6RouteResult | { status: number; body: unknown; headers?: Record<string, string> }> = [],
): void {
  const serializedStore = JSON.stringify(store.snapshot());
  const serializedAudit = JSON.stringify(auditEvents);
  for (const tok of disclosedTokens) {
    expect(serializedStore).not.toContain(tok);
    expect(serializedAudit).not.toContain(tok);
  }
  expect(serializedStore).not.toContain("ghs_");
  expect(serializedAudit).not.toContain("ghs_");
  expect(serializedStore).not.toContain("oidc-");
  expect(serializedAudit).not.toContain("oidc-");
  for (const res of nonAuthorizedResponses) {
    const serializedRes = JSON.stringify({
      status: res.status,
      body: res.body,
      headers: "headers" in res ? res.headers ?? {} : {},
    });
    for (const tok of disclosedTokens) {
      expect(serializedRes).not.toContain(tok);
    }
    expect(serializedRes).not.toContain("ghs_");
    expect(serializedRes).not.toContain("ghp_");
    expect(serializedRes).not.toContain("Bearer ");
    expect(serializedRes).not.toContain("oidc-");
  }
  for (const slot of Object.values(store.snapshot())) {
    for (const banned of contract.coordinator_storage.never_keep_fields) {
      expect(slot).not.toHaveProperty(banned);
    }
  }
}

afterEach(() => {
  vi.restoreAllMocks();
  resetOidcJwksCacheForTesting();
});

describe("v6 escrow crypto & redaction", () => {
  it("fails closed on missing or whitespace signing key", () => {
    expect(() => new V6EscrowCrypto(undefined)).toThrow("configuration_unavailable");
    expect(() => new V6EscrowCrypto("")).toThrow("configuration_unavailable");
    expect(() => new V6EscrowCrypto("   ")).toThrow("configuration_unavailable");
  });

  it("matches frozen HKDF constants, uses fresh 12-byte IVs, and enforces AAD & key separation", async () => {
    expect(V6_ESCROW_HKDF_SALT).toBe(contract.coordinator_storage.escrow.hkdf_salt);
    expect(V6_ESCROW_HKDF_INFO).toBe(contract.coordinator_storage.escrow.hkdf_info);
    expect(V6_ESCROW_IV_BYTES).toBe(contract.coordinator_storage.escrow.iv_bytes);
    expect(V6_ATTESTATION_HKDF_SALT).toBe(
      contract.coordinator_storage.owner_attestation.hkdf_salt,
    );
    expect(V6_ATTESTATION_HKDF_INFO).toBe(
      contract.coordinator_storage.owner_attestation.hkdf_info,
    );

    const cryptoA = new V6EscrowCrypto(SIGNING_KEY);
    const cryptoRotated = new V6EscrowCrypto("rotated-signing-key-material-32-bytes");
    const aad = {
      slot_key: "v6-pr:github.com:12345:67890:987654321:42",
      generation: 1,
      reservation_id: "res-1",
    };

    const sealed1 = await cryptoA.sealToken("ghs_token_abc", aad);
    const sealed2 = await cryptoA.sealToken("ghs_token_abc", aad);
    expect(sealed1.iv_b64).not.toBe(sealed2.iv_b64);
    expect(Buffer.from(sealed1.iv_b64, "base64").byteLength).toBe(12);
    await expect(cryptoA.unsealToken(sealed1, aad)).resolves.toBe("ghs_token_abc");

    await expect(
      cryptoA.unsealToken(sealed1, { ...aad, generation: 2 }),
    ).rejects.toThrow("v6_lease_escrow_lost");
    await expect(
      cryptoA.unsealToken(sealed1, { ...aad, reservation_id: "res-2" }),
    ).rejects.toThrow("v6_lease_escrow_lost");
    await expect(cryptoRotated.unsealToken(sealed1, aad)).rejects.toThrow(
      "v6_lease_escrow_lost",
    );

    const tuple = {
      slot_key: aad.slot_key,
      generation: 1,
      lease_epoch: 1,
      reservation_id: "res-1",
      run_id: "10001",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_1,
      workflow_sha: WORKFLOW_SHA,
    };
    const mac = await cryptoA.signOwnerAttestation(tuple);
    expect(mac).toMatch(/^[0-9a-f]{64}$/);
    await expect(cryptoA.verifyOwnerAttestation(tuple, mac)).resolves.toBe(true);
    await expect(
      cryptoA.verifyOwnerAttestation({ ...tuple, run_attempt: 2 }, mac),
    ).resolves.toBe(false);
    await expect(cryptoRotated.verifyOwnerAttestation(tuple, mac)).resolves.toBe(false);
  });

  it("redacts tokens, bearer headers, JWTs, and token query params", () => {
    const raw =
      "failed Authorization: Bearer ghs_secret12345 and ghp_personal98765 jwt=eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig_part_here https://example.test/cb?token=abc123&ok=1&access_token=xyz999";
    const redacted = redactSensitiveText(raw);
    expect(redacted).not.toContain("ghs_secret12345");
    expect(redacted).not.toContain("ghp_personal98765");
    expect(redacted).not.toContain("eyJhbGciOiJSUzI1NiJ9");
    expect(redacted).not.toContain("abc123");
    expect(redacted).not.toContain("xyz999");
    expect(redacted).toContain("ok=1");
  });
});

describe("v6 PR coordinator Phase 4 matrix", () => {
  it("canonicalizes slot hosts and rejects wrong head/repo/workflow/fork before mint", async () => {
    expect(canonicalSlotHost("https://api.github.com")).toBe("github.com");
    expect(canonicalSlotHost("https://api.github.example.com:8443/api/v3")).toBe(
      "api.github.example.com",
    );
    expect(canonicalSlotHost("https://GHE-01.Internal/api/v3")).toBe("ghe-01.internal");

    const { env, engine, provider, store, auditEvents } = createHarness();

    // Wrong head
    const wrongHead = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_2,
      capabilities: ["review_publish"],
    });
    expect(wrongHead.status).toBe(409);
    expect(wrongHead.body.diagnostic).toMatchObject({ code: "v6_lease_head_changed" });

    // Non-pilot repo
    provider.registerOidc(
      "oidc-nonpilot",
      makeClaims({ repository: NON_PILOT_REPO, repository_owner: "acme" }),
    );
    const nonPilot = await engine.handleAcquire(env, {
      oidc_token: "oidc-nonpilot",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(nonPilot.status).toBe(403);
    expect(nonPilot.body.diagnostic).toMatchObject({ code: "v6_lease_unauthorized_tuple" });

    // Wrong workflow ref
    provider.registerOidc(
      "oidc-badwf",
      makeClaims({ job_workflow_ref: "attacker/repo/.github/workflows/x.yml@refs/tags/v6" }),
    );
    const badWf = await engine.handleAcquire(env, {
      oidc_token: "oidc-badwf",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(badWf.status).toBe(403);
    expect(badWf.body.diagnostic).toMatchObject({ code: "v6_lease_unauthorized_tuple" });

    // Fork PR rejected before mint
    provider.prBindings.set(42, {
      head_sha: HEAD_SHA_1,
      base_repo_id: 987654321,
      state: "open",
      draft: false,
      head_repo_id: 555555,
      is_fork_pr: true,
    });
    const forkPr = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(forkPr.status).toBe(403);
    expect(forkPr.body.diagnostic).toMatchObject({ code: "v6_lease_unauthorized_tuple" });

    expect(provider.calls.mints).toBe(0);
    assertZeroPlaintextSecrets(store, auditEvents, [], [wrongHead, nonPilot, badWf, forkPr]);
  });

  it("attests only the current in-progress run that holds the active slot", async () => {
    const { env, engine, provider, store, slotKey42 } = createHarness();
    const status = { oidc_token: "oidc-run-1", pull_request: 42, slot_key: slotKey42 };
    const verify = { ...status, verify_active_run: true };
    const acquire = await engine.handleAcquire(env, {
      oidc_token: status.oidc_token, pull_request: 42, head_sha: HEAD_SHA_1, capabilities: ["review_publish"],
    });
    expect(acquire.status).toBe(200);
    const slot = await store.getSlot(slotKey42);
    const lookup = vi.spyOn(provider, "workflowRunAttempt");
    expect((await engine.handleStatus(env, status)).body).not.toHaveProperty("active_run_status");
    expect(lookup).not.toHaveBeenCalled();
    expect((await engine.handleStatus(env, verify)).body).toMatchObject({
      state: "ACTIVE", owner_run_id: "10001", owner_run_attempt: 1, active_run_status: "in_progress",
    });
    expect(lookup).toHaveBeenCalledWith(PILOT_REPO, "10001", "1", "ghs_internal_readonly_never_disclosed", "current");
    expect(provider.readOnlyTokenScopes.at(-1)).toBe("actions");
    expect(provider.mintedPermissionsHistory).toEqual([{ contents: "read", pull_requests: "write" }]);
    expect((await engine.handleStatus(env, { ...verify, oidc_token: "oidc-run-2" })).status).toBe(403);
    const active = { run_id: "10001", run_attempt: 1, status: "in_progress", conclusion: null, head_sha: HEAD_SHA_1 };
    provider.runAttempts.set("10001:1", { ...active, status: "queued" });
    expect((await engine.handleStatus(env, verify)).body).toMatchObject({
      state: "ACTIVE", owner_run_id: "10001", owner_run_attempt: 1, active_run_status: "queued",
    });
    for (const invalid of [
      null,
      { ...active, run_attempt: 2 },
      { ...active, status: "completed", conclusion: "success" },
      { ...active, status: "queued", conclusion: "cancelled" },
      { ...active, status: "waiting" },
    ]) {
      provider.runAttempts.set("10001:1", invalid);
      const denied = await engine.handleStatus(env, verify);
      expect(denied.status).toBe(403);
      expect(denied.body).not.toHaveProperty("active_run_status");
    }
    expect(await store.getSlot(slotKey42)).toEqual(slot);
  });

  it.each([400, 401, 403, 404, 422, 429])(
    "keeps the first owner generation available after pre-mint validation and a refused mint (%i)",
    async (status) => {
      const { env, engine, makeEngine, provider, store, slotKey42 } = createHarness();
      const request = {
        oidc_token: "oidc-run-1", pull_request: 42, head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      };
      const stale = await engine.handleAcquire(env, { ...request, head_sha: HEAD_SHA_2 });
      expect(stale.body.diagnostic).toMatchObject({ code: "v6_lease_head_changed" });
      expect(provider.calls.mints).toBe(0);
      expect(await store.getSlot(slotKey42)).toMatchObject({
        state: "IDLE",
        generation: 1,
        lease_epoch: 1,
        unissued_predecessor: { lease_epoch: 0, head_sha: null },
      });

      provider.mintQueue.push(async () => { throw new Error(`github_capability_issue_failed_${status}`); });
      const refused = await makeEngine().handleAcquire(env, request);
      expect(refused.status).toBe(status === 429 ? 429 : 403);
      expect(refused.body.slot_state).toBe("IDLE");
      expect(refused.body).not.toHaveProperty("token");
      expect(await store.getSlot(slotKey42)).toMatchObject({
        state: "IDLE",
        generation: 1,
        lease_epoch: 2,
        unissued_predecessor: { lease_epoch: 0, head_sha: null },
      });

      const retry = await makeEngine().handleAcquire(env, request);
      expect(retry.status).toBe(200);
      expect(retry.body).toMatchObject({ state: "ACTIVE", generation: 1, lease_epoch: 3 });
      expect(provider.calls.mints).toBe(2);
    },
  );

  it.each(["github_capability_issue_failed_503", "broker_upstream_timeout", "github_capability_response_invalid"])(
    "keeps a possibly issued mint in reconciliation (%s)",
    async (error) => {
      const { env, engine, makeEngine, provider, store, slotKey42 } = createHarness();
      const request = {
        oidc_token: "oidc-run-1", pull_request: 42, head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      };
      provider.mintQueue.push(async () => { throw new Error(error); });
      const uncertain = await engine.handleAcquire(env, request);
      expect(uncertain.body.diagnostic).toMatchObject({ code: "v6_lease_mint_uncertain" });
      const blocked = await makeEngine().handleAcquire(env, request);
      expect(blocked.status).toBe(409);
      expect(blocked.body).not.toHaveProperty("token");
      expect(await store.getSlot(slotKey42)).toMatchObject({
        state: "RECONCILING", generation: 1, token_cleared: false, token_expires_at_ms: null,
      });
      expect(provider.calls.mints).toBe(1);
    },
  );

  it.each([1, 2])("retains only a known fence after an unanchored replacement is rate limited (generation %i)", async (generation) => {
    const { env, clock, makeEngine, provider, store, slotKey42 } = createHarness();
    await store.putSlot({
      slot_key: slotKey42, state: "RESERVED", generation, lease_epoch: generation,
      reservation_id: "interrupted", owner_run_id: "10001", owner_run_attempt: 1,
      owner_head_sha: HEAD_SHA_1, owner_workflow_sha: WORKFLOW_SHA, owner_job: "ReviewSensei v6",
      owner_comment_id: null, owner_record_sha256: null, acquired_at_ms: null,
      token_expires_at_ms: null, token_cleared: false, clock_margin_ms: 300_000,
      encrypted_escrow: null, last_reason_code: null, updated_at_ms: clock.now - V6_RESERVED_STALE_MS,
    });
    const request = {
      oidc_token: "oidc-run-1", pull_request: 42, head_sha: HEAD_SHA_1, capabilities: ["review_publish"],
    };
    provider.mintQueue.push(async () => { throw new Error("github_capability_issue_failed_429"); });
    const refused = await makeEngine().handleAcquire(env, request);
    expect(refused.status).toBe(429);
    const idle = await store.getSlot(slotKey42);
    expect(idle).toMatchObject({
      state: "IDLE", generation, lease_epoch: generation + 1, reservation_id: null,
      unissued_predecessor: generation === 1 ? { lease_epoch: 0, head_sha: null } : null,
    });
    const retry = await makeEngine().handleAcquire(env, request);
    if (generation === 1) {
      expect(retry.status).toBe(200);
      expect(retry.body).toMatchObject({ state: "ACTIVE", generation: 1, lease_epoch: 3 });
    } else {
      expect(retry.status).toBe(409);
      expect(retry.body.diagnostic).toMatchObject({ code: "v6_lease_slot_continuity_unproved" });
      expect(await store.getSlot(slotKey42)).toEqual(idle);
      expect(provider.calls.mints).toBe(1);
    }
  });

  it.each(["omitted", "supplied before refusal", "supplied on retry", "legacy cached"])(
    "preserves the issued predecessor fence across a refusal (%s)",
    async (anchor) => {
      const { env, engine, makeEngine, provider, store, slotKey42 } = createHarness();
      const request = {
        oidc_token: "oidc-run-1", pull_request: 42, head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      };
      const grant = await engine.handleAcquire(env, request);
      expect(grant.status).toBe(200);
      const owner = await buildLedgerComment(new V6EscrowCrypto(SIGNING_KEY), {
        schema: "reviewsensei:v6:owner:v1", record_id: "owner-1", operation_id: "op-1",
        slot_key: slotKey42, generation: 1, lease_epoch: 1, reservation_id: grant.body.reservation_id,
        run_id: "10001", run_attempt: 1, pr_head_sha: HEAD_SHA_1, workflow_sha: WORKFLOW_SHA,
        acquired_at: "2026-11-27T00:00:00Z", expires_at: "2026-11-27T01:00:00Z",
        coordinator_attestation_mac: grant.body.coordinator_attestation_mac,
      });
      if (anchor !== "omitted") provider.comments.set(owner.id, owner);
      const release = await engine.handleRelease(env, {
        oidc_token: request.oidc_token, slot_key: slotKey42, generation: 1, lease_epoch: 1,
        reservation_id: grant.body.reservation_id,
      });
      expect(release.status).toBe(200);
      const reconciled = await engine.handleCompleteReconcile(env, {
        oidc_token: request.oidc_token, slot_key: slotKey42, generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 1, intent_resolutions: [],
          ...(anchor === "legacy cached" && { old_owner_comment_id: owner.id }),
        },
      });
      expect(reconciled.status).toBe(200);
      expect((await store.getSlot(slotKey42))?.owner_comment_id).toBe(anchor === "legacy cached" ? owner.id : null);

      provider.prBindings.set(42, { ...provider.prBindings.get(42)!, head_sha: HEAD_SHA_2 });
      const next = { ...request, oidc_token: "oidc-run-2", head_sha: HEAD_SHA_2 };
      provider.mintQueue.push(async () => { throw new Error("github_capability_issue_failed_422"); });
      const refused = await engine.handleAcquire(env, {
        ...next, ...((anchor === "supplied before refusal" || anchor === "legacy cached") &&
          { predecessor_anchor_comment_id: owner.id }),
      });
      expect(refused.status).toBe(403);
      expect(await store.getSlot(slotKey42)).toMatchObject({
        state: "IDLE", generation: 2, lease_epoch: 2, reservation_id: null,
        unissued_predecessor: { lease_epoch: 1, head_sha: HEAD_SHA_1 },
      });
      if (anchor === "omitted") {
        const refusedWithFence = (await store.getSlot(slotKey42))!;
        await store.putSlot({ ...refusedWithFence, unissued_predecessor: null });
        const legacyWithoutAnchor = await store.getSlot(slotKey42);
        provider.comments.set(owner.id, owner);
        const denied = await makeEngine().handleAcquire(env, {
          ...next,
          predecessor_anchor_comment_id: owner.id,
        });
        expect(denied.status).toBe(409);
        expect(denied.body.diagnostic).toMatchObject({ code: "v6_lease_slot_continuity_unproved" });
        expect(await store.getSlot(slotKey42)).toEqual(legacyWithoutAnchor);
        provider.comments.delete(owner.id);
        await store.putSlot(refusedWithFence);
      }
      if (anchor === "legacy cached") {
        // A pre-migration IDLE row with a definite refusal and a pinned owner.
        await store.putSlot({ ...(await store.getSlot(slotKey42))!, unissued_predecessor: null });
      }
      if (anchor === "supplied before refusal" || anchor === "legacy cached") {
        const idle = await store.getSlot(slotKey42);
        const other = await makeEngine().handleAcquire(env, { ...next, predecessor_anchor_comment_id: owner.id + 1 });
        expect(other.status).toBe(409);
        expect(other.body.diagnostic).toMatchObject({ code: "v6_lease_slot_continuity_unproved" });
        expect(await store.getSlot(slotKey42)).toEqual(idle);
        expect(provider.calls.mints).toBe(2);
        provider.comments.delete(owner.id);
        const unavailable = await makeEngine().handleAcquire(env, next);
        expect(unavailable.body.diagnostic).toMatchObject({ code: "v6_lease_slot_continuity_unproved" });
        expect(provider.calls.mints).toBe(2);
        provider.comments.set(owner.id, owner);
      }
      const retry = await makeEngine().handleAcquire(env, {
        ...next,
        ...((anchor === "supplied on retry" || anchor === "legacy cached") && {
          predecessor_anchor_comment_id: owner.id,
        }),
      });
      expect(retry.status).toBe(200);
      expect(retry.body).toMatchObject({
        state: "ACTIVE", generation: 2, lease_epoch: anchor === "supplied before refusal" ? 4 : 3,
      });
    },
  );

  it("keeps an inherited reconciliation anchor out of the next writer's fence", async () => {
    const { env, engine, makeEngine, provider, slotKey42 } = createHarness();
    const request = {
      oidc_token: "oidc-run-1", pull_request: 42, head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    };
    for (const generation of [1, 2]) {
      const grant = await engine.handleAcquire(env, request);
      expect(grant.body).toMatchObject({ state: "ACTIVE", generation, lease_epoch: generation });
      const id = 9000 + generation;
      const owner = await buildLedgerComment(new V6EscrowCrypto(SIGNING_KEY), {
        schema: "reviewsensei:v6:owner:v1", record_id: `owner-${generation}`, operation_id: `op-${generation}`,
        slot_key: slotKey42, generation, lease_epoch: generation, reservation_id: grant.body.reservation_id,
        run_id: "10001", run_attempt: 1, pr_head_sha: HEAD_SHA_1, workflow_sha: WORKFLOW_SHA,
        acquired_at: "2026-11-27T00:00:00Z", expires_at: "2026-11-27T01:00:00Z",
        coordinator_attestation_mac: grant.body.coordinator_attestation_mac,
      });
      provider.comments.set(id, { ...owner, id });
      const release = await engine.handleRelease(env, {
        oidc_token: request.oidc_token, slot_key: slotKey42, generation, lease_epoch: generation,
        reservation_id: grant.body.reservation_id,
      });
      expect(release.status).toBe(200);
      const reconciled = await engine.handleCompleteReconcile(env, {
        oidc_token: request.oidc_token, slot_key: slotKey42, generation, reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: generation, intent_resolutions: [],
          ...(generation === 1 && { old_owner_comment_id: id }),
        },
      });
      expect(reconciled.status).toBe(200);
    }
    provider.mintQueue.push(async () => { throw new Error("github_capability_issue_failed_422"); });
    const refused = await engine.handleAcquire(env, request);
    expect(refused.status).toBe(403);
    const retry = await makeEngine().handleAcquire(env, { ...request, predecessor_anchor_comment_id: 9002 });
    expect(retry.body).toMatchObject({ state: "ACTIVE", generation: 3, lease_epoch: 4 });
  });

  it("preserves predecessor fence when a replaced RESERVED crash hits a definitive mint refusal", async () => {
    const { env, clock, engine, makeEngine, provider, store, slotKey42 } = createHarness();
    const request = {
      oidc_token: "oidc-run-1", pull_request: 42, head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    };
    const grant = await engine.handleAcquire(env, request);
    expect(grant.status).toBe(200);
    const owner = await buildLedgerComment(new V6EscrowCrypto(SIGNING_KEY), {
      schema: "reviewsensei:v6:owner:v1", record_id: "owner-1", operation_id: "op-1",
      slot_key: slotKey42, generation: 1, lease_epoch: 1, reservation_id: grant.body.reservation_id,
      run_id: "10001", run_attempt: 1, pr_head_sha: HEAD_SHA_1, workflow_sha: WORKFLOW_SHA,
      acquired_at: "2026-11-27T00:00:00Z", expires_at: "2026-11-27T01:00:00Z",
      coordinator_attestation_mac: grant.body.coordinator_attestation_mac,
    });
    provider.comments.set(owner.id, owner);
    const release = await engine.handleRelease(env, {
      oidc_token: request.oidc_token, slot_key: slotKey42, generation: 1, lease_epoch: 1,
      reservation_id: grant.body.reservation_id,
    });
    expect(release.status).toBe(200);
    const reconciled = await engine.handleCompleteReconcile(env, {
      oidc_token: request.oidc_token, slot_key: slotKey42, generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: { old_generation: 1, intent_resolutions: [], old_owner_comment_id: owner.id },
    });
    expect(reconciled.status).toBe(200);

    // Simulate an abandoned RESERVED row left behind by a crashed run before minting.
    provider.prBindings.set(42, { ...provider.prBindings.get(42)!, head_sha: HEAD_SHA_2 });
    const now = clock.nowMs();
    await store.putSlot({
      ...(await store.getSlot(slotKey42))!,
      state: "RESERVED",
      generation: 2,
      lease_epoch: 2,
      reservation_id: "crashed-res-2",
      owner_run_id: "10001",
      owner_run_attempt: 1,
      owner_head_sha: HEAD_SHA_2,
      updated_at_ms: now,
    });
    clock.now += V6_RESERVED_STALE_MS;
    provider.mintQueue.push(async () => { throw new Error("github_capability_issue_failed_422"); });
    const refused = await makeEngine().handleAcquire(env, {
      ...request, head_sha: HEAD_SHA_2, predecessor_anchor_comment_id: owner.id,
    });
    expect(refused.status).toBe(403);
    expect(await store.getSlot(slotKey42)).toMatchObject({
      state: "IDLE",
      generation: 2,
      lease_epoch: 3,
      reservation_id: null,
      unissued_predecessor: { lease_epoch: 1, head_sha: HEAD_SHA_1 },
    });

    const retry = await makeEngine().handleAcquire(env, {
      ...request, head_sha: HEAD_SHA_2, predecessor_anchor_comment_id: owner.id,
    });
    expect(retry.status).toBe(200);
    expect(retry.body).toMatchObject({ state: "ACTIVE", generation: 2, lease_epoch: 4 });
  });

  it("reserves one read-only analysis for the active run on a different live head without granting a writer", async () => {
    const { env, engine, provider, store, slotKey42 } = createHarness();
    await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1", pull_request: 42, head_sha: HEAD_SHA_1, capabilities: ["review_publish"],
    });
    const active = (await store.getSlot(slotKey42))!;
    const claim = { oidc_token: "oidc-run-2", slot_key: slotKey42, generation: active.generation,
      lease_epoch: active.lease_epoch, head_sha: HEAD_SHA_2 };
    const binding = provider.prBindings.get(42)!;
    provider.prBindings.set(42, { ...binding, head_sha: HEAD_SHA_2 });
    const run = { run_id: "20002", run_attempt: 1, status: "in_progress", conclusion: null, head_sha: HEAD_SHA_2 };
    provider.runAttempts.set("20002:1", run);
    expect((await engine.handleClaimAnalysis(env, claim)).status).toBe(409);
    const held = { ...active, state: "HOLD" as const, token_cleared: true, encrypted_escrow: null, token_expires_at_ms: null };
    await store.putSlot(held);
    expect((await engine.handleClaimAnalysis(env, { ...claim, generation: active.generation + 1 })).status).toBe(409);
    for (const invalid of [
      { ...run, head_sha: HEAD_SHA_1 },
      { ...run, status: "completed", conclusion: "success" },
      { ...run, status: "queued", conclusion: "cancelled" },
      { ...run, status: "waiting" },
    ]) {
      provider.runAttempts.set("20002:1", invalid);
      expect((await engine.handleClaimAnalysis(env, claim)).status).toBe(403);
    }
    expect(await store.analysisRun(slotKey42, HEAD_SHA_2)).toBeNull();
    provider.runAttempts.set("20002:1", { ...run, status: "queued" });
    const replies = await Promise.all([engine.handleClaimAnalysis(env, claim), engine.handleClaimAnalysis(env, claim)]);
    expect(replies.map(r => r.body.claimed).sort()).toEqual([false, true]);
    expect(replies.every(r => r.status === 200 && r.body.analysis_run_id === run.run_id && !("token" in r.body))).toBe(true);
    expect(await store.getSlot(slotKey42)).toEqual(held);
    await store.putSlot({ ...held, state: "IDLE" });
    const replay = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-2", pull_request: 42, head_sha: HEAD_SHA_2, capabilities: ["review_publish"],
      operation_id: `v6:987654321:42:${HEAD_SHA_2.slice(0, 12)}:pr_review_publish`,
    });
    expect(replay.body.error).toBe("v6_head_analysis_already_started");
    expect(provider.calls.mints).toBe(1);
    expect(provider.calls.writes).toBe(0);
  });

  it("validates a live unedited maintainer command instead of trusting its supplied ID", async () => {
    const claims = makeClaims({ event_name: "issue_comment" });
    const { head_sha, cases, padded_cases } = reviewCommandParity;
    const source = { author_id: claims.actor_id, author: claims.actor,
      body: `@reviewsensei rescan commit ${head_sha}` };
    const feedbackComment = vi.fn(async () => source);
    const actorRepositoryPermission = vi.fn(async () => ({
      repository_permission: "write", repository_role: "write",
    }));
    const provider = new GitHubV6ProviderAdapter({
      feedbackComment, actorRepositoryPermission,
    } as unknown as GitHubApi);
    const verify = () => provider.verifyReadOnlyRescan(claims, 42, head_sha, 312, "read-token");
    expect(await verify()).toBe(true);
    expect(feedbackComment).toHaveBeenCalledWith(claims.repository, 42, "issue", 312, "read-token", true);
    const paddedCases = padded_cases.map(({ body, characters, fill, suffix = "", full_review }) => ({
      body: body.padEnd(characters - suffix.length, fill) + suffix,
      full_review,
    }));
    for (const { body, full_review } of [...cases, ...paddedCases]) {
      feedbackComment.mockResolvedValueOnce({ ...source, body });
      expect(await verify(), JSON.stringify(body.slice(0, 80))).toBe(full_review);
    }

    for (const invalid of [
      { ...source, author_id: claims.actor_id + 1 },
      { ...source, author: "different-actor" },
      { ...source, body: `@reviewsensei rescan commit ${HEAD_SHA_2}` },
      { ...source, body: `@reviewsensei review commit ${HEAD_SHA_2}` },
    ]) {
      feedbackComment.mockResolvedValueOnce(invalid);
      expect(await verify()).toBe(false);
    }
    actorRepositoryPermission.mockResolvedValueOnce({ repository_permission: "read", repository_role: "read" });
    expect(await verify()).toBe(false);
  });

  it("reserves an authenticated same-head full rescan without opening the write gate", async () => {
    const { env, engine, provider, store, slotKey42 } = createHarness();
    await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1", pull_request: 42, head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    const active = (await store.getSlot(slotKey42))!;
    const held = { ...active, state: "RECONCILING" as const, token_cleared: true,
      encrypted_escrow: null, token_expires_at_ms: null };
    await store.putSlot(held);
    const defaultBranchSha = "d".repeat(40);
    const rescanOidc = makeClaims({ event_name: "issue_comment", ref: "refs/heads/main",
      run_id: "20003", run_attempt: "1", sha: defaultBranchSha });
    provider.registerOidc("oidc-rescan", rescanOidc);
    provider.runAttempts.set("20003:1", { run_id: "20003", run_attempt: 1,
      status: "in_progress", conclusion: null, head_sha: defaultBranchSha });
    let authorized = false;
    const verify = vi.fn(async () => authorized);
    Object.assign(provider, { verifyReadOnlyRescan: verify });
    const claim = { oidc_token: "oidc-rescan", slot_key: slotKey42, generation: held.generation,
      lease_epoch: held.lease_epoch, head_sha: HEAD_SHA_1, rescan_comment_id: 312 };
    expect((await engine.handleClaimAnalysis(env, claim)).status).toBe(403);
    authorized = true;
    expect((await engine.handleClaimAnalysis(env, { ...claim, oidc_token: "oidc-run-2" })).status).toBe(403);
    expect((await engine.handleClaimAnalysis(env, { ...claim, head_sha: defaultBranchSha })).status).toBe(403);
    const livePr = provider.prBindings.get(42)!;
    provider.prBindings.set(42, { ...livePr, head_sha: HEAD_SHA_2 });
    expect((await engine.handleClaimAnalysis(env, claim)).status).toBe(403);
    provider.prBindings.set(42, livePr);
    const run = provider.runAttempts.get("20003:1")!;
    provider.runAttempts.set("20003:1", { ...run, head_sha: HEAD_SHA_1 });
    expect((await engine.handleClaimAnalysis(env, claim)).status).toBe(403);
    provider.runAttempts.set("20003:1", run);
    await store.putSlot({ ...held, token_cleared: false });
    expect((await engine.handleClaimAnalysis(env, claim)).status).toBe(409);
    await store.putSlot({ ...held, token_cleared: true, encrypted_escrow: active.encrypted_escrow });
    expect((await engine.handleClaimAnalysis(env, claim)).status).toBe(409);
    await store.putSlot(held);
    expect(await store.analysisRun(slotKey42, HEAD_SHA_1)).toBeNull();
    const replies = await Promise.all([engine.handleClaimAnalysis(env, claim), engine.handleClaimAnalysis(env, claim)]);
    expect(replies.map(r => r.body.claimed).sort()).toEqual([false, true]);
    expect(replies.every(r => r.status === 200 && !("token" in r.body))).toBe(true);
    expect(verify).toHaveBeenLastCalledWith(rescanOidc, 42, HEAD_SHA_1, 312, expect.any(String));
    expect(await store.getSlot(slotKey42)).toEqual(held);
    expect(provider.calls.mints).toBe(1);
    expect(provider.calls.writes).toBe(0);
  });

  it("reuses active escrowed token for same owner (1 mint) and blocks contenders + separates PRs", async () => {
    const { env, engine, provider, store, auditEvents, slotKey42 } = createHarness();

    const first = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish", "check_publish"],
    });
    expect(first.status).toBe(200);
    expect(first.body.slot_key).toBe(slotKey42);
    expect(first.body.state).toBe("ACTIVE");
    expect(first.body.generation).toBe(1);
    const token1 = first.body.token as string;
    expect(token1).toBe("ghs_minted_secret_token_1");

    // Same requester retries -> reuses escrowed token, 0 extra mints
    const reuse = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish", "check_publish"],
    });
    expect(reuse.status).toBe(200);
    expect(reuse.body.token).toBe(token1);
    expect(provider.calls.mints).toBe(1);

    const unauthorizedResponses: V6RouteResult[] = [];
    // Alternative run & alternative attempt rejected without token disclosure
    for (const badToken of ["oidc-run-2", "oidc-run-1-att2"]) {
      const denied = await engine.handleAcquire(env, {
        oidc_token: badToken,
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      unauthorizedResponses.push(denied);
      expect(denied.status).toBe(409);
      expect(denied.body.diagnostic).toMatchObject({ code: "v6_lease_active_other_owner" });
      expect(denied.body).not.toHaveProperty("token");
    }

    // Separate PR #43 gets independent slot & token; revoking PR #42 leaves PR #43 ACTIVE
    const pr43 = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 43,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(pr43.status).toBe(200);
    expect(pr43.body.token).toBe("ghs_minted_secret_token_2");

    const rel42 = await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: first.body.reservation_id,
    });
    expect(rel42.status).toBe(200);
    expect(rel42.body.state).toBe("RECONCILING");
    expect(rel42.body.token_cleared).toBe(true);

    const rec42 = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 1,
        intent_resolutions: [],
      },
    });
    expect(rec42.status).toBe(200);
    expect(rec42.body.state).toBe("IDLE");

    const status43 = await engine.handleStatus(env, {
      oidc_token: "oidc-run-2",
      pull_request: 43,
    });
    expect(status43.status).toBe(200);
    expect(status43.body.state).toBe("ACTIVE");

    assertZeroPlaintextSecrets(
      store,
      auditEvents,
      [token1, pr43.body.token as string],
      [...unauthorizedResponses, rel42, status43],
    );
  });

  it("excludes contenders during live reservation and mint, and fences a delayed mint", async () => {
    const { env, engine, clock, provider, store, auditEvents, slotKey42 } = createHarness();

    let finishPreflight!: () => void;
    provider.prReadHook = () => {
      provider.prReadHook = undefined;
      return new Promise((resolve) => {
        finishPreflight = resolve;
      });
    };

    let resolveSlowMint!: (val: {
      token: string;
      permissions: Record<string, string>;
      expiresAt: string;
      expiresAtMs: number;
    }) => void;
    provider.mintQueue.push(
      () =>
        new Promise((resolve) => {
          resolveSlowMint = resolve;
        }),
    );

    const contenderA = engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });

    // Even a same-attempt retry past the stale threshold cannot replace a live reservation.
    await vi.waitFor(() => expect(provider.calls.prReads).toBe(1));
    clock.now += V6_RESERVED_STALE_MS;
    const retry = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(retry.status).toBe(409);
    expect(retry.body.slot_state).toBe("RESERVED");
    expect(retry.body).not.toHaveProperty("token");
    expect(provider.calls.mints).toBe(0);
    finishPreflight();
    await vi.waitFor(() => expect(provider.calls.mints).toBe(1));
    clock.now += V6_MINTING_STALE_MS;

    // Simultaneous contender B is refused immediately
    const contenderB = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(contenderB.status).toBe(409);
    expect(contenderB.body.diagnostic).toMatchObject({ code: "v6_lease_reserved" });
    expect(contenderB.body.slot_state).toBe("MINTING");
    expect(contenderB.body).not.toHaveProperty("token");
    expect(provider.calls.mints).toBe(1);

    // Simulate timeout/reconcile fencing the slot while contender A's mint was delayed
    const current = await store.getSlot(slotKey42);
    expect(current?.state).toBe("MINTING");
    await store.putSlot({
      ...current!,
      state: "RECONCILING",
      last_reason_code: "v6_lease_mint_uncertain",
      updated_at_ms: current!.updated_at_ms + 1000,
    });

    // Now delayed mint resolves with a late token: must NOT activate or disclose!
    resolveSlowMint({
      token: "ghs_late_stale_token",
      permissions: { metadata: "read", contents: "read", pull_requests: "write" },
      expiresAt: new Date(1_795_003_600_000).toISOString(),
      expiresAtMs: 1_795_003_600_000,
    });

    const lateResult = await contenderA;
    expect(lateResult.status).toBe(409);
    expect(lateResult.body).not.toHaveProperty("token");
    expect((await store.getSlot(slotKey42))?.state).toBe("RECONCILING");
    expect(provider.calls.revocations).toEqual([{ token: "ghs_late_stale_token" }]);
    assertZeroPlaintextSecrets(store, auditEvents, ["ghs_late_stale_token"], [contenderB, lateResult]);
  });

  it("holds a cold slot whose referenced owner comment is unavailable", async () => {
    const { env, engine, store, provider, slotKey42 } = createHarness();
    const request = {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
      predecessor_anchor_comment_id: 9001,
    };

    const result = await engine.handleAcquire(env, request);
    expect(result).toMatchObject({
      status: 409,
      body: { slot_state: "HOLD", diagnostic: { code: "v6_lease_slot_continuity_unproved" } },
    });
    expect(await store.getSlot(slotKey42)).toMatchObject({
      state: "HOLD", owner_comment_id: 9001, owner_record_sha256: null,
    });
    expect((await engine.handleAcquire(env, request)).status).toBe(409);
    expect(provider.calls.mints).toBe(0);
  });

  it("handles all crash points across fresh engine instances over durable store", async () => {
    const { env, clock, store, makeEngine, provider, slotKey42 } = createHarness();

    // 1. Crash before mint (RESERVED persisted, never reached MINTING)
    await store.putSlot({
      slot_key: slotKey42,
      state: "RESERVED",
      generation: 1,
      lease_epoch: 1,
      reservation_id: "res-crashed",
      owner_run_id: "10001",
      owner_run_attempt: 1,
      owner_head_sha: HEAD_SHA_1,
      owner_workflow_sha: WORKFLOW_SHA,
      owner_job: "ReviewSensei v6",
      owner_comment_id: null,
      owner_record_sha256: null,
      acquired_at_ms: null,
      token_expires_at_ms: null,
      token_cleared: false,
      clock_margin_ms: 300_000,
      encrypted_escrow: null,
      last_reason_code: null,
      updated_at_ms: clock.now,
    });

    const fresh1 = makeEngine();
    // Different run without terminal proof cannot preempt RESERVED
    const blocked = await fresh1.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(blocked.status).toBe(409);
    expect(blocked.body.diagnostic).toMatchObject({ code: "v6_lease_reserved" });
    expect(provider.calls.mints).toBe(0);

    // A terminal predecessor never held a token for this generation.
    provider.runAttempts.set("10001:1", {
      run_id: "10001",
      run_attempt: 1,
      status: "completed",
      conclusion: "cancelled",
      head_sha: HEAD_SHA_1,
    });
    const takeover = {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    };
    // Two eligible claimants finish preflight on opposite sides of the slot transition.
    let resumePreflight!: () => void;
    provider.prReadHook = () => {
      provider.prReadHook = undefined;
      return new Promise((resolve) => {
        resumePreflight = resolve;
      });
    };
    const delayed = fresh1.handleAcquire(env, { ...takeover, oidc_token: "oidc-run-1-att2" });
    await vi.waitFor(() => expect(resumePreflight).toBeDefined());
    const resumed = await fresh1.handleAcquire(env, takeover);
    resumePreflight();
    const fenced = await delayed;
    expect(fenced.status).toBe(409);
    expect(fenced.body).not.toHaveProperty("token");
    expect(provider.calls.mints).toBe(1);
    expect(resumed.status).toBe(200);
    expect(resumed.body).toMatchObject({ generation: 1, lease_epoch: 2 });
    expect(resumed.body.reservation_id).not.toBe("res-crashed");
    const activeToken = resumed.body.token as string;

    // 2. Response lost after escrow (ACTIVE persisted): fresh engine returns exact same token to owner, denies second owner
    const fresh2 = makeEngine();
    const sameRetry = await fresh2.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(sameRetry.status).toBe(200);
    expect(sameRetry.body.token).toBe(activeToken);
    expect(provider.calls.mints).toBe(1);

    const otherRetry = await fresh2.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(otherRetry.status).toBe(409);
    expect(otherRetry.body).not.toHaveProperty("token");

    // 3. Mint timeout / uncertain outcome -> RECONCILING, NEVER uses 1-hour-from-timeout
    await fresh2.handleRelease(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: resumed.body.generation,
      lease_epoch: resumed.body.lease_epoch,
      reservation_id: resumed.body.reservation_id,
    });
    await fresh2.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: resumed.body.generation,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: resumed.body.generation,
        intent_resolutions: [],
      },
    });
    provider.mintQueue.push(async () => {
      throw new Error("broker_upstream_timeout");
    });
    const timedOut = await fresh2.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(timedOut.status).toBe(503);
    expect(timedOut.body.diagnostic).toMatchObject({ code: "v6_lease_mint_uncertain" });
    expect((await store.getSlot(slotKey42))?.token_expires_at_ms).toBeNull();

    // Advance clock by 3 hours -> unobserved mint MUST NOT auto-expire!
    clock.now += 3 * 3_600_000;
    const after3h = await makeEngine().handleCompleteReconcile(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 2,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 2,
        intent_resolutions: [],
      },
    });
    expect(after3h.status).toBe(409);
    expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
  });

  it("enforces predecessor terminal check on /drain and head-change denial without erasing obligations", async () => {
    const { env, engine, provider, store, slotKey42 } = createHarness();
    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acq.status).toBe(200);

    // Predecessor still in_progress -> takeover drain refused
    provider.runAttempts.set("10001:1", {
      run_id: "10001",
      run_attempt: 1,
      status: "in_progress",
      conclusion: null,
      head_sha: HEAD_SHA_1,
    });
    const earlyDrain = await engine.handleDrain(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
    });
    expect(earlyDrain.status).toBe(409);
    expect(earlyDrain.body.diagnostic).toMatchObject({
      code: "v6_lease_predecessor_not_terminal",
    });
    expect(provider.calls.revocations).toHaveLength(0);

    // PR head changes during active lease -> old generation further acquire denied without erasing slot
    provider.prBindings.set(42, {
      head_sha: HEAD_SHA_2,
      base_repo_id: 987654321,
      state: "open",
      head_repo_id: 987654321,
      is_fork_pr: false,
    });
    const oldHeadRetry = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(oldHeadRetry.status).toBe(409);
    expect(oldHeadRetry.body.diagnostic).toMatchObject({ code: "v6_lease_head_changed" });
    expect((await store.getSlot(slotKey42))?.generation).toBe(1);

    // Once predecessor is terminal and anchor exists, drain revokes token and moves to RECONCILING
    provider.runAttempts.set("10001:1", {
      run_id: "10001",
      run_attempt: 1,
      status: "completed",
      conclusion: "failure",
      head_sha: HEAD_SHA_1,
    });
    const crypto = new V6EscrowCrypto(SIGNING_KEY);
    const mac = await crypto.signOwnerAttestation({
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id as string,
      run_id: "10001",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_1,
      workflow_sha: WORKFLOW_SHA,
    });
    provider.comments.set(
      9001,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:owner:v1",
        record_id: "rec-owner-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
        operation_id: "op-1",
        run_id: "10001",
        run_attempt: 1,
        pr_head_sha: HEAD_SHA_1,
        workflow_sha: WORKFLOW_SHA,
        acquired_at: "2026-11-27T00:00:00Z",
        expires_at: "2026-11-27T01:00:00Z",
        coordinator_attestation_mac: mac,
      }),
    );

    const drainMissingGen = await engine.handleDrain(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      predecessor_anchor_comment_id: 9001,
    });
    expect(drainMissingGen.status).toBe(400);

    const drained = await engine.handleDrain(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      expected_generation: 1,
      predecessor_anchor_comment_id: 9001,
    });
    expect(drained.status).toBe(200);
    expect(drained.body.state).toBe("RECONCILING");
    expect(drained.body.token_cleared).toBe(true);
    expect(provider.calls.revocations).toHaveLength(1);

    // Reconcile completes to IDLE cleanly with verified owner + bounded empty intent inventory
    const reconciled = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 1,
        old_owner_comment_id: 9001,
        intent_resolutions: [],
      },
      anchor_comment_id: 9001,
    });
    expect(reconciled.status).toBe(200);
    expect(reconciled.body.state).toBe("IDLE");
    expect((await store.getSlot(slotKey42))?.owner_comment_id).toBe(9001);

    // Generation 2 acquires ACTIVE while slot.owner_comment_id still holds Gen 1 owner (9001),
    // then crashes without calling /release.
    const acq2 = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_2,
      capabilities: ["review_publish"],
      predecessor_anchor_comment_id: 9001,
    });
    expect(acq2.status).toBe(200);
    expect(acq2.body).toMatchObject({ state: "ACTIVE", generation: 2, lease_epoch: 2 });
    const mac2 = await crypto.signOwnerAttestation({
      slot_key: slotKey42,
      generation: 2,
      lease_epoch: 2,
      reservation_id: acq2.body.reservation_id,
      run_id: "20002",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_2,
      workflow_sha: WORKFLOW_SHA,
    });
    provider.comments.set(
      9002,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:owner:v1",
        record_id: "rec-owner-2",
        slot_key: slotKey42,
        generation: 2,
        lease_epoch: 2,
        reservation_id: acq2.body.reservation_id,
        operation_id: "op-2",
        run_id: "20002",
        run_attempt: 1,
        pr_head_sha: HEAD_SHA_2,
        workflow_sha: WORKFLOW_SHA,
        acquired_at: "2026-11-27T00:05:00Z",
        expires_at: "2026-11-27T01:05:00Z",
        coordinator_attestation_mac: mac2,
      }),
    );
    provider.runAttempts.set("20002:1", {
      run_id: "20002",
      run_attempt: 1,
      status: "completed",
      conclusion: "failure",
      head_sha: HEAD_SHA_2,
    });

    // Draining crashed Gen 2 with the inherited Gen 1 slot.owner_comment_id (9001) MUST succeed
    // without triggering v6_lease_slot_continuity_unproved.
    const drained2Inherited = await engine.handleDrain(env, {
      oidc_token: "oidc-run-1-att2",
      slot_key: slotKey42,
      expected_generation: 2,
      expected_lease_epoch: 2,
      predecessor_anchor_comment_id: 9001,
    });
    expect(drained2Inherited.status).toBe(200);
    expect(drained2Inherited.body).toMatchObject({
      state: "RECONCILING",
      generation: 2,
      lease_epoch: 2,
      token_cleared: true,
    });
    expect(provider.calls.revocations).toHaveLength(2);

    // Draining a subsequent crashed Gen 3 using its own attested owner comment (9003) also succeeds,
    // while passing an unrelated comment ID fails continuity and moves RECONCILING -> HOLD.
    const reconciled2 = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1-att2",
      slot_key: slotKey42,
      generation: 2,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 2,
        old_owner_comment_id: 9002,
        intent_resolutions: [],
      },
      anchor_comment_id: 9002,
    });
    expect(reconciled2.status).toBe(200);

    // An IDLE drain matching stored owner_comment_id (9002) succeeds, while a lower-generation
    // IDLE row with a colliding owner_comment_id and null digest fails continuity without HOLD.
    const idleAnchorOk = await engine.handleDrain(env, {
      oidc_token: "oidc-run-1-att2",
      slot_key: slotKey42,
      expected_generation: 2,
      predecessor_anchor_comment_id: 9002,
    });
    expect(idleAnchorOk.status).toBe(200);
    expect(idleAnchorOk.body.state).toBe("IDLE");

    const idleSnap = (await store.getSlot(slotKey42))!;
    await store.putSlot({
      ...idleSnap,
      generation: 1,
      lease_epoch: 1,
      owner_comment_id: 9002,
      owner_record_sha256: null,
    });
    const idleCollision = await engine.handleDrain(env, {
      oidc_token: "oidc-run-1-att2",
      slot_key: slotKey42,
      expected_generation: 1,
      predecessor_anchor_comment_id: 9002,
    });
    expect(idleCollision.status).toBe(409);
    expect(idleCollision.body.diagnostic).toMatchObject({
      code: "v6_lease_slot_continuity_unproved",
    });
    expect((await store.getSlot(slotKey42))?.state).toBe("IDLE");
    await store.putSlot({
      ...idleSnap,
      owner_comment_id: 9001,
      owner_record_sha256: null,
    });
    const idleNullDigestMismatch = await engine.handleDrain(env, {
      oidc_token: "oidc-run-1-att2",
      slot_key: slotKey42,
      expected_generation: 2,
      predecessor_anchor_comment_id: 9001,
    });
    expect(idleNullDigestMismatch.status).toBe(409);
    expect(idleNullDigestMismatch.body.diagnostic).toMatchObject({
      code: "v6_lease_slot_continuity_unproved",
    });
    expect((await store.getSlot(slotKey42))?.state).toBe("IDLE");
    await store.putSlot(idleSnap);

    const acq3 = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1-att2",
      pull_request: 42,
      head_sha: HEAD_SHA_2,
      capabilities: ["review_publish"],
      predecessor_anchor_comment_id: 9002,
    });
    expect(acq3.status).toBe(200);
    const mac3 = await crypto.signOwnerAttestation({
      slot_key: slotKey42,
      generation: 3,
      lease_epoch: 3,
      reservation_id: acq3.body.reservation_id,
      run_id: "10001",
      run_attempt: 2,
      pr_head_sha: HEAD_SHA_2,
      workflow_sha: WORKFLOW_SHA,
    });
    provider.comments.set(
      9003,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:owner:v1",
        record_id: "rec-owner-3",
        slot_key: slotKey42,
        generation: 3,
        lease_epoch: 3,
        reservation_id: acq3.body.reservation_id,
        operation_id: "op-3",
        run_id: "10001",
        run_attempt: 2,
        pr_head_sha: HEAD_SHA_2,
        workflow_sha: WORKFLOW_SHA,
        acquired_at: "2026-11-27T00:10:00Z",
        expires_at: "2026-11-27T01:10:00Z",
        coordinator_attestation_mac: mac3,
      }),
    );
    provider.runAttempts.set("10001:2", {
      run_id: "10001",
      run_attempt: 2,
      status: "completed",
      conclusion: "failure",
      head_sha: HEAD_SHA_2,
    });
    const drained3Own = await engine.handleDrain(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      expected_generation: 3,
      expected_lease_epoch: 3,
      predecessor_anchor_comment_id: 9003,
    });
    expect(drained3Own.status).toBe(200);
    expect(drained3Own.body).toMatchObject({
      state: "RECONCILING",
      generation: 3,
      lease_epoch: 3,
      token_cleared: true,
    });

    // Wrong comment ID on RECONCILING Gen 3 must fail continuity and move RECONCILING -> HOLD.
    const wrongDrain = await engine.handleDrain(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      expected_generation: 3,
      expected_lease_epoch: 3,
      predecessor_anchor_comment_id: 9001,
    });
    expect(wrongDrain.status).toBe(409);
    expect(wrongDrain.body.diagnostic).toMatchObject({
      code: "v6_lease_slot_continuity_unproved",
    });
    expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
  });

  it("implements every DELETE /installation/token revocation rule including null-expiry and other-4xx guards", async () => {
    // A. 5xx/timeout retries exact token and recovers on 204
    {
      const { env, engine, provider, slotKey42 } = createHarness();
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      provider.revokeQueue.push(
        async () => ({
          status: null,
          kind: "http_5xx_or_timeout",
          retryAfterSeconds: null,
          rateLimitResetEpoch: null,
          isRateLimit: false,
        }),
        async () => ({
          status: 204,
          kind: "http_204",
          retryAfterSeconds: null,
          rateLimitResetEpoch: null,
          isRateLimit: false,
        }),
      );
      const rel = await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      expect(rel.status).toBe(200);
      expect(rel.body.state).toBe("RECONCILING");
      expect(rel.body.token_cleared).toBe(true);
      expect(provider.calls.revocations.map((r) => r.token)).toEqual([
        acq.body.token,
        acq.body.token,
      ]);
      const rec = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [],
        },
      });
      expect(rec.status).toBe(200);
      expect(rec.body.state).toBe("IDLE");
    }

    // B. 401 before vs after expires_at + clock_margin_ms
    {
      const { env, clock, engine, provider, store, slotKey42 } = createHarness();
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      const expiresAtMs = acq.body.token_expires_at_ms as number;
      provider.revokeQueue.push(async () => ({
        status: 401,
        kind: "http_401",
        retryAfterSeconds: null,
        rateLimitResetEpoch: null,
        isRateLimit: false,
      }));
      const beforeMargin = await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      expect(beforeMargin.status).toBe(409);
      expect(beforeMargin.body.diagnostic).toMatchObject({
        code: "v6_lease_revocation_uncertain",
      });
      expect((await store.getSlot(slotKey42))?.state).toBe("RECONCILING");

      // Advance past token_expires_at_ms + 300_000 and supply verified non-submission evidence
      const cryptoB = new V6EscrowCrypto(SIGNING_KEY);
      const payloadSha = "b".repeat(64);
      provider.comments.set(
        9201,
        await buildLedgerComment(cryptoB, {
          schema: "reviewsensei:v6:intent:v1",
          record_id: "rec-intent-b",
          operation_id: "op-b",
          writer_epoch: 1,
          pr_head_sha: HEAD_SHA_1,
          effect_kind: "pull_request_review",
          payload_sha256: payloadSha,
          target_digest: "d".repeat(64),
          generation: 1,
          target_location: "pr:42",
        }),
      );
      provider.comments.set(
        9202,
        await buildLedgerComment(cryptoB, {
          schema: "reviewsensei:v6:non-submission:v1",
          record_id: "rec-nonsub-b",
          slot_key: slotKey42,
          generation: 1,
          operation_id: "op-b",
          pr_head_sha: HEAD_SHA_1,
          proof_kind: "definitive_github_rejection",
          payload_sha256: payloadSha,
          recorded_at: "2026-11-27T00:05:00Z",
          http_status: 422,
          diagnostic: "rejected",
        }),
      );
      clock.now = expiresAtMs + 300_000;
      const done = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "proved_not_submitted",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [
            {
              operation_id: "op-b",
              intent_comment_id: 9201,
              resolution: "proved_not_submitted",
              proof_comment_id: 9202,
            },
          ],
        },
      });
      expect(done.status).toBe(200);
      expect(done.body.state).toBe("IDLE");
    }

    // C. 401 with token_expires_at_ms = null (RS-4DBC1C) -> HOLD + v6_lease_escrow_lost
    {
      const { env, clock, engine, provider, store, slotKey42 } = createHarness();
      const crypto = new V6EscrowCrypto(SIGNING_KEY);
      const escrow = await crypto.sealToken("ghs_null_exp_tok", {
        slot_key: slotKey42,
        generation: 1,
        reservation_id: "res-1",
      });
      await store.putSlot({
        slot_key: slotKey42,
        state: "ACTIVE",
        generation: 1,
        lease_epoch: 1,
        reservation_id: "res-1",
        owner_run_id: "10001",
        owner_run_attempt: 1,
        owner_head_sha: HEAD_SHA_1,
        owner_workflow_sha: WORKFLOW_SHA,
        owner_job: "ReviewSensei v6",
        owner_comment_id: null,
        owner_record_sha256: null,
        acquired_at_ms: null,
        token_expires_at_ms: null,
        token_cleared: false,
        clock_margin_ms: 300_000,
        encrypted_escrow: escrow,
        last_reason_code: null,
        updated_at_ms: clock.now,
      });
      provider.revokeQueue.push(async () => ({
        status: 401,
        kind: "http_401",
        retryAfterSeconds: null,
        rateLimitResetEpoch: null,
        isRateLimit: false,
      }));
      const res = await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: "res-1",
      });
      expect(res.status).toBe(409);
      expect(res.body.diagnostic).toMatchObject({ code: "v6_lease_escrow_lost" });
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }

    // D. Permission 403 (no retry -> HOLD) vs Rate-limit 403 / 429 (bounded retry -> RECONCILING)
    {
      const { env, engine, provider, store, slotKey42 } = createHarness();
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      provider.revokeQueue.push(async () => ({
        status: 403,
        kind: "permission_403",
        retryAfterSeconds: null,
        rateLimitResetEpoch: null,
        isRateLimit: false,
      }));
      const perm403 = await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      expect(perm403.status).toBe(409);
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
      expect(provider.calls.revocations).toHaveLength(1);
    }
    {
      const { env, clock, engine, provider, store, slotKey42 } = createHarness();
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      for (let i = 0; i < 3; i += 1) {
        provider.revokeQueue.push(async () => ({
          status: 429,
          kind: "http_429_or_ratelimit_403",
          retryAfterSeconds: 1,
          rateLimitResetEpoch: Math.floor((clock.now + 1000) / 1000),
          isRateLimit: true,
        }));
      }
      const rateLimited = await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      expect(rateLimited.status).toBe(429);
      expect(provider.calls.revocations).toHaveLength(3);
      expect((await store.getSlot(slotKey42))?.state).toBe("RECONCILING");
    }

    // E. http_other_4xx (RS-A57116) -> HOLD & preserve escrow
    {
      const { env, engine, provider, store, slotKey42 } = createHarness();
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      provider.revokeQueue.push(async () => ({
        status: 422,
        kind: "http_other_4xx",
        retryAfterSeconds: null,
        rateLimitResetEpoch: null,
        isRateLimit: false,
      }));
      const other4xx = await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      expect(other4xx.status).toBe(409);
      expect(other4xx.body.diagnostic).toMatchObject({
        code: "v6_lease_revocation_uncertain",
      });
      const heldSlot = await store.getSlot(slotKey42);
      expect(heldSlot?.state).toBe("HOLD");
      expect(heldSlot?.encrypted_escrow).not.toBeNull();
      expect(provider.calls.revocations).toHaveLength(1);
    }

    // F. Untrusted clock & escrow loss with surviving inventory
    {
      const { env, clock, engine, provider, store, slotKey42 } = createHarness();
      clock.trusted = false;
      const untrusted = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      expect(untrusted.status).toBe(409);
      expect(untrusted.body.diagnostic).toMatchObject({ code: "v6_lease_clock_untrusted" });

      clock.trusted = true;
      const expiresAtMs = clock.now + 600_000;
      await store.putSlot({
        slot_key: slotKey42,
        state: "ACTIVE",
        generation: 1,
        lease_epoch: 1,
        reservation_id: "res-1",
        owner_run_id: "10001",
        owner_run_attempt: 1,
        owner_head_sha: HEAD_SHA_1,
        owner_workflow_sha: WORKFLOW_SHA,
        owner_job: "ReviewSensei v6",
        owner_comment_id: null,
        owner_record_sha256: null,
        acquired_at_ms: null,
        token_expires_at_ms: expiresAtMs,
        token_cleared: false,
        clock_margin_ms: 300_000,
        encrypted_escrow: null,
        last_reason_code: null,
        updated_at_ms: clock.now,
      });
      const waitLost = await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: "res-1",
      });
      expect(waitLost.status).toBe(409);
      expect(waitLost.body.diagnostic).toMatchObject({ code: "v6_lease_escrow_lost" });
      expect((await store.getSlot(slotKey42))?.state).toBe("RECONCILING");

      const cryptoAfter = new V6EscrowCrypto(SIGNING_KEY);
      const adoptedSha = "e".repeat(64);
      provider.comments.set(
        9301,
        await buildLedgerComment(cryptoAfter, {
          schema: "reviewsensei:v6:intent:v1",
          record_id: "rec-intent-after",
          operation_id: "op-after",
          writer_epoch: 1,
          pr_head_sha: HEAD_SHA_1,
          effect_kind: "pull_request_review",
          payload_sha256: adoptedSha,
          target_digest: "f".repeat(64),
          generation: 1,
          target_location: "pr:42",
        }),
      );
      provider.reviews.set(5009, {
        id: 5009,
        login: "reviewsensei[bot]",
        userType: "Bot",
        commit_id: HEAD_SHA_1,
        body: `Review body <!-- reviewsensei:v6:effect op=op-after sha256=${adoptedSha} -->`,
        state: "COMMENTED",
        performedViaAppId: 12345,
      });

      clock.now = expiresAtMs + 300_000;
      const resolvedAfterMargin = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "adopted_missing_receipt",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [
            {
              operation_id: "op-after",
              intent_comment_id: 9301,
              resolution: "adopted_effect",
              native_effect_kind: "pull_request_review",
              native_effect_id: 5009,
            },
          ],
        },
      });
      expect(resolvedAfterMargin.status).toBe(200);
      expect(resolvedAfterMargin.body.state).toBe("IDLE");
    }
  });

  it("enforces /status absent default, /release ACTIVE-only, /resolve-hold proof, continuity loss, v5 pilot isolation & rollback", async () => {
    const { env, clock, engine, provider, store, slotKey42 } = createHarness();

    // 1. /status when absent returns exact absent_slot_default
    const statusAbsent = await engine.handleStatus(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
    });
    expect(statusAbsent.status).toBe(200);
    expect(statusAbsent.body).toEqual({
      slot_key: slotKey42,
      state: "IDLE",
      generation: 0,
      lease_epoch: 0,
      reservation_id: null,
      owner_run_id: null,
      owner_run_attempt: null,
      owner_head_sha: null,
      owner_workflow_sha: null,
      owner_job: null,
      owner_comment_id: null,
      owner_record_sha256: null,
      acquired_at_ms: null,
      token_expires_at_ms: null,
      token_cleared: false,
      last_reason_code: null,
      updated_at_ms: null,
    });

    // 2. Cold-start coordinator state loss with existing PR owner anchor fails closed
    const crypto = new V6EscrowCrypto(SIGNING_KEY);
    const mac = await crypto.signOwnerAttestation({
      slot_key: slotKey42,
      generation: 3,
      lease_epoch: 3,
      reservation_id: "res-lost",
      run_id: "999",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_1,
      workflow_sha: WORKFLOW_SHA,
    });
    provider.comments.set(
      9001,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:owner:v1",
        record_id: "rec-lost",
        slot_key: slotKey42,
        generation: 3,
        lease_epoch: 3,
        reservation_id: "res-lost",
        operation_id: "op-lost",
        run_id: "999",
        run_attempt: 1,
        pr_head_sha: HEAD_SHA_1,
        workflow_sha: WORKFLOW_SHA,
        acquired_at: "2026-11-27T00:00:00Z",
        expires_at: "2026-11-27T01:00:00Z",
        coordinator_attestation_mac: mac,
      }),
    );
    const stateLoss = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
      predecessor_anchor_comment_id: 9001,
    });
    expect(stateLoss.status).toBe(409);
    expect(stateLoss.body.diagnostic).toMatchObject({
      code: "v6_lease_slot_continuity_unproved",
    });
    expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    expect((await store.getSlot(slotKey42))?.generation).toBe(3);

    // 3. /release in non-ACTIVE states fails closed with 409
    const relHold = await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 3,
      lease_epoch: 3,
      reservation_id: "res-lost",
    });
    expect(relHold.status).toBe(409);
    expect(relHold.body.diagnostic).toMatchObject({
      code: "v6_lease_slot_continuity_unproved",
    });

    // 4. /resolve-hold rejects unverified/unresolved hold, succeeds with verified hold comment
    provider.comments.set(
      9002,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:hold:v1",
        record_id: "rec-hold-1",
        slot_key: slotKey42,
        generation: 3,
        lease_epoch: 3,
        operation_id: "op-lost",
        pr_head_sha: HEAD_SHA_1,
        reason_code: "v6_lease_slot_continuity_unproved",
        missing_evidence: ["slot_anchor"],
        held_at: "2026-11-27T00:05:00Z",
        resolved_by_record_id: null,
      }),
    );
    const unresolvedHold = await engine.handleResolveHold(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 3,
      hold_record_comment_id: 9002,
      resolution_kind: "reconciled_clean",
    });
    expect(unresolvedHold.status).toBe(409);
    expect(unresolvedHold.body.diagnostic).toMatchObject({
      code: "v6_lease_slot_continuity_unproved",
    });

    // With resolved_by_record_id present (and no active unrevoked token), reconciled_clean moves HOLD -> RECONCILING
    provider.comments.set(
      9003,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:hold:v1",
        record_id: "rec-hold-2",
        slot_key: slotKey42,
        generation: 3,
        lease_epoch: 3,
        operation_id: "op-lost",
        pr_head_sha: HEAD_SHA_1,
        reason_code: "v6_lease_slot_continuity_unproved",
        missing_evidence: [],
        held_at: "2026-11-27T00:05:00Z",
        resolved_by_record_id: "rec-receipt-1",
      }),
    );
    // Simulate credential already confirmed cleared (last_reason_code: null) or expired past margin
    await store.putSlot({
      ...(await store.getSlot(slotKey42))!,
      token_expires_at_ms: clock.now - 400_000,
    });
    const resolved = await engine.handleResolveHold(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 3,
      hold_record_comment_id: 9003,
      resolution_kind: "reconciled_clean",
      anchor_comment_id: 9001,
    });
    expect(resolved.status).toBe(200);
    expect(resolved.body.state).toBe("RECONCILING");

    // Immediate /acquire MUST fail closed with 409 v6_lease_reconciling until Gate 2 completes
    const blockedBeforeReconcile = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(blockedBeforeReconcile.status).toBe(409);
    expect(blockedBeforeReconcile.body.diagnostic).toMatchObject({
      code: "v6_lease_reconciling",
    });

    const gen3Complete = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 3,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 3,
        old_owner_comment_id: 9001,
        intent_resolutions: [],
      },
      anchor_comment_id: 9001,
      head_sha: HEAD_SHA_1,
    });
    expect(gen3Complete.status).toBe(200);
    expect(gen3Complete.body.state).toBe("IDLE");

    // 5. Rollback gate blocks /acquire while allowing /drain, /release, /status
    const acqBeforeRollback = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acqBeforeRollback.status).toBe(200);

    const rollbackEnv = baseEnv({ V6_PILOT_ROLLBACK_REPOSITORIES: PILOT_REPO });
    const blockedAcquire = await engine.handleAcquire(rollbackEnv, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(blockedAcquire.status).toBe(403);
    expect(blockedAcquire.body.diagnostic).toMatchObject({
      code: "v6_lease_rollback_blocked",
    });

    const rollbackStatus = await engine.handleStatus(rollbackEnv, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
    });
    expect(rollbackStatus.status).toBe(200);
    expect(rollbackStatus.body.state).toBe("ACTIVE");

    const rollbackRelease = await engine.handleRelease(rollbackEnv, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 4,
      lease_epoch: 4,
      reservation_id: acqBeforeRollback.body.reservation_id,
    });
    expect(rollbackRelease.status).toBe(200);
    expect(rollbackRelease.body.state).toBe("RECONCILING");
    expect(rollbackRelease.body.token_cleared).toBe(true);

    const rollbackReconcile = await engine.handleCompleteReconcile(rollbackEnv, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 4,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 4,
        intent_resolutions: [],
      },
    });
    expect(rollbackReconcile.status).toBe(200);
    expect(rollbackReconcile.body.state).toBe("IDLE");

    expect(provider.calls.writes).toBe(0);
  });

  it("blocks v5 TokenBroker write capabilities on pilot repos while preserving v5 read-only & non-pilot repos", async () => {
    const env = baseEnv({ V6_PILOT_REPOSITORIES: `  ${PILOT_REPO.toUpperCase()}  ` });
    const fakeGithub = {
      publicWorkflowRuntimeShas: vi.fn(async () => ({
        commitSha: WORKFLOW_SHA,
        refSha: WORKFLOW_SHA,
      })),
      installationFor: vi.fn(async () => 2468),
      installationToken: vi.fn(async () => ({ token: "meta-tok" })),
      repositoryInfo: vi.fn(async () => ({ id: 987654321, fork: false })),
      capabilityToken: vi.fn(async () => "v5-read-tok"),
      pullRequestHead: vi.fn(async () => HEAD_SHA_1),
    };
    Object.assign(fakeGithub, { withRequestLifetime: vi.fn(() => fakeGithub) });

    // Build a valid RS256 OIDC JWT signed with an ephemeral test key and mock JWKS fetch
    const kp = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    const pubJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    const signJwt = async (claims: Record<string, unknown>) => {
      const b64u = (obj: unknown) =>
        Buffer.from(JSON.stringify(obj)).toString("base64url");
      const input = `${b64u({ alg: "RS256", kid: "k1" })}.${b64u(claims)}`;
      const sig = await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        kp.privateKey,
        new TextEncoder().encode(input),
      );
      return `${input}.${Buffer.from(sig).toString("base64url")}`;
    };
    const nowSec = Math.floor(Date.now() / 1000);
    const pilotJwt = await signJwt({
      ...makeClaims({
        iat: nowSec,
        exp: nowSec + 300,
        job_workflow_ref:
          "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@refs/tags/v5",
      }),
      repository_id: "987654321",
      actor_id: "42",
    });

    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ keys: [{ ...pubJwk, kid: "k1", alg: "RS256" }] }), {
        status: 200,
      }),
    );

    const broker = new TokenBroker(env, fakeGithub as never);
    const v5Authority = {
      version: 3,
      purpose: "review",
      repository: PILOT_REPO,
      repository_id: 987654321,
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      run_id: "10001",
      run_attempt: 1,
      job: "hosted",
      job_workflow_ref:
        "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@refs/tags/v5",
      job_workflow_sha: WORKFLOW_SHA,
      issued_at: nowSec,
      expires_at: nowSec + 300,
      audience: "reviewsensei-run-action",
      source: { kind: "pull_request", id: 42, updated_at: null, body_sha256: null },
    };

    await expect(
      broker.exchange({
        oidc_token: pilotJwt,
        capability: "review_publish",
        session_attestation: v5Authority,
      }),
    ).rejects.toThrow("broker_v6_pilot_v5_writer_disabled");
    expect(fakeGithub.capabilityToken).not.toHaveBeenCalled();

    // Read-only v5 capability still allowed
    await expect(
      broker.exchange({
        oidc_token: pilotJwt,
        capability: "review_actions",
        session_attestation: v5Authority,
      }),
    ).resolves.toEqual({ token: "v5-read-tok", capability: "review_actions" });
  });

  it("routes /github/v6/lease/* via worker.fetch to V6PrCoordinator Durable Object and respects admission hold", async () => {
    const mockDoStub = {
      fetch: vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              slot_key: "v6-pr:github.com:12345:67890:987654321:42",
              state: "IDLE",
              generation: 0,
              lease_epoch: 0,
            }),
            { status: 200 },
          ),
      ),
    };
    const idFromName = vi.fn(() => "do-id-1" as unknown as DurableObjectId);
    const get = vi.fn(() => mockDoStub as unknown as DurableObjectStub);

    const kp = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    const pubJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    const nowSec = Math.floor(Date.now() / 1000);
    const b64u = (obj: unknown) => Buffer.from(JSON.stringify(obj)).toString("base64url");
    const claims = makeClaims({ iat: nowSec, exp: nowSec + 300 });
    const jwtInput = `${b64u({ alg: "RS256", kid: "k1" })}.${b64u({
      ...claims,
      repository_id: "987654321",
      actor_id: "42",
    })}`;
    const sig = await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      kp.privateKey,
      new TextEncoder().encode(jwtInput),
    );
    const jwt = `${jwtInput}.${Buffer.from(sig).toString("base64url")}`;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/.well-known/jwks")) {
        return new Response(
          JSON.stringify({ keys: [{ ...pubJwk, kid: "k1", alg: "RS256" }] }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/repos/${PILOT_REPO}/installation`)) {
        return new Response(JSON.stringify({ id: 67890 }), { status: 200 });
      }
      if (url.endsWith("/app/installations/67890/access_tokens")) {
        return new Response(
          JSON.stringify({
            token: "ghs_edge_read",
            expires_at: new Date(Date.now() + 60_000).toISOString(),
            permissions: { metadata: "read", contents: "read", pull_requests: "read" },
          }),
          { status: 201 },
        );
      }
      if (url.endsWith(`/repos/${PILOT_REPO}`)) {
        return new Response(JSON.stringify({ id: 987654321, fork: false }), {
          status: 200,
        });
      }
      return new Response("not found", { status: 404 });
    });

    const env = baseEnv({
      V6_PR_COORDINATOR: { idFromName, get } as unknown as DurableObjectNamespace,
    });
    // Stub private key signing in GitHubApi via subtle or test-only valid PKCS8 key
    const appKp = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    const pkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", appKp.privateKey)).toString(
      "base64",
    );
    env.GITHUB_APP_PRIVATE_KEY = `-----BEGIN PRIVATE KEY-----\n${pkcs8}\n-----END PRIVATE KEY-----`;

    const payload = JSON.stringify({ oidc_token: jwt, pull_request: 42 });
    const res = await worker.fetch(
      new Request("https://github.reviewsensei.dev/github/v6/lease/status", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": String(Buffer.byteLength(payload)),
        },
        body: payload,
      }),
      env,
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(idFromName).toHaveBeenCalledWith(
      "v6-pr:github.com:12345:67890:987654321:42",
    );
    expect(mockDoStub.fetch).toHaveBeenCalledTimes(1);

    // Held admission mode blocks v6 routes before parsing
    const heldRes = await worker.fetch(
      new Request("https://github.reviewsensei.dev/github/v6/lease/acquire", {
        method: "POST",
        body: "bad",
      }),
      { ...env, BROKER_ADMISSION_MODE: "held" },
    );
    expect(heldRes.status).toBe(503);
    expect(await heldRes.json()).toEqual({ error: "broker_admission_held", temporary: true });
  });

  it("instantiates V6PrCoordinator Durable Object with SQLite ctx.storage & ctx.blockConcurrencyWhile", async () => {
    const execCalls: string[] = [];
    const sqlMock = {
      exec: vi.fn((query: string) => {
        execCalls.push(query);
        return {
          toArray: () => [],
        };
      }),
    };
    const stateMock = {
      storage: { sql: sqlMock },
      blockConcurrencyWhile: vi.fn(async (fn: () => Promise<unknown>) => fn()),
    } as unknown as DurableObjectState;

    const doInstance = new V6PrCoordinator(stateMock, baseEnv());
    const badMethod = await doInstance.fetch(
      new Request("https://do.internal/github/v6/lease/status", { method: "GET" }),
    );
    expect(badMethod.status).toBe(405);

    const invalidJson = await doInstance.fetch(
      new Request("https://do.internal/github/v6/lease/status", {
        method: "POST",
        body: "not-json",
      }),
    );
    expect(invalidJson.status).toBe(400);

    // Missing signing key fails closed with 503 configuration_unavailable
    const unconfigured = new V6PrCoordinator(
      stateMock,
      baseEnv({ REVIEWSENSEI_SIGNING_KEY: "" }),
    );
    const res503 = await unconfigured.fetch(
      new Request("https://do.internal/github/v6/lease/status", {
        method: "POST",
        body: JSON.stringify({ oidc_token: "x", pull_request: 42 }),
      }),
    );
    expect(res503.status).toBe(503);
    expect(await res503.json()).toMatchObject({ error: "configuration_unavailable" });
    expect(execCalls.length).toBe(0);
  });

  it("fails closed on corrupt SQLite state or last_reason_code rows without proceeding", async () => {
    const slotKey = "v6-pr:github.com:12345:67890:987654321:42";
    const badStateSql = {
      exec: vi.fn((query: string) => {
        if (query.trim().startsWith("SELECT")) {
          return {
            toArray: () => [
              {
                slot_key: slotKey,
                state: "BOGUS_STATE",
                generation: 1,
                lease_epoch: 1,
                reservation_id: "res-1",
                owner_run_id: "10001",
                owner_run_attempt: 1,
                owner_head_sha: HEAD_SHA_1,
                owner_workflow_sha: WORKFLOW_SHA,
                owner_job: "ReviewSensei v6",
                owner_comment_id: null,
                owner_record_sha256: null,
                token_expires_at_ms: null,
                clock_margin_ms: 300_000,
                encrypted_escrow: null,
                last_reason_code: null,
                updated_at_ms: 1_795_000_000_000,
              },
            ],
          };
        }
        return { toArray: () => [] };
      }),
    } as unknown as SqlStorage;

    const sqlStore = new DurableObjectSqlV6CoordinatorStore(badStateSql);
    await expect(sqlStore.getSlot(slotKey)).rejects.toThrow("v6_lease_escrow_lost");

    const clock = new MutableClock();
    const provider = new FakeV6Provider(clock);
    provider.registerOidc("oidc-run-1", makeClaims({ run_id: "10001", run_attempt: "1" }));
    const engine = new V6PrCoordinatorEngine({
      store: sqlStore,
      provider,
      clock,
    });
    const res = await engine.handleStatus(baseEnv(), {
      oidc_token: "oidc-run-1",
      pull_request: 42,
    });
    expect(res.status).toBe(409);
    expect(res.body.diagnostic).toMatchObject({ code: "v6_lease_escrow_lost" });
    expect(res.body.slot_state).toBe("HOLD");
  });

  it("migrates old SQLite rows and reads a refusal fence only at its recorded epoch", async () => {
    const { env, engine, provider, store, slotKey42 } = createHarness();
    provider.mintQueue.push(async () => { throw new Error("github_capability_issue_failed_429"); });
    await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1", pull_request: 42, head_sha: HEAD_SHA_1, capabilities: ["review_publish"],
    });
    const refused = (await store.getSlot(slotKey42))!;
    const db = new DatabaseSync(":memory:");
    try {
      const sql = { exec(query: string, ...bindings: (string | number | null)[]) {
        const rows = db.prepare(query).all(...bindings);
        return { toArray: () => rows };
      } } as unknown as SqlStorage;
      await new DurableObjectSqlV6CoordinatorStore(sql).putSlot(refused);
      db.exec("ALTER TABLE v6_pr_slot DROP COLUMN unissued_predecessor");
      const migrated = new DurableObjectSqlV6CoordinatorStore(sql);
      const old = await migrated.getSlot(slotKey42);
      expect(old).toMatchObject({ state: "IDLE", generation: 1, lease_epoch: 1, last_reason_code: null });
      expect(old?.unissued_predecessor).toBeFalsy();
      await migrated.putSlot(refused);
      const reopened = new DurableObjectSqlV6CoordinatorStore(sql);
      const persisted = db.prepare("SELECT unissued_predecessor FROM v6_pr_slot WHERE slot_key = ?").get(slotKey42)!;
      expect(JSON.parse(String(persisted.unissued_predecessor))).toEqual({
        reservation_epoch: 1, lease_epoch: 0, head_sha: null,
      });
      expect((await reopened.getSlot(slotKey42))?.unissued_predecessor).toEqual({ lease_epoch: 0, head_sha: null });
      // An older Worker could have advanced this row without knowing the new column.
      db.exec("UPDATE v6_pr_slot SET state = 'RESERVED', generation = 2, lease_epoch = 2, reservation_id = 'res-2'");
      expect((await reopened.getSlot(slotKey42))?.unissued_predecessor).toBeFalsy();
      db.exec("UPDATE v6_pr_slot SET state = 'IDLE', reservation_id = NULL");
      expect((await reopened.getSlot(slotKey42))?.unissued_predecessor).toBeFalsy();
      db.exec("UPDATE v6_pr_slot SET lease_epoch = 1");
      await expect(reopened.getSlot(slotKey42)).rejects.toThrow("v6_lease_escrow_lost");
    } finally {
      db.close();
    }
  });

  it("rejects owner records with expires_at <= acquired_at or mismatched slot/epoch/head", async () => {
    const { env, clock, engine, provider, store, slotKey42 } = createHarness();
    await store.putSlot({
      slot_key: slotKey42,
      state: "HOLD",
      generation: 2,
      lease_epoch: 2,
      reservation_id: null,
      owner_run_id: "10001",
      owner_run_attempt: 1,
      owner_head_sha: HEAD_SHA_1,
      owner_workflow_sha: WORKFLOW_SHA,
      owner_job: "ReviewSensei v6",
      owner_comment_id: null,
      owner_record_sha256: null,
      acquired_at_ms: null,
      token_expires_at_ms: clock.now - 400_000,
      token_cleared: false,
      clock_margin_ms: 300_000,
      encrypted_escrow: null,
      last_reason_code: "v6_lease_hold",
      updated_at_ms: clock.now,
    });

    const crypto = new V6EscrowCrypto(SIGNING_KEY);
    provider.comments.set(
      9101,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:hold:v1",
        record_id: "rec-hold-ok",
        slot_key: slotKey42,
        generation: 2,
        lease_epoch: 2,
        operation_id: "op-2",
        pr_head_sha: HEAD_SHA_1,
        reason_code: "v6_lease_hold",
        missing_evidence: [],
        held_at: "2026-11-27T00:05:00Z",
        resolved_by_record_id: "rec-receipt-2",
      }),
    );

    const mac = await crypto.signOwnerAttestation({
      slot_key: slotKey42,
      generation: 2,
      lease_epoch: 2,
      reservation_id: "res-2",
      run_id: "10001",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_1,
      workflow_sha: WORKFLOW_SHA,
    });
    // Inverted acquired_at / expires_at must fail closed
    provider.comments.set(
      9102,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:owner:v1",
        record_id: "rec-owner-bad-time",
        slot_key: slotKey42,
        generation: 2,
        lease_epoch: 2,
        reservation_id: "res-2",
        operation_id: "op-2",
        run_id: "10001",
        run_attempt: 1,
        pr_head_sha: HEAD_SHA_1,
        workflow_sha: WORKFLOW_SHA,
        acquired_at: "2026-11-27T01:00:00Z",
        expires_at: "2026-11-27T00:00:00Z",
        coordinator_attestation_mac: mac,
      }),
    );
    const badTime = await engine.handleResolveHold(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 2,
      hold_record_comment_id: 9101,
      resolution_kind: "reconciled_clean",
      anchor_comment_id: 9102,
    });
    expect(badTime.status).toBe(409);
    expect(badTime.body.diagnostic).toMatchObject({ code: "v6_lease_slot_continuity_unproved" });

    // Mismatched lease_epoch must fail closed
    const badEpochMac = await crypto.signOwnerAttestation({
      slot_key: slotKey42,
      generation: 2,
      lease_epoch: 99,
      reservation_id: "res-2",
      run_id: "10001",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_1,
      workflow_sha: WORKFLOW_SHA,
    });
    provider.comments.set(
      9103,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:owner:v1",
        record_id: "rec-owner-bad-epoch",
        slot_key: slotKey42,
        generation: 2,
        lease_epoch: 99,
        reservation_id: "res-2",
        operation_id: "op-2",
        run_id: "10001",
        run_attempt: 1,
        pr_head_sha: HEAD_SHA_1,
        workflow_sha: WORKFLOW_SHA,
        acquired_at: "2026-11-27T00:00:00Z",
        expires_at: "2026-11-27T01:00:00Z",
        coordinator_attestation_mac: badEpochMac,
      }),
    );
    const badEpoch = await engine.handleResolveHold(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 2,
      hold_record_comment_id: 9101,
      resolution_kind: "reconciled_clean",
      anchor_comment_id: 9103,
    });
    expect(badEpoch.status).toBe(409);
    expect(badEpoch.body.diagnostic).toMatchObject({ code: "v6_lease_slot_continuity_unproved" });
  });

  it("guards live MINTING isolates via bounded freshness and recovers stale RESERVED/MINTING + snapshot-mutated drain", async () => {
    const { env, clock, store, makeEngine, provider, slotKey42 } = createHarness();

    // Live parallel isolate in MINTING within V6_MINTING_STALE_MS is NOT flipped to RECONCILING
    await store.putSlot({
      slot_key: slotKey42,
      state: "MINTING",
      generation: 1,
      lease_epoch: 1,
      reservation_id: "res-live-other-isolate",
      owner_run_id: "10001",
      owner_run_attempt: 1,
      owner_head_sha: HEAD_SHA_1,
      owner_workflow_sha: WORKFLOW_SHA,
      owner_job: "ReviewSensei v6",
      owner_comment_id: null,
      owner_record_sha256: null,
      acquired_at_ms: null,
      token_expires_at_ms: null,
      token_cleared: false,
      clock_margin_ms: 300_000,
      encrypted_escrow: null,
      last_reason_code: null,
      updated_at_ms: clock.now,
    });

    const freshEngine = makeEngine();
    const whileLive = await freshEngine.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(whileLive.status).toBe(409);
    expect(whileLive.body.diagnostic).toMatchObject({ code: "v6_lease_reserved" });
    expect((await store.getSlot(slotKey42))?.state).toBe("MINTING");

    // Once V6_MINTING_STALE_MS elapses, fresh engine transitions MINTING -> RECONCILING
    clock.now += V6_MINTING_STALE_MS;
    const afterStale = await freshEngine.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(afterStale.status).toBe(409);
    expect(afterStale.body.diagnostic).toMatchObject({ code: "v6_lease_mint_uncertain" });
    expect((await store.getSlot(slotKey42))?.state).toBe("RECONCILING");

    // Same-run crashed RESERVED with non-terminal status recovers after V6_RESERVED_STALE_MS
    await store.putSlot({
      slot_key: slotKey42,
      state: "RESERVED",
      generation: 2,
      lease_epoch: 2,
      reservation_id: "res-same-run-crashed",
      owner_run_id: "10001",
      owner_run_attempt: 1,
      owner_head_sha: HEAD_SHA_1,
      owner_workflow_sha: WORKFLOW_SHA,
      owner_job: "ReviewSensei v6",
      owner_comment_id: null,
      owner_record_sha256: null,
      acquired_at_ms: null,
      token_expires_at_ms: null,
      token_cleared: false,
      clock_margin_ms: 300_000,
      encrypted_escrow: null,
      last_reason_code: null,
      updated_at_ms: clock.now,
    });
    // Fresh (< V6_RESERVED_STALE_MS) while run 10001:1 is in_progress -> refused
    const sameRunTooEarly = await freshEngine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(sameRunTooEarly.status).toBe(409);
    expect(sameRunTooEarly.body.diagnostic).toMatchObject({ code: "v6_lease_reserved" });

    // Stale (>= V6_RESERVED_STALE_MS) -> same run recovers cleanly without stranding
    clock.now += V6_RESERVED_STALE_MS;
    const sameRunRecovered = await freshEngine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(sameRunRecovered.status).toBe(200);
    expect(sameRunRecovered.body).toMatchObject({ generation: 2, lease_epoch: 3 });
    expect(sameRunRecovered.body.reservation_id).not.toBe("res-same-run-crashed");

    // Drain aborts with 409 if slot mutates during workflowRunAttempt check
    provider.runAttempts.set("10001:1", {
      run_id: "10001",
      run_attempt: 1,
      status: "completed",
      conclusion: "success",
      head_sha: HEAD_SHA_1,
    });
    const origRunAttempt = provider.workflowRunAttempt.bind(provider);
    vi.spyOn(provider, "workflowRunAttempt").mockImplementationOnce(async (repo, runId, att) => {
      const current = await store.getSlot(slotKey42);
      await store.putSlot({
        ...current!,
        lease_epoch: current!.lease_epoch + 1,
      });
      return origRunAttempt(repo, runId, att);
    });
    const racedDrain = await freshEngine.handleDrain(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
    });
    expect(racedDrain.status).toBe(409);
    expect(racedDrain.body.diagnostic).toMatchObject({ code: "v6_lease_draining" });
  });

  it("rejects non-4-multiple base64 strings cleanly in escrow unsealing (RS-061BF3)", async () => {
    const crypto = new V6EscrowCrypto(SIGNING_KEY);
    const aad = { slot_key: "v6-pr:github.com:12345:67890:987654321:42", generation: 1, reservation_id: "res-1" };
    await expect(
      crypto.unsealToken({ v: 1, alg: "A256GCM", iv_b64: "abc", ct_b64: "AAAAAAAAAAAAAAAAAAAAAA==" }, aad),
    ).rejects.toThrow("v6_lease_escrow_lost");
    await expect(
      crypto.unsealToken({ v: 1, alg: "A256GCM", iv_b64: "AAAAAAAAAAAAAAAA", ct_b64: "ab" }, aad),
    ).rejects.toThrow("v6_lease_escrow_lost");
  });

  it("enforces Two-Gate separation, live effect adoption via resolve-hold, and clean_receipts Gen-2 cycle", async () => {
    const { env, engine, provider, store, slotKey42 } = createHarness();
    const crypto = new V6EscrowCrypto(SIGNING_KEY);

    // Generation 1 acquires, posts owner + intent + live review 5001, then crashes before receipt.
    const gen1 = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(gen1.status).toBe(200);
    expect(gen1.body.generation).toBe(1);
    const gen1Slot = await store.getSlot(slotKey42);
    expect(gen1Slot?.token_cleared).toBe(false);
    expect(gen1Slot?.acquired_at_ms).toBeTypeOf("number");

    const ownerMac1 = await crypto.signOwnerAttestation({
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: gen1.body.reservation_id as string,
      run_id: "10001",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_1,
      workflow_sha: WORKFLOW_SHA,
    });
    provider.comments.set(
      9401,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:owner:v1",
        record_id: "rec-owner-gen1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: gen1.body.reservation_id,
        operation_id: "op-gen1",
        run_id: "10001",
        run_attempt: 1,
        pr_head_sha: HEAD_SHA_1,
        workflow_sha: WORKFLOW_SHA,
        acquired_at: "2026-11-27T00:00:00Z",
        expires_at: "2026-11-27T01:00:00Z",
        coordinator_attestation_mac: ownerMac1,
      }),
    );
    const payloadSha1 = "1".repeat(64);
    provider.comments.set(
      9402,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:intent:v1",
        record_id: "rec-intent-gen1",
        operation_id: "op-gen1",
        writer_epoch: 1,
        pr_head_sha: HEAD_SHA_1,
        effect_kind: "pull_request_review",
        payload_sha256: payloadSha1,
        target_digest: "2".repeat(64),
        generation: 1,
        target_location: "pr:42",
      }),
    );
    provider.reviews.set(5001, {
      id: 5001,
      login: "reviewsensei[bot]",
      userType: "Bot",
      commit_id: HEAD_SHA_1,
      body: `LGTM <!-- reviewsensei:v6:effect op=op-gen1 sha256=${payloadSha1} -->`,
      state: "COMMENTED",
      performedViaAppId: 12345,
    });

    // Gate 1: Run 2 drains crashed Gen 1 -> RECONCILING (token_cleared=true), /acquire still blocked.
    provider.runAttempts.set("10001:1", {
      run_id: "10001",
      run_attempt: 1,
      status: "completed",
      conclusion: "failure",
      head_sha: HEAD_SHA_1,
    });
    const drained = await engine.handleDrain(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      expected_generation: 1,
      predecessor_anchor_comment_id: 9401,
    });
    expect(drained.status).toBe(200);
    expect(drained.body).toMatchObject({
      state: "RECONCILING",
      generation: 1,
      token_cleared: true,
    });

    const blockedAcq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(blockedAcq.status).toBe(409);
    expect(blockedAcq.body.diagnostic).toMatchObject({ code: "v6_lease_reconciling" });

    // Bare runner claim without intent coverage fails closed to HOLD!
    const bareClaim = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "adopted_missing_receipt",
      reconciliation_evidence: {
        old_generation: 1,
        old_owner_comment_id: 9401,
        intent_resolutions: [],
      },
    });
    expect(bareClaim.status).toBe(409);
    expect(bareClaim.body.diagnostic).toMatchObject({
      code: "v6_lease_reconciliation_evidence_invalid",
    });
    expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");

    // Resolve hold back into RECONCILING with verified hold:v1 comment.
    provider.comments.set(
      9403,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:hold:v1",
        record_id: "rec-hold-gen1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        operation_id: "op-gen1",
        pr_head_sha: HEAD_SHA_1,
        reason_code: "v6_lease_reconciliation_evidence_invalid",
        missing_evidence: ["intent:op-gen1"],
        held_at: "2026-11-27T00:05:00Z",
        resolved_by_record_id: null,
      }),
    );
    const enteredReconcile = await engine.handleResolveHold(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 1,
      hold_record_comment_id: 9403,
      resolution_kind: "enter_reconcile",
      anchor_comment_id: 9401,
    });
    expect(enteredReconcile.status).toBe(200);
    expect(enteredReconcile.body.state).toBe("RECONCILING");

    // Gate 2: Complete reconcile with verified live review 5001 -> IDLE!
    const adoptedDone = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "adopted_missing_receipt",
      reconciliation_evidence: {
        old_generation: 1,
        old_owner_comment_id: 9401,
        intent_resolutions: [
          {
            operation_id: "op-gen1",
            intent_comment_id: 9402,
            resolution: "adopted_effect",
            native_effect_kind: "pull_request_review",
            native_effect_id: 5001,
          },
        ],
      },
    });
    expect(adoptedDone.status).toBe(200);
    expect(adoptedDone.body.state).toBe("IDLE");

    // Generation 2 acquires, posts intent + receipt, runs Gate 1 /release -> RECONCILING -> Gate 2 clean_receipts -> IDLE.
    const gen2 = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
      predecessor_anchor_comment_id: 9401,
    });
    expect(gen2.status).toBe(200);
    expect(gen2.body.generation).toBe(2);

    const payloadSha2 = "3".repeat(64);
    provider.comments.set(
      9404,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:intent:v1",
        record_id: "rec-intent-gen2",
        operation_id: "op-gen2",
        writer_epoch: 2,
        pr_head_sha: HEAD_SHA_1,
        effect_kind: "pull_request_review",
        payload_sha256: payloadSha2,
        target_digest: "4".repeat(64),
        generation: 2,
        target_location: "pr:42",
      }),
    );
    provider.comments.set(
      9405,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:receipt:v1",
        record_id: "rec-receipt-gen2",
        operation_id: "op-gen2",
        writer_epoch: 2,
        github_effect_id: 5002,
        payload_sha256: payloadSha2,
        completed_at: "2026-11-27T00:08:00Z",
      }),
    );

    const relGen2 = await engine.handleRelease(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 2,
      lease_epoch: 2,
      reservation_id: gen2.body.reservation_id,
    });
    expect(relGen2.status).toBe(200);
    expect(relGen2.body).toMatchObject({ state: "RECONCILING", token_cleared: true });

    const recGen2 = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 2,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 2,
        intent_resolutions: [
          {
            operation_id: "op-gen2",
            intent_comment_id: 9404,
            resolution: "receipt_present",
            receipt_comment_id: 9405,
          },
        ],
      },
    });
    expect(recGen2.status).toBe(200);
    expect(recGen2.body.state).toBe("IDLE");
  });

  it("rejects empty proved_not_submitted and truncated issueCommentsSince to HOLD without pagination", async () => {
    // 1. Empty intent_resolutions with proved_not_submitted is never accepted -> HOLD
    {
      const { env, engine, store, slotKey42 } = createHarness();
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      const emptyNonSub = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "proved_not_submitted",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [],
        },
      });
      expect(emptyNonSub.status).toBe(409);
      expect(emptyNonSub.body.diagnostic).toMatchObject({
        code: "v6_lease_reconciliation_evidence_invalid",
      });
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }

    // 2. Truncated issueCommentsSince fails closed to HOLD in a single bounded call
    {
      const { env, engine, provider, store, slotKey42 } = createHarness();
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      provider.commentsSinceOverride = { comments: [], truncated: true };
      const trunc = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [],
        },
      });
      expect(trunc.status).toBe(409);
      expect(trunc.body.diagnostic).toMatchObject({
        code: "v6_lease_reconciliation_evidence_invalid",
      });
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
      expect(provider.calls.commentListReads).toBe(1);
    }
  });

  it.each(["V6_WORKFLOW_REF", "V6_PILOT_WORKFLOW_REF"])("continues to reject branch refs in %s", async key => {
    const ref = WORKFLOW_REF.split("@")[0] + "@refs/heads/main";
    const { engine, env, provider } = createHarness({ V6_PILOT_WORKFLOW_REF: undefined, [key]: ref });
    const oidc_token = provider.registerOidc("branch", makeClaims({ job_workflow_ref: ref }));
    expect((await engine.handleStatus(env, { oidc_token, pull_request: 42 })).status).toBe(403);
    expect(provider.calls.mints).toBe(0);
  });

  it("keeps explicit workflow commit pins exact even when a signed SHA has valid syntax", async () => {
    const ref = WORKFLOW_REF.split("@")[0] + "@" + WORKFLOW_SHA;
    const { engine, env, provider } = createHarness({ V6_PILOT_WORKFLOW_REF: ref });
    for (const [sha, status] of [["d".repeat(40), 403], [WORKFLOW_SHA, 200]] as const) {
      const oidc_token = provider.registerOidc(sha, makeClaims({ job_workflow_ref: ref, job_workflow_sha: sha }));
      const result = await engine.handleStatus(env, { oidc_token, pull_request: 42 });
      expect(result.status).toBe(status);
    }
  });

  it.each(["v6", "v6-stable"])("keeps an in-flight %s lease usable after a promotion", async tag => {
    const { engine, env, provider } = createHarness({
      V6_PILOT_REPOSITORIES: undefined, V6_PILOT_WORKFLOW_REF: undefined,
      V6_WORKFLOW_TAG: "v6",
    });
    const claims = makeClaims({
      job_workflow_ref: WORKFLOW_REF.replace("v6-pilot", tag),
      job_workflow_sha: "7".repeat(40),
    });
    const oidc_token = provider.registerOidc("original", claims);
    const acquired = await engine.handleAcquire(env, {
      oidc_token, pull_request: 42, head_sha: HEAD_SHA_1, capabilities: ["review_publish"],
    });
    expect(acquired.status).toBe(200);
    // Another run can already be using a different commit at this exact ref.
    const successor = provider.registerOidc("new", { ...claims, run_id: "50000", job_workflow_sha: "8".repeat(40) });
    expect((await engine.handleStatus(env, { oidc_token: successor, pull_request: 42 })).status).toBe(200);
    const { slot_key, generation, lease_epoch, reservation_id } = acquired.body;
    const release = await engine.handleRelease(env, { oidc_token, slot_key, generation, lease_epoch, reservation_id });
    expect(release.status).toBe(200);
  });

  it.each(["v6", "v6-stable"])("blocks a withdrawn %s SHA and admits a healthy revision", async tag => {
    const { engine, env, provider } = createHarness({
      V6_PILOT_REPOSITORIES: undefined, V6_PILOT_WORKFLOW_REF: undefined,
      V6_WORKFLOW_TAG: "v6", REVOKED_V6_WORKFLOW_SHAS: WORKFLOW_SHA.toUpperCase(),
    });
    const claims = makeClaims({ job_workflow_ref: WORKFLOW_REF.replace("v6-pilot", tag) });
    const request = {
      oidc_token: provider.registerOidc("withdrawn", claims),
      pull_request: 42, head_sha: HEAD_SHA_1, capabilities: ["review_publish"],
    };
    expect((await engine.handleAcquire(env, request)).status).toBe(403);
    expect(provider.calls.mints).toBe(0);
    const oidc_token = provider.registerOidc("healthy", { ...claims, run_id: "50000", job_workflow_sha: "8".repeat(40) });
    expect((await engine.handleAcquire(env, { ...request, oidc_token })).status).toBe(200);
  });

  it.each(["V6_WORKFLOW_REF", "V6_PILOT_WORKFLOW_REF"])("admits an explicit stable %s without an extra flag", async key => {
    const stable = WORKFLOW_REF.replace("v6-pilot", "v6-stable");
    const { env, engine, provider } = createHarness({
      V6_PILOT_WORKFLOW_REF: undefined, [key]: stable,
    });
    const oidc_token = provider.registerOidc("explicit", makeClaims({ job_workflow_ref: stable }));
    const result = await engine.handleStatus(env, { oidc_token, pull_request: 42 });
    expect(result.status).toBe(200);
  });

  it("admits ordinary v6-stable runs and scopes immutable release qualification to the canary", async () => {
    const repository = V6_STABLE_CANARY_REPOSITORY;
    const refSha = "e".repeat(40);
    const caller = `${repository}/.github/workflows/review-sensei-review.yml@refs/pull/42/merge`;
    const stable = "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6-stable";
    const release = stable.replace("v6-stable", "v1.2.3");
    const acquire = async (
      changes: Partial<OidcClaims> = {}, settings: Partial<WorkerEnv> = {},
    ) => {
      const { engine, env, provider } = createHarness({
        V6_PILOT_REPOSITORIES: undefined, V6_PILOT_WORKFLOW_REF: undefined,
        V6_WORKFLOW_TAG: "v6", V6_STABLE_QUALIFICATION_ENABLED: "true", ...settings,
      });
      const claims = makeClaims({
        repository, repository_id: V6_STABLE_CANARY_ID, repository_owner: "malsabbagh",
        workflow_ref: caller, job_workflow_ref: release, job_workflow_sha: refSha, ...changes,
      });
      provider.repoInfo = { id: claims.repository_id, fork: false, default_branch: "main" };
      provider.prBindings.set(42, {
        head_sha: HEAD_SHA_1, base_repo_id: claims.repository_id, state: "open",
        head_repo_id: claims.repository_id, is_fork_pr: false,
      });
      const result = await engine.handleAcquire(env, {
        oidc_token: provider.registerOidc("canary", claims),
        pull_request: 42, head_sha: HEAD_SHA_1, capabilities: ["review_publish"],
      });
      if (result.status === 200) {
        // Later lease operations identify the PR by its slot, not pull_request.
        const releaseResult = await engine.handleRelease(env, {
          oidc_token: "canary", slot_key: result.body.slot_key, generation: result.body.generation,
          lease_epoch: result.body.lease_epoch, reservation_id: result.body.reservation_id,
        });
        expect(releaseResult.status).toBe(200);
      } else {
        expect(provider.calls.mints).toBe(0);
      }
      return result.status;
    };
    const ordinary = {
      repository: "malsabbagh/ordinary", repository_id: 1234,
      workflow_ref: caller.replace(repository, "malsabbagh/ordinary"),
      job_workflow_ref: stable,
    };
    expect(await acquire(ordinary, { V6_STABLE_QUALIFICATION_ENABLED: undefined })).toBe(200);
    expect(await acquire(ordinary, { V6_PILOT_REPOSITORIES: ordinary.repository })).toBe(403);
    expect(await acquire({ ...ordinary, job_workflow_sha: "invalid" })).toBe(403);
    expect(await acquire()).toBe(200);
    expect(await acquire({ job_workflow_sha: WORKFLOW_SHA })).toBe(200);
    expect(await acquire({}, { REVOKED_V6_WORKFLOW_SHAS: refSha })).toBe(403);
    for (const flag of [undefined, "false", "TRUE", "1"]) {
      expect(await acquire({}, { V6_STABLE_QUALIFICATION_ENABLED: flag })).toBe(403);
    }
    for (const changes of [
      { ...ordinary, job_workflow_ref: release },
      { repository_id: V6_STABLE_CANARY_ID + 1 },
      { job_workflow_ref: release.replace("refs/tags/", "refs/heads/") },
      { job_workflow_sha: "invalid" },
    ]) expect(await acquire(changes)).toBe(403);
  });

  it("accepts review-sensei-v6-pilot.yml@refs/tags/<tag> under V6_PILOT_WORKFLOW_TAG from verified claims", async () => {
    const tag = "v6-pilot-rc1";
    const pilotWorkflowRef = `malsabbagh/review-sensei/.github/workflows/review-sensei-v6-pilot.yml@refs/tags/${tag}`;
    const { env, engine, provider } = createHarness({
      V6_PILOT_WORKFLOW_REF: undefined,
      V6_PILOT_WORKFLOW_TAG: tag,
    });
    provider.registerOidc(
      "oidc-pilot-tag",
      makeClaims({
        run_id: "20001",
        run_attempt: "1",
        job_workflow_ref: pilotWorkflowRef,
        job_workflow_sha: WORKFLOW_SHA,
      }),
    );

    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-pilot-tag",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acq.status).toBe(200);
    expect(acq.body.state).toBe("ACTIVE");

    // Malformed workflow identity must still be rejected.
    provider.registerOidc(
      "oidc-pilot-bad-sha",
      makeClaims({
        run_id: "20002",
        run_attempt: "1",
        job_workflow_ref: pilotWorkflowRef,
        job_workflow_sha: "malformed",
      }),
    );
    const badSha = await engine.handleStatus(env, {
      oidc_token: "oidc-pilot-bad-sha",
      pull_request: 42,
    });
    expect(badSha.status).toBe(403);
    expect(badSha.body.diagnostic).toMatchObject({ code: "v6_lease_unauthorized_tuple" });

    // Official V6_WORKFLOW_TAG accepts review-sensei-v6.yml@refs/tags/<tag> with no repo allowlist.
    const officialTag = "v6";
    const officialWorkflowRef = `malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/${officialTag}`;
    const officialEnv = {
      ...env,
      V6_PILOT_REPOSITORIES: undefined,
      V6_PILOT_WORKFLOW_REF: undefined,
      V6_PILOT_WORKFLOW_TAG: undefined,
      V6_WORKFLOW_TAG: officialTag,
    };
    provider.registerOidc(
      "oidc-official-tag",
      makeClaims({
        run_id: "20003",
        run_attempt: "1",
        job_workflow_ref: officialWorkflowRef,
        job_workflow_sha: WORKFLOW_SHA,
      }),
    );
    const officialAcq = await engine.handleAcquire(officialEnv, {
      oidc_token: "oidc-official-tag",
      pull_request: 43,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(officialAcq.status).toBe(200);
    expect(officialAcq.body.state).toBe("ACTIVE");
  });

  it("admits any installed non-fork repo when V6_WORKFLOW_TAG='v6' without any repo allowlist while keeping v5 writers enabled and rollback enforced", async () => {
    const { engine, provider } = createHarness({
      V6_PILOT_REPOSITORIES: undefined,
      V6_PILOT_WORKFLOW_REF: undefined,
      V6_PILOT_WORKFLOW_TAG: undefined,
      V6_WORKFLOW_TAG: "v6",
    });
    const gaEnv = baseEnv({
      V6_PILOT_REPOSITORIES: undefined,
      V6_PILOT_WORKFLOW_REF: undefined,
      V6_PILOT_WORKFLOW_TAG: undefined,
      V6_WORKFLOW_TAG: "v6",
    });

    provider.registerOidc(
      "oidc-ga-other-repo",
      makeClaims({
        repository: NON_PILOT_REPO,
        repository_owner: "acme",
        workflow_ref: `${NON_PILOT_REPO}/.github/workflows/review-sensei-review.yml@refs/pull/42/merge`,
        job_workflow_ref: "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6",
        job_workflow_sha: WORKFLOW_SHA,
      }),
    );
    const acquired = await engine.handleAcquire(gaEnv, {
      oidc_token: "oidc-ga-other-repo",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acquired.status).toBe(200);
    expect(acquired.body.state).toBe("ACTIVE");

    // Wrong workflow ref, bad SHA, fork PR, and rollback repo remain refused.
    provider.registerOidc(
      "oidc-ga-bad-wf",
      makeClaims({
        repository: NON_PILOT_REPO,
        repository_owner: "acme",
        job_workflow_ref: "attacker/repo/.github/workflows/x.yml@refs/tags/v6",
        job_workflow_sha: WORKFLOW_SHA,
      }),
    );
    expect(
      (
        await engine.handleAcquire(gaEnv, {
          oidc_token: "oidc-ga-bad-wf",
          pull_request: 42,
          head_sha: HEAD_SHA_1,
          capabilities: ["review_publish"],
        })
      ).status,
    ).toBe(403);

    provider.registerOidc(
      "oidc-ga-bad-sha",
      makeClaims({
        repository: NON_PILOT_REPO,
        repository_owner: "acme",
        job_workflow_ref: "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6",
        job_workflow_sha: "malformed",
      }),
    );
    expect(
      (
        await engine.handleAcquire(gaEnv, {
          oidc_token: "oidc-ga-bad-sha",
          pull_request: 42,
          head_sha: HEAD_SHA_1,
          capabilities: ["review_publish"],
        })
      ).status,
    ).toBe(403);

    provider.prBindings.set(43, {
      head_sha: HEAD_SHA_1,
      base_repo_id: 987654321,
      state: "open",
      head_repo_id: 555555,
      is_fork_pr: true,
    });
    expect(
      (
        await engine.handleAcquire(gaEnv, {
          oidc_token: "oidc-ga-other-repo",
          pull_request: 43,
          head_sha: HEAD_SHA_1,
          capabilities: ["review_publish"],
        })
      ).status,
    ).toBe(403);

    const rollbackEnv = { ...gaEnv, V6_ROLLBACK_REPOSITORIES: NON_PILOT_REPO };
    expect(
      (
        await engine.handleAcquire(rollbackEnv, {
          oidc_token: "oidc-ga-other-repo",
          pull_request: 44,
          head_sha: HEAD_SHA_1,
          capabilities: ["review_publish"],
        })
      ).status,
    ).toBe(403);

    // Existing v5 repositories keep receiving v5 write tokens when V6_WORKFLOW_TAG='v6' without a pilot allowlist.
    const fakeGithub = {
      publicWorkflowRuntimeShas: vi.fn(async () => ({
        commitSha: WORKFLOW_SHA,
        refSha: WORKFLOW_SHA,
      })),
      installationFor: vi.fn(async () => 2468),
      installationToken: vi.fn(async () => ({ token: "meta-tok" })),
      repositoryInfo: vi.fn(async () => ({ id: 987654321, fork: false })),
      capabilityToken: vi.fn(async () => "v5-write-tok"),
      pullRequestHead: vi.fn(async () => HEAD_SHA_1),
    };
    Object.assign(fakeGithub, { withRequestLifetime: vi.fn(() => fakeGithub) });
    const kp = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    const pubJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    const b64url = (data: Uint8Array) =>
      Buffer.from(data).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const nowSec = Math.floor(Date.now() / 1000);
    const hdr = b64url(new TextEncoder().encode(JSON.stringify({ alg: "RS256", kid: "k1" })));
    const pld = b64url(
      new TextEncoder().encode(
        JSON.stringify({
          ...makeClaims({
            iat: nowSec,
            exp: nowSec + 300,
            repository: NON_PILOT_REPO,
            repository_owner: "acme",
            workflow_ref: `${NON_PILOT_REPO}/.github/workflows/review-sensei-review.yml@refs/pull/42/merge`,
            job_workflow_ref: "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@refs/tags/v5",
            run_id: "20001",
            run_attempt: "1",
          }),
          repository_id: "987654321",
          actor_id: "42",
        }),
      ),
    );
    const sig = new Uint8Array(
      await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        kp.privateKey,
        new TextEncoder().encode(`${hdr}.${pld}`),
      ),
    );
    const v5Jwt = `${hdr}.${pld}.${b64url(sig)}`;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ keys: [{ ...pubJwk, kid: "k1", use: "sig", alg: "RS256" }] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
    try {
      resetOidcJwksCacheForTesting();
      const broker = new TokenBroker(gaEnv, fakeGithub as never);
      await expect(
        broker.exchange({
          oidc_token: v5Jwt,
          capability: "review_publish",
          session_attestation: {
            version: 3,
            purpose: "review",
            repository: NON_PILOT_REPO,
            repository_id: 987654321,
            pull_request: 42,
            head_sha: HEAD_SHA_1,
            run_id: "20001",
            run_attempt: 1,
            job: "hosted",
            job_workflow_ref:
              "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@refs/tags/v5",
            job_workflow_sha: WORKFLOW_SHA,
            issued_at: nowSec,
            expires_at: nowSec + 300,
            audience: "reviewsensei-run-action",
            source: { kind: "pull_request", id: 42, updated_at: null, body_sha256: null },
          },
        }),
      ).resolves.toEqual({ token: "v5-write-tok", capability: "review_publish" });
    } finally {
      fetchSpy.mockRestore();
      resetOidcJwksCacheForTesting();
    }
  });


  it("keeps legacy receipts valid when stable enrollment pins a different release", async () => {
    const { env } = createHarness();
    const source = { installationId: 12, repositoryId: 101, repository: "acme/source" };
    const stable = { installationId: 34, repositoryId: 102, repository: "acme/stable" };
    const policy = {
      app_id: 12345, start_at: "2026-11-01T00:00:00Z",
      tag_object: "e".repeat(40), source_sha: WORKFLOW_SHA, activations: [],
    };
    const stable_release = { tag_object: "9".repeat(40), source_sha: "8".repeat(40) };
    // Generated with aeb8213c4's receipt implementation and SIGNING_KEY.
    const original = "ELSW_lIctdr2vgRqbdw-y2MrE1XRmSp_cf4vBF2FFqc";
    env.V6_NEW_INSTALL_ONBOARDING = JSON.stringify({ ...policy, stable_release });
    const added = await generateOnboardingReceipt(env, readV6Onboarding(env)!, stable, "v6-stable");
    env.V6_NEW_INSTALL_ONBOARDING = JSON.stringify({
      ...policy, stable_release,
      activations: [source, stable].map(({ installationId, repositoryId, repository }, i) => ({
        installation_id: installationId, repository_id: repositoryId, repository,
        receipt: [original, added][i], fenced_at: "2026-11-02T00:00:00Z",
      })),
    });
    for (const [identity, tag, pin, other] of [
      [source, "v6", policy, stable_release],
      [stable, "v6-stable", stable_release, policy],
    ] as const) {
      const claims = makeClaims({
        repository: identity.repository, repository_id: identity.repositoryId,
        workflow_ref: identity.repository + "/.github/workflows/review-sensei-review.yml@refs/pull/42/merge",
        job_workflow_ref: "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/" + tag,
        job_workflow_sha: pin.source_sha,
      });
      const now = Date.parse("2026-11-02T02:00:00Z");
      await expect(v6OnboardingFencesV5(env, identity.repositoryId)).resolves.toBe(true);
      await expect(requireV6Admission(env, claims, now)).resolves.toMatchObject({ installationId: identity.installationId });
      await expect(requireV6Admission(env, { ...claims, job_workflow_sha: other.source_sha }, now))
        .rejects.toThrow("v6_lease_unauthorized_tuple");
      if (tag === "v6-stable") {
        const rotated = { tag_object: "5".repeat(40), source_sha: "6".repeat(40) };
        const config = JSON.parse(env.V6_NEW_INSTALL_ONBOARDING!);
        env.V6_NEW_INSTALL_ONBOARDING = JSON.stringify({ ...config, stable_release: rotated });
        await expect(v6OnboardingFencesV5(env, identity.repositoryId)).resolves.toBe(true);
        await expect(requireV6Admission(env, claims, now)).rejects.toThrow("v6_lease_unauthorized_tuple");
        await expect(requireV6Admission(env, { ...claims, job_workflow_sha: rotated.source_sha }, now))
          .resolves.toMatchObject({ installationId: identity.installationId });
        delete config.stable_release;
        env.V6_NEW_INSTALL_ONBOARDING = JSON.stringify(config);
        await expect(v6OnboardingFencesV5(env, identity.repositoryId)).resolves.toBe(true);
        await expect(requireV6Admission(env, claims, now)).rejects.toThrow("v6_lease_unauthorized_tuple");
      }
    }
  });

  it("drains an enrolled writer before rotating the stable release and admits only the promoted SHA", async () => {
    const { env, engine, provider, clock, store } = createHarness({
      V6_PILOT_REPOSITORIES: undefined, V6_PILOT_WORKFLOW_REF: undefined,
    });
    const identity = { installationId: 67890, repositoryId: 987654321, repository: PILOT_REPO };
    const policy = {
      app_id: 12345, start_at: "2026-11-01T00:00:00Z", tag_object: "e".repeat(40), source_sha: WORKFLOW_SHA,
      stable_release: { tag_object: "9".repeat(40), source_sha: "8".repeat(40) },
    };
    env.V6_NEW_INSTALL_ONBOARDING = JSON.stringify({ ...policy, activations: [] });
    const receipt = await generateOnboardingReceipt(env, readV6Onboarding(env)!, identity, "v6-stable");
    const activations = [{
      installation_id: identity.installationId, repository_id: identity.repositoryId,
      repository: identity.repository, receipt, fenced_at: "2026-11-02T00:00:00Z",
    }];
    env.V6_NEW_INSTALL_ONBOARDING = JSON.stringify({ ...policy, activations });
    clock.now = Date.parse("2026-11-02T01:02:00Z");
    provider.prBindings.set(42, { ...provider.prBindings.get(42)!, created_at: "2026-11-02T01:00:01Z" });
    const claims = makeClaims({
      workflow_ref: PILOT_REPO + "/.github/workflows/review-sensei-review.yml@refs/pull/42/merge",
      job_workflow_ref: WORKFLOW_REF.replace("v6-pilot", "v6-stable"),
      job_workflow_sha: policy.stable_release.source_sha,
    });
    const oidc_token = provider.registerOidc("enrolled", claims);
    const request = { oidc_token, pull_request: 42, head_sha: HEAD_SHA_1, capabilities: ["review_publish"] };
    const acquired = await engine.handleAcquire(env, request);
    expect(acquired.status).toBe(200);
    const { slot_key, generation, lease_epoch, reservation_id } = acquired.body;
    const drain = { ...env, V6_ROLLBACK_REPOSITORIES: PILOT_REPO };
    expect((await engine.handleAcquire(drain, request)).status).toBe(403);
    const release = { oidc_token, slot_key, generation, lease_epoch, reservation_id };
    const stable_release = { tag_object: "6".repeat(40), source_sha: "7".repeat(40) };
    const rotated = { ...env, V6_NEW_INSTALL_ONBOARDING: JSON.stringify({ ...policy, stable_release, activations }) };
    // Premature rotation fails closed. Restore the original pin under the
    // acquisition hold to settle the exact reservation before promotion.
    expect((await engine.handleRelease(rotated, release)).status).toBe(403);
    expect((await engine.handleRelease(drain, release)).status).toBe(200);
    const settled = await engine.handleCompleteReconcile(drain, {
      oidc_token, slot_key, generation, reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: { old_generation: generation, intent_resolutions: [] },
    });
    expect(settled.status).toBe(200);
    expect((await store.getSlot(String(slot_key)))?.state).toBe("IDLE");
    expect((await engine.handleAcquire(rotated, request)).status).toBe(403);
    const successor = provider.registerOidc("promoted", {
      ...claims, run_id: "50000", job_workflow_sha: stable_release.source_sha,
    });
    expect((await engine.handleAcquire(rotated, { ...request, oidc_token: successor })).status).toBe(200);
  });

  it("independently requires the activated enrollment, installation, and exact signed v6 ref", async () => {
    const { env, clock, engine, provider } = createHarness({
      V6_PILOT_REPOSITORIES: undefined,
      V6_PILOT_WORKFLOW_REF: undefined,
    });
    const approvedConfiguration = {
      app_id: 12345,
      start_at: "2026-11-01T00:00:00Z",
      tag_object: "e".repeat(40),
      source_sha: WORKFLOW_SHA,
      activations: [],
    };
    const identity = { installationId: 67890, repositoryId: 987654321, repository: PILOT_REPO };
    env.V6_NEW_INSTALL_ONBOARDING = JSON.stringify(approvedConfiguration);
    const receipt = await generateOnboardingReceipt(env, readV6Onboarding(env)!, identity, "v6");
    env.V6_NEW_INSTALL_ONBOARDING = JSON.stringify({
      ...approvedConfiguration,
      activations: [{
        installation_id: identity.installationId, repository_id: identity.repositoryId,
        repository: identity.repository, receipt, fenced_at: "2026-11-02T00:00:00Z",
      }],
    });
    clock.now = Date.parse("2026-11-02T01:02:00Z");
    provider.registerOidc("onboarded-workflow", makeClaims({
      workflow_ref: PILOT_REPO + "/.github/workflows/review-sensei-review.yml@refs/pull/42/merge",
      job_workflow_ref: "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6",
    }));
    const request = {
      oidc_token: "onboarded-workflow", pull_request: 42, head_sha: HEAD_SHA_1, capabilities: ["review_publish"],
    };
    provider.registerOidc("wrong-enrollment-sha", makeClaims({
      workflow_ref: PILOT_REPO + "/.github/workflows/review-sensei-review.yml@refs/pull/42/merge",
      job_workflow_ref: "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6",
      job_workflow_sha: "d".repeat(40),
    }));
    expect((await engine.handleAcquire(env, { ...request, oidc_token: "wrong-enrollment-sha" })).status).toBe(403);
    provider.installationId = 67891;
    expect((await engine.handleAcquire(env, request)).status).toBe(403);
    provider.installationId = 67890;
    clock.trusted = false;
    expect((await engine.handleAcquire(env, request)).status).toBe(403);
    expect(provider.calls.mints).toBe(0);
    clock.trusted = true;
    const originalBinding = provider.prBindings.get(42)!;
    for (const created_at of [undefined, "2026-11-02T00:01:00Z", "2026-11-02T01:00:00Z"]) {
      provider.prBindings.set(42, { ...originalBinding, created_at });
      expect((await engine.handleAcquire(env, request)).status).toBe(403);
      expect(provider.calls.mints).toBe(0);
    }
    const admission = { oidc_token: request.oidc_token, pull_request: 42, analysis_head_sha: HEAD_SHA_1 };
    const beforeAnalysis = await engine.handleStatus(env, { oidc_token: request.oidc_token, pull_request: 42 });
    expect((await engine.handleStatus(env, admission)).status).toBe(403);
    provider.prBindings.set(42, { ...originalBinding, created_at: "2026-11-02T01:00:01Z" });
    for (const event of ["pull_request", "workflow_dispatch", "issue_comment", "pull_request_review_comment"]) {
      const ref = event === "workflow_dispatch" || event === "issue_comment" ? "refs/heads/main" : "refs/pull/42/merge";
      const claims = makeClaims({
        event_name: event, ref,
        workflow_ref: PILOT_REPO + "/.github/workflows/review-sensei-review.yml@" + ref,
        job_workflow_ref: "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6",
      });
      provider.registerOidc("entry-" + event, claims);
      const response = await engine.handleStatus(env, { ...admission, oidc_token: "entry-" + event });
      expect(response.status).toBe(200);
      expect(response.body).toMatchObject({ state: "IDLE", generation: beforeAnalysis.body.generation, analysis_head_sha: HEAD_SHA_1 });
      expect((await engine.handleAcquire(env, { ...request, oidc_token: "entry-" + event, capabilities: ["learning_write"] })).status).toBe(403);
      const otherRef = ref.startsWith("refs/pull/") ? "refs/pull/43/merge" : "refs/heads/other";
      provider.registerOidc("other-ref", { ...claims, ref: otherRef,
        workflow_ref: PILOT_REPO + "/.github/workflows/review-sensei-review.yml@" + otherRef });
      expect((await engine.handleStatus(env, { ...admission, oidc_token: "other-ref" })).status).toBe(403);
      expect((await engine.handleAcquire(env, { ...request, oidc_token: "other-ref" })).status).toBe(403);
    }
    expect((await engine.handleStatus(env, { ...admission, analysis_head_sha: "0".repeat(40) })).status).toBe(403);
    expect((await engine.handleStatus({ ...env, V6_PILOT_ROLLBACK_REPOSITORIES: PILOT_REPO }, admission)).status).toBe(403);
    const cleanBinding = provider.prBindings.get(42)!;
    provider.prBindings.set(42, { ...cleanBinding, head_repo_id: 100, is_fork_pr: true });
    expect((await engine.handleStatus(env, admission)).status).toBe(403);
    provider.prBindings.set(42, cleanBinding);
    expect(provider.calls.mints).toBe(0);
    const holding = await engine.handleAcquire({ ...env, V6_PILOT_ROLLBACK_REPOSITORIES: PILOT_REPO }, request);
    expect(holding.status).toBe(403);
    expect(holding.body.diagnostic).toMatchObject({ code: "v6_lease_rollback_blocked" });
    expect(provider.calls.mints).toBe(0);
    expect((await engine.handleAcquire(env, request)).status).toBe(200);
    expect(provider.calls.mints).toBe(1);
  });

  it.each([false, true])("checks Unicode batch records during reconciliation (tampered=%s)", async (tampered) => {
    const { env, engine, provider, slotKey42, store } = createHarness();
    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acq.status).toBe(200);
    const payload = {
      schema: "reviewsensei:v6:batch-output:v1",
      record_id: "batch-output:op:0:1",
      summary: "first\u2028second\u2029third",
    };
    const record = await buildLedgerComment(new V6EscrowCrypto(SIGNING_KEY), payload);
    const body = tampered ? record.body.replace("third", "changed") : record.body;
    provider.comments.set(record.id, { ...record, body });
    expect(await parseAndVerifyPrLedgerMarker(body)).toEqual(
      tampered ? null : { sha256: await sha256Hex(canonicalJsonString(payload)), payload },
    );
    const released = await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });
    expect(released.status).toBe(200);
    const completed = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
    });
    expect(completed.status).toBe(tampered ? 409 : 200);
    expect((await store.getSlot(slotKey42))?.state).toBe(tampered ? "HOLD" : "IDLE");
    expect(provider.calls.mints).toBe(1);
  });

  it("floors issueCommentsSince down by 2s to whole seconds for sub-second acquired_at_ms", async () => {
    const { env, clock, engine, provider, slotKey42 } = createHarness();
    // Set sub-second timestamp: ...005.678s -> -2000ms = ...003.678s -> floor = ...003.000s
    clock.now = 1_795_000_005_678;

    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acq.status).toBe(200);

    clock.now = 1_795_000_020_123;
    const rel = await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });
    expect(rel.status).toBe(200);

    const rec = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 1,
        intent_resolutions: [],
      },
    });
    expect(rec.status).toBe(200);
    expect(rec.body.state).toBe("IDLE");
    expect(provider.issueCommentsSinceArgs).toEqual([
      new Date(1_795_000_003_000).toISOString(),
    ]);
  });

  it("preserves predecessor acquired_at across cold-start HOLD -> enter_reconcile -> complete-reconcile", async () => {
    const { env, clock, engine, provider, store, slotKey42 } = createHarness();
    const crypto = new V6EscrowCrypto(SIGNING_KEY);
    const predecessorAcquiredAtMs = 1_795_000_010_750;
    const intentCreatedAtMs = 1_795_000_012_400;
    const coldStartHoldAtMs = 1_795_000_090_000;

    // Predecessor owner (gen 1) acquired earlier and wrote intent before cold-start.
    const ownerMac1 = await crypto.signOwnerAttestation({
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: "res-gen1",
      run_id: "10001",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_1,
      workflow_sha: WORKFLOW_SHA,
    });
    provider.comments.set(
      9501,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:owner:v1",
        record_id: "rec-owner-gen1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: "res-gen1",
        operation_id: "op-gen1",
        run_id: "10001",
        run_attempt: 1,
        pr_head_sha: HEAD_SHA_1,
        workflow_sha: WORKFLOW_SHA,
        acquired_at: new Date(predecessorAcquiredAtMs).toISOString(),
        expires_at: new Date(predecessorAcquiredAtMs + 3_600_000).toISOString(),
        coordinator_attestation_mac: ownerMac1,
      }),
    );
    provider.commentCreatedAtMs.set(9501, predecessorAcquiredAtMs + 50);

    const payloadSha = "5".repeat(64);
    provider.comments.set(
      9502,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:intent:v1",
        record_id: "rec-intent-gen1",
        operation_id: "op-gen1",
        writer_epoch: 1,
        pr_head_sha: HEAD_SHA_1,
        effect_kind: "pull_request_review",
        payload_sha256: payloadSha,
        target_digest: "6".repeat(64),
        generation: 1,
        target_location: "pr:42",
      }),
    );
    provider.commentCreatedAtMs.set(9502, intentCreatedAtMs);

    provider.comments.set(
      9503,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:receipt:v1",
        record_id: "rec-receipt-gen1",
        operation_id: "op-gen1",
        writer_epoch: 1,
        github_effect_id: 5050,
        payload_sha256: payloadSha,
        completed_at: new Date(intentCreatedAtMs + 500).toISOString(),
      }),
    );
    provider.commentCreatedAtMs.set(9503, intentCreatedAtMs + 500);

    // Predecessor run is terminal so enter_reconcile is cleared.
    provider.runAttempts.set("10001:1", {
      run_id: "10001",
      run_attempt: 1,
      status: "completed",
      conclusion: "failure",
      head_sha: HEAD_SHA_1,
    });

    // Cold-start acquire with predecessor_anchor_comment_id creates HOLD much later.
    clock.now = coldStartHoldAtMs;
    const coldAcq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
      predecessor_anchor_comment_id: 9501,
    });
    expect(coldAcq.status).toBe(409);
    expect(coldAcq.body.diagnostic).toMatchObject({
      code: "v6_lease_slot_continuity_unproved",
    });
    const heldSlot = await store.getSlot(slotKey42);
    expect(heldSlot?.state).toBe("HOLD");
    expect(heldSlot?.acquired_at_ms).toBe(predecessorAcquiredAtMs);

    // enter_reconcile transitions HOLD -> RECONCILING while preserving acquired_at_ms.
    provider.comments.set(
      9504,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:hold:v1",
        record_id: "rec-hold-cold-gen1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        operation_id: "op-gen1",
        pr_head_sha: HEAD_SHA_1,
        reason_code: "v6_lease_slot_continuity_unproved",
        missing_evidence: ["intent:op-gen1"],
        held_at: new Date(coldStartHoldAtMs).toISOString(),
        resolved_by_record_id: null,
      }),
    );
    provider.commentCreatedAtMs.set(9504, coldStartHoldAtMs + 100);
    clock.now = coldStartHoldAtMs + 5_000;
    const enterRec = await engine.handleResolveHold(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 1,
      hold_record_comment_id: 9504,
      resolution_kind: "enter_reconcile",
      anchor_comment_id: 9501,
    });
    expect(enterRec.status).toBe(200);
    expect(enterRec.body.state).toBe("RECONCILING");

    // complete-reconcile uses predecessor acquired_at (floored -2s), catching intent 9502 written before cold-start.
    const recDone = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 1,
        intent_resolutions: [
          {
            operation_id: "op-gen1",
            intent_comment_id: 9502,
            resolution: "receipt_present",
            receipt_comment_id: 9503,
          },
        ],
      },
    });
    expect(recDone.status).toBe(200);
    expect(recDone.body.state).toBe("IDLE");
    expect(provider.issueCommentsSinceArgs[0]).toBe(
      new Date(1_795_000_008_000).toISOString(),
    );

    // Also verify fallback when an existing HOLD row has acquired_at_ms === null.
    await store.putSlot({
      slot_key: slotKey42,
      state: "HOLD",
      generation: 1,
      lease_epoch: 1,
      reservation_id: null,
      owner_run_id: "10002",
      owner_run_attempt: 1,
      owner_head_sha: HEAD_SHA_1,
      owner_workflow_sha: WORKFLOW_SHA,
      owner_job: "ReviewSensei v6",
      owner_comment_id: 9501,
      owner_record_sha256: null,
      acquired_at_ms: null,
      token_expires_at_ms: null,
      token_cleared: true,
      clock_margin_ms: 300_000,
      encrypted_escrow: null,
      last_reason_code: "v6_lease_slot_continuity_unproved",
      updated_at_ms: coldStartHoldAtMs,
    });
    const enterRecFallback = await engine.handleResolveHold(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 1,
      hold_record_comment_id: 9504,
      resolution_kind: "enter_reconcile",
      anchor_comment_id: 9501,
    });
    expect(enterRecFallback.status).toBe(200);
    const recFallback = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 1,
        intent_resolutions: [
          {
            operation_id: "op-gen1",
            intent_comment_id: 9502,
            resolution: "receipt_present",
            receipt_comment_id: 9503,
          },
        ],
      },
    });
    expect(recFallback.status).toBe(200);
    expect(recFallback.body.state).toBe("IDLE");
    expect(provider.issueCommentsSinceArgs[1]).toBe(
      new Date(1_795_000_008_000).toISOString(),
    );
  });

  it("completes reconcile on HEAD_A slot with HEAD_A anchor when req.head_sha is HEAD_B (anchored takeover), and when req.head_sha is HEAD_A", async () => {
    const setupCrashedHeadA = async () => {
      const harness = createHarness();
      const { env, engine, provider, slotKey42 } = harness;
      const crypto = new V6EscrowCrypto(SIGNING_KEY);

      const gen1 = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      expect(gen1.status).toBe(200);

      const mac1 = await crypto.signOwnerAttestation({
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: gen1.body.reservation_id as string,
        run_id: "10001",
        run_attempt: 1,
        pr_head_sha: HEAD_SHA_1,
        workflow_sha: WORKFLOW_SHA,
      });
      provider.comments.set(
        9601,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:owner:v1",
          record_id: "rec-owner-heada",
          slot_key: slotKey42,
          generation: 1,
          lease_epoch: 1,
          reservation_id: gen1.body.reservation_id,
          operation_id: "op-heada",
          run_id: "10001",
          run_attempt: 1,
          pr_head_sha: HEAD_SHA_1,
          workflow_sha: WORKFLOW_SHA,
          acquired_at: "2026-11-27T00:00:00Z",
          expires_at: "2026-11-27T01:00:00Z",
          coordinator_attestation_mac: mac1,
        }),
      );
      const shaA = "a".repeat(64);
      provider.comments.set(
        9602,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:intent:v1",
          record_id: "rec-intent-heada",
          operation_id: "op-heada",
          writer_epoch: 1,
          pr_head_sha: HEAD_SHA_1,
          effect_kind: "pull_request_review",
          payload_sha256: shaA,
          target_digest: "b".repeat(64),
          generation: 1,
          target_location: "pr:42",
        }),
      );
      provider.reviews.set(5601, {
        id: 5601,
        login: "reviewsensei[bot]",
        userType: "Bot",
        commit_id: HEAD_SHA_1,
        body: `Review body <!-- reviewsensei:v6:effect op=op-heada sha256=${shaA} -->`,
        state: "COMMENTED",
        performedViaAppId: 12345,
      });

      provider.runAttempts.set("10001:1", {
        run_id: "10001",
        run_attempt: 1,
        status: "completed",
        conclusion: "failure",
        head_sha: HEAD_SHA_1,
      });
      provider.prBindings.set(42, {
        head_sha: HEAD_SHA_2,
        base_repo_id: 987654321,
        state: "open",
        head_repo_id: 987654321,
        is_fork_pr: false,
      });

      const drained = await engine.handleDrain(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        expected_generation: 1,
        predecessor_anchor_comment_id: 9601,
      });
      expect(drained.status).toBe(200);
      expect(drained.body.state).toBe("RECONCILING");
      return harness;
    };

    // Case A: req.head_sha is HEAD_B while slot.owner_head_sha and anchor are HEAD_A -> anchored takeover succeeds.
    {
      const { env, engine, store, slotKey42 } = await setupCrashedHeadA();
      const recDone = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "adopted_missing_receipt",
        reconciliation_evidence: {
          old_generation: 1,
          old_owner_comment_id: 9601,
          intent_resolutions: [
            {
              operation_id: "op-heada",
              intent_comment_id: 9602,
              resolution: "adopted_effect",
              native_effect_kind: "pull_request_review",
              native_effect_id: 5601,
            },
          ],
        },
        anchor_comment_id: 9601,
        head_sha: HEAD_SHA_2,
      });
      expect(recDone.status).toBe(200);
      expect(recDone.body.state).toBe("IDLE");

      const gen2 = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-2",
        pull_request: 42,
        head_sha: HEAD_SHA_2,
        capabilities: ["review_publish"],
        predecessor_anchor_comment_id: 9601,
      });
      expect(gen2.status).toBe(200);
      expect(gen2.body.state).toBe("ACTIVE");
      expect(gen2.body.generation).toBe(2);
      expect((await store.getSlot(slotKey42))?.owner_head_sha).toBe(HEAD_SHA_2);
    }

    // Case B: req.head_sha is reconciled HEAD_A matching slot.owner_head_sha -> succeeds then acquires HEAD_B.
    {
      const { env, engine, store, slotKey42 } = await setupCrashedHeadA();
      const recDone = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "adopted_missing_receipt",
        reconciliation_evidence: {
          old_generation: 1,
          old_owner_comment_id: 9601,
          intent_resolutions: [
            {
              operation_id: "op-heada",
              intent_comment_id: 9602,
              resolution: "adopted_effect",
              native_effect_kind: "pull_request_review",
              native_effect_id: 5601,
            },
          ],
        },
        anchor_comment_id: 9601,
        head_sha: HEAD_SHA_1,
      });
      expect(recDone.status).toBe(200);
      expect(recDone.body.state).toBe("IDLE");

      const gen2 = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-2",
        pull_request: 42,
        head_sha: HEAD_SHA_2,
        capabilities: ["review_publish"],
        predecessor_anchor_comment_id: 9601,
      });
      expect(gen2.status).toBe(200);
      expect(gen2.body.state).toBe("ACTIVE");
      expect(gen2.body.generation).toBe(2);
      expect((await store.getSlot(slotKey42))?.owner_head_sha).toBe(HEAD_SHA_2);
    }
  });

  it("enforces handleCompleteReconcile pre-lock 409 guards, lease_epoch lock race, and unanchored head_sha mismatch HOLD", async () => {
    // 1. Missing slot -> 409 v6_lease_rollback_blocked (slot_state: IDLE)
    {
      const { env, engine, slotKey42 } = createHarness();
      const missing = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
      });
      expect(missing.status).toBe(409);
      expect(missing.body.diagnostic).toMatchObject({ code: "v6_lease_rollback_blocked" });
      expect(missing.body.slot_state).toBe("IDLE");
    }

    // 2. Non-RECONCILING slot -> 409 state conflict (ACTIVE -> v6_lease_active_other_owner)
    {
      const { env, engine, slotKey42 } = createHarness();
      await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      const wrongState = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
      });
      expect(wrongState.status).toBe(409);
      expect(wrongState.body.diagnostic).toMatchObject({ code: "v6_lease_active_other_owner" });
      expect(wrongState.body.slot_state).toBe("ACTIVE");
    }

    // 3. Generation mismatch -> 409 v6_lease_rollback_blocked (slot_state: RECONCILING)
    {
      const { env, engine, store, slotKey42 } = createHarness();
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      const badGen = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 2,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: { old_generation: 2, intent_resolutions: [] },
      });
      expect(badGen.status).toBe(409);
      expect(badGen.body.diagnostic).toMatchObject({ code: "v6_lease_rollback_blocked" });
      expect(badGen.body.slot_state).toBe("RECONCILING");

      // 4. lease_epoch changed between pre-lock read and reconcilePrep lock -> 409 v6_lease_rollback_blocked
      const origGetSlot = store.getSlot.bind(store);
      let reads = 0;
      vi.spyOn(store, "getSlot").mockImplementation(async (key) => {
        reads += 1;
        const row = await origGetSlot(key);
        if (reads === 2 && row !== null) {
          return { ...row, lease_epoch: row.lease_epoch + 1 };
        }
        return row;
      });
      const epochRace = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
      });
      expect(epochRace.status).toBe(409);
      expect(epochRace.body.diagnostic).toMatchObject({ code: "v6_lease_rollback_blocked" });
    }

    // 4b. Early anchor verification catch blocks HOLD and returns 409 v6_lease_rollback_blocked if generation/epoch changed
    {
      const { env, engine, store, slotKey42 } = createHarness();
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      const origGetSlot = store.getSlot.bind(store);
      let reads = 0;
      vi.spyOn(store, "getSlot").mockImplementation(async (key) => {
        reads += 1;
        const row = await origGetSlot(key);
        if (reads === 2 && row !== null) {
          return { ...row, lease_epoch: row.lease_epoch + 1 };
        }
        return row;
      });
      const anchorCatchRace = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        anchor_comment_id: 99999,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
      });
      expect(anchorCatchRace.status).toBe(409);
      expect(anchorCatchRace.body.diagnostic).toMatchObject({ code: "v6_lease_rollback_blocked" });
      const slotAfter = await origGetSlot(slotKey42);
      expect(slotAfter?.state).toBe("RECONCILING");
    }

    // 5. Unanchored caller with mismatched req.head_sha -> HOLD v6_lease_slot_continuity_unproved
    {
      const { env, engine, store, slotKey42 } = createHarness();
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      const unanchoredMismatch = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
        head_sha: HEAD_SHA_2,
      });
      expect(unanchoredMismatch.status).toBe(409);
      expect(unanchoredMismatch.body.diagnostic).toMatchObject({
        code: "v6_lease_slot_continuity_unproved",
      });
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }
  });

  it("allows mixed adopted_effect + proved_not_submitted in adopted_missing_receipt and rejects ambiguous_hold", async () => {
    const { env, engine, provider, store, slotKey42 } = createHarness();
    const crypto = new V6EscrowCrypto(SIGNING_KEY);

    const gen1 = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(gen1.status).toBe(200);

    const mac1 = await crypto.signOwnerAttestation({
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: gen1.body.reservation_id as string,
      run_id: "10001",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_1,
      workflow_sha: WORKFLOW_SHA,
    });
    provider.comments.set(
      9701,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:owner:v1",
        record_id: "rec-owner-mixed",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: gen1.body.reservation_id,
        operation_id: "op-mixed-1",
        run_id: "10001",
        run_attempt: 1,
        pr_head_sha: HEAD_SHA_1,
        workflow_sha: WORKFLOW_SHA,
        acquired_at: "2026-11-27T00:00:00Z",
        expires_at: "2026-11-27T01:00:00Z",
        coordinator_attestation_mac: mac1,
      }),
    );

    const sha1 = "1".repeat(64);
    const sha2 = "2".repeat(64);
    provider.comments.set(
      9702,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:intent:v1",
        record_id: "rec-intent-mixed-1",
        operation_id: "op-mixed-1",
        writer_epoch: 1,
        pr_head_sha: HEAD_SHA_1,
        effect_kind: "pull_request_review",
        payload_sha256: sha1,
        target_digest: "3".repeat(64),
        generation: 1,
        target_location: "pr:42",
      }),
    );
    provider.reviews.set(5701, {
      id: 5701,
      login: "reviewsensei[bot]",
      userType: "Bot",
      commit_id: HEAD_SHA_1,
      body: `Review body <!-- reviewsensei:v6:effect op=op-mixed-1 sha256=${sha1} -->`,
      state: "COMMENTED",
      performedViaAppId: 12345,
    });
    provider.comments.set(
      9703,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:intent:v1",
        record_id: "rec-intent-mixed-2",
        operation_id: "op-mixed-2",
        writer_epoch: 1,
        pr_head_sha: HEAD_SHA_1,
        effect_kind: "pull_request_review",
        payload_sha256: sha2,
        target_digest: "4".repeat(64),
        generation: 1,
        target_location: "pr:42",
      }),
    );
    provider.comments.set(
      9704,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:non-submission:v1",
        record_id: "rec-nonsub-mixed-2",
        slot_key: slotKey42,
        generation: 1,
        operation_id: "op-mixed-2",
        pr_head_sha: HEAD_SHA_1,
        proof_kind: "definitive_github_rejection",
        payload_sha256: sha2,
        recorded_at: "2026-11-27T00:05:00Z",
        http_status: 422,
        diagnostic: "rejected",
      }),
    );

    provider.runAttempts.set("10001:1", {
      run_id: "10001",
      run_attempt: 1,
      status: "completed",
      conclusion: "failure",
      head_sha: HEAD_SHA_1,
    });
    const drained = await engine.handleDrain(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      expected_generation: 1,
      predecessor_anchor_comment_id: 9701,
    });
    expect(drained.status).toBe(200);

    // Adding an ambiguous_hold intent must still fail closed to HOLD
    const sha3 = "5".repeat(64);
    provider.comments.set(
      9705,
      await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:intent:v1",
        record_id: "rec-intent-mixed-3",
        operation_id: "op-mixed-3",
        writer_epoch: 1,
        pr_head_sha: HEAD_SHA_1,
        effect_kind: "pull_request_review",
        payload_sha256: sha3,
        target_digest: "6".repeat(64),
        generation: 1,
        target_location: "pr:42",
      }),
    );
    const mixedWithHold = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "adopted_missing_receipt",
      reconciliation_evidence: {
        old_generation: 1,
        old_owner_comment_id: 9701,
        intent_resolutions: [
          {
            operation_id: "op-mixed-1",
            intent_comment_id: 9702,
            resolution: "adopted_effect",
            native_effect_kind: "pull_request_review",
            native_effect_id: 5701,
          },
          {
            operation_id: "op-mixed-2",
            intent_comment_id: 9703,
            resolution: "proved_not_submitted",
            proof_comment_id: 9704,
          },
          {
            operation_id: "op-mixed-3",
            intent_comment_id: 9705,
            resolution: "ambiguous_hold",
          },
        ],
      },
      anchor_comment_id: 9701,
      head_sha: HEAD_SHA_1,
    });
    expect(mixedWithHold.status).toBe(409);
    expect(mixedWithHold.body.diagnostic).toMatchObject({
      code: "v6_lease_reconciliation_evidence_invalid",
    });
    expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");

    // Without the ambiguous_hold intent, mixed adopted_effect + proved_not_submitted succeeds to IDLE
    provider.comments.delete(9705);
    await store.putSlot({
      ...(await store.getSlot(slotKey42))!,
      state: "RECONCILING",
      last_reason_code: null,
    });
    const mixedOk = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-2",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "adopted_missing_receipt",
      reconciliation_evidence: {
        old_generation: 1,
        old_owner_comment_id: 9701,
        intent_resolutions: [
          {
            operation_id: "op-mixed-1",
            intent_comment_id: 9702,
            resolution: "adopted_effect",
            native_effect_kind: "pull_request_review",
            native_effect_id: 5701,
          },
          {
            operation_id: "op-mixed-2",
            intent_comment_id: 9703,
            resolution: "proved_not_submitted",
            proof_comment_id: 9704,
          },
        ],
      },
      anchor_comment_id: 9701,
      head_sha: HEAD_SHA_1,
    });
    expect(mixedOk.status).toBe(200);
    expect(mixedOk.body.state).toBe("IDLE");
  });
});

async function createSignedTestCredentials(claimsOverrides: Partial<OidcClaims> = {}) {
  const kp = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const pubJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
  const b64u = (obj: unknown) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const signClaims = async (overrides: Partial<OidcClaims> = {}) => {
    const nowSec = Math.floor(Date.now() / 1000);
    const claims = makeClaims({ iat: nowSec, exp: nowSec + 300, ...overrides });
    const jwtInput = `${b64u({ alg: "RS256", kid: "k1" })}.${b64u({
      ...claims,
      repository_id: String(claims.repository_id),
      actor_id: String(claims.actor_id),
    })}`;
    const sig = await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      kp.privateKey,
      new TextEncoder().encode(jwtInput),
    );
    return `${jwtInput}.${Buffer.from(sig).toString("base64url")}`;
  };
  const jwt = await signClaims(claimsOverrides);

  const appKp = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const pkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", appKp.privateKey)).toString(
    "base64",
  );
  const appPrivateKey = `-----BEGIN PRIVATE KEY-----\n${pkcs8}\n-----END PRIVATE KEY-----`;
  return { jwt, pubJwk, appPrivateKey, signClaims };
}

function createInMemorySqlStorage(): SqlStorage & {
  cursorRows: Map<string, Record<string, unknown>>;
} {
  const rows = new Map<string, Record<string, unknown>>();
  const cursorRows = new Map<string, Record<string, unknown>>();
  return {
    cursorRows,
    exec: vi.fn((query: string, ...bindings: unknown[]) => {
      const normalized = query.trim().replace(/\s+/g, " ");
      if (normalized.startsWith("PRAGMA table_info(v6_pr_slot)")) {
        return {
          toArray: () => [
            { name: "slot_key" },
            { name: "acquired_at_ms" },
            { name: "token_cleared" },
          ],
        };
      }
      if (
        normalized === "SELECT cursor_json FROM v6_pr_reconcile_cursor WHERE slot_key = ?"
      ) {
        expect(bindings).toHaveLength(1);
        const slotKey = String(bindings[0]);
        const row = cursorRows.get(slotKey);
        return { toArray: () => (row ? [{ cursor_json: row.cursor_json }] : []) };
      }
      if (
        normalized.startsWith(
          "INSERT INTO v6_pr_reconcile_cursor (slot_key, cursor_json, updated_at_ms) VALUES (?, ?, ?) ON CONFLICT(slot_key) DO UPDATE",
        )
      ) {
        expect(bindings).toHaveLength(3);
        cursorRows.set(String(bindings[0]), {
          slot_key: bindings[0],
          cursor_json: bindings[1],
          updated_at_ms: bindings[2],
        });
        return { toArray: () => [] };
      }
      if (normalized === "DELETE FROM v6_pr_reconcile_cursor WHERE slot_key = ?") {
        expect(bindings).toHaveLength(1);
        cursorRows.delete(String(bindings[0]));
        return { toArray: () => [] };
      }
      if (normalized.startsWith("SELECT")) {
        const slotKey = String(bindings[0]);
        const row = rows.get(slotKey);
        return { toArray: () => (row ? [{ ...row }] : []) };
      }
      if (normalized.startsWith("INSERT INTO v6_pr_slot")) {
        const record: Record<string, unknown> = {
          slot_key: bindings[0],
          state: bindings[1],
          generation: bindings[2],
          lease_epoch: bindings[3],
          reservation_id: bindings[4],
          owner_run_id: bindings[5],
          owner_run_attempt: bindings[6],
          owner_head_sha: bindings[7],
          owner_workflow_sha: bindings[8],
          owner_job: bindings[9],
          owner_comment_id: bindings[10],
          owner_record_sha256: bindings[11],
          acquired_at_ms: bindings[12],
          token_expires_at_ms: bindings[13],
          token_cleared: bindings[14],
          clock_margin_ms: bindings[15],
          encrypted_escrow: bindings[16],
          last_reason_code: bindings[17],
          updated_at_ms: bindings[18],
          unissued_predecessor: bindings[19],
        };
        rows.set(String(bindings[0]), record);
        return { toArray: () => [] };
      }
      return { toArray: () => [] };
    }),
  } as unknown as SqlStorage & { cursorRows: Map<string, Record<string, unknown>> };
}

describe("v6 acquire response redaction", () => {
  afterEach(() => {
    resetOidcJwksCacheForTesting();
    vi.restoreAllMocks();
  });

  it("serializeV6RouteResponseBody preserves token only on 200 /acquire while redacting all other fields, routes, and statuses", () => {
    const acquiredJson = serializeV6RouteResponseBody("/github/v6/lease/acquire", 200, {
      slot_key: "v6-pr:github.com:12345:67890:987654321:42",
      state: "ACTIVE",
      token: "ghs_realToken123456",
      operation_id: "op-ghs_leakedSecret999",
      error: "err ghs_anotherSecret888",
      nested: { auth: "Bearer secretHeaderToken" },
    });
    const acquired = JSON.parse(acquiredJson) as Record<string, unknown>;
    expect(acquired.token).toBe("ghs_realToken123456");
    expect(acquired.operation_id).toBe("op-[REDACTED_TOKEN]");
    expect(acquired.error).toBe("err [REDACTED_TOKEN]");
    expect(acquired.nested).toEqual({ auth: "Bearer [REDACTED]" });
    expect(acquired.operation_id).not.toContain("ghs_");

    for (const status of [409, 500]) {
      const non200 = JSON.parse(
        serializeV6RouteResponseBody("/github/v6/lease/acquire", status, {
          error: "v6_lease_active_other_owner",
          token: "ghs_realToken123456",
          detail: "ghs_otherSecret777",
        }),
      ) as Record<string, unknown>;
      expect(non200.token).toBe("[REDACTED_TOKEN]");
      expect(non200.detail).toBe("[REDACTED_TOKEN]");
    }

    for (const route of [
      "/github/v6/lease/status",
      "/github/v6/lease/drain",
      "/github/v6/lease/release",
      "/github/v6/lease/complete-reconcile",
      "/github/v6/lease/resolve-hold",
    ]) {
      const serialized = JSON.parse(
        serializeV6RouteResponseBody(route, 200, {
          slot_key: "v6-pr:github.com:12345:67890:987654321:42",
          state: "ACTIVE",
          token: "ghs_realToken123456",
          note: "ghs_noteSecret555",
        }),
      ) as Record<string, unknown>;
      expect(serialized.token, route).toBe("[REDACTED_TOKEN]");
      expect(serialized.note, route).toBe("[REDACTED_TOKEN]");
    }

    const emptyToken = JSON.parse(
      serializeV6RouteResponseBody("/github/v6/lease/acquire", 200, {
        state: "ACTIVE",
        token: "",
        error: "ghs_leakWithEmptyToken",
      }),
    ) as Record<string, unknown>;
    expect(emptyToken.token).toBe("");
    expect(emptyToken.error).toBe("[REDACTED_TOKEN]");
  });

  it("V6PrCoordinator.fetch returns intact ghs_ token on 200 /acquire and redacts /status and non-200 responses", async () => {
    const ownerCreds = await createSignedTestCredentials({ run_id: "10001", run_attempt: "1" });
    const contenderJwt = await ownerCreds.signClaims({ run_id: "10002", run_attempt: "1" });
    const mintedToken = "ghs_doLiveAcquireToken123456";

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes("/.well-known/jwks")) {
        return new Response(
          JSON.stringify({ keys: [{ ...ownerCreds.pubJwk, kid: "k1", alg: "RS256" }] }),
          { status: 200 },
        );
      }
      if (url.endsWith("/app")) {
        return new Response(JSON.stringify({ slug: "reviewsensei" }), { status: 200 });
      }
      if (url.endsWith("/repos/malsabbagh/review-sensei/git/ref/tags/v6-pilot")) {
        return new Response(
          JSON.stringify({ object: { type: "commit", sha: WORKFLOW_SHA } }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/repos/${PILOT_REPO}/installation`)) {
        return new Response(JSON.stringify({ id: 67890 }), { status: 200 });
      }
      if (url.endsWith("/app/installations/67890/access_tokens")) {
        const parsedInit = JSON.parse(String(init?.body ?? "{}")) as {
          permissions?: Record<string, string>;
        };
        const isWriteMint = parsedInit.permissions?.pull_requests === "write";
        return new Response(
          JSON.stringify({
            token: isWriteMint ? mintedToken : "ghs_doInternalReadOnly",
            expires_at: new Date(Date.now() + 600_000).toISOString(),
            permissions: { metadata: "read", ...(parsedInit.permissions ?? {}) },
          }),
          { status: 201 },
        );
      }
      if (url.endsWith(`/repos/${PILOT_REPO}`)) {
        return new Response(JSON.stringify({ id: 987654321, fork: false }), { status: 200 });
      }
      if (url.endsWith(`/repos/${PILOT_REPO}/pulls/42`)) {
        return new Response(
          JSON.stringify({
            state: "open",
            head: { sha: HEAD_SHA_1, repo: { id: 987654321, fork: false } },
            base: { repo: { id: 987654321, fork: false } },
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/repos/${PILOT_REPO}/actions/runs/10001/attempts/1`)) {
        return new Response(
          JSON.stringify({
            id: 10001,
            run_attempt: 1,
            status: "in_progress",
            conclusion: null,
            head_sha: HEAD_SHA_1,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/repos/${PILOT_REPO}/actions/runs/10002/attempts/1`)) {
        return new Response(
          JSON.stringify({
            id: 10002,
            run_attempt: 1,
            status: "in_progress",
            conclusion: null,
            head_sha: HEAD_SHA_1,
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const stateMock = {
      storage: { sql: createInMemorySqlStorage() },
      blockConcurrencyWhile: vi.fn(async (fn: () => Promise<unknown>) => fn()),
    } as unknown as DurableObjectState;
    const env = baseEnv({ GITHUB_APP_PRIVATE_KEY: ownerCreds.appPrivateKey });
    const doInstance = new V6PrCoordinator(stateMock, env);

    const acquireRes = await doInstance.fetch(
      new Request("https://do.internal/github/v6/lease/acquire", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          oidc_token: ownerCreds.jwt,
          pull_request: 42,
          head_sha: HEAD_SHA_1,
          capabilities: ["review_publish"],
        }),
      }),
    );
    const acquireBody = (await acquireRes.json()) as Record<string, unknown>;
    expect(acquireBody).toMatchObject({ state: "ACTIVE", token: mintedToken });
    expect(acquireRes.status).toBe(200);
    expect(acquireRes.headers.get("cache-control")).toBe("no-store");

    const statusRes = await doInstance.fetch(
      new Request("https://do.internal/github/v6/lease/status", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          oidc_token: ownerCreds.jwt,
          pull_request: 42,
        }),
      }),
    );
    expect(statusRes.status).toBe(200);
    expect(statusRes.headers.get("cache-control")).toBe("no-store");
    const statusText = await statusRes.text();
    expect(statusText).not.toContain("ghs_");

    const contenderRes = await doInstance.fetch(
      new Request("https://do.internal/github/v6/lease/acquire", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          oidc_token: contenderJwt,
          pull_request: 42,
          head_sha: HEAD_SHA_1,
          capabilities: ["review_publish"],
        }),
      }),
    );
    expect(contenderRes.status).toBe(409);
    expect(contenderRes.headers.get("cache-control")).toBe("no-store");
    const contenderText = await contenderRes.text();
    expect(contenderText).not.toContain("ghs_");
  });

  it("worker.fetch v6Lease preserves token on 200 /acquire while redacting non-token fields, /status, and 409 responses", async () => {
    const creds = await createSignedTestCredentials();
    const slotKey = "v6-pr:github.com:12345:67890:987654321:42";
    const liveAcquireToken = "ghs_liveAcquireToken98765";

    const stubFetch = vi.fn(async (req: Request) => {
      const path = new URL(req.url).pathname;
      if (path === "/github/v6/lease/acquire") {
        const callIndex = stubFetch.mock.calls.filter(
          ([callReq]) => new URL((callReq as Request).url).pathname === "/github/v6/lease/acquire",
        ).length;
        if (callIndex === 1) {
          return new Response(
            JSON.stringify({
              slot_key: slotKey,
              state: "ACTIVE",
              generation: 1,
              lease_epoch: 1,
              capability: "review_publish",
              token: liveAcquireToken,
              operation_id: "op-ghs_mustBeRedactedInOtherField",
            }),
            { status: 200 },
          );
        }
        if (callIndex === 2) {
          const doBody = serializeV6RouteResponseBody(path, 200, {
            slot_key: slotKey,
            state: "ACTIVE",
            generation: 1,
            lease_epoch: 1,
            capability: "review_publish",
            token: liveAcquireToken,
            operation_id: "op_clean",
          });
          return new Response(doBody, { status: 200 });
        }
        return new Response(
          JSON.stringify({
            error: "v6_lease_active_other_owner",
            slot_state: "ACTIVE",
            token: "ghs_mustBeRedactedOn409",
          }),
          { status: 409 },
        );
      }
      return new Response(
        JSON.stringify({
          slot_key: slotKey,
          state: "ACTIVE",
          generation: 1,
          lease_epoch: 1,
          token: "ghs_mustBeRedactedOnStatus",
        }),
        { status: 200 },
      );
    });

    const idFromName = vi.fn(() => "do-id-1" as unknown as DurableObjectId);
    const get = vi.fn(() => ({ fetch: stubFetch }) as unknown as DurableObjectStub);

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/.well-known/jwks")) {
        return new Response(
          JSON.stringify({ keys: [{ ...creds.pubJwk, kid: "k1", alg: "RS256" }] }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/repos/${PILOT_REPO}/installation`)) {
        return new Response(JSON.stringify({ id: 67890 }), { status: 200 });
      }
      if (url.endsWith("/app/installations/67890/access_tokens")) {
        return new Response(
          JSON.stringify({
            token: "ghs_edge_read",
            expires_at: new Date(Date.now() + 60_000).toISOString(),
            permissions: { metadata: "read", contents: "read", pull_requests: "read" },
          }),
          { status: 201 },
        );
      }
      if (url.endsWith(`/repos/${PILOT_REPO}`)) {
        return new Response(JSON.stringify({ id: 987654321, fork: false }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    const env = baseEnv({
      GITHUB_APP_PRIVATE_KEY: creds.appPrivateKey,
      V6_PR_COORDINATOR: { idFromName, get } as unknown as DurableObjectNamespace,
    });

    const callWorker = (path: string, bodyObj: Record<string, unknown>) => {
      const payload = JSON.stringify({ oidc_token: creds.jwt, pull_request: 42, ...bodyObj });
      return worker.fetch(
        new Request(`https://github.reviewsensei.dev${path}`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "content-length": String(Buffer.byteLength(payload)),
          },
          body: payload,
        }),
        env,
      );
    };

    const acquire1 = await callWorker("/github/v6/lease/acquire", {
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acquire1.status).toBe(200);
    expect(acquire1.headers.get("cache-control")).toBe("no-store");
    const acquire1Body = (await acquire1.json()) as Record<string, unknown>;
    expect(acquire1Body.token).toBe(liveAcquireToken);
    expect(acquire1Body.operation_id).toBe("op-[REDACTED_TOKEN]");

    const acquire2 = await callWorker("/github/v6/lease/acquire", {
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acquire2.status).toBe(200);
    expect(acquire2.headers.get("cache-control")).toBe("no-store");
    const acquire2Body = (await acquire2.json()) as Record<string, unknown>;
    expect(acquire2Body.token).toBe(liveAcquireToken);

    const statusRes = await callWorker("/github/v6/lease/status", {});
    expect(statusRes.status).toBe(200);
    expect(statusRes.headers.get("cache-control")).toBe("no-store");
    const statusBody = (await statusRes.json()) as Record<string, unknown>;
    expect(statusBody.token).toBe("[REDACTED_TOKEN]");

    const conflictRes = await callWorker("/github/v6/lease/acquire", {
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(conflictRes.status).toBe(409);
    expect(conflictRes.headers.get("cache-control")).toBe("no-store");
    const conflictBody = (await conflictRes.json()) as Record<string, unknown>;
    expect(conflictBody.token).toBe("[REDACTED_TOKEN]");
  });

  it.each([
    ["issue_reply", "exact"],
    ["inline_reply", "exact"],
    ["inline_reply", "other-root"],
    ["inline_reply", "changed-body"],
    ["issue_reply", "other-app"],
  ])("reconciles %s against its retained reply intent (%s)", async (kind, evidence) => {
    const { env, engine, provider, store, slotKey42 } = createHarness();
    const op = `v6:987654321:42:${kind}:24`;
    const token = "oidc-run-1";
    const held = await engine.handleAcquire(env, {
      oidc_token: token, pull_request: 42, head_sha: HEAD_SHA_1, capabilities: [kind], operation_id: op,
    });
    expect(held.status).toBe(200);
    const released = await engine.handleRelease(env, {
      oidc_token: token, slot_key: slotKey42, generation: 1, lease_epoch: 1,
      reservation_id: held.body.reservation_id,
    });
    expect(released.status).toBe(200);
    const inline = kind === "inline_reply";
    const payloadSha = "b".repeat(64);
    const reply = `Explanation\n\n<!-- reviewsensei:v6:effect op=${op} sha256=${payloadSha} -->`;
    const intent = canonicalJsonString({
      schema: "reviewsensei:v6:intent:v1", record_id: `intent:${op}:1`,
      operation_id: op, writer_epoch: 1, generation: 1, pr_head_sha: HEAD_SHA_1,
      effect_kind: kind, payload_sha256: payloadSha,
      target_digest: await sha256Hex(canonicalJsonString({ body: reply })),
      target_location: `/repos/${PILOT_REPO}/${inline ? "pulls/42/comments/17/replies" : "issues/42/comments"}`,
    });
    const author = { login: "reviewsensei[bot]", userType: "Bot", association: "NONE", performedViaAppId: 12345 };
    provider.comments.set(5001, {
      ...author,
      id: 5001,
      body: `<!-- reviewsensei:v6:record sha256=${await sha256Hex(intent)} payload=${escapeHtmlCommentJson(intent)} -->`,
    });
    const effect = {
      ...author, id: 5002, performedViaAppId: evidence === "other-app" ? 321 : 12345,
      body: evidence === "changed-body" ? "Changed\n" + reply : reply,
    };
    if (inline) {
      provider.reviewComments.set(5002, {
        ...effect, in_reply_to_id: evidence === "other-root" ? 18 : 17,
        // GitHub's thread root may precede this request's reviewed head.
        commit_id: "9".repeat(40), original_commit_id: "8".repeat(40),
        pull_request_url: `https://api.github.com/repos/${PILOT_REPO}/pulls/42`,
      });
    } else {
      provider.comments.set(5002, effect);
    }
    const result = await engine.handleCompleteReconcile(env, {
      oidc_token: token, slot_key: slotKey42, generation: 1, reconciliation_outcome: "adopted_missing_receipt",
      reconciliation_evidence: { old_generation: 1, intent_resolutions: [{
        operation_id: op, intent_comment_id: 5001, resolution: "adopted_effect",
        native_effect_kind: inline ? "pull_request_review_comment" : "issue_comment", native_effect_id: 5002,
      }] },
    });
    expect(result.status).toBe(evidence === "exact" ? 200 : 409);
    expect((await store.getSlot(slotKey42))?.state).toBe(evidence === "exact" ? "IDLE" : "HOLD");
    expect(provider.calls.mints).toBe(1);
  });

  it("verifies issue_comment adopted native effects and catches deletion boundary shift in Gate 2 reconciliation", async () => {
    const payloadSha = "b".repeat(64);
    const { env, engine, provider, store, slotKey42 } = createHarness();
    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
      operation_id: "op-detail-adopt",
    });
    expect(acq.status).toBe(200);
    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });

    const intentPayload = {
      schema: "reviewsensei:v6:intent:v1",
      record_id: "intent:op-detail-adopt:detail:0:1",
      operation_id: "op-detail-adopt:detail:0",
      writer_epoch: 1,
      pr_head_sha: HEAD_SHA_1,
      effect_kind: "issue_comment",
      payload_sha256: payloadSha,
      target_digest: "c".repeat(64),
      generation: 1,
      target_location: `/repos/${PILOT_REPO}/issues/42/comments`,
    };
    const canonicalIntent = canonicalJsonString(intentPayload);
    const intentBody = `<!-- reviewsensei:v6:record sha256=${await sha256Hex(canonicalIntent)} payload=${escapeHtmlCommentJson(canonicalIntent)} -->`;
    provider.comments.set(5001, {
      id: 5001,
      body: intentBody,
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
    });
    provider.comments.set(5002, {
      id: 5002,
      body: `### Detail comment\n<!-- reviewsensei:v6:effect op=op-detail-adopt:detail:0 sha256=${payloadSha} -->`,
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
      performedViaAppId: 12345,
    });

    const ghApi = new GitHubApi(env);
    const reqSpy = vi.spyOn(ghApi, "request");
    const issueUrl = `https://api.github.com/repos/${PILOT_REPO}/issues/42`;
    const mkRawComment = (id: number, body: string) => ({
      id,
      body,
      author_association: "NONE",
      issue_url: issueUrl,
      user: { login: "reviewsensei[bot]", type: "Bot" },
    });
    const shiftedPage1 = [
      ...Array.from({ length: 99 }, (_, i) => mkRawComment(i + 2, "noise")),
      mkRawComment(5001, intentBody),
    ];
    // Simulate comment #1 deleted mid-scan on attempt 1 so page 1 shifts; retry stabilizes and recovers 5001,
    // while persistent instability fails closed to HOLD (not certified).
    reqSpy
      .mockResolvedValueOnce({
        status: 200,
        hasNextPage: true,
        data: Array.from({ length: 100 }, (_, i) => mkRawComment(i + 1, "noise")),
      })
      .mockResolvedValueOnce({ status: 200, hasNextPage: false, data: [mkRawComment(9000, "tail")] })
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: shiftedPage1 })
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: shiftedPage1 })
      .mockResolvedValueOnce({ status: 200, hasNextPage: false, data: [mkRawComment(9000, "tail")] })
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: shiftedPage1 })
      .mockResolvedValueOnce({ status: 200, hasNextPage: false, data: [mkRawComment(9000, "tail")] });

    provider.issueCommentsSince = (repo, pr, sinceIso, token, options) =>
      ghApi.issueCommentsSince(repo, pr, sinceIso, token, options);

    const adoptedRes = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "adopted_missing_receipt",
      reconciliation_evidence: {
        old_generation: 1,
        intent_resolutions: [
          {
            operation_id: "op-detail-adopt:detail:0",
            intent_comment_id: 5001,
            resolution: "adopted_effect",
            native_effect_kind: "issue_comment",
            native_effect_id: 5002,
          },
        ],
      },
    });
    expect(adoptedRes.status).toBe(200);
    expect(adoptedRes.body.state).toBe("IDLE");

    // Now test persistent instability on a second drain -> MUST fail closed to HOLD (never certify!)
    const acq2 = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
      operation_id: "op-detail-unstable",
    });
    expect(acq2.status).toBe(200);
    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 2,
      lease_epoch: 2,
      reservation_id: acq2.body.reservation_id,
    });
    reqSpy.mockReset();
    let seq = 0;
    reqSpy.mockImplementation(async (_method, path) => {
      seq += 1;
      if (/[?&]page=1(?:&|$)/.test(path)) {
        return {
          status: 200,
          hasNextPage: true,
          data: Array.from({ length: 100 }, (_, i) => mkRawComment(seq * 1000 + i, "noise")),
        };
      }
      return { status: 200, hasNextPage: false, data: [mkRawComment(999999, "tail")] };
    });

    const unstableRes = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 2,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 2,
        intent_resolutions: [],
      },
    });
    expect(unstableRes.status).toBe(409);
    expect(unstableRes.body.diagnostic).toMatchObject({
      code: "v6_lease_reconciliation_evidence_invalid",
    });
    expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
  });
});

describe("v6 resumable Gate 2 reconciliation", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    resetOidcJwksCacheForTesting();
  });

  async function buildSignedIntentAndReceipt(
    crypto: V6EscrowCrypto,
    generation: number,
    operationId: string,
    payloadSha: string,
    effectId: number,
  ) {
    const intentPayload = {
      schema: "reviewsensei:v6:intent:v1",
      record_id: `intent:${operationId}:1`,
      operation_id: operationId,
      writer_epoch: generation,
      pr_head_sha: HEAD_SHA_1,
      effect_kind: "issue_comment",
      payload_sha256: payloadSha,
      target_digest: "d".repeat(64),
      generation,
      target_location: `/repos/${PILOT_REPO}/issues/42/comments`,
    };
    const canonicalIntent = canonicalJsonString(intentPayload);
    const intentBody = `<!-- reviewsensei:v6:record sha256=${await sha256Hex(canonicalIntent)} payload=${escapeHtmlCommentJson(canonicalIntent)} -->`;
    const receiptPayload = {
      schema: "reviewsensei:v6:receipt:v1",
      record_id: `receipt:${operationId}:1`,
      operation_id: operationId,
      writer_epoch: generation,
      github_effect_id: effectId,
      payload_sha256: payloadSha,
      completed_at: "2026-11-27T00:00:05Z",
    };
    const canonicalReceipt = canonicalJsonString(receiptPayload);
    const receiptBody = `<!-- reviewsensei:v6:record sha256=${await sha256Hex(canonicalReceipt)} payload=${escapeHtmlCommentJson(canonicalReceipt)} -->`;
    return { intentBody, receiptBody };
  }

  function makeRawNoiseComment(id: number, body = `noise-${id}`) {
    return {
      id,
      body,
      author_association: "NONE",
      issue_url: `https://api.github.com/repos/${PILOT_REPO}/issues/42`,
      user: { login: "reviewsensei[bot]", type: "Bot" },
    };
  }

  it("completes 999 and exact 1000 comments in a single turn to IDLE with cursor cleared", async () => {
    for (const totalComments of [999, 1000]) {
      const { env, engine, provider, store, slotKey42 } = createHarness();
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      expect(acq.status).toBe(200);
      await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });

      const ghApi = new GitHubApi(env);
      const reqSpy = vi.spyOn(ghApi, "request").mockImplementation(async (_method, path) => {
        const page = Number(/[?&]page=([0-9]+)/.exec(path)?.[1] ?? "1");
        const start = (page - 1) * 100;
        const end = Math.min(totalComments, start + 100);
        return {
          status: 200,
          hasNextPage: end < totalComments,
          data: Array.from({ length: end - start }, (_, idx) =>
            makeRawNoiseComment(start + idx + 1),
          ),
        };
      });
      provider.issueCommentsSince = (repo, pr, sinceIso, token, options) =>
        ghApi.issueCommentsSince(repo, pr, sinceIso, token, options);

      const res = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [],
        },
      });
      expect(res.status).toBe(200);
      expect(res.body.state).toBe("IDLE");
      const slot = await store.getSlot(slotKey42);
      expect(slot?.state).toBe("IDLE");
      expect(slot?.reconcile_scan_cursor).toBeNull();
      expect(reqSpy).toHaveBeenCalledTimes(20);
      reqSpy.mockRestore();
    }
  });

  it("pauses on 1001 comments in RECONCILING, refuses /acquire, and resumes turn 2 to IDLE", async () => {
    const { env, engine, makeEngine, provider, store, slotKey42 } = createHarness();
    const escrowCrypto = new V6EscrowCrypto(SIGNING_KEY);
    const { intentBody: intentBody1, receiptBody: receiptBody1 } =
      await buildSignedIntentAndReceipt(escrowCrypto, 1, "op-page1", "a".repeat(64), 7001);
    const { intentBody: intentBody2, receiptBody: receiptBody2 } =
      await buildSignedIntentAndReceipt(escrowCrypto, 1, "op-page11", "b".repeat(64), 7002);

    provider.comments.set(5, {
      id: 5,
      body: intentBody1,
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
    });
    provider.comments.set(6, {
      id: 6,
      body: receiptBody1,
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
    });
    provider.comments.set(1001, {
      id: 1001,
      body: intentBody2,
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
    });
    provider.comments.set(1002, {
      id: 1002,
      body: receiptBody2,
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
    });

    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acq.status).toBe(200);
    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });

    const ghApi = new GitHubApi(env);
    const fetchedPages: number[] = [];
    vi.spyOn(ghApi, "request").mockImplementation(async (_method, path) => {
      const page = Number(/[?&]page=([0-9]+)/.exec(path)?.[1] ?? "1");
      fetchedPages.push(page);
      if (page <= 10) {
        const start = (page - 1) * 100;
        return {
          status: 200,
          hasNextPage: true,
          data: Array.from({ length: 100 }, (_, idx) => {
            const id = start + idx + 1;
            return makeRawNoiseComment(id, id === 5 ? intentBody1 : `noise-${id}`);
          }),
        };
      }
      return {
        status: 200,
        hasNextPage: false,
        data: [makeRawNoiseComment(1001, intentBody2)],
      };
    });
    provider.issueCommentsSince = (repo, pr, sinceIso, token, options) =>
      ghApi.issueCommentsSince(repo, pr, sinceIso, token, options);

    const evidence = {
      old_generation: 1,
      intent_resolutions: [
        {
          operation_id: "op-page1",
          intent_comment_id: 5,
          resolution: "receipt_present",
          receipt_comment_id: 6,
        },
        {
          operation_id: "op-page11",
          intent_comment_id: 1001,
          resolution: "receipt_present",
          receipt_comment_id: 1002,
        },
      ],
    };

    const turn1 = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: evidence,
    });
    expect(turn1.status).toBe(409);
    expect(turn1.body.slot_state).toBe("RECONCILING");
    expect(turn1.body.diagnostic).toMatchObject({ code: "v6_lease_reconciling" });

    const midSlot = await store.getSlot(slotKey42);
    expect(midSlot?.state).toBe("RECONCILING");
    expect(midSlot?.reconcile_scan_cursor).toMatchObject({
      next_page: 11,
      page_size: 100,
    });
    expect(midSlot?.reconcile_scan_cursor?.matched_intents.map((i) => i.intent_comment_id)).toEqual([
      5,
    ]);

    // /acquire MUST refuse while RECONCILING
    const blockedAcq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(blockedAcq.status).toBe(409);
    expect(blockedAcq.body.slot_state).toBe("RECONCILING");
    expect(blockedAcq.body.diagnostic).toMatchObject({ code: "v6_lease_reconciling" });

    // Cold-restarted engine resumes from page 11 without re-fetching pages 1..10
    fetchedPages.length = 0;
    const coldEngine = makeEngine();
    const turn2 = await coldEngine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: evidence,
    });
    expect(turn2.status).toBe(200);
    expect(turn2.body.state).toBe("IDLE");
    expect(fetchedPages).toEqual([11]);
    const finalSlot = await store.getSlot(slotKey42);
    expect(finalSlot?.state).toBe("IDLE");
    expect(finalSlot?.reconcile_scan_cursor).toBeNull();
  });

  it("handles github_response_too_large fallback across turns without losing comments or false-holding", async () => {
    const { env, engine, provider, store, slotKey42 } = createHarness();
    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });

    const ghApi = new GitHubApi(env);
    let servedPage1At12 = false;
    let rateLimitedPage2At12Once = false;
    const calledPaths: string[] = [];
    vi.spyOn(ghApi, "request").mockImplementation(async (_method, path) => {
      calledPaths.push(path);
      const perPage = Number(/[?&]per_page=([0-9]+)/.exec(path)?.[1] ?? "100");
      const page = Number(/[?&]page=([0-9]+)/.exec(path)?.[1] ?? "1");
      if (perPage === 100) {
        throw new Error("github_response_too_large");
      }
      if (perPage === 12 && page === 1 && !servedPage1At12) {
        // Turn 1 serves page 1 at per_page=12 (next call hits 429 on page 2 -> saves page_size=12, next_page=2)
        servedPage1At12 = true;
        return {
          status: 200,
          hasNextPage: true,
          data: Array.from({ length: 12 }, (_, idx) => makeRawNoiseComment(idx + 1)),
        };
      }
      if (perPage === 12 && page === 2 && !rateLimitedPage2At12Once) {
        rateLimitedPage2At12Once = true;
        return {
          status: 429,
          data: { message: "rate limit" },
          lookupMetadata: { retry_after: 4 },
        };
      }
      if (perPage === 12 && page === 2) {
        throw new Error("github_response_too_large");
      }
      // Stepped down to per_page=5 from offset (2-1)*12 = 12 -> page = floor(12/5)+1 = 3
      const start = (page - 1) * 5;
      const total = 18;
      const end = Math.min(total, start + 5);
      return {
        status: 200,
        hasNextPage: end < total,
        data: Array.from({ length: end - start }, (_, idx) => makeRawNoiseComment(start + idx + 1)),
      };
    });
    provider.issueCommentsSince = (repo, pr, sinceIso, token, options) =>
      ghApi.issueCommentsSince(repo, pr, sinceIso, token, options);

    const turn1 = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
    });
    expect(turn1.status).toBe(409);
    expect(turn1.body.diagnostic).toMatchObject({ code: "v6_lease_reconciling" });
    expect(turn1.body.retry_after_ms).toBe(4000);
    expect((await store.getSlot(slotKey42))?.reconcile_scan_cursor).toMatchObject({
      page_size: 12,
      next_page: 2,
    });

    const turn2 = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
    });
    expect(turn2.status).toBe(200);
    expect(turn2.body.state).toBe("IDLE");
    expect(calledPaths.some((p) => p.includes("per_page=5") && p.includes("page=3"))).toBe(true);
    expect((await store.getSlot(slotKey42))?.reconcile_scan_cursor).toBeNull();
  });

  it("survives throttled cold restart (429 Retry-After & 403 X-RateLimit-Reset) in V6PrCoordinator SQLite DO and resets on evidence change or holds on contradiction", async () => {
    const ownerCreds = await createSignedTestCredentials({ run_id: "10001", run_attempt: "1" });
    const contenderJwt = await ownerCreds.signClaims({ run_id: "10002", run_attempt: "1" });
    const escrowCrypto = new V6EscrowCrypto(SIGNING_KEY);
    const { intentBody, receiptBody } = await buildSignedIntentAndReceipt(
      escrowCrypto,
      1,
      "op-cold-throttle",
      "e".repeat(64),
      8101,
    );
    const slotKey = buildCanonicalSlotKey({
      host: "github.com",
      appId: 12345,
      installationId: 67890,
      baseRepoId: 987654321,
      pullRequest: 42,
    });

    const sql = createInMemorySqlStorage();
    const stateMock = {
      storage: { sql },
      blockConcurrencyWhile: vi.fn(async (fn: () => Promise<unknown>) => fn()),
    } as unknown as DurableObjectState;
    const env = baseEnv({ GITHUB_APP_PRIVATE_KEY: ownerCreds.appPrivateKey });

    let phase: "throttle_429" | "throttle_403" | "complete" = "throttle_429";
    let gen2HasUnlistedIntent = false;
    const commentListPagesFetched: number[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes("/.well-known/jwks")) {
        return new Response(
          JSON.stringify({ keys: [{ ...ownerCreds.pubJwk, kid: "k1", alg: "RS256" }] }),
          { status: 200 },
        );
      }
      if (url.endsWith("/app")) {
        return new Response(JSON.stringify({ slug: "reviewsensei" }), { status: 200 });
      }
      if (url.endsWith("/repos/malsabbagh/review-sensei/git/ref/tags/v6-pilot")) {
        return new Response(
          JSON.stringify({ object: { type: "commit", sha: WORKFLOW_SHA } }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/repos/${PILOT_REPO}/installation`)) {
        return new Response(JSON.stringify({ id: 67890 }), { status: 200 });
      }
      if (url.endsWith("/app/installations/67890/access_tokens")) {
        const parsedInit = JSON.parse(String(init?.body ?? "{}")) as {
          permissions?: Record<string, string>;
        };
        const isWriteMint = parsedInit.permissions?.pull_requests === "write";
        return new Response(
          JSON.stringify({
            token: isWriteMint ? "ghs_doResumableToken" : "ghs_doInternalReadOnly",
            expires_at: new Date(Date.now() + 600_000).toISOString(),
            permissions: { metadata: "read", ...(parsedInit.permissions ?? {}) },
          }),
          { status: 201 },
        );
      }
      if (url.endsWith("/installation/token")) {
        return new Response(null, { status: 204 });
      }
      if (url.endsWith(`/repos/${PILOT_REPO}`)) {
        return new Response(JSON.stringify({ id: 987654321, fork: false }), { status: 200 });
      }
      if (url.endsWith(`/repos/${PILOT_REPO}/pulls/42`)) {
        return new Response(
          JSON.stringify({
            state: "open",
            head: { sha: HEAD_SHA_1, repo: { id: 987654321, fork: false } },
            base: { repo: { id: 987654321, fork: false } },
          }),
          { status: 200 },
        );
      }
      if (url.includes("/actions/runs/")) {
        return new Response(
          JSON.stringify({
            id: 10001,
            run_attempt: 1,
            status: "in_progress",
            conclusion: null,
            head_sha: HEAD_SHA_1,
          }),
          { status: 200 },
        );
      }
      if (url.includes(`/repos/${PILOT_REPO}/issues/42/comments?`)) {
        const page = Number(new URL(url).searchParams.get("page") ?? "1");
        commentListPagesFetched.push(page);
        if (page === 1) {
          const gen2Extra = gen2HasUnlistedIntent
            ? [
                {
                  id: 9201,
                  body: (
                    await buildSignedIntentAndReceipt(
                      escrowCrypto,
                      2,
                      "op-gen2-unlisted",
                      "f".repeat(64),
                      8201,
                    )
                  ).intentBody,
                  author_association: "NONE",
                  issue_url: `https://api.github.com/repos/${PILOT_REPO}/issues/42`,
                  user: { login: "reviewsensei[bot]", type: "Bot" },
                },
              ]
            : [];
          return new Response(
            JSON.stringify([
              {
                id: 9101,
                body: intentBody,
                author_association: "NONE",
                issue_url: `https://api.github.com/repos/${PILOT_REPO}/issues/42`,
                user: { login: "reviewsensei[bot]", type: "Bot" },
              },
              ...gen2Extra,
            ]),
            {
              status: 200,
              headers: {
                link: `<https://api.github.com/repos/${PILOT_REPO}/issues/42/comments?page=2>; rel="next"`,
              },
            },
          );
        }
        if (page === 2 && phase === "throttle_429") {
          return new Response(JSON.stringify({ message: "secondary rate limit" }), {
            status: 429,
            headers: { "retry-after": "12" },
          });
        }
        if (page === 2 && phase === "throttle_403") {
          const resetEpoch = Math.floor(Date.now() / 1000) + 25;
          return new Response(JSON.stringify({ message: "API rate limit exceeded" }), {
            status: 403,
            headers: {
              "x-ratelimit-remaining": "0",
              "x-ratelimit-reset": String(resetEpoch),
            },
          });
        }
        return new Response(
          JSON.stringify([
            {
              id: 9102,
              body: receiptBody,
              author_association: "NONE",
              issue_url: `https://api.github.com/repos/${PILOT_REPO}/issues/42`,
              user: { login: "reviewsensei[bot]", type: "Bot" },
            },
          ]),
          { status: 200 },
        );
      }
      if (url.endsWith(`/repos/${PILOT_REPO}/issues/comments/9101`)) {
        return new Response(
          JSON.stringify({
            id: 9101,
            body: intentBody,
            author_association: "NONE",
            issue_url: `https://api.github.com/repos/${PILOT_REPO}/issues/42`,
            user: { login: "reviewsensei[bot]", type: "Bot" },
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/repos/${PILOT_REPO}/issues/comments/9102`)) {
        return new Response(
          JSON.stringify({
            id: 9102,
            body: receiptBody,
            author_association: "NONE",
            issue_url: `https://api.github.com/repos/${PILOT_REPO}/issues/42`,
            user: { login: "reviewsensei[bot]", type: "Bot" },
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const postDo = (instance: V6PrCoordinator, path: string, payload: Record<string, unknown>) =>
      instance.fetch(
        new Request(`https://do.internal${path}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload),
        }),
      );

    // Instance 1: Acquire -> Release -> complete-reconcile hits 429 Retry-After: 12 on page 2
    const do1 = new V6PrCoordinator(stateMock, env);
    const acqRes = await postDo(do1, "/github/v6/lease/acquire", {
      oidc_token: ownerCreds.jwt,
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    const acqJson = (await acqRes.json()) as Record<string, unknown>;
    expect(acqRes.status).toBe(200);

    const relRes = await postDo(do1, "/github/v6/lease/release", {
      oidc_token: ownerCreds.jwt,
      slot_key: slotKey,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acqJson.reservation_id,
    });
    expect(relRes.status).toBe(200);

    const evidence = {
      old_generation: 1,
      intent_resolutions: [
        {
          operation_id: "op-cold-throttle",
          intent_comment_id: 9101,
          resolution: "receipt_present",
          receipt_comment_id: 9102,
        },
      ],
    };

    const rec1 = await postDo(do1, "/github/v6/lease/complete-reconcile", {
      oidc_token: ownerCreds.jwt,
      slot_key: slotKey,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: evidence,
    });
    expect(rec1.status).toBe(409);
    const rec1Json = (await rec1.json()) as Record<string, unknown>;
    expect(rec1Json).toMatchObject({
      error: "v6_lease_reconciling",
      slot_state: "RECONCILING",
      retry_after_ms: 12000,
    });
    expect(sql.cursorRows.has(slotKey)).toBe(true);

    // Contender /acquire MUST fail closed while RECONCILING
    const blockedAcq = await postDo(do1, "/github/v6/lease/acquire", {
      oidc_token: contenderJwt,
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(blockedAcq.status).toBe(409);
    expect(await blockedAcq.json()).toMatchObject({
      error: "v6_lease_reconciling",
      slot_state: "RECONCILING",
    });

    // Cold-restart Instance 2: page 2 hits 403 X-RateLimit-Reset -> stays RECONCILING with retry_after_ms
    phase = "throttle_403";
    commentListPagesFetched.length = 0;
    const do2 = new V6PrCoordinator(stateMock, env);
    const rec2 = await postDo(do2, "/github/v6/lease/complete-reconcile", {
      oidc_token: ownerCreds.jwt,
      slot_key: slotKey,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: evidence,
    });
    expect(rec2.status).toBe(409);
    const rec2Json = (await rec2.json()) as Record<string, unknown>;
    expect(rec2Json).toMatchObject({
      error: "v6_lease_reconciling",
      slot_state: "RECONCILING",
    });
    expect(typeof rec2Json.retry_after_ms).toBe("number");
    expect(rec2Json.retry_after_ms as number).toBeGreaterThan(15_000);
    expect(commentListPagesFetched).toEqual([2]);

    // Cold-restart Instance 3: resumes from page 2 (does NOT re-fetch page 1), completes to IDLE, clears cursor
    phase = "complete";
    commentListPagesFetched.length = 0;
    const do3 = new V6PrCoordinator(stateMock, env);
    const rec3 = await postDo(do3, "/github/v6/lease/complete-reconcile", {
      oidc_token: ownerCreds.jwt,
      slot_key: slotKey,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: evidence,
    });
    expect(rec3.status).toBe(200);
    expect(await rec3.json()).toMatchObject({
      slot_key: slotKey,
      state: "IDLE",
      generation: 1,
      lease_epoch: 1,
    });
    expect(commentListPagesFetched).toEqual([2]);
    expect(sql.cursorRows.has(slotKey)).toBe(false);

    // Also verify evidence change resets cursor to page 1 and contradictory evidence moves to HOLD with cursor cleared
    const acq2Res = await postDo(do3, "/github/v6/lease/acquire", {
      oidc_token: ownerCreds.jwt,
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    const acq2Json = (await acq2Res.json()) as Record<string, unknown>;
    await postDo(do3, "/github/v6/lease/release", {
      oidc_token: ownerCreds.jwt,
      slot_key: slotKey,
      generation: 2,
      lease_epoch: 2,
      reservation_id: acq2Json.reservation_id,
    });
    // Contradictory evidence (empty intent_resolutions while page 1 holds gen-1/or corrupt marker) -> HOLD + cleared cursor
    // First pause on page 2 with 429, then submit contradictory evidence on next turn:
    phase = "throttle_429";
    const gen2Turn1 = await postDo(do3, "/github/v6/lease/complete-reconcile", {
      oidc_token: ownerCreds.jwt,
      slot_key: slotKey,
      generation: 2,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: { old_generation: 2, intent_resolutions: [] },
    });
    expect(gen2Turn1.status).toBe(409);
    expect(sql.cursorRows.has(slotKey)).toBe(true);

    // Changing evidence resets cursor to page 1 (does not reuse page 2), and contradictory unlisted intent -> HOLD
    commentListPagesFetched.length = 0;
    phase = "complete";
    gen2HasUnlistedIntent = true;
    const gen2Turn2 = await postDo(do3, "/github/v6/lease/complete-reconcile", {
      oidc_token: ownerCreds.jwt,
      slot_key: slotKey,
      generation: 2,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 2,
        intent_resolutions: [
          {
            operation_id: "op-different",
            intent_comment_id: 9299,
            resolution: "receipt_present",
            receipt_comment_id: 9300,
          },
        ],
      },
    });
    expect(commentListPagesFetched).toEqual([1, 2, 1, 2]);
    expect(gen2Turn2.status).toBe(409);
    expect(await gen2Turn2.json()).toMatchObject({
      error: "v6_lease_reconciliation_evidence_invalid",
      slot_state: "HOLD",
    });
    expect(sql.cursorRows.has(slotKey)).toBe(false);
  });

  it("completes 25-page Gate 2 reconciliation across cold restarts without Pass-2 livelock under maxRequests=40", async () => {
    const { env, engine, makeEngine, provider, store, slotKey42 } = createHarness();
    const escrowCrypto = new V6EscrowCrypto(SIGNING_KEY);
    const { intentBody: intentBody1, receiptBody: receiptBody1 } =
      await buildSignedIntentAndReceipt(escrowCrypto, 1, "op-25p-early", "1".repeat(64), 9501);
    const { intentBody: intentBody2, receiptBody: receiptBody2 } =
      await buildSignedIntentAndReceipt(escrowCrypto, 1, "op-25p-late", "2".repeat(64), 9502);

    const earlyId = 405; // page 5 of 25 (per_page=12)
    const lateId = 2405; // page 24 of 25 (per_page=12)
    provider.comments.set(earlyId, {
      id: earlyId,
      body: intentBody1,
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
    });
    provider.comments.set(9501, {
      id: 9501,
      body: receiptBody1,
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
    });
    provider.comments.set(lateId, {
      id: lateId,
      body: intentBody2,
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
    });
    provider.comments.set(9502, {
      id: 9502,
      body: receiptBody2,
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
    });

    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acq.status).toBe(200);
    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });

    const ghApi = new GitHubApi(env);
    const fetchedPages: number[] = [];
    vi.spyOn(ghApi, "request").mockImplementation(async (_method, path) => {
      const perPage = Number(/[?&]per_page=([0-9]+)/.exec(path)?.[1] ?? "100");
      const page = Number(/[?&]page=([0-9]+)/.exec(path)?.[1] ?? "1");
      if (perPage === 100) {
        throw new Error("github_response_too_large");
      }
      fetchedPages.push(page);
      const totalPages = 25;
      return {
        status: 200,
        hasNextPage: page < totalPages,
        data: Array.from({ length: 12 }, (_, idx) => {
          const cid = page * 100 + idx + 1;
          if (cid === earlyId) {
            return makeRawNoiseComment(cid, intentBody1);
          }
          if (cid === lateId) {
            return makeRawNoiseComment(cid, intentBody2);
          }
          return makeRawNoiseComment(cid, `noise-${cid}`);
        }),
      };
    });
    provider.issueCommentsSince = (repo, pr, sinceIso, token, options) =>
      ghApi.issueCommentsSince(repo, pr, sinceIso, token, options);

    const evidence = {
      old_generation: 1,
      intent_resolutions: [
        {
          operation_id: "op-25p-early",
          intent_comment_id: earlyId,
          resolution: "receipt_present",
          receipt_comment_id: 9501,
        },
        {
          operation_id: "op-25p-late",
          intent_comment_id: lateId,
          resolution: "receipt_present",
          receipt_comment_id: 9502,
        },
      ],
    };

    // Turn 1: hits per_page=100 too_large (1 request -> remainingBudget=31 under scanMaxRequests=32, windowLimit=15),
    // scans & verifies pages 1..15 (30 requests) and advances cursor cleanly to next_page=16!
    const turn1 = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: evidence,
    });
    expect(turn1.status).toBe(409);
    expect(turn1.body.slot_state).toBe("RECONCILING");
    expect(turn1.body.diagnostic).toMatchObject({ code: "v6_lease_reconciling" });

    const midSlot = await store.getSlot(slotKey42);
    expect(midSlot?.state).toBe("RECONCILING");
    expect(midSlot?.reconcile_scan_cursor).toMatchObject({
      page_size: 12,
      next_page: 16,
    });

    // /acquire MUST fail closed while RECONCILING
    const blocked = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-2",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(blocked.status).toBe(409);
    expect(blocked.body.slot_state).toBe("RECONCILING");

    // Turn 2 on cold-restarted engine resumes at page 16 (never re-fetches 1..15), completes 16..25 -> IDLE!
    fetchedPages.length = 0;
    const coldEngine = makeEngine();
    const turn2 = await coldEngine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: evidence,
    });
    expect(turn2.status).toBe(200);
    expect(turn2.body.state).toBe("IDLE");
    expect(Math.min(...fetchedPages)).toBe(16);
    expect((await store.getSlot(slotKey42))?.reconcile_scan_cursor).toBeNull();
  });

  it("keeps 195-comment 4-intent stale-head Gate 2 reconciliation well under Cloudflare 50-subrequest limit across turns", async () => {
    const { env, engine, makeEngine, provider, store, slotKey42 } = createHarness();
    const escrowCrypto = new V6EscrowCrypto(SIGNING_KEY);

    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acq.status).toBe(200);

    const ownerCommentId = 9001;
    const ownerBody = await buildLedgerComment(escrowCrypto, {
      schema: "reviewsensei:v6:owner:v1",
      record_id: "owner:op-195c:1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
      operation_id: "op-195c",
      run_id: "10001",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_1,
      workflow_sha: WORKFLOW_SHA,
      acquired_at: new Date(1_764_200_000_000).toISOString(),
      expires_at: new Date(1_764_203_600_000).toISOString(),
      coordinator_attestation_mac: await escrowCrypto.signOwnerAttestation({
        version: 1,
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id as string,
        operation_id: "op-195c",
        run_id: "10001",
        run_attempt: 1,
        pr_head_sha: HEAD_SHA_1,
        workflow_sha: WORKFLOW_SHA,
      }),
    });
    provider.comments.set(ownerCommentId, ownerBody);

    const intentResolutions: Array<Record<string, unknown>> = [];
    const intentBodiesById = new Map<number, LiveIssueComment>();
    for (let idx = 0; idx < 3; idx += 1) {
      const intentId = 9100 + idx * 2;
      const receiptId = 9101 + idx * 2;
      const opId = `op-195c:detail:${idx}`;
      const sha = `${idx + 1}`.repeat(64);
      const { intentBody, receiptBody } = await buildSignedIntentAndReceipt(
        escrowCrypto,
        1,
        opId,
        sha,
        receiptId,
      );
      const intentComment: LiveIssueComment = {
        id: intentId,
        body: intentBody,
        login: "reviewsensei[bot]",
        userType: "Bot",
        association: "NONE",
      };
      const receiptComment: LiveIssueComment = {
        id: receiptId,
        body: receiptBody,
        login: "reviewsensei[bot]",
        userType: "Bot",
        association: "NONE",
      };
      provider.comments.set(intentId, intentComment);
      provider.comments.set(receiptId, receiptComment);
      intentBodiesById.set(intentId, intentComment);
      intentResolutions.push({
        operation_id: opId,
        intent_comment_id: intentId,
        resolution: "receipt_present",
        receipt_comment_id: receiptId,
      });
    }

    const staleIntentId = 9200;
    const stalePayload = {
      schema: "reviewsensei:v6:intent:v1",
      record_id: "intent:op-195c",
      operation_id: "op-195c",
      writer_epoch: 1,
      pr_head_sha: HEAD_SHA_1,
      effect_kind: "pr_review_publish",
      payload_sha256: "9".repeat(64),
      target_digest: "9".repeat(64),
      generation: 1,
      target_location: "/repos/acme/pilot-repo/pulls/42/reviews",
    };
    const staleIntentBody = await buildLedgerComment(escrowCrypto, stalePayload);
    provider.comments.set(staleIntentId, { ...staleIntentBody, id: staleIntentId });
    intentBodiesById.set(staleIntentId, { ...staleIntentBody, id: staleIntentId });
    intentResolutions.push({
      operation_id: "op-195c",
      intent_comment_id: staleIntentId,
      resolution: "proved_not_submitted",
      stale_head_zero_effect: true,
    });

    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });

    // Move PR head to HEAD_SHA_2 so stale_head_zero_effect is valid.
    provider.prBindings.set(42, {
      head_sha: HEAD_SHA_2,
      base_repo_id: 987654321,
      state: "open",
      head_repo_id: 987654321,
      is_fork_pr: false,
    });

    const ghApi = new GitHubApi(env);
    let listRequestsThisTurn = 0;
    const reviewScanSpy = vi
      .spyOn(provider, "pullRequestReviews");
    const appBotSpy = vi.spyOn(provider, "appBotLogin");

    vi.spyOn(ghApi, "request").mockImplementation(async (_method, path) => {
      listRequestsThisTurn += 1;
      const perPage = Number(/[?&]per_page=([0-9]+)/.exec(path)?.[1] ?? "100");
      const page = Number(/[?&]page=([0-9]+)/.exec(path)?.[1] ?? "1");
      if (perPage === 100) {
        throw new Error("github_response_too_large");
      }
      // 195 total comments => 16 pages of 12 + 1 page of 3 = 17 pages at per_page=12.
      const totalComments = 195;
      const start = (page - 1) * perPage;
      const count = Math.max(0, Math.min(perPage, totalComments - start));
      const totalPages = Math.ceil(totalComments / perPage);
      const intentIds = [...intentBodiesById.keys()];
      return {
        status: 200,
        hasNextPage: page < totalPages,
        data: Array.from({ length: count }, (_, idx) => {
          const globalIdx = start + idx;
          if (globalIdx === 0) {
            return makeRawNoiseComment(ownerCommentId, ownerBody.body);
          }
          if (globalIdx >= 180 && globalIdx - 180 < intentIds.length) {
            const intentId = intentIds[globalIdx - 180];
            return makeRawNoiseComment(intentId, intentBodiesById.get(intentId)!.body);
          }
          return makeRawNoiseComment(50000 + globalIdx, `noise-${globalIdx}`);
        }),
      };
    });
    provider.issueCommentsSince = (repo, pr, sinceIso, token, options) =>
      ghApi.issueCommentsSince(repo, pr, sinceIso, token, options);

    const evidence = {
      old_generation: 1,
      old_owner_comment_id: ownerCommentId,
      intent_resolutions: intentResolutions,
    };

    const countTurnSubrequests = (beforeCalls: FakeProviderCalls, botCalls: number, listCalls: number, reviewCalls: number) =>
      botCalls +
      (provider.calls.commentReads - beforeCalls.commentReads) +
      listCalls +
      (provider.calls.prReads - beforeCalls.prReads) +
      reviewCalls;

    // Turn 1: scanMaxRequests = 36 - 4*2 = 28 -> 1 too_large + 13 Pass 1 + 13 Pass 2 = 27 list calls, cursor next_page=14
    const before1 = { ...provider.calls };
    const turn1 = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      anchor_comment_id: ownerCommentId,
      head_sha: HEAD_SHA_2,
      reconciliation_outcome: "proved_not_submitted",
      reconciliation_evidence: evidence,
    });
    expect(turn1.status).toBe(409);
    expect(turn1.body.slot_state).toBe("RECONCILING");
    expect(turn1.body.reconcile_cursor_next_page).toBe(14);
    expect(turn1.body.reconcile_cursor_page_size).toBe(12);
    expect(appBotSpy).toHaveBeenCalledTimes(1);
    const turn1Subrequests = countTurnSubrequests(before1, appBotSpy.mock.calls.length, listRequestsThisTurn, reviewScanSpy.mock.calls.length);
    expect(turn1Subrequests).toBeLessThan(40);
    expect((await store.getSlot(slotKey42))?.reconcile_scan_cursor).toMatchObject({
      page_size: 12,
      next_page: 14,
    });

    // Turn 2: cold restart resumes pages 14..17 (8 list calls), reuses preVerifiedAnchor for old_owner_comment_id, verifies 4 intents + 3 receipts + stale_head_zero_effect -> IDLE
    listRequestsThisTurn = 0;
    appBotSpy.mockClear();
    reviewScanSpy.mockClear();
    const before2 = { ...provider.calls };
    const coldEngine = makeEngine();
    const turn2 = await coldEngine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      anchor_comment_id: ownerCommentId,
      head_sha: HEAD_SHA_2,
      reconciliation_outcome: "proved_not_submitted",
      reconciliation_evidence: evidence,
    });
    expect(turn2.status).toBe(200);
    expect(turn2.body.state).toBe("IDLE");
    expect(appBotSpy).toHaveBeenCalledTimes(1);
    // anchor (1) + 4 intents + 3 receipts = 8 (old_owner_comment_id reused preVerifiedAnchor!)
    expect(provider.calls.commentReads - before2.commentReads).toBe(8);
    expect(reviewScanSpy).toHaveBeenCalledTimes(1);
    const turn2Subrequests = countTurnSubrequests(before2, appBotSpy.mock.calls.length, listRequestsThisTurn, reviewScanSpy.mock.calls.length);
    expect(turn2Subrequests).toBeLessThan(30);
    expect((await store.getSlot(slotKey42))?.reconcile_scan_cursor).toBeNull();
  });

  it("caps >16-intent Gate 2 reconciliation under 50 subrequests via scanned reuse and fail-closed fallback limit", async () => {
    const escrowCrypto = new V6EscrowCrypto(SIGNING_KEY);

    const seed20Intents = async () => {
      const harness = createHarness();
      const { env, engine, provider, slotKey42 } = harness;
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      expect(acq.status).toBe(200);
      await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });

      const resolutions: Array<Record<string, unknown>> = [];
      const scannedComments: LiveIssueComment[] = [];
      for (let idx = 0; idx < 20; idx += 1) {
        const intentId = 9300 + idx * 2;
        const receiptId = 9301 + idx * 2;
        const opId = `op-20i:${idx}`;
        const sha = idx.toString(16).padStart(64, "a");
        const { intentBody, receiptBody } = await buildSignedIntentAndReceipt(
          escrowCrypto,
          1,
          opId,
          sha,
          receiptId,
        );
        const ic: LiveIssueComment = {
          id: intentId,
          body: intentBody,
          login: "reviewsensei[bot]",
          userType: "Bot",
          association: "NONE",
        };
        const rc: LiveIssueComment = {
          id: receiptId,
          body: receiptBody,
          login: "reviewsensei[bot]",
          userType: "Bot",
          association: "NONE",
        };
        provider.comments.set(intentId, ic);
        provider.comments.set(receiptId, rc);
        scannedComments.push(ic, rc);
        resolutions.push({
          operation_id: opId,
          intent_comment_id: intentId,
          resolution: "receipt_present",
          receipt_comment_id: receiptId,
        });
      }
      return { ...harness, resolutions, scannedComments };
    };

    // 1. All 20 intents + 20 receipts present in scanned page -> 0 extra issueComment reads -> 200 IDLE.
    {
      const { env, engine, provider, store, slotKey42, resolutions, scannedComments } =
        await seed20Intents();
      provider.commentsSinceOverride = {
        comments: scannedComments,
        truncated: false,
        incomplete: false,
      };
      const before = { ...provider.calls };
      const res = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: { old_generation: 1, intent_resolutions: resolutions },
      });
      expect(res.status).toBe(200);
      expect(res.body.state).toBe("IDLE");
      expect(provider.calls.commentReads - before.commentReads).toBe(0);
      expect(provider.issueCommentsSinceOptions[0]).toMatchObject({ maxRequests: 20 });
      expect((await store.getSlot(slotKey42))?.state).toBe("IDLE");
    }

    // 2. When 20 receipts fall outside the scanned window (>16 uncached reads), fails closed cleanly to HOLD.
    {
      const { env, engine, provider, store, slotKey42, resolutions, scannedComments } =
        await seed20Intents();
      // Scan returns all 20 intents (so matchedById succeeds) without their 20 receipts.
      provider.commentsSinceOverride = {
        comments: scannedComments.filter((_, idx) => idx % 2 === 0),
        truncated: false,
        incomplete: false,
      };
      const before = { ...provider.calls };
      const res = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: { old_generation: 1, intent_resolutions: resolutions },
      });
      expect(res.status).toBe(409);
      expect(res.body.slot_state).toBe("HOLD");
      expect(res.body.diagnostic).toMatchObject({
        code: "v6_lease_reconciliation_evidence_invalid",
      });
      // Capped strictly at 16 live reads rather than hitting all 20.
      expect(provider.calls.commentReads - before.commentReads).toBe(16);
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }
  });

  it("scopes explicit rescan handleClaimAnalysis by rescan_comment_id independently of pull_request analysis claims", async () => {
    const { env, engine, provider, store, slotKey42 } = createHarness();
    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acq.status).toBe(200);
    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });
    const curSlot = await store.getSlot(slotKey42);
    await store.putSlot({
      ...curSlot!,
      state: "HOLD",
      last_reason_code: "v6_lease_hold",
      owner_head_sha: HEAD_SHA_1,
      token_cleared: true,
      encrypted_escrow: null,
    });

    // Advance live PR to HEAD_SHA_2 for pull_request read-only claim + explicit rescan on same head.
    provider.prBindings.set(42, {
      head_sha: HEAD_SHA_2,
      base_repo_id: 987654321,
      state: "open",
      head_repo_id: 987654321,
      is_fork_pr: false,
    });
    const defaultBranchSha = "b".repeat(40);
    const prOidc = provider.registerOidc(
      "oidc-pr-claim",
      makeClaims({
        event_name: "pull_request",
        ref: "refs/pull/42/merge",
        sha: defaultBranchSha,
        run_id: "30001",
        run_attempt: "1",
      }),
    );
    provider.runAttempts.set("30001:1", {
      run_id: "30001",
      run_attempt: 1,
      status: "in_progress",
      conclusion: null,
      head_sha: HEAD_SHA_2,
    });
    const prClaim = await engine.handleClaimAnalysis(env, {
      oidc_token: prOidc,
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      head_sha: HEAD_SHA_2,
    });
    expect(prClaim.status).toBe(200);
    expect(prClaim.body).toMatchObject({ claimed: true, analysis_run_id: "30001" });

    // Rescan comment 501 on the same HEAD_SHA_2 is NOT blocked by pull_request claim 30001.
    provider.verifyReadOnlyRescan = async () => true;
    const rescanOidc1 = provider.registerOidc(
      "oidc-rescan-501",
      makeClaims({
        event_name: "issue_comment",
        ref: "refs/heads/main",
        sha: defaultBranchSha,
        run_id: "30002",
        run_attempt: "1",
      }),
    );
    provider.runAttempts.set("30002:1", {
      run_id: "30002",
      run_attempt: 1,
      status: "in_progress",
      conclusion: null,
      head_sha: defaultBranchSha,
    });
    const rescanClaim1 = await engine.handleClaimAnalysis(env, {
      oidc_token: rescanOidc1,
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      head_sha: HEAD_SHA_2,
      rescan_comment_id: 501,
    });
    expect(rescanClaim1.status).toBe(200);
    expect(rescanClaim1.body).toMatchObject({ claimed: true, analysis_run_id: "30002" });

    // Replaying the same rescan_comment_id=501 deduplicates to claimed=false.
    const rescanOidcDup = provider.registerOidc(
      "oidc-rescan-501-dup",
      makeClaims({
        event_name: "issue_comment",
        ref: "refs/heads/main",
        sha: defaultBranchSha,
        run_id: "30003",
        run_attempt: "1",
      }),
    );
    provider.runAttempts.set("30003:1", {
      run_id: "30003",
      run_attempt: 1,
      status: "in_progress",
      conclusion: null,
      head_sha: defaultBranchSha,
    });
    const rescanDup = await engine.handleClaimAnalysis(env, {
      oidc_token: rescanOidcDup,
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      head_sha: HEAD_SHA_2,
      rescan_comment_id: 501,
    });
    expect(rescanDup.status).toBe(200);
    expect(rescanDup.body).toMatchObject({ claimed: false, analysis_run_id: "30002" });

    // A fresh rescan comment 502 gets a fresh claim on the same HEAD_SHA_2.
    const rescanClaim2 = await engine.handleClaimAnalysis(env, {
      oidc_token: rescanOidcDup,
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      head_sha: HEAD_SHA_2,
      rescan_comment_id: 502,
    });
    expect(rescanClaim2.status).toBe(200);
    expect(rescanClaim2.body).toMatchObject({ claimed: true, analysis_run_id: "30003" });
  });

  it("enforces FakeV6Provider options tracking, rejects backwards rate-limited nextPage, recovers from transient HKDF failure, and purges bad-MAC cursors", async () => {
    const { env, engine, provider, store, slotKey42 } = createHarness();
    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acq.status).toBe(200);
    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });

    // 1. RS-7706FA & RS-3C38A9: FakeV6Provider records startPage/initialPageSize; backwards
    // nextPage during a rate-limited resume is rejected fail-closed with HOLD.
    provider.commentsSinceOverride = {
      comments: [],
      truncated: true,
      incomplete: true,
      nextPage: 5,
      pageSize: 100,
      rateLimited: true,
      retryAfterMs: 2000,
    };
    const r1 = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
    });
    expect(r1.status).toBe(409);
    expect(provider.issueCommentsSinceOptions[0]).toMatchObject({
      startPage: 1,
      initialPageSize: 100,
    });

    // Same-page retry on rateLimited is allowed, preserves startPage=5, then backwards nextPage=4 holds.
    provider.commentsSinceOverride = {
      comments: [],
      truncated: true,
      incomplete: true,
      nextPage: 4,
      pageSize: 100,
      rateLimited: true,
      retryAfterMs: 2000,
    };
    const rBack = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
    });
    expect(rBack.status).toBe(409);
    expect(rBack.body.diagnostic).toMatchObject({
      code: "v6_lease_reconciliation_evidence_invalid",
    });
    expect(rBack.body.slot_state).toBe("HOLD");
    expect(provider.issueCommentsSinceOptions[1]).toMatchObject({
      startPage: 5,
      initialPageSize: 100,
    });
    expect((await store.getSlot(slotKey42))?.reconcile_scan_cursor).toBeNull();

    // 2. RS-9AAD0A: transient deriveKey failure must not permanently poison V6EscrowCrypto.
    const cryptoInst = new V6EscrowCrypto(SIGNING_KEY);
    const realDeriveKey = crypto.subtle.deriveKey.bind(crypto.subtle);
    let failNextDerive = true;
    const deriveSpy = vi.spyOn(crypto.subtle, "deriveKey").mockImplementation(async (...args) => {
      if (failNextDerive) {
        failNextDerive = false;
        throw new Error("transient_webcrypto_failure");
      }
      return realDeriveKey(...args);
    });
    const cursorFields = {
      version: 1 as const,
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      evidence_sha256: "a".repeat(64),
      since_iso: "2026-11-27T00:00:00Z",
      page_size: 100,
      next_page: 2,
      matched_intents: [],
      old_owner_sha256: null,
    };
    await expect(cryptoInst.signReconcileCursor(cursorFields)).rejects.toThrow(
      "transient_webcrypto_failure",
    );
    const macAfterRetry = await cryptoInst.signReconcileCursor(cursorFields);
    await expect(cryptoInst.verifyReconcileCursor(cursorFields, macAfterRetry)).resolves.toBe(
      true,
    );
    deriveSpy.mockRestore();

    // 3. RS-3C5627: tampered-MAC cursor in SQLite DO is ignored and removed once complete.
    const ownerCreds = await createSignedTestCredentials({ run_id: "20001", run_attempt: "1" });
    const sql = createInMemorySqlStorage();
    const stateMock = {
      storage: { sql },
      blockConcurrencyWhile: async <T>(fn: () => Promise<T>) => fn(),
    } as unknown as DurableObjectState;
    const cryptoHelper = new V6EscrowCrypto(SIGNING_KEY);
    const slotKeyDo = buildCanonicalSlotKey({
      host: "github.com",
      appId: 12345,
      installationId: 67890,
      baseRepoId: 987654321,
      pullRequest: 42,
    });
    const seenUrls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      seenUrls.push(url);
      if (url.includes("/.well-known/jwks")) {
        return new Response(
          JSON.stringify({ keys: [{ ...ownerCreds.pubJwk, kid: "k1", alg: "RS256" }] }),
          { status: 200 },
        );
      }
      if (url.endsWith("/app")) {
        return new Response(JSON.stringify({ slug: "reviewsensei" }), { status: 200 });
      }
      if (url.endsWith("/repos/malsabbagh/review-sensei/git/ref/tags/v6-pilot")) {
        return new Response(
          JSON.stringify({ object: { type: "commit", sha: WORKFLOW_SHA } }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/repos/${PILOT_REPO}/installation`)) {
        return new Response(JSON.stringify({ id: 67890 }), { status: 200 });
      }
      if (url.endsWith("/app/installations/67890/access_tokens")) {
        const parsedInit = JSON.parse(String(init?.body ?? "{}")) as {
          permissions?: Record<string, string>;
        };
        const isWriteMint = parsedInit.permissions?.pull_requests === "write";
        return new Response(
          JSON.stringify({
            token: isWriteMint ? "ghs_badMacWriteToken" : "ghs_badMacReadOnly",
            expires_at: new Date(Date.now() + 600_000).toISOString(),
            permissions: { metadata: "read", ...(parsedInit.permissions ?? {}) },
          }),
          { status: 201 },
        );
      }
      if (url.endsWith("/installation/token")) {
        return new Response(null, { status: 204 });
      }
      if (url.endsWith(`/repos/${PILOT_REPO}`)) {
        return new Response(JSON.stringify({ id: 987654321, fork: false }), { status: 200 });
      }
      if (url.endsWith(`/repos/${PILOT_REPO}/pulls/42`)) {
        return new Response(
          JSON.stringify({
            state: "open",
            head: { sha: HEAD_SHA_1, repo: { id: 987654321, fork: false } },
            base: { repo: { id: 987654321, fork: false } },
          }),
          { status: 200 },
        );
      }
      if (url.includes("/actions/runs/")) {
        return new Response(
          JSON.stringify({
            id: 20001,
            run_attempt: 1,
            status: "in_progress",
            conclusion: null,
            head_sha: HEAD_SHA_1,
          }),
          { status: 200 },
        );
      }
      if (url.includes(`/repos/${PILOT_REPO}/issues/42/comments?`)) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    const envDo = baseEnv({ GITHUB_APP_PRIVATE_KEY: ownerCreds.appPrivateKey });
    const doInst = new V6PrCoordinator(stateMock, envDo);
    const acqDoRes = await doInst.fetch(
      new Request("https://do.internal/github/v6/lease/acquire", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          oidc_token: ownerCreds.jwt,
          pull_request: 42,
          head_sha: HEAD_SHA_1,
          capabilities: ["review_publish"],
        }),
      }),
    );
    expect(acqDoRes.status).toBe(200);
    const acqDo = (await acqDoRes.json()) as Record<string, unknown>;
    const relDoRes = await doInst.fetch(
      new Request("https://do.internal/github/v6/lease/release", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          oidc_token: ownerCreds.jwt,
          slot_key: slotKeyDo,
          generation: 1,
          lease_epoch: 1,
          reservation_id: acqDo.reservation_id,
        }),
      }),
    );
    expect(relDoRes.status).toBe(200);
    // Inject valid-shape cursor with tampered MAC directly into SQLite cursor table:
    const badMacCursor = {
      version: 1,
      slot_key: slotKeyDo,
      generation: 1,
      lease_epoch: 1,
      evidence_sha256: await sha256Hex(
        canonicalJsonString({
          old_generation: 1,
          old_owner_comment_id: null,
          intent_resolutions: [],
          anchor_comment_id: null,
        }),
      ),
      since_iso: "2026-11-27T00:00:00Z",
      page_size: 100,
      next_page: 9,
      matched_intents: [],
      old_owner_sha256: null,
      retry_after_ms: null,
      cursor_mac: "f".repeat(64),
    };
    expect(
      await cryptoHelper.verifyReconcileCursor(
        {
          version: 1,
          slot_key: badMacCursor.slot_key,
          generation: badMacCursor.generation,
          lease_epoch: badMacCursor.lease_epoch,
          evidence_sha256: badMacCursor.evidence_sha256,
          since_iso: badMacCursor.since_iso,
          page_size: badMacCursor.page_size,
          next_page: badMacCursor.next_page,
          matched_intents: badMacCursor.matched_intents,
          old_owner_sha256: badMacCursor.old_owner_sha256,
        },
        badMacCursor.cursor_mac,
      ),
    ).toBe(false);
    sql.cursorRows.set(slotKeyDo, {
      slot_key: slotKeyDo,
      cursor_json: JSON.stringify(badMacCursor),
      updated_at_ms: Date.now(),
    });
    const recRes = await doInst.fetch(
      new Request("https://do.internal/github/v6/lease/complete-reconcile", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          oidc_token: ownerCreds.jwt,
          slot_key: slotKeyDo,
          generation: 1,
          reconciliation_outcome: "clean_receipts",
          reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
        }),
      }),
    );
    expect(recRes.status).toBe(200);
    // Must restart from page 1 (ignoring tampered next_page=9) and purge the tampered cursor row.
    expect(seenUrls.some((u) => u.includes("issues/42/comments") && u.includes("page=1"))).toBe(
      true,
    );
    expect(seenUrls.some((u) => u.includes("issues/42/comments") && u.includes("page=9"))).toBe(
      false,
    );
    expect(sql.cursorRows.has(slotKeyDo)).toBe(false);
  });

  it("matches Python canonical_sha256 without pre-escaping < or > while accepting \\u003c/\\u003e in HTML markers", async () => {
    const sample = { text: "a < b && c > d -> <!-- x -->" };
    const canonical = canonicalJsonString(sample);
    expect(canonical).toBe('{"text":"a < b && c > d -> <!-- x -->"}');
    // Pre-computed with Python's canonical_sha256({"text": "a < b && c > d -> <!-- x -->"})
    expect(await sha256Hex(canonical)).toBe(
      "764d520fa36b9d4c3918419b411c5ec928d6a7a42fb71789b8b2aa7d5192d3eb",
    );

    const ledgerPayload = {
      schema: "reviewsensei:v6:batch-output:v1",
      record_id: "batch-output:op:0:1",
      summary: "x < y && y > z",
    };
    const canonicalLedger = canonicalJsonString(ledgerPayload);
    const ledgerSha = await sha256Hex(canonicalLedger);
    const escapedLedger = escapeHtmlCommentJson(canonicalLedger);
    expect(escapedLedger).toBe(
      '{"record_id":"batch-output:op:0:1","schema":"reviewsensei:v6:batch-output:v1","summary":"x \\u003c y && y \\u003e z"}',
    );
    const validMarker = `<!-- reviewsensei:v6:record sha256=${ledgerSha} payload=${escapedLedger} -->`;
    const parsed = await parseAndVerifyPrLedgerMarker(validMarker);
    expect(parsed).toEqual({ sha256: ledgerSha, payload: ledgerPayload });
    const captioned = validMarker + "\n\nReviewSensei saved a batch result covering 2 diff hunks.";
    expect(await parseAndVerifyPrLedgerMarker(captioned)).toEqual(parsed);
    expect(await parseAndVerifyPrLedgerMarker(captioned + "\n" + validMarker)).toBeNull();
    expect(await parseAndVerifyPrLedgerMarker(captioned + "x".repeat(65536))).toBeNull();

    // Coordinator native comment readbacks allow > 64 KiB bodies (e.g. a 68 KB
    // status reply with trailing effect marker) while ledger marker parsing
    // keeps its 65,536-byte limit above.
    const largeStatusBody =
      "### ReviewSensei v6 Status\n" +
      "—".repeat(22_700) +
      "\n\n<!-- reviewsensei:v6:effect op=v6:987654321:42:command:1 sha256=" +
      "c".repeat(64) +
      " -->";
    expect(new TextEncoder().encode(largeStatusBody).byteLength).toBeGreaterThan(65_536);
    const fakeGitHub = {
      issueComment: vi.fn(async () => ({
        id: 8267304701,
        body: largeStatusBody,
        login: "reviewsensei[bot]",
        userType: "Bot",
        association: "NONE",
      })),
      issueCommentsSince: vi.fn(async () => ({
        comments: [
          {
            id: 8267304701,
            body: largeStatusBody,
            login: "reviewsensei[bot]",
            userType: "Bot",
            association: "NONE",
          },
        ],
        truncated: false,
      })),
    } as unknown as GitHubApi;
    const adapter = new GitHubV6ProviderAdapter(fakeGitHub);
    const singleComment = await adapter.issueComment(PILOT_REPO, 42, 8267304701, "tok");
    expect(singleComment?.body).toBe(largeStatusBody);
    expect(fakeGitHub.issueComment).toHaveBeenCalledWith(
      PILOT_REPO,
      42,
      8267304701,
      "tok",
      512 * 1024,
    );
    const scannedPage = await adapter.issueCommentsSince(
      PILOT_REPO,
      42,
      "2026-12-31T00:00:00Z",
      "tok",
    );
    expect(scannedPage.comments).toHaveLength(1);
    expect(fakeGitHub.issueCommentsSince).toHaveBeenCalledWith(
      PILOT_REPO,
      42,
      "2026-12-31T00:00:00Z",
      "tok",
      { maxBodyBytes: 512 * 1024 },
    );

    const invalidUnescapedOpen = `<!-- reviewsensei:v6:record sha256=${ledgerSha} payload={"summary":"<!-- x"} -->`;
    const invalidUnescapedClose = `<!-- reviewsensei:v6:record sha256=${ledgerSha} payload={"summary":"x -->"} -->`;
    expect(await parseAndVerifyPrLedgerMarker(invalidUnescapedOpen)).toBeNull();
    expect(await parseAndVerifyPrLedgerMarker(invalidUnescapedClose)).toBeNull();

    // Mention-reply target_digest verification hashes raw unescaped canonicalJsonString({ body }),
    // which includes <!-- reviewsensei:v6:effect ... --> and literal angle brackets.
    const { env, engine, provider, store, slotKey42 } = createHarness();
    const op = "v6:987654321:42:issue_reply:24";
    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["issue_reply"],
      operation_id: op,
    });
    expect(acq.status).toBe(200);
    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });
    const payloadSha = "b".repeat(64);
    const replyBody = `Note: x < y && y > z\n\n<!-- reviewsensei:v6:effect op=${op} sha256=${payloadSha} -->`;
    const intentCanonical = canonicalJsonString({
      schema: "reviewsensei:v6:intent:v1",
      record_id: `intent:${op}:1`,
      operation_id: op,
      writer_epoch: 1,
      generation: 1,
      pr_head_sha: HEAD_SHA_1,
      effect_kind: "issue_reply",
      payload_sha256: payloadSha,
      target_digest: await sha256Hex(canonicalJsonString({ body: replyBody })),
      target_location: `/repos/${PILOT_REPO}/issues/42/comments`,
    });
    const author = {
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
      performedViaAppId: 12345,
    };
    provider.comments.set(5001, {
      ...author,
      id: 5001,
      body: `<!-- reviewsensei:v6:record sha256=${await sha256Hex(intentCanonical)} payload=${escapeHtmlCommentJson(intentCanonical)} -->`,
    });
    provider.comments.set(5002, {
      ...author,
      id: 5002,
      body: replyBody,
    });
    const result = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey42,
      generation: 1,
      reconciliation_outcome: "adopted_missing_receipt",
      reconciliation_evidence: {
        old_generation: 1,
        intent_resolutions: [
          {
            operation_id: op,
            intent_comment_id: 5001,
            resolution: "adopted_effect",
            native_effect_kind: "issue_comment",
            native_effect_id: 5002,
          },
        ],
      },
    });
    expect(result.status).toBe(200);
    expect((await store.getSlot(slotKey42))?.state).toBe("IDLE");
  });

  it("allows deduplicated multi-capability subsets per event on firstPrAfter onboarding while rejecting empty, duplicate, unknown, or cross-event sets", async () => {
    const setupOnboarded = async () => {
      const harness = createHarness({
        V6_PILOT_REPOSITORIES: undefined,
        V6_PILOT_WORKFLOW_REF: undefined,
      });
      const { env, clock, provider } = harness;
      const approvedConfiguration = {
        app_id: 12345,
        start_at: "2026-11-01T00:00:00Z",
        tag_object: "e".repeat(40),
        source_sha: WORKFLOW_SHA,
        activations: [],
      };
      const identity = { installationId: 67890, repositoryId: 987654321, repository: PILOT_REPO };
      env.V6_NEW_INSTALL_ONBOARDING = JSON.stringify(approvedConfiguration);
      const receipt = await generateOnboardingReceipt(env, readV6Onboarding(env)!, identity, "v6");
      env.V6_NEW_INSTALL_ONBOARDING = JSON.stringify({
        ...approvedConfiguration,
        activations: [
          {
            installation_id: identity.installationId,
            repository_id: identity.repositoryId,
            repository: identity.repository,
            receipt,
            fenced_at: "2026-11-02T00:00:00Z",
          },
        ],
      });
      clock.now = Date.parse("2026-11-02T01:02:00Z");
      provider.prBindings.set(42, {
        ...provider.prBindings.get(42)!,
        created_at: "2026-11-02T01:00:01Z",
      });
      const registerEvent = (token: string, event: string) => {
        const ref =
          event === "workflow_dispatch" || event === "issue_comment"
            ? "refs/heads/main"
            : "refs/pull/42/merge";
        provider.registerOidc(
          token,
          makeClaims({
            event_name: event,
            ref,
            workflow_ref: PILOT_REPO + "/.github/workflows/review-sensei-review.yml@" + ref,
            job_workflow_ref:
              "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6",
          }),
        );
      };
      for (const event of [
        "pull_request",
        "workflow_dispatch",
        "issue_comment",
        "pull_request_review_comment",
      ]) {
        registerEvent(`onboard-${event}`, event);
      }
      return harness;
    };

    const allowedCases: Array<{
      event: string;
      capabilities: string[];
      expectedPermissions: Record<string, "read" | "write">;
    }> = [
      {
        event: "pull_request",
        capabilities: ["review_publish", "check_publish"],
        expectedPermissions: { contents: "read", pull_requests: "write", checks: "write" },
      },
      {
        event: "pull_request",
        capabilities: ["review_publish", "check_publish", "thread_resolve"],
        expectedPermissions: { contents: "write", pull_requests: "write", checks: "write" },
      },
      {
        event: "workflow_dispatch",
        capabilities: ["review_publish", "check_publish", "thread_resolve"],
        expectedPermissions: { contents: "write", pull_requests: "write", checks: "write" },
      },
      {
        event: "pull_request_review_comment",
        capabilities: ["inline_reply", "thread_resolve"],
        expectedPermissions: { contents: "write", pull_requests: "write" },
      },
      {
        event: "pull_request_review_comment",
        capabilities: ["inline_reply", "review_publish", "check_publish", "thread_resolve"],
        expectedPermissions: { contents: "write", pull_requests: "write", checks: "write" },
      },
      {
        event: "issue_comment",
        capabilities: ["issue_reply", "review_publish", "check_publish", "thread_resolve"],
        expectedPermissions: { contents: "write", pull_requests: "write", checks: "write" },
      },
    ];

    for (const testCase of allowedCases) {
      const { env, engine, provider } = await setupOnboarded();
      expect(isAllowedFirstPrCapabilities(testCase.event, testCase.capabilities)).toBe(true);
      const res = await engine.handleAcquire(env, {
        oidc_token: `onboard-${testCase.event}`,
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: testCase.capabilities,
      });
      expect(res.status).toBe(200);
      expect(provider.calls.mints).toBe(1);
      expect(provider.mintedPermissionsHistory).toEqual([testCase.expectedPermissions]);
    }

    const { env, engine, provider } = await setupOnboarded();
    // Direct gate helper checks fail closed on empty, duplicate, unknown, non-array, and cross-event sets.
    expect(isAllowedFirstPrCapabilities("pull_request", [])).toBe(false);
    expect(isAllowedFirstPrCapabilities("pull_request", ["review_publish", "review_publish"])).toBe(false);
    expect(isAllowedFirstPrCapabilities("pull_request", ["unknown_capability"])).toBe(false);
    expect(isAllowedFirstPrCapabilities("pull_request", { pull_requests: "write" })).toBe(false);
    expect(isAllowedFirstPrCapabilities("pull_request", ["inline_reply"])).toBe(false);
    expect(isAllowedFirstPrCapabilities("unknown_event", ["review_publish"])).toBe(false);

    // Invalid capability shapes fail closed with 400 broker_capability_invalid before minting.
    for (const badCaps of [[], ["review_publish", "review_publish"], ["unknown_capability"]]) {
      const res = await engine.handleAcquire(env, {
        oidc_token: "onboard-pull_request",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: badCaps,
      });
      expect(res.status).toBe(400);
      expect(res.body.diagnostic).toMatchObject({ code: "broker_capability_invalid" });
    }

    // Cross-event, disallowed-known, and permission-map objects fail closed with 403 v6_lease_unauthorized_tuple.
    const unauthorizedCases: Array<{ event: string; capabilities: unknown }> = [
      { event: "pull_request", capabilities: ["inline_reply"] },
      { event: "pull_request", capabilities: ["review_publish", "inline_reply"] },
      { event: "pull_request", capabilities: ["issue_reply"] },
      { event: "workflow_dispatch", capabilities: ["inline_reply"] },
      { event: "workflow_dispatch", capabilities: ["issue_reply"] },
      { event: "issue_comment", capabilities: ["inline_reply"] },
      { event: "pull_request_review_comment", capabilities: ["issue_reply"] },
      { event: "pull_request", capabilities: ["learning_write"] },
      { event: "pull_request", capabilities: ["review_session"] },
      { event: "pull_request", capabilities: ["review_status"] },
      { event: "pull_request", capabilities: ["review_actions"] },
      { event: "pull_request", capabilities: { pull_requests: "write" } },
    ];
    for (const testCase of unauthorizedCases) {
      const res = await engine.handleAcquire(env, {
        oidc_token: `onboard-${testCase.event}`,
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: testCase.capabilities,
      });
      expect(res.status).toBe(403);
      expect(res.body.diagnostic).toMatchObject({ code: "v6_lease_unauthorized_tuple" });
    }
    expect(provider.calls.mints).toBe(0);
  });

  it("verifies APPROVED and COMMENTED pull_request_review adoption (rejecting PENDING) and check_run adoption with checks-scoped reads", async () => {
    const setupReconcilingWithIntent = async (
      capabilities: string[],
      operationId: string,
      effectKind: string,
      targetLocation: string,
    ) => {
      const harness = createHarness();
      const { env, engine, provider, slotKey42 } = harness;
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities,
        operation_id: operationId,
      });
      expect(acq.status).toBe(200);
      const rel = await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      expect(rel.status).toBe(200);

      const payloadSha = "d".repeat(64);
      const intentCanonical = canonicalJsonString({
        schema: "reviewsensei:v6:intent:v1",
        record_id: `intent:${operationId}:1`,
        operation_id: operationId,
        writer_epoch: 1,
        generation: 1,
        pr_head_sha: HEAD_SHA_1,
        effect_kind: effectKind,
        payload_sha256: payloadSha,
        target_digest: "e".repeat(64),
        target_location: targetLocation,
      });
      provider.comments.set(5101, {
        id: 5101,
        login: "reviewsensei[bot]",
        userType: "Bot",
        association: "NONE",
        performedViaAppId: 12345,
        body: `<!-- reviewsensei:v6:record sha256=${await sha256Hex(intentCanonical)} payload=${escapeHtmlCommentJson(intentCanonical)} -->`,
      });
      return { ...harness, payloadSha };
    };

    // 1. pull_request_review states: APPROVED and COMMENTED succeed -> IDLE; PENDING fails closed -> HOLD.
    for (const [reviewId, state, performedViaAppId, expectedStatus, expectedSlotState] of [
      [6101, "APPROVED", 12345, 200, "IDLE"],
      [6102, "COMMENTED", 12345, 200, "IDLE"],
      [6103, "COMMENTED", null, 200, "IDLE"],
      [6104, "COMMENTED", 54321, 409, "HOLD"],
      [6105, "PENDING", null, 409, "HOLD"],
    ] as const) {
      const { env, engine, provider, store, slotKey42, payloadSha } =
        await setupReconcilingWithIntent(
          ["review_publish", "check_publish", "thread_resolve"],
          `op-review-${state.toLowerCase()}`,
          "pull_request_review",
          `/repos/${PILOT_REPO}/pulls/42/reviews`,
        );
      provider.reviews.set(reviewId, {
        id: reviewId,
        login: "reviewsensei[bot]",
        userType: "Bot",
        commit_id: HEAD_SHA_1,
        body: `Summary\n<!-- reviewsensei:v6:effect op=op-review-${state.toLowerCase()} sha256=${payloadSha} -->`,
        state,
        performedViaAppId,
      });
      const reviewRead = vi.spyOn(provider, "pullRequestReview");
      const rec = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "adopted_missing_receipt",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [
            {
              operation_id: `op-review-${state.toLowerCase()}`,
              intent_comment_id: 5101,
              resolution: "adopted_effect",
              native_effect_kind: "pull_request_review",
              native_effect_id: reviewId,
            },
          ],
        },
      });
      expect(rec.status).toBe(expectedStatus);
      expect((await store.getSlot(slotKey42))?.state).toBe(expectedSlotState);
      expect(reviewRead.mock.calls.map(([repo, pr, id]) => [repo, pr, id])).toEqual([
        [PILOT_REPO, 42, reviewId],
      ]);
      expect(await reviewRead.mock.results[0].value).toMatchObject({
        id: reviewId, state, performedViaAppId,
      });
      expect([...provider.comments.keys()]).toEqual([5101]);
      expect(provider.calls.writes).toBe(0);
      if (expectedStatus === 409) {
        expect(rec.body.diagnostic).toMatchObject({
          code: "v6_lease_reconciliation_evidence_invalid",
        });
      }
    }

    // 2. check_run adoption with check_publish uses checks-scoped read token and verifies appId, head_sha, and output marker.
    {
      const op = "op-check-adopt";
      const { env, engine, provider, store, slotKey42, payloadSha } =
        await setupReconcilingWithIntent(
          ["review_publish", "check_publish"],
          op,
          "check_run",
          `/repos/${PILOT_REPO}/check-runs`,
        );
      provider.checkRuns.set(7101, {
        id: 7101,
        appId: 12345,
        head_sha: HEAD_SHA_1,
        external_id: "reviewsensei-review-v1",
        name: "ReviewSensei",
        status: "completed",
        conclusion: "success",
        outputTitle: "ReviewSensei check passed",
        outputSummary: `All checks clear.\n<!-- reviewsensei:v6:effect op=${op} sha256=${payloadSha} -->`,
        outputText: null,
      });
      const rec = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "adopted_missing_receipt",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [
            {
              operation_id: op,
              intent_comment_id: 5101,
              resolution: "adopted_effect",
              native_effect_kind: "check_run",
              native_effect_id: 7101,
            },
          ],
        },
      });
      expect(rec.status).toBe(200);
      expect(rec.body.state).toBe("IDLE");
      expect((await store.getSlot(slotKey42))?.state).toBe("IDLE");
      expect(provider.readOnlyTokenScopes).toContain("checks");
      expect(provider.checkRunTokens).toEqual(["ghs_internal_checks_readonly_never_disclosed"]);
    }

    // 3. check_run adoption fails closed to HOLD on head_sha mismatch, appId mismatch, or missing effect marker.
    for (const badField of ["head_sha", "appId", "marker"] as const) {
      const op = `op-check-bad-${badField}`;
      const { env, engine, provider, store, slotKey42, payloadSha } =
        await setupReconcilingWithIntent(
          ["check_publish"],
          op,
          "check_run",
          `/repos/${PILOT_REPO}/check-runs`,
        );
      provider.checkRuns.set(7102, {
        id: 7102,
        appId: badField === "appId" ? 99999 : 12345,
        head_sha: badField === "head_sha" ? HEAD_SHA_2 : HEAD_SHA_1,
        external_id: null,
        name: "ReviewSensei",
        status: "completed",
        conclusion: "success",
        outputTitle: "ReviewSensei",
        outputSummary:
          badField === "marker"
            ? "Missing effect marker"
            : `<!-- reviewsensei:v6:effect op=${op} sha256=${payloadSha} -->`,
        outputText: null,
      });
      const rec = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "adopted_missing_receipt",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [
            {
              operation_id: op,
              intent_comment_id: 5101,
              resolution: "adopted_effect",
              native_effect_kind: "check_run",
              native_effect_id: 7102,
            },
          ],
        },
      });
      expect(rec.status).toBe(409);
      expect(rec.body.diagnostic).toMatchObject({
        code: "v6_lease_reconciliation_evidence_invalid",
      });
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }
  });

  it("recovers post-revocation HOLD/RECONCILING orphaned intents via holdless enter_reconcile and stale_head_zero_effect, and fails closed on negatives", async () => {
    const crypto = new V6EscrowCrypto(SIGNING_KEY);

    const setupOrphanedHeldSlot = async (
      operationId: string,
      effectKind: string,
      targetLocation: string,
      capabilities: string[],
    ) => {
      const harness = createHarness();
      const { env, engine, provider, store, slotKey42 } = harness;
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities,
        operation_id: operationId,
      });
      expect(acq.status).toBe(200);

      const ownerComment = await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:owner:v1",
        record_id: `owner:${operationId}:1`,
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
        run_id: "10001",
        run_attempt: 1,
        pr_head_sha: HEAD_SHA_1,
        workflow_sha: WORKFLOW_SHA,
        operation_id: operationId,
        acquired_at: new Date(1_795_000_000_000).toISOString(),
        expires_at: new Date(1_795_003_600_000).toISOString(),
        coordinator_attestation_mac: acq.body.coordinator_attestation_mac,
      });
      provider.comments.set(5001, { ...ownerComment, id: 5001 });

      const payloadSha = "f".repeat(64);
      const intentComment = await buildLedgerComment(crypto, {
        schema: "reviewsensei:v6:intent:v1",
        record_id: `intent:${operationId}:1`,
        operation_id: operationId,
        writer_epoch: 1,
        generation: 1,
        pr_head_sha: HEAD_SHA_1,
        effect_kind: effectKind,
        payload_sha256: payloadSha,
        target_digest: "e".repeat(64),
        target_location: targetLocation,
      });
      provider.comments.set(5101, { ...intentComment, id: 5101 });

      const rel = await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      expect(rel.status).toBe(200);
      expect(rel.body.state).toBe("RECONCILING");

      // Incomplete reconcile transitions the slot to HOLD (v6_lease_hold) with token_cleared=true and no HoldRecord.
      const holdRec = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "ambiguous_hold",
        anchor_comment_id: 5001,
        head_sha: HEAD_SHA_1,
        reconciliation_evidence: {
          old_generation: 1,
          old_owner_comment_id: 5001,
          intent_resolutions: [
            {
              operation_id: operationId,
              intent_comment_id: 5101,
              resolution: "ambiguous_hold",
            },
          ],
        },
      });
      expect(holdRec.status).toBe(200);
      expect(holdRec.body.state).toBe("HOLD");
      const slotAfterHold = await store.getSlot(slotKey42);
      expect(slotAfterHold?.state).toBe("HOLD");
      expect(slotAfterHold?.token_cleared).toBe(true);
      expect(slotAfterHold?.last_reason_code).toBe("v6_lease_hold");
      return { ...harness, payloadSha, ownerCommentId: 5001, intentCommentId: 5101 };
    };

    // 1. Positive flow across all 4 surface categories (plus alias pr_review_publish), moving PR head to HEAD_SHA_2.
    for (const [op, kind, loc, caps] of [
      ["op-stale-rev", "pr_review_publish", `/repos/${PILOT_REPO}/pulls/42/reviews`, ["review_publish"]],
      ["op-stale-ic", "issue_comment", `/repos/${PILOT_REPO}/issues/42/comments`, ["review_publish"]],
      ["op-stale-rc", "inline_reply", `/repos/${PILOT_REPO}/pulls/42/comments/99/replies`, ["review_publish"]],
      ["op-stale-ck", "check_run", `/repos/${PILOT_REPO}/check-runs`, ["check_publish"]],
    ] as const) {
      const { env, engine, provider, store, slotKey42, ownerCommentId, intentCommentId, payloadSha } =
        await setupOrphanedHeldSlot(op, kind, loc, [...caps]);
      provider.prBindings.set(42, {
        head_sha: HEAD_SHA_2,
        base_repo_id: 987654321,
        state: "open",
        head_repo_id: 987654321,
        is_fork_pr: false,
      });
      if (kind === "check_run") {
        // Foreign-app check runs with a matching marker must not block stale-head recovery.
        provider.checkRuns.set(8899, {
          id: 8899,
          appId: 99999,
          head_sha: HEAD_SHA_1,
          external_id: null,
          name: "Foreign Check",
          status: "completed",
          conclusion: "success",
          outputTitle: "Foreign",
          outputSummary: `<!-- reviewsensei:v6:effect op=${op} sha256=${payloadSha} -->`,
          outputText: null,
        });
      }

      const resolved = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: ownerCommentId,
      });
      expect(resolved.status).toBe(200);
      expect(resolved.body.state).toBe("RECONCILING");

      const completed = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        anchor_comment_id: ownerCommentId,
        head_sha: HEAD_SHA_1,
        reconciliation_outcome: "proved_not_submitted",
        reconciliation_evidence: {
          old_generation: 1,
          old_owner_comment_id: ownerCommentId,
          intent_resolutions: [
            {
              operation_id: op,
              intent_comment_id: intentCommentId,
              resolution: "proved_not_submitted",
              stale_head_zero_effect: true,
            },
          ],
        },
      });
      expect(completed.status).toBe(200);
      expect(completed.body.state).toBe("IDLE");
      expect((await store.getSlot(slotKey42))?.state).toBe("IDLE");
      if (kind === "check_run") {
        expect(provider.readOnlyTokenScopes).toContain("checks");
        expect(provider.checkRunTokens).toContain("ghs_internal_checks_readonly_never_disclosed");
      }
      expect(provider.calls.writes).toBe(0);
    }

    // 2. Negative /resolve-hold controls: same head, closed PR, token_cleared=false, non-owner anchor,
    // reconciled_clean without hold_record_comment_id, and non-v6_lease_hold last_reason_code.
    {
      const { env, engine, provider, store, slotKey42, ownerCommentId, intentCommentId } =
        await setupOrphanedHeldSlot("op-neg-rh", "pr_review_publish", `/repos/${PILOT_REPO}/pulls/42/reviews`, [
          "review_publish",
        ]);

      // Same head -> 409 continuity unproved
      const sameHead = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: ownerCommentId,
      });
      expect(sameHead.status).toBe(409);
      expect(sameHead.body.diagnostic).toMatchObject({ code: "v6_lease_slot_continuity_unproved" });

      // Closed PR on HEAD_SHA_2 -> 409 continuity unproved
      provider.prBindings.set(42, {
        head_sha: HEAD_SHA_2,
        base_repo_id: 987654321,
        state: "closed",
        head_repo_id: 987654321,
        is_fork_pr: false,
      });
      const closedPr = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: ownerCommentId,
      });
      expect(closedPr.status).toBe(409);

      // Reopen on HEAD_SHA_2, test non-owner anchor (intentCommentId) -> 409
      provider.prBindings.set(42, {
        head_sha: HEAD_SHA_2,
        base_repo_id: 987654321,
        state: "open",
        head_repo_id: 987654321,
        is_fork_pr: false,
      });
      const nonOwnerAnchor = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: intentCommentId,
      });
      expect(nonOwnerAnchor.status).toBe(409);
      expect(nonOwnerAnchor.body.diagnostic).toMatchObject({ code: "v6_lease_slot_continuity_unproved" });

      // reconciled_clean without hold_record_comment_id -> 400
      const missingHoldId = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        resolution_kind: "reconciled_clean",
        anchor_comment_id: ownerCommentId,
      });
      expect(missingHoldId.status).toBe(400);

      // token_cleared = false -> 409, stays HOLD
      const current = await store.getSlot(slotKey42);
      await store.putSlot({ ...current!, token_cleared: false });
      const uncleared = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: ownerCommentId,
      });
      expect(uncleared.status).toBe(409);

      // non-v6_lease_hold last_reason_code -> 409
      await store.putSlot({ ...current!, token_cleared: true, last_reason_code: "v6_lease_escrow_lost" });
      const wrongReason = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: ownerCommentId,
      });
      expect(wrongReason.status).toBe(409);
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }

    // 3. Negative /complete-reconcile controls for stale_head_zero_effect: same head, landed effect, truncated scan,
    // and specifying both proof_comment_id and stale_head_zero_effect=true.
    for (const mode of [
      "same_head",
      "landed_review",
      "landed_check_run",
      "truncated_reviews",
      "truncated_check_runs",
      "missing_reviews_adapter",
      "explicit_false",
      "both_proof_and_stale",
    ] as const) {
      const isCheck = mode === "landed_check_run" || mode === "truncated_check_runs";
      const op = `op-neg-cr-${mode}`;
      const { env, engine, provider, store, slotKey42, ownerCommentId, intentCommentId, payloadSha } =
        await setupOrphanedHeldSlot(
          op,
          isCheck ? "check_run" : "pr_review_publish",
          isCheck ? `/repos/${PILOT_REPO}/check-runs` : `/repos/${PILOT_REPO}/pulls/42/reviews`,
          [isCheck ? "check_publish" : "review_publish"],
        );
      provider.prBindings.set(42, {
        head_sha: mode === "same_head" ? HEAD_SHA_1 : HEAD_SHA_2,
        base_repo_id: 987654321,
        state: "open",
        head_repo_id: 987654321,
        is_fork_pr: false,
      });
      if (mode !== "same_head") {
        const res = await engine.handleResolveHold(env, {
          oidc_token: "oidc-run-2",
          slot_key: slotKey42,
          generation: 1,
          resolution_kind: "enter_reconcile",
          anchor_comment_id: ownerCommentId,
        });
        expect(res.status).toBe(200);
      } else {
        // Put slot in RECONCILING on same head directly so complete-reconcile tests the stale_head check itself.
        const current = await store.getSlot(slotKey42);
        await store.putSlot({ ...current!, state: "RECONCILING" });
      }

      if (mode === "landed_review") {
        provider.reviews.set(8801, {
          id: 8801,
          login: "reviewsensei[bot]",
          userType: "Bot",
          commit_id: HEAD_SHA_1,
          body: `Landed\n<!-- reviewsensei:v6:effect op=${op} sha256=${payloadSha} -->`,
          state: "COMMENTED",
          performedViaAppId: 12345,
        });
      } else if (mode === "landed_check_run") {
        provider.checkRuns.set(8802, {
          id: 8802,
          appId: 12345,
          head_sha: HEAD_SHA_1,
          external_id: null,
          name: "ReviewSensei",
          status: "completed",
          conclusion: "success",
          outputTitle: "ReviewSensei",
          outputSummary: `<!-- reviewsensei:v6:effect op=${op} sha256=${payloadSha} -->`,
          outputText: null,
        });
      } else if (mode === "truncated_reviews") {
        provider.reviewsCompleteOverride = false;
      } else if (mode === "truncated_check_runs") {
        provider.checkRunsCompleteOverride = false;
      } else if (mode === "missing_reviews_adapter") {
        provider.pullRequestReviews = undefined as never;
      }

      const proofComment =
        mode === "both_proof_and_stale"
          ? await buildLedgerComment(crypto, {
              schema: "reviewsensei:v6:non-submission:v1",
              record_id: `nonsub:${op}:1`,
              slot_key: slotKey42,
              generation: 1,
              operation_id: op,
              payload_sha256: payloadSha,
              pr_head_sha: HEAD_SHA_1,
              proof_kind: "pre_dispatch_terminal_abort",
              diagnostic: "v6_pr_head_mismatch",
            })
          : null;
      if (proofComment) {
        provider.comments.set(5201, { ...proofComment, id: 5201 });
      }

      const rec = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        anchor_comment_id: ownerCommentId,
        head_sha: HEAD_SHA_1,
        reconciliation_outcome: "proved_not_submitted",
        reconciliation_evidence: {
          old_generation: 1,
          old_owner_comment_id: ownerCommentId,
          intent_resolutions: [
            {
              operation_id: op,
              intent_comment_id: intentCommentId,
              resolution: "proved_not_submitted",
              stale_head_zero_effect: mode === "explicit_false" ? false : true,
              ...(proofComment ? { proof_comment_id: 5201 } : {}),
            },
          ],
        },
      });
      expect(rec.status).toBe(409);
      expect(rec.body.diagnostic).toMatchObject({
        code: "v6_lease_reconciliation_evidence_invalid",
      });
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }
  });

  it("allows owner-anchored enter_reconcile for holdless v6_lease_hold / v6_lease_reconciliation_evidence_invalid and rejects invalid cases", async () => {
    const crypto = new V6EscrowCrypto(SIGNING_KEY);
    const setupHoldlessSlot = async (
      operationId: string,
      reason: "v6_lease_hold" | "v6_lease_reconciliation_evidence_invalid",
    ) => {
      const harness = createHarness();
      const { env, clock, engine, provider, store, slotKey42 } = harness;
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish", "check_publish", "thread_resolve"],
        operation_id: operationId,
      });
      expect(acq.status).toBe(200);
      const ownerCommentId = 9801;
      provider.comments.set(
        ownerCommentId,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:owner:v1",
          record_id: `owner:${operationId}:1:1`,
          slot_key: slotKey42,
          generation: 1,
          lease_epoch: 1,
          reservation_id: acq.body.reservation_id,
          operation_id: operationId,
          run_id: "10001",
          run_attempt: 1,
          pr_head_sha: HEAD_SHA_1,
          workflow_sha: WORKFLOW_SHA,
          acquired_at: new Date(clock.now).toISOString(),
          expires_at: new Date(clock.now + 3_600_000).toISOString(),
          coordinator_attestation_mac: acq.body.coordinator_attestation_mac,
        }),
      );
      const rel = await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      expect(rel.status).toBe(200);

      if (reason === "v6_lease_hold") {
        const held = await engine.handleCompleteReconcile(env, {
          oidc_token: "oidc-run-2",
          slot_key: slotKey42,
          generation: 1,
          reconciliation_outcome: "ambiguous_hold",
          reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
          anchor_comment_id: ownerCommentId,
          head_sha: HEAD_SHA_1,
        });
        expect(held.status).toBe(200);
        expect(held.body.state).toBe("HOLD");
      } else {
        const intentId = 9811;
        const missingReceiptId = 9812;
        const opReview = `v6:42:1:${HEAD_SHA_1.slice(0, 12)}:pr_review_publish`;
        provider.comments.set(
          intentId,
          await buildLedgerComment(crypto, {
            schema: "reviewsensei:v6:intent:v1",
            record_id: `intent:${opReview}:1`,
            operation_id: opReview,
            writer_epoch: 1,
            pr_head_sha: HEAD_SHA_1,
            effect_kind: "pr_review_publish",
            payload_sha256: "a".repeat(64),
            target_digest: "b".repeat(64),
            generation: 1,
            target_location: "/repos/acme/widgets/pulls/42/reviews",
          }),
        );
        const held = await engine.handleCompleteReconcile(env, {
          oidc_token: "oidc-run-1",
          slot_key: slotKey42,
          generation: 1,
          reconciliation_outcome: "clean_receipts",
          reconciliation_evidence: {
            old_generation: 1,
            old_owner_comment_id: ownerCommentId,
            intent_resolutions: [
              {
                operation_id: opReview,
                intent_comment_id: intentId,
                resolution: "receipt_present",
                receipt_comment_id: missingReceiptId,
              },
            ],
          },
          anchor_comment_id: ownerCommentId,
          head_sha: HEAD_SHA_1,
        });
        expect(held.status).toBe(409);
        expect(held.body.diagnostic).toMatchObject({
          code: "v6_lease_reconciliation_evidence_invalid",
        });
        provider.comments.set(
          missingReceiptId,
          await buildLedgerComment(crypto, {
            schema: "reviewsensei:v6:receipt:v1",
            record_id: `receipt:${opReview}:1`,
            operation_id: opReview,
            writer_epoch: 1,
            github_effect_id: 7701,
            payload_sha256: "a".repeat(64),
            completed_at: new Date(clock.now).toISOString(),
          }),
        );
      }
      expect((await store.getSlot(slotKey42))?.last_reason_code).toBe(reason);
      return { ...harness, acq, ownerCommentId };
    };

    // 1. Negative: reconciled_clean MUST still reject owner:v1.
    {
      const { env, engine, store, slotKey42, ownerCommentId } = await setupHoldlessSlot(
        "op-holdless-clean-reject",
        "v6_lease_hold",
      );
      const cleanRes = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        hold_record_comment_id: ownerCommentId,
        resolution_kind: "reconciled_clean",
        anchor_comment_id: ownerCommentId,
      });
      expect(cleanRes.status).toBe(409);
      expect(cleanRes.body.diagnostic).toMatchObject({ code: "v6_lease_slot_continuity_unproved" });
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }

    // 2. Negative: disallowed HOLD last_reason_code MUST reject owner:v1.
    for (const disallowedReason of [
      "v6_lease_escrow_lost",
      "v6_lease_revocation_uncertain",
      "v6_lease_clock_untrusted",
    ] as const) {
      const { env, engine, store, slotKey42, ownerCommentId } = await setupHoldlessSlot(
        `op-holdless-reason-${disallowedReason}`,
        "v6_lease_hold",
      );
      const slot = (await store.getSlot(slotKey42))!;
      await store.putSlot({ ...slot, last_reason_code: disallowedReason });
      const wrongReasonRes = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        hold_record_comment_id: ownerCommentId,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: ownerCommentId,
      });
      expect(wrongReasonRes.status).toBe(409);
      expect(wrongReasonRes.body.diagnostic).toMatchObject({
        code: "v6_lease_slot_continuity_unproved",
      });
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }

    // 2b. Negative: v6_lease_slot_continuity_unproved cold-start state-loss hold
    //     (reservation_id === null && slot.owner_comment_id === holdCommentId) and
    //     mismatched reservation_id MUST reject owner:v1.
    {
      const { env, engine, store, slotKey42, ownerCommentId } = await setupHoldlessSlot(
        "op-holdless-continuity-cold-loss",
        "v6_lease_hold",
      );
      const slot = (await store.getSlot(slotKey42))!;
      await store.putSlot({
        ...slot,
        reservation_id: null,
        owner_comment_id: ownerCommentId,
        last_reason_code: "v6_lease_slot_continuity_unproved",
      });
      const coldLossRes = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        hold_record_comment_id: ownerCommentId,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: ownerCommentId,
      });
      expect(coldLossRes.status).toBe(409);
      expect(coldLossRes.body.diagnostic).toMatchObject({
        code: "v6_lease_slot_continuity_unproved",
      });
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");

      await store.putSlot({
        ...slot,
        reservation_id: "res-mismatch",
        owner_comment_id: null,
        last_reason_code: "v6_lease_slot_continuity_unproved",
      });
      const mismatchRes = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        hold_record_comment_id: ownerCommentId,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: ownerCommentId,
      });
      expect(mismatchRes.status).toBe(409);
      expect(mismatchRes.body.diagnostic).toMatchObject({
        code: "v6_lease_slot_continuity_unproved",
      });
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }

    // 3. Negative: tampered MAC, mismatched run_id / run_attempt / workflow_sha / head_sha,
    //    null owner_run_id, and anchor_comment_id !== hold_record_comment_id MUST reject.
    {
      const { env, clock, engine, provider, store, slotKey42, acq, ownerCommentId } =
        await setupHoldlessSlot("op-holdless-tamper-reject", "v6_lease_hold");
      const slot = (await store.getSlot(slotKey42))!;

      // anchor_comment_id !== hold_record_comment_id
      const otherOwnerId = 9802;
      provider.comments.set(
        otherOwnerId,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:owner:v1",
          record_id: "owner:op-holdless-tamper-reject:1:1-dup",
          slot_key: slotKey42,
          generation: 1,
          lease_epoch: 1,
          reservation_id: acq.body.reservation_id,
          operation_id: "op-holdless-tamper-reject",
          run_id: "10001",
          run_attempt: 1,
          pr_head_sha: HEAD_SHA_1,
          workflow_sha: WORKFLOW_SHA,
          acquired_at: new Date(clock.now).toISOString(),
          expires_at: new Date(clock.now + 3_600_000).toISOString(),
          coordinator_attestation_mac: acq.body.coordinator_attestation_mac,
        }),
      );
      const anchorMismatchRes = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        hold_record_comment_id: otherOwnerId,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: ownerCommentId,
      });
      expect(anchorMismatchRes.status).toBe(409);
      expect(anchorMismatchRes.body.diagnostic).toMatchObject({
        code: "v6_lease_slot_continuity_unproved",
      });

      // owner_run_id === null on slot with valid MAC'd owner record
      await store.putSlot({ ...slot, owner_run_id: null });
      const nullRunRes = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        hold_record_comment_id: ownerCommentId,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: ownerCommentId,
      });
      expect(nullRunRes.status).toBe(409);
      expect(nullRunRes.body.diagnostic).toMatchObject({
        code: "v6_lease_slot_continuity_unproved",
      });

      // Mismatched run_id, run_attempt, workflow_sha, pr_head_sha
      for (const patch of [
        { owner_run_id: "99999" },
        { owner_run_attempt: 2 },
        { owner_workflow_sha: "f".repeat(40) },
        { owner_head_sha: HEAD_SHA_2 },
      ]) {
        await store.putSlot({ ...slot, ...patch });
        const fieldMismatch = await engine.handleResolveHold(env, {
          oidc_token: "oidc-run-2",
          slot_key: slotKey42,
          generation: 1,
          hold_record_comment_id: ownerCommentId,
          resolution_kind: "enter_reconcile",
          anchor_comment_id: ownerCommentId,
        });
        expect(fieldMismatch.status).toBe(409);
        expect(fieldMismatch.body.diagnostic).toMatchObject({
          code: "v6_lease_slot_continuity_unproved",
        });
      }
      await store.putSlot(slot);

      // Tampered MAC
      const tamperedId = 9803;
      provider.comments.set(
        tamperedId,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:owner:v1",
          record_id: "owner:op-holdless-tamper-reject:1:1-badmac",
          slot_key: slotKey42,
          generation: 1,
          lease_epoch: 1,
          reservation_id: acq.body.reservation_id,
          operation_id: "op-holdless-tamper-reject",
          run_id: "10001",
          run_attempt: 1,
          pr_head_sha: HEAD_SHA_1,
          workflow_sha: WORKFLOW_SHA,
          acquired_at: new Date(clock.now).toISOString(),
          expires_at: new Date(clock.now + 3_600_000).toISOString(),
          coordinator_attestation_mac: "0".repeat(64),
        }),
      );
      const badMacRes = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        hold_record_comment_id: tamperedId,
        resolution_kind: "enter_reconcile",
      });
      expect(badMacRes.status).toBe(409);
      expect(badMacRes.body.diagnostic).toMatchObject({
        code: "v6_lease_slot_continuity_unproved",
      });
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }

    // 4. Positive: attested owner:v1 with v6_lease_hold transitions HOLD -> RECONCILING -> IDLE.
    {
      const { env, engine, store, slotKey42, ownerCommentId } = await setupHoldlessSlot(
        "op-holdless-valid",
        "v6_lease_hold",
      );
      const enterRec = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        hold_record_comment_id: ownerCommentId,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: ownerCommentId,
      });
      expect(enterRec.status).toBe(200);
      expect(enterRec.body.state).toBe("RECONCILING");
      expect((await store.getSlot(slotKey42))?.state).toBe("RECONCILING");

      const recDone = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: { old_generation: 1, intent_resolutions: [] },
        anchor_comment_id: ownerCommentId,
        head_sha: HEAD_SHA_1,
      });
      expect(recDone.status).toBe(200);
      expect(recDone.body.state).toBe("IDLE");
    }

    // 5. Positive: attested owner:v1 recovers holdless v6_lease_reconciliation_evidence_invalid
    //    even when slot.owner_comment_id is null or points to a stale predecessor owner.
    for (const staleOwnerCommentId of [null, 9000] as const) {
      const { env, engine, store, slotKey42, ownerCommentId } = await setupHoldlessSlot(
        `op-holdless-ev-${staleOwnerCommentId ?? "null"}`,
        "v6_lease_reconciliation_evidence_invalid",
      );
      const slot = (await store.getSlot(slotKey42))!;
      await store.putSlot({ ...slot, owner_comment_id: staleOwnerCommentId });

      const enterRec = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        hold_record_comment_id: ownerCommentId,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: ownerCommentId,
      });
      expect(enterRec.status).toBe(200);
      expect(enterRec.body.state).toBe("RECONCILING");

      const opReview = `v6:42:1:${HEAD_SHA_1.slice(0, 12)}:pr_review_publish`;
      const recDone = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 1,
          old_owner_comment_id: ownerCommentId,
          intent_resolutions: [
            {
              operation_id: opReview,
              intent_comment_id: 9811,
              resolution: "receipt_present",
              receipt_comment_id: 9812,
            },
          ],
        },
        anchor_comment_id: ownerCommentId,
        head_sha: HEAD_SHA_1,
      });
      expect(recDone.status).toBe(200);
      expect(recDone.body.state).toBe("IDLE");
    }

    // Generation 2 slot held with v6_lease_slot_continuity_unproved:
    // Case 6a: active-crash shape (token_cleared === false, encrypted_escrow intact, non-null
    // matching reservation_id, and slot.owner_comment_id still pointing to Gen 1 owner1Id)
    // recovers via attested Gen 2 owner:v1, revoking Gen 2 token -> RECONCILING -> IDLE.
    {
      const harness = createHarness();
      const { env, clock, engine, provider, store, slotKey42 } = harness;
      provider.prBindings.set(42, {
        head_sha: HEAD_SHA_1,
        base_repo_id: 987654321,
        state: "open",
        head_repo_id: 987654321,
        is_fork_pr: false,
      });
      const op1 = "op-cont-recover-1";
      const acq1 = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
        operation_id: op1,
      });
      expect(acq1.status).toBe(200);
      const owner1Id = 9821;
      provider.comments.set(
        owner1Id,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:owner:v1",
          record_id: `owner:${op1}:1:1`,
          slot_key: slotKey42,
          generation: 1,
          lease_epoch: 1,
          reservation_id: acq1.body.reservation_id,
          operation_id: op1,
          run_id: "10001",
          run_attempt: 1,
          pr_head_sha: HEAD_SHA_1,
          workflow_sha: WORKFLOW_SHA,
          acquired_at: new Date(clock.now).toISOString(),
          expires_at: new Date(clock.now + 3_600_000).toISOString(),
          coordinator_attestation_mac: acq1.body.coordinator_attestation_mac,
        }),
      );
      expect(
        (
          await engine.handleRelease(env, {
            oidc_token: "oidc-run-1",
            slot_key: slotKey42,
            generation: 1,
            lease_epoch: 1,
            reservation_id: acq1.body.reservation_id,
          })
        ).status,
      ).toBe(200);
      expect(
        (
          await engine.handleCompleteReconcile(env, {
            oidc_token: "oidc-run-1",
            slot_key: slotKey42,
            generation: 1,
            reconciliation_outcome: "clean_receipts",
            reconciliation_evidence: {
              old_generation: 1,
              old_owner_comment_id: owner1Id,
              intent_resolutions: [],
            },
            anchor_comment_id: owner1Id,
            head_sha: HEAD_SHA_1,
          })
        ).status,
      ).toBe(200);

      const op2 = "op-cont-recover-2";
      const acq2 = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
        operation_id: op2,
        predecessor_anchor_comment_id: owner1Id,
      });
      expect(acq2.status).toBe(200);
      const owner2Id = 9822;
      provider.comments.set(
        owner2Id,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:owner:v1",
          record_id: `owner:${op2}:2:2`,
          slot_key: slotKey42,
          generation: 2,
          lease_epoch: 2,
          reservation_id: acq2.body.reservation_id,
          operation_id: op2,
          run_id: "10001",
          run_attempt: 1,
          pr_head_sha: HEAD_SHA_1,
          workflow_sha: WORKFLOW_SHA,
          acquired_at: new Date(clock.now).toISOString(),
          expires_at: new Date(clock.now + 3_600_000).toISOString(),
          coordinator_attestation_mac: acq2.body.coordinator_attestation_mac,
        }),
      );
      const slotGen2 = (await store.getSlot(slotKey42))!;
      expect(slotGen2.reservation_id).toBe(acq2.body.reservation_id);
      expect(slotGen2.owner_comment_id).toBe(owner1Id);
      expect(slotGen2.token_cleared).toBe(false);
      expect(slotGen2.encrypted_escrow).not.toBeNull();
      await store.putSlot({
        ...slotGen2,
        state: "HOLD",
        last_reason_code: "v6_lease_slot_continuity_unproved",
      });

      const enterRec = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 2,
        hold_record_comment_id: owner2Id,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: owner2Id,
      });
      expect(enterRec.status).toBe(200);
      expect(enterRec.body).toMatchObject({
        state: "RECONCILING",
        generation: 2,
        lease_epoch: 2,
      });
      const recSlot = (await store.getSlot(slotKey42))!;
      expect(recSlot.token_cleared).toBe(true);
      expect(recSlot.encrypted_escrow).toBeNull();
      expect(recSlot.owner_comment_id).toBe(owner2Id);
      expect(provider.calls.revocations).toHaveLength(2);

      const recDone = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 2,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 2,
          old_owner_comment_id: owner2Id,
          intent_resolutions: [],
        },
        anchor_comment_id: owner2Id,
        head_sha: HEAD_SHA_1,
      });
      expect(recDone.status).toBe(200);
      expect(recDone.body.state).toBe("IDLE");

      // Case 6b: post-revocation RECONCILING continuity-hold shape (reservation_id === null,
      // token_cleared === true, encrypted_escrow === null, and owner_comment_id !== holdCommentId)
      // also recovers cleanly via attested owner:v1.
      const op3 = "op-cont-recover-3";
      const acq3 = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
        operation_id: op3,
        predecessor_anchor_comment_id: owner2Id,
      });
      expect(acq3.status).toBe(200);
      const owner3Id = 9823;
      provider.comments.set(
        owner3Id,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:owner:v1",
          record_id: `owner:${op3}:3:3`,
          slot_key: slotKey42,
          generation: 3,
          lease_epoch: 3,
          reservation_id: acq3.body.reservation_id,
          operation_id: op3,
          run_id: "10001",
          run_attempt: 1,
          pr_head_sha: HEAD_SHA_1,
          workflow_sha: WORKFLOW_SHA,
          acquired_at: new Date(clock.now).toISOString(),
          expires_at: new Date(clock.now + 3_600_000).toISOString(),
          coordinator_attestation_mac: acq3.body.coordinator_attestation_mac,
        }),
      );
      expect(
        (
          await engine.handleRelease(env, {
            oidc_token: "oidc-run-1",
            slot_key: slotKey42,
            generation: 3,
            lease_epoch: 3,
            reservation_id: acq3.body.reservation_id,
          })
        ).status,
      ).toBe(200);
      const slotGen3Rel = (await store.getSlot(slotKey42))!;
      expect(slotGen3Rel.reservation_id).toBeNull();
      expect(slotGen3Rel.token_cleared).toBe(true);
      expect(slotGen3Rel.owner_comment_id).toBe(owner2Id);
      await store.putSlot({
        ...slotGen3Rel,
        state: "HOLD",
        token_cleared: false,
        encrypted_escrow: null,
        token_expires_at_ms: null,
        last_reason_code: "v6_lease_slot_continuity_unproved",
      });
      const unrevokedNoEscrowRes = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 3,
        hold_record_comment_id: owner3Id,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: owner3Id,
      });
      expect(unrevokedNoEscrowRes.status).toBe(409);
      expect(unrevokedNoEscrowRes.body.diagnostic).toMatchObject({
        code: "v6_lease_revocation_uncertain",
      });
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");

      await store.putSlot({
        ...slotGen3Rel,
        state: "HOLD",
        last_reason_code: "v6_lease_slot_continuity_unproved",
      });
      const revCountBefore6b = provider.calls.revocations.length;
      const enterRec3 = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 3,
        hold_record_comment_id: owner3Id,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: owner3Id,
      });
      expect(enterRec3.status).toBe(200);
      expect(enterRec3.body.state).toBe("RECONCILING");
      expect(provider.calls.revocations).toHaveLength(revCountBefore6b);
      const recDone3 = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 3,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 3,
          old_owner_comment_id: owner3Id,
          intent_resolutions: [],
        },
        anchor_comment_id: owner3Id,
        head_sha: HEAD_SHA_1,
      });
      expect(recDone3.status).toBe(200);
      expect(recDone3.body.state).toBe("IDLE");
    }
  });

  it("retries transient null/lookup failures in verifyReconciliationEvidence and fails closed on permanent/forbidden reads", async () => {
    const crypto = new V6EscrowCrypto(SIGNING_KEY);
    const setupReconciling = async (operationId: string) => {
      const harness = createHarness();
      const { env, clock, engine, provider, slotKey42 } = harness;
      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish", "check_publish", "thread_resolve"],
        operation_id: operationId,
      });
      expect(acq.status).toBe(200);
      const ownerId = 9901;
      const intentId = 9902;
      const receiptId = 9903;
      const opReview = `v6:42:1:${HEAD_SHA_1.slice(0, 12)}:pr_review_publish`;
      provider.comments.set(
        ownerId,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:owner:v1",
          record_id: `owner:${operationId}:1:1`,
          slot_key: slotKey42,
          generation: 1,
          lease_epoch: 1,
          reservation_id: acq.body.reservation_id,
          operation_id: operationId,
          run_id: "10001",
          run_attempt: 1,
          pr_head_sha: HEAD_SHA_1,
          workflow_sha: WORKFLOW_SHA,
          acquired_at: new Date(clock.now).toISOString(),
          expires_at: new Date(clock.now + 3_600_000).toISOString(),
          coordinator_attestation_mac: acq.body.coordinator_attestation_mac,
        }),
      );
      provider.comments.set(
        intentId,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:intent:v1",
          record_id: `intent:${opReview}:1`,
          operation_id: opReview,
          writer_epoch: 1,
          pr_head_sha: HEAD_SHA_1,
          effect_kind: "pr_review_publish",
          payload_sha256: "a".repeat(64),
          target_digest: "b".repeat(64),
          generation: 1,
          target_location: "/repos/acme/widgets/pulls/42/reviews",
        }),
      );
      provider.comments.set(
        receiptId,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:receipt:v1",
          record_id: `receipt:${opReview}:1`,
          operation_id: opReview,
          writer_epoch: 1,
          github_effect_id: 8801,
          payload_sha256: "a".repeat(64),
          completed_at: new Date(clock.now).toISOString(),
        }),
      );
      const rel = await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      expect(rel.status).toBe(200);
      return { ...harness, ownerId, intentId, receiptId, opReview };
    };

    // 1. Two transient failures (null, then github_issue_comment_lookup_failed) on receipt read recover on 3rd attempt.
    {
      const { env, engine, provider, store, slotKey42, ownerId, intentId, receiptId, opReview } =
        await setupReconciling("op-retry-transient-ok");
      const baseIssueComment = provider.issueComment.bind(provider);
      let receiptAttempts = 0;
      provider.issueComment = async (repo, pr, cid) => {
        if (cid === receiptId) {
          receiptAttempts += 1;
          if (receiptAttempts === 1) return null;
          if (receiptAttempts === 2) throw new Error("github_issue_comment_lookup_failed");
        }
        return baseIssueComment(repo, pr, cid);
      };
      const res = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 1,
          old_owner_comment_id: ownerId,
          intent_resolutions: [
            {
              operation_id: opReview,
              intent_comment_id: intentId,
              resolution: "receipt_present",
              receipt_comment_id: receiptId,
            },
          ],
        },
        anchor_comment_id: ownerId,
        head_sha: HEAD_SHA_1,
      });
      expect(res.status).toBe(200);
      expect(res.body.state).toBe("IDLE");
      expect(receiptAttempts).toBe(3);
      expect((await store.getSlot(slotKey42))?.owner_comment_id).toBe(ownerId);
    }

    // 2. Persistent null on receipt still fails closed to HOLD after 3 attempts and preserves verifiedAnchor.
    {
      const { env, engine, provider, store, slotKey42, ownerId, intentId, opReview } =
        await setupReconciling("op-retry-persistent-404");
      const missingId = 9999;
      let missingReads = 0;
      const baseIssueComment = provider.issueComment.bind(provider);
      provider.issueComment = async (repo, pr, cid) => {
        if (cid === missingId) missingReads += 1;
        return baseIssueComment(repo, pr, cid);
      };
      const res = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 1,
          old_owner_comment_id: ownerId,
          intent_resolutions: [
            {
              operation_id: opReview,
              intent_comment_id: intentId,
              resolution: "receipt_present",
              receipt_comment_id: missingId,
            },
          ],
        },
        anchor_comment_id: ownerId,
        head_sha: HEAD_SHA_1,
      });
      expect(res.status).toBe(409);
      expect(res.body.diagnostic).toMatchObject({
        code: "v6_lease_reconciliation_evidence_invalid",
      });
      expect(missingReads).toBe(3);
      const heldSlot = await store.getSlot(slotKey42);
      expect(heldSlot?.state).toBe("HOLD");
      expect(heldSlot?.owner_comment_id).toBeNull();
    }

    // 3. Non-retryable github_issue_comment_forbidden fails in 1 attempt without retrying.
    {
      const { env, engine, provider, store, slotKey42, ownerId, intentId, receiptId, opReview } =
        await setupReconciling("op-retry-forbidden-no-retry");
      let forbiddenAttempts = 0;
      const baseIssueComment = provider.issueComment.bind(provider);
      provider.issueComment = async (repo, pr, cid) => {
        if (cid === receiptId) {
          forbiddenAttempts += 1;
          throw new Error("github_issue_comment_forbidden");
        }
        return baseIssueComment(repo, pr, cid);
      };
      const res = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 1,
          old_owner_comment_id: ownerId,
          intent_resolutions: [
            {
              operation_id: opReview,
              intent_comment_id: intentId,
              resolution: "receipt_present",
              receipt_comment_id: receiptId,
            },
          ],
        },
        anchor_comment_id: ownerId,
        head_sha: HEAD_SHA_1,
      });
      expect(res.status).toBe(409);
      expect(res.body.diagnostic).toMatchObject({
        code: "v6_lease_reconciliation_evidence_invalid",
      });
      expect(forbiddenAttempts).toBe(1);
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }

    // 4. Transient failures (null then broker_upstream_timeout) on ownerId (verifyReconciliationEvidence & anchor) and intentId recover on 3rd attempt.
    for (const targetKind of ["owner", "intent", "anchor"] as const) {
      const { env, engine, provider, store, slotKey42, ownerId, intentId, receiptId, opReview } =
        await setupReconciling(`op-retry-transient-${targetKind}`);
      const targetCid = targetKind === "intent" ? intentId : ownerId;
      const baseIssueComment = provider.issueComment.bind(provider);
      let attempts = 0;
      provider.issueComment = async (repo, pr, cid) => {
        if (cid === targetCid) {
          attempts += 1;
          if (attempts === 1) return null;
          if (attempts === 2) throw new Error("broker_upstream_timeout");
        }
        return baseIssueComment(repo, pr, cid);
      };
      const res = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey42,
        generation: 1,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 1,
          old_owner_comment_id: targetKind === "anchor" ? null : ownerId,
          intent_resolutions: [
            {
              operation_id: opReview,
              intent_comment_id: intentId,
              resolution: "receipt_present",
              receipt_comment_id: receiptId,
            },
          ],
        },
        ...(targetKind === "anchor" ? { anchor_comment_id: ownerId } : {}),
        head_sha: HEAD_SHA_1,
      });
      expect(res.status).toBe(200);
      expect(res.body.state).toBe("IDLE");
      expect(attempts).toBe(3);
      expect((await store.getSlot(slotKey42))?.owner_comment_id).toBe(ownerId);
    }
  });

  it("reconciles a cleared ownerless continuity HOLD through its inherited owner", async () => {
    const { env, clock, engine, provider, store, slotKey42 } = createHarness();
    const crypto = new V6EscrowCrypto(SIGNING_KEY);
    const first = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
      operation_id: "op-continuity-prior",
    });
    expect(first.status).toBe(200);
    const priorOwnerId = 9941;
    provider.comments.set(priorOwnerId, await buildLedgerComment(crypto, {
      schema: "reviewsensei:v6:owner:v1",
      record_id: "owner:op-continuity-prior:1:1",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      reservation_id: first.body.reservation_id,
      operation_id: "op-continuity-prior",
      run_id: "10001",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_1,
      workflow_sha: WORKFLOW_SHA,
      acquired_at: new Date(clock.now).toISOString(),
      expires_at: new Date(clock.now + 3_600_000).toISOString(),
      coordinator_attestation_mac: first.body.coordinator_attestation_mac,
    }));
    expect((await engine.handleRelease(env, {
      oidc_token: "oidc-run-1", slot_key: slotKey42,
      generation: 1, lease_epoch: 1, reservation_id: first.body.reservation_id,
    })).status).toBe(200);
    expect((await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1", slot_key: slotKey42, generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 1, old_owner_comment_id: priorOwnerId, intent_resolutions: [],
      },
      anchor_comment_id: priorOwnerId, head_sha: HEAD_SHA_1,
    })).status).toBe(200);

    provider.prBindings.set(42, { ...provider.prBindings.get(42)!, head_sha: HEAD_SHA_2 });
    const second = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1", pull_request: 42, head_sha: HEAD_SHA_2,
      capabilities: ["review_publish"], operation_id: "op-continuity-ownerless",
      predecessor_anchor_comment_id: priorOwnerId,
    });
    expect(second.status).toBe(200);
    const held = {
      ...(await store.getSlot(slotKey42))!,
      state: "HOLD" as const,
      reservation_id: null,
      token_cleared: true,
      encrypted_escrow: null,
      token_expires_at_ms: null,
      last_reason_code: "v6_lease_slot_continuity_unproved" as const,
    };
    expect(held.owner_comment_id).toBe(priorOwnerId);
    expect(held.owner_record_sha256).not.toBeNull();
    // The inherited owner reviewed generation 1 at HEAD_SHA_1. Generation 2
    // acquired HEAD_SHA_2 but wrote no owner; the live PR has moved again.
    expect(held.owner_head_sha).toBe(HEAD_SHA_2);
    provider.prBindings.set(42, { ...provider.prBindings.get(42)!, head_sha: HEAD_SHA_3 });
    const resolve = (anchorCommentId = priorOwnerId) => engine.handleResolveHold(env, {
      oidc_token: "oidc-run-2", slot_key: slotKey42, generation: 2,
      resolution_kind: "enter_reconcile", anchor_comment_id: anchorCommentId,
    });

    const ownerlessHoldReasons = [
      "v6_lease_slot_continuity_unproved",
      "v6_lease_hold",
    ] as const;
    for (const lastReason of ownerlessHoldReasons) {
      for (const invalid of [
        { ...held, last_reason_code: lastReason, token_cleared: false },
        { ...held, last_reason_code: lastReason, reservation_id: second.body.reservation_id },
        { ...held, last_reason_code: lastReason, encrypted_escrow: "unverified-escrow" },
        { ...held, last_reason_code: lastReason, owner_comment_id: priorOwnerId + 10 },
        { ...held, last_reason_code: lastReason, owner_record_sha256: "a".repeat(64) },
        { ...held, last_reason_code: lastReason, lease_epoch: 1 },
        { ...held, last_reason_code: lastReason, owner_head_sha: null },
      ]) {
        await store.putSlot(invalid);
        const refused = await resolve();
        expect(refused.status).toBe(409);
        expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
      }
    }

    await store.putSlot({ ...held, last_reason_code: "v6_lease_reconciliation_evidence_invalid" });
    expect((await resolve()).status).toBe(409);

    const priorOwnerComment = provider.comments.get(priorOwnerId)!;
    provider.comments.set(priorOwnerId, await buildLedgerComment(crypto, {
      schema: "reviewsensei:v6:hold:v1",
      record_id: "hold:instead-of-prior-owner",
      slot_key: slotKey42,
      generation: 1,
      lease_epoch: 1,
      operation_id: "op-continuity-prior",
      pr_head_sha: HEAD_SHA_1,
      reason_code: "v6_lease_slot_continuity_unproved",
      missing_evidence: ["owner_marker"],
      held_at: new Date(clock.now).toISOString(),
      resolved_by_record_id: null,
    }));
    await store.putSlot(held);
    expect((await resolve()).status).toBe(409);
    expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    provider.comments.set(priorOwnerId, priorOwnerComment);

    const currentOwnerId = 9942;
    provider.comments.set(currentOwnerId, await buildLedgerComment(crypto, {
      schema: "reviewsensei:v6:owner:v1",
      record_id: "owner:op-continuity-ownerless:2:2",
      slot_key: slotKey42,
      generation: 2,
      lease_epoch: 2,
      reservation_id: second.body.reservation_id,
      operation_id: "op-continuity-ownerless",
      run_id: "10001",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_2,
      workflow_sha: WORKFLOW_SHA,
      acquired_at: new Date(clock.now).toISOString(),
      expires_at: new Date(clock.now + 3_600_000).toISOString(),
      coordinator_attestation_mac: second.body.coordinator_attestation_mac,
    }));
    const otherSlotKey = buildCanonicalSlotKey({
      host: "github.com", appId: 12345, installationId: 67890,
      baseRepoId: 987654321, pullRequest: 43,
    });
    const otherSlotOwnerId = 9943;
    provider.comments.set(otherSlotOwnerId, await buildLedgerComment(crypto, {
      schema: "reviewsensei:v6:owner:v1",
      record_id: "owner:op-continuity-prior:1:other-slot",
      slot_key: otherSlotKey,
      generation: 1,
      lease_epoch: 1,
      reservation_id: first.body.reservation_id,
      operation_id: "op-continuity-prior",
      run_id: "10001",
      run_attempt: 1,
      pr_head_sha: HEAD_SHA_1,
      workflow_sha: WORKFLOW_SHA,
      acquired_at: new Date(clock.now).toISOString(),
      expires_at: new Date(clock.now + 3_600_000).toISOString(),
      coordinator_attestation_mac: await crypto.signOwnerAttestation({
        version: 1,
        slot_key: otherSlotKey,
        generation: 1,
        lease_epoch: 1,
        reservation_id: first.body.reservation_id,
        operation_id: "op-continuity-prior",
        run_id: "10001",
        run_attempt: 1,
        pr_head_sha: HEAD_SHA_1,
        workflow_sha: WORKFLOW_SHA,
      }),
    }));
    for (const invalidOwnerId of [currentOwnerId, otherSlotOwnerId]) {
      await store.putSlot({ ...held, owner_comment_id: invalidOwnerId });
      expect((await resolve(invalidOwnerId)).status).toBe(409);
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }

    await store.putSlot(held);
    const livePr = provider.prBindings.get(42)!;
    provider.prBindings.set(42, { ...livePr, base_repo_id: 123 });
    expect((await resolve()).status).toBe(409);
    provider.prBindings.set(42, livePr);
    provider.prBindings.set(42, { ...livePr, head_sha: HEAD_SHA_2 });
    expect((await resolve()).status).toBe(409);
    provider.prBindings.set(42, livePr);

    for (const lastReason of ownerlessHoldReasons) {
      await store.putSlot({ ...held, last_reason_code: lastReason });
      provider.prBindings.set(42, { ...livePr, head_sha: HEAD_SHA_2 });
      expect((await resolve()).status).toBe(409);
      provider.prBindings.set(42, livePr);
      const entered = await resolve();
      expect(entered.status).toBe(200);
      expect(entered.body.state).toBe("RECONCILING");
      const reconciling = (await store.getSlot(slotKey42))!;
      expect(reconciling.owner_comment_id).toBe(priorOwnerId);
      expect(reconciling.acquired_at_ms).toBe(held.acquired_at_ms);
      const completed = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-2", slot_key: slotKey42, generation: 2,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 2, old_owner_comment_id: null, intent_resolutions: [],
        },
        head_sha: HEAD_SHA_2,
      });
      expect(completed.status).toBe(200);
      expect(completed.body.state).toBe("IDLE");
    }
  });

  it("recovers ownerless v6_lease_reconciliation_evidence_invalid HOLD via intent-anchored enter_reconcile and rejects invalid cases", async () => {
    const crypto = new V6EscrowCrypto(SIGNING_KEY);
    const setupOwnerlessHold = async (
      opId: string,
      options?: { includePriorOwner?: boolean; lastReason?: V6DiagnosticCode },
    ) => {
      const harness = createHarness();
      const { env, clock, engine, provider, store, slotKey42 } = harness;
      let priorOwnerId: number | null = null;
      if (options?.includePriorOwner) {
        priorOwnerId = 9901;
        provider.comments.set(
          priorOwnerId,
          await buildLedgerComment(crypto, {
            schema: "reviewsensei:v6:owner:v1",
            record_id: `owner:${opId}:prior`,
            slot_key: slotKey42,
            generation: 1,
            lease_epoch: 1,
            reservation_id: "res-prior",
            operation_id: `${opId}:prior`,
            run_id: "9999",
            run_attempt: 1,
            pr_head_sha: HEAD_SHA_1,
            workflow_sha: WORKFLOW_SHA,
            acquired_at: new Date(clock.now - 10_000).toISOString(),
            expires_at: new Date(clock.now + 3_590_000).toISOString(),
            coordinator_attestation_mac: await crypto.signOwnerAttestation({
              version: 1,
              slot_key: slotKey42,
              generation: 1,
              lease_epoch: 1,
              reservation_id: "res-prior",
              operation_id: `${opId}:prior`,
              run_id: "9999",
              run_attempt: 1,
              pr_head_sha: HEAD_SHA_1,
              workflow_sha: WORKFLOW_SHA,
            }),
          }),
        );
      }

      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["check_publish"],
        operation_id: opId,
      });
      expect(acq.status).toBe(200);
      await store.putSlot({
        ...(await store.getSlot(slotKey42))!,
        generation: 2,
        lease_epoch: 2,
        owner_comment_id: priorOwnerId,
      });

      const payloadSha = "e".repeat(64);
      const intentId = 9911;
      provider.comments.set(
        intentId,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:intent:v1",
          record_id: `intent:${opId}:2`,
          operation_id: opId,
          generation: 2,
          writer_epoch: 2,
          pr_head_sha: HEAD_SHA_1,
          effect_kind: "check_run",
          payload_sha256: payloadSha,
          target_digest: payloadSha,
          target_location: `/repos/${PILOT_REPO}/check-runs`,
        }),
      );
      const receiptId = 9912;
      provider.comments.set(
        receiptId,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:receipt:v1",
          record_id: `receipt:${opId}:2`,
          operation_id: opId,
          writer_epoch: 2,
          github_effect_id: 7771,
          payload_sha256: payloadSha,
          completed_at: new Date(clock.now).toISOString(),
        }),
      );

      await store.putSlot({
        ...(await store.getSlot(slotKey42))!,
        state: "HOLD",
        generation: 2,
        lease_epoch: 2,
        reservation_id: null,
        owner_comment_id: priorOwnerId,
        token_cleared: true,
        encrypted_escrow: null,
        last_reason_code: options?.lastReason ?? "v6_lease_reconciliation_evidence_invalid",
      });

      return { ...harness, priorOwnerId, intentId, receiptId };
    };

    // Positive: both owner_comment_id === null and inherited prior-generation owner recover HOLD -> RECONCILING -> IDLE.
    for (const includePriorOwner of [false, true]) {
      const opId = `op-ownerless-pos-${includePriorOwner ? "prior" : "null"}`;
      const { env, engine, store, slotKey42, priorOwnerId, intentId, receiptId } =
        await setupOwnerlessHold(opId, { includePriorOwner });

      const resolved = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 2,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: intentId,
      });
      expect(resolved.status).toBe(200);
      expect(resolved.body.state).toBe("RECONCILING");
      // Inherited prior-gen owner_comment_id must not be overwritten with an intent comment ID.
      expect((await store.getSlot(slotKey42))?.owner_comment_id).toBe(priorOwnerId);

      const completed = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 2,
        reconciliation_outcome: "clean_receipts",
        reconciliation_evidence: {
          old_generation: 2,
          intent_resolutions: [
            {
              operation_id: opId,
              intent_comment_id: intentId,
              resolution: "receipt_present",
              receipt_comment_id: receiptId,
            },
          ],
        },
        head_sha: HEAD_SHA_1,
      });
      expect(completed.status).toBe(200);
      expect(completed.body.state).toBe("IDLE");
    }

    // Negative: reject non-ownerless-reason holds, uncleared tokens, non-intent anchors, and mismatched epochs.
    {
      const { env, engine, store, provider, slotKey42, intentId, receiptId } =
        await setupOwnerlessHold("op-ownerless-neg");
      const baseSlot = (await store.getSlot(slotKey42))!;

      const receiptAnchor = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 2,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: receiptId,
      });
      expect(receiptAnchor.status).toBe(409);

      await store.putSlot({ ...baseSlot, token_cleared: false });
      const uncleared = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 2,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: intentId,
      });
      expect(uncleared.status).toBe(409);

      await store.putSlot({ ...baseSlot, token_cleared: true, last_reason_code: "v6_lease_hold" });
      const wrongReason = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 2,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: intentId,
      });
      expect(wrongReason.status).toBe(409);

      await store.putSlot({ ...baseSlot, lease_epoch: 3 });
      const wrongEpoch = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 2,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: intentId,
      });
      expect(wrongEpoch.status).toBe(409);

      // Same-generation owner_comment_id must not use intent-only fallback.
      const sameGenOwnerId = 9955;
      provider.comments.set(
        sameGenOwnerId,
        await buildLedgerComment(crypto, {
          schema: "reviewsensei:v6:owner:v1",
          record_id: "owner:op-ownerless-neg:2",
          slot_key: slotKey42,
          generation: 2,
          lease_epoch: 2,
          reservation_id: "res-2",
          operation_id: "op-ownerless-neg",
          run_id: "10001",
          run_attempt: 1,
          pr_head_sha: HEAD_SHA_1,
          workflow_sha: WORKFLOW_SHA,
          acquired_at: new Date(1_764_200_000_000).toISOString(),
          expires_at: new Date(1_764_203_600_000).toISOString(),
          coordinator_attestation_mac: await crypto.signOwnerAttestation({
            version: 1,
            slot_key: slotKey42,
            generation: 2,
            lease_epoch: 2,
            reservation_id: "res-2",
            operation_id: "op-ownerless-neg",
            run_id: "10001",
            run_attempt: 1,
            pr_head_sha: HEAD_SHA_1,
            workflow_sha: WORKFLOW_SHA,
          }),
        }),
      );
      await store.putSlot({ ...baseSlot, owner_comment_id: sameGenOwnerId });
      const sameGenOwner = await engine.handleResolveHold(env, {
        oidc_token: "oidc-run-2",
        slot_key: slotKey42,
        generation: 2,
        resolution_kind: "enter_reconcile",
        anchor_comment_id: intentId,
      });
      expect(sameGenOwner.status).toBe(409);
      expect((await store.getSlot(slotKey42))?.state).toBe("HOLD");
    }
  });
});

describe("v6 maintainer-triggered fork PR reviews", () => {
  it("allows fork PR acquire, status, and rescan claim only for maintainer default-branch triggers", async () => {
    const { env, engine, provider, store, slotKey42 } = createHarness();
    provider.prBindings.set(42, {
      head_sha: HEAD_SHA_1,
      base_repo_id: 987654321,
      state: "open",
      draft: false,
      head_repo_id: 555555,
      is_fork_pr: true,
    });
    provider.registerOidc(
      "oidc-comment-main",
      makeClaims({
        event_name: "issue_comment",
        ref: "refs/heads/main",
        workflow_ref: `${PILOT_REPO}/.github/workflows/caller.yml@refs/heads/main`,
        run_id: "20001",
      }),
    );
    provider.registerOidc(
      "oidc-dispatch-main",
      makeClaims({
        event_name: "workflow_dispatch",
        ref: "refs/heads/main",
        workflow_ref: `${PILOT_REPO}/.github/workflows/caller.yml@refs/heads/main`,
        run_id: "20002",
      }),
    );
    provider.registerOidc(
      "oidc-comment-nondefault",
      makeClaims({
        event_name: "issue_comment",
        ref: "refs/heads/other",
        workflow_ref: `${PILOT_REPO}/.github/workflows/caller.yml@refs/heads/other`,
        run_id: "20003",
      }),
    );
    provider.registerOidc(
      "oidc-inline-fork",
      makeClaims({
        event_name: "pull_request_review_comment",
        ref: "refs/pull/42/merge",
        workflow_ref: `${PILOT_REPO}/.github/workflows/caller.yml@refs/pull/42/merge`,
        run_id: "20004",
      }),
    );

    // Non-maintainer denied with 0 mints.
    provider.maintainerActorResult = false;
    const nonMaintainer = await engine.handleAcquire(env, {
      oidc_token: "oidc-comment-main",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(nonMaintainer.status).toBe(403);
    expect(nonMaintainer.body.diagnostic).toMatchObject({ code: "v6_lease_unauthorized_tuple" });

    // Permission lookup error fails closed with 0 mints.
    provider.maintainerActorResult = new Error("github_actor_permission_invalid");
    const lookupError = await engine.handleAcquire(env, {
      oidc_token: "oidc-dispatch-main",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(lookupError.status).toBe(403);
    expect(lookupError.body.diagnostic).toMatchObject({ code: "v6_lease_unauthorized_tuple" });

    provider.maintainerActorResult = true;

    // Non-default branch ref denied.
    const nonDefault = await engine.handleAcquire(env, {
      oidc_token: "oidc-comment-nondefault",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(nonDefault.status).toBe(403);

    // Inline pull_request_review_comment denied even for maintainer.
    const inlineFork = await engine.handleAcquire(env, {
      oidc_token: "oidc-inline-fork",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(inlineFork.status).toBe(403);
    expect(provider.calls.mints).toBe(0);

    // Base repo itself is a fork -> still denied even on maintainer issue_comment/workflow_dispatch.
    provider.repoInfo = { id: 987654321, fork: true, default_branch: "main" };
    const forkBase = await engine.handleAcquire(env, {
      oidc_token: "oidc-comment-main",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(forkBase.status).toBe(403);
    expect(provider.calls.mints).toBe(0);
    provider.repoInfo = { id: 987654321, fork: false, default_branch: "main" };

    // Maintainer status check with analysis_head_sha allowed on issue_comment and workflow_dispatch.
    for (const token of ["oidc-comment-main", "oidc-dispatch-main"]) {
      const statusOk = await engine.handleStatus(env, {
        oidc_token: token,
        pull_request: 42,
        slot_key: slotKey42,
        analysis_head_sha: HEAD_SHA_1,
      });
      expect(statusOk.status).toBe(200);
      expect(statusOk.body.analysis_head_sha).toBe(HEAD_SHA_1);
    }

    // Maintainer issue_comment acquire with write scope succeeds on a fresh fork PR slot.
    const acquired = await engine.handleAcquire(env, {
      oidc_token: "oidc-comment-main",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(acquired.status, JSON.stringify(acquired.body)).toBe(200);
    expect(provider.calls.mints).toBe(1);

    const releaseRes = await engine.handleRelease(env, {
      oidc_token: "oidc-comment-main",
      slot_key: slotKey42,
      generation: acquired.body.generation,
      lease_epoch: acquired.body.lease_epoch,
      reservation_id: acquired.body.reservation_id,
    });
    expect(releaseRes.status, JSON.stringify(releaseRes.body)).toBe(200);
    const curSlot = await store.getSlot(slotKey42);
    await store.putSlot({
      ...curSlot!,
      state: "HOLD",
      last_reason_code: "v6_lease_hold",
      owner_head_sha: HEAD_SHA_1,
      token_cleared: true,
      encrypted_escrow: null,
    });

    // Maintainer issue_comment rescan claim succeeds on a held fork PR slot.
    const rescanOidc = provider.registerOidc(
      "oidc-comment-rescan",
      makeClaims({
        event_name: "issue_comment",
        ref: "refs/heads/main",
        workflow_ref: `${PILOT_REPO}/.github/workflows/caller.yml@refs/heads/main`,
        run_id: "20005",
      }),
    );
    const rescanClaim = await engine.handleClaimAnalysis(env, {
      oidc_token: rescanOidc,
      slot_key: slotKey42,
      generation: curSlot!.generation,
      lease_epoch: curSlot!.lease_epoch,
      head_sha: HEAD_SHA_1,
      rescan_comment_id: 5001,
    });
    expect(rescanClaim.status, `${JSON.stringify(curSlot)} -> ${JSON.stringify(rescanClaim.body)}`).toBe(200);
    expect(rescanClaim.body).toMatchObject({ claimed: true, analysis_run_id: "20005" });

    // Draft and unknown-draft fork PRs fail closed in acquire, status, and rescan claim.
    for (const draftValue of [true, undefined] as const) {
      provider.prBindings.set(42, {
        head_sha: HEAD_SHA_1,
        base_repo_id: 987654321,
        state: "open",
        ...(draftValue === undefined ? {} : { draft: draftValue }),
        head_repo_id: 555555,
        is_fork_pr: true,
      });
      for (const oidcToken of ["oidc-comment-main", "oidc-dispatch-main"]) {
        const draftStatus = await engine.handleStatus(env, {
          oidc_token: oidcToken,
          pull_request: 42,
          slot_key: slotKey42,
          analysis_head_sha: HEAD_SHA_1,
        });
        expect(draftStatus.status).toBe(403);
        expect(draftStatus.body.diagnostic).toMatchObject({ code: "v6_lease_unauthorized_tuple" });
      }
      const draftClaim = await engine.handleClaimAnalysis(env, {
        oidc_token: rescanOidc,
        slot_key: slotKey42,
        generation: curSlot!.generation,
        lease_epoch: curSlot!.lease_epoch,
        head_sha: HEAD_SHA_1,
        rescan_comment_id: 5002,
      });
      expect(draftClaim.status).toBe(403);
      expect(draftClaim.body.diagnostic).toMatchObject({ code: "v6_lease_unauthorized_tuple" });

      await store.putSlot({ ...curSlot!, state: "IDLE", last_reason_code: null });
      const draftAcquire = await engine.handleAcquire(env, {
        oidc_token: "oidc-dispatch-main",
        pull_request: 42,
        head_sha: HEAD_SHA_1,
        capabilities: ["review_publish"],
      });
      expect(draftAcquire.status).toBe(403);
      expect(draftAcquire.body.diagnostic).toMatchObject({ code: "v6_lease_unauthorized_tuple" });
      await store.putSlot({ ...curSlot!, state: "HOLD", last_reason_code: "v6_lease_hold", token_cleared: true, encrypted_escrow: null });
    }

    // Restore valid non-draft fork PR for workflow_ref prefix & stale-head checks.
    provider.prBindings.set(42, {
      head_sha: HEAD_SHA_1,
      base_repo_id: 987654321,
      state: "open",
      draft: false,
      head_repo_id: 555555,
      is_fork_pr: true,
    });
    await store.putSlot({ ...curSlot!, state: "IDLE", last_reason_code: null });

    provider.registerOidc(
      "oidc-foreign-workflow",
      makeClaims({
        event_name: "issue_comment",
        ref: "refs/heads/main",
        workflow_ref: "other/repo/.github/workflows/caller.yml@refs/heads/main",
        run_id: "20006",
      }),
    );
    const foreignWf = await engine.handleAcquire(env, {
      oidc_token: "oidc-foreign-workflow",
      pull_request: 42,
      head_sha: HEAD_SHA_1,
      capabilities: ["review_publish"],
    });
    expect(foreignWf.status).toBe(403);
    expect(foreignWf.body.diagnostic).toMatchObject({ code: "v6_lease_unauthorized_tuple" });

    // Stale head_sha on a maintainer-triggered fork PR is rejected with 409 v6_lease_head_changed.
    const mintsBeforeStale = provider.calls.mints;
    const staleHead = await engine.handleAcquire(env, {
      oidc_token: "oidc-dispatch-main",
      pull_request: 42,
      head_sha: HEAD_SHA_2,
      capabilities: ["review_publish"],
    });
    expect(staleHead.status).toBe(409);
    expect(staleHead.body.diagnostic).toMatchObject({ code: "v6_lease_head_changed" });
    expect(provider.calls.mints).toBe(mintsBeforeStale);
  });

  it("binds GitHubV6ProviderAdapter.verifyMaintainerActor strictly to actor_id and actor permission", async () => {
    const claims = makeClaims({
      event_name: "issue_comment",
      ref: "refs/heads/main",
      workflow_ref: `${PILOT_REPO}/.github/workflows/caller.yml@refs/heads/main`,
    });
    const actorRepositoryPermission = vi.fn(async () => ({
      repository_permission: "write",
      repository_role: "write",
    }));
    const provider = new GitHubV6ProviderAdapter({
      actorRepositoryPermission,
    } as unknown as GitHubApi);

    expect(await provider.verifyMaintainerActor(claims, "read-token")).toBe(true);
    expect(actorRepositoryPermission).toHaveBeenCalledWith(
      claims.repository,
      "read-token",
      claims.actor_id,
      claims.actor,
    );

    for (const [permission, role, expected] of [
      ["admin", "admin", true],
      ["write", "write", true],
      ["read", "maintain", true],
      ["read", "read", false],
      ["none", "none", false],
    ] as const) {
      actorRepositoryPermission.mockResolvedValueOnce({
        repository_permission: permission,
        repository_role: role,
      });
      expect(await provider.verifyMaintainerActor(claims, "read-token")).toBe(expected);
    }

    actorRepositoryPermission.mockRejectedValueOnce(new Error("github_actor_permission_invalid"));
    await expect(provider.verifyMaintainerActor(claims, "read-token")).rejects.toThrow(
      "github_actor_permission_invalid",
    );
  });
});
