import { afterEach, describe, expect, it, vi } from "vitest";
import type { WorkerEnv } from "../src/env";
import { GitHubApi } from "../src/github-api";
import type { OidcClaims } from "../src/oidc";
import { canonicalJsonString, escapeHtmlCommentJson, sha256Hex } from "../src/v6-escrow-crypto";
import {
  GitHubV6ProviderAdapter,
  InMemoryV6CoordinatorStore,
  V6_PR_LEDGER_MAX_BYTES,
  V6PrCoordinatorEngine,
  type V6Clock,
} from "../src/v6-pr-coordinator";

const PILOT_REPO = "acme/pilot-repo";
const REPO_ID = 987654321;
const PR_NUMBER = 42;
const HEAD_SHA_1 = "1".repeat(40);
const HEAD_SHA_2 = "2".repeat(40);
const WORKFLOW_SHA = "a".repeat(40);
const WORKFLOW_REF =
  "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6-pilot";
const ISSUE_URL = `https://api.example.test/repos/${PILOT_REPO}/issues/${PR_NUMBER}`;
const LEDGER_MARKER = "<!-- reviewsensei:v6:record ";

function baseEnv(overrides: Partial<WorkerEnv> = {}): WorkerEnv {
  return {
    GITHUB_APP_ID: "12345",
    GITHUB_APP_PRIVATE_KEY: "unused-by-test",
    GITHUB_APP_WEBHOOK_SECRET: "whsec",
    GITHUB_API_URL: "https://api.example.test",
    PUBLIC_WORKFLOW_TAG: "v5",
    REVIEWSENSEI_SIGNING_KEY: "test-v6-signing-key-material-32-bytes",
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
    jti: "jti-oversized-1",
    repository: PILOT_REPO,
    repository_owner: "acme",
    repository_id: REPO_ID,
    actor: "octocat",
    actor_id: 42,
    event_name: "pull_request",
    workflow: "ReviewSensei v6",
    workflow_ref: `${PILOT_REPO}/.github/workflows/caller.yml@refs/heads/main`,
    workflow_sha: "c".repeat(40),
    job_workflow_ref: WORKFLOW_REF,
    job_workflow_sha: WORKFLOW_SHA,
    ref: `refs/pull/${PR_NUMBER}/merge`,
    sha: HEAD_SHA_1,
    run_id: "10001",
    run_number: "1",
    run_attempt: "1",
    runner_environment: "github-hosted",
    ...overrides,
  };
}

function makeRawComment(
  id: number,
  body: string,
  author: { login?: string; type?: string; appId?: number } = {},
) {
  const isBot = (author.type ?? "Bot") === "Bot";
  return {
    id,
    body,
    author_association: isBot ? "NONE" : "MEMBER",
    issue_url: ISSUE_URL,
    user: {
      login: author.login ?? (isBot ? "reviewsensei[bot]" : "octocat"),
      type: author.type ?? "Bot",
    },
    ...(isBot ? { performed_via_github_app: { id: author.appId ?? 12345 } } : {}),
  };
}

function makeApi(env: WorkerEnv = baseEnv()) {
  const client = new GitHubApi(env, undefined, undefined, async () => {});
  vi.spyOn(client as never, "appJwt" as never).mockResolvedValue("app-jwt");
  return client;
}

class FixedClock implements V6Clock {
  constructor(public now = 1_795_000_000_000) {}
  nowMs(): number {
    return this.now;
  }
  isTrusted(): boolean {
    return true;
  }
}

async function makeSignedLedgerComment(
  id: number,
  payload: Record<string, unknown>,
  caption?: string,
) {
  const canonical = canonicalJsonString(payload);
  const digest = await sha256Hex(canonical);
  const marker = `<!-- reviewsensei:v6:record sha256=${digest} payload=${escapeHtmlCommentJson(canonical)} -->`;
  return makeRawComment(id, caption ? `${marker}\n\n${caption}` : marker);
}

function serveIssueComments(
  items: ReturnType<typeof makeRawComment>[],
  options: { onRequest?: (url: URL) => void } = {},
) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const urlStr =
      typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(urlStr);
    options.onRequest?.(url);

    const singleCommentMatch = /^\/repos\/[^/]+\/[^/]+\/issues\/comments\/(\d+)$/.exec(
      url.pathname,
    );
    if (singleCommentMatch !== null) {
      const targetId = Number(singleCommentMatch[1]);
      const found = items.find((item) => item.id === targetId);
      if (found === undefined) {
        return new Response(JSON.stringify({ message: "Not Found" }), {
          status: 404,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify(found), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }

    if (url.pathname === `/repos/${PILOT_REPO}/issues/${PR_NUMBER}/comments`) {
      const perPage = Number(url.searchParams.get("per_page") ?? "100");
      const pageNum = Number(url.searchParams.get("page") ?? "1");
      const start = (pageNum - 1) * perPage;
      const slice = items.slice(start, start + perPage);
      const headers = new Headers({ "content-type": "application/json" });
      if (start + perPage < items.length) {
        const nextUrl = new URL(url.toString());
        nextUrl.searchParams.set("page", String(pageNum + 1));
        headers.set("link", `<${nextUrl.toString()}>; rel="next"`);
      }
      return new Response(JSON.stringify(slice), { status: 200, headers });
    }

    throw new Error(`Unexpected fetch URL in test: ${url.toString()}`);
  });
}

function makeCoordinatorHarness(
  items: ReturnType<typeof makeRawComment>[],
  options: {
    firstScanIncomplete?: boolean;
    scanMaxBodyBytes?: number;
    claims?: OidcClaims;
  } = {},
) {
  const env = baseEnv();
  const clock = new FixedClock();
  const store = new InMemoryV6CoordinatorStore();
  const api = makeApi(env);
  const adapter = new GitHubV6ProviderAdapter(api);

  vi.spyOn(adapter, "verifyOidc").mockResolvedValue(options.claims ?? makeClaims());
  vi.spyOn(adapter, "appBotLogin").mockResolvedValue("reviewsensei[bot]");
  vi.spyOn(adapter, "installationFor").mockResolvedValue(555);
  vi.spyOn(adapter, "readOnlyToken").mockResolvedValue("read-tok");
  vi.spyOn(adapter, "repositoryInfo").mockResolvedValue({ id: REPO_ID, fork: false });
  const prBindingSpy = vi.spyOn(adapter, "pullRequestBinding").mockResolvedValue({
    state: "open",
    draft: false,
    head_sha: HEAD_SHA_1,
    base_repo_id: REPO_ID,
    head_repo_id: REPO_ID,
    is_fork_pr: false,
  });
  vi.spyOn(adapter, "workflowRunAttempt").mockResolvedValue({
    run_id: "10001",
    run_attempt: 1,
    status: "in_progress",
    conclusion: null,
    head_sha: HEAD_SHA_1,
    event: "pull_request",
    repository: PILOT_REPO,
  });
  vi.spyOn(adapter, "mintInstallationToken").mockImplementation(
    async (_installationId, _repository, permissions) => ({
      token: "ghs_minted_1",
      expiresAtMs: clock.now + 600_000,
      permissions: { metadata: "read", ...permissions },
    }),
  );
  vi.spyOn(adapter, "revokeInstallationToken").mockResolvedValue({
    status: 204,
    kind: "http_204",
    retryAfterSeconds: null,
    rateLimitResetEpoch: null,
    isRateLimit: false,
  });

  if (options.firstScanIncomplete || options.scanMaxBodyBytes !== undefined) {
    let callCount = 0;
    const realScan = adapter.issueCommentsSince.bind(adapter);
    vi.spyOn(adapter, "issueCommentsSince").mockImplementation(
      async (repository, pullRequest, sinceIso, token, scanOpts) => {
        callCount += 1;
        if (options.firstScanIncomplete && callCount === 1) {
          return {
            comments: [],
            truncated: true,
            incomplete: true,
            nextPage: 2,
            pageSize: 100,
          };
        }
        if (options.scanMaxBodyBytes !== undefined) {
          return api.issueCommentsSince(repository, pullRequest, sinceIso, token, {
            ...scanOpts,
            maxBodyBytes: options.scanMaxBodyBytes,
          });
        }
        return realScan(repository, pullRequest, sinceIso, token, scanOpts);
      },
    );
  }

  const fetchMock = serveIssueComments(items);
  const engine = new V6PrCoordinatorEngine({
    store,
    provider: adapter,
    clock,
    sleep: async (ms) => {
      clock.now += ms;
    },
    generateReservationId: () => "res-oversized-1",
  });

  const advancePrHeadTo = (nextHeadSha: string) => {
    prBindingSpy.mockResolvedValue({
      state: "open",
      draft: false,
      head_sha: nextHeadSha,
      base_repo_id: REPO_ID,
      head_repo_id: REPO_ID,
      is_fork_pr: false,
    });
  };

  return { env, clock, store, api, adapter, engine, fetchMock, advancePrHeadTo };
}

describe("v6 oversized non-ledger comment handling during reconciliation", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("keeps issueCommentsSince strictly fail-closed by default when a comment exceeds maxBodyBytes", async () => {
    const client = makeApi();
    const oversized = makeRawComment(101, "x".repeat(V6_PR_LEDGER_MAX_BYTES + 1));
    serveIssueComments([oversized]);

    await expect(
      client.issueCommentsSince(
        PILOT_REPO,
        PR_NUMBER,
        "2026-12-31T00:00:00Z",
        "read-tok",
        { maxBodyBytes: V6_PR_LEDGER_MAX_BYTES },
      ),
    ).rejects.toThrow("github_issue_comment_response_invalid");
  });

  it("strips oversized multi-byte UTF-8 bodies when allowOversizedNonLedgerBodies is true and flags ledger markers", async () => {
    const client = makeApi();
    const normal = makeRawComment(201, "small reply");
    // 22,700 em-dashes = 68,100 UTF-8 bytes (> 65,536, < 512 KiB).
    const oversizedNonLedger = makeRawComment(202, "—".repeat(22_700), {
      login: "reviewsensei[bot]",
      type: "Bot",
    });
    const oversizedLedger = makeRawComment(
      203,
      `${LEDGER_MARKER}sha256=${"a".repeat(64)} payload={}\n${"é".repeat(35_000)}`,
      { login: "reviewsensei[bot]", type: "Bot" },
    );
    serveIssueComments([normal, oversizedNonLedger, oversizedLedger]);

    const page = await client.issueCommentsSince(
      PILOT_REPO,
      PR_NUMBER,
      "2026-12-31T00:00:00Z",
      "read-tok",
      {
        maxBodyBytes: V6_PR_LEDGER_MAX_BYTES,
        allowOversizedNonLedgerBodies: true,
      },
    );

    expect(page.truncated).toBe(false);
    expect(page.incomplete).toBe(false);
    expect(page.comments).toHaveLength(3);
    expect(page.comments[0]).toMatchObject({ id: 201, body: "small reply" });
    expect(page.comments[0].bodyOversized).toBeUndefined();
    expect(page.comments[1]).toEqual({
      id: 202,
      body: "",
      bodyOversized: true,
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
      performedViaAppId: 12345,
    });
    expect(page.comments[2]).toEqual({
      id: 203,
      body: "",
      bodyOversized: true,
      oversizedContainsLedgerMarker: true,
      login: "reviewsensei[bot]",
      userType: "Bot",
      association: "NONE",
      performedViaAppId: 12345,
    });
  });

  it("preserves oversized comment IDs across multi-page stability verification and deduplication", async () => {
    const client = makeApi();
    const oversized = makeRawComment(301, "—".repeat(22_700));
    const small = makeRawComment(302, "second page");
    const observedPages: number[] = [];
    serveIssueComments([oversized, small], {
      onRequest: (url) => {
        if (url.pathname.endsWith("/comments")) {
          observedPages.push(Number(url.searchParams.get("page") ?? "1"));
        }
      },
    });

    const page = await client.issueCommentsSince(
      PILOT_REPO,
      PR_NUMBER,
      "2026-12-31T00:00:00Z",
      "read-tok",
      {
        maxBodyBytes: V6_PR_LEDGER_MAX_BYTES,
        allowOversizedNonLedgerBodies: true,
        initialPageSize: 1,
        maxRequests: 10,
      },
    );

    expect(page.truncated).toBe(false);
    expect(page.incomplete).toBe(false);
    expect(page.comments.map((c) => c.id)).toEqual([301, 302]);
    expect(page.comments[0].bodyOversized).toBe(true);
    expect(page.comments[0].body).toBe("");
    expect(page.comments[1].body).toBe("second page");
    // Multi-page stability pass re-reads every page including the terminating empty page.
    expect(observedPages).toEqual([1, 2, 3, 1, 2, 3]);
  });

  it("keeps single-comment issueComment reads strictly fail-closed above maxBodyBytes", async () => {
    const client = makeApi();
    const oversized = makeRawComment(401, "x".repeat(V6_PR_LEDGER_MAX_BYTES + 1));
    serveIssueComments([oversized]);

    await expect(
      client.issueComment(PILOT_REPO, PR_NUMBER, 401, "read-tok", V6_PR_LEDGER_MAX_BYTES),
    ).rejects.toThrow("github_issue_comment_response_invalid");
  });

  it("reconciles cleanly when an App-bot non-ledger reply exceeds 64 KiB (code-sensei #198 pattern)", async () => {
    const op = `v6:${REPO_ID}:${PR_NUMBER}:command:8267281952`;
    const payloadSha = "b".repeat(64);
    const intent = await makeSignedLedgerComment(5001, {
      schema: "reviewsensei:v6:intent:v1",
      record_id: `intent:${op}:1`,
      operation_id: op,
      writer_epoch: 1,
      generation: 1,
      pr_head_sha: HEAD_SHA_1,
      effect_kind: "issue_reply",
      payload_sha256: payloadSha,
      target_digest: "c".repeat(64),
      target_location: `/repos/${PILOT_REPO}/issues/${PR_NUMBER}/comments`,
    });
    const receipt = await makeSignedLedgerComment(5003, {
      schema: "reviewsensei:v6:receipt:v1",
      record_id: `receipt:${op}:1`,
      operation_id: op,
      writer_epoch: 1,
      payload_sha256: payloadSha,
      github_effect_id: 5002,
      completed_at: "2026-12-31T22:47:35Z",
    });
    // Exact shape of comment 8267304701: 67,930 UTF-8 bytes with effect marker (no v6:record marker).
    const effectFooter = `\n\n<!-- reviewsensei:v6:effect op=${op} sha256=${payloadSha} -->\n`;
    const padding = "—".repeat(200) + "a".repeat(67_930 - 600 - Buffer.byteLength(effectFooter));
    const oversizedReplyBody = padding + effectFooter;
    expect(Buffer.byteLength(oversizedReplyBody, "utf8")).toBe(67_930);
    expect(oversizedReplyBody.includes(LEDGER_MARKER)).toBe(false);
    const oversizedReply = makeRawComment(5002, oversizedReplyBody, {
      login: "reviewsensei[bot]",
      type: "Bot",
    });

    const { env, engine, store } = makeCoordinatorHarness([intent, oversizedReply, receipt]);
    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: PR_NUMBER,
      head_sha: HEAD_SHA_1,
      capabilities: ["issue_reply"],
      operation_id: op,
    });
    expect(acq.status).toBe(200);
    const slotKey = acq.body.slot_key as string;
    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });

    const reconciled = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 1,
        intent_resolutions: [
          {
            operation_id: op,
            intent_comment_id: 5001,
            resolution: "receipt_present",
            receipt_comment_id: 5003,
          },
        ],
      },
    });
    expect(reconciled.status).toBe(200);
    expect((await store.getSlot(slotKey))?.state).toBe("IDLE");
  });

  it("reconciles cleanly when an App-bot non-ledger reply exceeds a strict 64 KiB cap", async () => {
    const op = `v6:${REPO_ID}:${PR_NUMBER}:command:8267281953`;
    const payloadSha = "b".repeat(64);
    const intent = await makeSignedLedgerComment(5101, {
      schema: "reviewsensei:v6:intent:v1",
      record_id: `intent:${op}:1`,
      operation_id: op,
      writer_epoch: 1,
      generation: 1,
      pr_head_sha: HEAD_SHA_1,
      effect_kind: "issue_reply",
      payload_sha256: payloadSha,
      target_digest: "c".repeat(64),
      target_location: `/repos/${PILOT_REPO}/issues/${PR_NUMBER}/comments`,
    });
    const receipt = await makeSignedLedgerComment(5103, {
      schema: "reviewsensei:v6:receipt:v1",
      record_id: `receipt:${op}:1`,
      operation_id: op,
      writer_epoch: 1,
      payload_sha256: payloadSha,
      github_effect_id: 5102,
      completed_at: "2026-12-31T22:47:35Z",
    });
    const effectFooter = `\n\n<!-- reviewsensei:v6:effect op=${op} sha256=${payloadSha} -->\n`;
    const oversizedReplyBody =
      "a".repeat(67_930 - Buffer.byteLength(effectFooter)) + effectFooter;
    expect(Buffer.byteLength(oversizedReplyBody, "utf8")).toBe(67_930);
    const oversizedReply = makeRawComment(5102, oversizedReplyBody, {
      login: "reviewsensei[bot]",
      type: "Bot",
    });

    const { env, engine, store } = makeCoordinatorHarness([intent, oversizedReply, receipt], {
      scanMaxBodyBytes: V6_PR_LEDGER_MAX_BYTES,
    });
    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: PR_NUMBER,
      head_sha: HEAD_SHA_1,
      capabilities: ["issue_reply"],
      operation_id: op,
    });
    expect(acq.status).toBe(200);
    const slotKey = acq.body.slot_key as string;
    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });

    const reconciled = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 1,
        intent_resolutions: [
          {
            operation_id: op,
            intent_comment_id: 5101,
            resolution: "receipt_present",
            receipt_comment_id: 5103,
          },
        ],
      },
    });
    expect(reconciled.status).toBe(200);
    expect((await store.getSlot(slotKey))?.state).toBe("IDLE");
  });

  it("reconciles cleanly when a human posts an oversized comment quoting a v6 ledger marker", async () => {
    const op = `v6:${REPO_ID}:${PR_NUMBER}:command:99`;
    const humanQuote = makeRawComment(
      6001,
      `${LEDGER_MARKER}sha256=${"d".repeat(64)} payload={}\n${"q".repeat(V6_PR_LEDGER_MAX_BYTES + 200)}`,
      { login: "contributor", type: "User" },
    );

    const { env, engine, store } = makeCoordinatorHarness([humanQuote], {
      scanMaxBodyBytes: V6_PR_LEDGER_MAX_BYTES,
    });
    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: PR_NUMBER,
      head_sha: HEAD_SHA_1,
      capabilities: ["issue_reply"],
      operation_id: op,
    });
    const slotKey = acq.body.slot_key as string;
    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });

    const reconciled = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 1,
        intent_resolutions: [],
      },
    });
    expect(reconciled.status).toBe(200);
    expect((await store.getSlot(slotKey))?.state).toBe("IDLE");
  });

  it("fails closed when an App-bot comment exceeds 64 KiB and contains a v6 ledger marker", async () => {
    const op = `v6:${REPO_ID}:${PR_NUMBER}:command:100`;
    const oversizedBotLedger = makeRawComment(
      7001,
      `${LEDGER_MARKER}sha256=${"e".repeat(64)} payload={}\n${"z".repeat(V6_PR_LEDGER_MAX_BYTES + 100)}`,
      { login: "reviewsensei[bot]", type: "Bot" },
    );

    const { env, engine, store } = makeCoordinatorHarness([oversizedBotLedger], {
      scanMaxBodyBytes: V6_PR_LEDGER_MAX_BYTES,
    });
    const acq = await engine.handleAcquire(env, {
      oidc_token: "oidc-run-1",
      pull_request: PR_NUMBER,
      head_sha: HEAD_SHA_1,
      capabilities: ["issue_reply"],
      operation_id: op,
    });
    const slotKey = acq.body.slot_key as string;
    await engine.handleRelease(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey,
      generation: 1,
      lease_epoch: 1,
      reservation_id: acq.body.reservation_id,
    });

    const reconciled = await engine.handleCompleteReconcile(env, {
      oidc_token: "oidc-run-1",
      slot_key: slotKey,
      generation: 1,
      reconciliation_outcome: "clean_receipts",
      reconciliation_evidence: {
        old_generation: 1,
        intent_resolutions: [],
      },
    });
    expect(reconciled.status).toBe(409);
    expect(reconciled.body.diagnostic).toMatchObject({
      code: "v6_lease_reconciliation_evidence_invalid",
    });
    expect((await store.getSlot(slotKey))?.state).toBe("HOLD");
  });

  describe("stale_head_zero_effect for issue_comment", () => {
    const makeStaleZeroIntent = (op: string) =>
      makeSignedLedgerComment(8001, {
        schema: "reviewsensei:v6:intent:v1",
        record_id: `intent:${op}:1`,
        operation_id: op,
        writer_epoch: 1,
        generation: 1,
        pr_head_sha: HEAD_SHA_1,
        effect_kind: "issue_reply",
        payload_sha256: "f".repeat(64),
        target_digest: "1".repeat(64),
        target_location: `/repos/${PILOT_REPO}/issues/${PR_NUMBER}/comments`,
      });

    it("allows an oversized human comment during stale_head_zero_effect verification", async () => {
      const op = `v6:${REPO_ID}:${PR_NUMBER}:command:201`;
      const intent = await makeStaleZeroIntent(op);
      const oversizedHuman = makeRawComment(8002, "h".repeat(V6_PR_LEDGER_MAX_BYTES + 200), {
        login: "contributor",
        type: "User",
      });
      const { env, engine, store, advancePrHeadTo } = makeCoordinatorHarness(
        [intent, oversizedHuman],
        { scanMaxBodyBytes: V6_PR_LEDGER_MAX_BYTES },
      );

      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: PR_NUMBER,
        head_sha: HEAD_SHA_1,
        capabilities: ["issue_reply"],
        operation_id: op,
      });
      expect(acq.status).toBe(200);
      const slotKey = acq.body.slot_key as string;
      await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      advancePrHeadTo(HEAD_SHA_2);

      const reconciled = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey,
        generation: 1,
        reconciliation_outcome: "proved_not_submitted",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [
            {
              operation_id: op,
              intent_comment_id: 8001,
              resolution: "proved_not_submitted",
              stale_head_zero_effect: true,
            },
          ],
        },
      });
      expect(reconciled.status).toBe(200);
      expect((await store.getSlot(slotKey))?.state).toBe("IDLE");
    });

    it("allows an oversized human comment on the cursor-resumed fullScan path during stale_head_zero_effect verification", async () => {
      const op = `v6:${REPO_ID}:${PR_NUMBER}:command:204`;
      const intent = await makeStaleZeroIntent(op);
      const oversizedHuman = makeRawComment(8002, "h".repeat(V6_PR_LEDGER_MAX_BYTES + 200), {
        login: "contributor",
        type: "User",
      });
      const { env, engine, store, advancePrHeadTo, fetchMock } = makeCoordinatorHarness(
        [intent, oversizedHuman],
        {
          firstScanIncomplete: true,
          scanMaxBodyBytes: V6_PR_LEDGER_MAX_BYTES,
        },
      );

      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: PR_NUMBER,
        head_sha: HEAD_SHA_1,
        capabilities: ["issue_reply"],
        operation_id: op,
      });
      expect(acq.status).toBe(200);
      const slotKey = acq.body.slot_key as string;
      await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      advancePrHeadTo(HEAD_SHA_2);

      const body = {
        oidc_token: "oidc-run-1",
        slot_key: slotKey,
        generation: 1,
        reconciliation_outcome: "proved_not_submitted",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [
            {
              operation_id: op,
              intent_comment_id: 8001,
              resolution: "proved_not_submitted",
              stale_head_zero_effect: true,
            },
          ],
        },
      };

      const first = await engine.handleCompleteReconcile(env, body);
      expect(first.status).toBe(409);
      expect(first.body.diagnostic).toMatchObject({ code: "v6_lease_reconciling" });

      const callsBeforeResume = fetchMock.mock.calls.length;
      const second = await engine.handleCompleteReconcile(env, body);
      expect(second.status).toBe(200);
      expect((await store.getSlot(slotKey))?.state).toBe("IDLE");
      const resumedCommentUrls = fetchMock.mock.calls
        .slice(callsBeforeResume)
        .map((call) => String(call[0]))
        .filter((u) => u.includes(`/issues/${PR_NUMBER}/comments?`));
      expect(resumedCommentUrls.some((u) => u.includes("page=1"))).toBe(true);
    });

    it("fails closed on an oversized App-bot comment on the direct page.comments path", async () => {
      const op = `v6:${REPO_ID}:${PR_NUMBER}:command:202`;
      const intent = await makeStaleZeroIntent(op);
      const oversizedBot = makeRawComment(8002, "b".repeat(V6_PR_LEDGER_MAX_BYTES + 200), {
        login: "reviewsensei[bot]",
        type: "Bot",
      });
      const { env, engine, store, advancePrHeadTo } = makeCoordinatorHarness(
        [intent, oversizedBot],
        { scanMaxBodyBytes: V6_PR_LEDGER_MAX_BYTES },
      );

      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: PR_NUMBER,
        head_sha: HEAD_SHA_1,
        capabilities: ["issue_reply"],
        operation_id: op,
      });
      expect(acq.status).toBe(200);
      const slotKey = acq.body.slot_key as string;
      await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      advancePrHeadTo(HEAD_SHA_2);

      const reconciled = await engine.handleCompleteReconcile(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey,
        generation: 1,
        reconciliation_outcome: "proved_not_submitted",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [
            {
              operation_id: op,
              intent_comment_id: 8001,
              resolution: "proved_not_submitted",
              stale_head_zero_effect: true,
            },
          ],
        },
      });
      expect(reconciled.status).toBe(409);
      expect(reconciled.body.diagnostic).toMatchObject({
        code: "v6_lease_reconciliation_evidence_invalid",
      });
      expect((await store.getSlot(slotKey))?.state).toBe("HOLD");
    });

    it("fails closed on an oversized App-bot comment on the cursor-resumed fullScan path", async () => {
      const op = `v6:${REPO_ID}:${PR_NUMBER}:command:203`;
      const intent = await makeStaleZeroIntent(op);
      const oversizedBot = makeRawComment(8002, "b".repeat(V6_PR_LEDGER_MAX_BYTES + 200), {
        login: "reviewsensei[bot]",
        type: "Bot",
      });
      const { env, engine, store, advancePrHeadTo } = makeCoordinatorHarness(
        [intent, oversizedBot],
        {
          firstScanIncomplete: true,
          scanMaxBodyBytes: V6_PR_LEDGER_MAX_BYTES,
        },
      );

      const acq = await engine.handleAcquire(env, {
        oidc_token: "oidc-run-1",
        pull_request: PR_NUMBER,
        head_sha: HEAD_SHA_1,
        capabilities: ["issue_reply"],
        operation_id: op,
      });
      expect(acq.status).toBe(200);
      const slotKey = acq.body.slot_key as string;
      await engine.handleRelease(env, {
        oidc_token: "oidc-run-1",
        slot_key: slotKey,
        generation: 1,
        lease_epoch: 1,
        reservation_id: acq.body.reservation_id,
      });
      advancePrHeadTo(HEAD_SHA_2);

      const body = {
        oidc_token: "oidc-run-1",
        slot_key: slotKey,
        generation: 1,
        reconciliation_outcome: "proved_not_submitted",
        reconciliation_evidence: {
          old_generation: 1,
          intent_resolutions: [
            {
              operation_id: op,
              intent_comment_id: 8001,
              resolution: "proved_not_submitted",
              stale_head_zero_effect: true,
            },
          ],
        },
      };

      const first = await engine.handleCompleteReconcile(env, body);
      expect(first.status).toBe(409);
      expect(first.body.diagnostic).toMatchObject({ code: "v6_lease_reconciling" });

      const second = await engine.handleCompleteReconcile(env, body);
      expect(second.status).toBe(409);
      expect(second.body.diagnostic).toMatchObject({
        code: "v6_lease_reconciliation_evidence_invalid",
      });
      expect((await store.getSlot(slotKey))?.state).toBe("HOLD");
    });
  });
});
