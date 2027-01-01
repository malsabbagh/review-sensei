import { GitHubApi } from "../src/github-api";
import * as oidc from "../src/oidc";
import v6Contract from "../../../packages/python/review-sensei-github/src/review_sensei_github/fixtures/v6-setup-contract.json";
import worker from "../src/worker";
import { attestInstallDelivery } from "../src/v6-onboarding";
import { describe, expect, it, vi } from "vitest";
import { createHash, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import type { WorkerEnv } from "../src/env";
import {
  GitHubSetupService,
  WebhookPayloadError,
  deferInstallationSetup,
  type VerifiedDelivery,
  parseVerifiedDelivery,
} from "../src/github-app";
import {
  CONFIG_PATH,
  LEGACY_CONFIG_PATH,
  SETUP_FILE_PATHS,
  buildCurrentV3SetupFiles,
  buildHistoricalProviderParityV4SetupFiles,
  buildHistoricalTaggedV4SetupFiles,
  buildTaggedV4SetupFiles,
  buildSetupFiles,
  buildV6SetupFiles,
  currentConfigFile,
  importLegacySetupConfiguration,
  historicalV4UninstallWorkflow,
  senseiOnlyV5WorkflowTemplate,
  keywordRescanV5WorkflowTemplate,
  preRecoveryV5WorkflowTemplate,
  preparedRecoveryWorkflowTemplate,
  mergeFocusedV4ConfigFile,
  mergeFocusedV4WorkflowTemplate,
  providerParityWorkflowBeforeDraftSkip,
  providerParityWorkflowTemplate,
  releasedRunnerSwitchV4WorkflowTemplate,
} from "../src/setup-content";

const SHA = "a".repeat(40);
const STABLE_CALLER = readFileSync(new URL("../fixtures/v6-new-install-caller.yml", import.meta.url), "utf8")
  .replace("review-sensei-v6.yml@v6\n", "review-sensei-v6.yml@v6-stable\n");
const TAG = "v5";
const BASE_SHA = "b".repeat(40);
const SETUP_BRANCH = "review-sensei/setup-v6-2468-stable";
// GitHub keeps reporting the retired variables permission for installations
// that accepted it before the cutover. Setup neither requests it nor requires
// it, and a delivery that still carries it parses exactly like one that does
// not.
const ALL_PERMISSIONS = {
  contents: "write",
  pull_requests: "write",
  actions_variables: "write",
  workflows: "write",
};

function env(): WorkerEnv {
  return {
    GITHUB_APP_ID: "12345",
    GITHUB_APP_PRIVATE_KEY: "unused-by-test-adapter",
    GITHUB_APP_WEBHOOK_SECRET: "unused",
    PUBLIC_WORKFLOW_TAG: TAG,
    V6_WORKFLOW_TAG: "v6",
  } as WorkerEnv;
}

function body(value: unknown): ArrayBuffer {
  return new TextEncoder().encode(JSON.stringify(value)).buffer as ArrayBuffer;
}

function payload(action: string, repositoriesKey = "repositories", repositories = ["acme/one", "acme/two"]) {
  return {
    action,
    installation: {
      id: 2468,
      suspended_at: null,
      permissions: {
        contents: "write",
        pull_requests: "write",
        actions_variables: "write",
        workflows: "write",
      },
    },
    [repositoriesKey]: repositories.map((full_name) => ({ full_name })),
  };
}

function delivery(overrides: Partial<VerifiedDelivery> = {}): VerifiedDelivery {
  return {
    appId: 12345,
    event: "installation",
    action: "created",
    installationId: 2468,
    deliveryId: "delivery-1",
    repository: "acme/widgets",
    repositories: ["acme/widgets"],
    suspended: false,
    permissions: ALL_PERMISSIONS,
    ...overrides,
  };
}

type SetupFiles = Record<string, string | null>;

class FakeGitHub {
  readonly requests: Array<{ method: string; path: string; body?: Record<string, unknown> }> = [];
  readonly installationToken = vi.fn(async () => ({
    token: "ghs_setup",
    expiresAt: Date.now() + 60_000,
    permissions: ALL_PERMISSIONS,
  }));
  readonly installationRepositories = vi.fn(async () => ["acme/one", "acme/two"]);
  readonly publicWorkflowSha = vi.fn(async () => SHA);
  liveInstallationId = 2468;
  liveInstallationCreatedAt = Date.parse("2026-11-28T12:00:00Z");
  readonly installationGenerationMatches = vi.fn(async (_repo: string, installationId: number, createdAt: number) =>
    installationId === this.liveInstallationId && createdAt === this.liveInstallationCreatedAt);
  readonly publicWorkflowRuntimeShas = vi.fn(async () => { throw new Error("unexpected tag lookup"); });
  repositoryId = 101;
  repositoryIds = new Map<string, number>();
  setupHistory: unknown[] = [];
  setupHistoryTruncated = false;
  setupHistoryPages = new Map<number, { data: unknown[]; hasNextPage?: boolean; status?: number }>();
  setupHistoryStatus = 200;
  earlierInstallationPullRequest: number | null = null;
  fork = false;
  files: SetupFiles = Object.fromEntries(SETUP_FILE_PATHS.map((path) => [path, null]));
  branchFiles: SetupFiles = Object.fromEntries(
    buildV6SetupFiles("v6-stable").map(({ path, content }) => [path, content]),
  );
  branchExists = false;
  branchManaged = true;
  refCollision = false;
  collisionObserved = false;
  existingPullRequest: number | null = null;
  sharedRace: {
    refCreates: number;
    pullCreates: number;
    pullNumber: number | null;
    branchReady: boolean;
  } | null = null;

  async request(method: string, path: string, _token: string | undefined, requestBody?: Record<string, unknown>) {
    this.requests.push({ method, path, body: requestBody });
    if (path.startsWith("/repos/malsabbagh/review-sensei/")) throw new Error("unexpected release read");
    if (method === "GET" && /^\/repos\/acme\/(widgets|one|two)$/.test(path)) {
      return { status: 200, data: { default_branch: "main", id: this.repositoryIds.get(path) ?? this.repositoryId, fork: this.fork } };
    }
    if (method === "GET" && /\/branches\/review-sensei%2Fsetup-v[56]-/.test(path)) {
      const exists = this.branchExists || this.collisionObserved || this.sharedRace?.branchReady === true;
      return {
        status: exists ? 200 : 404,
        data: exists
          ? {
              commit: {
                sha: "c".repeat(40),
                commit: {
                  message: this.branchManaged
                    ? "Add ReviewSensei review setup files"
                    : "Customer branch",
                },
                parents: [{ sha: BASE_SHA }],
                author: {
                  login: this.branchManaged ? "reviewsensei[bot]" : "customer",
                  type: this.branchManaged ? "Bot" : "User",
                },
              },
            }
          : null,
      };
    }
    if (method === "GET" && path.includes("/compare/")) {
      return {
        status: 200,
        data: {
          files: [
            {
              filename: this.branchManaged ? CONFIG_PATH : "customer.txt",
            },
          ],
        },
      };
    }
    if (method === "GET" && path.includes("/pulls?state=open&per_page=100&page=")) {
      const pageMatch = /&page=(\d+)&base=/.exec(path);
      const page = pageMatch ? Number(pageMatch[1]) : 1;
      const customPage = this.setupHistoryPages.get(page);
      if (customPage !== undefined) {
        return {
          status: customPage.status ?? 200,
          data: customPage.status && customPage.status >= 400 ? { message: "error" } : customPage.data,
          hasNextPage: customPage.hasNextPage,
        };
      }
      if (this.setupHistoryStatus !== 200) {
        return { status: this.setupHistoryStatus, data: { message: "error" } };
      }
      return {
        status: 200,
        data: page === 1 ? this.setupHistory : [],
        hasNextPage: this.setupHistoryTruncated,
      };
    }
    if (method === "GET" && path.includes("state=all&per_page=100")) {
      const closed = this.earlierInstallationPullRequest;
      if (closed !== null) return { status: 200, data: [{ number: closed, state: "closed" }] };
      const number = this.existingPullRequest ?? this.sharedRace?.pullNumber ?? null;
      return {
        status: 200,
        data: number === null ? [] : [{ number, state: "open", base: { ref: "main" } }],
      };
    }
    if (method === "GET" && path.includes("/contents/")) {
      const encoded = path.split("/contents/")[1].split("?", 1)[0];
      const filePath = encoded.split("/").map(decodeURIComponent).join("/");
      const content = /\?ref=review-sensei%2Fsetup-v[56]-/.test(path)
        ? this.branchFiles[filePath]
        : this.files[filePath];
      return content === null || content === undefined
        ? { status: 404, data: null }
        : {
            status: 200,
            data: {
              type: "file",
              encoding: "base64",
              truncated: false,
              content: Buffer.from(content, "utf8").toString("base64"),
            },
          };
    }
    if (method === "GET" && path.includes("/git/ref/heads/main")) {
      return { status: 200, data: { object: { sha: BASE_SHA } } };
    }
    if (method === "POST" && path.endsWith("/git/trees")) {
      return { status: 201, data: { sha: "tree-sha" } };
    }
    if (method === "POST" && path.endsWith("/git/commits")) {
      return { status: 201, data: { sha: "d".repeat(40) } };
    }
    if (method === "POST" && path.endsWith("/git/refs")) {
      if (this.sharedRace) {
        this.sharedRace.refCreates += 1;
        if (this.sharedRace.refCreates > 1) {
          return { status: 422, data: { message: "Reference already exists" } };
        }
        this.sharedRace.branchReady = true;
        return { status: 201, data: { ref: `refs/heads/${SETUP_BRANCH}` } };
      }
      if (this.refCollision) {
        this.collisionObserved = true;
        return { status: 422, data: { message: "Reference already exists" } };
      }
      return { status: 201, data: { ref: `refs/heads/${SETUP_BRANCH}` } };
    }
    if (method === "POST" && path.endsWith("/pulls")) {
      if (this.sharedRace) {
        this.sharedRace.pullCreates += 1;
        if (this.sharedRace.pullCreates > 1) {
          return { status: 422, data: { message: "Validation Failed" } };
        }
        this.sharedRace.pullNumber = 42;
        return { status: 201, data: { number: 42 } };
      }
      return { status: 201, data: { number: 42 } };
    }
    throw new Error(`unexpected GitHub request: ${method} ${path}`);
  }
}

function serviceWith(fake: FakeGitHub): GitHubSetupService {
  return new GitHubSetupService(env(), fake);
}

function mutationRequests(fake: FakeGitHub) {
  return fake.requests.filter(({ method }) => method !== "GET");
}

function variableRequests(fake: FakeGitHub) {
  return fake.requests.filter(({ path }) => path.includes("/actions/variables"));
}

function historicalFixture(name: string): string {
  return readFileSync(
    new URL(`../../../tests/fixtures/setup-legacy/${name}`, import.meta.url),
    "utf8",
  );
}

function historicalV3Files(publicWorkflowSha: string): SetupFiles {
  const files = Object.fromEntries(
    buildCurrentV3SetupFiles(publicWorkflowSha).map(({ path, content }) => [path, content]),
  ) as SetupFiles;
  files[SETUP_FILE_PATHS[0]] = files[SETUP_FILE_PATHS[0]]!
    .replace(
      [
        "      source_kind:",
        "        description: Source kind for manual dispatch (issue or inline)",
        "        required: false",
        "      source_comment_id:",
        "        description: Source comment ID for manual reply",
        "        required: false",
        "      source_updated_at:",
        "        description: Timestamp of source comment",
        "        required: false",
        "      root_comment_id:",
        "        description: Root comment ID for manual reply thread",
        "        required: false",
      ].join("\n") + "\n",
      "",
    )
    .replace("  trusted-local-manual:\n", "  manual-or-trusted-local:\n")
    .replace(
      "      head_ref: ${{ inputs.head_ref || '' }}\n",
      "      head_ref: ${{ inputs.head_ref || github.event.pull_request.head.ref || '' }}\n",
    );
  files[SETUP_FILE_PATHS[1]] = files[SETUP_FILE_PATHS[1]]!.replace(
    '              "--body", "Remove generated ReviewSensei setup files; ' +
      'learnings and secrets remain untouched.",\n',
    '              "--body", "Remove the ReviewSensei workflow, cleanup workflow, ' +
      'and generated configuration. ReviewSensei learnings and repository secrets ' +
      'are left untouched.",\n',
  );
  return files;
}

describe("installation and migration events", () => {
  it.each([
    ["installation", "created", "repositories"],
    ["installation", "new_permissions_accepted", "repositories"],
    ["installation_repositories", "added", "repositories_added"],
  ])("selects every repository for %s.%s", (event, action, key) => {
    const parsed = parseVerifiedDelivery(body(payload(action, key)), event, "delivery-1", 12345);
    expect(parsed).toMatchObject({
      event,
      action,
      repositories: ["acme/one", "acme/two"],
      permissions: ALL_PERMISSIONS,
      suspended: false,
    });
    expect(deferInstallationSetup(parsed!)).toBe(true);
  });

  it("keeps a single selected repository on the webhook invocation", () => {
    const parsed = parseVerifiedDelivery(
      body(payload("created", "repositories", ["acme/one"])),
      "installation",
      "delivery-one",
      12345,
    );
    expect(deferInstallationSetup(parsed!)).toBe(false);
    expect(
      deferInstallationSetup({
        ...parsed!,
        permissions: { contents: "read" },
        repositories: ["acme/one", "acme/two"],
      }),
    ).toBe(false);
    expect(deferInstallationSetup({ ...parsed!, suspended: true })).toBe(false);
  });

  it("defers an installation whose repository list must be loaded", () => {
    const parsed = parseVerifiedDelivery(
      body(payload("created", "repositories", [])),
      "installation",
      "delivery-empty",
      12345,
    );
    expect(deferInstallationSetup(parsed!)).toBe(true);
  });

  it("accepts lifecycle delivery without a repository list for API fallback", () => {
    const parsed = parseVerifiedDelivery(
      body(payload("new_permissions_accepted", "repositories", [])),
      "installation",
      "delivery-fallback",
      12345,
    );
    expect(parsed).toMatchObject({
      event: "installation",
      action: "new_permissions_accepted",
      repository: null,
      repositories: [],
    });
  });

  it("keeps added-repository selection scoped to repositories_added", () => {
    expect(() =>
      parseVerifiedDelivery(
        body(payload("added", "repositories")),
        "installation_repositories",
        "delivery-added-scope",
        12345,
      ),
    ).toThrow(WebhookPayloadError);
  });

  it("ignores repository removals and suspended installations", async () => {
    const removed = parseVerifiedDelivery(
      body(payload("removed", "repositories_removed")),
      "installation_repositories",
      "delivery-2",
      12345,
    );
    expect(removed).not.toBeNull();
    expect(await new GitHubSetupService(env()).process(removed!)).toEqual([]);
    expect(
      await new GitHubSetupService(env()).process(delivery({ suspended: true })),
    ).toEqual([]);
  });

  it("reports missing setup permissions without calling GitHub", async () => {
    const fake = new FakeGitHub();
    const results = await serviceWith(fake).process(
      delivery({ permissions: { contents: "read" } }),
    );
    expect(results).toEqual([{ repository: "acme/widgets", status: "skipped_permissions" }]);
    expect(fake.installationToken).not.toHaveBeenCalled();
    expect(fake.requests).toEqual([]);
  });

  it.each([
    ["installation", "created"],
    ["installation", "new_permissions_accepted"],
    ["installation_repositories", "added"],
  ])("writes only the stable caller without release lookups on %s.%s", async (event, action) => {
    for (const settings of [
      { V6_WORKFLOW_TAG: undefined },
      { PUBLIC_WORKFLOW_TAG: "bad.lock", V6_WORKFLOW_TAG: "v6" },
      { V6_WORKFLOW_TAG: "v6", V6_STABLE_QUALIFICATION_ENABLED: "true" },
      { V6_WORKFLOW_TAG: "v6" },
    ]) {
      const fake = new FakeGitHub();
      fake.publicWorkflowSha.mockRejectedValue(new Error("offline"));
      const service = new GitHubSetupService({ ...env(), ...settings }, fake);
      expect(await service.process(delivery({ event, action }))).toMatchObject([{ status: "created" }]);
      const tree = fake.requests.find(r => r.path.endsWith("/git/trees"))?.body?.tree;
      expect(tree).toContainEqual(expect.objectContaining({ path: SETUP_FILE_PATHS[0], content: STABLE_CALLER }));
      expect(fake.publicWorkflowRuntimeShas).not.toHaveBeenCalled();
      expect(fake.publicWorkflowSha).not.toHaveBeenCalled();
      expect(fake.requests.every(r => r.path.startsWith("/repos/acme/widgets/") || r.path === "/repos/acme/widgets")).toBe(true);
    }
  });

  it.each([
    ["installation", "created"],
    ["installation", "new_permissions_accepted"],
    ["installation_repositories", "added"],
  ])("reconciles every selected repository for %s.%s", async (event, action) => {
    const fake = new FakeGitHub();
    const results = await serviceWith(fake).process(
      delivery({
        event,
        action,
        repository: "acme/one",
        repositories: ["acme/one", "acme/two"],
        permissions: { contents: "read" },
      }),
    );
    expect(results).toEqual([
      { repository: "acme/one", status: "skipped_permissions" },
      { repository: "acme/two", status: "skipped_permissions" },
    ]);
    expect(fake.installationToken).not.toHaveBeenCalled();
  });

  it("lists every selected installation repository when lifecycle payload omits them", async () => {
    const fake = new FakeGitHub();
    const results = await serviceWith(fake).process(
      delivery({ repository: null, repositories: [] }),
    );
    expect(results.map(({ repository }) => repository)).toEqual([
      "acme/one",
      "acme/two",
    ]);
    expect(fake.installationRepositories).toHaveBeenCalledWith(2468);
  });
});

describe("setup repository reconciliation", () => {
  it("creates a setup PR for an older client with no generated files", async () => {
    const fake = new FakeGitHub();
    const results = await serviceWith(fake).process(delivery());

    expect(results).toEqual([{ repository: "acme/widgets", status: "created", pull_request_number: 42 }]);
    expect(fake.publicWorkflowSha).not.toHaveBeenCalled();
    expect(fake.installationToken).toHaveBeenCalledWith(2468, "acme/widgets", {
      contents: "write",
      pull_requests: "write",
      workflows: "write",
    });
    const treeRequest = fake.requests.find(({ path }) => path.endsWith("/git/trees"));
    expect((treeRequest?.body?.tree as Array<{ path: string }>).map(({ path }) => path)).toEqual(
      SETUP_FILE_PATHS,
    );
    expect(fake.requests.find(({ method, path }) => method === "POST" && path.endsWith("/pulls"))?.body)
      .toMatchObject({ head: SETUP_BRANCH, base: "main" });
  });

  it("holds a canonical orphan even when only a legacy config exists", async () => {
    const fake = new FakeGitHub();
    fake.branchExists = true;
    fake.files = {
      ".github/workflows/review-sensei-review.yml": null,
      ".github/workflows/review-sensei-uninstall.yml": null,
      ".github/review-sensei/config.yml": [
        "# ReviewSensei setup version: 2",
        "setup_version: 2",
        "provider: ollama",
        "provider_mode: local",
        "base_url: http://127.0.0.1:11434/api",
        "cloud_base_url: https://ollama.com/api",
        "local_model: qwen3.5:4b",
        "cloud_model: deepseek-v4-flash:cloud",
        "",
      ].join("\n"),
    };

    expect(await serviceWith(fake).process(delivery())).toEqual([
      { repository: "acme/widgets", status: "held_setup_branch_conflict" },
    ]);
    expect(fake.requests.filter(r => r.path.includes("/contents/.github/review-sensei/config.yml"))).toHaveLength(1);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("does not overwrite a customer-owned deterministic branch", async () => {
    const fake = new FakeGitHub();
    fake.branchExists = true;
    fake.branchManaged = false;

    expect(await serviceWith(fake).process(delivery())).toEqual([
      { repository: "acme/widgets", status: "skipped_branch_conflict" },
    ]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("limits ordinary PR creation to the ref winner even if the PR immediately closes", async () => {
    const sharedRace = { refCreates: 0, pullCreates: 0, pullNumber: null, branchReady: false };
    const first = new FakeGitHub();
    const second = new FakeGitHub();
    first.sharedRace = sharedRace;
    second.sharedRace = sharedRace;
    // Neither delivery sees an open PR. In particular the losing delivery
    // must never POST even when the winner's proposal has already closed.
    for (const fake of [first, second]) {
      const request = fake.request.bind(fake);
      fake.request = async (method, path, token, data) => {
        const result = await request(method, path, token, data);
        if (path.includes("state=all")) return { status: 200, data: [] };
        if (method === "POST" && path.endsWith("/pulls")) sharedRace.pullNumber = null;
        return result;
      };
    }
    const [left, right] = await Promise.all([
      serviceWith(first).process(delivery()),
      serviceWith(second).process(delivery()),
    ]);
    expect(sharedRace.refCreates).toBe(2);
    expect(sharedRace.pullCreates).toBe(1);
    const statuses = [left[0]?.status, right[0]?.status].sort();
    expect(statuses).toEqual(["created", "held_setup_branch_conflict"]);
  });

  it("serializes ordinary proposals when the default branch advances between deliveries", async () => {
    const fake = new FakeGitHub();
    const request = fake.request.bind(fake);
    let advanced = false;
    fake.request = async (method, path, token, data) => {
      if (advanced && path.endsWith("/git/ref/heads/main")) {
        return { status: 200, data: { object: { sha: "e".repeat(40) } } };
      }
      if (method === "POST" && path.endsWith("/git/refs") && !advanced) {
        const response = await request(method, path, token, data);
        advanced = true;
        // Model only the winning ref as present. A second base-specific
        // name would be free and could otherwise open a duplicate PR.
        expect(await serviceWith(fake).process(delivery({ deliveryId: "next" })))
          .toMatchObject([{ status: "skipped_branch_conflict" }]);
        return response;
      }
      if (advanced && path.includes("/branches/")) {
        fake.branchExists = path.endsWith("/branches/" + encodeURIComponent(SETUP_BRANCH));
      }
      return request(method, path, token, data);
    };
    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "created" }]);
    expect(advanced).toBe(true);
    expect(mutationRequests(fake).filter(r => r.path.endsWith("/git/refs"))).toHaveLength(1);
    expect(mutationRequests(fake).filter(r => r.path.endsWith("/pulls"))).toHaveLength(1);
  });

  it("does not overwrite a branch created during the create-only ref race", async () => {
    const fake = new FakeGitHub();
    fake.refCollision = true;
    fake.branchManaged = false;

    expect(await serviceWith(fake).process(delivery())).toEqual([
      { repository: "acme/widgets", status: "skipped_branch_conflict" },
    ]);
    // The dangling tree and commit objects are unreferenced, the rejected ref
    // creation is the last mutation, and no pull request follows: the
    // customer's branch is left exactly as it was.
    expect(
      mutationRequests(fake).map(({ method, path }) => `${method} ${path}`),
    ).toEqual([
      "POST /repos/acme/widgets/git/trees",
      "POST /repos/acme/widgets/git/commits",
      "POST /repos/acme/widgets/git/refs",
    ]);
  });

  it("imports a customized retired configuration without writing it", async () => {
    // The retired configuration path is read once, when a setup pull request
    // is created, and translated into the generated root configuration, so an
    // operator's endpoint choice survives the cutover. The retired file
    // itself is never written or deleted here: that is the operator's merge
    // decision, and the generated uninstall workflow is the removal path.
    const fake = new FakeGitHub();
    fake.files[LEGACY_CONFIG_PATH] = [
      "# ReviewSensei setup version: 2",
      "setup_version: 2",
      "provider: ollama",
      "base_url: https://customer.example/api",
    ].join("\n");

    expect(await serviceWith(fake).process(delivery())).toEqual([
      { repository: "acme/widgets", status: "created", pull_request_number: 42 },
    ]);
    const reads = fake.requests.filter(
      ({ method, path }) =>
        method === "GET" && path.includes("/contents/.github/review-sensei/config.yml"),
    );
    expect(reads).toHaveLength(1);
    expect(
      fake.requests.some(
        ({ method, path }) =>
          method !== "GET" && path.includes("/contents/.github/review-sensei/config.yml"),
      ),
    ).toBe(false);
    const tree = fake.requests.find(({ path }) => path.endsWith("/git/trees"));
    const entries = tree?.body?.tree as Array<{ path: string; content: string }>;
    expect(entries.map(({ path }) => path)).toEqual(SETUP_FILE_PATHS);
    const config = entries.find(({ path }) => path === CONFIG_PATH)?.content ?? "";
    expect(config).toContain("# One-time import of the retired");
    expect(config).toContain("base_url: https://customer.example/api");
    const pullRequest = fake.requests.find(
      ({ method, path }) => method === "POST" && path.endsWith("/pulls"),
    );
    expect(String(pullRequest?.body?.body)).toContain(
      "carried these settings into `.reviewsensei.yml`: inference.backend, advanced.endpoint.base_url",
    );
  });

  it("touches no variables for any delivery", async () => {
    // Setup provisions no repository variables, so no delivery - current,
    // customized, or migrated - makes a variables request of any kind.
    const current = new FakeGitHub();
    current.files = Object.fromEntries(
      buildV6SetupFiles("v6-stable").map(({ path, content }) => [path, content]),
    );
    const previous = new FakeGitHub();
    previous.files = { ...current.files, [CONFIG_PATH]: historicalFixture("previous-generated-v5-full-config.yml") };
    const customized = new FakeGitHub();
    customized.files[SETUP_FILE_PATHS[0]] = "name: Customer ReviewSensei review\n";
    const absent = new FakeGitHub();

    for (const [setupState, fake, status] of [
      ["current", current, "skipped_current"],
      ["previous full config", previous, "skipped_current"],
      ["unknown", customized, "skipped_unknown_setup"],
      ["absent", absent, "created"],
    ] as const) {
      expect(await serviceWith(fake).process(delivery()), setupState).toEqual([
        { repository: "acme/widgets", status, ...(status === "created" ? { pull_request_number: 42 } : {}) },
      ]);
      expect(variableRequests(fake), setupState).toEqual([]);
    }
  });

  it.each(["pre-marker-worker-review.yml", "pre-marker-python-review.yml"])(
    "holds the released historical fixture %s",
    async (fixture) => {
      const fake = new FakeGitHub();
      fake.files = {
        ".github/workflows/review-sensei-review.yml": historicalFixture(fixture),
        ".github/workflows/review-sensei-uninstall.yml": null,
        ".github/review-sensei/config.yml": historicalFixture("pre-marker-config.yml"),
      };

      expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
      expect(mutationRequests(fake)).toEqual([]);
    },
  );

  it.each([
    ["v2-worker-review.yml", "v2-worker-uninstall.yml"],
    ["v2-python-review.yml", "v2-python-uninstall.yml"],
  ])("holds a complete cross-runtime v2 client %s", async (review, uninstall) => {
    const fake = new FakeGitHub();
    fake.files = {
      ".github/workflows/review-sensei-review.yml": historicalFixture(review),
      ".github/workflows/review-sensei-uninstall.yml": historicalFixture(uninstall),
      ".github/review-sensei/config.yml": historicalFixture("v2-config.yml"),
    };

    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("holds the released intermediate pre-marker setup", async () => {
    const fake = new FakeGitHub();
    fake.files = {
      ".github/workflows/review-sensei-review.yml": historicalFixture(
        "intermediate-pre-marker-worker-review.yml",
      ),
      ".github/workflows/review-sensei-uninstall.yml": historicalFixture(
        "intermediate-pre-marker-worker-uninstall.yml",
      ),
      ".github/review-sensei/config.yml": historicalFixture(
        "intermediate-pre-marker-config.yml",
      ),
    };

    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("holds a managed v3 setup with a stale public workflow SHA", async () => {
    const fake = new FakeGitHub();
    fake.files = Object.fromEntries(
      buildCurrentV3SetupFiles("c".repeat(40)).map(({ path, content }) => [path, content]),
    );

    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("holds a managed v4 setup following an older public tag", async () => {
    const fake = new FakeGitHub();
    fake.files = {
      [SETUP_FILE_PATHS[0]]: mergeFocusedV4WorkflowTemplate("old-v4"),
      [SETUP_FILE_PATHS[1]]: historicalV4UninstallWorkflow(),
      [SETUP_FILE_PATHS[2]]: null,
    };

    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("holds a released historical v4 file set with the shipped uninstall bytes", async () => {
    const fake = new FakeGitHub();
    fake.files = Object.fromEntries(
      buildHistoricalTaggedV4SetupFiles("old-v4").map(({ path, content }) => [path, content]),
    );

    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("preserves operator edits to the uninstall workflow and config on ordinary reinstall", async () => {
    for (const index of [1, 2]) {
      const fake = new FakeGitHub();
      const files = Object.fromEntries(
        buildSetupFiles(TAG).map(({ path, content }) => [path, content]),
      );
      const path = SETUP_FILE_PATHS[index]!;
      files[path] = `${files[path]!}\n# customer note\n`;
      fake.files = files;
      expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
      expect(mutationRequests(fake)).toEqual([]);
    }
  });

  it.each([
    ["sensei-only", senseiOnlyV5WorkflowTemplate],
    ["keyword-rescan", keywordRescanV5WorkflowTemplate],
    ["pre-recovery", preRecoveryV5WorkflowTemplate],
    ["original-run recovery", preparedRecoveryWorkflowTemplate],
  ] as const)("holds the %s v5 caller and recognizes operator edits", async (_, template) => {
    const fake = new FakeGitHub();
    fake.files = Object.fromEntries(buildSetupFiles(TAG).map(({ path, content }) => [path, content]));
    fake.files[SETUP_FILE_PATHS[0]] = template(TAG);
    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    fake.files[SETUP_FILE_PATHS[0]] += "# operator-owned edit\n";
    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_unknown_setup" }]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("holds a managed v5 setup following an older public tag", async () => {
    const fake = new FakeGitHub();
    fake.files = Object.fromEntries(
      buildSetupFiles("old-v4").map(({ path, content }) => [path, content]),
    );

    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("holds the released resolve-trigger caller for manual runner migration", async () => {
    const fake = new FakeGitHub();
    const files = Object.fromEntries(
      buildSetupFiles(TAG).map(({ path, content }) => [path, content]),
    );
    files[SETUP_FILE_PATHS[0]] = historicalFixture(
      "released-v4-resolve-trigger-runner-switch.yml",
    );
    expect(files[SETUP_FILE_PATHS[0]]).toBe(
      releasedRunnerSwitchV4WorkflowTemplate("v4"),
    );
    fake.files = files;

    expect(await serviceWith(fake).process(delivery())).toEqual([
      { repository: "acme/widgets", status: "skipped_runner_selection_unverified" },
    ]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("holds the released provider-parity v4 caller without resolve-trigger", async () => {
    const fake = new FakeGitHub();
    const files = Object.fromEntries(
      buildSetupFiles(TAG).map(({ path, content }) => [path, content]),
    );
    files[SETUP_FILE_PATHS[0]] = providerParityWorkflowTemplate(TAG);
    expect(files[SETUP_FILE_PATHS[0]]).not.toContain("resolve-trigger:");
    fake.files = files;

    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("holds the released provider-parity v4 caller with the reply default", async () => {
    const fake = new FakeGitHub();
    fake.files = Object.fromEntries(
      buildHistoricalProviderParityV4SetupFiles(TAG).map(({ path, content }) => [path, content]),
    );

    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("holds a released v3 setup with a stale public workflow SHA", async () => {
    const fake = new FakeGitHub();
    fake.files = historicalV3Files("c".repeat(40));
    expect(
      createHash("sha256")
        .update(fake.files[SETUP_FILE_PATHS[0]]!, "utf8")
        .digest("hex"),
    ).toBe("a693256f243dbeafc2910297375064b6133b7ace8f71b75712c72db43a6fafee");
    expect(
      createHash("sha256")
        .update(fake.files[SETUP_FILE_PATHS[1]]!, "utf8")
        .digest("hex"),
    ).toBe("fdf0b34c76cd8e0ec7330d307315f7579a4b1fac5a8c5c0cc5f627788c398df8");

    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("holds a released v4 caller that still reviews draft pull requests", async () => {
    const fake = new FakeGitHub();
    const files = Object.fromEntries(
      buildSetupFiles(TAG).map(({ path, content }) => [path, content]),
    );
    files[SETUP_FILE_PATHS[0]] = providerParityWorkflowBeforeDraftSkip(TAG);
    expect(files[SETUP_FILE_PATHS[0]]).not.toContain(
      "github.event.pull_request.draft != true",
    );
    fake.files = files;

    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("does not migrate an unreleased caller with an edited line", async () => {
    // Recognition is byte-exact: a caller that differs from the current and
    // from every released edition by even one line fails closed instead of
    // being adopted as managed.
    const fake = new FakeGitHub();
    const files = Object.fromEntries(
      buildSetupFiles(TAG).map(({ path, content }) => [path, content]),
    );
    const current = files[SETUP_FILE_PATHS[0]]!;
    const previous = current.replace("      issues: read\n", "");
    expect(previous).not.toBe(current);
    files[SETUP_FILE_PATHS[0]] = previous;
    fake.files = files;

    expect(await serviceWith(fake).process(delivery())).toEqual([
      { repository: "acme/widgets", status: "skipped_unknown_setup" },
    ]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("does not replace customized partial setup-v4 content", async () => {
    const fake = new FakeGitHub();
    const current = buildSetupFiles(TAG)[0].content;
    fake.files[".github/workflows/review-sensei-review.yml"] = current.replace(
      "name: ReviewSensei review",
      "name: Customer ReviewSensei review",
    );

    expect(await serviceWith(fake).process(delivery())).toEqual([
      { repository: "acme/widgets", status: "skipped_unknown_setup" },
    ]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("does not write when the stable caller is already current", async () => {
    const fake = new FakeGitHub();
    fake.files = Object.fromEntries(buildV6SetupFiles("v6-stable").map(({ path, content }) => [path, content]));
    expect(await serviceWith(fake).process(delivery())).toEqual([
      { repository: "acme/widgets", status: "skipped_current" },
    ]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("recognizes only the exact caller bytes, not a re-mentioned run-workflow reference", async () => {
    // Recognition is byte-exact against the rendered single-reference caller,
    // so a comment or duplicated `uses:` line mentioning the same reference
    // stays `unknown`: a mention must never be read as a live tag and
    // rewritten.
    const files = Object.fromEntries(
      buildV6SetupFiles("v6-stable").map(({ path, content }) => [path, content]),
    );
    const current = files[SETUP_FILE_PATHS[0]]!;
    const reference = `malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@v6-stable`;

    const currentFake = new FakeGitHub();
    currentFake.files = files;
    expect(await serviceWith(currentFake).process(delivery())).toEqual([
      { repository: "acme/widgets", status: "skipped_current" },
    ]);
    expect(mutationRequests(currentFake)).toEqual([]);

    for (const content of [
      `${current}# pinned via ${reference}\n`,
      `${current}      uses: ${reference}\n`,
    ]) {
      const fake = new FakeGitHub();
      fake.files = { ...files, [SETUP_FILE_PATHS[0]]: content };
      expect(await serviceWith(fake).process(delivery())).toEqual([
        { repository: "acme/widgets", status: "skipped_unknown_setup" },
      ]);
      expect(mutationRequests(fake)).toEqual([]);
    }
  });

  it("does not overwrite custom, malformed, or future setup", async () => {
    for (const content of [
      "name: Customer-owned workflow\n",
      "# ReviewSensei setup version: not-a-number\nname: ReviewSensei review\n",
      "# ReviewSensei setup version: 99\nname: ReviewSensei review\n",
      buildSetupFiles(TAG)[0].content.replaceAll(`@${TAG}`, "@v5.lock"),
    ]) {
      const fake = new FakeGitHub();
      fake.files[".github/workflows/review-sensei-review.yml"] = content;
      expect(await serviceWith(fake).process(delivery())).toEqual([
        { repository: "acme/widgets", status: "skipped_unknown_setup" },
      ]);
      expect(mutationRequests(fake)).toEqual([]);
    }
  });

  it.each([
    ["v3", "abc123abc123"], ["v4", "v4"], ["v5", "v4"], ["v5", "v5"], ["v5", "v6"], ["v5", "legacy-custom"],
  ])("reuses an open setup-%s proposal for %s at the same base before any mutation", async (version, suffix) => {
    const fake = new FakeGitHub();
    const proposal = (base: string, id = 101, target = "main") => ({
      number: 18, base: { ref: target }, head: { ref: "review-sensei/setup-" + version + "-" + base + "-" + suffix, repo: { id } },
    });
    fake.setupHistory = [proposal(BASE_SHA.slice(0, 12))];
    expect(await serviceWith(fake).process(delivery())).toMatchObject([
      { status: "skipped_pull_request_exists", pull_request_number: 18 },
    ]);
    expect(mutationRequests(fake)).toEqual([]);
    fake.setupHistory = [proposal("000000000000")];
    expect(await serviceWith(fake).process(delivery())).toMatchObject([
      { status: "skipped_pull_request_exists", pull_request_number: 18 },
    ]);
    expect(mutationRequests(fake)).toEqual([]);
    fake.setupHistory = [proposal("000000000000", 101, "other"), proposal(BASE_SHA.slice(0, 12), 102)];
    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "created" }]);
  });

  it.each(["github:\n  writes: true\n", "github: {writes: true}\n", "operator: custom\n", null])(
    "leaves potential legacy writers for fenced cutover (%s)", async config => {
      const fake = new FakeGitHub();
      fake.files[SETUP_FILE_PATHS[0]] = buildSetupFiles("v5")[0].content;
      fake.files[CONFIG_PATH] = config;
      fake.files[LEGACY_CONFIG_PATH] = "github_writes: true\n";
      expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
      expect(mutationRequests(fake)).toEqual([]);
    },
  );

  it("bounds ordinary setup scans to the default base and holds an incomplete result", async () => {
    const fake = new FakeGitHub();
    fake.setupHistoryTruncated = true;
    expect(await serviceWith(fake).process(delivery())).toMatchObject([
      { status: "skipped_open_pull_requests_incomplete" },
    ]);
    const scans = fake.requests.filter(r => r.path.includes("/pulls?state=open"));
    expect(scans).toHaveLength(5);
    expect(scans.every(r => new URL(r.path, "https://api.github.com").searchParams.get("base") === "main")).toBe(true);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it.each([true, false])("respects a closed ordinary draft on redelivery (branch retained: %s)", async retained => {
    const fake = new FakeGitHub();
    const service = new GitHubSetupService({
      ...env(),
      V6_WORKFLOW_REF: "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6",
    }, fake);
    expect(await service.process(delivery())).toMatchObject([{ status: "created" }]);
    const draft = fake.requests.find(r => r.method === "POST" && r.path.endsWith("/pulls"))?.body;
    expect(draft).toMatchObject({ draft: true });
    fake.earlierInstallationPullRequest = 42;
    fake.branchExists = retained;
    for (const action of ["new_permissions_accepted", "created"]) {
      fake.requests.length = 0;
      expect(await service.process(delivery({ action }))).toMatchObject([
        { status: "skipped_pull_request_exists", pull_request_number: 42 },
      ]);
      const history = fake.requests.find(r => r.path.includes("state=all"));
      expect(new URLSearchParams(history?.path.split("?")[1]).get("head")).toBe("acme:" + draft?.head);
      expect(mutationRequests(fake)).toEqual([]);
    }
  });

  it("honors a proposal closed during redelivery using a single history snapshot", async () => {
    const fake = new FakeGitHub();
    fake.branchExists = true;
    fake.existingPullRequest = 42;
    const request = fake.request.bind(fake);
    fake.request = async (method, path, token, data) => {
      const result = await request(method, path, token, data);
      if (path.includes("/pulls?head=")) {
        fake.existingPullRequest = null;
        fake.earlierInstallationPullRequest = 42;
      }
      return result;
    };
    expect(await serviceWith(fake).process(delivery())).toMatchObject([
      { status: "skipped_pull_request_exists", pull_request_number: 42 },
    ]);
    const reads = fake.requests.filter(r => r.path.includes("/pulls?head="));
    expect(reads).toHaveLength(1);
    expect(reads[0].path).toContain("state=all");
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("reuses an existing setup pull request after refreshing absent setup", async () => {
    const fake = new FakeGitHub();
    fake.existingPullRequest = 17;
    expect(await serviceWith(fake).process(delivery())).toEqual([
      { repository: "acme/widgets", status: "skipped_pull_request_exists", pull_request_number: 17 },
    ]);
    expect(fake.requests.some(({ path }) => path.includes("/contents/"))).toBe(true);
    expect(mutationRequests(fake)).toEqual([]);
  });
});

describe("v6 onboarding for post-cutover installation events", () => {
  async function verifiedSetup(installationId = 2468, createdAt = "2026-11-28T12:00:00Z") {
    const payload = {
      action: "created",
      installation: { id: installationId, created_at: createdAt, permissions: ALL_PERMISSIONS },
      repositories: [{ id: 101, full_name: "acme/widgets" }],
    };
    const installationBody = JSON.stringify(payload);
    const runtime = { ...env(), REVIEWSENSEI_SIGNING_KEY: "fixture-signing-key", V6_NEW_INSTALL_ONBOARDING: JSON.stringify({
      app_id: 12345, setup_enabled: true, start_at: "2026-11-28T11:00:00Z",
      tag_object: "c".repeat(40), source_sha: "d".repeat(40), activations: [],
      stable_release: { tag_object: "e".repeat(40), source_sha: "f".repeat(40) },
    }) };
    const initial = parseVerifiedDelivery(body(payload), "installation", "delivery-1", 12345)!;
    const onboarding = await attestInstallDelivery(runtime, initial, body(payload), Date.parse("2026-11-28T14:00:00Z"));
    return { runtime, initial: { ...initial, onboarding }, installationBody };
  }

  it.each(["review-sensei/setup-v5-install-2468-v6-stable", "review-sensei/setup-v6-2468-stable", "review-sensei/setup-v6-2468"])(
    "preserves a closed proposal on %s after switching enrollment mode", async formerHead => {
      const { runtime, initial } = await verifiedSetup();
      const fake = new FakeGitHub();
      const request = fake.request.bind(fake);
      fake.request = async (method, path, token, data) => {
        const query = new URL(path, "https://api.github.com").searchParams;
        if (query.get("state") === "all" && query.get("head") === "acme:" + formerHead) {
          return { status: 200, data: [{ number: 47, state: "closed", base: { ref: "old-main" } }] };
        }
        return request(method, path, token, data);
      };
      const enrolling = formerHead === "review-sensei/setup-v5-install-2468-v6-stable";
      const service = new GitHubSetupService(enrolling ? runtime : env(), fake);
      const event = enrolling ? initial : delivery({ action: "new_permissions_accepted" });
      expect(await service.process(event)).toMatchObject([
        { status: "skipped_pull_request_exists", pull_request_number: 47 },
      ]);
      expect(mutationRequests(fake)).toEqual([]);
    },
  );

  it.each(["enrolled-first", "ordinary-first"] as const)(
    "serializes overlapping ordinary and enrolled deliveries on the shared ref (%s)",
    async winner => {
      const { runtime, initial } = await verifiedSetup();
      const winnerApi = new FakeGitHub();
      const loserApi = new FakeGitHub();
      const winnerService = new GitHubSetupService(winner === "enrolled-first" ? runtime : env(), winnerApi);
      const loserService = new GitHubSetupService(winner === "enrolled-first" ? env() : runtime, loserApi);
      const winnerEvent = winner === "enrolled-first" ? initial : delivery({ action: "new_permissions_accepted" });
      const loserEvent = winner === "enrolled-first" ? delivery({ action: "new_permissions_accepted" }) : initial;
      const request = winnerApi.request.bind(winnerApi);
      let interleaved = false;
      winnerApi.request = async (method, path, token, data) => {
        if (method === "POST" && path.endsWith("/pulls")) {
          interleaved = true;
          const entries = winnerApi.requests.find(r => r.path.endsWith("/git/trees"))?.body?.tree as Array<{path: string; content: string}>;
          loserApi.branchFiles = Object.fromEntries(entries.map(file => [file.path, file.content]));
          loserApi.refCollision = true;
          const loserResult = await loserService.process(loserEvent);
          expect(loserResult).toMatchObject([
            {
              status: winner === "enrolled-first" ? "skipped_branch_conflict" : "held_enrollment_branch_conflict",
            },
          ]);
          expect(mutationRequests(loserApi).filter(r => r.path.endsWith("/pulls"))).toHaveLength(0);
        }
        return request(method, path, token, data);
      };
      expect(await winnerService.process(winnerEvent)).toMatchObject([{ status: "created" }]);
      expect(interleaved).toBe(true);
      expect(mutationRequests(winnerApi).find(r => r.path.endsWith("/git/refs"))?.body?.ref)
        .toBe("refs/heads/" + SETUP_BRANCH);
      expect(mutationRequests(winnerApi).find(r => r.path.endsWith("/pulls"))?.body?.head)
        .toBe(SETUP_BRANCH);
    },
  );

  it("generates a v6 proposal for a fresh install and a cleaned-up reinstall", async () => {
    for (const installationId of [2468, 2469]) {
      const { runtime, initial } = await verifiedSetup(installationId);
      expect(initial.onboarding?.repositoryIds).toEqual([101]);
      const fake = new FakeGitHub();
      fake.liveInstallationId = installationId;
      expect(await new GitHubSetupService(runtime, fake).process(initial)).toMatchObject([{ status: "created" }]);
      const tree = fake.requests.find(({ path }) => path.endsWith("/git/trees"))?.body?.tree as Array<{path: string; content: string}>;
      const workflow = tree.find(({ path }) => path === SETUP_FILE_PATHS[0])?.content;
      expect(tree.find(({ path }) => path === CONFIG_PATH)?.content).toBe(currentConfigFile("v6"));
      expect(workflow).toContain("malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@v6");
      expect(workflow).toContain("# ReviewSensei v6 installation ID: " + installationId);
      expect(fake.requests.find(({ path, method }) => method === "POST" && path.endsWith("/pulls"))?.body)
        .toMatchObject({ head: "review-sensei/setup-v6-" + installationId + "-stable" });
    }
  });

  it("replaces only a recognized v5 caller after a reinstall, leaving customer files byte-for-byte", async () => {
    const { runtime, initial } = await verifiedSetup(2469);
    const fake = new FakeGitHub();
    fake.liveInstallationId = 2469;
    fake.files[SETUP_FILE_PATHS[0]] = buildSetupFiles("v5")[0].content;
    fake.files[SETUP_FILE_PATHS[1]] = "name: Customer cleanup workflow\n";
    fake.files[CONFIG_PATH] = "github:\n  writes: true\n";
    expect(await new GitHubSetupService(runtime, fake).process(initial)).toMatchObject([{ status: "created" }]);
    const tree = fake.requests.find(({ path }) => path.endsWith("/git/trees"))?.body?.tree as Array<{path: string; content: string}>;
    expect(tree.map(file => file.path)).toEqual([SETUP_FILE_PATHS[0]]);
    expect(tree[0]?.content).toContain("review-sensei-v6.yml@v6-stable");
    const pull = fake.requests.find(({ path, method }) => method === "POST" && path.endsWith("/pulls"));
    expect(pull?.body?.draft).toBe(true);
    expect(pull?.body?.body).toContain("confirm the promoted release matches the enrollment pin");
    expect(fake.publicWorkflowRuntimeShas).not.toHaveBeenCalled();
  });

  it("holds for customized callers, competing setup PRs, and incomplete open-PR reads", async () => {
    const { runtime, initial } = await verifiedSetup();
    for (const [state, expectedStatus] of [
      ["custom caller", "skipped_unknown_setup"],
      ["competing PR", "skipped_unknown_setup"],
      ["truncated", "skipped_open_pull_requests_incomplete"],
    ] as const) {
      const fake = new FakeGitHub();
      fake.files[SETUP_FILE_PATHS[0]] = state === "custom caller" ? "name: Customer-owned workflow\n" : null;
      fake.setupHistoryTruncated = state === "truncated";
      fake.setupHistory = state !== "competing PR" ? [] : [{
        state: "open", base: { ref: "main" },
        head: { ref: "review-sensei/setup-v5-000000000000-v5", repo: { id: 101 } },
      }];
      expect(await new GitHubSetupService(runtime, fake).process(initial)).toEqual([
        { repository: "acme/widgets", status: expectedStatus },
      ]);
      expect(mutationRequests(fake)).toEqual([]);
    }
  });

  it("paginates busy open-PR lists up to a definitive result and holds incomplete or failed reads", async () => {
    const { runtime, initial } = await verifiedSetup();
    const ordinaryPr = (n: number) => ({
      state: "open",
      head: { ref: `feature/pr-${n}`, repo: { id: 101 } },
    });

    // 30 ordinary open PRs on page 1 -> succeeds
    {
      const fake = new FakeGitHub();
      fake.setupHistoryPages.set(1, {
        data: Array.from({ length: 30 }, (_, i) => ordinaryPr(i + 1)),
        hasNextPage: false,
      });
      expect(await new GitHubSetupService(runtime, fake).process(initial)).toMatchObject([{ status: "created" }]);
    }

    // 101+ ordinary open PRs across pages 1 and 2 -> succeeds
    {
      const fake = new FakeGitHub();
      fake.setupHistoryPages.set(1, {
        data: Array.from({ length: 100 }, (_, i) => ordinaryPr(i + 1)),
        hasNextPage: true,
      });
      fake.setupHistoryPages.set(2, {
        data: [ordinaryPr(101), ordinaryPr(102)],
        hasNextPage: false,
      });
      expect(await new GitHubSetupService(runtime, fake).process(initial)).toMatchObject([{ status: "created" }]);
      expect(fake.requests.filter(({ path }) => path.includes("/pulls?state=open")).length).toBe(2);
    }

    // Competing setup PR on page 2 -> skipped_unknown_setup with zero mutations
    {
      const fake = new FakeGitHub();
      fake.setupHistoryPages.set(1, {
        data: Array.from({ length: 100 }, (_, i) => ordinaryPr(i + 1)),
        hasNextPage: true,
      });
      fake.setupHistoryPages.set(2, {
        data: [
          ordinaryPr(101),
          { state: "open", base: { ref: "main" }, head: { ref: "review-sensei/setup-v5-000000000000-v5", repo: { id: 101 } } },
        ],
        hasNextPage: false,
      });
      expect(await new GitHubSetupService(runtime, fake).process(initial)).toEqual([
        { repository: "acme/widgets", status: "skipped_unknown_setup" },
      ]);
      expect(mutationRequests(fake)).toEqual([]);
    }

    // Exceeds scan bound (5 full pages with hasNextPage=true) -> skipped_open_pull_requests_incomplete
    {
      const fake = new FakeGitHub();
      for (let page = 1; page <= 5; page += 1) {
        fake.setupHistoryPages.set(page, {
          data: Array.from({ length: 100 }, (_, i) => ordinaryPr((page - 1) * 100 + i + 1)),
          hasNextPage: true,
        });
      }
      expect(await new GitHubSetupService(runtime, fake).process(initial)).toEqual([
        { repository: "acme/widgets", status: "skipped_open_pull_requests_incomplete" },
      ]);
      expect(mutationRequests(fake)).toEqual([]);
    }

    // Failed read on page 2 -> fails closed with zero mutations
    {
      const fake = new FakeGitHub();
      fake.setupHistoryPages.set(1, {
        data: Array.from({ length: 100 }, (_, i) => ordinaryPr(i + 1)),
        hasNextPage: true,
      });
      fake.setupHistoryPages.set(2, { data: [], status: 500 });
      await expect(new GitHubSetupService(runtime, fake).process(initial)).rejects.toThrow("github_request_transient_500");
      expect(mutationRequests(fake)).toEqual([]);
    }
  });

  it("refuses stale installation IDs, repositories added since the event, and fork repositories", async () => {
    const { runtime, initial } = await verifiedSetup();
    for (const change of [
      { installation: 2469, repository: 101, fork: false },
      { installation: 2468, repository: 101, fork: false, liveCreatedAt: "2026-11-28T13:00:00Z" },
      { installation: 2468, repository: 102, fork: false },
      { installation: 2468, repository: 101, fork: true },
    ]) {
      const fake = new FakeGitHub();
      fake.repositoryId = change.repository;
      fake.fork = change.fork;
      fake.liveInstallationId = change.installation;
      if (change.liveCreatedAt) fake.liveInstallationCreatedAt = Date.parse(change.liveCreatedAt);
      expect(await new GitHubSetupService(runtime, fake).process(initial)).toEqual([
        { repository: "acme/widgets", status: "skipped_v6_enrollment_required" },
      ]);
      expect(mutationRequests(fake)).toEqual([]);
      expect(fake.publicWorkflowRuntimeShas).not.toHaveBeenCalled();
    }
  });

  it("allows only the attested writer when a permission update overlaps setup", async () => {
    const { runtime, initial } = await verifiedSetup();
    const fake = new FakeGitHub();
    const service = new GitHubSetupService(runtime, fake);
    const request = fake.request.bind(fake);
    let interleaved = false;
    fake.request = async (method, path, token, data) => {
      if (!interleaved && method === "POST" && path.endsWith("/git/refs")) {
        interleaved = true;
        const next = { ...initial, action: "new_permissions_accepted", onboarding: undefined };
        expect(await service.process(next)).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
      }
      return request(method, path, token, data);
    };
    expect(await service.process(initial)).toMatchObject([{ status: "created" }]);
    expect(interleaved).toBe(true);
    expect(mutationRequests(fake).filter(r => r.path.endsWith("/git/refs"))).toHaveLength(1);
    expect(mutationRequests(fake).filter(r => r.path.endsWith("/pulls"))).toHaveLength(1);
    expect(JSON.stringify(mutationRequests(fake))).toContain("ReviewSensei v6 enrollment receipt");
  });

  it("opens fresh ordinary installs ready and enrolled installs in draft", async () => {
    const { runtime, initial } = await verifiedSetup();
    for (const [settings, event] of [[runtime, initial], [env(), delivery()]] as const) {
      const fake = new FakeGitHub();
      const service = new GitHubSetupService(settings, fake);
      expect(await service.process(event)).toMatchObject([{ status: "created" }]);
      const pull = fake.requests.find(r => r.method === "POST" && r.path.endsWith("/pulls"));
      expect(pull?.body?.draft).toBe(event.onboarding ? true : undefined);
      expect(pull?.body?.body).toContain("review-sensei-v6.yml@v6-stable");
      expect(fake.publicWorkflowRuntimeShas).not.toHaveBeenCalled();
    }
  });

  it("keeps ordinary setup off existing v5 callers while allowing verified enrollment drafts", async () => {
    const { runtime, initial } = await verifiedSetup();
    const ordinaryFake = new FakeGitHub();
    ordinaryFake.files = Object.fromEntries(buildSetupFiles("v5").map(file => [file.path, file.content]));
    expect(await new GitHubSetupService(env(), ordinaryFake).process(delivery()))
      .toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(ordinaryFake)).toEqual([]);

    const enrolledFake = new FakeGitHub();
    enrolledFake.files = Object.fromEntries(buildSetupFiles("v5").map(file => [file.path, file.content]));
    expect(await new GitHubSetupService(runtime, enrolledFake).process(initial))
      .toMatchObject([{ status: "created" }]);
    const pull = enrolledFake.requests.find(r => r.method === "POST" && r.path.endsWith("/pulls"));
    expect(pull?.body?.draft).toBe(true);
  });

  it("reserves receipt-mode setup for the authenticated installation selection", async () => {
    const { runtime, initial } = await verifiedSetup(2468, "2026-11-28T10:59:59Z");
    expect(initial.onboarding).toBeUndefined();
    for (const delivery of [
      initial,
      { ...initial, action: "new_permissions_accepted" },
      { ...initial, event: "installation_repositories", action: "added" },
    ]) {
      const fake = new FakeGitHub();
      const service = new GitHubSetupService(runtime, fake);
      expect(await service.process(delivery)).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
      expect(mutationRequests(fake)).toEqual([]);
      expect(fake.publicWorkflowRuntimeShas).not.toHaveBeenCalled();
      expect(fake.installationGenerationMatches).not.toHaveBeenCalled();
    }
  });

  it.each(["", "-stable"])("respects an open receipt proposal on permission updates (%s)", async suffix => {
    const { runtime, initial } = await verifiedSetup();
    const fake = new FakeGitHub();
    const service = new GitHubSetupService(runtime, fake);
    expect(await service.process(initial)).toMatchObject([{ status: "created" }]);
    const branch = "review-sensei/setup-v6-2468" + suffix;
    const request = fake.request.bind(fake);
    let observedOpen = false;
    fake.request = async (method, path, token, data) => {
      const query = new URL(path, "https://api.github.com").searchParams;
      if (query.get("head") === "acme:" + branch && query.get("state") === "all" && !query.has("base")) {
        observedOpen = true;
        return { status: 200, data: [{ number: 42, state: "open", base: { ref: "main" } }] };
      }
      return request(method, path, token, data);
    };
    fake.setupHistory = [{ number: 42, base: { ref: "main" }, head: { ref: branch, repo: { id: 101 } } }];
    const update = { ...initial, action: "new_permissions_accepted", onboarding: undefined };
    for (const config of [runtime, env()]) {
      fake.requests.length = 0;
      expect(await new GitHubSetupService(config, fake).process(update)).toMatchObject([
        { status: "skipped_pull_request_exists", pull_request_number: 42 },
      ]);
      if (config === runtime) expect(observedOpen).toBe(true);
      expect(mutationRequests(fake)).toEqual([]);
    }
  });

  it.each(["", "-stable"])("ignores a receipt PR targeting a former default branch (%s)", async suffix => {
    const fake = new FakeGitHub();
    fake.setupHistory = [{
      number: 17, base: { ref: "old-main" },
      head: { ref: "review-sensei/setup-v6-2468" + suffix, repo: { id: 101 } },
    }];
    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "created" }]);
    const pull = fake.requests.find(r => r.method === "POST" && r.path.endsWith("/pulls"));
    expect(pull?.body).toMatchObject({ head: SETUP_BRANCH, base: "main" });
  });

  it("reuses a prior proposal on original redelivery even with all files and branches removed", async () => {
    const { runtime, initial } = await verifiedSetup();
    const fake = new FakeGitHub();
    const service = new GitHubSetupService(runtime, fake);
    expect(await service.process(initial)).toMatchObject([{ status: "created" }]);
    fake.earlierInstallationPullRequest = 42;
    fake.requests.length = 0;
    expect(await service.process(initial)).toEqual([
      { repository: "acme/widgets", status: "skipped_pull_request_exists", pull_request_number: 42 },
    ]);
    expect(mutationRequests(fake)).toEqual([]);
    expect(fake.requests[1]?.path).toContain("state=all");
  });

  it("retries past a legacy branch without overwriting it and respects prior legacy PRs", async () => {
    const { runtime, initial } = await verifiedSetup();
    const legacy = "review-sensei/setup-v6-2468";
    for (const hasPriorPr of [false, true]) {
      const fake = new FakeGitHub();
      const request = fake.request.bind(fake);
      fake.branchFiles[SETUP_FILE_PATHS[0]] = buildV6SetupFiles("v6")[0].content;
      fake.request = async (method, path, token, data) => {
        fake.branchExists = path.endsWith("/branches/" + encodeURIComponent(legacy));
        if (path.includes("state=all")) {
          fake.earlierInstallationPullRequest = hasPriorPr &&
            new URL(path, "https://api.github.com").searchParams.get("head") === "acme:" + legacy ? 29 : null;
        }
        return request(method, path, token, data);
      };
      const result = await new GitHubSetupService(runtime, fake).process(initial);
      if (hasPriorPr) {
        expect(result).toMatchObject([{ status: "skipped_pull_request_exists", pull_request_number: 29 }]);
        expect(mutationRequests(fake)).toEqual([]);
      } else {
        expect(result).toMatchObject([{ status: "created" }]);
        expect(fake.requests.find(r => r.path.endsWith("/git/refs"))?.body?.ref).toBe("refs/heads/" + legacy + "-stable");
        expect(fake.requests.find(r => r.path.endsWith("/pulls"))?.body?.head).toBe(legacy + "-stable");
        expect(JSON.stringify(mutationRequests(fake))).toContain("review-sensei-v6.yml@v6-stable");
      }
    }
  });

  it.each(["", "-stable"])("enrollment respects the reserved ref on a former default branch (%s)", async suffix => {
    const { runtime, initial } = await verifiedSetup();
    const fake = new FakeGitHub();
    const branch = "review-sensei/setup-v6-2468" + suffix;
    const prior = { number: 19, state: "open", base: { ref: "old-main" }, head: { ref: branch, repo: { id: 101 } } };
    fake.setupHistory = [prior];
    const request = fake.request.bind(fake);
    fake.request = async (method, path, token, data) => {
      if (path.includes("/branches/")) fake.branchExists = path.endsWith("/branches/" + encodeURIComponent(branch));
      const query = new URL(path, "https://api.github.com").searchParams;
      if (query.get("head") === "acme:" + branch && query.get("state") !== "closed") {
        return { status: 200, data: query.get("base") === "main" ? [] : [prior] };
      }
      return request(method, path, token, data);
    };
    const result = await new GitHubSetupService(runtime, fake).process(initial);
    if (suffix === "-stable") {
      expect(result).toMatchObject([{ status: "held_enrollment_branch_conflict" }]);
      expect(mutationRequests(fake)).toEqual([]);
      return;
    }
    expect(result).toMatchObject([{ status: "created" }]);
    expect(fake.requests.find(r => r.method === "POST" && r.path.endsWith("/pulls"))?.body)
      .toMatchObject({ base: "main", draft: true });
  });

  it("serializes two enrollment deliveries across a default branch advance", async () => {
    const { runtime, initial } = await verifiedSetup();
    const fake = new FakeGitHub();
    const service = new GitHubSetupService(runtime, fake);
    const request = fake.request.bind(fake);
    let advanced = false;
    fake.request = async (method, path, token, data) => {
      if (advanced && path.endsWith("/git/ref/heads/main")) {
        return { status: 200, data: { object: { sha: "e".repeat(40) } } };
      }
      if (method === "POST" && path.endsWith("/git/refs") && !advanced) {
        const response = await request(method, path, token, data);
        advanced = true;
        fake.branchExists = true;
        // First ref exists but its PR does not. The second run reads a new
        // default head and cannot reuse the original parent or reserve another ref.
        expect(await service.process(initial)).toMatchObject([{ status: "held_enrollment_branch_conflict" }]);
        return response;
      }
      return request(method, path, token, data);
    };
    expect(await service.process(initial)).toMatchObject([{ status: "created" }]);
    expect(advanced).toBe(true);
    expect(mutationRequests(fake).filter(r => r.path.endsWith("/git/refs"))).toHaveLength(1);
    expect(mutationRequests(fake).filter(r => r.path.endsWith("/pulls"))).toHaveLength(1);
    fake.requests.length = 0;
    fake.earlierInstallationPullRequest = 42;
    expect(await service.process(initial)).toMatchObject([{ status: "skipped_pull_request_exists", pull_request_number: 42 }]);
    expect(mutationRequests(fake)).toEqual([]);
    expect(fake.requests.some(r => r.path.includes("setup-v6-2468-stable&state=all"))).toBe(true);
  });

  it.each([false, true])("does not acquire enrollment PR ownership from identical bytes, ref collision=%s", async collision => {
    const { runtime, initial } = await verifiedSetup();
    const owner = new FakeGitHub();
    const peer = new FakeGitHub();
    const request = owner.request.bind(owner);
    const service = new GitHubSetupService(runtime, peer);
    let interleaved = false;
    owner.request = async (method, path, token, data) => {
      if (method === "POST" && path.endsWith("/pulls")) {
        interleaved = true;
        const entries = owner.requests.find(r => r.path.endsWith("/git/trees"))?.body?.tree as Array<{path: string; content: string}>;
        peer.branchFiles = Object.fromEntries(entries.map(file => [file.path, file.content]));
        peer.refCollision = collision;
        peer.branchExists = !collision;
        expect(await service.process(initial)).toMatchObject([{ status: "held_enrollment_branch_conflict" }]);
      }
      return request(method, path, token, data);
    };
    expect(await new GitHubSetupService(runtime, owner).process(initial)).toMatchObject([{ status: "created" }]);
    expect(interleaved).toBe(true);
    peer.earlierInstallationPullRequest = 42;
    expect(await service.process(initial)).toMatchObject([{ status: "skipped_pull_request_exists" }]);
    expect(mutationRequests(peer).filter(r => r.path.endsWith("/pulls"))).toHaveLength(0);
  });

  it("holds an orphaned ref until an operator releases the stale reservation", async () => {
    const { runtime, initial } = await verifiedSetup();
    const fake = new FakeGitHub();
    const service = new GitHubSetupService(runtime, fake);
    const request = fake.request.bind(fake);
    fake.branchExists = true;
    fake.request = async (method, path, token, data) => {
      if (path.endsWith("/git/ref/heads/main")) return { status: 200, data: { object: { sha: "e".repeat(40) } } };
      return request(method, path, token, data);
    };
    expect(await service.process(initial)).toMatchObject([{ status: "held_enrollment_branch_conflict" }]);
    expect(mutationRequests(fake)).toEqual([]);
    fake.branchExists = false;
    expect(await service.process(initial)).toMatchObject([{ status: "created" }]);
    expect(fake.requests.find(r => r.path.endsWith("/git/commits"))?.body?.parents).toEqual(["e".repeat(40)]);
  });

  it.each([400, 403, 422])("holds a rejected draft without retrying as ready (%s)", async status => {
    const { runtime, initial } = await verifiedSetup();
    const fake = new FakeGitHub();
    const request = fake.request.bind(fake);
    const log = vi.spyOn(console, "info").mockImplementation(() => {});
    const attempts: unknown[] = [];
    fake.request = async (method, path, token, data) => {
      if (method === "POST" && path.endsWith("/pulls")) {
        attempts.push(data);
        return { status, data: { message: "draft unavailable" } };
      }
      return request(method, path, token, data);
    };
    try {
      expect(await new GitHubSetupService(runtime, fake).process(initial))
        .toMatchObject([{ status: "held_draft_creation_rejected" }]);
      expect(log).toHaveBeenCalledWith("github_setup_held", {
        delivery_id: initial.deliveryId, reason: "held_draft_creation_rejected",
      });
      expect(attempts).toEqual([expect.objectContaining({ draft: true })]);
    } finally {
      log.mockRestore();
    }
  });

  it("uses stable without resolving an enrollment tag during setup", async () => {
    const { runtime, initial } = await verifiedSetup();
    const fake = new FakeGitHub();
    expect(await new GitHubSetupService(runtime, fake).process(initial)).toMatchObject([{ status: "created" }]);
    expect(fake.publicWorkflowRuntimeShas).not.toHaveBeenCalled();
    expect(JSON.stringify(mutationRequests(fake))).toContain("review-sensei-v6.yml@v6-stable");
  });

  it("holds new enrollments with a source-only policy before creating a proposal", async () => {
    const { runtime, initial, installationBody } = await verifiedSetup();
    const policy = JSON.parse(runtime.V6_NEW_INSTALL_ONBOARDING);
    delete policy.stable_release;
    runtime.V6_NEW_INSTALL_ONBOARDING = JSON.stringify(policy);
    await expect(attestInstallDelivery(runtime, initial, body(JSON.parse(installationBody)), Date.parse("2026-11-28T14:00:00Z")))
      .rejects.toThrow("v6_onboarding_paused");
    const fake = new FakeGitHub();
    await expect(new GitHubSetupService(runtime, fake).process(initial)).rejects.toThrow();
    expect(fake.installationToken).not.toHaveBeenCalled();
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("holds a signed retry when setup is paused and refuses when the approved ref has changed", async () => {
    const { runtime, initial } = await verifiedSetup();
    const policy = JSON.parse(runtime.V6_NEW_INSTALL_ONBOARDING);
    for (const [change, expectedError] of [
      [{ setup_enabled: false }, "v6_onboarding_paused"],
      [{ stable_release: { ...policy.stable_release, tag_object: "7".repeat(40) } }, "configuration_unavailable"],
    ] as const) {
      const fake = new FakeGitHub();
      const paused = { ...runtime, V6_NEW_INSTALL_ONBOARDING: JSON.stringify({ ...policy, ...change }) };
      await expect(new GitHubSetupService(paused, fake).process(initial)).rejects.toThrow(expectedError);
      expect(fake.installationToken).not.toHaveBeenCalled();
    }
  });

  it("holds post-cutoff installs while paused without v5 fallback, and creates at most one setup PR on resume and redelivery", async () => {
    const { runtime } = await verifiedSetup();
    const now = vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-11-28T14:00:00Z"));
    const fake = new FakeGitHub();
    fake.repositoryIds.set("/repos/acme/one", 101);
    fake.repositoryIds.set("/repos/acme/two", 102);
    const request = vi.spyOn(GitHubApi.prototype, "request").mockImplementation(fake.request.bind(fake));
    const setupToken = vi.spyOn(GitHubApi.prototype, "installationToken").mockImplementation(fake.installationToken);
    const legacyTag = vi.spyOn(GitHubApi.prototype, "publicWorkflowSha").mockResolvedValue(SHA);
    const workflowRuntime = vi.spyOn(GitHubApi.prototype, "publicWorkflowRuntimeShas").mockImplementation(fake.publicWorkflowRuntimeShas);
    const generation = vi.spyOn(GitHubApi.prototype, "installationGenerationMatches").mockImplementation(fake.installationGenerationMatches);
    const view = vi.spyOn(GitHubApi.prototype, "installationSetupView").mockResolvedValue({
      permissions: ALL_PERMISSIONS,
      repositories: ["acme/one", "acme/two"],
    });
    const sendWebhook = async (config: WorkerEnv, repositories: Array<{ id: number; full_name: string }>, deliveryId: string) => {
      const event = JSON.stringify({
        action: "created",
        installation: { id: 2468, created_at: "2026-11-28T12:00:00Z", permissions: ALL_PERMISSIONS },
        repositories,
      });
      const tasks: Promise<unknown>[] = [];
      const ctx = { waitUntil: (task: Promise<unknown>) => tasks.push(task) };
      const selfConfig: WorkerEnv = {
        ...config,
        SELF: { fetch: async (url, init) => worker.fetch(new Request(url, init), selfConfig, ctx) },
      };
      const res = await worker.fetch(new Request("https://github.reviewsensei.dev/github/webhook", {
        method: "POST",
        headers: {
          "content-length": String(Buffer.byteLength(event)),
          "x-github-event": "installation",
          "x-github-delivery": deliveryId,
          "x-hub-signature-256": "sha256=" + createHmac("sha256", config.GITHUB_APP_WEBHOOK_SECRET).update(event).digest("hex"),
        },
        body: event,
      }), selfConfig, ctx);
      for (const task of tasks) await task;
      return res;
    };
    try {
      const policy = JSON.parse(runtime.V6_NEW_INSTALL_ONBOARDING);
      const pausedConfig: WorkerEnv = {
        ...runtime,
        V6_NEW_INSTALL_ONBOARDING: JSON.stringify({ ...policy, setup_enabled: false }),
      };
      for (const repos of [
        [{ id: 101, full_name: "acme/one" }],
        [{ id: 101, full_name: "acme/one" }, { id: 102, full_name: "acme/two" }],
      ]) {
        const res = await sendWebhook(pausedConfig, repos, "delivery-paused");
        expect(res.status).toBe(202);
        expect(await res.json()).toEqual({ accepted: true, held: true, reason: "v6_onboarding_paused" });
      }
      expect(mutationRequests(fake)).toEqual([]);
      expect(fake.installationToken).not.toHaveBeenCalled();

      // Resume with setup_enabled=true and redeliver -> creates exactly 1 PR
      const resumed = await sendWebhook(runtime, [{ id: 101, full_name: "acme/one" }], "delivery-resumed-1");
      expect(resumed.status).toBe(202);
      expect(await resumed.json()).toEqual({ accepted: true });
      expect(mutationRequests(fake).filter(({ method, path }) => method === "POST" && path.endsWith("/pulls")).length).toBe(1);

      // Repeated redelivery after PR was opened -> idempotent, zero additional PRs
      fake.earlierInstallationPullRequest = 42;
      const beforeMutations = mutationRequests(fake).length;
      const redelivered = await sendWebhook(runtime, [{ id: 101, full_name: "acme/one" }], "delivery-resumed-2");
      expect(redelivered.status).toBe(202);
      expect(mutationRequests(fake).length).toBe(beforeMutations);
    } finally {
      for (const spy of [now, request, setupToken, legacyTag, workflowRuntime, generation, view]) spy.mockRestore();
    }
  });

  it("continues a signed original selection without routing a later repository addition", async () => {
    const { runtime } = await verifiedSetup();
    const now = vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-11-28T14:00:00Z"));
    const fake = new FakeGitHub();
    fake.repositoryIds.set("/repos/acme/one", 101);
    fake.repositoryIds.set("/repos/acme/two", 102);
    fake.repositoryIds.set("/repos/acme/widgets", 103);
    const request = vi.spyOn(GitHubApi.prototype, "request").mockImplementation(fake.request.bind(fake));
    const setupToken = vi.spyOn(GitHubApi.prototype, "installationToken").mockImplementation(fake.installationToken);
    const legacyTag = vi.spyOn(GitHubApi.prototype, "publicWorkflowSha").mockResolvedValue(SHA);
    const workflowRuntime = vi.spyOn(GitHubApi.prototype, "publicWorkflowRuntimeShas").mockImplementation(fake.publicWorkflowRuntimeShas);
    const generation = vi.spyOn(GitHubApi.prototype, "installationGenerationMatches").mockImplementation(fake.installationGenerationMatches);
    const view = vi.spyOn(GitHubApi.prototype, "installationSetupView").mockResolvedValue({
      permissions: ALL_PERMISSIONS,
      repositories: ["acme/one", "acme/widgets", "acme/two"],
    });
    try {
      const event = JSON.stringify({
        action: "created",
        installation: { id: 2468, created_at: "2026-11-28T12:00:00Z", permissions: ALL_PERMISSIONS },
        repositories: [{ id: 101, full_name: "acme/one" }, { id: 102, full_name: "acme/two" }],
      });
      const tasks: Promise<unknown>[] = [];
      const ctx = { waitUntil: (task: Promise<unknown>) => tasks.push(task) };
      const config: WorkerEnv = { ...runtime, SELF: {
        fetch: async (url, init) => worker.fetch(new Request(url, init), config, ctx),
      } };
      const result = await worker.fetch(new Request("https://github.reviewsensei.dev/github/webhook", {
        method: "POST",
        headers: {
          "content-length": String(Buffer.byteLength(event)),
          "x-github-event": "installation",
          "x-github-delivery": "delivery-1",
          "x-hub-signature-256": "sha256=" + createHmac("sha256", config.GITHUB_APP_WEBHOOK_SECRET).update(event).digest("hex"),
        },
        body: event,
      }), config, ctx);
      expect(result.status).toBe(202);
      for (const task of tasks) await task;
      expect(mutationRequests(fake).filter(({ path }) => path.endsWith("/git/trees")).map(({ path }) => path)).toEqual([
        "/repos/acme/one/git/trees", "/repos/acme/two/git/trees",
      ]);
      expect(mutationRequests(fake).every(({ path }) => !path.includes("/widgets/"))).toBe(true);
      expect(workflowRuntime).not.toHaveBeenCalled();
      expect(legacyTag).not.toHaveBeenCalled();
    } finally {
      for (const spy of [now, request, setupToken, legacyTag, workflowRuntime, generation, view]) spy.mockRestore();
    }
  });

  it("routes a signed install webhook through setup and fences the same PR through v6 admission", async () => {
    const { runtime, installationBody } = await verifiedSetup();
    const fake = new FakeGitHub();
    const now = vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-11-28T14:00:00Z"));
    const setupTransport = vi.spyOn(GitHubApi.prototype, "request").mockImplementation(fake.request.bind(fake));
    const legacyTag = vi.spyOn(GitHubApi.prototype, "publicWorkflowSha").mockResolvedValue(SHA);
    const setupToken = vi.spyOn(GitHubApi.prototype, "installationToken").mockImplementation(fake.installationToken);
    const workflowRuntime = vi.spyOn(GitHubApi.prototype, "publicWorkflowRuntimeShas").mockImplementation(async (tag) =>
      tag === "v5" ? { commitSha: SHA, refSha: SHA } : fake.publicWorkflowRuntimeShas());
    const head = vi.spyOn(GitHubApi.prototype, "pullRequestHead").mockResolvedValue(SHA);
    const installLookup = vi.spyOn(GitHubApi.prototype, "installationFor").mockResolvedValue(2468);
    const capability = vi.spyOn(GitHubApi.prototype, "capabilityToken").mockImplementation(fake.installationToken);
    const repo = vi.spyOn(GitHubApi.prototype, "repositoryInfo").mockResolvedValue({ id: 101, fork: false });
    const generation = vi.spyOn(GitHubApi.prototype, "installationGenerationMatches").mockImplementation(fake.installationGenerationMatches);
    const auth = vi.spyOn(oidc, "verifyOidcAssertion");
    const coordinator = vi.fn(async () => new Response(JSON.stringify({ state: "IDLE" }), { status: 200 }));
    try {
      const signature = createHmac("sha256", runtime.GITHUB_APP_WEBHOOK_SECRET).update(installationBody).digest("hex");
      const setup = await worker.fetch(new Request("https://github.reviewsensei.dev/github/webhook", {
        method: "POST",
        headers: {
          "content-length": String(Buffer.byteLength(installationBody)),
          "x-github-event": "installation",
          "x-github-delivery": "delivery-1",
          "x-hub-signature-256": "sha256=" + signature,
        },
        body: installationBody,
      }), runtime);
      expect(setup.status).toBe(202);
      const tree = fake.requests.find(({ path }) => path.endsWith("/git/trees"))?.body?.tree as Array<{path: string; content: string}>;
      const caller = tree.find(({ path }) => path === SETUP_FILE_PATHS[0])?.content ?? "";
      const receipt = /^# ReviewSensei v6 enrollment receipt: ([A-Za-z0-9_-]{43})$/m.exec(caller)?.[1];
      const callee = /^    uses: (.+)@v6-stable$/m.exec(caller)?.[1];
      expect(receipt).toBeDefined();
      expect(callee).toBe("malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml");
      const claims: oidc.OidcClaims = {
        iss: "https://token.actions.githubusercontent.com", aud: "sts.reviewsensei.dev", exp: 2, iat: 1,
        sub: "fixture", jti: "fixture", repository: "acme/widgets", repository_owner: "acme",
        repository_id: 101, actor: "maintainer", actor_id: 7, event_name: "pull_request",
        workflow: "ReviewSensei review", workflow_ref: "acme/widgets/.github/workflows/review-sensei-review.yml@refs/pull/42/merge",
        workflow_sha: SHA, job_workflow_ref: callee + "@refs/tags/v6-stable", job_workflow_sha: "f".repeat(40),
        ref: "refs/pull/42/merge", sha: SHA, run_id: "1", run_number: "1", run_attempt: "1",
        runner_environment: "github-hosted",
      };
      const legacyClaims: oidc.OidcClaims = {
        ...claims,
        job_workflow_ref: "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@refs/tags/v5",
        job_workflow_sha: SHA,
      };
      auth.mockImplementation(async token => token === "legacy" ? legacyClaims : claims);
      const policy = JSON.parse(runtime.V6_NEW_INSTALL_ONBOARDING);
      const makeRuntime = (activation?: { receipt: string; fenced_at?: string }) => {
        const config = { ...policy, activations: activation === undefined ? [] : [{
          installation_id: 2468, repository_id: 101, repository: "acme/widgets", ...activation,
        }] };
        return {
          ...runtime,
          V6_NEW_INSTALL_ONBOARDING: JSON.stringify(config),
          V6_PR_COORDINATOR: {
            idFromName: vi.fn(() => ({})),
            get: vi.fn(() => ({ fetch: coordinator })),
          } as unknown as WorkerEnv["V6_PR_COORDINATOR"],
        };
      };
      const request = (route: string, value: Record<string, unknown>) => {
        const body = JSON.stringify(value);
        return new Request("https://github.reviewsensei.dev" + route, {
          method: "POST", headers: { "content-length": String(Buffer.byteLength(body)) }, body,
        });
      };
      const lease = (config: WorkerEnv) => worker.fetch(request("/github/v6/lease/status", {
        oidc_token: "fixture", pull_request: 42,
      }), config);
      const legacy = (config: WorkerEnv, capability = "review_publish") => worker.fetch(request("/github/token", {
        oidc_token: "legacy", capability,
        session_attestation: {
          version: 3, purpose: "review", repository: "acme/widgets", repository_id: 101,
          pull_request: 42, head_sha: SHA, run_id: "1", run_attempt: 1, job: "hosted",
          job_workflow_ref: legacyClaims.job_workflow_ref, job_workflow_sha: SHA,
          issued_at: Math.floor(Date.now() / 1000), expires_at: Math.floor(Date.now() / 1000) + 300,
          audience: "reviewsensei-run-action",
          source: { kind: "pull_request", id: 42, updated_at: null, body_sha256: null },
        },
      }), config);
      const pending = makeRuntime();
      expect((await legacy(pending)).status).toBe(200);
      expect((await lease(pending)).status).toBe(403);

      const draining = makeRuntime({ receipt: receipt! });
      expect((await lease(draining)).status).toBe(403);
      expect((await legacy(draining)).status).toBe(403);
      expect((await lease(makeRuntime({ receipt: receipt!, fenced_at: "2026-11-28T13:00:01Z" }))).status).toBe(403);
      expect(coordinator).not.toHaveBeenCalled();

      const active = makeRuntime({ receipt: receipt!, fenced_at: "2026-11-28T13:00:00Z" });
      const tamperedReceipt = (receipt![0] === "a" ? "b" : "a") + receipt!.slice(1);
      expect((await lease(makeRuntime({ receipt: tamperedReceipt, fenced_at: "2026-11-28T13:00:00Z" }))).status).not.toBe(200);
      expect(coordinator).not.toHaveBeenCalled();
      for (const write of ["review_publish", "review_session", "inline_reply", "issue_reply", "check_publish"]) {
        const refused = await legacy(active, write);
        expect(refused.status).toBe(403);
        expect(await refused.json()).toMatchObject({ diagnostic: { code: "broker_v6_pilot_v5_writer_disabled" } });
      }
      expect((await legacy(active, "review_status")).status).toBe(200);
      expect((await lease({ ...active, REVOKED_V6_WORKFLOW_SHAS: claims.job_workflow_sha })).status).toBe(403);
      expect(coordinator).not.toHaveBeenCalled();
      expect((await lease(active)).status).toBe(200);
      expect(coordinator).toHaveBeenCalledTimes(1);
      const paused = JSON.parse(active.V6_NEW_INSTALL_ONBOARDING);
      paused.setup_enabled = false;
      expect((await lease({ ...active, V6_NEW_INSTALL_ONBOARDING: JSON.stringify(paused) })).status).toBe(200);
      expect(coordinator).toHaveBeenCalledTimes(2);

      installLookup.mockResolvedValue(2469);
      expect((await lease(active)).status).toBe(403);
      installLookup.mockResolvedValue(2468);
      auth.mockResolvedValue({ ...claims, repository_id: 102 });
      expect((await lease(active)).status).toBe(403);
      auth.mockResolvedValue({ ...claims, job_workflow_ref: callee + "@refs/tags/v6" });
      expect((await lease(active)).status).toBe(403);
      expect(coordinator).toHaveBeenCalledTimes(2);
      expect(workflowRuntime).not.toHaveBeenCalled();
      expect(legacyTag).not.toHaveBeenCalled();
    } finally {
      for (const spy of [now, setupTransport, legacyTag, setupToken, workflowRuntime, head, installLookup, capability, repo, generation, auth]) {
        spy.mockRestore();
      }
    }
  });

  it("holds a prior writer even with an exact read-only root starter", async () => {
    const fake = new FakeGitHub();
    fake.files = Object.fromEntries(buildSetupFiles("v5").map(file => [file.path, file.content]));
    fake.files[LEGACY_CONFIG_PATH] = "github_writes: true\n";
    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(fake.requests.some(r => r.path.endsWith(LEGACY_CONFIG_PATH + "?ref=" + BASE_SHA))).toBe(false);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("holds a retired write preference even after the legacy caller was removed", async () => {
    const fake = new FakeGitHub();
    fake.files[LEGACY_CONFIG_PATH] = "github_writes: true\n";
    expect(await serviceWith(fake).process(delivery())).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(fake)).toEqual([]);
  });

  it("preserves imported policies in v6 setup and recognizes exact pre-update setup branches", async () => {
    const gaEnv = { ...env(), V6_WORKFLOW_TAG: "v6" };
    const legacy = "mention_replies: false\n";
    const fresh = new FakeGitHub();
    fresh.files[LEGACY_CONFIG_PATH] = legacy;
    expect(await new GitHubSetupService(gaEnv, fresh).process(delivery())).toMatchObject([{ status: "created" }]);
    const tree = fresh.requests.find(r => r.path.endsWith("/git/trees"))?.body?.tree as Array<{path: string; content: string}>;
    const config = tree.find(file => file.path === CONFIG_PATH)?.content;
    expect(config).toContain("  writes: false\n");
    expect(config).toContain("  mentions: false\n");
    expect(config).not.toContain("operation_entry");

    const previous = historicalFixture("previous-generated-v5-full-config.yml");
    const oldImport = importLegacySetupConfiguration(legacy).content;
    const currentImport = importLegacySetupConfiguration(legacy, "v6").content;
    expect(config).toBe(currentImport);
    // Recognize interrupted setup for recovery without issuing another POST.
    for (const [baseConfig, branchConfig, status] of [
      [null, currentConfigFile("v6"), "held_setup_branch_conflict"],
      [null, previous, "held_setup_branch_conflict"],
      [legacy, currentImport, "held_setup_branch_conflict"],
      [legacy, oldImport, "held_setup_branch_conflict"],
      [legacy, previous, "skipped_branch_conflict"],
      [legacy, currentImport.replace("  mentions: false", "  mentions: true"), "skipped_branch_conflict"],
      [null, previous.replace("  writes: false", "  writes: true"), "skipped_branch_conflict"],
    ] as const) {
      const retry = new FakeGitHub();
      retry.files[LEGACY_CONFIG_PATH] = baseConfig;
      retry.branchExists = true;
      retry.branchFiles = Object.fromEntries(buildV6SetupFiles("v6-stable").map(file => [file.path, file.content]));
      retry.branchFiles[CONFIG_PATH] = branchConfig;
      expect(await new GitHubSetupService(gaEnv, retry).process(delivery())).toMatchObject([{ status }]);
      expect(mutationRequests(retry)).toEqual([]);
    }
  });

  it("requires enrollment for every managed predecessor even after restoring the starter", async () => {
    const envV6 = { ...env(), V6_WORKFLOW_TAG: "v6" };
    for (const [name, sha] of Object.entries(v6Contract.managed_predecessors)) {
      const path = name === "review-sensei-review.yml" ? "../../../examples/github-actions/" : "../fixtures/";
      const previous = readFileSync(new URL(path + name, import.meta.url), "utf8");
      expect(createHash("sha256").update(previous).digest("hex")).toBe(sha);
      const fake = new FakeGitHub();
      fake.files[SETUP_FILE_PATHS[0]] = previous;
      fake.files[SETUP_FILE_PATHS[1]] = "# operator cleanup\n";
      const policy = readFileSync(new URL("../../../tests/fixtures/setup-v6/operator-policy.yml", import.meta.url), "utf8");
      fake.files[CONFIG_PATH] = policy;
      const service = new GitHubSetupService(envV6, fake);
      expect(await service.process(delivery()), name).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
      expect(mutationRequests(fake)).toEqual([]);
      expect(fake.files[CONFIG_PATH]).toBe(policy);
      fake.files[CONFIG_PATH] = currentConfigFile("v5");
      expect(await service.process(delivery()), name).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
      expect(mutationRequests(fake)).toEqual([]);
      expect(fake.files[CONFIG_PATH]).toBe(currentConfigFile("v5"));
    }
  });

  it("reads and proposes a fresh installation at the same immutable base", async () => {
    const envV6 = { ...env(), V6_WORKFLOW_TAG: "v6" };
    const race = new FakeGitHub();
    const pinned = { ...race.files };
    const moving = { ...race.files, [SETUP_FILE_PATHS[0]]: buildV6SetupFiles("v6")[0].content };
    const origRequest = race.request.bind(race);
    race.request = async (method, path, token, body) => {
      race.files = path.endsWith("?ref=" + BASE_SHA) ? pinned : moving;
      return origRequest(method, path, token, body);
    };
    const raceService = new GitHubSetupService(envV6, race);
    await expect(raceService.process(delivery())).resolves.toMatchObject([{ status: "created" }]);
    const reads = race.requests.filter(r => r.path.includes("/contents/"));
    expect(reads.length).toBeGreaterThan(0);
    expect(reads.every(r => r.path.endsWith("?ref=" + BASE_SHA))).toBe(true);
    expect(race.requests.find(r => r.path.endsWith("/git/commits"))?.body?.parents).toEqual([BASE_SHA]);
  });

  it("leaves runner-specific callers and their policy untouched rather than choosing a new runner", async () => {
    const envV6 = { ...env(), V6_WORKFLOW_TAG: "v6" };
    const current = buildV6SetupFiles("v6")[0].content;
    const managedV5 = buildSetupFiles("v5")[0].content;
    for (const [caller, expected] of [
      [readFileSync(new URL("../fixtures/released-v5-pre-override-reason-caller.yml", import.meta.url), "utf8") + "# customer edit\n", "skipped_unknown_setup"],
      [releasedRunnerSwitchV4WorkflowTemplate("v4"), "skipped_runner_selection_unverified"],
      [releasedRunnerSwitchV4WorkflowTemplate("example-tag"), "skipped_runner_selection_unverified"],
      [releasedRunnerSwitchV4WorkflowTemplate("v4").replace("review-sensei-run.yml@v4", "review-sensei-run.yml@bad..tag"), "skipped_unknown_setup"],
      [managedV5.replace("\n    with:\n", "\n    with:\n      hosted_runner: example-linux\n"), "skipped_unknown_setup"],
      [current.replace("\n    with:\n", "\n    with:\n      hosted_runner: ${{ vars.USE_ALTERNATE_RUNNER == 'true' && 'example-linux' || 'ubuntu-latest' }}\n"), "skipped_unknown_setup"],
    ] as const) {
      const fake = new FakeGitHub();
      fake.files[SETUP_FILE_PATHS[0]] = caller;
      fake.files[SETUP_FILE_PATHS[1]] = "# operator cleanup\n";
      fake.files[CONFIG_PATH] = "schema: 1\ngithub:\n  writes: false\n";
      const before = { ...fake.files };
      expect(await new GitHubSetupService(envV6, fake).process(delivery())).toMatchObject([{ status: expected }]);
      expect(fake.files).toEqual(before);
      expect(fake.requests.filter(request => request.method !== "GET")).toEqual([]);
    }
  });

  it("checks the local stable template against the qualified caller fixture in CI", () => {
    const normalized = STABLE_CALLER.replace("review-sensei-v6.yml@v6-stable\n", "review-sensei-v6.yml@v6\n");
    expect(createHash("sha256").update(normalized).digest("hex")).toBe(v6Contract.caller_sha256);
    expect(buildV6SetupFiles("v6-stable")[0].content).toBe(STABLE_CALLER);
    // Rendered from the independently promoted v0.9.11 caller, changing only the uses ref.
    expect(createHash("sha256").update(STABLE_CALLER).digest("hex"))
      .toBe("2ee07acd520678bf795e7678a6096a82716ab376bae707a426db1e2e2187b3d7");
  });

  it("selects stable for fresh installs and leaves existing source callers in place", async () => {
    const runtime = { ...env(), V6_WORKFLOW_TAG: "v6" };
    const fresh = new FakeGitHub();
    await expect(new GitHubSetupService(runtime, fresh).process(delivery()))
      .resolves.toMatchObject([{ status: "created" }]);
    const tree = fresh.requests.find(r => r.method === "POST" && r.path.endsWith("/git/trees"));
    expect(tree?.body?.tree).toEqual(expect.arrayContaining([
      expect.objectContaining({ path: SETUP_FILE_PATHS[0], content: expect.stringContaining("review-sensei-v6.yml@v6-stable") }),
    ]));

    const existing = new FakeGitHub();
    for (const file of buildV6SetupFiles("v6")) existing.files[file.path] = file.content;
    await expect(new GitHubSetupService(runtime, existing).process(delivery()))
      .resolves.toMatchObject([{ status: "skipped_current" }]);
    expect(existing.publicWorkflowRuntimeShas).not.toHaveBeenCalledWith("v6-stable");
    expect(existing.requests.filter(r => r.method !== "GET")).toEqual([]);
  });

  it.each(["V6_WORKFLOW_REF", "V6_PILOT_WORKFLOW_REF"] as const)(
    "proposes fresh stable setup in draft when %s conflicts with runtime admission", async key => {
      const fake = new FakeGitHub();
      const ref = "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6";
      const runtime = { ...env(), [key]: ref };
      expect(await new GitHubSetupService(runtime, fake).process(delivery())).toMatchObject([{ status: "created" }]);
      const pull = fake.requests.find(r => r.method === "POST" && r.path.endsWith("/pulls"));
      expect(pull?.body?.draft).toBe(true);
      expect(pull?.body?.body).toContain("clear or align the explicit workflow pin");
      expect(pull?.body?.body).not.toContain(ref);
      const tree = fake.requests.find(r => r.path.endsWith("/git/trees"))?.body?.tree;
      expect(tree).toContainEqual(expect.objectContaining({ path: SETUP_FILE_PATHS[0], content: STABLE_CALLER }));
      expect(fake.publicWorkflowRuntimeShas).not.toHaveBeenCalled();
      expect(fake.publicWorkflowSha).not.toHaveBeenCalled();
    },
  );

  it("keeps a matching primary stable pin ready even with an older pilot pin", async () => {
    const fake = new FakeGitHub();
    const ref = "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6";
    const runtime = { ...env(), V6_WORKFLOW_REF: " " + ref + "-stable ", V6_PILOT_WORKFLOW_REF: ref };
    expect(await new GitHubSetupService(runtime, fake).process(delivery())).toMatchObject([{ status: "created" }]);
    const pull = fake.requests.find(r => r.method === "POST" && r.path.endsWith("/pulls"));
    expect(pull?.body?.draft).toBeUndefined();
    expect(pull?.body?.body).not.toContain("explicit workflow pin");
  });

  it.each([
    { label: "unset V6_WORKFLOW_TAG", settings: { V6_WORKFLOW_TAG: undefined }, draft: true },
    { label: "non-v6 V6_WORKFLOW_TAG", settings: { V6_WORKFLOW_TAG: "v6-pilot" }, draft: true },
    { label: "pilot-only other repo", settings: { V6_PILOT_REPOSITORIES: "other/repo" }, draft: true },
    { label: "pilot-only matching repo without explicit stable ref", settings: { V6_PILOT_REPOSITORIES: "acme/widgets" }, draft: true },
    { label: "rollback hold on target repo", settings: { V6_ROLLBACK_REPOSITORIES: "acme/widgets" }, draft: true },
    {
      label: "pilot-only other repo with explicit stable ref",
      settings: {
        V6_PILOT_REPOSITORIES: "other/repo",
        V6_WORKFLOW_REF: "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6-stable",
      },
      draft: true,
    },
    {
      label: "pilot-only matching repo with explicit stable ref",
      settings: {
        V6_PILOT_REPOSITORIES: "acme/widgets",
        V6_WORKFLOW_REF: "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6-stable",
      },
      draft: false,
    },
  ])("aligns ordinary setup draft state with coordinator admission ($label)", async ({ settings, draft }) => {
    const fake = new FakeGitHub();
    const runtime = { ...env(), ...settings };
    expect(await new GitHubSetupService(runtime, fake).process(delivery())).toMatchObject([{ status: "created" }]);
    const pull = fake.requests.find(r => r.method === "POST" && r.path.endsWith("/pulls"));
    expect(pull?.body?.draft).toBe(draft ? true : undefined);
    if (draft) {
      expect(pull?.body?.body).toContain("align Worker workflow admission settings with the stable caller");
    } else {
      expect(pull?.body?.body).not.toContain("align Worker workflow admission settings");
    }
  });

  it.each(["V6_WORKFLOW_REF", "V6_PILOT_WORKFLOW_REF"] as const)(
    "preserves legacy callers with stable enabled and an incompatible %s", async key => {
      const runtime = { ...env(),
        [key]: "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6" };
      const github = new FakeGitHub();
      github.files = Object.fromEntries(buildSetupFiles("v5").map(file => [file.path, file.content]));
      await expect(new GitHubSetupService(runtime, github).process(delivery()))
        .resolves.toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
      expect(mutationRequests(github)).toEqual([]);
    },
  );

  it("defaults fresh installs to stable with a source channel configured", async () => {
    const gaEnv: WorkerEnv = {
      ...env(),
      V6_WORKFLOW_TAG: "v6",
    };
    const expectedV6Caller = STABLE_CALLER;

    // 1. Fresh install on any repository proposes official v6 caller (no receipt headers), uninstall workflow, and .reviewsensei.yml.
    const freshGithub = new FakeGitHub();
    const freshService = new GitHubSetupService(gaEnv, freshGithub as unknown as GitHubApi);
    const freshResults = await freshService.process(delivery());
    expect(freshResults).toEqual([
      {
        repository: "acme/widgets",
        status: "created",
        pull_request_number: 42,
      },
    ]);
    const freshTree = freshGithub.requests.find((r) => r.method === "POST" && r.path.endsWith("/git/trees"));
    const freshTreeEntries = (freshTree?.body?.tree as Array<{ path: string; content: string }>) ?? [];
    expect(freshTreeEntries.map((e) => e.path)).toEqual([
      ".github/workflows/review-sensei-review.yml",
      ".github/workflows/review-sensei-uninstall.yml",
      CONFIG_PATH,
    ]);
    expect(freshTreeEntries[0]?.content).toBe(expectedV6Caller);
    expect(freshTreeEntries[0]?.content).not.toContain("enrollment receipt");
    expect(freshTreeEntries.find(file => file.path === CONFIG_PATH)?.content).toBe(currentConfigFile("v6"));

    const pull = freshGithub.requests.find(r => r.method === "POST" && r.path.endsWith("/pulls"));
    expect(pull?.body?.body).toContain("review-sensei-v6.yml@v6-stable");

    // 2. A customized policy requires a fenced cutover.
    const customConfig = "schema: 1\ngithub:\n  reviews: advisory\n  operation_entry: disabled\n";
    const v5Caller = buildSetupFiles("v5")[0].content;
    const v5Uninstall = buildSetupFiles("v5")[1].content;
    const upgradeGithub = new FakeGitHub();
    upgradeGithub.files = {
      [".github/workflows/review-sensei-review.yml"]: v5Caller,
      [".github/workflows/review-sensei-uninstall.yml"]: v5Uninstall,
      [CONFIG_PATH]: customConfig,
      [LEGACY_CONFIG_PATH]: "auto_approve: true\nmention_replies: false\n",
    };
    const upgradeService = new GitHubSetupService(gaEnv, upgradeGithub as unknown as GitHubApi);
    const upgradeResults = await upgradeService.process(delivery());
    expect(upgradeResults).toMatchObject([{ status: "skipped_v6_enrollment_required" }]);
    expect(mutationRequests(upgradeGithub)).toEqual([]);
    expect(upgradeGithub.files[CONFIG_PATH]).toBe(customConfig);

    // 3. Reinstall on a repo already using the current v6 caller returns skipped_current.
    const currentGithub = new FakeGitHub();
    currentGithub.files = {
      [".github/workflows/review-sensei-review.yml"]: expectedV6Caller,
      [".github/workflows/review-sensei-uninstall.yml"]: v5Uninstall,
      [CONFIG_PATH]: customConfig,
    };
    const currentService = new GitHubSetupService(gaEnv, currentGithub as unknown as GitHubApi);
    expect(await currentService.process(delivery())).toEqual([
      { repository: "acme/widgets", status: "skipped_current" },
    ]);

    // 4. Reinstall on a repo with a custom unrecognized workflow returns skipped_unknown_setup.
    const customWfGithub = new FakeGitHub();
    customWfGithub.files = {
      [".github/workflows/review-sensei-review.yml"]: "name: custom-user-workflow\non: push\n",
      [".github/workflows/review-sensei-uninstall.yml"]: null,
      [CONFIG_PATH]: customConfig,
    };
    const customWfService = new GitHubSetupService(gaEnv, customWfGithub as unknown as GitHubApi);
    expect(await customWfService.process(delivery())).toEqual([
      { repository: "acme/widgets", status: "skipped_unknown_setup" },
    ]);
  });
});
