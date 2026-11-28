import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import type { WorkerEnv, WorkerExecution } from "../src/env";
import { signSetupCursor, verifySetupCursor } from "../src/signed-mac";
import { SETUP_CONTINUE_URL, listingDigest, runSignedSetupStep } from "../src/setup-step";

const KEY = "test-signing-key";
const PERMISSIONS = {
  contents: "write",
  pull_requests: "write",
  workflows: "write",
};

function env(): WorkerEnv {
  return {
    GITHUB_APP_ID: "12345",
    GITHUB_APP_PRIVATE_KEY: "unused",
    GITHUB_APP_WEBHOOK_SECRET: "unused",
    PUBLIC_WORKFLOW_TAG: "v5",
    REVIEWSENSEI_SIGNING_KEY: KEY,
  } as WorkerEnv;
}

function context(calls: Array<{ url: string; cursor: string }>): WorkerExecution & { tasks: Promise<unknown>[] } {
  const tasks: Promise<unknown>[] = [];
  return {
    tasks,
    waitUntil(promise) {
      tasks.push(promise);
    },
  };
}

describe("signed setup continuation", () => {
  it.each([undefined, { createdAt: 1795867200000, policySha256: "a".repeat(64), repositoryIds: [101, 102] }])("re-reads installation and preserves the selection (%j)", async (onboarding) => {
    const calls: Array<{ url: string; cursor: string }> = [];
    const processed: string[] = [];
    const runtime = env();
    runtime.SELF = {
      fetch: async (input, init) => {
        const url = String(input);
        calls.push({ url, cursor: JSON.parse(String(init?.body)).cursor as string });
        return new Response("{}", { status: 202 });
      },
    };
    const ctx = context(calls);
    const cursor = await signSetupCursor(KEY, {
      installationId: 2468,
      deliveryId: "delivery-1",
      page: 1,
      offset: 0,
      expiry: Date.now() + 60_000,
      listingSha256: "",
      failureCount: 0,
      onboarding,
    });
    const result = await runSignedSetupStep(runtime, cursor, ctx, {
      github: {
        installationSetupView: async () => ({
          permissions: PERMISSIONS,
          repositories: ["acme/one", "acme/two"],
        }),
      } as never,
      processRepository: async (repository) => {
        processed.push(repository);
      },
    });
    await Promise.all(ctx.tasks);
    expect(result).toBe("continued");
    expect(processed).toEqual(["acme/one"]);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(SETUP_CONTINUE_URL);
    expect(calls[0]?.url).not.toContain("github.reviewsensei.dev");
    const next = await verifySetupCursor(KEY, calls[0]!.cursor);
    expect(next?.onboarding).toEqual(onboarding);
    expect(next).toMatchObject({
      installationId: 2468,
      deliveryId: "delivery-1",
      page: 1,
      offset: 1,
      listingSha256: await listingDigest(PERMISSIONS, ["acme/one", "acme/two"]),
    });
  });

  it("restarts at page 1 when the repository listing changes", async () => {
    const processed: string[] = [];
    const calls: string[] = [];
    const runtime = env();
    runtime.SELF = {
      fetch: async (_input, init) => {
        calls.push(JSON.parse(String(init?.body)).cursor as string);
        return new Response("{}", { status: 202 });
      },
    };
    const previous = await listingDigest(PERMISSIONS, ["acme/old"]);
    const cursor = await signSetupCursor(KEY, {
      installationId: 2468,
      deliveryId: "delivery-9",
      page: 1,
      offset: 4,
      expiry: Date.now() + 60_000,
      listingSha256: previous,
      failureCount: 2,
    });
    await runSignedSetupStep(runtime, cursor, { waitUntil: () => undefined }, {
      github: {
        installationSetupView: async () => ({
          permissions: PERMISSIONS,
          repositories: ["acme/one", "acme/two"],
        }),
      } as never,
      processRepository: async (repository) => {
        processed.push(repository);
      },
    });
    expect(processed).toEqual(["acme/one"]);
    const next = await verifySetupCursor(KEY, calls[0]!);
    expect(next).toMatchObject({ page: 1, offset: 1, failureCount: 2 });
  });

  it("logs only the delivery id, error code, and failure count", async () => {
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const cursor = await signSetupCursor(KEY, {
      installationId: 2468,
      deliveryId: "delivery-7",
      page: 1,
      offset: 0,
      expiry: Date.now() + 60_000,
      listingSha256: "",
      failureCount: 0,
    });
    try {
      await runSignedSetupStep(env(), cursor, { waitUntil: () => undefined }, {
        github: {
          installationSetupView: async () => ({
            permissions: { contents: "read" },
            repositories: ["acme/secret-name"],
          }),
        } as never,
      });
      expect(error).toHaveBeenCalledWith("github_setup_failed", {
        delivery_id: "delivery-7",
        error_code: "github_installation_permissions_missing",
        failure_count: 1,
      });
      const logged = JSON.stringify(error.mock.calls);
      expect(logged).not.toContain("acme/secret-name");
      expect(logged).not.toContain("secret-name");
    } finally {
      error.mockRestore();
    }
  });

  it("holds an already-queued v6 continuation when onboarding is paused", async () => {
    const startAt = "2026-11-28T11:00:00Z";
    const tagObject = "e".repeat(40);
    const sourceSha = "f".repeat(40);
    const policySha256 = createHash("sha256")
      .update(JSON.stringify([Date.parse(startAt), tagObject, sourceSha]))
      .digest("hex");
    const calls: string[] = [];
    const processed: string[] = [];
    const runtime = {
      ...env(),
      SELF: {
        fetch: async (input: RequestInfo | URL) => {
          calls.push(String(input));
          return new Response("{}", { status: 202 });
        },
      },
      V6_NEW_INSTALL_ONBOARDING: JSON.stringify({
        app_id: 12345,
        setup_enabled: false,
        start_at: startAt,
        tag_object: tagObject,
        source_sha: sourceSha,
        activations: [],
      }),
    } as unknown as WorkerEnv;
    const cursor = await signSetupCursor(KEY, {
      installationId: 2468,
      deliveryId: "delivery-queued",
      page: 1,
      offset: 0,
      expiry: Date.now() + 60_000,
      listingSha256: "",
      failureCount: 0,
      onboarding: {
        createdAt: Date.parse("2026-11-28T12:00:00Z"),
        policySha256,
        repositoryIds: [101, 102],
      },
    });
    const info = vi.spyOn(console, "info").mockImplementation(() => undefined);
    const installationSetupView = vi.fn();
    try {
      const result = await runSignedSetupStep(runtime, cursor, { waitUntil: () => undefined }, {
        github: { installationSetupView } as never,
        processRepository: async (repository) => {
          processed.push(repository);
        },
      });
      expect(result).toBe("held");
      expect(processed).toEqual([]);
      expect(calls).toEqual([]);
      expect(installationSetupView).not.toHaveBeenCalled();
      expect(info).toHaveBeenCalledWith("github_setup_held", {
        delivery_id: "delivery-queued",
        reason: "v6_onboarding_paused",
      });
    } finally {
      info.mockRestore();
    }
  });
});
