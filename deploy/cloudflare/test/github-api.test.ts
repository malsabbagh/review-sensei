import { WorkflowLookupError } from "../src/broker-lookup-diagnostic";
import { BrokerDispatchControl } from "../src/broker-dispatch-control";
import { BrokerLifetime } from "../src/broker-lifetime";
import { temporaryPullRequestLookup } from "../src/pull-request-lookup-diagnostic";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { WorkerEnv } from "../src/env";
import {
  GitHubApi,
  MAX_NATIVE_GITHUB_BODY_BYTES,
  publicWorkflowTokenCacheSnapshotForTesting,
  resetPublicWorkflowTokenCacheForTesting,
} from "../src/github-api";

const SHA = "a".repeat(40);
const TAG_OBJECT_SHA = "b".repeat(40);

function api(retryDelay: (ms: number) => Promise<void> = async () => {}) {
  const value = {
    GITHUB_APP_ID: "12345",
    GITHUB_APP_PRIVATE_KEY: "unused-by-test",
    GITHUB_API_URL: "https://api.example.test",
  } as unknown as WorkerEnv;
  const client = new GitHubApi(value, undefined, undefined, retryDelay);
  vi.spyOn(client as never, "appJwt" as never).mockResolvedValue("app-jwt");
  return client;
}

describe("GitHubApi recovery evidence scope", () => {
  it.each([
    ["exact", {metadata:"read",contents:"write",pull_requests:"write"}, true],
    ["missing metadata", {contents:"write",pull_requests:"write"}, false],
    ["missing contents", {metadata:"read",pull_requests:"write"}, false],
    ["contents read", {metadata:"read",contents:"read",pull_requests:"write"}, false],
    ["pull requests read", {metadata:"read",contents:"write",pull_requests:"read"}, false],
    ["extra checks write", {metadata:"read",contents:"write",pull_requests:"write",checks:"write"}, false],
    ["extra actions read", {metadata:"read",contents:"write",pull_requests:"write",actions:"read"}, false],
  ])("requires exact cleanup grants: %s", async (_name, permissions, accepted) => {
    const client = api();
    const request = vi.spyOn(client, "request").mockResolvedValue({status:201,data:{token:"synthetic-cleanup",expires_at:new Date(Date.now()+60_000).toISOString(),permissions}});
    const result = client.capabilityToken(2468,"acme/widgets",{contents:"write",pull_requests:"write"});
    if (accepted) await expect(result).resolves.toBe("synthetic-cleanup");
    else await expect(result).rejects.toThrow("github_capability_permissions_invalid");
    expect(request).toHaveBeenCalledWith("POST","/app/installations/2468/access_tokens","app-jwt",{repositories:["widgets"],permissions:{contents:"write",pull_requests:"write"}});
  });

  it("still refuses unsolicited contents write on ordinary review tokens", async () => {
    const client=api();
    vi.spyOn(client,"request").mockResolvedValue({status:201,data:{token:"synthetic",expires_at:new Date(Date.now()+60_000).toISOString(),permissions:{metadata:"read",contents:"write",pull_requests:"write"}}});
    await expect(client.capabilityToken(2468,"acme/widgets",{pull_requests:"write"},true)).rejects.toThrow("github_capability_permissions_invalid");
  });
  it.each([
    ["exact Actions read", { actions: "read", metadata: "read" }, true],
    ["Actions write escalation", { actions: "write", metadata: "read" }, false],
    ["extra Checks write", { actions: "read", metadata: "read", checks: "write" }, false],
    ["extra Contents read", { actions: "read", metadata: "read", contents: "read" }, false],
    ["missing metadata", { actions: "read" }, false],
  ])("accepts only the requested read grant: %s", async (_name, permissions, accepted) => {
    const client = api();
    const request = vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: { token: "ghs_actions_read", expires_at: new Date(Date.now() + 60_000).toISOString(), permissions },
    });
    const result = client.capabilityToken(2468, "acme/widgets", { actions: "read" });
    if (accepted) {
      await expect(result).resolves.toBe("ghs_actions_read");
    } else {
      await expect(result).rejects.toThrow("github_capability_permissions_invalid");
    }
    expect(request).toHaveBeenCalledWith("POST", "/app/installations/2468/access_tokens", "app-jwt", {
      repositories: ["widgets"], permissions: { actions: "read" },
    });
  });

  it("rejects an unrequested Actions read grant for review publication", async () => {
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: { token: "ghs_wrong_scope", expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions: { pull_requests: "write", metadata: "read", actions: "read" } },
    });
    await expect(client.capabilityToken(2468, "acme/widgets", { pull_requests: "write" }))
      .rejects.toThrow("github_capability_permissions_invalid");
  });
});

describe("GitHubApi public workflow resolution", () => {
  it.each(["content_length", "streamed"])("retains oversized Git %s failure class across a REST refusal", async layout => {
    const github = new GitHubApi({GITHUB_APP_ID:"123",GITHUB_APP_PRIVATE_KEY:"unused"} as WorkerEnv);
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async input =>
      String(input).includes("git-upload-pack")
        ? layout === "content_length"
          ? new Response("secret Git body", {headers:{"content-length":"65537"}})
          : new Response(new Uint8Array(65537))
        : new Response("{}", {status:403}));
    try {
      const error = await github.publicWorkflowRuntimeShas("v5").catch(error => error);
      expect(error.lookup).toEqual({phase:"rest_ref",failure:"http",git_failure:"oversized"});
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(JSON.stringify(error.lookup)).not.toContain("secret");
    } finally { fetchMock.mockRestore(); }
  });

  it.each(["rest_ref", "rest_tag"])("retains closed %s failure metadata without remote text", async phase => {
    const github=new GitHubApi({GITHUB_APP_ID:"123",GITHUB_APP_PRIVATE_KEY:"unused"} as WorkerEnv);
    const fetchMock=vi.spyOn(globalThis,"fetch").mockImplementation(async input => {
      const url=String(input);
      if(url.includes("git-upload-pack")) return new Response("secret Git refusal",{status:503});
      if(phase==="rest_tag" && url.includes("/git/ref/")) return new Response(JSON.stringify({object:{type:"tag",sha:TAG_OBJECT_SHA}}));
      return new Response(JSON.stringify({message:"secret upstream body"}),{status:403,headers:{"x-github-request-id":"AB12:CD34","x-ratelimit-remaining":"0","x-ratelimit-reset":"1800000000","retry-after":"2","x-ratelimit-resource":"core","authorization":"secret bearer","x-secret":"secret header"}});
    });
    try {
      const error=await github.publicWorkflowRuntimeShas("v5").catch(error=>error);
      expect(error).toBeInstanceOf(WorkflowLookupError);
      expect(error.message).toBe("github_workflow_tag_unavailable_403");
      expect(error.lookup).toEqual({phase,failure:"http",git_failure:"http",request_id:"AB12:CD34",rate_limit_remaining:0,rate_limit_reset:1800000000,retry_after:2,rate_limit_resource:"core"});
      expect(JSON.stringify(error.lookup)).not.toContain("secret");
      expect(fetchMock).toHaveBeenCalledTimes(phase==="rest_ref"?2:3);
    } finally {fetchMock.mockRestore();}
  });

  it("keeps safe HTTP facts when a refusal body is malformed", async () => {
    const github=api();
    const fetchMock=vi.spyOn(globalThis,"fetch").mockResolvedValue(new Response("secret invalid JSON",{status:403,headers:{"x-github-request-id":"AB12:CD34","x-ratelimit-remaining":"secret"}}));
    try {
      const error=await github.publicWorkflowRuntimeShas("v5").catch(error=>error);
      expect(error.message).toBe("github_workflow_tag_unavailable_403");
      expect(error.lookup).toEqual({phase:"rest_ref",failure:"malformed",request_id:"AB12:CD34"});
      expect(JSON.stringify(error.lookup)).not.toContain("secret");
    } finally {fetchMock.mockRestore();}
  });

  it("omits bearer authentication for public GitHub requests", async () => {
    const client = api();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), { status: 200 }),
    );

    try {
      await expect(client.request("GET", "/public", undefined)).resolves.toEqual({
        status: 200,
        data: { ok: true },
      });
      const [, init] = fetchMock.mock.calls[0] ?? [];
      expect(new Headers(init?.headers).has("authorization")).toBe(false);
    } finally {
      fetchMock.mockRestore();
    }
  });

  it("resolves a lightweight tag to its commit SHA", async () => {
    const client = api();
    const request = vi.spyOn(client, "request").mockResolvedValue({
      status: 200,
      data: { object: { type: "commit", sha: SHA } },
    });

    await expect(client.publicWorkflowSha("v4")).resolves.toBe(SHA);
    expect(request).toHaveBeenCalledWith(
      "GET",
      "/repos/malsabbagh/review-sensei/git/ref/tags/v4",
      undefined,
    );
  });

  it("dereferences an annotated tag before accepting its commit", async () => {
    const client = api();
    const request = vi
      .spyOn(client, "request")
      .mockResolvedValueOnce({
        status: 200,
        data: { object: { type: "tag", sha: TAG_OBJECT_SHA } },
      })
      .mockResolvedValueOnce({
        status: 200,
        data: { object: { type: "commit", sha: SHA } },
      });

    await expect(client.publicWorkflowRuntimeShas("v4")).resolves.toEqual({
      commitSha: SHA,
      refSha: TAG_OBJECT_SHA,
    });
    expect(request).toHaveBeenNthCalledWith(
      2,
      "GET",
      `/repos/malsabbagh/review-sensei/git/tags/${TAG_OBJECT_SHA}`,
      undefined,
    );
  });

  it("uses public Git ref advertisement before the REST resolver", async () => {
    const client = api();
    const packet = (payload: string): string =>
      `${(payload.length + 4).toString(16).padStart(4, "0")}${payload}`;
    const refs = [
      packet("# service=git-upload-pack\n"),
      "0000",
      packet(`${SHA} refs/tags/v4\0multi_ack\n`),
      "0000",
    ].join("");
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(new TextEncoder().encode(refs), { status: 200 }),
    );

    try {
      const githubApi = new GitHubApi({
        GITHUB_APP_ID: "12345",
        GITHUB_APP_PRIVATE_KEY: "unused-by-test",
      } as unknown as WorkerEnv);
      const request = vi.spyOn(githubApi, "request").mockResolvedValue({
        status: 403,
        data: { message: "API rate limit exceeded" },
      });
      await expect(githubApi.publicWorkflowSha("v4")).resolves.toBe(SHA);
      expect(request).not.toHaveBeenCalled();
      expect(fetchMock).toHaveBeenCalledWith(
        "https://github.com/malsabbagh/review-sensei.git/info/refs?service=git-upload-pack",
        expect.objectContaining({ headers: expect.anything() }),
      );
    } finally {
      fetchMock.mockRestore();
    }
  });

  it("uses the peeled commit for an annotated Git tag", async () => {
    const client = new GitHubApi({
      GITHUB_APP_ID: "12345",
      GITHUB_APP_PRIVATE_KEY: "unused-by-test",
    } as unknown as WorkerEnv);
    const packet = (payload: string): string =>
      `${(payload.length + 4).toString(16).padStart(4, "0")}${payload}`;
    const refs = [
      packet(`${TAG_OBJECT_SHA} refs/tags/v4\n`),
      packet(`${SHA} refs/tags/v4^{}\n`),
      "0000",
    ].join("");
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(new TextEncoder().encode(refs), { status: 200 }),
    );

    try {
      await expect(client.publicWorkflowRuntimeShas("v4")).resolves.toEqual({
        commitSha: SHA,
        refSha: TAG_OBJECT_SHA,
      });
    } finally {
      fetchMock.mockRestore();
    }
  });

  it("falls back to REST refs when public Git advertisement is unavailable", async () => {
    const client = new GitHubApi({
      GITHUB_APP_ID: "12345",
      GITHUB_APP_PRIVATE_KEY: "unused-by-test",
    } as unknown as WorkerEnv);
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response("", { status: 503 }),
    );
    const request = vi.spyOn(client, "request").mockResolvedValue({
      status: 200,
      data: { object: { type: "commit", sha: SHA } },
    });

    try {
      await expect(client.publicWorkflowSha("v4")).resolves.toBe(SHA);
      expect(request).toHaveBeenCalledWith(
        "GET",
        "/repos/malsabbagh/review-sensei/git/ref/tags/v4",
        undefined,
      );
    } finally {
      fetchMock.mockRestore();
    }
  });

  it("fails closed for unsafe tags and non-commit tag objects", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");

    // The historical coordinator forwarded branch-shaped refs to this
    // single-segment tag resolver. It never resolved a branch head.
    await expect(client.publicWorkflowRuntimeShas("refs/heads/main")).rejects.toThrow(
      "github_workflow_tag_invalid",
    );
    await expect(client.publicWorkflowSha("refs/tags/v4")).rejects.toThrow(
      "github_workflow_tag_invalid",
    );
    expect(request).not.toHaveBeenCalled();

    request.mockResolvedValue({
      status: 200,
      data: { object: { type: "tree", sha: SHA } },
    });
    await expect(client.publicWorkflowSha("v4")).rejects.toThrow(
      "github_workflow_tag_invalid",
    );
  });

  it("recovers from anonymous REST rate limit with a cached in-memory contents:read token without caching SHAs", async () => {
    resetPublicWorkflowTokenCacheForTesting();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response("", { status: 503 }),
    );
    const client = new GitHubApi({
      GITHUB_APP_ID: "99111",
      GITHUB_APP_PRIVATE_KEY: "unused-test-cache-key-1",
    } as unknown as WorkerEnv);
    const instFor = vi.spyOn(client, "installationFor").mockResolvedValue(777);
    const instTok = vi.spyOn(client, "installationToken").mockResolvedValue({
      token: "ghs_pub_cached_1",
      expiresAt: Date.now() + 600_000,
      permissions: { contents: "read", metadata: "read" },
    });
    const SHA_2 = "f".repeat(40);
    const request = vi
      .spyOn(client, "request")
      .mockResolvedValueOnce({
        status: 403,
        data: { message: "API rate limit exceeded" },
        lookupMetadata: { rate_limit_remaining: 0, rate_limit_resource: "core" },
      })
      .mockResolvedValueOnce({ status: 200, data: { object: { type: "commit", sha: SHA } } })
      .mockResolvedValueOnce({ status: 200, data: { object: { type: "commit", sha: SHA_2 } } });

    try {
      await expect(client.publicWorkflowRuntimeShas("v5")).resolves.toEqual({
        commitSha: SHA,
        refSha: SHA,
      });
      // Second lookup reuses the in-memory token immediately (0 anonymous 403s, 0 extra token mints)
      // while still resolving the updated tag commit SHA.
      await expect(client.publicWorkflowRuntimeShas("v5")).resolves.toEqual({
        commitSha: SHA_2,
        refSha: SHA_2,
      });
      expect(instFor).toHaveBeenCalledTimes(1);
      expect(instTok).toHaveBeenCalledTimes(1);
      expect(instTok).toHaveBeenCalledWith(777, "malsabbagh/review-sensei", { contents: "read" });
      expect(request).toHaveBeenNthCalledWith(
        1,
        "GET",
        "/repos/malsabbagh/review-sensei/git/ref/tags/v5",
        undefined,
      );
      expect(request).toHaveBeenNthCalledWith(
        2,
        "GET",
        "/repos/malsabbagh/review-sensei/git/ref/tags/v5",
        "ghs_pub_cached_1",
      );
      expect(request).toHaveBeenNthCalledWith(
        3,
        "GET",
        "/repos/malsabbagh/review-sensei/git/ref/tags/v5",
        "ghs_pub_cached_1",
      );
    } finally {
      resetPublicWorkflowTokenCacheForTesting();
      fetchMock.mockRestore();
    }
  });

  it("refreshes the cached contents:read token once on 401, fails closed on 403, and supports env token", async () => {
    resetPublicWorkflowTokenCacheForTesting();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response("", { status: 503 }),
    );
    const client = new GitHubApi({
      GITHUB_APP_ID: "99222",
      GITHUB_APP_PRIVATE_KEY: "unused-test-cache-key-2",
    } as unknown as WorkerEnv);
    vi.spyOn(client, "installationFor").mockResolvedValue(777);
    const instTok = vi
      .spyOn(client, "installationToken")
      .mockResolvedValueOnce({
        token: "ghs_stale_token",
        expiresAt: Date.now() + 600_000,
        permissions: { contents: "read", metadata: "read" },
      })
      .mockResolvedValueOnce({
        token: "ghs_fresh_token",
        expiresAt: Date.now() + 600_000,
        permissions: { contents: "read", metadata: "read" },
      });
    const request = vi
      .spyOn(client, "request")
      .mockResolvedValueOnce({
        status: 403,
        data: { message: "API rate limit exceeded" },
        lookupMetadata: { rate_limit_remaining: 0 },
      })
      .mockResolvedValueOnce({ status: 200, data: { object: { type: "commit", sha: SHA } } })
      .mockResolvedValueOnce({ status: 401, data: { message: "Bad credentials" } })
      .mockResolvedValueOnce({ status: 200, data: { object: { type: "commit", sha: SHA } } })
      .mockResolvedValueOnce({ status: 403, data: { message: "Forbidden" } });

    const envClient = new GitHubApi({
      GITHUB_APP_ID: "99333",
      GITHUB_APP_PRIVATE_KEY: "unused-env-key",
      PUBLIC_WORKFLOW_READ_TOKEN: "ghs_env_read_token",
    } as unknown as WorkerEnv);
    const envInstFor = vi.spyOn(envClient, "installationFor");
    const envReq = vi.spyOn(envClient, "request").mockResolvedValue({
      status: 200,
      data: { object: { type: "commit", sha: SHA } },
    });

    try {
      await expect(client.publicWorkflowSha("v5")).resolves.toBe(SHA);
      await expect(client.publicWorkflowSha("v5")).resolves.toBe(SHA);
      expect(instTok).toHaveBeenCalledTimes(2);
      expect(request).toHaveBeenNthCalledWith(
        3,
        "GET",
        "/repos/malsabbagh/review-sensei/git/ref/tags/v5",
        "ghs_stale_token",
      );
      expect(request).toHaveBeenNthCalledWith(
        4,
        "GET",
        "/repos/malsabbagh/review-sensei/git/ref/tags/v5",
        "ghs_fresh_token",
      );
      await expect(client.publicWorkflowSha("v5")).rejects.toThrow(/github_workflow_/);

      await expect(envClient.publicWorkflowSha("v5")).resolves.toBe(SHA);
      expect(envInstFor).not.toHaveBeenCalled();
      expect(envReq).toHaveBeenCalledWith(
        "GET",
        "/repos/malsabbagh/review-sensei/git/ref/tags/v5",
        "ghs_env_read_token",
      );

      // Configured env read token must not silently fall back to installation minting on 403 rate-limit.
      envReq.mockResolvedValueOnce({
        status: 403,
        data: { message: "API rate limit exceeded" },
        lookupMetadata: { rate_limit_remaining: 0 },
      });
      await expect(envClient.publicWorkflowRuntimeShas("v5")).rejects.toMatchObject({
        message: "github_workflow_tag_unavailable_403",
        status: 403,
      });
      expect(envInstFor).not.toHaveBeenCalled();
    } finally {
      resetPublicWorkflowTokenCacheForTesting();
      fetchMock.mockRestore();
    }
  });

  it("hashes the private key in the workflow token cache key and bounds cache size", async () => {
    resetPublicWorkflowTokenCacheForTesting();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response("", { status: 503 }),
    );
    try {
      const secretPrefix = "PRIVATE_KEY_SECRET_CANARY_";
      for (let idx = 0; idx < 20; idx += 1) {
        const client = new GitHubApi({
          GITHUB_APP_ID: String(10_000 + idx),
          GITHUB_APP_PRIVATE_KEY: `${secretPrefix}${idx}`,
        } as unknown as WorkerEnv);
        vi.spyOn(client, "installationFor").mockResolvedValue(800 + idx);
        vi.spyOn(client, "installationToken").mockResolvedValue({
          token: `ghs_tok_${idx}`,
          expiresAt: Date.now() + 600_000,
          permissions: { contents: "read", metadata: "read" },
        });
        vi.spyOn(client, "request")
          .mockResolvedValueOnce({
            status: 403,
            data: { message: "API rate limit exceeded" },
            lookupMetadata: { rate_limit_remaining: 0 },
          })
          .mockResolvedValueOnce({
            status: 200,
            data: { object: { type: "commit", sha: SHA } },
          });
        await expect(client.publicWorkflowSha("v5")).resolves.toBe(SHA);
      }
      const snapshot = publicWorkflowTokenCacheSnapshotForTesting();
      expect(snapshot.length).toBeLessThanOrEqual(16);
      for (const entry of snapshot) {
        expect(entry.key).not.toContain(secretPrefix);
      }
    } finally {
      resetPublicWorkflowTokenCacheForTesting();
      fetchMock.mockRestore();
    }
  });
});

describe("GitHubApi capability issuance", () => {
  it.each(["checks", "contents", "metadata", "pull_requests", "workflows"])(
    "recognizes only the requested canonical %s permission with metadata read",
    async (permission) => {
      const client = api();
      const permissions = { [permission]: permission === "metadata" ? "read" : "write" };
      vi.spyOn(client, "request").mockResolvedValue({
        status: 201,
        data: {
          token: "ghs_scoped_token",
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          permissions: { ...permissions, metadata: "read" },
        },
      });

      await expect(client.installationToken(2468, "acme/widgets", permissions)).resolves.toMatchObject({
        token: "ghs_scoped_token",
        permissions: { ...permissions, metadata: "read" },
      });
    },
  );

  it.each([
    ["canonical grants", { checks: "write", metadata: "read" }],
    ["case and whitespace normalization", { " Checks ": " WRITE ", " METADATA ": " READ " }],
    ["ignored inherited extra grants", Object.assign(
      Object.create({ contents: "write", future_permission: "write" }),
      { checks: "write", metadata: "read" },
    )],
  ])("accepts exactly requested Checks write with %s", async (_name, permissions) => {
    const client = api();
    const request = vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: {
        token: "ghs_check_token",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions,
      },
    });

    await expect(
      client.capabilityToken(2468, "acme/widgets", { checks: "write" }),
    ).resolves.toBe("ghs_check_token");
    expect(request).toHaveBeenCalledWith(
      "POST", "/app/installations/2468/access_tokens", "app-jwt",
      { repositories: ["widgets"], permissions: { checks: "write" } },
    );
  });

  it.each([
    ["missing Checks", { metadata: "read" }],
    ["downgraded Checks", { checks: "read", metadata: "read" }],
    ["disabled Checks", { checks: "none", metadata: "read" }],
    ["inherited Checks", Object.assign(Object.create({ checks: "write" }), { metadata: "read" })],
    ["missing metadata", { checks: "write" }],
    ["writable metadata", { checks: "write", metadata: "write" }],
    ["disabled metadata", { checks: "write", metadata: "none" }],
    ["extra contents read", { checks: "write", metadata: "read", contents: "read" }],
    ["extra contents write", { checks: "write", metadata: "read", contents: "write" }],
    ["extra pull-request write", { checks: "write", metadata: "read", pull_requests: "write" }],
    ["extra workflows write", { checks: "write", metadata: "read", workflows: "write" }],
    ["unknown grant", { checks: "write", metadata: "read", future_permission: "read" }],
    ["retired variables", { checks: "write", metadata: "read", variables: "write" }],
    ["retired actions_variables", { checks: "write", metadata: "read", actions_variables: "write" }],
    ["duplicate Checks aliases", { checks: "write", " Checks ": "write", metadata: "read" }],
    ["duplicate metadata aliases", { checks: "write", metadata: "read", " Metadata ": "read" }],
    ["hyphenated lookalike", { "check-runs": "write", metadata: "read" }],
    ["unknown level", { checks: "admin", metadata: "read" }],
    ["non-string level", { checks: 1, metadata: "read" }],
  ])("rejects Checks issuance with %s", async (_name, permissions) => {
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: {
        token: "ghs_check_token",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions,
      },
    });

    await expect(
      client.capabilityToken(2468, "acme/widgets", { checks: "write" }),
    ).rejects.toThrow("github_capability_permissions_invalid");
  });

  it.each([
    ["empty requested map", {}],
    ["disabled requested Checks", { checks: "none" }],
    ["writable requested metadata", { checks: "write", metadata: "write" }],
    ["unknown requested permission", { checks: "write", future_permission: "read" }],
    ["retired requested permission", { checks: "write", actions_variables: "write" }],
    ["duplicate requested aliases", { checks: "write", " Checks ": "write" }],
  ])("rejects an invalid %s even with valid Checks grants", async (_name, requested) => {
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: {
        token: "ghs_check_token",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions: { checks: "write", metadata: "read" },
      },
    });

    await expect(
      client.installationToken(2468, "acme/widgets", requested),
    ).rejects.toThrow("github_installation_permissions_invalid");
  });

  it("reads a live issue comment only when its identity is bound to the target PR", async () => {
    const client = api();
    const request = vi.spyOn(client, "request").mockResolvedValue({
      status: 200,
      data: {
        id: 13579,
        body: "@sensei review pause",
        author_association: "OWNER",
        issue_url: "https://api.example.test/repos/acme/widgets/issues/7",
        user: { login: "octocat", type: "User" },
      },
    });

    await expect(client.issueComment("acme/widgets", 7, 13579, "ghs_token")).resolves.toEqual({
      id: 13579,
      body: "@sensei review pause",
      login: "octocat",
      userType: "User",
      association: "OWNER",
    });
    expect(request).toHaveBeenCalledWith(
      "GET", "/repos/acme/widgets/issues/comments/13579", "ghs_token",
    );
  });

  it("can require a live comment to be unedited before admitting a read-only rescan", async () => {
    const client = api();
    const source = { id: 13579, body: "@reviewsensei rescan",
      created_at: "2026-11-01T00:00:00Z", updated_at: "2026-11-01T00:00:00Z",
      author_association: "OWNER", issue_url: "https://api.example.test/repos/acme/widgets/issues/7",
      user: { id: 9, login: "octocat", type: "User" } };
    const request = vi.spyOn(client, "request").mockResolvedValue({ status: 200, data: source });
    const read = () => client.feedbackComment("acme/widgets", 7, "issue", 13579, "token", true);
    await expect(read()).resolves.toMatchObject({ comment_id: 13579, author_id: 9 });
    request.mockResolvedValueOnce({ status: 200, data: { ...source, updated_at: "2026-11-01T00:00:01Z" } });
    await expect(read()).rejects.toThrow("github_feedback_source_invalid");
    request.mockResolvedValueOnce({ status: 200, data: { ...source, issue_url: source.issue_url + "1" } });
    await expect(read()).rejects.toThrow("github_feedback_source_invalid");
  });

  it("fails closed when a live comment belongs to a different issue", async () => {
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({
      status: 200,
      data: {
        id: 13579,
        body: "@sensei review pause",
        author_association: "OWNER",
        issue_url: "https://api.example.test/repos/acme/widgets/issues/8",
        user: { login: "octocat", type: "User" },
      },
    });
    await expect(client.issueComment("acme/widgets", 7, 13579, "ghs_token")).rejects.toThrow(
      "github_issue_comment_response_invalid",
    );
  });

  it("distinguishes a missing issue comment from a forbidden lookup", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");

    request.mockResolvedValueOnce({ status: 404, data: null });
    await expect(
      client.issueComment("acme/widgets", 7, 13579, "ghs_token"),
    ).resolves.toBeNull();

    request.mockResolvedValueOnce({ status: 403, data: null });
    await expect(
      client.issueComment("acme/widgets", 7, 13579, "ghs_token"),
    ).rejects.toThrow("github_issue_comment_forbidden");
  });

  it("accepts contents read only when the capability opts in", async () => {
    const client = api();
    const request = vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: {
        token: "ghs_scoped_token",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions: {
          pull_requests: "write",
          metadata: "read",
          contents: "read",
        },
      },
    });

    await expect(
      client.capabilityToken(2468, "acme/widgets", { pull_requests: "write" }, true),
    ).resolves.toBe("ghs_scoped_token");
    expect(request).toHaveBeenCalledWith(
      "POST",
      "/app/installations/2468/access_tokens",
      "app-jwt",
      { repositories: ["widgets"], permissions: { pull_requests: "write" } },
    );
  });

  it("does not require optional contents read when GitHub omits it", async () => {
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: {
        token: "ghs_scoped_token",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions: { pull_requests: "write", metadata: "read" },
      },
    });

    await expect(
      client.capabilityToken(2468, "acme/widgets", { pull_requests: "write" }),
    ).resolves.toBe("ghs_scoped_token");
  });

  it("rejects implicit contents read for a capability that did not opt in", async () => {
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: {
        token: "ghs_scoped_token",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions: {
          pull_requests: "write",
          metadata: "read",
          contents: "read",
        },
      },
    });

    await expect(
      client.capabilityToken(2468, "acme/widgets", { pull_requests: "write" }),
    ).rejects.toThrow("github_capability_permissions_invalid");
  });

  it("rejects implicit contents read for the read-only status capability", async () => {
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: {
        token: "ghs_scoped_token",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions: {
          pull_requests: "read",
          metadata: "read",
          contents: "read",
        },
      },
    });

    await expect(
      client.capabilityToken(2468, "acme/widgets", { pull_requests: "read" }),
    ).rejects.toThrow("github_capability_permissions_invalid");
  });

  it("rejects a missing metadata grant when metadata was requested explicitly", async () => {
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: {
        token: "ghs_scoped_token",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions: { pull_requests: "write" },
      },
    });

    await expect(
      client.capabilityToken(2468, "acme/widgets", {
        pull_requests: "write",
        metadata: "read",
      }),
    ).rejects.toThrow("github_capability_permissions_invalid");
  });

  it("rejects a downgraded requested contents grant even when returned contents read is accepted", async () => {
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: {
        token: "ghs_scoped_token",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions: {
          pull_requests: "write",
          contents: "read",
          metadata: "read",
        },
      },
    });

    await expect(
      client.capabilityToken(
        2468,
        "acme/widgets",
        { pull_requests: "write", contents: "write" },
        true,
      ),
    ).rejects.toThrow("github_capability_permissions_invalid");
  });

  it.each([
    ["an inherited writable capability", { pull_requests: "write", contents: "write", metadata: "read" }],
    ["an unrequested Checks read capability", { pull_requests: "write", checks: "read", metadata: "read" }],
    ["an unrequested Checks write capability", { pull_requests: "write", checks: "write", metadata: "read" }],
    ["a hyphenated lookalike permission", { "pull-requests": "write", metadata: "read" }],
    ["a missing mandatory metadata grant", { pull_requests: "write" }],
    ["an unexpected writable implicit capability", {
      pull_requests: "write",
      metadata: "read",
      contents: "write",
    }],
  ])("rejects %s instead of issuing an over-scoped token", async (_name, permissions) => {
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: {
        token: "ghs_scoped_token",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions,
      },
    });

    await expect(
      client.capabilityToken(2468, "acme/widgets", { pull_requests: "write" }),
    ).rejects.toThrow("github_capability_permissions_invalid");
  });

  it("uses an installation token for private repository metadata", async () => {
    const client = api();
    const request = vi.spyOn(client, "request").mockResolvedValue({
      status: 200,
      data: { id: 987654321, fork: false },
    });

    await expect(client.repositoryInfo("acme/widgets", "ghs_metadata_token")).resolves.toEqual({
      id: 987654321,
      fork: false,
    });
    expect(request).toHaveBeenCalledWith(
      "GET",
      "/repos/acme/widgets",
      "ghs_metadata_token",
    );
  });

  it("includes the upstream HTTP status in capability failures", async () => {
    const client = api();
    const request = vi.spyOn(client, "request").mockResolvedValue({
      status: 422,
      data: { message: "validation failed" },
    });

    await expect(
      client.capabilityToken(2468, "acme/widgets", { pull_requests: "write" }),
    ).rejects.toThrow("github_capability_issue_failed_422");
    expect(request).toHaveBeenCalledWith(
      "POST",
      "/app/installations/2468/access_tokens",
      "app-jwt",
      { repositories: ["widgets"], permissions: { pull_requests: "write" } },
    );
  });

  it("classifies a successful response with an invalid body separately", async () => {
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({ status: 201, data: null });

    await expect(
      client.capabilityToken(2468, "acme/widgets", { pull_requests: "write" }),
    ).rejects.toThrow("github_capability_response_invalid");
  });

  it("rejects malformed or over-scoped installation-token permissions", async () => {
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: {
        token: "ghs_metadata_token",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions: { metadata: "read", contents: "write" },
      },
    });

    await expect(
      client.installationToken(2468, "acme/widgets", { metadata: "read" }),
    ).rejects.toThrow("github_installation_permissions_invalid");
  });

  it("fails closed on the retired variables permission in an installation-token response", async () => {
    // Setup provisions no repository variables, so nothing requests the
    // retired scope and a response that still carries it - under either
    // spelling - must fail the permission-shape check instead of being
    // recognized.
    for (const retired of ["variables", "actions_variables"]) {
      const client = api();
      vi.spyOn(client, "request").mockResolvedValue({
        status: 201,
        data: {
          token: "ghs_setup_token",
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          permissions: {
            contents: "write",
            pull_requests: "write",
            workflows: "write",
            [retired]: "write",
          },
        },
      });

      await expect(
        client.installationToken(2468, "acme/widgets", {
          contents: "write",
          pull_requests: "write",
          workflows: "write",
        }),
        retired,
      ).rejects.toThrow("github_installation_permissions_invalid");
    }
  });

  it("fails closed when the retired variables scope is requested", async () => {
    // A requested map naming the retired scope is itself invalid, so the
    // exchange is rejected before any comparison can accept it.
    const client = api();
    vi.spyOn(client, "request").mockResolvedValue({
      status: 201,
      data: {
        token: "ghs_setup_token",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        permissions: { metadata: "read", variables: "write" },
      },
    });

    await expect(
      client.installationToken(2468, "acme/widgets", {
        metadata: "read",
        variables: "write",
      }),
    ).rejects.toThrow("github_installation_permissions_invalid");
  });

  it("validates repository identity before requesting an installation token", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");

    await expect(
      client.capabilityToken(2468, "acme/widgets/other", { pull_requests: "write" }),
    ).rejects.toThrow("github_repository_invalid");
    expect(request).not.toHaveBeenCalled();
  });
});

describe("GitHubApi pull-request head lookup", () => {
  it("reports an absent pull request separately from a forbidden read", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");

    request.mockResolvedValueOnce({ status: 404, data: null });
    await expect(
      client.pullRequestHead("acme/widgets", 7, "token"),
    ).resolves.toBeNull();

    // A 403 is a permission, installation-scope, or rate-limit problem, so it
    // must not be reported as a missing or stale head.
    request.mockResolvedValueOnce({ status: 403, data: null });
    await expect(
      client.pullRequestHead("acme/widgets", 7, "token"),
    ).rejects.toThrow("github_pull_request_forbidden");
  });
});


describe("bounded pull-request lookup evidence", () => {
  it.each([502, 200])("retains status %s without copying upstream content", async status => {
    const client = api();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(() => Promise.resolve(new Response(
      status === 200 ? "[]" : JSON.stringify({ message: "ghs_private_body_canary" }),
      { status, headers: { "authorization": "Bearer ghs_private_header_canary" } },
    )));
    try {
      const error = await client.pullRequestHead("acme/widgets", 7, "ghs_private_token_canary").catch(error => error);
      expect(error.message).toBe("github_pull_request_lookup_failed");
      expect(error.pullRequestLookup).toEqual({ outcome: status === 200 ? "malformed" : "http", upstream_status: status });
      expect(JSON.stringify(error)).not.toContain("canary");
      expect(fetchMock).toHaveBeenCalledTimes(status === 502 ? 3 : 1);
      expect(temporaryPullRequestLookup(error)).toBe(status === 502);
    } finally { fetchMock.mockRestore(); }
  });
});


describe("pull-request lookup exact failure handling", () => {
  it.each([
    [400, "{}", "github_pull_request_lookup_failed", "http"],
    [401, "{}", "github_pull_request_lookup_failed", "http"],
    [403, "{}", "github_pull_request_forbidden", "http"],
    [422, "{}", "github_pull_request_lookup_failed", "http"],
    [200, "{}", "github_pull_request_response_invalid", "malformed"],
    [502, "not JSON: ghs_body_canary", "github_response_invalid", "malformed"],
    [200, new Uint8Array(524289), "github_response_too_large", "oversized"],
  ])("preserves status %s/code %s and the real bounded decoder without retrying", async (status, body, code, outcome) => {
    const client = api();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(body, { status }));
    try {
      const error = await client.pullRequestHead("acme/widgets", 7, "ghs_token_canary").catch(error => error);
      expect(error.message).toBe(code);
      expect(error.pullRequestLookup).toEqual({ outcome, upstream_status: status });
      expect(JSON.stringify(error)).not.toContain("canary");
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(temporaryPullRequestLookup(error)).toBe(false);
    } finally { fetchMock.mockRestore(); }
  });

  it("retries transient 429/5xx failures up to 3 attempts and succeeds with bounded delays", async () => {
    const delays: number[] = [];
    const client = api(async (ms) => { delays.push(ms); });
    const fetchMock = vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("{}", { status: 429 }))
      .mockResolvedValueOnce(new Response("{}", { status: 503 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ head: { sha: SHA } }), { status: 200 }));
    try {
      await expect(client.pullRequestHead("acme/widgets", 7, "token")).resolves.toBe(SHA);
      expect(fetchMock).toHaveBeenCalledTimes(3);
      expect(delays).toEqual([200, 500]);
    } finally { fetchMock.mockRestore(); }
  });

  it("never retries when spare dispatch capacity is reserved for subsequent calls", async () => {
    const delays: number[] = [];
    const control = new BrokerDispatchControl({
      schema_version: "1.0", operation_id: "a".repeat(64), request_id: "b".repeat(64),
      deadline_unix_ms: Date.now() + 60_000, max_dispatches: 2,
    });
    const lifetime = new BrokerLifetime();
    lifetime.constrain(control);
    const client = api(async (ms) => { delays.push(ms); }).withRequestLifetime(lifetime, control).withHeadReserve(1);
    const fetchMock = vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("{}", { status: 503 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ head: { sha: SHA } }), { status: 200 }));
    try {
      const error = await client.pullRequestHead("acme/widgets", 7, "token").catch(error => error);
      expect(error.message).toBe("github_pull_request_lookup_failed");
      expect(temporaryPullRequestLookup(error)).toBe(true);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(control.receipt().dispatched).toBe(1);
      expect(delays).toEqual([]);
    } finally { fetchMock.mockRestore(); }
  });

  it("keeps 404 absence, exact success, and pre-response control refusals unchanged", async () => {
    const client = api();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("{}", { status: 404 })).mockResolvedValueOnce(new Response(JSON.stringify({ head: { sha: SHA } })));
    try {
      await expect(client.pullRequestHead("acme/widgets", 7, "token")).resolves.toBeNull();
      await expect(client.pullRequestHead("acme/widgets", 7, "token")).resolves.toBe(SHA);
      const call = vi.spyOn(client, "request");
      for (const refusal of [new Error("broker_control_budget_exhausted"), new TypeError("ghs_transport_canary"), new Error("broker_upstream_timeout")]) {
        call.mockRejectedValueOnce(refusal);
        await expect(client.pullRequestHead("acme/widgets", 7, "token")).rejects.toBe(refusal);
      }
      expect(fetchMock).toHaveBeenCalledTimes(2);
    } finally { fetchMock.mockRestore(); }
  });
});


describe("post-header PR lookup transport evidence", () => {
  it("distinguishes a lost response body from a pre-response transport failure", async () => {
    const client = api();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(() => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) { controller.error(new TypeError("ghs_body_transport_canary")); },
      });
      return Promise.resolve(new Response(stream, { status: 200 }));
    });
    try {
      const error = await client.pullRequestHead("acme/widgets", 7, "ghs_token_canary").catch(error => error);
      expect(error.message).toBe("github_response_unavailable");
      expect(error.pullRequestLookup).toEqual({ outcome: "transport", upstream_status: 200 });
      expect(temporaryPullRequestLookup(error)).toBe(true);
      expect(JSON.stringify(error)).not.toContain("canary");
      expect(fetchMock).toHaveBeenCalledTimes(3);
    } finally { fetchMock.mockRestore(); }
  });
});

describe("current observation extraction uses existing authenticated endpoints", () => {
  it("retains installation selection and permissions with one existing lookup", async () => {
    const client = api();
    const request = vi.spyOn(client, "request").mockResolvedValue({ status: 200, data: { id: 2468, repository_selection: "selected", permissions: { metadata: "read", pull_requests: "write" } } });
    await expect(client.installationObservationFor("acme/widgets")).resolves.toEqual({ id: 2468, repository_selection: "selected", permissions: { metadata: "read", pull_requests: "write" } });
    expect(request).toHaveBeenCalledExactlyOnceWith("GET", "/repos/acme/widgets/installation", "app-jwt");
  });
  it.each([{ id: 2468 }, { id: true, repository_selection: "all", permissions: { metadata: "read" } }, { id: 2468, repository_selection: "unknown", permissions: { metadata: "read" } }, { id: 2468, repository_selection: "selected", permissions: { metadata: "admin" } }])("rejects incomplete installation evidence", async data => {
    const client = api(); vi.spyOn(client, "request").mockResolvedValue({ status: 200, data });
    await expect(client.installationObservationFor("acme/widgets")).rejects.toThrow();
  });
  it("retains numeric owner and canonical repository from one metadata read", async () => {
    const client = api();
    const request = vi.spyOn(client, "request").mockResolvedValue({ status: 200, data: { id: 23, fork: false, full_name: "Acme/Widgets", owner: { id: 17, login: "Acme" } } });
    await expect(client.repositoryInfo("acme/widgets", "metadata-token", true)).resolves.toEqual({ id: 23, fork: false, full_name: "Acme/Widgets", owner_id: 17, owner_login: "Acme" });
    expect(request).toHaveBeenCalledExactlyOnceWith("GET", "/repos/acme/widgets", "metadata-token");
  });
  it.each([{ id: 23, fork: false }, { id: 23, fork: false, full_name: "other/widgets", owner: { id: 17, login: "other" } }, { id: 23, fork: false, full_name: "acme/widgets", owner: { id: true, login: "acme" } }])("refuses absent or mismatched owner without another lookup", async data => {
    const client = api(); const request = vi.spyOn(client, "request").mockResolvedValue({ status: 200, data });
    await expect(client.repositoryInfo("acme/widgets", "metadata-token", true)).rejects.toThrow(); expect(request).toHaveBeenCalledTimes(1);
  });
  it("returns actual validated token scopes rather than requested-scope fiction", async () => {
    const client = api();
    const expiresAt = new Date(Date.now() + 60000).toISOString();
    const request = vi.spyOn(client, "request").mockResolvedValue({ status: 201, data: { token: "synthetic", expires_at: expiresAt, permissions: { metadata: "read", pull_requests: "write", contents: "read" } } });
    await expect(client.capabilityTokenObservation(2468, "acme/widgets", { pull_requests: "write" }, true)).resolves.toEqual({
      token: "synthetic",
      permissions: { metadata: "read", pull_requests: "write", contents: "read" },
      expiresAt,
      expiresAtMs: Date.parse(expiresAt),
    });
    expect(request).toHaveBeenCalledTimes(1);
  });
});

describe("GitHubApi v6 coordinator read and revocation helpers", () => {
  it("classifies DELETE /installation/token outcomes without leaking token", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");

    request.mockResolvedValueOnce({ status: 204, data: null });
    await expect(client.revokeInstallationToken("ghs_secret_token")).resolves.toEqual({
      status: 204,
      kind: "http_204",
      retryAfterSeconds: null,
      rateLimitResetEpoch: null,
      isRateLimit: false,
    });

    request.mockResolvedValueOnce({ status: 401, data: { message: "Bad credentials" } });
    await expect(client.revokeInstallationToken("ghs_secret_token")).resolves.toEqual({
      status: 401,
      kind: "http_401",
      retryAfterSeconds: null,
      rateLimitResetEpoch: null,
      isRateLimit: false,
    });

    request.mockResolvedValueOnce({
      status: 429,
      data: { message: "rate limit" },
      lookupMetadata: { retry_after: 12, rate_limit_reset: 1800000100 },
    });
    await expect(client.revokeInstallationToken("ghs_secret_token")).resolves.toEqual({
      status: 429,
      kind: "http_429_or_ratelimit_403",
      retryAfterSeconds: 12,
      rateLimitResetEpoch: 1800000100,
      isRateLimit: true,
    });

    request.mockResolvedValueOnce({
      status: 403,
      data: { message: "API rate limit exceeded" },
      lookupMetadata: { rate_limit_remaining: 0, rate_limit_reset: 1800000200 },
    });
    await expect(client.revokeInstallationToken("ghs_secret_token")).resolves.toEqual({
      status: 403,
      kind: "http_429_or_ratelimit_403",
      retryAfterSeconds: null,
      rateLimitResetEpoch: 1800000200,
      isRateLimit: true,
    });

    request.mockResolvedValueOnce({
      status: 403,
      data: { message: "Resource not accessible by integration" },
      lookupMetadata: { rate_limit_remaining: 4999, rate_limit_reset: 1800000200 },
    });
    await expect(client.revokeInstallationToken("ghs_secret_token")).resolves.toEqual({
      status: 403,
      kind: "permission_403",
      retryAfterSeconds: null,
      rateLimitResetEpoch: 1800000200,
      isRateLimit: false,
    });

    request.mockResolvedValueOnce({ status: 422, data: { message: "unprocessable" } });
    await expect(client.revokeInstallationToken("ghs_secret_token")).resolves.toEqual({
      status: 422,
      kind: "http_other_4xx",
      retryAfterSeconds: null,
      rateLimitResetEpoch: null,
      isRateLimit: false,
    });

    request.mockResolvedValueOnce({ status: 503, data: null });
    await expect(client.revokeInstallationToken("ghs_secret_token")).resolves.toEqual({
      status: 503,
      kind: "http_5xx_or_timeout",
      retryAfterSeconds: null,
      rateLimitResetEpoch: null,
      isRateLimit: false,
    });

    request.mockRejectedValueOnce(new Error("broker_upstream_timeout"));
    await expect(client.revokeInstallationToken("ghs_secret_token")).resolves.toEqual({
      status: null,
      kind: "http_5xx_or_timeout",
      retryAfterSeconds: null,
      rateLimitResetEpoch: null,
      isRateLimit: false,
    });
  });

  it("parses pullRequestBinding for same-repo, fork, deleted-head-repo, and 404", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");

    request.mockResolvedValueOnce({
      status: 200,
      data: {
        state: "open",
        head: { sha: SHA, repo: { id: 100, fork: false } },
        base: { repo: { id: 100, fork: false } },
      },
    });
    await expect(client.pullRequestBinding("acme/widgets", 42, "read-tok")).resolves.toEqual({
      head_sha: SHA,
      base_repo_id: 100,
      state: "open",
      head_repo_id: 100,
      is_fork_pr: false,
    });

    request.mockResolvedValueOnce({
      status: 200,
      data: {
        state: "open",
        head: { sha: SHA, repo: { id: 200, fork: true } },
        base: { repo: { id: 100, fork: false } },
      },
    });
    await expect(client.pullRequestBinding("acme/widgets", 42, "read-tok")).resolves.toEqual({
      head_sha: SHA,
      base_repo_id: 100,
      state: "open",
      head_repo_id: 200,
      is_fork_pr: true,
    });

    request.mockResolvedValueOnce({
      status: 200,
      data: {
        state: "closed",
        head: { sha: SHA, repo: null },
        base: { repo: { id: 100, fork: false } },
      },
    });
    await expect(client.pullRequestBinding("acme/widgets", 42, "read-tok")).resolves.toBeNull();

    request.mockResolvedValueOnce({ status: 404, data: null });
    await expect(client.pullRequestBinding("acme/widgets", 42, "read-tok")).resolves.toBeNull();

    for (const draft of [false, true]) {
      request.mockResolvedValueOnce({
        status: 200,
        data: {
          state: "open",
          draft,
          head: { sha: SHA, repo: { id: 200, fork: true } },
          base: { repo: { id: 100, fork: false } },
        },
      });
      await expect(client.pullRequestBinding("acme/widgets", 42, "read-tok")).resolves.toEqual({
        head_sha: SHA,
        base_repo_id: 100,
        state: "open",
        draft,
        head_repo_id: 200,
        is_fork_pr: true,
      });
    }

    request.mockResolvedValueOnce({
      status: 200,
      data: {
        state: "open",
        draft: "yes",
        head: { sha: SHA, repo: { id: 200, fork: true } },
        base: { repo: { id: 100, fork: false } },
      },
    });
    await expect(client.pullRequestBinding("acme/widgets", 42, "read-tok")).rejects.toThrow(
      "github_pull_request_response_invalid",
    );
  });

  it("resolves workflowRunAttempt directly and with /actions/runs fallback", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");

    request.mockResolvedValueOnce({
      status: 200,
      data: { id: 9001, run_attempt: 1, status: "completed", conclusion: "failure", head_sha: SHA },
    });
    await expect(client.workflowRunAttempt("acme/widgets", "9001", "1", "read-tok")).resolves.toEqual({
      run_id: "9001",
      run_attempt: 1,
      status: "completed",
      conclusion: "failure",
      head_sha: SHA,
    });

    request
      .mockResolvedValueOnce({ status: 404, data: null })
      .mockResolvedValueOnce({
        status: 200,
        data: { id: 9002, run_attempt: 2, status: "in_progress", conclusion: null, head_sha: SHA },
      });
    await expect(client.workflowRunAttempt("acme/widgets", "9002", "2", "read-tok")).resolves.toEqual({
      run_id: "9002",
      run_attempt: 2,
      status: "in_progress",
      conclusion: null,
      head_sha: SHA,
    });

    request
      .mockResolvedValueOnce({ status: 404, data: null })
      .mockResolvedValueOnce({
        status: 200,
        data: { id: 9002, run_attempt: 3, status: "in_progress", conclusion: null, head_sha: SHA },
      });
    await expect(client.workflowRunAttempt("acme/widgets", "9002", "2", "read-tok")).resolves.toBeNull();

    request
      .mockResolvedValueOnce({ status: 404, data: null })
      .mockResolvedValueOnce({
        status: 200,
        data: { id: 9002, status: "completed", conclusion: "success", head_sha: SHA },
      });
    await expect(client.workflowRunAttempt("acme/widgets", "9002", "2", "read-tok")).resolves.toBeNull();
  });

  it("requires the current run to identify the requested attempt without consulting history", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");
    const data = { id: 9002, run_attempt: 2, status: "in_progress", conclusion: null, head_sha: SHA };
    const check = () => client.workflowRunAttempt("acme/widgets", "9002", "2", "read-tok", "current");
    request.mockResolvedValueOnce({ status: 200, data });
    await expect(check()).resolves.toMatchObject({ run_id: "9002", run_attempt: 2 });
    for (const attempt of [3, undefined]) {
      request.mockResolvedValueOnce({ status: 200, data: { ...data, run_attempt: attempt } });
      await expect(check()).resolves.toBeNull();
    }
    request.mockResolvedValueOnce({ status: 404, data: null });
    await expect(check()).resolves.toBeNull();
    request.mockResolvedValueOnce({ status: 403, data: null });
    await expect(check()).rejects.toThrow("github_workflow_run_lookup_failed");
    expect(request.mock.calls).toEqual(Array(5).fill(["GET", "/repos/acme/widgets/actions/runs/9002", "read-tok"]));
  });

  it("paginates issueCommentsSince boundedly, steps down on github_response_too_large, and flags ceiling truncation", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");
    const issueUrl = "https://api.example.test/repos/acme/widgets/issues/42";
    const comment = (id: number) => ({
      id,
      body: `comment-${id}`,
      author_association: "NONE",
      issue_url: issueUrl,
      user: { login: "reviewsensei[bot]", type: "Bot" },
    });

    // 1. Single incomplete page -> truncated: false
    request.mockResolvedValueOnce({
      status: 200,
      data: [comment(501)],
    });
    const single = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
    );
    expect(single.truncated).toBe(false);
    expect(single.comments).toHaveLength(1);
    expect(request).toHaveBeenCalledWith(
      "GET",
      "/repos/acme/widgets/issues/42/comments?per_page=100&since=2026-11-27T00%3A00%3A00Z&page=1",
      "read-tok",
    );

    // 2. Multi-page continuation verifies stability across pages 1..N and completes with truncated: false
    request.mockReset();
    const page1Comments = Array.from({ length: 100 }, (_, idx) => comment(idx + 1));
    request
      .mockResolvedValueOnce({
        status: 200,
        hasNextPage: true,
        data: page1Comments,
      })
      .mockResolvedValueOnce({
        status: 200,
        hasNextPage: false,
        data: [comment(101)],
      })
      .mockResolvedValueOnce({
        status: 200,
        hasNextPage: true,
        data: page1Comments,
      })
      .mockResolvedValueOnce({
        status: 200,
        hasNextPage: false,
        data: [comment(101)],
      });
    const multi = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
    );
    expect(multi.truncated).toBe(false);
    expect(multi.comments).toHaveLength(101);
    expect(request).toHaveBeenNthCalledWith(
      2,
      "GET",
      "/repos/acme/widgets/issues/42/comments?per_page=100&since=2026-11-27T00%3A00%3A00Z&page=2",
      "read-tok",
    );
    expect(request).toHaveBeenCalledTimes(4);

    // 3. Adaptive step-down 100 -> 12 -> 5 restarts at page=1, deduplicates by id, and verifies stability
    request.mockReset();
    const steppedPage1 = Array.from({ length: 5 }, (_, idx) => comment(200 + idx));
    const steppedPage2 = [comment(212), comment(213)];
    request
      .mockRejectedValueOnce(new Error("github_response_too_large")) // 100 page 1
      .mockResolvedValueOnce({
        status: 200,
        hasNextPage: true,
        data: Array.from({ length: 12 }, (_, idx) => comment(200 + idx)),
      }) // 12 page 1
      .mockRejectedValueOnce(new Error("github_response_too_large")) // 12 page 2
      .mockResolvedValueOnce({
        status: 200,
        hasNextPage: true,
        data: steppedPage1,
      }) // 5 page 1
      .mockResolvedValueOnce({
        status: 200,
        hasNextPage: false,
        data: steppedPage2,
      }) // 5 page 2
      .mockResolvedValueOnce({
        status: 200,
        hasNextPage: true,
        data: steppedPage1,
      }) // verify 5 page 1
      .mockResolvedValueOnce({
        status: 200,
        hasNextPage: false,
        data: steppedPage2,
      }); // verify 5 page 2
    const stepped = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
    );
    expect(stepped.truncated).toBe(false);
    expect(stepped.comments.map((c) => c.id)).toEqual([200, 201, 202, 203, 204, 212, 213]);
    expect(request).toHaveBeenNthCalledWith(
      4,
      "GET",
      "/repos/acme/widgets/issues/42/comments?per_page=5&since=2026-11-27T00%3A00%3A00Z&page=1",
      "read-tok",
    );

    // 4. Request ceiling sets truncated: true when more pages remain
    request.mockReset();
    request.mockResolvedValue({
      status: 200,
      hasNextPage: true,
      data: [comment(900)],
    });
    const cappedRequests = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
      65536,
      2,
      1000,
    );
    expect(cappedRequests.truncated).toBe(true);
    expect(request).toHaveBeenCalledTimes(2);
  });

  it("catches comment deletion boundary shift in issueCommentsSince, retries boundedly, and fails closed if instability persists", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");
    const issueUrl = "https://api.example.test/repos/acme/widgets/issues/42";
    const comment = (id: number, body = `comment-${id}`) => ({
      id,
      body,
      author_association: "NONE",
      issue_url: issueUrl,
      user: { login: "reviewsensei[bot]", type: "Bot" },
    });

    const initialPage1 = Array.from({ length: 100 }, (_, idx) => comment(idx + 1));
    const shiftedIntent = comment(101, "<!-- reviewsensei:v6:record intent:v1 -->");
    const shiftedPage1 = [
      ...Array.from({ length: 99 }, (_, idx) => comment(idx + 2)),
      shiftedIntent,
    ];
    const shiftedPage2 = [comment(102)];

    // Attempt 1 sees initialPage1 then page 2=[102] (comment 1 deleted mid-scan, shifting 101 onto page 1!).
    // Re-fetch of page 1 catches the ID tuple change, triggers bounded retry, and attempt 2 stabilizes on shiftedPage1 + shiftedPage2.
    request
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: initialPage1 })
      .mockResolvedValueOnce({ status: 200, hasNextPage: false, data: shiftedPage2 })
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: shiftedPage1 })
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: shiftedPage1 })
      .mockResolvedValueOnce({ status: 200, hasNextPage: false, data: shiftedPage2 })
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: shiftedPage1 })
      .mockResolvedValueOnce({ status: 200, hasNextPage: false, data: shiftedPage2 });

    const recovered = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
    );
    expect(recovered.truncated).toBe(false);
    expect(recovered.comments.some((c) => c.id === 101)).toBe(true);

    // Persistent boundary instability across all bounded retries must return truncated: true.
    request.mockReset();
    let seq = 0;
    request.mockImplementation(async (_method, path) => {
      seq += 1;
      if (/[?&]page=1(?:&|$)/.test(path)) {
        return {
          status: 200,
          hasNextPage: true,
          data: Array.from({ length: 100 }, (_, idx) => comment(seq * 1000 + idx)),
        };
      }
      return { status: 200, hasNextPage: false, data: [comment(999999)] };
    });
    const unstableResult = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
    );
    expect(unstableResult.truncated).toBe(true);
  });

  it("reads pullRequestReview, pullRequestReviewComment, and checkRun O(1) resources", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");

    request.mockResolvedValueOnce({
      status: 200,
      data: {
        id: 5001,
        user: { login: "reviewsensei[bot]", type: "Bot" },
        commit_id: SHA,
        body: "<!-- reviewsensei:v6:effect op=op-1 sha256=deadbeef -->",
        state: "COMMENTED",
        pull_request_url: "https://api.example.test/repos/acme/widgets/pulls/42",
        performed_via_github_app: { id: 12345 },
      },
    });
    await expect(client.pullRequestReview("acme/widgets", 42, 5001, "read-tok")).resolves.toEqual({
      id: 5001,
      login: "reviewsensei[bot]",
      userType: "Bot",
      commit_id: SHA,
      body: "<!-- reviewsensei:v6:effect op=op-1 sha256=deadbeef -->",
      state: "COMMENTED",
      performedViaAppId: 12345,
    });

    request.mockResolvedValueOnce({ status: 404, data: null });
    await expect(client.pullRequestReviewComment("acme/widgets", 42, 7001, "read-tok")).resolves.toBeNull();

    request.mockResolvedValueOnce({
      status: 200,
      data: {
        id: 7002,
        user: { login: "reviewsensei[bot]", type: "Bot" },
        commit_id: SHA,
        original_commit_id: SHA,
        body: "inline",
        pull_request_url: "https://api.example.test/repos/acme/widgets/pulls/42",
        performed_via_github_app: { id: 12345 },
      },
    });
    await expect(
      client.pullRequestReviewComment("acme/widgets", 42, 7002, "read-tok"),
    ).resolves.toMatchObject({ id: 7002, performedViaAppId: 12345 });

    request.mockResolvedValueOnce({
      status: 200,
      data: {
        id: 8001,
        app: { id: 12345 },
        head_sha: SHA,
        external_id: "op-check",
        name: "ReviewSensei",
        status: "completed",
        conclusion: "success",
        output: { title: "t", summary: "s", text: "x" },
      },
    });
    await expect(client.checkRun("acme/widgets", 8001, "read-tok")).resolves.toEqual({
      id: 8001,
      appId: 12345,
      head_sha: SHA,
      external_id: "op-check",
      name: "ReviewSensei",
      status: "completed",
      conclusion: "success",
      outputTitle: "t",
      outputSummary: "s",
      outputText: "x",
    });
  });

  it("re-verifies multi-page boundary when maxComments is hit at exact end of page 2", async () => {
    const client = api();
    const issueUrl = "https://api.example.test/repos/acme/widgets/issues/42";
    const mkComment = (id: number, body = `comment-${id}`) => ({
      id,
      body,
      author_association: "NONE",
      issue_url: issueUrl,
      user: { login: "reviewer", type: "User" },
    });
    const page1Initial = Array.from({ length: 100 }, (_, i) => mkComment(1000 + i));
    const page2Initial = Array.from({ length: 50 }, (_, i) => mkComment(2000 + i));
    const shiftedPage1 = [
      ...page1Initial.slice(1),
      mkComment(2000, "comment-2000"),
    ];
    const request = vi
      .spyOn(client, "request")
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: page1Initial })
      .mockResolvedValueOnce({ status: 200, hasNextPage: false, data: page2Initial })
      // Verification refetch of page 1 shows shift after deletion on page 1.
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: shiftedPage1 })
      // Retry attempts also fail stability or resolve to truncated=true if remaining unstable.
      .mockResolvedValue({ status: 200, hasNextPage: true, data: shiftedPage1 });

    const result = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-26T00:00:00Z",
      "read-tok",
      150,
    );
    expect(result.truncated).toBe(true);
    expect(request.mock.calls.length).toBeGreaterThanOrEqual(3);
  });

  it("treats exact full final pages (999 and 1000 comments) as non-truncated and supports resumable multi-turn scanning", async () => {
    const client = api();
    const issueUrl = "https://api.example.test/repos/acme/widgets/issues/42";
    const mkComment = (id: number) => ({
      id,
      body: `comment-${id}`,
      author_association: "NONE",
      issue_url: issueUrl,
      user: { login: "reviewsensei[bot]", type: "Bot" },
    });

    // 1. Exact 1000 comments across 10 pages of 100 with Link rel="prev" (no rel="next") via real fetch()
    const pages1000 = Array.from({ length: 10 }, (_, pageIdx) =>
      Array.from({ length: 100 }, (_, i) => mkComment(pageIdx * 100 + i + 1)),
    );
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = new URL(String(input));
      const page = Number(url.searchParams.get("page") ?? "1");
      const headers: Record<string, string> =
        page < 10
          ? { link: `<https://api.example.test/next?page=${page + 1}>; rel="next"` }
          : { link: `<https://api.example.test/prev?page=9>; rel="prev"` };
      return new Response(JSON.stringify(pages1000[page - 1] ?? []), {
        status: 200,
        headers,
      });
    });

    const exact1000 = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
    );
    expect(exact1000.truncated).toBe(false);
    expect(exact1000.incomplete).toBe(false);
    expect(exact1000.nextPage).toBeNull();
    expect(exact1000.comments).toHaveLength(1000);
    expect(fetchSpy).toHaveBeenCalledTimes(20);
    fetchSpy.mockRestore();

    // 2. 1001 comments pauses cleanly at page 10 (nextPage=11) and resumes on turn 2 from startPage=11
    const request = vi.spyOn(client, "request");
    request.mockImplementation(async (_method, path) => {
      const pageMatch = /[?&]page=([0-9]+)/.exec(path);
      const page = Number(pageMatch?.[1] ?? "1");
      if (page <= 10) {
        return {
          status: 200,
          hasNextPage: true,
          data: pages1000[page - 1],
        };
      }
      return {
        status: 200,
        hasNextPage: false,
        data: [mkComment(1001)],
      };
    });

    const turn1 = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
    );
    expect(turn1.truncated).toBe(true);
    expect(turn1.incomplete).toBe(true);
    expect(turn1.nextPage).toBe(11);
    expect(turn1.pageSize).toBe(100);
    expect(turn1.comments).toHaveLength(1000);

    request.mockClear();
    const turn2 = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
      { startPage: turn1.nextPage!, initialPageSize: turn1.pageSize! },
    );
    expect(turn2.truncated).toBe(false);
    expect(turn2.incomplete).toBe(false);
    expect(turn2.nextPage).toBeNull();
    expect(turn2.comments.map((c) => c.id)).toEqual([1001]);
    expect(request).toHaveBeenCalledTimes(1);
    expect(request).toHaveBeenCalledWith(
      "GET",
      "/repos/acme/widgets/issues/42/comments?per_page=100&since=2026-11-27T00%3A00%3A00Z&page=11",
      "read-tok",
    );
  });

  it("preserves scanned progress and retry signals on 429, rate-limited 403, 5xx, and resumed step-down", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");
    const issueUrl = "https://api.example.test/repos/acme/widgets/issues/42";
    const mkComment = (id: number) => ({
      id,
      body: `comment-${id}`,
      author_association: "NONE",
      issue_url: issueUrl,
      user: { login: "reviewsensei[bot]", type: "Bot" },
    });

    // 1. 429 Retry-After on page 2 keeps page 1 comments and returns nextPage=2, retryAfterMs=7000
    request
      .mockResolvedValueOnce({
        status: 200,
        hasNextPage: true,
        data: [mkComment(101), mkComment(102)],
      })
      .mockResolvedValueOnce({
        status: 429,
        data: { message: "secondary rate limit" },
        lookupMetadata: { retry_after: 7 },
      });
    const rateLimited429 = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
    );
    expect(rateLimited429).toMatchObject({
      truncated: true,
      incomplete: true,
      nextPage: 2,
      pageSize: 100,
      retryAfterMs: 7000,
      rateLimited: true,
    });
    expect(rateLimited429.comments.map((c) => c.id)).toEqual([101, 102]);

    // 2. Rate-limited 403 X-RateLimit-Reset honors nowMs and marks rateLimited=true
    request.mockReset();
    request.mockResolvedValueOnce({
      status: 403,
      data: { message: "API rate limit exceeded" },
      lookupMetadata: { rate_limit_remaining: 0, rate_limit_reset: 1_800_000_030 },
    });
    const rateLimited403 = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
      { startPage: 2, initialPageSize: 100, nowMs: 1_800_000_000_000 },
    );
    expect(rateLimited403).toMatchObject({
      truncated: true,
      incomplete: true,
      nextPage: 2,
      pageSize: 100,
      retryAfterMs: 30_000,
      rateLimitResetEpoch: 1_800_000_030,
      rateLimited: true,
    });

    // 3. Permission 403 (no rate-limit signal) still throws github_issue_comment_forbidden
    request.mockReset();
    request.mockResolvedValueOnce({
      status: 403,
      data: { message: "Resource not accessible by integration" },
      lookupMetadata: { rate_limit_remaining: 4999, rate_limit_reset: 1_800_000_030 },
    });
    await expect(
      client.issueCommentsSince("acme/widgets", 42, "2026-11-27T00:00:00Z", "read-tok"),
    ).rejects.toThrow("github_issue_comment_forbidden");

    // 4. 503 transient failure keeps progress and marks transientFailure=true
    request.mockReset();
    request
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: [mkComment(201)] })
      .mockResolvedValueOnce({ status: 503, data: { message: "upstream unavailable" } });
    const transient = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
      { startPage: 2, initialPageSize: 12 },
    );
    expect(transient).toMatchObject({
      truncated: true,
      incomplete: true,
      nextPage: 3,
      pageSize: 12,
      transientFailure: true,
    });
    expect(transient.comments.map((c) => c.id)).toEqual([201]);

    // 5. Resumed turn with startPage > 1 encountering github_response_too_large steps down without skipping
    request.mockReset();
    request
      .mockRejectedValueOnce(new Error("github_response_too_large")) // per_page=25 page=5 (offset 100)
      .mockResolvedValueOnce({
        status: 200,
        hasNextPage: false,
        data: [mkComment(301), mkComment(302)],
      }); // per_page=12 page=9 (floor(100/12)+1 = 9)
    const resumedStepped = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
      { startPage: 5, initialPageSize: 25 },
    );
    expect(resumedStepped.truncated).toBe(false);
    expect(resumedStepped.pageSize).toBe(12);
    expect(resumedStepped.comments.map((c) => c.id)).toEqual([301, 302]);
    expect(request).toHaveBeenNthCalledWith(
      2,
      "GET",
      "/repos/acme/widgets/issues/42/comments?per_page=12&since=2026-11-27T00%3A00%3A00Z&page=9",
      "read-tok",
    );
  });

  it("advances monotonically without livelock when 25 pages remain under maxRequests=40", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");
    const issueUrl = "https://api.example.test/repos/acme/widgets/issues/42";
    const mkComment = (id: number) => ({
      id,
      body: `comment-${id}`,
      author_association: "NONE",
      issue_url: issueUrl,
      user: { login: "reviewsensei[bot]", type: "Bot" },
    });

    // 25 pages at per_page=12 (starting at startPage=10 through page=34 = 25 remaining pages)
    request.mockImplementation(async (_method, path) => {
      const pageMatch = /[?&]page=([0-9]+)/.exec(path);
      const page = Number(pageMatch?.[1] ?? "1");
      const totalPages = 34;
      const pageItems = Array.from({ length: 12 }, (_, idx) => mkComment(page * 100 + idx + 1));
      return {
        status: 200,
        hasNextPage: page < totalPages,
        data: pageItems,
      };
    });

    // Turn 1: remaining 25 pages (10..34) exceeds 40/2=20 verifiable window.
    // Scans & verifies pages 10..29 (20+20 = 40 requests) and advances nextPage=30!
    const turn1 = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
      { startPage: 10, initialPageSize: 12, maxRequests: 40 },
    );
    expect(turn1.truncated).toBe(true);
    expect(turn1.incomplete).toBe(true);
    expect(turn1.nextPage).toBe(30);
    expect(turn1.pageSize).toBe(12);
    expect(turn1.comments).toHaveLength(20 * 12);
    expect(request).toHaveBeenCalledTimes(40);

    // Turn 2: resumes at startPage=30, finishes pages 30..34 (5+5 = 10 requests).
    request.mockClear();
    const turn2 = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
      { startPage: turn1.nextPage!, initialPageSize: turn1.pageSize!, maxRequests: 40 },
    );
    expect(turn2.truncated).toBe(false);
    expect(turn2.incomplete).toBe(false);
    expect(turn2.nextPage).toBeNull();
    expect(turn2.comments).toHaveLength(5 * 12);
    expect(request).toHaveBeenCalledTimes(10);

    const allIds = new Set([...turn1.comments, ...turn2.comments].map((c) => c.id));
    expect(allIds.size).toBe(25 * 12);

    // Also verify extreme maxRequests=1 makes strict forward progress (windowLimit=1).
    request.mockClear();
    const tightTurn = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
      { startPage: 10, initialPageSize: 12, maxRequests: 1 },
    );
    expect(tightTurn.incomplete).toBe(true);
    expect(tightTurn.nextPage).toBe(11);
    expect(request).toHaveBeenCalledTimes(1);
  });

  it("steps down cleanly on mid-page maxComments overflow and discards unverified multi-page prefix on Pass-1 pause", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");
    const issueUrl = "https://api.example.test/repos/acme/widgets/issues/42";
    const mkComment = (id: number) => ({
      id,
      body: `comment-${id}`,
      author_association: "NONE",
      issue_url: issueUrl,
      user: { login: "reviewsensei[bot]", type: "Bot" },
    });

    // 1. RS-C162C9(3): page 1 at initialPageSize=100 has 20 comments (> maxComments=15) -> steps down
    // to pageSize=12, nextPage=1, and subsequent resumed turns drain all 20 comments without skipping.
    const twenty = Array.from({ length: 20 }, (_, idx) => mkComment(idx + 1));
    request.mockImplementation(async (_method, path) => {
      const perPage = Number(/[?&]per_page=([0-9]+)/.exec(path)?.[1] ?? "100");
      const page = Number(/[?&]page=([0-9]+)/.exec(path)?.[1] ?? "1");
      const start = (page - 1) * perPage;
      const slice = twenty.slice(start, start + perPage);
      return {
        status: 200,
        hasNextPage: start + slice.length < twenty.length,
        data: slice,
      };
    });
    const ov1 = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
      { maxComments: 15, initialPageSize: 100 },
    );
    expect(ov1.incomplete).toBe(true);
    expect(ov1.truncated).toBe(true);
    expect(ov1.pageSize).toBe(12);
    expect(ov1.nextPage).toBe(1);
    expect(ov1.comments).toHaveLength(15);

    const ov2 = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
      { startPage: ov1.nextPage!, initialPageSize: ov1.pageSize!, maxComments: 15 },
    );
    expect(ov2.incomplete).toBe(true);
    expect(ov2.truncated).toBe(true);
    expect(ov2.pageSize).toBe(12);
    expect(ov2.nextPage).toBe(2);
    expect(ov2.comments.map((c) => c.id)).toEqual(twenty.slice(0, 12).map((c) => c.id));

    const ov3 = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
      { startPage: ov2.nextPage!, initialPageSize: ov2.pageSize!, maxComments: 15 },
    );
    expect(ov3.incomplete).toBe(false);
    expect(ov3.truncated).toBe(false);
    expect(ov3.nextPage).toBeNull();
    expect([...ov2.comments, ...ov3.comments].map((c) => c.id)).toEqual(twenty.map((c) => c.id));

    // 2. Pass-1 pause on page 3 (>= 2 unverified pages scanned) must NOT advance nextPage past
    // unverified pages 1..2; it must return nextPage=resumeStartPage with empty comments so resume re-verifies.
    request.mockReset();
    request
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: [mkComment(1)] })
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: [mkComment(2)] })
      .mockResolvedValueOnce({
        status: 429,
        data: { message: "secondary rate limit" },
        lookupMetadata: { retry_after: 9 },
      });
    const multiPause = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-11-27T00:00:00Z",
      "read-tok",
      { startPage: 4, initialPageSize: 12 },
    );
    expect(multiPause).toMatchObject({
      truncated: true,
      incomplete: true,
      nextPage: 4,
      pageSize: 12,
      retryAfterMs: 9000,
      rateLimited: true,
      comments: [],
    });
  });

  it("reads bounded PR reviews, review comments, and commit check runs with fail-closed completeness", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");
    const headSha = "a".repeat(40);
    const prUrl = "https://api.example.test/repos/acme/widgets/pulls/42";
    const mkReview = (id: number) => ({
      id,
      commit_id: headSha,
      body: `review-${id}`,
      state: "COMMENTED",
      pull_request_url: prUrl,
      user: { login: "reviewsensei[bot]", type: "Bot" },
      performed_via_github_app: { id: 12345 },
    });
    const mkRc = (id: number) => ({
      id,
      commit_id: headSha,
      original_commit_id: headSha,
      body: `rc-${id}`,
      pull_request_url: prUrl,
      user: { login: "reviewsensei[bot]", type: "Bot" },
      performed_via_github_app: { id: 12345 },
    });
    const mkCheck = (id: number, sha = headSha) => ({
      id,
      head_sha: sha,
      name: "ReviewSensei",
      status: "completed",
      conclusion: "success",
      app: { id: 12345 },
      output: { title: "ReviewSensei", summary: `ck-${id}`, text: null },
    });

    // Multi-page dedupe across pages for pullRequestReviews
    request
      .mockResolvedValueOnce({ status: 200, hasNextPage: true, data: [mkReview(1), mkReview(2)] })
      .mockResolvedValueOnce({ status: 200, hasNextPage: false, data: [mkReview(2), mkReview(3)] });
    const revRes = await client.pullRequestReviews("acme/widgets", 42, "read-tok");
    expect(revRes.complete).toBe(true);
    expect(revRes.reviews.map((r) => r.id)).toEqual([1, 2, 3]);

    // >10 pages fails closed with complete: false
    request.mockReset();
    request.mockResolvedValue({ status: 200, hasNextPage: true, data: [mkRc(1)] });
    const overRc = await client.pullRequestReviewComments("acme/widgets", 42, "read-tok");
    expect(overRc).toEqual({ comments: [], complete: false });
    expect(request).toHaveBeenCalledTimes(10);

    // commitCheckRuns uses ?filter=all and rejects cross-commit head_sha leakage
    request.mockReset();
    request.mockResolvedValueOnce({
      status: 200,
      hasNextPage: false,
      data: { total_count: 1, check_runs: [mkCheck(10, headSha)] },
    });
    const ckOk = await client.commitCheckRuns("acme/widgets", headSha, "read-tok");
    expect(ckOk.complete).toBe(true);
    expect(ckOk.checkRuns.map((c) => c.id)).toEqual([10]);
    expect(request.mock.calls[0]?.[1]).toContain("filter=all");

    request.mockReset();
    request.mockResolvedValueOnce({
      status: 200,
      hasNextPage: false,
      data: { total_count: 1, check_runs: [mkCheck(11, "b".repeat(40))] },
    });
    const ckBadSha = await client.commitCheckRuns("acme/widgets", headSha, "read-tok");
    expect(ckBadSha).toEqual({ checkRuns: [], complete: false });

    // Non-2xx response fails closed
    request.mockReset();
    request.mockResolvedValueOnce({ status: 502, data: { message: "bad gateway" } });
    expect(await client.pullRequestReviews("acme/widgets", 42, "read-tok")).toEqual({
      reviews: [],
      complete: false,
    });

    // Item missing a positive safe-integer id fails closed without partial return
    request.mockReset();
    request.mockResolvedValueOnce({
      status: 200,
      hasNextPage: false,
      data: [{ ...mkReview(1), id: "1" }],
    });
    expect(await client.pullRequestReviews("acme/widgets", 42, "read-tok")).toEqual({
      reviews: [],
      complete: false,
    });
  });

  it("caches GitHubApi.appBotLogin per instance and resets cache after failure", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");

    request.mockResolvedValueOnce({ status: 502, data: { message: "bad gateway" } });
    await expect(client.appBotLogin()).rejects.toThrow("github_app_lookup_failed");
    expect(request).toHaveBeenCalledTimes(1);

    request.mockResolvedValueOnce({ status: 200, data: { slug: "reviewsensei" } });
    await expect(client.appBotLogin()).resolves.toBe("reviewsensei[bot]");
    await expect(client.appBotLogin()).resolves.toBe("reviewsensei[bot]");
    expect(request).toHaveBeenCalledTimes(2);
  });

  it("allows native GitHub bodies over 64 KiB up to MAX_NATIVE_GITHUB_BODY_BYTES while keeping 4 KiB command default", async () => {
    const client = api();
    const request = vi.spyOn(client, "request");
    const issueUrl = "https://api.example.test/repos/acme/widgets/issues/42";
    const prUrl = "https://api.example.test/repos/acme/widgets/pulls/42";
    const largeBody = "—".repeat(22_700); // 68,100 UTF-8 bytes (> 65,536, < 512 KiB)
    const oversizedBody = "a".repeat(MAX_NATIVE_GITHUB_BODY_BYTES + 1);

    // Default inbound command lookup keeps its 4 KiB limit.
    request.mockResolvedValueOnce({
      status: 200,
      data: {
        id: 1,
        body: "x".repeat(4 * 1024 + 1),
        author_association: "OWNER",
        issue_url: issueUrl,
        user: { login: "octocat", type: "User" },
      },
    });
    await expect(client.issueComment("acme/widgets", 42, 1, "read-tok")).rejects.toThrow(
      "github_issue_comment_response_invalid",
    );

    // Native issue comment read with MAX_NATIVE_GITHUB_BODY_BYTES accepts > 64 KiB.
    request.mockResolvedValueOnce({
      status: 200,
      data: {
        id: 2,
        body: largeBody,
        author_association: "NONE",
        issue_url: issueUrl,
        user: { login: "reviewsensei[bot]", type: "Bot" },
      },
    });
    const comment = await client.issueComment(
      "acme/widgets",
      42,
      2,
      "read-tok",
      MAX_NATIVE_GITHUB_BODY_BYTES,
    );
    expect(comment?.body).toBe(largeBody);

    // issueCommentsSince default accepts > 64 KiB.
    request.mockResolvedValueOnce({
      status: 200,
      hasNextPage: false,
      data: [
        {
          id: 2,
          body: largeBody,
          author_association: "NONE",
          issue_url: issueUrl,
          user: { login: "reviewsensei[bot]", type: "Bot" },
        },
      ],
    });
    const page = await client.issueCommentsSince(
      "acme/widgets",
      42,
      "2026-12-31T00:00:00Z",
      "read-tok",
    );
    expect(page.comments).toHaveLength(1);
    expect(page.comments[0]?.body).toBe(largeBody);

    // pullRequestReview and pullRequestReviewComment accept > 64 KiB and reject > MAX_NATIVE_GITHUB_BODY_BYTES.
    request.mockResolvedValueOnce({
      status: 200,
      data: {
        id: 10,
        user: { login: "reviewsensei[bot]", type: "Bot" },
        commit_id: SHA,
        body: largeBody,
        state: "COMMENTED",
        pull_request_url: prUrl,
      },
    });
    const review = await client.pullRequestReview("acme/widgets", 42, 10, "read-tok");
    expect(review?.body).toBe(largeBody);

    request.mockResolvedValueOnce({
      status: 200,
      data: {
        id: 11,
        user: { login: "reviewsensei[bot]", type: "Bot" },
        commit_id: SHA,
        body: oversizedBody,
        state: "COMMENTED",
        pull_request_url: prUrl,
      },
    });
    await expect(
      client.pullRequestReview("acme/widgets", 42, 11, "read-tok"),
    ).rejects.toThrow("github_pull_request_review_response_invalid");

    request.mockResolvedValueOnce({
      status: 200,
      data: {
        id: 20,
        user: { login: "reviewsensei[bot]", type: "Bot" },
        commit_id: SHA,
        original_commit_id: SHA,
        body: largeBody,
        pull_request_url: prUrl,
      },
    });
    const inline = await client.pullRequestReviewComment(
      "acme/widgets",
      42,
      20,
      "read-tok",
    );
    expect(inline?.body).toBe(largeBody);

    request.mockResolvedValueOnce({
      status: 200,
      data: {
        id: 21,
        user: { login: "reviewsensei[bot]", type: "Bot" },
        commit_id: SHA,
        original_commit_id: SHA,
        body: oversizedBody,
        pull_request_url: prUrl,
      },
    });
    await expect(
      client.pullRequestReviewComment("acme/widgets", 42, 21, "read-tok"),
    ).rejects.toThrow("github_pull_request_comment_response_invalid");
  });

  it("recovers oversized issueCommentsSince pages via fetch-level step-down and stays truncated on budget exhaustion", async () => {
    const client = api();
    const issueUrl = "https://api.example.test/repos/acme/widgets/issues/42";
    const largeBody = "—".repeat(22_700); // 68,100 UTF-8 bytes each; 8 items exceed 512 KiB
    const comments = Array.from({ length: 8 }, (_, idx) => ({
      id: idx + 1,
      body: largeBody,
      author_association: "NONE",
      issue_url: issueUrl,
      user: { login: "reviewsensei[bot]", type: "Bot" },
    }));

    const servePages = (items: typeof comments, observedPerPage: number[]) =>
      vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
        const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
        const perPage = Number(url.searchParams.get("per_page") ?? "100");
        const pageNum = Number(url.searchParams.get("page") ?? "1");
        observedPerPage.push(perPage);
        const start = (pageNum - 1) * perPage;
        const slice = items.slice(start, start + perPage);
        const headers = new Headers({ "content-type": "application/json" });
        if (start + perPage < items.length) {
          const nextUrl = new URL(url.toString());
          nextUrl.searchParams.set("page", String(pageNum + 1));
          headers.set("link", `<${nextUrl.toString()}>; rel="next"`);
        }
        return new Response(JSON.stringify(slice), { status: 200, headers });
      });

    const observedPerPage: number[] = [];
    const fetchMock = servePages(comments, observedPerPage);
    try {
      const recovered = await client.issueCommentsSince(
        "acme/widgets",
        42,
        "2026-12-31T00:00:00Z",
        "read-tok",
        { maxRequests: 34 },
      );
      expect(recovered.truncated).toBe(false);
      expect(recovered.incomplete).toBe(false);
      expect(recovered.nextPage).toBeNull();
      expect(recovered.pageSize).toBe(5);
      expect(recovered.comments).toHaveLength(8);
      expect(recovered.comments.every((c) => c.body === largeBody)).toBe(true);
      expect(observedPerPage).toContain(100);
      expect(observedPerPage).toContain(12);
      expect(observedPerPage).toContain(5);
    } finally {
      fetchMock.mockRestore();
    }

    const boundedObserved: number[] = [];
    const boundedFetch = servePages(comments, boundedObserved);
    try {
      const exhausted = await client.issueCommentsSince(
        "acme/widgets",
        42,
        "2026-12-31T00:00:00Z",
        "read-tok",
        { maxRequests: 3 },
      );
      expect(exhausted.truncated).toBe(true);
      expect(exhausted.incomplete).toBe(true);
      expect(boundedFetch).toHaveBeenCalledTimes(3);
    } finally {
      boundedFetch.mockRestore();
    }
  });

  it("recovers oversized pullRequestReviews and pullRequestReviewComments pages via fetch-level step-down and fails closed on exhaustion", async () => {
    const client = api();
    const prUrl = "https://api.example.test/repos/acme/widgets/pulls/42";
    const largeBody = "—".repeat(22_700); // 68,100 UTF-8 bytes each; 8 items exceed 512 KiB
    const body120k = "a".repeat(120_000); // 120,000 bytes each; 5 exceed 512 KiB, 4 fit
    const body200k = "b".repeat(200_000); // 200,000 bytes each; 4 exceed 512 KiB, 2 fit
    const makeReviews = (count: number, body = largeBody) =>
      Array.from({ length: count }, (_, idx) => ({
        id: idx + 1,
        commit_id: SHA,
        body,
        state: "COMMENTED",
        pull_request_url: prUrl,
        user: { login: "reviewsensei[bot]", type: "Bot" },
        performed_via_github_app: { id: 12345 },
      }));
    const makeInlineComments = (count: number, body = largeBody) =>
      Array.from({ length: count }, (_, idx) => ({
        id: idx + 1,
        commit_id: SHA,
        original_commit_id: SHA,
        body,
        pull_request_url: prUrl,
        user: { login: "reviewsensei[bot]", type: "Bot" },
        performed_via_github_app: { id: 12345 },
      }));

    const servePages = <T,>(items: T[], observedPerPage: number[]) =>
      vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
        const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
        const perPage = Number(url.searchParams.get("per_page") ?? "100");
        const pageNum = Number(url.searchParams.get("page") ?? "1");
        observedPerPage.push(perPage);
        const start = (pageNum - 1) * perPage;
        const slice = items.slice(start, start + perPage);
        const headers = new Headers({ "content-type": "application/json" });
        const links: string[] = [];
        if (start + perPage < items.length) {
          const nextUrl = new URL(url.toString());
          nextUrl.searchParams.set("page", String(pageNum + 1));
          links.push(`<${nextUrl.toString()}>; rel="next"`);
        }
        if (pageNum > 1) {
          const prevUrl = new URL(url.toString());
          prevUrl.searchParams.set("page", String(pageNum - 1));
          links.push(`<${prevUrl.toString()}>; rel="prev"`);
        }
        if (links.length > 0) {
          headers.set("link", links.join(", "));
        }
        return new Response(JSON.stringify(slice), { status: 200, headers });
      });

    const reviewPerPage: number[] = [];
    const reviewFetch = servePages(makeReviews(8), reviewPerPage);
    try {
      const res = await client.pullRequestReviews("acme/widgets", 42, "read-tok");
      expect(res.complete).toBe(true);
      expect(res.reviews).toHaveLength(8);
      expect(res.reviews.map((r) => r.id)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
      expect(res.reviews.every((r) => r.body === largeBody)).toBe(true);
      expect(reviewPerPage).toEqual([100, 12, 4, 4]);
    } finally {
      reviewFetch.mockRestore();
    }

    const review120kPerPage: number[] = [];
    const review120kFetch = servePages(makeReviews(8, body120k), review120kPerPage);
    try {
      const res = await client.pullRequestReviews("acme/widgets", 42, "read-tok");
      expect(res.complete).toBe(true);
      expect(res.reviews).toHaveLength(8);
      expect(res.reviews.map((r) => r.id)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
      expect(res.reviews.every((r) => r.body === body120k)).toBe(true);
      expect(review120kPerPage).toEqual([100, 12, 4, 4]);
    } finally {
      review120kFetch.mockRestore();
    }

    const review200kPerPage: number[] = [];
    const review200kFetch = servePages(makeReviews(8, body200k), review200kPerPage);
    try {
      const res = await client.pullRequestReviews("acme/widgets", 42, "read-tok");
      expect(res.complete).toBe(true);
      expect(res.reviews).toHaveLength(8);
      expect(res.reviews.map((r) => r.id)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
      expect(res.reviews.every((r) => r.body === body200k)).toBe(true);
      expect(review200kPerPage).toEqual([100, 12, 4, 2, 2, 2, 2]);
    } finally {
      review200kFetch.mockRestore();
    }

    const inlinePerPage: number[] = [];
    const inlineFetch = servePages(makeInlineComments(8), inlinePerPage);
    try {
      const res = await client.pullRequestReviewComments("acme/widgets", 42, "read-tok");
      expect(res.complete).toBe(true);
      expect(res.comments).toHaveLength(8);
      expect(res.comments.map((c) => c.id)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
      expect(res.comments.every((c) => c.body === largeBody)).toBe(true);
      expect(inlinePerPage).toEqual([100, 12, 4, 4]);
    } finally {
      inlineFetch.mockRestore();
    }

    const exhaustedPerPage: number[] = [];
    const exhaustedFetch = servePages(makeReviews(45), exhaustedPerPage);
    try {
      const res = await client.pullRequestReviews("acme/widgets", 42, "read-tok");
      expect(res).toEqual({ reviews: [], complete: false });
      expect(exhaustedFetch).toHaveBeenCalledTimes(10);
    } finally {
      exhaustedFetch.mockRestore();
    }
  });
});
