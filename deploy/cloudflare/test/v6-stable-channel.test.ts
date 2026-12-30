import { describe, expect, it } from "vitest";
import type { WorkerEnv } from "../src/env";
import type { OidcClaims } from "../src/oidc";
import {
  ordinaryStableAdmitted, stableV6CandidateTag, stableV6Enabled,
  STABLE_WORKFLOW_REF, V6_STABLE_CANARY_ID, V6_STABLE_CANARY_REPOSITORY,
} from "../src/v6-onboarding";

const prefix = "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/";
const mode = {
  V6_WORKFLOW_TAG: "v6", V6_STABLE_QUALIFICATION_ENABLED: "true",
} as WorkerEnv;
const candidate = {
  repository: V6_STABLE_CANARY_REPOSITORY,
  repository_id: V6_STABLE_CANARY_ID,
  job_workflow_ref: prefix + "v1.2.3",
} as OidcClaims;

describe("stable channel rollout controls", () => {
  it("enables stable alongside the GA v6 tag and isolates release candidates", () => {
    expect(stableV6CandidateTag(mode, candidate)).toBe("v1.2.3");
    expect(stableV6CandidateTag(mode, { ...candidate, job_workflow_ref: prefix + "v6-stable" })).toBeNull();
    expect(stableV6Enabled(mode)).toBe(true);
    for (const override of [
      { V6_WORKFLOW_TAG: "v6-pilot" },
      { V6_WORKFLOW_REF: prefix + "v6" },
      { V6_PILOT_WORKFLOW_REF: prefix + "v6" },
      { V6_PILOT_REPOSITORIES: "acme/widgets" },
      { V6_NEW_INSTALL_ONBOARDING: "{}" },
    ]) expect(stableV6Enabled({ ...mode, ...override })).toBe(false);
  });

  it("matches coordinator ordinary stable admission for setup draft checks", () => {
    expect(ordinaryStableAdmitted(mode, "acme/widgets")).toBe(true);
    expect(ordinaryStableAdmitted({ ...mode, V6_WORKFLOW_TAG: undefined }, "acme/widgets")).toBe(false);
    expect(ordinaryStableAdmitted({ ...mode, V6_WORKFLOW_TAG: "v6-pilot" }, "acme/widgets")).toBe(false);
    expect(ordinaryStableAdmitted({ ...mode, V6_PILOT_REPOSITORIES: "other/repo" }, "acme/widgets")).toBe(false);
    expect(ordinaryStableAdmitted({ ...mode, V6_PILOT_REPOSITORIES: "acme/widgets" }, "acme/widgets")).toBe(false);
    expect(ordinaryStableAdmitted({ ...mode, V6_WORKFLOW_REF: prefix + "v6" }, "acme/widgets")).toBe(false);
    expect(ordinaryStableAdmitted({ ...mode, V6_WORKFLOW_REF: STABLE_WORKFLOW_REF }, "acme/widgets")).toBe(true);
    expect(ordinaryStableAdmitted({
      ...mode, V6_PILOT_REPOSITORIES: "acme/widgets", V6_WORKFLOW_REF: STABLE_WORKFLOW_REF,
    }, "acme/widgets")).toBe(true);
    expect(ordinaryStableAdmitted({
      ...mode, V6_PILOT_REPOSITORIES: "other/repo", V6_WORKFLOW_REF: STABLE_WORKFLOW_REF,
    }, "acme/widgets")).toBe(false);
    expect(ordinaryStableAdmitted({ ...mode, V6_ROLLBACK_REPOSITORIES: "acme/widgets" }, "acme/widgets")).toBe(false);
    expect(ordinaryStableAdmitted({ ...mode, V6_PILOT_ROLLBACK_REPOSITORIES: "acme/widgets" }, "acme/widgets")).toBe(false);
    expect(ordinaryStableAdmitted({ ...mode, V6_ROLLBACK_REPOSITORIES: "other/repo" }, "acme/widgets")).toBe(true);
  });

  it("rejects reused slugs, moved paths, non-release refs, and policy overrides", () => {
    for (const change of [
      { repository_id: V6_STABLE_CANARY_ID + 1 },
      { repository: "other/review-sensei-stable-canary" },
      { job_workflow_ref: prefix + "v6" },
      { job_workflow_ref: prefix + "v01.2.3" },
      { job_workflow_ref: prefix.replace("refs/tags/", "refs/heads/") + "v1.2.3" },
      { job_workflow_ref: prefix.replace("v6.yml", "v6-pilot.yml") + "v1.2.3" },
    ]) expect(stableV6CandidateTag(mode, { ...candidate, ...change })).toBeNull();

    for (const change of [
      { V6_STABLE_QUALIFICATION_ENABLED: undefined },
      { V6_WORKFLOW_TAG: "v6-pilot" },
      { V6_WORKFLOW_REF: prefix + "v6" },
      { V6_NEW_INSTALL_ONBOARDING: "{}" },
    ]) expect(stableV6CandidateTag({ ...mode, ...change }, candidate)).toBeNull();
  });
});
