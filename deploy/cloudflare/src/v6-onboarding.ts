import { workflowRevisionRevoked, type WorkerEnv } from "./env";
import type { VerifiedDelivery } from "./github-app";
import type { OidcClaims } from "./oidc";
import {
  MAX_SETUP_INSTALL_REPOSITORIES,
  issueV6OnboardingReceipt,
  sha256Hex,
  verifyV6OnboardingReceipt,
  type SetupInstallSelection,
} from "./signed-mac";
import { PUBLIC_REPOSITORY, SETUP_WORKFLOW_PATH } from "./setup-content";
import { parseRepositoryCsv } from "./v6-escrow-crypto";

export const V6_ONBOARDING_TAG = "v6";
export const V6_STABLE_TAG = "v6-stable";
export const V6_STABLE_CANARY_REPOSITORY = "malsabbagh/review-sensei-stable-canary";
export const V6_STABLE_CANARY_ID = 1492927857;
const STABLE_RELEASE_TAG = /^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/;

/** Canary-only qualification, independent of enabling stable for new installs. */
export function stableV6CandidateTag(env: WorkerEnv, claims: OidcClaims, pullRequest?: number): string | null {
  if (env.V6_STABLE_QUALIFICATION_ENABLED !== "true" ||
      env.V6_WORKFLOW_TAG?.trim() !== "v6" ||
      env.V6_WORKFLOW_REF?.trim() || env.V6_PILOT_WORKFLOW_REF?.trim() ||
      env.V6_NEW_INSTALL_ONBOARDING !== undefined ||
      claims.repository !== V6_STABLE_CANARY_REPOSITORY ||
      claims.repository_id !== V6_STABLE_CANARY_ID) return null;
  const prefix = `${PUBLIC_REPOSITORY}/${V6_ONBOARDING_WORKFLOW}@refs/tags/`;
  if (!claims.job_workflow_ref.startsWith(prefix)) return null;
  const tag = claims.job_workflow_ref.slice(prefix.length);
  // After promotion both synthetic PRs must run via the public alias before GA.
  if (tag === V6_STABLE_TAG) {
    if (env.V6_PILOT_REPOSITORIES?.trim() || claims.event_name !== "pull_request" ||
        pullRequest === undefined || !Number.isSafeInteger(pullRequest) || pullRequest < 1 ||
        claims.ref !== `refs/pull/${pullRequest}/merge` ||
        claims.workflow_ref !== `${V6_STABLE_CANARY_REPOSITORY}/${SETUP_WORKFLOW_PATH}@${claims.ref}`) return null;
    return tag;
  }
  return STABLE_RELEASE_TAG.test(tag) ? tag : null;
}

/** Stable can coexist with the GA v6 tag; do not broaden any explicit pilot pin. */
export function stableV6Enabled(env: WorkerEnv): boolean {
  return env.V6_STABLE_ENABLED === "true" &&
    env.V6_WORKFLOW_TAG?.trim() === "v6" &&
    !env.V6_WORKFLOW_REF?.trim() && !env.V6_PILOT_WORKFLOW_REF?.trim() &&
    env.V6_NEW_INSTALL_ONBOARDING === undefined &&
    !env.V6_PILOT_REPOSITORIES?.trim();
}

export const V6_ONBOARDING_WORKFLOW = ".github/workflows/review-sensei-v6.yml";
export const STABLE_WORKFLOW_REF = PUBLIC_REPOSITORY + "/" + V6_ONBOARDING_WORKFLOW + "@refs/tags/" + V6_STABLE_TAG;

export function explicitWorkflowRef(env: WorkerEnv): string | undefined {
  return env.V6_WORKFLOW_REF?.trim() || env.V6_PILOT_WORKFLOW_REF?.trim();
}

export const V6_ONBOARDING_PAUSED_CODE = "v6_onboarding_paused";

/** Return the configured v6 workflow tag if non-empty, else null. */
export function configuredV6WorkflowTag(env: WorkerEnv): string | null {
  const tag = env.V6_WORKFLOW_TAG?.trim() || env.V6_PILOT_WORKFLOW_TAG?.trim() || "";
  return tag || null;
}

/** Return explicit lowercase pilot repository slugs listed in V6_PILOT_REPOSITORIES. */
export function v6EnabledRepositories(env: WorkerEnv): Set<string> {
  return parseRepositoryCsv(env.V6_PILOT_REPOSITORIES);
}

/** Return lowercase repository slugs blocked from new v6 lease acquisitions. */
export function v6RollbackRepositories(env: WorkerEnv): Set<string> {
  return new Set([
    ...parseRepositoryCsv(env.V6_ROLLBACK_REPOSITORIES),
    ...parseRepositoryCsv(env.V6_PILOT_ROLLBACK_REPOSITORIES),
  ]);
}
const CONFIG_LIMIT = 4096;
const LEGACY_TOKEN_DRAIN_MS = 60 * 60 * 1000;
const RECEIPT = /^[A-Za-z0-9_-]{43}$/;
const SHA1 = /^[a-f0-9]{40}$/;
const SLUG = /^[a-z0-9-]{1,100}\/[a-z0-9_.-]{1,100}$/;

export interface SetupInstallIdentity {
  installationId: number;
  repositoryId: number;
  repository: string;
}

interface SetupActivation extends SetupInstallIdentity {
  receipt: string;
  fencedAt?: number;
}

interface ReleasePin {
  tagObject: string;
  sourceSha: string;
}

export interface V6Onboarding {
  setupEnabled: boolean;
  startAt: number;
  source: ReleasePin;
  stable?: ReleasePin;
  activations: ReadonlyMap<number, SetupActivation>;
}

function object(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown> : null;
}

function positiveInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function timestamp(value: unknown): number {
  if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value)) return NaN;
  const milliseconds = Date.parse(value);
  return Number.isFinite(milliseconds) && new Date(milliseconds).toISOString().replace(".000Z", "Z") === value
    ? milliseconds : NaN;
}

function parseActivation(value: unknown, startAt: number): SetupActivation {
  const row = object(value);
  if (row === null || Object.keys(row).length !== (row.fenced_at === undefined ? 4 : 5) ||
      !positiveInteger(row.installation_id) || !positiveInteger(row.repository_id) ||
      typeof row.repository !== "string" || !SLUG.test(row.repository) ||
      typeof row.receipt !== "string" || !RECEIPT.test(row.receipt)) {
    throw new Error("configuration_unavailable");
  }
  const fencedAt = row.fenced_at === undefined ? undefined : timestamp(row.fenced_at);
  if (fencedAt !== undefined && !(fencedAt >= startAt)) {
    throw new Error("configuration_unavailable");
  }
  return {
    installationId: row.installation_id,
    repositoryId: row.repository_id,
    repository: row.repository,
    receipt: row.receipt,
    fencedAt,
  };
}

function releasePin(value: Record<string, unknown>): ReleasePin {
  if (typeof value.tag_object !== "string" || !SHA1.test(value.tag_object) ||
      typeof value.source_sha !== "string" || !SHA1.test(value.source_sha) ||
      value.tag_object === value.source_sha) throw new Error("configuration_unavailable");
  return { tagObject: value.tag_object, sourceSha: value.source_sha };
}

/** The policy enables proposals; each activation authorizes a verified writer cutover. */
export function readV6Onboarding(env: WorkerEnv): V6Onboarding | null {
  const configured = env.V6_NEW_INSTALL_ONBOARDING;
  if (configured === undefined) return null;
  let value: unknown;
  try {
    if (configured.length > CONFIG_LIMIT) throw new Error();
    value = JSON.parse(configured);
  } catch {
    throw new Error("configuration_unavailable");
  }
  const policy = object(value);
  const startAt = timestamp(policy?.start_at);
  const setupEnabled = policy?.setup_enabled;
  const apiUrl = env.GITHUB_API_URL ?? "https://api.github.com";
  const stable = policy?.stable_release === undefined ? undefined : object(policy.stable_release);
  if (policy === null || stable === null || (stable && Object.keys(stable).length !== 2) ||
      Object.keys(policy).length !== (setupEnabled === undefined ? 5 : 6) + (stable ? 1 : 0) ||
      (setupEnabled !== undefined && typeof setupEnabled !== "boolean") ||
      !positiveInteger(policy.app_id) || String(policy.app_id) !== env.GITHUB_APP_ID || env.PUBLIC_WORKFLOW_TAG !== "v5" ||
      (apiUrl !== "https://api.github.com" && apiUrl !== "https://api.github.com/") ||
      !Number.isFinite(startAt) || !Array.isArray(policy.activations)) {
    throw new Error("configuration_unavailable");
  }
  const activations = new Map<number, SetupActivation>();
  const repositories = new Set<string>();
  for (const row of policy.activations) {
    const activation = parseActivation(row, startAt);
    if (activations.has(activation.repositoryId) || repositories.has(activation.repository)) {
      throw new Error("configuration_unavailable");
    }
    repositories.add(activation.repository);
    activations.set(activation.repositoryId, activation);
  }
  return {
    // Source-only policies still admit existing activations. Hold new
    // enrollment until an operator configures the stable runtime release.
    setupEnabled: setupEnabled === true && stable !== undefined,
    startAt,
    source: releasePin(policy),
    stable: stable && releasePin(stable),
    activations,
  };
}

function policyIdentity(policy: V6Onboarding, pin = policy.stable ?? policy.source): string {
  return JSON.stringify([policy.startAt, pin.tagObject, pin.sourceSha]);
}

/** Called only on a GitHub webhook whose original body MAC has verified. */
export async function attestInstallDelivery(
  env: WorkerEnv,
  delivery: VerifiedDelivery,
  body: ArrayBuffer,
  now = Date.now(),
): Promise<SetupInstallSelection | undefined> {
  const policy = readV6Onboarding(env);
  if (policy === null || delivery.event !== "installation" || delivery.action !== "created" || delivery.suspended) {
    return undefined;
  }
  const payload = object(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body)));
  const installation = object(payload?.installation);
  const createdAt = timestamp(installation?.created_at);
  if (!(createdAt <= now) || installation?.id !== delivery.installationId ||
      (installation.app_id !== undefined && String(installation.app_id) !== env.GITHUB_APP_ID)) {
    throw new Error("v6_installation_identity_unavailable");
  }
  if (createdAt < policy.startAt) return undefined;

  const entries = Array.isArray(payload?.repositories) && payload.repositories.length > 0
    ? payload.repositories : [payload?.repository];
  if (entries.length > MAX_SETUP_INSTALL_REPOSITORIES) {
    throw new Error("v6_installation_selection_unavailable");
  }
  const selected = new Set(delivery.repositories.map(repository => repository.toLowerCase()));
  const repositoryIds = new Set<number>();
  for (const entry of entries) {
    const repository = object(entry);
    if (!positiveInteger(repository?.id) || typeof repository.full_name !== "string" ||
        !selected.delete(repository.full_name.toLowerCase()) || repositoryIds.has(repository.id)) {
      throw new Error("v6_installation_selection_unavailable");
    }
    repositoryIds.add(repository.id);
  }
  if (selected.size > 0 || repositoryIds.size === 0) throw new Error("v6_installation_selection_unavailable");
  if (!policy.setupEnabled) {
    throw new Error(V6_ONBOARDING_PAUSED_CODE);
  }
  return {
    createdAt,
    policySha256: await sha256Hex(policyIdentity(policy)),
    repositoryIds: [...repositoryIds].sort((a, b) => a - b),
  };
}

export async function setupSelectionStatus(
  policy: V6Onboarding,
  selection: SetupInstallSelection,
): Promise<"matched" | "paused" | "mismatch"> {
  if (
    selection.createdAt < policy.startAt ||
    selection.policySha256 !== await sha256Hex(policyIdentity(policy))
  ) {
    return "mismatch";
  }
  return policy.setupEnabled ? "matched" : "paused";
}

export async function setupSelectionMatches(policy: V6Onboarding, selection: SetupInstallSelection): Promise<boolean> {
  return (await setupSelectionStatus(policy, selection)) === "matched";
}

// Historical receipts were issued exclusively for bare v6. Keep their exact
// message bytes and bind new receipts to stable so neither can cross channels.
type EnrollmentTag = typeof V6_ONBOARDING_TAG | typeof V6_STABLE_TAG;

function receiptMessage(env: WorkerEnv, policy: V6Onboarding, identity: SetupInstallIdentity, tag: EnrollmentTag): string {
  // A stable receipt authenticates the enrollment even across release
  // rotation or a hold. Admission independently checks the current pin.
  const enrollment = tag === V6_STABLE_TAG ? policy.startAt : policyIdentity(policy, policy.source);
  const fields = [env.GITHUB_APP_ID, enrollment,
    identity.installationId, identity.repositoryId, identity.repository];
  if (tag === V6_STABLE_TAG) fields.push(tag);
  return JSON.stringify(fields);
}

export function generateOnboardingReceipt(
  env: WorkerEnv, policy: V6Onboarding, identity: SetupInstallIdentity, tag: EnrollmentTag,
): Promise<string> {
  if (tag === V6_STABLE_TAG && !policy.stable) throw new Error(V6_ONBOARDING_PAUSED_CODE);
  return issueV6OnboardingReceipt(env.REVIEWSENSEI_SIGNING_KEY ?? "", receiptMessage(env, policy, identity, tag));
}

async function verifyActivation(env: WorkerEnv, policy: V6Onboarding, activation: SetupActivation): Promise<EnrollmentTag> {
  for (const tag of [V6_STABLE_TAG, V6_ONBOARDING_TAG] as const) {
    if (await verifyV6OnboardingReceipt(
      env.REVIEWSENSEI_SIGNING_KEY ?? "", receiptMessage(env, policy, activation, tag), activation.receipt,
    )) return tag;
  }
  throw new Error("configuration_unavailable");
}

export async function v6OnboardingFencesV5(env: WorkerEnv, repositoryId: number): Promise<boolean> {
  const policy = readV6Onboarding(env);
  const activation = policy?.activations.get(repositoryId);
  if (policy === null || activation === undefined) return false;
  await verifyActivation(env, policy, activation);
  return true;
}

interface V6EnrollmentAuthorization {
  installationId: number;
  firstPrAfter: number;
}

/** Bind the enrolled caller to GitHub's ref for the actual PR or default branch. */
export function verifyOnboardingEventRef(claims: OidcClaims, defaultBranch: string | undefined, pr: number): void {
  const usesPrRef = claims.event_name === "pull_request" || claims.event_name === "pull_request_review_comment";
  const ref = usesPrRef ? `refs/pull/${pr}/merge` : defaultBranch && `refs/heads/${defaultBranch}`;
  if (!ref || claims.ref !== ref || !claims.workflow_ref.endsWith("@" + ref)) {
    throw new Error("v6_lease_unauthorized_tuple");
  }
}

/** A configured cutover takes precedence over the older slug-based pilot rule. */
export async function requireV6Admission(
  env: WorkerEnv,
  claims: OidcClaims,
  now = Date.now(),
): Promise<V6EnrollmentAuthorization | null> {
  if (workflowRevisionRevoked(env.REVOKED_V6_WORKFLOW_SHAS, claims.job_workflow_sha)) {
    throw new Error("v6_lease_unauthorized_tuple");
  }
  const policy = readV6Onboarding(env);
  const activation = policy?.activations.get(claims.repository_id);
  const slug = claims.repository.toLowerCase();
  if (policy !== null && activation !== undefined) {
    const channel = await verifyActivation(env, policy, activation);
    const pin = channel === V6_STABLE_TAG ? policy.stable : policy.source;
    if (!pin || (channel === V6_STABLE_TAG && env.V6_STABLE_ENABLED !== "true") ||
        activation.repository !== slug || !["pull_request", "issue_comment", "pull_request_review_comment", "workflow_dispatch"].includes(claims.event_name) ||
        !claims.workflow_ref.toLowerCase().startsWith(slug + "/" + SETUP_WORKFLOW_PATH + "@") ||
        claims.job_workflow_ref !== PUBLIC_REPOSITORY + "/" + V6_ONBOARDING_WORKFLOW + "@refs/tags/" + channel ||
        (claims.job_workflow_sha !== pin.sourceSha && claims.job_workflow_sha !== pin.tagObject)) {
      throw new Error("v6_lease_unauthorized_tuple");
    }
    const firstPrAfter = (activation.fencedAt ?? Infinity) + LEGACY_TOKEN_DRAIN_MS;
    if (!(now >= firstPrAfter)) throw new Error("v6_lease_unauthorized_tuple");
    return { installationId: activation.installationId, firstPrAfter };
  }
  if (policy !== null) {
    if (
      Array.from(policy.activations.values()).some((item) => item.repository === slug) ||
      !v6EnabledRepositories(env).has(slug)
    ) {
      throw new Error("v6_lease_unauthorized_tuple");
    }
    return null;
  }
  const enabledRepos = v6EnabledRepositories(env);
  if (enabledRepos.size > 0) {
    if (!enabledRepos.has(slug)) {
      throw new Error("v6_lease_unauthorized_tuple");
    }
    return null;
  }
  const hasWorkflowTarget =
    configuredV6WorkflowTag(env) !== null ||
    Boolean(env.V6_WORKFLOW_REF?.trim() || env.V6_PILOT_WORKFLOW_REF?.trim());
  if (!hasWorkflowTarget) {
    throw new Error("v6_lease_unauthorized_tuple");
  }
  return null;
}
