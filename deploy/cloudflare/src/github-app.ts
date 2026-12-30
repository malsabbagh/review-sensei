import {
  V6_ONBOARDING_PAUSED_CODE,
  V6_STABLE_TAG,
  STABLE_WORKFLOW_REF,
  explicitWorkflowRef,
  generateOnboardingReceipt,
  readV6Onboarding,
  setupSelectionStatus,
  type V6Onboarding,
} from "./v6-onboarding";
import type { WorkerEnv } from "./env";
import { sha256Hex, type SetupInstallSelection } from "./signed-mac";
import {
  GitHubApi,
  type GitHubApiResponse,
  type InstallationToken,
  type JsonObject,
} from "./github-api";
import {
  CONFIG_PATH,
  DEFAULT_PUBLIC_WORKFLOW_TAG,
  LEGACY_CONFIG_PATH,
  SETUP_FILE_PATHS,
  SETUP_PULL_REQUEST_TITLE,
  SETUP_UNINSTALL_WORKFLOW_PATH,
  SETUP_WORKFLOW_PATH,
  importLegacySetupConfiguration,
  setupV6PullRequestBody,
  buildCurrentV3SetupFiles,
  buildHistoricalV3SetupFiles,
  buildHistoricalProviderParityV4SetupFiles,
  buildHistoricalTaggedV4SetupFiles,
  buildTaggedV4SetupFiles,
  historicalV4UninstallWorkflow,
  historicalV5UninstallWorkflow,
  historicalV5WorkflowTemplate,
  senseiOnlyV5WorkflowTemplate,
  keywordRescanV5WorkflowTemplate,
  preOverrideReasonV5WorkflowTemplate,
  preRecoveryV5WorkflowTemplate,
  historicalPreparedRecoveryV5WorkflowTemplate,
  preparedRecoveryWorkflowTemplate,
  mergeFocusedV4ConfigFile,
  mergeFocusedV4WorkflowTemplate,
  previousProviderParityWorkflowTemplate,
  providerParityWorkflowBeforeDraftSkip,
  providerParityWorkflowTemplate,
  releasedRunnerSwitchV4WorkflowTemplate,
  buildPinnedV4SetupFiles,
  buildV6NewInstallSetupFiles,
  buildV6SetupFiles,
  previousMinimalV5Config,
} from "./setup-content";

// App JWT signing remains in the shared adapter and uses Web Crypto
// RSASSA-PKCS1-v1_5; setup only consumes its bounded REST seam.

export const MAX_WEBHOOK_BODY_BYTES = 1024 * 1024;

const MAX_SETUP_FILE_BYTES = 128 * 1024;
const SETUP_BRANCH_PREFIX = "review-sensei/setup-v5";
const SETUP_COMMIT_MESSAGE = "Add ReviewSensei review setup files";
const OPEN_SETUP_SCAN_PAGE_SIZE = 100;
const MAX_OPEN_SETUP_SCAN_PAGES = 5;
const SETUP_APP_LOGIN = "reviewsensei[bot]";
const REPOSITORY_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const DELIVERY_ID_PATTERN = /^[\x21-\x7e]{1,200}$/;
const EVENT_PATTERN = /^[\x21-\x7e]{1,100}$/;
const REQUIRED_SETUP_PERMISSIONS = [
  "contents",
  "pull_requests",
  "workflows",
] as const;
const SUPPORTED_EVENTS = new Set(["installation", "installation_repositories"]);
const PUBLIC_WORKFLOW_SHA_REFERENCE =
  /malsabbagh\/review-sensei\/\.github\/workflows\/review-sensei-run\.yml@([a-f0-9]{40})/g;
const PUBLIC_WORKFLOW_TAG_REFERENCE =
  /malsabbagh\/review-sensei\/\.github\/workflows\/review-sensei-run\.yml@([A-Za-z0-9][A-Za-z0-9._-]{0,127})/g;

export class WebhookPayloadError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WebhookPayloadError";
  }
}

export class GitHubSetupError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GitHubSetupError";
  }
}

export class GitHubSetupTransientError extends GitHubSetupError {
  constructor(message: string) {
    super(message);
    this.name = "GitHubSetupTransientError";
  }
}

export class GitHubAuthConfigurationError extends GitHubSetupError {
  constructor(message: string) {
    super(message);
    this.name = "GitHubAuthConfigurationError";
  }
}

export interface VerifiedDelivery {
  appId: number;
  event: string;
  action: string;
  installationId: number;
  deliveryId: string;
  onboarding?: SetupInstallSelection;
  repository: string | null;
  repositories: string[];
  suspended: boolean;
  permissions: Record<string, string>;
}

export interface SetupResult {
  repository: string;
  status: string;
  pull_request_number?: number;
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function positiveInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

export function repositorySlug(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= 200 &&
    !/[\r\n]/.test(value) &&
    REPOSITORY_PATTERN.test(value)
  );
}

function normalizePermissions(value: unknown): Record<string, string> {
  if (!isObject(value)) {
    return {};
  }
  const permissions: Record<string, string> = {};
  for (const [key, rawValue] of Object.entries(value)) {
    if (typeof rawValue === "string") {
      const normalizedKey = key.trim().toLowerCase().replaceAll("-", "_");
      permissions[normalizedKey] = rawValue.trim().toLowerCase();
    }
  }
  return permissions;
}

export function hasSetupPermissions(permissions: Record<string, string>): boolean {
  return REQUIRED_SETUP_PERMISSIONS.every(
    (permission) => permissions[permission] === "write",
  );
}

/**
 * Multi-repository setup does not fit in one Workers Free invocation.
 * A single repository setup stays on the webhook request. Several selected
 * repositories, or an installation event whose repository list must be loaded
 * from GitHub, continue one repository per invocation.
 */
export function deferInstallationSetup(delivery: VerifiedDelivery): boolean {
  if (delivery.suspended || !hasSetupPermissions(delivery.permissions)) {
    return false;
  }
  const installationLifecycle =
    delivery.event === "installation" &&
    (delivery.action === "created" || delivery.action === "new_permissions_accepted");
  const repositoriesAdded =
    delivery.event === "installation_repositories" && delivery.action === "added";
  if (!installationLifecycle && !repositoriesAdded) {
    return false;
  }
  if (delivery.repositories.length > 1) {
    return true;
  }
  return installationLifecycle && delivery.repositories.length === 0;
}

function repositoryPath(repository: string): string {
  const [owner, name] = repository.split("/");
  return `${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
}

// Both channels previously wrote these exact root configs on fresh installs.
const PREVIOUS_FULL_CONFIG_SHA256 = "51475979c1354e5f6c5b0c4aad6350345d63d12023ed2f8b364ed6b4ee689bc6";
export const PREVIOUS_FULL_CONFIG_SHA256S = new Set([
  PREVIOUS_FULL_CONFIG_SHA256,
  // Starter v5 root config before adding review_deadline_seconds: 600.
  "186640f3a23648e779dee8c14ba65c3df384f4f432d99bc7885bd4fd56fe7366",
  // Starter v6 root config before adding review_deadline_seconds: 600.
  "5b17db2a011851a2903f43247713b871d151fcc135054b8adad3361fdaf4fac9",
]);

const LEGACY_SHA256: Readonly<Record<string, readonly string[]>> = {
  ".github/workflows/review-sensei-review.yml": [
    // Released setup-v2 Worker output.
    "f32527ebe4476eeadc7fc607d2529190a42a4c39820c9c35e3ae3497c1dc15b2",
    // Released setup-v2 Python output.
    "415ae46804c95dc388c4daa8f31db195a4dfba97ab6de03e1837c7f34d4db3d6",
    // Pre-marker Worker and Python outputs released in 8afa49f.
    "f273b9c220a4e1e8336b776f919f7a83b78d9cc6473ad8920f9a7cd1fe250078",
    "bb43f1cf081a46e03fa83baa4906759e202a9b8915c9f38db2cb0cd7ddd79be8",
    // Released intermediate pre-marker Worker output.
    "4888b04a0e577cb95ceaaabb0b612b55c8cd0aa30aba86fdbfac716d772d57ea",
  ],
  ".github/workflows/review-sensei-uninstall.yml": [
    "350dcf9960e1c325a2ce1e6189ffeb5d993dfc053511791991c67044a0a3edf3",
    "6d330e41a8df5fe7e1a54875091ffc353bbacf6fde727dc28d7bbdc76aedeca0",
    "e4f56f488214db287b05ee45adb3c84db98060d9b73412a459b7f78f087321a5",
  ],
  // The retired v5 configuration location. Its released bytes stay recognized
  // so a stale artifact at that path is never mistaken for operator content.
  [LEGACY_CONFIG_PATH]: [
    // Released setup-v2 and pre-marker outputs.
    "a1ebe48445cab35ffde125b7a8a66253d7a007cbed11dc03118c0b9b14d9a58b",
    "d20c350134df752db4d03a67676c5ee244b1f7421650c620e36fa8ecb22e24af",
    "904d1ef6d8afbdb7a5dc1e9d04f6a0bff87d8a04eb8c1a561a17ed2d877e4987",
  ],
};

async function looksLikeLegacySetup(path: string, content: string): Promise<boolean> {
  const expected = LEGACY_SHA256[path];
  if (expected === undefined) {
    return false;
  }
  return expected.includes(await sha256Hex(content));
}

function looksLikeManagedV3Setup(path: string, content: string): boolean {
  if (path === SETUP_WORKFLOW_PATH) {
    const matches = [...content.matchAll(PUBLIC_WORKFLOW_SHA_REFERENCE)];
    if (matches.length !== 2) {
      return false;
    }
    const publicWorkflowSha = matches[0]?.[1];
    if (
      !publicWorkflowSha ||
      matches.some((match) => match[1] !== publicWorkflowSha)
    ) {
      return false;
    }
    return (
      content === buildCurrentV3SetupFiles(publicWorkflowSha)[0].content ||
      content === buildHistoricalV3SetupFiles(publicWorkflowSha)[0].content
    );
  }
  if (path === SETUP_UNINSTALL_WORKFLOW_PATH) {
    return (
      content === buildCurrentV3SetupFiles("f".repeat(40))[1].content ||
      content === buildHistoricalV3SetupFiles("f".repeat(40))[1].content
    );
  }
  if (path === LEGACY_CONFIG_PATH) {
    return content === buildCurrentV3SetupFiles("f".repeat(40))[2].content;
  }
  return false;
}

function looksLikeManagedV4Setup(path: string, content: string): boolean {
  if (path === SETUP_WORKFLOW_PATH) {
    const shaMatches = [...content.matchAll(PUBLIC_WORKFLOW_SHA_REFERENCE)];
    if (shaMatches.length === 2) {
      const publicWorkflowSha = shaMatches[0]?.[1];
      if (
        publicWorkflowSha &&
        shaMatches.every((match) => match[1] === publicWorkflowSha)
      ) {
        try {
          if (content === buildPinnedV4SetupFiles(publicWorkflowSha)[0].content) {
            return true;
          }
        } catch {
          return false;
        }
      }
    }
    const tagMatches = [...content.matchAll(PUBLIC_WORKFLOW_TAG_REFERENCE)];
    if (tagMatches.length !== 1 && tagMatches.length !== 2) {
      return false;
    }
    const publicWorkflowTag = tagMatches[0]?.[1];
    if (
      !publicWorkflowTag ||
      tagMatches.some((match) => match[1] !== publicWorkflowTag)
    ) {
      return false;
    }
    try {
      return (
        content === mergeFocusedV4WorkflowTemplate(publicWorkflowTag) ||
        content === releasedRunnerSwitchV4WorkflowTemplate(publicWorkflowTag) ||
        content === providerParityWorkflowTemplate(publicWorkflowTag) ||
        content === providerParityWorkflowBeforeDraftSkip(publicWorkflowTag) ||
        content === previousProviderParityWorkflowTemplate(publicWorkflowTag) ||
        content === buildHistoricalTaggedV4SetupFiles(publicWorkflowTag)[0].content ||
        content === buildHistoricalProviderParityV4SetupFiles(publicWorkflowTag)[0].content
      );
    } catch {
      return false;
    }
  }
  if (path === SETUP_UNINSTALL_WORKFLOW_PATH) {
    return content === historicalV4UninstallWorkflow();
  }
  if (path === LEGACY_CONFIG_PATH) {
    return (
      content === mergeFocusedV4ConfigFile() ||
      content === buildHistoricalTaggedV4SetupFiles(DEFAULT_PUBLIC_WORKFLOW_TAG)[2].content
    );
  }
  return false;
}

function needsManualV6RunnerMigration(content: string): boolean {
  const tags = [...content.matchAll(PUBLIC_WORKFLOW_TAG_REFERENCE)];
  const tag = tags[0]?.[1];
  if (tags.length !== 1 || tag === undefined) return false;
  try {
    return content === releasedRunnerSwitchV4WorkflowTemplate(tag);
  } catch {
    return false;
  }
}

/**
 * Recognize a released setup-v5 artifact that is not the current bytes.
 *
 * Only the caller and the uninstall workflow have released setups to
 * recognize. The caller may follow any valid tag and is accepted in known
 * released shapes: the invocation-only caller and the historical caller that
 * carried the workflow policy. The uninstall has the single released shape.
 * The configuration file has none: it was never generated at its current
 * path, so foreign content there is never adopted as managed.
 */
function looksLikeManagedV5Setup(path: string, content: string): boolean {
  if (path === SETUP_WORKFLOW_PATH) {
    const tagMatches = [...content.matchAll(PUBLIC_WORKFLOW_TAG_REFERENCE)];
    if (tagMatches.length !== 1) {
      return false;
    }
    const publicWorkflowTag = tagMatches[0]?.[1];
    if (!publicWorkflowTag) {
      return false;
    }
    try {
      return (
        content === buildTaggedV4SetupFiles(publicWorkflowTag)[0].content ||
        content === historicalV5WorkflowTemplate(publicWorkflowTag) ||
        content === senseiOnlyV5WorkflowTemplate(publicWorkflowTag) ||
        content === keywordRescanV5WorkflowTemplate(publicWorkflowTag) ||
        content === preOverrideReasonV5WorkflowTemplate(publicWorkflowTag) ||
        content === preRecoveryV5WorkflowTemplate(publicWorkflowTag) ||
        content === historicalPreparedRecoveryV5WorkflowTemplate(publicWorkflowTag) ||
        content === preparedRecoveryWorkflowTemplate(publicWorkflowTag)
      );
    } catch {
      return false;
    }
  }
  if (path === SETUP_UNINSTALL_WORKFLOW_PATH) {
    return content === historicalV5UninstallWorkflow();
  }
  if (path === CONFIG_PATH) {
    return content === previousMinimalV5Config();
  }
  return false;
}

/**
 * Recognize released generated bytes at the retired configuration path.
 *
 * A file that is exactly what an earlier setup wrote carries no operator
 * intent beyond the packaged defaults, so it is replaced rather than
 * imported. Anything else there is operator content and is imported once.
 */
async function isManagedLegacyConfiguration(content: string): Promise<boolean> {
  if (await looksLikeLegacySetup(LEGACY_CONFIG_PATH, content)) {
    return true;
  }
  return (
    looksLikeManagedV3Setup(LEGACY_CONFIG_PATH, content) ||
    looksLikeManagedV4Setup(LEGACY_CONFIG_PATH, content)
  );
}

async function isRecognizedManagedSetupFile(
  path: string,
  content: string,
): Promise<boolean> {
  return (
    looksLikeManagedV5Setup(path, content) ||
    looksLikeManagedV4Setup(path, content) ||
    looksLikeManagedV3Setup(path, content) ||
    (await looksLikeLegacySetup(path, content))
  );
}

function decodeJsonBody(body: ArrayBuffer): unknown {
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(body);
    return JSON.parse(text) as unknown;
  } catch {
    throw new WebhookPayloadError("GitHub webhook body was invalid JSON");
  }
}

function repositoriesFromPayload(
  payload: JsonObject,
  key: "repositories" | "repositories_added",
): string[] {
  const value = payload[key];
  if (!Array.isArray(value)) {
    return [];
  }
  const repositories: string[] = [];
  for (const item of value) {
    if (!isObject(item)) {
      continue;
    }
    const fullName = item.full_name;
    if (typeof fullName === "string") {
      if (!repositorySlug(fullName)) {
        throw new WebhookPayloadError("GitHub webhook repository is invalid");
      }
      repositories.push(fullName);
    }
  }
  return repositories;
}

/**
 * Parse the already-HMAC-verified request body and retain only setup metadata.
 * Unsupported event names are a successful no-op so GitHub does not retry
 * events that this narrow installation bootstrap does not own.
 */
export function parseVerifiedDelivery(
  body: ArrayBuffer,
  event: string,
  deliveryId: string,
  appId: number,
): VerifiedDelivery | null {
  if (!EVENT_PATTERN.test(event) || /[\r\n]/.test(event)) {
    throw new WebhookPayloadError("GitHub webhook event is invalid");
  }
  if (!DELIVERY_ID_PATTERN.test(deliveryId) || /[\r\n]/.test(deliveryId)) {
    throw new WebhookPayloadError("GitHub webhook delivery id is invalid");
  }
  if (!SUPPORTED_EVENTS.has(event)) {
    return null;
  }

  const payload = decodeJsonBody(body);
  if (!isObject(payload)) {
    throw new WebhookPayloadError("GitHub webhook body must be an object");
  }
  const action = payload.action;
  if (typeof action !== "string" || !action.trim()) {
    throw new WebhookPayloadError("GitHub webhook action is missing");
  }
  const installation = payload.installation;
  if (!isObject(installation) || !positiveInteger(installation.id)) {
    throw new WebhookPayloadError("GitHub webhook installation is invalid");
  }

  const permissions = normalizePermissions(installation.permissions);
  const suspended =
    installation.suspended_at !== null &&
    installation.suspended_at !== undefined;
  let repository: string | null = null;
  let repositories: string[] = [];
  const needsRepository =
    (event === "installation_repositories" && action === "added") ||
    action === "created" ||
    action === "new_permissions_accepted";

  if (needsRepository) {
    const payloadKey =
      event === "installation_repositories" && action === "added"
        ? "repositories_added"
        : "repositories";
    repositories = repositoriesFromPayload(payload, payloadKey);
    if (
      repositories.length === 0 &&
      !(event === "installation_repositories" && action === "added")
    ) {
      const singleRepository = payload.repository;
      if (isObject(singleRepository) && typeof singleRepository.full_name === "string") {
        if (!repositorySlug(singleRepository.full_name)) {
          throw new WebhookPayloadError("GitHub webhook repository is invalid");
        }
        repository = singleRepository.full_name;
        repositories = [repository];
      }
    }
    const canListInstallationRepositories =
      event === "installation" &&
      (action === "created" || action === "new_permissions_accepted");
    if (repositories.length === 0 && !canListInstallationRepositories) {
      throw new WebhookPayloadError("GitHub webhook repository is missing");
    }
    repository = repositories.length > 0 ? repositories[0] : null;
  }

  return {
    appId,
    event,
    action,
    installationId: installation.id,
    deliveryId,
    repository,
    repositories,
    suspended,
    permissions,
  };
}

function jsonObject(value: unknown, message: string): JsonObject {
  if (!isObject(value)) {
    throw new GitHubSetupError(message);
  }
  return value;
}

function decodeRepositoryFile(data: unknown): string {
  const file = jsonObject(data, "GitHub setup file response was invalid");
  if (file.type !== "file" || file.encoding !== "base64" || file.truncated === true) {
    throw new GitHubSetupError("GitHub setup file response was invalid");
  }
  if (typeof file.content !== "string") {
    throw new GitHubSetupError("GitHub setup file response was invalid");
  }
  const encoded = file.content.replaceAll(/\s+/g, "");
  const maxEncoded = Math.ceil(MAX_SETUP_FILE_BYTES / 3) * 4 + 4;
  if (encoded.length > maxEncoded) {
    throw new GitHubSetupError("GitHub setup file exceeded the configured size limit");
  }
  let binary: string;
  try {
    binary = atob(encoded);
  } catch {
    throw new GitHubSetupError("GitHub setup file response was invalid");
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (bytes.byteLength > MAX_SETUP_FILE_BYTES) {
    throw new GitHubSetupError("GitHub setup file exceeded the configured size limit");
  }
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new GitHubSetupError("GitHub setup file was not valid UTF-8");
  }
}

function requireSuccessful(response: GitHubApiResponse): unknown {
  if (response.status >= 200 && response.status < 300) {
    return response.data;
  }
  if (response.status === 429 || response.status >= 500) {
    throw new GitHubSetupTransientError(`github_request_transient_${response.status}`);
  }
  throw new GitHubSetupError(`github_request_rejected_${response.status}`);
}

function pullRequestNumber(value: unknown): number | null {
  if (!isObject(value) || !positiveInteger(value.number)) {
    return null;
  }
  return value.number;
}

export class GitHubSetupService {
  private readonly github: Pick<
    GitHubApi,
    "request" | "installationToken" | "installationRepositories" | "installationGenerationMatches"
  >;

  constructor(
    private readonly env: WorkerEnv,
    github?: Pick<
      GitHubApi,
      "request" | "installationToken" | "installationRepositories" | "installationGenerationMatches"
    >,
  ) {
    try {
      this.github = github ?? new GitHubApi(env);
    } catch (error) {
      throw new GitHubAuthConfigurationError(
        error instanceof Error ? error.message : "GitHub API is unavailable",
      );
    }
  }

  /**
   * Choose the repositories for one setup pass.
   *
   * A non-empty `repositories` list is the selection, and `repository` is
   * added only when it is absent from that list. An installation
   * created/new_permissions event whose selection is empty loads the
   * installation repository list. That fallback uses `installationId`,
   * `event`, and `action` only. The alarm passes both repository fields
   * empty for an unresolved continuation, so it takes the same fallback.
   * Permissions are not read here.
   */
  async selectSetupRepositories(delivery: VerifiedDelivery): Promise<string[]> {
    if (delivery.suspended) {
      return [];
    }
    let selected: string[];
    if (
      delivery.event === "installation" &&
      ["created", "new_permissions_accepted"].includes(delivery.action)
    ) {
      selected = this.selectedRepositories(delivery);
    } else if (
      delivery.event === "installation_repositories" &&
      delivery.action === "added"
    ) {
      selected = this.selectedRepositories(delivery);
    } else {
      return [];
    }

    if (
      selected.length === 0 &&
      delivery.event === "installation" &&
      ["created", "new_permissions_accepted"].includes(delivery.action)
    ) {
      selected = await this.installationRepositories(delivery.installationId);
    }
    return selected;
  }

  async process(delivery: VerifiedDelivery): Promise<SetupResult[]> {
    const selected = await this.selectSetupRepositories(delivery);
    if (selected.length === 0) {
      return [];
    }

    if (!hasSetupPermissions(delivery.permissions)) {
      return selected.map((repository) => ({
        repository,
        status: "skipped_permissions",
      }));
    }

    const onboarding = readV6Onboarding(this.env);
    if (delivery.onboarding !== undefined) {
      if (onboarding === null) throw new GitHubSetupError("configuration_unavailable");
      const selectionState = await setupSelectionStatus(onboarding, delivery.onboarding);
      if (selectionState === "paused") throw new GitHubSetupError(V6_ONBOARDING_PAUSED_CODE);
      if (selectionState !== "matched") throw new GitHubSetupError("configuration_unavailable");
    }
    // App proposals always target stable. Release qualification runs
    // independently of webhook delivery and of the moving source channel.
    const setupFiles = buildV6SetupFiles(V6_STABLE_TAG);
    const results: SetupResult[] = [];
    const requestedPermissions: Record<string, string> = {
      contents: "write",
      pull_requests: "write",
      workflows: "write",
    };
    for (const repository of selected) {
      const token = await this.installationToken(
        delivery.installationId,
        repository,
        requestedPermissions,
      );
      if (!hasSetupPermissions(token.permissions)) {
        throw new GitHubSetupError("GitHub App installation lacks setup permissions");
      }
      const result = await this.ensureSetupPullRequest(
        repository,
        token.token,
        setupFiles,
        delivery,
        onboarding,
      );
      if (result.status.startsWith("held_")) {
        console.info("github_setup_held", { delivery_id: delivery.deliveryId, reason: result.status });
      }
      results.push(result);
    }
    return results;
  }

  private selectedRepositories(delivery: VerifiedDelivery): string[] {
    const selected = [...delivery.repositories];
    if (delivery.repository && !selected.includes(delivery.repository)) {
      selected.unshift(delivery.repository);
    }
    for (const repository of selected) {
      if (!repositorySlug(repository)) {
        throw new GitHubSetupError("Setup repository must be an owner/repo slug");
      }
    }
    return selected;
  }

  private async installationToken(
    installationId: number,
    repository: string,
    requestedPermissions: Record<string, string>,
  ): Promise<InstallationToken> {
    try {
      return await this.github.installationToken(
        installationId,
        repository,
        requestedPermissions,
      );
    } catch (error) {
      throw new GitHubSetupError(
        error instanceof Error ? error.message : "GitHub App token response was invalid",
      );
    }
  }

  private async installationRepositories(
    installationId: number,
  ): Promise<string[]> {
    try {
      return await this.github.installationRepositories(installationId);
    } catch (error) {
      if (error instanceof GitHubSetupError) {
        throw error;
      }
      throw new GitHubSetupError(
        error instanceof Error
          ? error.message
          : "GitHub installation repositories were unavailable",
      );
    }
  }

  private async ensureSetupPullRequest(
    repository: string,
    installationToken: string,
    setupFiles: readonly { path: string; content: string }[],
    delivery: VerifiedDelivery,
    policy: V6Onboarding | null,
  ): Promise<SetupResult> {
    const { branch: baseBranch, id, fork } = await this.defaultRepository(repository, installationToken);
    const selection = delivery.onboarding;
    let installationId: number | undefined;
    let repositoryId: number | undefined;
    let branch: string | undefined;
    const legacyBranch = "review-sensei/setup-v6-" + delivery.installationId;
    const installBranch = legacyBranch + "-stable";
    const ordinaryBranch = SETUP_BRANCH_PREFIX + "-install-" + delivery.installationId + "-" + V6_STABLE_TAG;
    // Mode changes must not reset a maintainer's decision on this installation.
    const proposalHistory = async () => {
      const heads = policy === null
        ? [ordinaryBranch, installBranch, legacyBranch]
        : [installBranch, legacyBranch, ordinaryBranch];
      for (const head of heads) {
        const number = await this.earlierInstallationPullRequest(repository, installationToken, head, baseBranch);
        if (number !== null) return number;
      }
      return null;
    };
    if (policy !== null) {
      const slug = repository.toLowerCase();
      if (id === undefined || fork === undefined) throw new GitHubSetupError("github_repository_response_invalid");
      const activation = policy.activations.get(id);
      const replacedSlug = activation === undefined &&
        [...policy.activations.values()].some(item => item.repository === slug);
      if (replacedSlug || (activation !== undefined && (
        selection === undefined || activation.installationId !== delivery.installationId || activation.repository !== slug
      ))) return { repository, status: "skipped_v6_enrollment_required" };

      if (selection !== undefined) {
        // A continuation can list repositories added since the original event.
        // Only stable IDs present in the authenticated initial selection can migrate.
        if (fork || !selection.repositoryIds.includes(id) ||
            !(await this.github.installationGenerationMatches(repository, delivery.installationId, selection.createdAt))) {
          return { repository, status: "skipped_v6_enrollment_required" };
        }
      }
      // Respect open and closed proposals on either channel. A legacy branch
      // left behind before PR creation can stay untouched during stable setup.
      const prior = await proposalHistory();
      if (prior !== null) return { repository, status: "skipped_pull_request_exists", pull_request_number: prior };

      // In receipt mode only the attested installation selection may
      // reserve the setup branch. An ordinary continuation cannot prove
      // whether an installation delivery is concurrently creating it.
      if (selection === undefined) return { repository, status: "skipped_v6_enrollment_required" };
      const competing = await this.scanCompetingSetupPullRequests(repository, installationToken, installBranch, id, baseBranch, true);
      if (typeof competing === "number") return { repository, status: "skipped_pull_request_exists", pull_request_number: competing };
      if (competing === "competing") {
        return { repository, status: "skipped_unknown_setup" };
      }
      if (competing === "incomplete") {
        return { repository, status: "skipped_open_pull_requests_incomplete" };
      }
      installationId = delivery.installationId;
      repositoryId = id;
      const receipt = await generateOnboardingReceipt(this.env, policy, { installationId, repositoryId, repository: slug }, V6_STABLE_TAG);
      setupFiles = buildV6NewInstallSetupFiles(receipt, installationId, repositoryId);
      branch = installBranch;
    }

    // Inspect the same immutable base used to create the proposed branch.
    const baseSha = await this.defaultHeadSha(repository, installationToken, baseBranch);
    // The installation ref is the create-only reservation across base changes.
    // Never mint a second ref when an earlier delivery won the race.
    const files = await this.readSetupFiles(repository, installationToken, baseSha);
    const caller = files[SETUP_WORKFLOW_PATH];
    const v6Caller = setupFiles[0];
    let replaceCaller = false;
    if (installationId !== undefined) {
      if (caller === v6Caller.content) return { repository, status: "skipped_current" };
      if (!Object.values(files).every(content => content === null)) {
        const tag = caller == null ? undefined : [...caller.matchAll(PUBLIC_WORKFLOW_TAG_REFERENCE)][0]?.[1];
        if (tag !== DEFAULT_PUBLIC_WORKFLOW_TAG || caller == null ||
            !looksLikeManagedV5Setup(SETUP_WORKFLOW_PATH, caller)) {
          return { repository, status: "skipped_unknown_setup" };
        }
        // A reinstall replaces the exact managed caller at its existing path.
        // Customer configuration and the cleanup workflow stay byte-for-byte.
        replaceCaller = true;
        setupFiles = [v6Caller];
      }
    } else {
      // Already installed source callers keep their chosen channel.
      if (caller === v6Caller.content || caller === buildV6SetupFiles("v6")[0].content) {
        return { repository, status: "skipped_current" };
      }
      // The legacy runner switch applied only to trigger resolution. Do not
      // drop it or apply it automatically to credential-bearing v6 jobs.
      if (caller !== null && needsManualV6RunnerMigration(caller)) {
        return { repository, status: "skipped_runner_selection_unverified" };
      }
      const empty = Object.values(files).every(content => content === null);
      if (!empty && (caller === null || !(await isRecognizedManagedSetupFile(SETUP_WORKFLOW_PATH, caller)))) {
        return { repository, status: "skipped_unknown_setup" };
      }
      // Even a read-only starter cannot establish that earlier writers have
      // drained. Only the verified enrollment path may replace a caller.
      if (!empty) return { repository, status: "skipped_v6_enrollment_required" };
    }

    // Do not replace a working legacy caller during a stable hold. A fresh
    // repository still gets a stable proposal and never falls back to v6.
    if (caller !== null && this.env.V6_STABLE_ENABLED !== "true") {
      return { repository, status: "skipped_stable_admission_held" };
    }

    const legacyConfig = replaceCaller ? null :
      await this.readLegacyConfiguration(repository, installationToken, baseSha);
    const importedConfiguration = legacyConfig === null ? null :
      importLegacySetupConfiguration(legacyConfig, "v6");
    const repositoryFiles = importedConfiguration === null ? setupFiles : setupFiles.map((file) =>
      file.path === CONFIG_PATH ? { ...file, content: importedConfiguration.content } : file);
    if (branch === undefined) {
      if (importedConfiguration?.carried.includes("github.writes")) {
        return { repository, status: "skipped_v6_enrollment_required" };
      }
      // A preceding deployment may already have proposed setup against
      // this default branch. Leave the original branch and PR to its owner.
      // Concurrent ordinary deliveries must contend for the same ref even
      // when they observed different commits. An existing ref never authorizes a POST.
      branch = ordinaryBranch;
      const history = await proposalHistory();
      if (history !== null) {
        return { repository, status: "skipped_pull_request_exists", pull_request_number: history };
      }
      const prior = await this.scanCompetingSetupPullRequests(repository, installationToken, branch, id, baseBranch);
      if (typeof prior === "number") return { repository, status: "skipped_pull_request_exists", pull_request_number: prior };
      if (prior !== "none") return { repository, status: "skipped_open_pull_requests_incomplete" };
    }
    const branchAlreadyExists = await this.branchExists(
      repository,
      installationToken,
      branch,
    );
    // Only the delivery that creates the ref may POST a PR.
    // Other deliveries can read its outcome, never acquire the writer by
    // inspecting bytes. Interrupted setup requires operator recovery.
    const created = !branchAlreadyExists && await this.createBranch(
      repository, installationToken, baseSha, branch, repositoryFiles,
    );
    if (!created && installationId === undefined && !(await this.isManagedSetupBranch(
      repository, installationToken, branch, baseSha, repositoryFiles, legacyConfig,
    ))) {
      return { repository, status: "skipped_branch_conflict" };
    }
    // Recheck operator decisions after branch reservation as well as before.
    const existingAfterBranch = await proposalHistory();
    if (existingAfterBranch !== null) {
      return {
        repository,
        status: "skipped_pull_request_exists",
        pull_request_number: existingAfterBranch,
      };
    }
    if (!created) {
      return { repository, status: installationId === undefined
        ? "held_setup_branch_conflict" : "held_enrollment_branch_conflict" };
    }
    // Always propose the same bundled caller. An explicit coordinator pin
    // can block its use, so flag that conflict before merge without disclosing
    // the pin or resolving either release. Enrollment has its own policy.
    const pin = installationId === undefined ? explicitWorkflowRef(this.env) : undefined;
    const pinConflict = Boolean(pin && pin !== STABLE_WORKFLOW_REF);
    const holds: string[] = [];
    if (installationId !== undefined) holds.push("confirm the promoted release matches the enrollment pin");
    if (this.env.V6_STABLE_ENABLED !== "true") holds.push("enable stable admission");
    if (pinConflict) holds.push("clear or align the explicit workflow pin with the stable caller");
    const notice = holds.length
      ? "**Keep this PR in draft.** The App operator must " + holds.join(" and ") +
        " before marking this PR ready.\n\n"
      : "";
    const response = await this.request(
      "POST",
      `/repos/${repositoryPath(repository)}/pulls`,
      installationToken,
      {
        title: SETUP_PULL_REQUEST_TITLE,
        ...(holds.length ? { draft: true } : {}),
        head: branch,
        base: baseBranch,
        body: installationId !== undefined
          ? notice + "This setup proposes `review-sensei-v6.yml@v6-stable` for GitHub App installation " + installationId +
            " and repository " + repositoryId + ". Before merging, settle outstanding writes " +
            "and complete the v5 writer fence and token drain."
          : notice + setupV6PullRequestBody(importedConfiguration?.carried ?? [], replaceCaller, V6_STABLE_TAG),
      },
    );
    if (response.status === 422) {
      // GitHub rejects a second open PR for the same head/base. Re-read the
      // proposal history so that concurrent deliveries remain idempotent.
      const existingAfterCreate = await this.earlierInstallationPullRequest(
        repository,
        installationToken,
        branch,
        baseBranch,
      );
      if (existingAfterCreate !== null) {
        return {
          repository,
          status: "skipped_pull_request_exists",
          pull_request_number: existingAfterCreate,
        };
      }
    }
    // A plan or policy can reject draft creation. Never silently publish
    // a ready PR. Leave the verified branch available for operator recovery.
    if (holds.length && [400, 403, 422].includes(response.status)) {
      return { repository, status: "held_draft_creation_rejected" };
    }
    const pullRequest = jsonObject(
      requireSuccessful(response),
      "GitHub setup response did not include a pull request",
    );
    const number = pullRequestNumber(pullRequest);
    if (number === null) {
      throw new GitHubSetupError("GitHub setup response did not include a pull request number");
    }
    return {
      repository,
      status: "created",
      pull_request_number: number,
    };
  }

  private async readSetupFiles(
    repository: string,
    token: string,
    ref: string,
    paths: readonly string[] = SETUP_FILE_PATHS,
  ): Promise<Record<string, string | null>> {
    const files: Record<string, string | null> = {};
    for (const path of paths) {
      const encodedPath = path.split("/").map(encodeURIComponent).join("/");
      const response = await this.request(
        "GET",
        `/repos/${repositoryPath(repository)}/contents/${encodedPath}?ref=${encodeURIComponent(ref)}`,
        token,
      );
      files[path] = response.status === 404 ? null : decodeRepositoryFile(requireSuccessful(response));
    }
    return files;
  }

  private async readLegacyConfiguration(
    repository: string,
    token: string,
    baseBranch: string,
  ): Promise<string | null> {
    const encodedPath = LEGACY_CONFIG_PATH.split("/")
      .map((segment) => encodeURIComponent(segment))
      .join("/");
    const response = await this.request(
      "GET",
      `/repos/${repositoryPath(repository)}/contents/${encodedPath}?ref=${encodeURIComponent(baseBranch)}`,
      token,
    );
    if (response.status === 404) {
      return null;
    }
    const content = decodeRepositoryFile(requireSuccessful(response));
    if (await isManagedLegacyConfiguration(content)) {
      return null;
    }
    return content;
  }

  private async defaultRepository(
    repository: string,
    token: string,
  ): Promise<{ branch: string; id?: number; fork?: boolean }> {
    const response = await this.request(
      "GET",
      `/repos/${repositoryPath(repository)}`,
      token,
    );
    const data = jsonObject(
      requireSuccessful(response),
      "GitHub setup response was invalid",
    );
    if (typeof data.default_branch !== "string" || !data.default_branch.trim()) {
      throw new GitHubSetupError("GitHub setup response did not include a default branch");
    }
    return {
      branch: data.default_branch,
      id: positiveInteger(data.id) ? data.id : undefined,
      fork: typeof data.fork === "boolean" ? data.fork : undefined,
    };
  }

  private async branchExists(
    repository: string,
    token: string,
    branch: string,
  ): Promise<boolean> {
    const response = await this.request(
      "GET",
      `/repos/${repositoryPath(repository)}/branches/${encodeURIComponent(branch)}`,
      token,
    );
    if (response.status === 404) {
      return false;
    }
    requireSuccessful(response);
    return true;
  }

  private async defaultHeadSha(
    repository: string,
    token: string,
    baseBranch: string,
  ): Promise<string> {
    const response = await this.request(
      "GET",
      `/repos/${repositoryPath(repository)}/git/ref/heads/${encodeURIComponent(baseBranch)}`,
      token,
    );
    const data = jsonObject(
      requireSuccessful(response),
      "GitHub setup response did not include a base ref",
    );
    const object = jsonObject(
      data.object,
      "GitHub setup response did not include a base ref",
    );
    if (typeof object.sha !== "string" || !/^[a-f0-9]{40}$/.test(object.sha)) {
      throw new GitHubSetupError("GitHub setup response did not include a base commit");
    }
    return object.sha;
  }

  private async isManagedSetupBranch(
    repository: string,
    token: string,
    branch: string,
    baseSha: string,
    v6Files: readonly { path: string; content: string }[],
    legacyConfig: string | null = null,
  ): Promise<boolean> {
    const response = await this.request(
      "GET",
      `/repos/${repositoryPath(repository)}/branches/${encodeURIComponent(branch)}`,
      token,
    );
    const data = jsonObject(
      requireSuccessful(response),
      "GitHub setup branch response was invalid",
    );
    const commit = jsonObject(data.commit, "GitHub setup branch response was invalid");
    const metadata = jsonObject(
      commit.commit,
      "GitHub setup branch response was invalid",
    );
    const sha = commit.sha;
    const parents = commit.parents;
    const author = commit.author;
    if (
      typeof sha !== "string" ||
      !/^[a-f0-9]{40}$/.test(sha) ||
      metadata.message !== SETUP_COMMIT_MESSAGE ||
      !Array.isArray(parents) ||
      parents.length !== 1 ||
      !isObject(parents[0]) ||
      typeof parents[0].sha !== "string" ||
      parents[0].sha !== baseSha ||
      !isObject(author) ||
      author.login !== SETUP_APP_LOGIN ||
      author.type !== "Bot"
    ) {
      return false;
    }
    const comparisonResponse = await this.request(
      "GET",
      `/repos/${repositoryPath(repository)}/compare/${parents[0].sha}...${sha}`,
      token,
    );
    const comparison = jsonObject(
      requireSuccessful(comparisonResponse),
      "GitHub setup branch comparison was invalid",
    );
    if (!Array.isArray(comparison.files) || comparison.files.length === 0) {
      return false;
    }
    const allowedPaths = v6Files.map(file => file.path);
    const generatedOnly = comparison.files.every(
      (file) =>
        isObject(file) &&
        typeof file.filename === "string" &&
        allowedPaths.includes(file.filename) &&
        (file.previous_filename === undefined ||
          (typeof file.previous_filename === "string" &&
            allowedPaths.includes(file.previous_filename))),
    );
    if (!generatedOnly) return false;
    const files = await this.readSetupFiles(repository, token, branch, allowedPaths);
    for (const file of v6Files) {
      const actual = files[file.path];
      if (actual === file.content) continue;
      if (file.path !== CONFIG_PATH || typeof actual !== "string") return false;
      // Current bytes matched above. Before this update both channels used
      // the v5 renderer for retired imports and the same full starter config.
      const previousMatches = legacyConfig === null
        ? PREVIOUS_FULL_CONFIG_SHA256S.has(await sha256Hex(actual))
        : actual === importLegacySetupConfiguration(legacyConfig, "v5").content;
      if (!previousMatches) return false;
    }
    return true;
  }

  private async createBranch(
    repository: string,
    token: string,
    baseSha: string,
    branch: string,
    setupFiles: readonly { path: string; content: string }[],
  ): Promise<boolean> {
    const treeResponse = await this.request(
      "POST",
      "/repos/" + repositoryPath(repository) + "/git/trees",
      token,
      {
        base_tree: baseSha,
        tree: setupFiles.map((file) => ({
          path: file.path,
          mode: "100644",
          type: "blob",
          content: file.content,
        })),
      },
    );
    const tree = jsonObject(
      requireSuccessful(treeResponse),
      "GitHub setup response did not include a tree",
    );
    if (typeof tree.sha !== "string" || !tree.sha) {
      throw new GitHubSetupError("GitHub setup response did not include a tree");
    }

    const commitResponse = await this.request(
      "POST",
      "/repos/" + repositoryPath(repository) + "/git/commits",
      token,
      {
        message: SETUP_COMMIT_MESSAGE,
        tree: tree.sha,
        parents: [baseSha],
      },
    );
    const commit = jsonObject(
      requireSuccessful(commitResponse),
      "GitHub setup response did not include a commit",
    );
    if (typeof commit.sha !== "string" || !commit.sha) {
      throw new GitHubSetupError("GitHub setup response did not include a commit");
    }

    const refResponse = await this.request(
      "POST",
      "/repos/" + repositoryPath(repository) + "/git/refs",
      token,
      { ref: `refs/heads/${branch}`, sha: commit.sha },
    );
    if (refResponse.status === 422) {
      return false;
    }
    requireSuccessful(refResponse);
    return true;
  }

  private async scanCompetingSetupPullRequests(
    repository: string,
    token: string,
    branch: string,
    repositoryId: number | undefined,
    baseBranch: string,
    enrollment = false,
  ): Promise<"none" | "competing" | "incomplete" | number> {
    for (let page = 1; page <= MAX_OPEN_SETUP_SCAN_PAGES; page += 1) {
      const response = await this.request(
        "GET",
        `/repos/${repositoryPath(repository)}/pulls?state=open&per_page=${OPEN_SETUP_SCAN_PAGE_SIZE}&page=${page}&base=${encodeURIComponent(baseBranch)}`,
        token,
      );
      const data = requireSuccessful(response);
      if (!Array.isArray(data) || data.length > OPEN_SETUP_SCAN_PAGE_SIZE) {
        return "incomplete";
      }
      for (const item of data) {
        if (!isObject(item) || !isObject(item.head) || typeof item.head.ref !== "string") {
          return "incomplete";
        }
        if (!/^review-sensei\/setup(?:-|$)/.test(item.head.ref)) continue;
        if (!enrollment) {
          // PRs follow their target branch as it advances. Receipt branches
          // encode the installation, so check their actual target as well.
          const receipt = /^review-sensei\/setup-v6-[1-9][0-9]*(?:-stable)?$/.test(item.head.ref);
          const ordinary = /^review-sensei\/setup-v5-install-[1-9][0-9]*-v6-stable$/.test(item.head.ref);
          if (!receipt && !ordinary && !/^review-sensei\/setup-v[345]-[a-f0-9]{12}-/.test(item.head.ref)) continue;
        }
        if (!isObject(item.base) || typeof item.base.ref !== "string" || !item.base.ref) return "incomplete";
        if (item.base.ref !== baseBranch) continue;
        if (repositoryId === undefined || !isObject(item.head.repo) || !positiveInteger(item.head.repo.id)) {
          return "incomplete";
        }
        if (item.head.repo.id === repositoryId) {
          if (!enrollment || item.head.ref === branch) return pullRequestNumber(item) ?? "incomplete";
          return "competing";
        }
      }
      const hasMore =
        response.hasNextPage === true ||
        (response.hasNextPage === undefined && data.length === OPEN_SETUP_SCAN_PAGE_SIZE);
      if (!hasMore) {
        return "none";
      }
    }
    return "incomplete";
  }

  private async earlierInstallationPullRequest(
    repository: string,
    token: string,
    branch: string,
    baseBranch: string,
  ): Promise<number | null> {
    // A proposal can close during redelivery. Read both states together so
    // it cannot disappear between a closed lookup and a later open lookup.
    const query = new URLSearchParams({
      head: repository.split("/", 1)[0] + ":" + branch, state: "all", per_page: String(OPEN_SETUP_SCAN_PAGE_SIZE),
    });
    const response = await this.request(
      "GET", "/repos/" + repositoryPath(repository) + "/pulls?" + query.toString(), token,
    );
    const data = requireSuccessful(response);
    if (!Array.isArray(data)) throw new GitHubSetupError("github_setup_history_unavailable");
    for (const item of data) {
      if (!isObject(item) || (item.state !== "open" && item.state !== "closed")) {
        throw new GitHubSetupError("github_setup_history_unavailable");
      }
      if (item.state === "open") {
        if (!isObject(item.base) || typeof item.base.ref !== "string" || !item.base.ref) {
          throw new GitHubSetupError("github_setup_history_unavailable");
        }
        if (item.base.ref !== baseBranch) continue;
      }
      const number = pullRequestNumber(item);
      if (number === null) throw new GitHubSetupError("github_setup_history_unavailable");
      return number;
    }
    // A single installation-scoped head should have very few proposals.
    // Never infer absence from an incomplete history.
    if (response.hasNextPage || data.length >= OPEN_SETUP_SCAN_PAGE_SIZE) {
      throw new GitHubSetupError("github_setup_history_unavailable");
    }
    return null;
  }

  private async request(
    method: string,
    path: string,
    token: string | undefined,
    body?: JsonObject,
  ): Promise<GitHubApiResponse> {
    try {
      return await this.github.request(method, path, token, body);
    } catch (error) {
      if (
        error instanceof GitHubSetupError ||
        error instanceof GitHubSetupTransientError
      ) {
        throw error;
      }
      throw new GitHubSetupTransientError("GitHub request failed");
    }
  }
}

export async function processDelivery(
  delivery: VerifiedDelivery,
  env: WorkerEnv,
): Promise<SetupResult[]> {
  return new GitHubSetupService(env).process(delivery);
}
