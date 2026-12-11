import v6Contract from "../../../packages/python/review-sensei-github/src/review_sensei_github/fixtures/v6-setup-contract.json";
import {
  V6_ONBOARDING_PAUSED_CODE,
  V6_ONBOARDING_TAG,
  V6_STABLE_TAG,
  stableV6Enabled,
  configuredV6WorkflowTag,
  generateOnboardingReceipt,
  onboardingRuntimeMatches,
  readV6Onboarding,
  setupSelectionStatus,
  v6EnabledRepositories,
  type V6Onboarding,
} from "./v6-onboarding";
import type { WorkerEnv } from "./env";
import { sha256Hex, type SetupInstallSelection } from "./signed-mac";
import {
  GitHubApi,
  type GitHubApiResponse,
  type InstallationToken,
  type PublicWorkflowRuntimeShas,
  type JsonObject,
} from "./github-api";
import {
  CONFIG_PATH,
  DEFAULT_PUBLIC_WORKFLOW_TAG,
  LEGACY_CONFIG_PATH,
  PUBLIC_REPOSITORY,
  SETUP_FILE_PATHS,
  SETUP_PULL_REQUEST_TITLE,
  SETUP_UNINSTALL_WORKFLOW_PATH,
  SETUP_VERSION,
  SETUP_WORKFLOW_PATH,
  importLegacySetupConfiguration,
  setupPullRequestBody,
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
  buildSetupFiles,
  buildV6NewInstallSetupFiles,
  buildV6SetupFiles,
  previousMinimalV5Config,
  validatePublicWorkflowSha,
  validatePublicWorkflowTag,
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
const SETUP_VERSION_PATTERN = /^[ \t]*#[ \t]*ReviewSensei setup version:[ \t]*(\d+)[ \t]*$/m;
const SETUP_VERSION_PREFIX = "ReviewSensei setup version:";
const PUBLIC_WORKFLOW_SHA_REFERENCE =
  /malsabbagh\/review-sensei\/\.github\/workflows\/review-sensei-run\.yml@([a-f0-9]{40})/g;
const PUBLIC_WORKFLOW_TAG_REFERENCE =
  /malsabbagh\/review-sensei\/\.github\/workflows\/review-sensei-run\.yml@([A-Za-z0-9][A-Za-z0-9._-]{0,127})/g;

type SetupInspectionState = "absent" | "migration" | "current" | "unknown";

function setupBranch(
  baseSha: string,
  publicWorkflowTag: string,
): string {
  if (!/^[a-f0-9]{40}$/.test(baseSha)) {
    throw new GitHubSetupError("Setup branch inputs were invalid");
  }
  return `${SETUP_BRANCH_PREFIX}-${baseSha.slice(0, 12)}-${validatePublicWorkflowTag(publicWorkflowTag)}`;
}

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

function setupMarkerVersion(content: string): number | null {
  const match = content.match(SETUP_VERSION_PATTERN);
  if (!match) {
    return null;
  }
  const version = Number(match[1]);
  return Number.isSafeInteger(version) ? version : null;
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

async function looksLikeCurrentSetup(
  path: string,
  content: string,
  publicWorkflowTag: string,
): Promise<boolean> {
  const canonical = buildSetupFiles(publicWorkflowTag).find(
    (file) => file.path === path,
  );
  return canonical?.content === content ||
    (path === CONFIG_PATH && PREVIOUS_FULL_CONFIG_SHA256S.has(await sha256Hex(content)));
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

async function classifySetupFiles(
  files: Record<string, string | null>,
  publicWorkflowTag: string,
): Promise<SetupInspectionState> {
  const present = Object.entries(files).filter(
    (entry): entry is [string, string] => entry[1] !== null,
  );
  if (present.length === 0) {
    return "absent";
  }

  let hasManaged = false;
  let hasCurrent = false;
  for (const [path, content] of present) {
    const marker = setupMarkerVersion(content);
    if (content.includes(SETUP_VERSION_PREFIX) && marker === null) {
      return "unknown";
    }
    if (marker !== null) {
      if (marker > SETUP_VERSION) {
        return "unknown";
      }
      if (marker === SETUP_VERSION) {
        if (await looksLikeCurrentSetup(path, content, publicWorkflowTag)) {
          hasCurrent = true;
        } else if (looksLikeManagedV5Setup(path, content)) {
          hasManaged = true;
        } else if (looksLikeManagedV4Setup(path, content)) {
          hasManaged = true;
        } else {
          return "unknown";
        }
      } else if (marker === 4) {
        if (!looksLikeManagedV4Setup(path, content)) {
          return "unknown";
        }
        hasManaged = true;
      } else if (marker === 3) {
        if (!looksLikeManagedV3Setup(path, content)) {
          return "unknown";
        }
        hasManaged = true;
      } else {
        if (!(await looksLikeLegacySetup(path, content))) {
          return "unknown";
        }
        hasManaged = true;
      }
      continue;
    }
    if (await looksLikeLegacySetup(path, content)) {
      hasManaged = true;
      continue;
    }
    return "unknown";
  }

  if (present.length === SETUP_FILE_PATHS.length && hasCurrent && !hasManaged) {
    return "current";
  }
  if (hasManaged || hasCurrent) {
    return "migration";
  }
  return "unknown";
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
    "request" | "installationToken" | "installationRepositories" | "publicWorkflowSha" | "publicWorkflowRuntimeShas" | "installationGenerationMatches"
  >;

  constructor(
    private readonly env: WorkerEnv,
    github?: Pick<
      GitHubApi,
      "request" | "installationToken" | "installationRepositories" | "publicWorkflowSha" | "publicWorkflowRuntimeShas" | "installationGenerationMatches"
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
    const publicWorkflowTag = validatePublicWorkflowTag(
      this.env.PUBLIC_WORKFLOW_TAG ?? "",
    );
    const configuredV6Tag = configuredV6WorkflowTag(this.env);
    const defaultV6Tag =
      onboarding === null && v6EnabledRepositories(this.env).size === 0 && configuredV6Tag !== null
        ? validatePublicWorkflowTag(configuredV6Tag)
        : undefined;
    if (defaultV6Tag === undefined && publicWorkflowTag === "v6") {
      throw new GitHubSetupError("v6_setup_caller_contract_mismatch");
    }
    const setupFiles =
      defaultV6Tag !== undefined
        ? buildV6SetupFiles(defaultV6Tag)
        : buildSetupFiles(publicWorkflowTag);
    if (defaultV6Tag !== undefined) {
      const runtime = await this.github.publicWorkflowRuntimeShas(defaultV6Tag);
      await this.requireV6CallerContract(defaultV6Tag, setupFiles[0].content, runtime);
    } else {
      await this.resolvePublicWorkflowSha(publicWorkflowTag);
    }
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
      results.push(
        await this.ensureSetupPullRequest(
          repository,
          token.token,
          setupFiles,
          publicWorkflowTag,
          onboarding === null ? undefined : { policy: onboarding, delivery },
          defaultV6Tag,
          stableV6Enabled(this.env) && delivery.event === "installation" && delivery.action === "created",
        ),
      );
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

  private async resolvePublicWorkflowSha(publicWorkflowTag: string): Promise<string> {
    try {
      return validatePublicWorkflowSha(
        await this.github.publicWorkflowSha(publicWorkflowTag),
      );
    } catch (error) {
      throw new GitHubSetupError(
        error instanceof Error
          ? error.message
          : "Public ReviewSensei workflow tag could not be resolved",
      );
    }
  }

  private async requireV6CallerContract(tag: string, caller: string, runtime: PublicWorkflowRuntimeShas): Promise<void> {
    const source = validatePublicWorkflowSha(runtime.commitSha);
    const tagObject = validatePublicWorkflowSha(runtime.refSha);
    const uses = `    uses: ${PUBLIC_REPOSITORY}/${v6Contract.workflow_path}@`;
    const binding = uses + tag + "\n";
    // The receipt variant adds exactly three comment lines to the same callable.
    const invocation = caller.replace(/^# ReviewSensei v6 installation ID: [1-9][0-9]*\n# ReviewSensei v6 repository ID: [1-9][0-9]*\n# ReviewSensei v6 enrollment receipt: [A-Za-z0-9_-]{43}\n/, "");
    if (!invocation.includes(binding) || await sha256Hex(invocation.replace(binding, uses + "v6\n")) !== v6Contract.caller_sha256) {
      throw new GitHubSetupError("v6_setup_caller_contract_mismatch");
    }
    if (tagObject === source) throw new GitHubSetupError("v6_setup_runner_identity_unverified");
    // Read public release data with the public-read credential only. The downstream
    // installation's setup token has no role in identifying the called source.
    const token = this.env.PUBLIC_WORKFLOW_READ_TOKEN?.trim() || undefined;
    const repo = `/repos/${PUBLIC_REPOSITORY}`;
    const record = requireSuccessful(await this.request("GET", `${repo}/git/tags/${tagObject}`, token));
    if (!isObject(record) || record.sha !== tagObject || record.tag !== tag ||
        !isObject(record.object) || record.object.type !== "commit" || record.object.sha !== source ||
        !isObject(record.verification) || record.verification.verified !== true) {
      throw new GitHubSetupError("v6_setup_runner_identity_unverified");
    }
    const response = await this.request("GET", `${repo}/contents/${v6Contract.workflow_path}?ref=${source}`, token);
    const workflow = decodeRepositoryFile(requireSuccessful(response));
    const workflowHash = await sha256Hex(workflow);
    if (tag === V6_STABLE_TAG) {
      // Stable moves with its independently signed package source, not with the
      // Worker checkout or the current source-only v6 channel.
      // Other contract fields describe legacy migration, not stable execution.
      const path = "packages/python/review-sensei-github/src/review_sensei_github/fixtures/v6-setup-contract.json";
      const published = await this.request("GET", `${repo}/contents/${path}?ref=${source}`, token);
      let contract: unknown;
      try {
        const bytes = decodeRepositoryFile(requireSuccessful(published));
        if (bytes.length > 16_384) throw new Error("oversized stable contract");
        contract = JSON.parse(bytes);
      } catch {
        throw new GitHubSetupError("v6_setup_runner_contract_mismatch");
      }
      if (!isObject(contract) || contract.workflow_path !== v6Contract.workflow_path ||
          contract.caller_sha256 !== v6Contract.caller_sha256 ||
          contract.stable_installation !== "exact-published-python-pair/v1" ||
          contract.workflow_sha256 !== workflowHash) {
        throw new GitHubSetupError("v6_setup_runner_contract_mismatch");
      }
    } else if (workflowHash !== v6Contract.workflow_sha256 &&
               workflowHash !== v6Contract.source_only_workflow_sha256) {
      throw new GitHubSetupError("v6_setup_runner_contract_mismatch");
    }
  }

  private async ensureSetupPullRequest(
    repository: string,
    installationToken: string,
    setupFiles: readonly { path: string; content: string }[],
    publicWorkflowTag: string,
    onboarding?: { policy: V6Onboarding; delivery: VerifiedDelivery },
    defaultV6Tag?: string,
    preferStable = false,
  ): Promise<SetupResult> {
    const { branch: baseBranch, id, fork } = await this.defaultRepository(repository, installationToken);
    const selection = onboarding?.delivery.onboarding;
    let installationId: number | undefined;
    let repositoryId: number | undefined;
    let v6Caller: { path: string; content: string } | undefined;
    let baseSha: string | undefined;
    let branch: string | undefined;
    if (onboarding !== undefined) {
      const { policy, delivery } = onboarding;
      const slug = repository.toLowerCase();
      if (id === undefined || fork === undefined) throw new GitHubSetupError("github_repository_response_invalid");
      const activation = policy.activations.get(id);
      const replacedSlug = activation === undefined &&
        [...policy.activations.values()].some(item => item.repository === slug);
      if (replacedSlug || (activation !== undefined && (
        selection === undefined || activation.installationId !== delivery.installationId || activation.repository !== slug
      ))) return { repository, status: "skipped_v6_enrollment_required" };

      const installBranch = "review-sensei/setup-v6-" + delivery.installationId;
      if (selection !== undefined) {
        // A continuation can list repositories added since the original event.
        // Only stable IDs present in the authenticated initial selection can migrate.
        if (fork || !selection.repositoryIds.includes(id) ||
            !(await this.github.installationGenerationMatches(repository, delivery.installationId, selection.createdAt))) {
          return { repository, status: "skipped_v6_enrollment_required" };
        }
      }
      const prior = await this.earlierInstallationPullRequest(repository, installationToken, installBranch);
      if (prior !== null) return { repository, status: "skipped_pull_request_exists", pull_request_number: prior };

      if (selection !== undefined) {
        const competing = await this.scanCompetingSetupPullRequests(repository, installationToken, installBranch, id);
        if (competing === "competing") {
          return { repository, status: "skipped_unknown_setup" };
        }
        if (competing === "incomplete") {
          return { repository, status: "skipped_open_pull_requests_incomplete" };
        }
        const runtime = await this.github.publicWorkflowRuntimeShas(V6_ONBOARDING_TAG);
        if (!onboardingRuntimeMatches(policy, runtime)) throw new GitHubSetupError("public_workflow_ref_invalid");

        installationId = delivery.installationId;
        repositoryId = id;
        const receipt = await generateOnboardingReceipt(this.env, policy, { installationId, repositoryId, repository: slug });
        setupFiles = buildV6NewInstallSetupFiles(receipt, installationId, repositoryId);
        v6Caller = setupFiles[0];
        await this.requireV6CallerContract(V6_ONBOARDING_TAG, v6Caller.content, runtime);
        publicWorkflowTag = V6_ONBOARDING_TAG;
        branch = installBranch;
        // Pin both inspection and the proposed change to one default-branch commit.
        baseSha = await this.defaultHeadSha(repository, installationToken, baseBranch);
      }
    }

    let replaceCaller = false;
    if (v6Caller !== undefined) {
      const files = await this.readSetupFiles(repository, installationToken, baseSha!);
      const caller = files[SETUP_WORKFLOW_PATH];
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
    } else if (defaultV6Tag !== undefined) {
      const v6SetupFiles = setupFiles;
      v6Caller = v6SetupFiles[0];
      publicWorkflowTag = defaultV6Tag;
      baseSha = await this.defaultHeadSha(repository, installationToken, baseBranch);
      const files = await this.readSetupFiles(repository, installationToken, baseSha);
      const caller = files[SETUP_WORKFLOW_PATH];
      const stableFiles = buildV6SetupFiles(V6_STABLE_TAG);
      if (caller === v6Caller.content || caller === stableFiles[0].content) {
        return { repository, status: "skipped_current" };
      }
      if (preferStable && Object.values(files).every(content => content === null)) {
        const runtime = await this.github.publicWorkflowRuntimeShas(V6_STABLE_TAG);
        await this.requireV6CallerContract(V6_STABLE_TAG, stableFiles[0].content, runtime);
        publicWorkflowTag = V6_STABLE_TAG;
        v6Caller = stableFiles[0];
        setupFiles = stableFiles;
      }
      // The legacy runner switch applied only to trigger resolution. Do not
      // drop it or apply it automatically to credential-bearing v6 jobs.
      if (caller !== null && needsManualV6RunnerMigration(caller)) {
        return { repository, status: "skipped_runner_selection_unverified" };
      }
      if (!Object.values(files).every((content) => content === null)) {
        if (caller === null || !(await isRecognizedManagedSetupFile(SETUP_WORKFLOW_PATH, caller))) {
          return { repository, status: "skipped_unknown_setup" };
        }
        if (files[CONFIG_PATH] !== null) {
          replaceCaller = true;
          setupFiles =
            files[SETUP_UNINSTALL_WORKFLOW_PATH] === null
              ? [v6Caller, v6SetupFiles[1]]
              : [v6Caller];
        } else {
          const uninstall = files[SETUP_UNINSTALL_WORKFLOW_PATH];
          if (
            uninstall !== null &&
            !(await isRecognizedManagedSetupFile(SETUP_UNINSTALL_WORKFLOW_PATH, uninstall))
          ) {
            return { repository, status: "skipped_unknown_setup" };
          }
          setupFiles = v6SetupFiles;
        }
      } else if (publicWorkflowTag !== V6_STABLE_TAG) {
        setupFiles = v6SetupFiles;
      }
    } else {
      const setupState = await this.inspectRepositorySetup(repository, installationToken, baseBranch, publicWorkflowTag);
      if (setupState === "current") return { repository, status: "skipped_current" };
      if (setupState === "unknown") return { repository, status: "skipped_unknown_setup" };
    }

    // Caller-only upgrades already have an operator-owned root configuration.
    const legacyConfig = replaceCaller ? null :
      await this.readLegacyConfiguration(repository, installationToken, baseSha ?? baseBranch);
    const importedConfiguration = legacyConfig === null ? null :
      importLegacySetupConfiguration(legacyConfig, v6Caller === undefined ? "v5" : "v6");
    const repositoryFiles = importedConfiguration === null ? setupFiles : setupFiles.map((file) =>
      file.path === CONFIG_PATH ? { ...file, content: importedConfiguration.content } : file);
    const v6Files = v6Caller === undefined ? undefined : repositoryFiles;
    baseSha ??= await this.defaultHeadSha(repository, installationToken, baseBranch);
    branch ??= setupBranch(baseSha, publicWorkflowTag);
    const branchAlreadyExists = await this.branchExists(
      repository,
      installationToken,
      branch,
    );
    if (branchAlreadyExists && !(await this.isManagedSetupBranch(
      repository,
      installationToken,
      branch,
      baseSha,
      publicWorkflowTag,
      v6Files,
      legacyConfig,
    ))) {
      return { repository, status: "skipped_branch_conflict" };
    }
    if (!branchAlreadyExists) {
      const created = await this.createBranch(
        repository,
        installationToken,
        baseSha,
        branch,
        repositoryFiles,
      );
      if (!created && !(await this.isManagedSetupBranch(
        repository,
        installationToken,
        branch,
        baseSha,
        publicWorkflowTag,
        v6Files,
        legacyConfig,
      ))) {
        return { repository, status: "skipped_branch_conflict" };
      }
    }
    const existingAfterBranch = await this.existingPullRequest(
      repository,
      installationToken,
      branch,
    );
    if (existingAfterBranch !== null) {
      return {
        repository,
        status: "skipped_pull_request_exists",
        pull_request_number: existingAfterBranch,
      };
    }
    const response = await this.request(
      "POST",
      `/repos/${repositoryPath(repository)}/pulls`,
      installationToken,
      {
        title: SETUP_PULL_REQUEST_TITLE,
        head: branch,
        base: baseBranch,
        body: installationId !== undefined
          ? "This setup proposes the ReviewSensei v6 caller for GitHub App installation " + installationId +
            " and repository " + repositoryId + ". The caller routes same-repository, non-draft automatic reviews, " +
            "manual dispatch, and authorized top-level and inline mentions; manual dispatch and authorized mention paths " +
            "are implemented and pending hosted Actions qualification on the signed release. Fork review, bounded " +
            "review-remaining, maintainer commands, automatic thread resolution, and the native App check remain " +
            "unsupported migration exceptions. Before merging, verify the signed v6 workflow, settle prior ReviewSensei " +
            "write obligations, and complete the v5 writer fence and token drain. Review the proposed files together on this branch."
          : defaultV6Tag !== undefined
            ? setupV6PullRequestBody(importedConfiguration?.carried ?? [], replaceCaller)
            : setupPullRequestBody(importedConfiguration?.carried ?? []),
      },
    );
    if (response.status === 422) {
      // GitHub rejects a second open PR for the same head/base. Re-read the
      // open PR list so that concurrent deliveries remain idempotent.
      const existingAfterCreate = await this.existingPullRequest(
        repository,
        installationToken,
        branch,
      );
      if (existingAfterCreate !== null) {
        return {
          repository,
          status: "skipped_pull_request_exists",
          pull_request_number: existingAfterCreate,
        };
      }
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

  private async inspectRepositorySetup(
    repository: string,
    token: string,
    baseBranch: string,
    publicWorkflowTag: string,
  ): Promise<SetupInspectionState> {
    return classifySetupFiles(await this.readSetupFiles(repository, token, baseBranch), publicWorkflowTag);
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
    publicWorkflowTag: string,
    v6Files?: readonly { path: string; content: string }[],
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
    const allowedPaths = v6Files?.map(file => file.path) ?? SETUP_FILE_PATHS;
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
    if (v6Files !== undefined) {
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
    return (await this.inspectRepositorySetup(repository, token, branch, publicWorkflowTag)) === "current";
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
    repositoryId: number,
  ): Promise<"none" | "competing" | "incomplete"> {
    for (let page = 1; page <= MAX_OPEN_SETUP_SCAN_PAGES; page += 1) {
      const response = await this.request(
        "GET",
        `/repos/${repositoryPath(repository)}/pulls?state=open&per_page=${OPEN_SETUP_SCAN_PAGE_SIZE}&page=${page}`,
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
        if (!isObject(item.head.repo) || !positiveInteger(item.head.repo.id)) {
          return "incomplete";
        }
        if (item.head.repo.id === repositoryId && item.head.ref !== branch) {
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
  ): Promise<number | null> {
    const query = new URLSearchParams({ head: repository.split("/", 1)[0] + ":" + branch, state: "all", per_page: "1" });
    const data = requireSuccessful(await this.request(
      "GET", `/repos/${repositoryPath(repository)}/pulls?${query.toString()}`, token,
    ));
    if (!Array.isArray(data)) throw new GitHubSetupError("github_setup_history_unavailable");
    if (data.length === 0) return null;
    const number = pullRequestNumber(data[0]);
    if (number === null) throw new GitHubSetupError("github_setup_history_unavailable");
    return number;
  }

  private async existingPullRequest(
    repository: string,
    token: string,
    branch: string,
  ): Promise<number | null> {
    const owner = repository.split("/", 1)[0];
    const query = new URLSearchParams({
      head: `${owner}:${branch}`,
      state: "open",
    });
    const response = await this.request(
      "GET",
      `/repos/${repositoryPath(repository)}/pulls?${query.toString()}`,
      token,
    );
    const data = requireSuccessful(response);
    if (!Array.isArray(data)) {
      throw new GitHubSetupError("GitHub setup response did not include a pull request list");
    }
    for (const item of data) {
      const number = pullRequestNumber(item);
      if (number !== null) {
        return number;
      }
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
