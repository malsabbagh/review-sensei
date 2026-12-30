export interface WorkerExecution {
  waitUntil(promise: Promise<unknown>): void;
}

export interface WorkerEnv {
  /** Optional platform version-metadata binding, never a source ref or caller value.
   * Not configured by this patch; absent means deployed version is unavailable. */
  CF_VERSION_METADATA?: { id: string };
  GITHUB_APP_ID: string;
  GITHUB_APP_PRIVATE_KEY: string;
  GITHUB_APP_WEBHOOK_SECRET: string;
  /** Accepted legacy broker channel. App installs always use v6-stable. */
  PUBLIC_WORKFLOW_TAG: string;
  /** Optional comma-separated exact GitHub workflow SHAs withdrawn from legacy broker use. */
  REVOKED_LEGACY_WORKFLOW_SHAS?: string;
  /** Optional comma-separated workflow SHAs withdrawn across all v6 channels. */
  REVOKED_V6_WORKFLOW_SHAS?: string;
  /** Optional read token for public workflow tag resolution when anonymous REST quota is exhausted. */
  PUBLIC_WORKFLOW_READ_TOKEN?: string;
  /** Operator admission gate. Absent/open permits; held or invalid values refuse all protected entry. */
  BROKER_ADMISSION_MODE?: string;
  GITHUB_API_URL?: string;
  /** HMAC root for session grants and setup cursors. Absent means configuration_unavailable. */
  REVIEWSENSEI_SIGNING_KEY?: string;
  /** Service binding to this Worker. Setup continuation never uses the public URL. */
  SELF?: Fetcher;
  /** Per-PR v6 coordinator SQLite Durable Object namespace. */
  V6_PR_COORDINATOR?: DurableObjectNamespace;
  /** Verified first-time installation evidence. Absent disables new-install onboarding. */
  V6_NEW_INSTALL_ONBOARDING?: string;
  /** Pinned v6 reusable workflow ref (owner/repo/path@ref). */
  V6_WORKFLOW_REF?: string;
  /** Optional validated v6 reusable workflow tag. */
  V6_WORKFLOW_TAG?: string;
  /** Allow ordinary v6-stable runs at the coordinator. */
  V6_STABLE_ENABLED?: string;
  /** Qualify release tags and post-promotion stable PRs only in the fixed public canary. */
  V6_STABLE_QUALIFICATION_ENABLED?: string;
  /** Comma-separated owner/repo slugs blocked from new v6 lease acquisitions during rollback. */
  V6_ROLLBACK_REPOSITORIES?: string;
  /** Comma-separated opt-in owner/repo slugs for v6 pilot isolation. */
  V6_PILOT_REPOSITORIES?: string;
  /** Pinned v6 reusable workflow ref (owner/repo/path@ref). */
  V6_PILOT_WORKFLOW_REF?: string;
  /** Optional validated v6 reusable workflow tag. */
  V6_PILOT_WORKFLOW_TAG?: string;
  /** Comma-separated owner/repo slugs blocked from new v6 lease acquisitions during rollback. */
  V6_PILOT_ROLLBACK_REPOSITORIES?: string;
  /** Clock safety margin in milliseconds for v6 expiry fallback (default 300000). */
  V6_CLOCK_MARGIN_MS?: string;
}

declare global {
  interface Env extends WorkerEnv {}
}

/** No GitHub requests. Reject malformed withdrawal lists before issuing authority. */
export function workflowRevisionRevoked(raw: string | undefined, sha: string): boolean {
  if (raw === undefined || raw === "") return false;
  const withdrawn = raw.split(",").map(value => value.trim().toLowerCase());
  if (withdrawn.some(value => !/^[a-f0-9]{40}$/.test(value))) throw new Error("configuration_unavailable");
  return withdrawn.includes(sha.toLowerCase());
}
