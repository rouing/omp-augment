/**
 * @module cosmos/types/ops
 * Normalized domain types for Augment Cosmos operations: pinned sessions, hosted artifacts,
 * cloud environments, experts, residents, skills, event sources, and subagent handles.
 * Depends only on `./core.ts`.
 */

import type {
  CosmosAgentStatus,
  CosmosCloneRepo,
  CosmosEnvVarUpsert,
  CosmosExpertConfig,
  CosmosResidentConfig,
  CosmosResidentEnvironmentOverride,
  CosmosResidentOverrides,
  CosmosResidentPresence,
  CosmosResourceVersion,
  CosmosRoutingTarget,
  CosmosScope,
  CosmosSkillPins,
  MaybeUnavailable,
} from "./core.ts";

export interface CosmosPinnedSession {
  sessionId: string;
  projectId?: string;
}

export type CosmosHostedArtifactVisibility = "secret-url" | "tenant" | "unknown";

export interface CosmosArtifactUploadInit {
  hostedArtifactId: string;
  signedPutUrl: string;
  requiredHeaders: Record<string, string>;
  signedUrlExpiresAt?: string;
}

export interface CosmosHostedArtifact {
  hostedArtifactId: string;
  visibility: CosmosHostedArtifactVisibility;
  mediaType: string;
  sizeBytes: number;
  sha256Hex: string;
  label?: string;
  ownerUserId?: string;
  canonicalUrl: string;
  createdAt?: string;
  expiresAt?: string;
}

export type CosmosCloudEnvironmentKind = "base_image" | "daemon_pool" | "daemon" | "unknown";

export interface CosmosCloudEnvironment {
  id: string;
  kind: CosmosCloudEnvironmentKind;
  displayName: string;
  description?: string;
  visibility?: string;
  sandboxProviderId?: string;
  currentVersion?: number | string;
  status?: string;
  poolStatus?: {
    daemonsOnline?: number;
    slotsTotal?: number;
    slotsInUse?: number;
  };
  /** Matches vendor `vm_id`, `workspace_path`, `max_agents`, and `current_agent_count`. */
  unpooled?: {
    vmId?: string;
    workspacePath?: string;
    maxAgents?: number;
    currentAgentCount?: number;
  };
}

export interface CosmosPoolDaemon {
  vmId: string;
  name?: string;
  slotsTotal?: number;
  slotsInUse?: number;
  workspacePath?: string;
  connectedAt?: string;
  lastHeartbeat?: string;
  poolId?: string;
  cliVersion?: string;
}

export interface CosmosStandaloneAgentParams {
  agentName: string;
  capabilities?: number[];
  tags?: string[];
  model?: string;
  initialMessage?: string;
  signal?: AbortSignal;
}

export type CosmosCapabilitySource = "unspecified" | "builtin_capabilities" | "names";

export interface CosmosExpertVmConfigPatch {
  baseImage?: string;
  baseImageId?: string;
  snapshotId?: string;
  imageSource?: string;
  cpuCores?: number;
  memoryMib?: number;
  timeoutSeconds?: number;
  idleTimeoutSeconds?: number;
  installGitCredentials?: boolean;
  installUserSecrets?: boolean;
  cloneRepos?: readonly CosmosCloneRepo[];
}

export interface CosmosExpertPatch {
  expertId: string;
  /** Optimistic concurrency guard; patch fails if server version has moved. */
  expectedResourceVersion: number;
  name?: string;
  description?: string;
  userInstructions?: string;
  model?: string;
  reasoningEffort?: string;
  mcpConfigIds?: readonly string[];
  cloneRepos?: readonly CosmosCloneRepo[];
  skillPins?: CosmosSkillPins;
  tags?: Readonly<Record<string, string>>;
  vmConfig?: CosmosExpertVmConfigPatch;
  envVarUpserts?: readonly CosmosEnvVarUpsert[];
  envVarDeletes?: readonly string[];
  spaceId?: string;
  capabilitySource?: CosmosCapabilitySource;
  signal?: AbortSignal;
}

export interface CosmosCreateExpertParams {
  scope: "TENANT" | "USER";
  name: string;
  description?: string;
  userInstructions?: string;
  model?: string;
  reasoningEffort?: string;
  desiredSlug?: string;
  spaceId?: string;
  capabilitySource?: CosmosCapabilitySource;
  builtinCapabilities?: readonly (number | string)[];
  capabilityNames?: readonly string[];
  mcpConfigIds?: readonly string[];
  cloneRepos?: readonly CosmosCloneRepo[];
  skillPins?: CosmosSkillPins;
  tags?: Readonly<Record<string, string>>;
  vmConfig?: CosmosExpertVmConfigPatch;
  envVarUpserts?: readonly CosmosEnvVarUpsert[];
  routingTarget?: CosmosRoutingTarget;
  hidden?: boolean;
  signal?: AbortSignal;
}

export interface CosmosDeleteExpertsResult {
  deletedExpertIds: string[];
  failedExpertIds: string[];
}

export interface CosmosExpertVersion extends CosmosResourceVersion<CosmosExpertConfig> {
  scope: CosmosScope;
}

export interface CosmosResidentConfigInput {
  name: string;
  expertId: string;
  description?: string;
  initialMessage?: string;
  overrides?: CosmosResidentOverrides;
  runAsUserId?: string;
  presence?: CosmosResidentPresence;
  icon?: string;
  tags?: Readonly<Record<string, string>>;
}

export interface CosmosCreateResidentParams {
  scope: "TENANT" | "USER";
  config: CosmosResidentConfigInput;
  signal?: AbortSignal;
}

export interface CosmosResidentOverridesPatch {
  model?: string | null;
  reasoningEffort?: string | null;
  environment?: CosmosResidentEnvironmentOverride | null;
}

export interface CosmosResidentSlackPresencePatch {
  mentionable?: boolean;
  usergroupHandle?: string | null;
  homeChannelId?: string | null;
  directMessagesEnabled?: boolean | null;
}

export interface CosmosResidentPresencePatch {
  slack?: CosmosResidentSlackPresencePatch | null;
}

/** Patch params for a resident; `null` explicitly clears nullable fields while `undefined` leaves them unchanged. */
export interface CosmosUpdateResidentParams {
  residentId: string;
  /** Optimistic concurrency guard; update fails if server version has moved. */
  expectedResourceVersion: number;
  scope?: "TENANT" | "USER";
  name?: string;
  description?: string;
  expertId?: string;
  initialMessage?: string;
  overrides?: CosmosResidentOverridesPatch | null;
  runAsUserId?: string | null;
  presence?: CosmosResidentPresencePatch | null;
  icon?: string | null;
  tags?: Readonly<Record<string, string>>;
  signal?: AbortSignal;
}

export interface CosmosDeleteResidentsParams {
  residentIds: readonly string[];
  hardDelete?: boolean;
  signal?: AbortSignal;
}

export interface CosmosDeleteResidentsResult {
  deletedResidentIds: string[];
  failedResidentIds: string[];
}

export interface CosmosResidentVersion extends CosmosResourceVersion<CosmosResidentConfig> {
  scope: CosmosScope;
}

/** Skill visibility values matching vendor `uEs` enum. */
export type CosmosSkillVisibility = "private" | "space" | "org" | "shared" | "unknown";

/** Skill provenance values matching vendor `dEs` enum. */
export type CosmosSkillSource = "authored" | "github" | "skills_sh" | "unknown";

/** Skill version lifecycle states matching vendor `pEs` enum. */
export type CosmosSkillVersionState =
  | "draft"
  | "pending_review"
  | "approved"
  | "rejected"
  | "superseded"
  | "unknown";

export interface CosmosSkillCheck {
  name: string;
  status: string;
  message?: string;
}

export interface CosmosSkillFile {
  path: string;
  content: string;
}

export interface CosmosSkillVersion {
  number: number;
  state: CosmosSkillVersionState;
  changeNote?: string;
  checks: CosmosSkillCheck[];
  fileCount: number;
  files: CosmosSkillFile[];
}

export interface CosmosSkill {
  skillId: string;
  slug: string;
  description: string;
  ownerUserId?: string;
  visibility: CosmosSkillVisibility;
  source: CosmosSkillSource;
  upstream?: string;
  publishedVersion?: number;
  latestVersion?: number;
  pendingReviewCount: number;
  canEdit: boolean;
  effectiveRole?: string;
  spaceIds: string[];
  manualOnly: boolean;
  runtimePath?: string;
  resourceVersion?: number;
  updatedAt?: string;
}

export interface CosmosSkillDetail {
  skill: CosmosSkill;
  current?: CosmosSkillVersion;
  versions: CosmosSkillVersion[];
}

export interface CosmosSkillImportCandidate {
  path: string;
  name: string;
  description: string;
  fileCount: number;
  existingSkillId?: string;
  audits: CosmosSkillCheck[];
}

export interface CosmosSkillImportPreview {
  repo: string;
  ref: string;
  commitSha: string;
  candidates: CosmosSkillImportCandidate[];
}

export interface CosmosSkillImportResult {
  skills: CosmosSkill[];
  errors: string[];
}

/** Event source types; index + 1 matches vendor numeric wire codes (`1..11`). */
export const COSMOS_EVENT_SOURCE_TYPES = [
  "slack",
  "github",
  "linear",
  "webhook",
  "scheduled",
  "pagerduty",
  "jira",
  "confluence",
  "gitlab",
  "teams",
  "azure_devops",
] as const;

export type CosmosEventSourceType = (typeof COSMOS_EVENT_SOURCE_TYPES)[number] | "unknown";

/** Maps known event source types to vendor numeric wire codes (`1..11`). */
export const COSMOS_EVENT_SOURCE_TYPE_CODE: Readonly<
  Record<Exclude<CosmosEventSourceType, "unknown">, number>
> = Object.freeze(
  Object.fromEntries(COSMOS_EVENT_SOURCE_TYPES.map((name, index) => [name, index + 1])) as Record<
    Exclude<CosmosEventSourceType, "unknown">,
    number
  >,
);

export interface CosmosEventSource {
  eventSourceId: string;
  name: string;
  eventSourceType: CosmosEventSourceType;
  active?: boolean;
  resourceVersion?: number;
  slug?: string;
  config: Record<string, unknown>;
}

export interface CosmosEventSourcePatch {
  eventSourceId: string;
  /** Optimistic concurrency guard; patch fails if server version has moved. */
  expectedResourceVersion: number;
  name?: string;
  active?: boolean;
  configPatch?: Record<string, unknown>;
  signal?: AbortSignal;
}

export interface CosmosCloudEvent {
  eventId: string;
  source: string;
  eventType: string;
  payloadJson: string;
  receivedAt?: string;
  tenantId?: string;
  userId?: string;
}

export type CosmosPinnedSessionsResult = MaybeUnavailable<{
  pinned: CosmosPinnedSession[];
}>;

export type CosmosListCloudEnvironmentsResult = MaybeUnavailable<{
  environments: CosmosCloudEnvironment[];
}>;

export type CosmosListSkillsResult = MaybeUnavailable<{
  skills: CosmosSkill[];
}>;

export type CosmosListEventSourcesResult = MaybeUnavailable<{
  eventSources: CosmosEventSource[];
}>;

export type CosmosListEventsResult = MaybeUnavailable<{
  events: CosmosCloudEvent[];
  nextPageToken?: string;
  totalCount?: number;
}>;

export interface CosmosSubagentHandleInfo {
  id: string;
  jobId: string;
  agentId: string;
  name: string;
  expertId?: string;
  status: CosmosAgentStatus;
  startedAt: string;
}
