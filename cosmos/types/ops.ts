// Normalized domain types for Augment Cosmos ops (Node 26 erasableSyntaxOnly).

import type {
  CosmosAgentStatus,
  CosmosCloneRepo,
  CosmosExpertConfig,
  CosmosResidentConfig,
  CosmosResidentEnvironmentOverride,
  CosmosResidentOverrides,
  CosmosResidentPresence,
  CosmosRoutingTarget,
  CosmosScope,
  CosmosSkillPins,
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
  // Matches vendor vm_id, workspace_path, max_agents, current_agent_count.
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

export interface CosmosExpertEnvVarUpsert {
  name: string;
  value: string;
}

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
  envVarUpserts?: readonly CosmosExpertEnvVarUpsert[];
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
  envVarUpserts?: readonly CosmosExpertEnvVarUpsert[];
  routingTarget?: CosmosRoutingTarget;
  hidden?: boolean;
  signal?: AbortSignal;
}

export interface CosmosDeleteExpertsResult {
  deletedExpertIds: string[];
  failedExpertIds: string[];
}

export interface CosmosExpertVersion {
  resourceVersion: number;
  config?: CosmosExpertConfig;
  scope: CosmosScope;
  modifiedBy?: string;
  modifiedAt?: string;
  changeType?: string;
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

export interface CosmosUpdateResidentParams {
  residentId: string;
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

export interface CosmosResidentVersion {
  resourceVersion: number;
  config?: CosmosResidentConfig;
  scope: CosmosScope;
  modifiedBy?: string;
  modifiedAt?: string;
  changeType?: string;
}

// Matches vendor uEs visibility values.
export type CosmosSkillVisibility = "private" | "space" | "org" | "shared" | "unknown";

// Matches vendor dEs source values.
export type CosmosSkillSource = "authored" | "github" | "skills_sh" | "unknown";

// Matches vendor pEs version state values.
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

// Matches vendor event source type numeric codes 1..11.
export type CosmosEventSourceType =
  | "slack"
  | "github"
  | "linear"
  | "webhook"
  | "scheduled"
  | "pagerduty"
  | "jira"
  | "confluence"
  | "gitlab"
  | "teams"
  | "azure_devops"
  | "unknown";

export const COSMOS_EVENT_SOURCE_TYPE_CODE: Readonly<
  Record<Exclude<CosmosEventSourceType, "unknown">, number>
> = {
  slack: 1,
  github: 2,
  linear: 3,
  webhook: 4,
  scheduled: 5,
  pagerduty: 6,
  jira: 7,
  confluence: 8,
  gitlab: 9,
  teams: 10,
  azure_devops: 11,
};

export interface CosmosEventSource {
  eventSourceId: string;
  name: string;
  eventSourceType: CosmosEventSourceType;
  active: boolean;
  resourceVersion?: number;
  slug?: string;
  config: Record<string, unknown>;
}

export interface CosmosEventSourcePatch {
  eventSourceId: string;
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

export interface CosmosListEventsResult {
  events: CosmosCloudEvent[];
  nextPageToken?: string;
  totalCount?: number;
  unavailable?: true;
}

export interface CosmosSubagentHandleInfo {
  id: string;
  jobId: string;
  agentId: string;
  name: string;
  expertId?: string;
  status: CosmosAgentStatus;
  startedAt: string;
}
