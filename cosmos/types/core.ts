// Normalized core domain and wire types for Augment Cosmos.

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// Index order matches the wire status code (0..6).
export const COSMOS_AGENT_STATUSES = [
  "UNKNOWN",
  "IDLE",
  "PROCESSING",
  "TERMINATED",
  "COMPLETED",
  "STARTING",
  "WAITING_FOR_INPUT",
] as const;

export type CosmosAgentStatus = (typeof COSMOS_AGENT_STATUSES)[number];

export const COSMOS_SCOPES = ["TENANT", "USER", "UNKNOWN"] as const;

export type CosmosScope = (typeof COSMOS_SCOPES)[number];

export const COSMOS_SCOPE_WIRE_BY_FILTER: Readonly<Record<"TENANT" | "USER", 1 | 2>> = {
  TENANT: 1,
  USER: 2,
};

export const COSMOS_EXECUTION_ENVIRONMENTS = [
  "CLI",
  "cloud VM",
  "local daemon",
  "unspecified",
] as const;

export type CosmosExecutionEnvironment = (typeof COSMOS_EXECUTION_ENVIRONMENTS)[number];

export const COSMOS_EXECUTION_ENV_BY_CODE: Readonly<Record<number, CosmosExecutionEnvironment>> = {
  1: "CLI",
  2: "cloud VM",
  3: "local daemon",
};

export interface CosmosSpaceSummary {
  spaceId: string;
  displayName: string;
}

export interface CosmosSpace {
  spaceId: string;
  displayName: string;
  normalizedName: string;
  slug: string;
  createdAt: string;
  updatedAt: string;
  createdBy: string;
  pinnedExpertIds: string[];
}

export type MaybeUnavailable<T> = T & { readonly unavailable?: true };

// Secret env-var upsert entry; never exposed on LLM tool schemas or returned by parsers.
export interface CosmosEnvVarUpsert {
  name: string;
  value: string;
}

export interface CosmosResourceVersion<TConfig, TVersion extends string | number = number> {
  resourceVersion: TVersion;
  config?: TConfig;
  modifiedBy?: string;
  modifiedAt?: string;
  changeType?: string;
}

export type CosmosListSpacesResult = MaybeUnavailable<{
  spaces: CosmosSpace[];
}>;

export type CosmosRoutingTarget =
  | { poolId: string; daemonVmId?: never }
  | { daemonVmId: string; poolId?: never };

export interface CosmosCloneRepo {
  owner: string;
  name: string;
  branch?: string;
}

export interface CosmosSkillPins {
  skillIds: string[];
  onlyPinned: boolean;
}

export interface CosmosVmConfig {
  baseImage?: string;
  baseImageId?: string;
  snapshotId?: string;
  imageSource?: string;
  cpuCores?: number;
  memoryMib?: number;
  timeoutSeconds?: number;
  idleTimeoutSeconds?: number;
  installGitCredentials: boolean | undefined;
  installUserSecrets: boolean | undefined;
  cloneRepos?: CosmosCloneRepo[];
  // Names only: secret env-var values are stripped during parsing.
  envVarNames: string[];
}

export interface CosmosSessionConfig {
  model?: string;
  reasoningEffort?: string;
  includeDefaultSystemPrompt?: boolean;
  systemPrompt?: string;
  visibility?: string;
  autoCleanupOnIdle?: boolean;
}

export interface CosmosExpertConfig {
  name?: string;
  description?: string;
  initialMessages: string[];
  builtinCapabilities: string[];
  capabilityNames?: string[];
  useAllBuiltinCapabilities: boolean;
  capabilityInstanceIds: string[];
  sessionConfig?: CosmosSessionConfig;
  vmConfig?: CosmosVmConfig;
  daemonVmId?: string;
  poolId?: string;
  workerExpertIds: string[];
  useAllExpertsAsWorkers: boolean;
  userInstructions?: string;
  placeholderText?: string;
  mcpConfigIds?: string[];
  mcpConfigIdsCount: number;
  skillPins?: CosmosSkillPins;
  hidden: boolean;
  tags?: Record<string, string>;
}

export interface CosmosExpert {
  expertId: string;
  slug?: string;
  scope: CosmosScope;
  config?: CosmosExpertConfig;
  userId?: string;
  createdAt?: string;
  updatedAt?: string;
  resourceVersion?: number;
  deletedAt?: string;
  effectiveRole?: string;
  spaceSummary?: CosmosSpaceSummary;
}

export interface CosmosExpertUsageEntry {
  expert: CosmosExpert;
  lastUsedAt?: string;
  weeklyActiveUsers?: number;
}

export interface CosmosExpertsListResult {
  experts: CosmosExpert[];
  nextPageToken?: string;
  totalCount?: number;
}

export interface CosmosExpertsWithUsageResult {
  recentlyUsed: CosmosExpertUsageEntry[];
  popular: CosmosExpertUsageEntry[];
  other: CosmosExpertUsageEntry[];
}

export interface CosmosAgent {
  agentId: string;
  agentName: string;
  status: CosmosAgentStatus;
  capabilities?: number[];
  createdAt?: string;
  updatedAt?: string;
  tags?: string[];
  expertId?: string;
  spaceId?: string;
  workflowId?: string;
  model?: string;
  reasoningEffort?: string;
  environmentId?: string;
  daemonId?: string;
  daemonPoolId?: string;
  parentAgentId?: string;
  archived?: boolean;
  executionEnvironment?: CosmosExecutionEnvironment;
  residentId?: string;
  vmStatus?: string;
  vmErrorMessage?: string;
}

export interface CosmosAgentsListResult {
  agents: CosmosAgent[];
  hasMore: boolean;
  nextPageToken?: string;
}

export type CosmosContentBlock =
  | { kind: "text"; text: string }
  | { kind: "tool_use"; toolUseId: string; toolName: string; inputJson: string }
  | { kind: "tool_result"; toolUseId: string; content: string; isError: boolean }
  | { kind: "thinking"; content: string; summary?: string; provider?: string }
  | { kind: "external_event"; source: string; eventType: string; summary: string };

export interface CosmosMessage {
  id: string;
  role: string;
  createdAt?: string;
  blocks: CosmosContentBlock[];
  text: string;
}

export interface CosmosGetMessagesResult {
  messages: CosmosMessage[];
  hasNext: boolean;
  hasNewer: boolean;
  firstMessageId?: string;
  lastMessageId?: string;
  agentStatus?: CosmosAgentStatus;
  queuePaused?: boolean;
  oldestTimestamp?: string;
  newestTimestamp?: string;
}

export type CosmosResidentEnvironmentOverride =
  | { type: "base_image"; baseImageId?: string; cpuCores?: number; memoryMib?: number }
  | { type: "daemon"; daemonVmId: string }
  | { type: "pool"; daemonPoolId: string };

export interface CosmosResidentOverrides {
  model?: string;
  reasoningEffort?: string;
  environment?: CosmosResidentEnvironmentOverride;
}

export interface CosmosResidentSlackPresence {
  mentionable: boolean;
  usergroupHandle?: string;
  homeChannelId?: string;
  directMessagesEnabled?: boolean;
}

export interface CosmosResidentPresence {
  slack?: CosmosResidentSlackPresence;
}

export interface CosmosResidentConfig {
  name?: string;
  description?: string;
  expertId?: string;
  initialMessage?: string;
  overrides?: CosmosResidentOverrides;
  runAsUserId?: string;
  presence?: CosmosResidentPresence;
  icon?: string;
  tags: Record<string, string>;
}

export interface CosmosResident {
  residentId: string;
  scope: CosmosScope;
  config?: CosmosResidentConfig;
  userId?: string;
  createdAt?: string;
  updatedAt?: string;
  resourceVersion?: number;
  currentAgentId?: string;
  startedAt?: string;
  effectiveRole?: string;
  deletedAt?: string;
  spaceSummary?: CosmosSpaceSummary;
  presenceError?: string;
}

export type CosmosListResidentsResult = MaybeUnavailable<{
  residents: CosmosResident[];
}>;

export interface CosmosResidentSession {
  agentId: string;
  status: string;
  startedAt?: string;
  endedAt?: string;
}

export type CosmosListResidentSessionsResult = MaybeUnavailable<{
  sessions: CosmosResidentSession[];
}>;

export interface CosmosStartResidentResult {
  resident: CosmosResident;
  agent?: CosmosAgent;
}

export interface CosmosStopResidentResult {
  resident: CosmosResident;
}

export interface CosmosAttachmentEntry {
  version: 1;
  action: "attach" | "detach" | "sync";
  agentId: string | null;
  agentName?: string;
  expertId?: string;
  expertName?: string;
  spaceId?: string;
  model?: string;
  lastStatus?: CosmosAgentStatus;
  lastMessageId?: string;
  updatedAt: string;
}

export interface CosmosApprovalPrompt {
  full: string;
  compact: string;
}

export interface CosmosPollResult {
  agentId: string;
  status: CosmosAgentStatus;
  settled: boolean;
  aborted: boolean;
  timedOut: boolean;
  unknownStateCutoff: boolean;
  messagesTruncated: boolean;
  newMessagesTruncated: boolean;
  vmStatus?: string;
  vmErrorMessage?: string;
  messages: CosmosMessage[];
  newMessages: CosmosMessage[];
}

export interface CosmosTranscriptResult {
  formatted: string;
  messages: Omit<CosmosMessage, "text" | "createdAt">[];
  truncatedCount: number;
  totalTruncated: boolean;
}

export interface CosmosModelInfo {
  id: string;
  displayName: string;
  shortName?: string;
  effortLevels?: string[];
  defaultEffortLevel?: string;
}
export interface CosmosListModelsResult {
  defaultModel: string;
  models: CosmosModelInfo[];
}
