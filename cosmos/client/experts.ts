/**
 * @module cosmos/client/experts
 * Transport-backed expert CRUD, patch, and version history operations for Augment Cosmos.
 * Depends on `../client-core.ts`, `../../shared/utils.ts`, and `../types.ts`.
 * Patches use optimistic concurrency (`expectedResourceVersion`) and raw read-modify-write to preserve hidden fields/secrets.
 */

import {
  MAX_READ_RETRIES,
  asNumber,
  asString,
  asStringArray,
  cloneJsonValue,
  fetchResourceVersion,
  fetchResourceVersions,
  makeConflictError,
  makeInputError,
  makeInvalidResponseError,
  mergeCanonicalEnvVars,
  normalizeScope,
  parseExpert,
  parseExpertConfig,
  parseProtoInt64,
  parseUsageSection,
  parseVersionField,
  requireEntityRecord,
  requireNonNegativeSafeInt,
  requirePositiveSafeInt,
  requireSingleLineText,
  serializeRoutingTarget,
  validateEnvVarUpserts,
  validateSingleLineName,
  validateSingleLineText,
  validateTagRecord,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import { nonEmptyString } from "../../shared/utils.ts";
import {
  COSMOS_SCOPE_WIRE_BY_FILTER,
  isRecord,
  type CosmosCapabilitySource,
  type CosmosCreateExpertParams,
  type CosmosDeleteExpertsResult,
  type CosmosExpert,
  type CosmosExpertPatch,
  type CosmosExpertVersion,
  type CosmosExpertVmConfigPatch,
  type CosmosExpertsListResult,
  type CosmosExpertsWithUsageResult,
  type CosmosSkillPins,
} from "../types.ts";

const CAPABILITY_SOURCE_CODE: Readonly<Record<CosmosCapabilitySource, number>> = {
  unspecified: 0,
  builtin_capabilities: 1,
  names: 2,
};

const EXPERT_CAPABILITY_SOURCE_NAMES = CAPABILITY_SOURCE_CODE.names;

// Matches vendor TB enum (auggie-v2.mjs).
const BUILTIN_CAPABILITY_CODE_BY_NAME: Readonly<Record<string, number>> = {
  UNKNOWN: 0,
  WEB_ACCESS: 1,
  CLI_TOOLS: 4,
  GITHUB: 7,
  LINEAR: 8,
  ECHO: 9,
  SLACK: 11,
  GITHUB_APP: 12,
  LINEAR_APP: 13,
  CUSTOM_WEBHOOK: 19,
  GITLAB: 20,
  GITLAB_APP: 21,
  JIRA: 23,
  CONFLUENCE: 24,
  JIRA_APP: 25,
  CONFLUENCE_APP: 26,
  TEAMS: 27,
  AZURE_DEVOPS: 28,
  AZURE_DEVOPS_APP: 29,
};

const BUILTIN_CAPABILITY_NAME_BY_CODE: Readonly<Record<number, string>> = Object.fromEntries(
  Object.entries(BUILTIN_CAPABILITY_CODE_BY_NAME).map(([name, code]) => [code, name]),
);

// Matches vendor vAs enum (auggie-v2.mjs).
const SESSION_VISIBILITY_CODE_BY_NAME: Readonly<Record<string, number>> = {
  CLOUD_EXPERT_SESSION_VISIBILITY_UNSPECIFIED: 0,
  CLOUD_EXPERT_SESSION_VISIBILITY_SHARED: 1,
  CLOUD_EXPERT_SESSION_VISIBILITY_PRIVATE: 2,
};

const VALID_SESSION_VISIBILITY_CODES: ReadonlySet<number> = new Set(
  Object.values(SESSION_VISIBILITY_CODE_BY_NAME),
);

export interface ListExpertVersionsParams {
  expertId: string;
  limit?: number;
  signal?: AbortSignal;
}

export interface GetExpertVersionParams {
  expertId: string;
  resourceVersion: number;
  signal?: AbortSignal;
}

export interface DeleteExpertsParams {
  expertIds: readonly string[];
  signal?: AbortSignal;
}

function resolveCapabilitySourceCode(source: CosmosCapabilitySource, endpoint: string): number {
  if (typeof source !== "string" || !Object.hasOwn(CAPABILITY_SOURCE_CODE, source)) {
    throw makeInputError(
      `Invalid capabilitySource: expected unspecified, builtin_capabilities, or names.`,
      endpoint,
    );
  }
  return CAPABILITY_SOURCE_CODE[source];
}

function validateSingleLineIds(
  ids: readonly string[],
  fieldName: string,
  endpoint: string,
): string[] {
  if (!Array.isArray(ids)) {
    throw makeInputError(`Invalid ${fieldName}: expected an array of strings.`, endpoint);
  }
  return ids.map((id) => requireSingleLineText(id, `${fieldName} entry`, endpoint));
}

function validateCloneRepos(repos: unknown, endpoint: string): JsonRecord[] {
  if (!Array.isArray(repos)) {
    throw makeInputError("Invalid cloneRepos: expected an array.", endpoint);
  }
  return repos.map((repo) => {
    if (!isRecord(repo)) {
      throw makeInputError("Invalid cloneRepos entry: expected an object.", endpoint);
    }
    const owner = requireSingleLineText(repo.owner, "cloneRepos.owner", endpoint);
    const name = requireSingleLineText(repo.name, "cloneRepos.name", endpoint);
    if (repo.branch !== undefined) {
      return {
        owner,
        name,
        branch: requireSingleLineText(repo.branch, "cloneRepos.branch", endpoint),
      };
    }
    return { owner, name };
  });
}

function validateVmConfigPatch(vm: CosmosExpertVmConfigPatch, endpoint: string): JsonRecord {
  if (!isRecord(vm)) {
    throw makeInputError("Invalid vmConfig: expected an object.", endpoint);
  }
  const out: JsonRecord = {};
  const strFields = [
    ["baseImage", "base_image"],
    ["baseImageId", "base_image_id"],
    ["snapshotId", "snapshot_id"],
    ["imageSource", "image_source"],
  ] as const;
  for (const [key, wireKey] of strFields) {
    const val = vm[key];
    if (val !== undefined) {
      out[wireKey] = requireSingleLineText(val, `vmConfig.${key}`, endpoint);
    }
  }
  const intFields = [
    ["cpuCores", "cpu_cores"],
    ["memoryMib", "memory_mib"],
    ["timeoutSeconds", "timeout_seconds"],
    ["idleTimeoutSeconds", "idle_timeout_seconds"],
  ] as const;
  for (const [key, wireKey] of intFields) {
    const val = vm[key];
    if (val !== undefined) {
      out[wireKey] = requirePositiveSafeInt(val, `vmConfig.${key}`, endpoint);
    }
  }
  const boolFields = [
    ["installGitCredentials", "install_git_credentials"],
    ["installUserSecrets", "install_user_secrets"],
  ] as const;
  for (const [key, wireKey] of boolFields) {
    const val = vm[key];
    if (val !== undefined) {
      if (typeof val !== "boolean") {
        throw makeInputError(`Invalid vmConfig.${key}: must be a boolean.`, endpoint);
      }
      out[wireKey] = val;
    }
  }
  if (vm.cloneRepos !== undefined) {
    out.clone_repos = validateCloneRepos(vm.cloneRepos, endpoint);
  }
  return out;
}

function validateSkillPins(
  skillPins: CosmosSkillPins,
  endpoint: string,
): { skillIds: string[]; onlyPinned: boolean } {
  if (!isRecord(skillPins)) {
    throw makeInputError("Invalid skillPins: expected an object.", endpoint);
  }
  const skillIds = validateSingleLineIds(skillPins.skillIds, "skillPins.skillIds", endpoint);
  if (typeof skillPins.onlyPinned !== "boolean") {
    throw makeInputError("Invalid skillPins.onlyPinned: must be a boolean.", endpoint);
  }
  return { skillIds, onlyPinned: skillPins.onlyPinned };
}

function validateRoutingTarget(
  target: CosmosCreateExpertParams["routingTarget"],
  endpoint: string,
): JsonRecord {
  if (!isRecord(target)) {
    throw makeInputError("Invalid routingTarget: expected an object.", endpoint);
  }
  const hasPool = target.poolId !== undefined;
  const hasDaemon = target.daemonVmId !== undefined;
  if (hasPool && hasDaemon) {
    throw makeInputError(
      "Invalid routingTarget: specify either poolId or daemonVmId, not both.",
      endpoint,
    );
  }
  if (hasPool) {
    return serializeRoutingTarget({
      poolId: requireSingleLineText(target.poolId, "routingTarget.poolId", endpoint),
    });
  }
  if (hasDaemon) {
    return serializeRoutingTarget({
      daemonVmId: requireSingleLineText(target.daemonVmId, "routingTarget.daemonVmId", endpoint),
    });
  }
  throw makeInputError("Invalid routingTarget: specify poolId or daemonVmId.", endpoint);
}

function applySessionConfigPatch(
  config: JsonRecord,
  model: string | undefined,
  reasoningEffort: string | undefined,
  endpoint: string,
): void {
  if (model === undefined && reasoningEffort === undefined) return;
  const sessionConfig = isRecord(config.session_config) ? config.session_config : {};
  if (model !== undefined) {
    sessionConfig.model = requireSingleLineText(model, "model", endpoint);
  }
  if (reasoningEffort !== undefined) {
    sessionConfig.reasoning_effort = validateSingleLineText(
      reasoningEffort,
      "reasoningEffort",
      endpoint,
    );
  }
  config.session_config = sessionConfig;
}

function parseMutationExpert(
  data: JsonRecord,
  action: string,
  endpoint: string,
  expectedId?: string,
): CosmosExpert {
  if (!isRecord(data.expert)) {
    throw makeInvalidResponseError(
      `Cosmos expert ${action} response omitted expert; the remote ${action} may already have taken effect (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const expert = parseExpert(data.expert);
  if (
    expert.expertId.trim().length === 0 ||
    (expectedId !== undefined && expert.expertId !== expectedId)
  ) {
    throw makeInvalidResponseError(
      `Cosmos expert ${action} response returned invalid or mismatched expert_id (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return expert;
}

function normalizeBuiltinCapabilityCode(raw: unknown, endpoint: string): number {
  if (typeof raw === "number") {
    const name = BUILTIN_CAPABILITY_NAME_BY_CODE[raw];
    if (!name || name === "UNKNOWN") {
      throw makeInputError(`Unknown expert builtin capability code: ${String(raw)}`, endpoint);
    }
    return raw;
  }
  if (typeof raw === "string") {
    const stripped = raw
      .trim()
      .replace(/^(?:CLOUD_EXPERT_BUILTIN_CAPABILITY_|AGENT_CAPABILITY_)/, "");
    const code = Object.hasOwn(BUILTIN_CAPABILITY_CODE_BY_NAME, stripped)
      ? BUILTIN_CAPABILITY_CODE_BY_NAME[stripped]
      : undefined;
    if (code === undefined || code === 0) {
      throw makeInputError(`Unknown expert builtin capability: ${raw}`, endpoint);
    }
    return code;
  }
  throw makeInputError(`Invalid expert builtin capability value (${typeof raw}).`, endpoint);
}

function normalizeSessionVisibilityCode(raw: unknown, endpoint: string): number {
  if (typeof raw === "number" && VALID_SESSION_VISIBILITY_CODES.has(raw)) return raw;
  if (typeof raw === "string") {
    const key = raw.trim();
    const code = Object.hasOwn(SESSION_VISIBILITY_CODE_BY_NAME, key)
      ? SESSION_VISIBILITY_CODE_BY_NAME[key]
      : undefined;
    if (code !== undefined) return code;
  }
  throw makeInputError(`Unknown expert session_config.visibility value: ${String(raw)}`, endpoint);
}

// Exact vendor bPn semantics: prefer names if covering builtins, builtins if covering names, else fail closed.
function resolveExpertCapabilityNames(
  builtinCodes: readonly number[],
  rawCapabilityNames: unknown,
  endpoint: string,
): string[] {
  const builtinNames = builtinCodes.map(
    (code) => BUILTIN_CAPABILITY_NAME_BY_CODE[code] ?? "UNKNOWN",
  );
  if (rawCapabilityNames === undefined || rawCapabilityNames === null) return builtinNames;
  if (!Array.isArray(rawCapabilityNames)) {
    throw makeInputError(
      "Invalid expert capability_names: expected an array of strings.",
      endpoint,
    );
  }
  const names: string[] = [];
  for (const item of rawCapabilityNames) {
    if (typeof item !== "string" || item.length === 0) {
      throw makeInputError(
        "Invalid expert capability_names entry: expected non-empty string.",
        endpoint,
      );
    }
    names.push(item);
  }
  const allBuiltinsInNames = builtinNames.every((name) => names.includes(name));
  if (allBuiltinsInNames) return names;
  const allNamesInBuiltins = names.every((name) => builtinNames.includes(name));
  if (allNamesInBuiltins) return builtinNames;
  throw makeInputError(
    "Expert capability_names and builtin_capabilities are inconsistent; refusing patch.",
    endpoint,
  );
}

function applyVmConfigUpdate(
  config: JsonRecord,
  params: CosmosExpertPatch,
  endpoint: string,
): void {
  if (
    params.vmConfig === undefined &&
    params.cloneRepos === undefined &&
    params.envVarUpserts === undefined &&
    params.envVarDeletes === undefined
  ) {
    return;
  }
  if (config.vm_config !== undefined && config.vm_config !== null && !isRecord(config.vm_config)) {
    throw makeInvalidResponseError(
      "Existing expert vm_config is malformed; refusing patch.",
      502,
      endpoint,
    );
  }
  const vmConfig: JsonRecord = isRecord(config.vm_config) ? config.vm_config : {};
  if (params.vmConfig !== undefined) {
    const vmPatch = validateVmConfigPatch(params.vmConfig, endpoint);
    Object.assign(vmConfig, vmPatch);
    if (isRecord(vmConfig.resources)) {
      if (vmPatch.cpu_cores !== undefined) vmConfig.resources.cpu_cores = vmPatch.cpu_cores;
      if (vmPatch.memory_mib !== undefined) vmConfig.resources.memory_mib = vmPatch.memory_mib;
    }
  }
  if (params.cloneRepos !== undefined) {
    vmConfig.clone_repos = validateCloneRepos(params.cloneRepos, endpoint);
  }
  if (params.envVarUpserts !== undefined || params.envVarDeletes !== undefined) {
    vmConfig.environment_variables = mergeCanonicalEnvVars(
      vmConfig.environment_variables,
      params.envVarUpserts,
      params.envVarDeletes,
      endpoint,
    );
  }
  config.vm_config = vmConfig;
}

function normalizeExpertRoutingAndWorkers(config: JsonRecord): void {
  const routing = isRecord(config.routing_target) ? config.routing_target : undefined;
  const poolId = routing ? nonEmptyString(routing.pool_id) : undefined;
  const daemonVmId = poolId
    ? undefined
    : ((routing ? nonEmptyString(routing.daemon_vm_id) : undefined) ??
      nonEmptyString(config.daemon_vm_id));
  if (poolId !== undefined) {
    config.routing_target = { pool_id: poolId };
    delete config.daemon_vm_id;
  } else if (daemonVmId !== undefined) {
    config.routing_target = { daemon_vm_id: daemonVmId };
    delete config.daemon_vm_id;
  }
  if (config.use_all_experts_as_workers === true || !Array.isArray(config.worker_expert_ids)) {
    config.worker_expert_ids = [];
  }
}

function normalizeExpertConfigForUpdate(
  rawConfig: JsonRecord,
  params: CosmosExpertPatch,
  endpoint: string,
): JsonRecord {
  if (params.cloneRepos !== undefined && params.vmConfig?.cloneRepos !== undefined) {
    throw makeInputError(
      "Specify cloneRepos either at top level or inside vmConfig, not both.",
      endpoint,
    );
  }

  const config = cloneJsonValue(rawConfig) as JsonRecord;
  if (params.name !== undefined) {
    config.name = validateSingleLineName(params.name, "name", endpoint);
  }
  if (params.description !== undefined) config.description = params.description;
  if (params.userInstructions !== undefined) config.user_instructions = params.userInstructions;
  applySessionConfigPatch(config, params.model, params.reasoningEffort, endpoint);
  applyVmConfigUpdate(config, params, endpoint);

  const rawBuiltins = config.builtin_capabilities;
  if (rawBuiltins !== undefined && !Array.isArray(rawBuiltins)) {
    throw makeInputError("Invalid expert builtin_capabilities: expected an array.", endpoint);
  }
  const capabilityCodes = Array.isArray(rawBuiltins)
    ? rawBuiltins.map((item) => normalizeBuiltinCapabilityCode(item, endpoint))
    : [];
  config.builtin_capabilities = capabilityCodes;
  config.capability_names = resolveExpertCapabilityNames(
    capabilityCodes,
    config.capability_names,
    endpoint,
  );

  if (isRecord(config.session_config) && config.session_config.visibility !== undefined) {
    config.session_config.visibility = normalizeSessionVisibilityCode(
      config.session_config.visibility,
      endpoint,
    );
  }
  normalizeExpertRoutingAndWorkers(config);

  if (params.mcpConfigIds !== undefined) {
    config.mcp_config_ids = validateSingleLineIds(params.mcpConfigIds, "mcpConfigIds", endpoint);
  } else if (!Array.isArray(config.mcp_config_ids)) {
    config.mcp_config_ids = [];
  }
  config.has_mcp_config_ids = true;

  if (params.tags !== undefined) {
    config.tags = validateTagRecord(params.tags, "tags", endpoint);
    // Always set has_tags when tags is provided (including {} to clear tags).
    config.has_tags = true;
  } else if (isRecord(config.tags) && Object.keys(config.tags).length > 0) {
    config.has_tags = true;
  }

  if (params.skillPins !== undefined) {
    const { skillIds, onlyPinned } = validateSkillPins(params.skillPins, endpoint);
    config.has_skill_pins = true;
    config.skill_ids = skillIds;
    config.only_pinned_skills = onlyPinned;
  } else if (rawConfig.has_skill_pins === true) {
    config.has_skill_pins = true;
    config.skill_ids = asStringArray(config.skill_ids);
    config.only_pinned_skills = config.only_pinned_skills === true;
  }

  return config;
}

function buildExpertConfigForCreate(
  params: CosmosCreateExpertParams,
  capabilityCodes: number[],
  endpoint: string,
): JsonRecord {
  // Match vendor Gbt default field shape.
  const config: JsonRecord = {
    name: validateSingleLineName(params.name, "name", endpoint),
    initial_messages: [],
    builtin_capabilities: capabilityCodes,
    capability_instance_ids: [],
    worker_expert_ids: [],
    mcp_config_ids: [],
    use_all_experts_as_workers: false,
    hidden: false,
  };
  if (params.description !== undefined) config.description = params.description;
  if (params.userInstructions !== undefined) config.user_instructions = params.userInstructions;
  applySessionConfigPatch(config, params.model, params.reasoningEffort, endpoint);

  if (params.builtinCapabilities !== undefined || params.capabilityNames !== undefined) {
    config.capability_names = resolveExpertCapabilityNames(
      capabilityCodes,
      params.capabilityNames,
      endpoint,
    );
  }
  if (params.mcpConfigIds !== undefined) {
    config.mcp_config_ids = validateSingleLineIds(params.mcpConfigIds, "mcpConfigIds", endpoint);
    config.has_mcp_config_ids = true;
  } else {
    config.has_mcp_config_ids = false;
  }
  if (params.skillPins !== undefined) {
    const { skillIds, onlyPinned } = validateSkillPins(params.skillPins, endpoint);
    config.has_skill_pins = true;
    config.skill_ids = skillIds;
    config.only_pinned_skills = onlyPinned;
  }
  if (params.tags !== undefined) {
    config.tags = validateTagRecord(params.tags, "tags", endpoint);
    config.has_tags = true;
  }
  if (
    params.vmConfig !== undefined ||
    params.cloneRepos !== undefined ||
    params.envVarUpserts !== undefined
  ) {
    const vmConfig: JsonRecord = {};
    if (params.vmConfig !== undefined) {
      Object.assign(vmConfig, validateVmConfigPatch(params.vmConfig, endpoint));
    }
    if (params.cloneRepos !== undefined) {
      vmConfig.clone_repos = validateCloneRepos(params.cloneRepos, endpoint);
    }
    if (vmConfig.clone_repos === undefined) {
      vmConfig.clone_repos = [];
    }
    if (params.envVarUpserts !== undefined) {
      vmConfig.environment_variables = {
        variables: validateEnvVarUpserts(params.envVarUpserts, endpoint),
      };
    }
    config.vm_config = vmConfig;
  }
  if (params.routingTarget !== undefined) {
    config.routing_target = validateRoutingTarget(params.routingTarget, endpoint);
  }
  if (params.hidden !== undefined) {
    if (typeof params.hidden !== "boolean") {
      throw makeInputError("Invalid hidden: must be a boolean.", endpoint);
    }
    config.hidden = params.hidden;
  }
  return config;
}

/** Creates an expert in `TENANT` or `USER` scope; zero automatic retries. */
export async function createExpert(
  transport: CosmosTransport,
  params: CosmosCreateExpertParams,
): Promise<CosmosExpert> {
  const endpoint = "/cloud-experts/experts/create";
  if (!Object.hasOwn(COSMOS_SCOPE_WIRE_BY_FILTER, params.scope)) {
    throw makeInputError("Invalid scope: expected TENANT or USER.", endpoint);
  }
  if (params.cloneRepos !== undefined && params.vmConfig?.cloneRepos !== undefined) {
    throw makeInputError(
      "Specify cloneRepos either at top level or inside vmConfig, not both.",
      endpoint,
    );
  }
  const capabilitySource =
    params.capabilitySource !== undefined
      ? resolveCapabilitySourceCode(params.capabilitySource, endpoint)
      : EXPERT_CAPABILITY_SOURCE_NAMES;
  const desiredSlug =
    params.desiredSlug !== undefined
      ? requireSingleLineText(params.desiredSlug, "desiredSlug", endpoint)
      : undefined;
  const spaceId =
    params.spaceId !== undefined
      ? requireSingleLineText(params.spaceId, "spaceId", endpoint)
      : undefined;
  if (params.builtinCapabilities !== undefined && !Array.isArray(params.builtinCapabilities)) {
    throw makeInputError("Invalid builtinCapabilities: expected an array.", endpoint);
  }
  const capabilityCodes = params.builtinCapabilities
    ? params.builtinCapabilities.map((item) => normalizeBuiltinCapabilityCode(item, endpoint))
    : [];
  const config = buildExpertConfigForCreate(params, capabilityCodes, endpoint);
  const body: JsonRecord = {
    scope: COSMOS_SCOPE_WIRE_BY_FILTER[params.scope],
    config,
    ...(desiredSlug !== undefined ? { desired_slug: desiredSlug } : {}),
    ...(spaceId !== undefined ? { space_id: spaceId } : {}),
    capability_source: capabilitySource,
  };
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return parseMutationExpert(data, "create", endpoint);
}

/**
 * Patches an expert via optimistic-locked raw read-modify-write (`expectedResourceVersion`)
 * so hidden fields and secret env-var values are preserved intact. Zero automatic retries on write.
 */
export async function patchExpert(
  transport: CosmosTransport,
  params: CosmosExpertPatch,
): Promise<CosmosExpert> {
  const getEndpoint = "/cloud-experts/experts/get";
  const updateEndpoint = "/cloud-experts/experts/update";
  const expertId = requireSingleLineText(params.expertId, "expertId", updateEndpoint);
  const expectedResourceVersion = requireNonNegativeSafeInt(
    params.expectedResourceVersion,
    "expectedResourceVersion",
    updateEndpoint,
  );
  const capabilitySource =
    params.capabilitySource !== undefined
      ? resolveCapabilitySourceCode(params.capabilitySource, updateEndpoint)
      : EXPERT_CAPABILITY_SOURCE_NAMES;
  const spaceIdOverride =
    params.spaceId !== undefined
      ? requireSingleLineText(params.spaceId, "spaceId", updateEndpoint)
      : undefined;
  const getData = await transport.postJson(
    getEndpoint,
    { expert_id: expertId },
    { maxRetries: MAX_READ_RETRIES, signal: params.signal },
  );
  const rawExpert = requireEntityRecord(
    getData.expert,
    "expert_id",
    expertId,
    "expert",
    getEndpoint,
  );
  const currentVersion = parseProtoInt64(rawExpert.resource_version);
  if (currentVersion === undefined || currentVersion !== expectedResourceVersion) {
    throw makeConflictError(
      `Expert ${expertId} resource_version mismatch (expected ${expectedResourceVersion}, actual ${currentVersion ?? "missing"}).`,
      updateEndpoint,
      true,
    );
  }
  const normalizedScope = normalizeScope(rawExpert.scope);
  if (normalizedScope === "UNKNOWN") {
    throw makeInputError(
      `Refusing to patch expert ${expertId}: unknown scope (${String(rawExpert.scope)}).`,
      updateEndpoint,
    );
  }
  // Matches vendor SAs/_As/Zze and types.ts COSMOS_SCOPE_WIRE_BY_FILTER (TENANT=1, USER=2).
  const scopeWire = COSMOS_SCOPE_WIRE_BY_FILTER[normalizedScope];
  if (!isRecord(rawExpert.config)) {
    throw makeInvalidResponseError(
      `Cosmos expert response omitted or malformed config (${getEndpoint}).`,
      502,
      getEndpoint,
    );
  }
  const normalizedConfig = normalizeExpertConfigForUpdate(rawExpert.config, params, updateEndpoint);
  const spaceSummary = isRecord(rawExpert.space_summary) ? rawExpert.space_summary : undefined;
  const spaceId =
    spaceIdOverride ??
    asString(rawExpert.space_id) ??
    (spaceSummary ? asString(spaceSummary.space_id) : undefined);

  const body: JsonRecord = {
    expert_id: expertId,
    config: normalizedConfig,
    expected_resource_version: expectedResourceVersion,
    scope: scopeWire,
    ...(spaceId ? { space_id: spaceId } : {}),
    capability_source: capabilitySource,
  };
  const data = await transport.postJson(updateEndpoint, body, {
    maxRetries: 0,
    signal: params.signal,
  });
  return parseMutationExpert(data, "update", updateEndpoint, expertId);
}

/** Deletes one or more deduplicated expert IDs; zero automatic retries. */
export async function deleteExperts(
  transport: CosmosTransport,
  params: DeleteExpertsParams,
): Promise<CosmosDeleteExpertsResult> {
  const endpoint = "/cloud-experts/experts/delete";
  const ids = validateSingleLineIds(params.expertIds, "expertIds", endpoint);
  const deduped = [...new Set(ids)];
  if (deduped.length === 0) {
    throw makeInputError("Invalid expertIds: must contain at least one expert ID.", endpoint);
  }
  const data = await transport.postJson(
    endpoint,
    { expert_ids: deduped },
    { maxRetries: 0, signal: params.signal },
  );
  return {
    deletedExpertIds: asStringArray(data.deleted_expert_ids),
    failedExpertIds: asStringArray(data.failed_expert_ids),
  };
}

/** Restores a deleted expert and verifies returned `expert_id`; zero automatic retries. */
export async function restoreExpert(
  transport: CosmosTransport,
  expertId: string,
  signal?: AbortSignal,
): Promise<CosmosExpert> {
  const endpoint = "/cloud-experts/experts/restore";
  const validatedId = requireSingleLineText(expertId, "expertId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { expert_id: validatedId },
    { maxRetries: 0, signal },
  );
  return parseMutationExpert(data, "restore", endpoint, validatedId);
}

function parseExpertVersion(raw: unknown, endpoint: string): CosmosExpertVersion {
  if (!isRecord(raw)) {
    throw makeInvalidResponseError(
      "Invalid expert version entry in Cosmos response.",
      502,
      endpoint,
    );
  }
  return {
    resourceVersion: parseVersionField(raw.resource_version ?? raw.resourceVersion, endpoint),
    config: parseExpertConfig(raw.config),
    scope: normalizeScope(raw.scope),
    modifiedBy: asString(raw.modified_by ?? raw.modifiedBy),
    modifiedAt: asString(raw.modified_at ?? raw.modifiedAt),
    changeType: asString(raw.change_type ?? raw.changeType),
  };
}

export interface ListExpertsParams {
  includeDeleted?: boolean;
  spaceId?: string;
  pageToken?: string;
  signal?: AbortSignal;
}

export interface ListExpertsWithUsageParams {
  maxPerSection?: number;
  spaceId?: string;
  signal?: AbortSignal;
}

/** Lists experts with optional space filter, deletion inclusion, and pagination token. */
export async function listExperts(
  transport: CosmosTransport,
  params: ListExpertsParams = {},
): Promise<CosmosExpertsListResult> {
  const endpoint = "/cloud-experts/experts/list";
  const body: JsonRecord = {};
  if (params.includeDeleted !== undefined) body.include_deleted = params.includeDeleted;
  if (params.spaceId !== undefined)
    body.space_id = requireSingleLineText(params.spaceId, "spaceId", endpoint);
  if (params.pageToken !== undefined)
    body.page_token = requireSingleLineText(params.pageToken, "pageToken", endpoint);
  const data = await transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: params.signal,
  });
  return {
    experts: Array.isArray(data.experts) ? data.experts.map(parseExpert) : [],
    nextPageToken: asString(data.next_page_token),
    totalCount: asNumber(data.total_count),
  };
}

/** Lists experts grouped into `recentlyUsed`, `popular`, and `other` usage sections. */
export async function listExpertsWithUsage(
  transport: CosmosTransport,
  params: ListExpertsWithUsageParams = {},
): Promise<CosmosExpertsWithUsageResult> {
  const endpoint = "/cloud-experts/experts/list-with-usage";
  const body: JsonRecord = {};
  if (params.maxPerSection !== undefined) {
    body.max_per_section = requirePositiveSafeInt(params.maxPerSection, "maxPerSection", endpoint);
  }
  if (params.spaceId !== undefined)
    body.space_id = requireSingleLineText(params.spaceId, "spaceId", endpoint);
  const data = await transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: params.signal,
  });
  return {
    recentlyUsed: parseUsageSection(data.recently_used),
    popular: parseUsageSection(data.popular),
    other: parseUsageSection(data.other),
  };
}

/** Fetches a single expert, verifying the returned `expert_id` matches `expertId`. */
export async function getExpert(
  transport: CosmosTransport,
  expertId: string,
  signal?: AbortSignal,
): Promise<CosmosExpert> {
  const endpoint = "/cloud-experts/experts/get";
  const validId = requireSingleLineText(expertId, "expertId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { expert_id: validId },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  return parseExpert(requireEntityRecord(data.expert, "expert_id", validId, "expert", endpoint));
}

/** Lists historical versions for `expertId` via `fetchResourceVersions`. */
export function listExpertVersions(
  transport: CosmosTransport,
  params: ListExpertVersionsParams,
): Promise<{ versions: CosmosExpertVersion[] }> {
  return fetchResourceVersions(transport, {
    endpoint: "/cloud-experts/experts/versions/list",
    idField: "expert_id",
    idParam: "expertId",
    id: params.expertId,
    limit: params.limit,
    signal: params.signal,
    parseVersion: parseExpertVersion,
  });
}

/** Fetches a specific `resourceVersion` for `expertId` via `fetchResourceVersion`. */
export function getExpertVersion(
  transport: CosmosTransport,
  params: GetExpertVersionParams,
): Promise<CosmosExpertVersion> {
  return fetchResourceVersion(transport, {
    endpoint: "/cloud-experts/experts/versions/get",
    kind: "expert",
    idField: "expert_id",
    idParam: "expertId",
    id: params.expertId,
    resourceVersion: params.resourceVersion,
    signal: params.signal,
    parseVersion: parseExpertVersion,
  });
}
