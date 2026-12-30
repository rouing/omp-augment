/**
 * @module cosmos/client/residents
 * Transport-backed cloud resident operations for Augment Cosmos.
 * Depends on `../client-core.ts` and `../types.ts`.
 * Updates use optimistic concurrency (`expectedResourceVersion`) and raw read-modify-write to preserve unknown config fields.
 */

import {
  CosmosApiError,
  MAX_READ_RETRIES,
  asString,
  asStringArray,
  cloneJsonValue,
  fetchResourceVersion,
  fetchResourceVersions,
  isOptionalUnavailable,
  makeConflictError,
  makeInputError,
  makeInvalidResponseError,
  normalizeScope,
  parseAgent,
  parseProtoInt64,
  parseResident,
  parseResidentConfig,
  parseResidentSession,
  parseVersionField,
  requireEntityRecord,
  requireNonNegativeSafeInt,
  requirePositiveSafeInt,
  requireSingleLineText,
  validateSingleLineName,
  validateSingleLineText,
  validateTagRecord,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import {
  COSMOS_SCOPE_WIRE_BY_FILTER,
  isRecord,
  type CosmosCreateResidentParams,
  type CosmosDeleteResidentsParams,
  type CosmosDeleteResidentsResult,
  type CosmosListResidentSessionsResult,
  type CosmosListResidentsResult,
  type CosmosResident,
  type CosmosResidentConfigInput,
  type CosmosResidentOverrides,
  type CosmosResidentOverridesPatch,
  type CosmosResidentPresence,
  type CosmosResidentPresencePatch,
  type CosmosResidentVersion,
  type CosmosStartResidentResult,
  type CosmosStopResidentResult,
  type CosmosUpdateResidentParams,
} from "../types.ts";

export interface ListResidentsParams {
  scope?: "TENANT" | "USER";
  spaceId?: string;
  includeDeleted?: boolean;
  signal?: AbortSignal;
}

export interface StartResidentParams {
  residentId: string;
  initialMessage?: string;
  signal?: AbortSignal;
}

export interface ListResidentVersionsParams {
  residentId: string;
  limit?: number;
  signal?: AbortSignal;
}

export interface GetResidentVersionParams {
  residentId: string;
  resourceVersion: number;
  signal?: AbortSignal;
}

function assertObject(value: unknown, fieldName: string, endpoint: string): void {
  if (!isRecord(value)) {
    throw makeInputError(`Invalid ${fieldName}: expected an object.`, endpoint);
  }
}

function assertNonEmptyPatch(patch: JsonRecord, fieldName: string, endpoint: string): void {
  if (
    Object.keys(patch).length === 0 ||
    Object.values(patch).every((value) => value === undefined)
  ) {
    throw makeInputError(`Invalid ${fieldName}: patch must specify at least one field.`, endpoint);
  }
}

function requireScopeWire(scope: "TENANT" | "USER", endpoint: string): 1 | 2 {
  if (scope !== "TENANT" && scope !== "USER") {
    throw makeInputError('Invalid resident scope: expected "TENANT" or "USER".', endpoint);
  }
  return COSMOS_SCOPE_WIRE_BY_FILTER[scope];
}

function serializeEnvironmentOverride(
  env: unknown,
  endpoint: string,
): { key: "vm_config" | "daemon_vm_id" | "daemon_pool_id"; value: unknown } {
  assertObject(env, "overrides.environment", endpoint);
  const record = env as JsonRecord;
  if (record.type === "base_image") {
    const vmConfig: JsonRecord = {};
    if (record.baseImageId !== undefined) {
      const baseImageId = validateSingleLineText(
        record.baseImageId,
        "overrides.environment.baseImageId",
        endpoint,
      );
      if (baseImageId) vmConfig.base_image_id = baseImageId;
    }
    if (record.cpuCores !== undefined || record.memoryMib !== undefined) {
      const resources: JsonRecord = {};
      if (record.cpuCores !== undefined) {
        resources.cpu_cores = requirePositiveSafeInt(
          record.cpuCores,
          "overrides.environment.cpuCores",
          endpoint,
        );
      }
      if (record.memoryMib !== undefined) {
        resources.memory_mib = requirePositiveSafeInt(
          record.memoryMib,
          "overrides.environment.memoryMib",
          endpoint,
        );
      }
      vmConfig.resources = resources;
    }
    return { key: "vm_config", value: vmConfig };
  }
  if (record.type === "daemon") {
    return {
      key: "daemon_vm_id",
      value: requireSingleLineText(record.daemonVmId, "overrides.environment.daemonVmId", endpoint),
    };
  }
  if (record.type === "pool") {
    return {
      key: "daemon_pool_id",
      value: requireSingleLineText(
        record.daemonPoolId,
        "overrides.environment.daemonPoolId",
        endpoint,
      ),
    };
  }
  throw makeInputError(
    'Invalid overrides.environment.type: expected "base_image", "daemon", or "pool".',
    endpoint,
  );
}

// Matches upstream V0s wire shape with strict mutually exclusive environment oneof.
function serializeResidentOverrides(
  overrides: CosmosResidentOverrides,
  endpoint: string,
): JsonRecord {
  assertObject(overrides, "overrides", endpoint);
  const out: JsonRecord = {};
  if (overrides.model !== undefined) {
    out.model = requireSingleLineText(overrides.model, "overrides.model", endpoint);
  }
  if (overrides.reasoningEffort !== undefined) {
    out.reasoning_effort = validateSingleLineText(
      overrides.reasoningEffort,
      "overrides.reasoningEffort",
      endpoint,
    );
  }
  if (overrides.environment !== undefined) {
    const entry = serializeEnvironmentOverride(overrides.environment, endpoint);
    out[entry.key] = entry.value;
  }
  return out;
}

/** Merges a resident overrides patch for approval/preview display, preserving base_image fields when both sides are base_image. */
export function mergeResidentOverridesForDisplay(
  currentOverrides: CosmosResidentOverrides | null | undefined,
  patchOverrides: CosmosResidentOverridesPatch | null | undefined,
): CosmosResidentOverridesPatch | null | undefined {
  if (
    patchOverrides === undefined ||
    patchOverrides === null ||
    patchOverrides.environment === undefined
  ) {
    return patchOverrides;
  }
  const current = currentOverrides?.environment;
  const patch = patchOverrides.environment;
  if (patch === null || current?.type !== "base_image" || patch.type !== "base_image") {
    return patchOverrides;
  }
  const trimmedPatchBaseImageId = patch.baseImageId?.trim();
  const baseImageId = trimmedPatchBaseImageId ? trimmedPatchBaseImageId : current.baseImageId;
  const cpuCores = patch.cpuCores !== undefined ? patch.cpuCores : current.cpuCores;
  const memoryMib = patch.memoryMib !== undefined ? patch.memoryMib : current.memoryMib;
  return {
    ...patchOverrides,
    environment: {
      type: "base_image",
      ...(baseImageId !== undefined ? { baseImageId } : {}),
      ...(cpuCores !== undefined ? { cpuCores } : {}),
      ...(memoryMib !== undefined ? { memoryMib } : {}),
    },
  };
}

function mergeResidentOverrides(
  rawOverrides: unknown,
  patch: CosmosResidentOverridesPatch,
  endpoint: string,
): JsonRecord {
  assertObject(patch, "overrides", endpoint);
  assertNonEmptyPatch(patch as JsonRecord, "overrides", endpoint);
  if (rawOverrides !== undefined && rawOverrides !== null && !isRecord(rawOverrides)) {
    throw makeInvalidResponseError(
      "Existing resident overrides is malformed; refusing patch.",
      502,
      endpoint,
    );
  }
  const out: JsonRecord = isRecord(rawOverrides)
    ? (cloneJsonValue(rawOverrides) as JsonRecord)
    : {};
  if (patch.model === null) {
    delete out.model;
  } else if (patch.model !== undefined) {
    out.model = requireSingleLineText(patch.model, "overrides.model", endpoint);
  }
  if (patch.reasoningEffort === null) {
    delete out.reasoning_effort;
  } else if (patch.reasoningEffort !== undefined) {
    out.reasoning_effort = validateSingleLineText(
      patch.reasoningEffort,
      "overrides.reasoningEffort",
      endpoint,
    );
  }
  if (patch.environment === null) {
    delete out.vm_config;
    delete out.daemon_vm_id;
    delete out.daemon_pool_id;
  } else if (patch.environment !== undefined) {
    const entry = serializeEnvironmentOverride(patch.environment, endpoint);
    if (entry.key === "vm_config" && isRecord(out.vm_config) && isRecord(entry.value)) {
      const mergedVmConfig: JsonRecord = { ...out.vm_config, ...entry.value };
      if (isRecord(out.vm_config.resources) && isRecord(entry.value.resources)) {
        mergedVmConfig.resources = { ...out.vm_config.resources, ...entry.value.resources };
      }
      delete out.daemon_vm_id;
      delete out.daemon_pool_id;
      out.vm_config = mergedVmConfig;
    } else {
      delete out.vm_config;
      delete out.daemon_vm_id;
      delete out.daemon_pool_id;
      out[entry.key] = entry.value;
    }
  }
  return out;
}

// Matches upstream G0s wire shape.
function serializeResidentPresence(presence: CosmosResidentPresence, endpoint: string): JsonRecord {
  assertObject(presence, "presence", endpoint);
  const out: JsonRecord = {};
  if (presence.slack !== undefined) {
    assertObject(presence.slack, "presence.slack", endpoint);
    if (typeof presence.slack.mentionable !== "boolean") {
      throw makeInputError("Invalid presence.slack.mentionable: expected a boolean.", endpoint);
    }
    const slack: JsonRecord = {
      mentionable: presence.slack.mentionable,
    };
    if (presence.slack.usergroupHandle !== undefined) {
      slack.usergroup_handle = validateSingleLineText(
        presence.slack.usergroupHandle,
        "presence.slack.usergroupHandle",
        endpoint,
      );
    }
    if (presence.slack.homeChannelId !== undefined) {
      slack.home_channel_id = validateSingleLineText(
        presence.slack.homeChannelId,
        "presence.slack.homeChannelId",
        endpoint,
      );
    }
    if (presence.slack.directMessagesEnabled !== undefined) {
      if (typeof presence.slack.directMessagesEnabled !== "boolean") {
        throw makeInputError(
          "Invalid presence.slack.directMessagesEnabled: expected a boolean.",
          endpoint,
        );
      }
      slack.direct_messages_enabled = presence.slack.directMessagesEnabled;
    }
    out.slack = slack;
  }
  return out;
}

function mergeResidentPresence(
  rawPresence: unknown,
  patch: CosmosResidentPresencePatch,
  endpoint: string,
): JsonRecord {
  assertObject(patch, "presence", endpoint);
  assertNonEmptyPatch(patch as JsonRecord, "presence", endpoint);
  if (rawPresence !== undefined && rawPresence !== null && !isRecord(rawPresence)) {
    throw makeInvalidResponseError(
      "Existing resident presence is malformed; refusing patch.",
      502,
      endpoint,
    );
  }
  const out: JsonRecord = isRecord(rawPresence) ? (cloneJsonValue(rawPresence) as JsonRecord) : {};
  if (patch.slack === null) {
    delete out.slack;
  } else if (patch.slack !== undefined) {
    assertObject(patch.slack, "presence.slack", endpoint);
    assertNonEmptyPatch(patch.slack as JsonRecord, "presence.slack", endpoint);
    if (out.slack !== undefined && out.slack !== null && !isRecord(out.slack)) {
      throw makeInvalidResponseError(
        "Existing resident presence.slack is malformed; refusing patch.",
        502,
        endpoint,
      );
    }
    const slack: JsonRecord = isRecord(out.slack) ? out.slack : {};
    if (patch.slack.mentionable !== undefined) {
      if (typeof patch.slack.mentionable !== "boolean") {
        throw makeInputError("Invalid presence.slack.mentionable: expected a boolean.", endpoint);
      }
      slack.mentionable = patch.slack.mentionable;
    } else if (slack.mentionable === undefined) {
      slack.mentionable = false;
    }
    if (patch.slack.usergroupHandle === null) {
      delete slack.usergroup_handle;
    } else if (patch.slack.usergroupHandle !== undefined) {
      slack.usergroup_handle = validateSingleLineText(
        patch.slack.usergroupHandle,
        "presence.slack.usergroupHandle",
        endpoint,
      );
    }
    if (patch.slack.homeChannelId === null) {
      delete slack.home_channel_id;
    } else if (patch.slack.homeChannelId !== undefined) {
      slack.home_channel_id = validateSingleLineText(
        patch.slack.homeChannelId,
        "presence.slack.homeChannelId",
        endpoint,
      );
    }
    if (patch.slack.directMessagesEnabled === null) {
      delete slack.direct_messages_enabled;
    } else if (patch.slack.directMessagesEnabled !== undefined) {
      if (typeof patch.slack.directMessagesEnabled !== "boolean") {
        throw makeInputError(
          "Invalid presence.slack.directMessagesEnabled: expected a boolean.",
          endpoint,
        );
      }
      slack.direct_messages_enabled = patch.slack.directMessagesEnabled;
    }
    out.slack = slack;
  }
  return out;
}

// Matches upstream UPn wire shape.
function serializeResidentConfigForCreate(
  config: CosmosResidentConfigInput,
  endpoint: string,
): JsonRecord {
  assertObject(config, "resident config", endpoint);
  const out: JsonRecord = {
    name: validateSingleLineName(config.name, "name", endpoint),
    expert_id: requireSingleLineText(config.expertId, "expertId", endpoint),
  };
  if (config.description !== undefined) out.description = config.description;
  if (config.initialMessage !== undefined) out.initial_message = config.initialMessage;
  if (config.overrides !== undefined) {
    out.overrides = serializeResidentOverrides(config.overrides, endpoint);
  }
  if (config.runAsUserId !== undefined) {
    out.run_as_user_id = validateSingleLineText(config.runAsUserId, "runAsUserId", endpoint);
  }
  if (config.presence !== undefined) {
    out.presence = serializeResidentPresence(config.presence, endpoint);
  }
  if (config.icon !== undefined) {
    out.icon = validateSingleLineText(config.icon, "icon", endpoint);
  }
  if (config.tags !== undefined) {
    out.tags = validateTagRecord(config.tags, "tags", endpoint);
    out.has_tags = true;
  }
  return out;
}

function parseResidentVersion(raw: unknown, endpoint: string): CosmosResidentVersion {
  if (!isRecord(raw)) {
    throw makeInvalidResponseError(
      "Invalid resident version entry in Cosmos response.",
      502,
      endpoint,
    );
  }
  return {
    resourceVersion: parseVersionField(raw.resource_version, endpoint),
    config: parseResidentConfig(raw.config),
    scope: normalizeScope(raw.scope),
    modifiedBy: asString(raw.modified_by),
    modifiedAt: asString(raw.modified_at),
    changeType: asString(raw.change_type),
  };
}

function parseMutationResident(
  data: JsonRecord,
  requestedId: string,
  action: string,
  endpoint: string,
): CosmosResident {
  if (!isRecord(data.resident)) {
    throw makeInvalidResponseError(
      `Cosmos ${action} response omitted resident; the remote action may already have taken effect.`,
      502,
      endpoint,
    );
  }
  const resident = parseResident(data.resident);
  if (resident.residentId.trim().length === 0 || resident.residentId !== requestedId) {
    throw makeInvalidResponseError(
      `Cosmos ${action} response returned invalid or mismatched resident_id; the remote action may already have taken effect.`,
      502,
      endpoint,
    );
  }
  return resident;
}

/** Lists residents; returns `{ residents: [], unavailable: true }` when the endpoint is unsupported. */
export async function listResidents(
  transport: CosmosTransport,
  params: ListResidentsParams = {},
): Promise<CosmosListResidentsResult> {
  const endpoint = "/cloud-residents/residents/list";
  const body: JsonRecord = {};
  if (params.scope !== undefined) body.scope = requireScopeWire(params.scope, endpoint);
  if (params.spaceId !== undefined)
    body.space_id = requireSingleLineText(params.spaceId, "spaceId", endpoint);
  if (params.includeDeleted !== undefined) body.include_deleted = params.includeDeleted;
  try {
    const data = await transport.postJson(endpoint, body, {
      maxRetries: MAX_READ_RETRIES,
      signal: params.signal,
    });
    return { residents: Array.isArray(data.residents) ? data.residents.map(parseResident) : [] };
  } catch (err) {
    if (isOptionalUnavailable(err)) return { residents: [], unavailable: true };
    throw err;
  }
}

/** Fetches a single resident, verifying the returned `resident_id` matches `residentId`. */
export async function getResident(
  transport: CosmosTransport,
  residentId: string,
  signal?: AbortSignal,
): Promise<CosmosResident> {
  const endpoint = "/cloud-residents/residents/get";
  const validId = requireSingleLineText(residentId, "residentId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { resident_id: validId },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  return parseResident(
    requireEntityRecord(data.resident, "resident_id", validId, "resident", endpoint),
  );
}

/** Lists sessions for `residentId`; returns `unavailable: true` only on 501/403 (404 propagates for mistyped IDs). */
export async function listResidentSessions(
  transport: CosmosTransport,
  residentId: string,
  signal?: AbortSignal,
): Promise<CosmosListResidentSessionsResult> {
  const endpoint = "/cloud-residents/residents/sessions/list";
  const validId = requireSingleLineText(residentId, "residentId", endpoint);
  try {
    const data = await transport.postJson(
      endpoint,
      { resident_id: validId },
      { maxRetries: MAX_READ_RETRIES, signal },
    );
    return {
      sessions: Array.isArray(data.sessions) ? data.sessions.map(parseResidentSession) : [],
    };
  } catch (err) {
    // Only 501/403 denote an unavailable feature; let 404 propagate for mistyped resident IDs.
    if (err instanceof CosmosApiError && (err.status === 501 || err.status === 403)) {
      return { sessions: [], unavailable: true };
    }
    throw err;
  }
}

/** Starts a resident and returns the resulting agent if spawned; zero automatic retries. */
export async function startResident(
  transport: CosmosTransport,
  params: StartResidentParams,
): Promise<CosmosStartResidentResult> {
  const endpoint = "/cloud-residents/residents/start";
  const validId = requireSingleLineText(params.residentId, "residentId", endpoint);
  const body: JsonRecord = { resident_id: validId };
  if (params.initialMessage) body.initial_message = params.initialMessage;
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  const resident = parseMutationResident(data, validId, "start-resident", endpoint);
  return {
    resident,
    agent: isRecord(data.agent) ? parseAgent(data.agent) : undefined,
  };
}

/** Stops a resident; zero automatic retries. */
export async function stopResident(
  transport: CosmosTransport,
  residentId: string,
  signal?: AbortSignal,
): Promise<CosmosStopResidentResult> {
  const endpoint = "/cloud-residents/residents/stop";
  const validId = requireSingleLineText(residentId, "residentId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { resident_id: validId },
    { maxRetries: 0, signal },
  );
  const resident = parseMutationResident(data, validId, "stop-resident", endpoint);
  return { resident };
}

/** Creates a resident in `TENANT` or `USER` scope; zero automatic retries. */
export async function createResident(
  transport: CosmosTransport,
  params: CosmosCreateResidentParams,
): Promise<CosmosResident> {
  const endpoint = "/cloud-residents/residents/create";
  const scope = requireScopeWire(params.scope, endpoint);
  const config = serializeResidentConfigForCreate(params.config, endpoint);
  const data = await transport.postJson(
    endpoint,
    { scope, config },
    { maxRetries: 0, signal: params.signal },
  );
  if (!isRecord(data.resident)) {
    throw makeInvalidResponseError(
      "Cosmos create-resident response omitted resident; the remote action may already have taken effect.",
      502,
      endpoint,
    );
  }
  const resident = parseResident(data.resident);
  if (resident.residentId.trim().length === 0) {
    throw makeInvalidResponseError(
      "Cosmos create-resident response returned invalid resident_id; the remote action may already have taken effect.",
      502,
      endpoint,
    );
  }
  return resident;
}

function buildUpdatedResidentConfig(
  rawConfig: JsonRecord,
  params: CosmosUpdateResidentParams,
  endpoint: string,
): JsonRecord {
  const config = cloneJsonValue(rawConfig) as JsonRecord;
  if (params.name !== undefined) {
    config.name = validateSingleLineName(params.name, "name", endpoint);
  }
  if (params.description !== undefined) {
    config.description = params.description;
  }
  if (params.initialMessage !== undefined) {
    config.initial_message = params.initialMessage;
  }
  if (params.expertId !== undefined) {
    config.expert_id = requireSingleLineText(params.expertId, "expertId", endpoint);
  }
  if (params.runAsUserId === null) {
    delete config.run_as_user_id;
  } else if (params.runAsUserId !== undefined) {
    config.run_as_user_id = validateSingleLineText(params.runAsUserId, "runAsUserId", endpoint);
  }
  if (params.icon === null) {
    delete config.icon;
  } else if (params.icon !== undefined) {
    config.icon = validateSingleLineText(params.icon, "icon", endpoint);
  }
  if (params.overrides === null) {
    delete config.overrides;
  } else if (params.overrides !== undefined) {
    config.overrides = mergeResidentOverrides(rawConfig.overrides, params.overrides, endpoint);
  }
  if (params.presence === null) {
    delete config.presence;
  } else if (params.presence !== undefined) {
    config.presence = mergeResidentPresence(rawConfig.presence, params.presence, endpoint);
  }
  if (params.tags !== undefined) {
    config.tags = validateTagRecord(params.tags, "tags", endpoint);
    config.has_tags = true;
  } else if (isRecord(rawConfig.tags) && Object.keys(rawConfig.tags).length > 0) {
    config.has_tags = true;
  }
  return config;
}

/**
 * Updates a resident via optimistic-locked raw read-modify-write (`expectedResourceVersion`)
 * so unknown config fields are preserved intact. Zero automatic retries on write.
 */
export async function updateResident(
  transport: CosmosTransport,
  params: CosmosUpdateResidentParams,
): Promise<CosmosResident> {
  const getEndpoint = "/cloud-residents/residents/get";
  const updateEndpoint = "/cloud-residents/residents/update";
  const residentId = requireSingleLineText(params.residentId, "residentId", updateEndpoint);
  const expectedVersion = requireNonNegativeSafeInt(
    params.expectedResourceVersion,
    "expectedResourceVersion",
    updateEndpoint,
  );
  const explicitScope =
    params.scope !== undefined ? requireScopeWire(params.scope, updateEndpoint) : undefined;
  const getData = await transport.postJson(
    getEndpoint,
    { resident_id: residentId },
    { maxRetries: MAX_READ_RETRIES, signal: params.signal },
  );
  const rawResident = requireEntityRecord(
    getData.resident,
    "resident_id",
    residentId,
    "resident",
    getEndpoint,
  );
  const currentVersion = parseProtoInt64(rawResident.resource_version);
  if (currentVersion === undefined || currentVersion !== expectedVersion) {
    throw makeConflictError(
      `Resident ${residentId} resource_version mismatch (expected ${expectedVersion}, actual ${currentVersion ?? "missing"}).`,
      updateEndpoint,
      true,
    );
  }
  let scopeWire: 1 | 2;
  if (explicitScope !== undefined) {
    scopeWire = explicitScope;
  } else {
    const normalizedScope = normalizeScope(rawResident.scope);
    if (normalizedScope === "UNKNOWN") {
      throw makeInputError(
        `Refusing to update resident ${residentId}: unknown scope.`,
        updateEndpoint,
      );
    }
    scopeWire = COSMOS_SCOPE_WIRE_BY_FILTER[normalizedScope];
  }
  if (!isRecord(rawResident.config)) {
    throw makeInvalidResponseError(
      `Cosmos resident response omitted or malformed config (${getEndpoint}).`,
      502,
      getEndpoint,
    );
  }
  const config = buildUpdatedResidentConfig(rawResident.config, params, updateEndpoint);
  const data = await transport.postJson(
    updateEndpoint,
    {
      resident_id: residentId,
      config,
      scope: scopeWire,
      expected_resource_version: expectedVersion,
    },
    { maxRetries: 0, signal: params.signal },
  );
  return parseMutationResident(data, residentId, "update-resident", updateEndpoint);
}

/** Deletes one or more deduplicated resident IDs (optional `hardDelete`); zero automatic retries. */
export async function deleteResidents(
  transport: CosmosTransport,
  params: CosmosDeleteResidentsParams,
): Promise<CosmosDeleteResidentsResult> {
  const endpoint = "/cloud-residents/residents/delete";
  if (!Array.isArray(params.residentIds) || params.residentIds.length === 0) {
    throw makeInputError(
      "Invalid residentIds: expected a non-empty array of resident IDs.",
      endpoint,
    );
  }
  const residentIds = [
    ...new Set(params.residentIds.map((id) => requireSingleLineText(id, "residentIds", endpoint))),
  ];
  const body: JsonRecord = {
    resident_ids: residentIds,
    ...(params.hardDelete === true ? { hard_delete: true } : {}),
  };
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return {
    deletedResidentIds: asStringArray(data.deleted_resident_ids),
    failedResidentIds: asStringArray(data.failed_resident_ids),
  };
}

/** Restores a deleted resident and verifies returned `resident_id`; zero automatic retries. */
export async function restoreResident(
  transport: CosmosTransport,
  residentId: string,
  signal?: AbortSignal,
): Promise<CosmosResident> {
  const endpoint = "/cloud-residents/residents/restore";
  const validatedId = requireSingleLineText(residentId, "residentId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { resident_id: validatedId },
    { maxRetries: 0, signal },
  );
  return parseMutationResident(data, validatedId, "restore-resident", endpoint);
}

/** Lists historical versions for `residentId` via `fetchResourceVersions`. */
export function listResidentVersions(
  transport: CosmosTransport,
  params: ListResidentVersionsParams,
): Promise<{ versions: CosmosResidentVersion[] }> {
  return fetchResourceVersions(transport, {
    endpoint: "/cloud-residents/residents/versions/list",
    idField: "resident_id",
    idParam: "residentId",
    id: params.residentId,
    limit: params.limit,
    signal: params.signal,
    parseVersion: parseResidentVersion,
  });
}

/** Fetches a specific `resourceVersion` for `residentId` via `fetchResourceVersion`. */
export function getResidentVersion(
  transport: CosmosTransport,
  params: GetResidentVersionParams,
): Promise<CosmosResidentVersion> {
  return fetchResourceVersion(transport, {
    endpoint: "/cloud-residents/residents/versions/get",
    kind: "resident",
    idField: "resident_id",
    idParam: "residentId",
    id: params.residentId,
    resourceVersion: params.resourceVersion,
    signal: params.signal,
    parseVersion: parseResidentVersion,
  });
}
