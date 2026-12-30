/**
 * @module cosmos/client/env
 * Transport-backed cloud environment, base image, daemon pool, operation, and tunnel operations
 * for Augment Cosmos. Depends on `../client-core.ts`, `../format.ts`, and `../types.ts`.
 * Enforces strict names-only env-var projection on reads and canonical read-modify-write for env edits.
 */

import {
  CosmosApiError,
  MAX_READ_RETRIES,
  PROTOTYPE_KEYS,
  SINGLE_LINE_DISALLOWED_RE,
  asNumber,
  asRawString,
  asString,
  asStringArray,
  extractEnvVarNames,
  isOptionalUnavailable,
  isPlainObject,
  makeConflictError,
  makeInvalidResponseError,
  makeValidationError,
  mergeCanonicalEnvVars,
  parsePostWriteResponse,
  parseProtoInt64,
  parseVersionField,
  redactCosmosSecretObject,
  requirePositiveSafeInt,
  requireResponseId,
  requireSingleLineText,
  validateDisplayName,
  validateEnvVarUpserts,
  validateIdempotencyKey,
  validateSingleLineText,
  validateTagRecord,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import { neutralizeUntrustedMarkers } from "../format.ts";
import {
  COSMOS_IMAGE_BUILD_TIMEOUT_MS,
  COSMOS_TUNNEL_STATUS_BY_CODE,
  MAX_ENVIRONMENT_BUILDS,
  MAX_ENVIRONMENT_REPOS,
  MAX_ENVIRONMENT_TAGS,
  MAX_ENVIRONMENT_VERSIONS_LIMIT,
  isRecord,
  type BaseImageMutationFields,
  type CloseTunnelParams,
  type CosmosBaseImage,
  type CosmosBaseImageBuild,
  type CosmosBaseImageConfig,
  type CosmosBaseImageRepo,
  type CosmosBaseImageVersion,
  type CosmosCloudEnvironment,
  type CosmosCloudEnvironmentKind,
  type CosmosDaemonPool,
  type CosmosEnvVarUpsert,
  type CosmosEnvironmentOperation,
  type CosmosEnvironmentOperationError,
  type CosmosEnvironmentOperationPhase,
  type CosmosEnvironmentOperationResult,
  type CosmosEnvironmentOperationState,
  type CosmosEnvironmentOperationType,
  type CosmosListCloudEnvironmentsResult,
  type CosmosPoolDaemon,
  type CosmosPoolWorkspaceIsolation,
  type CosmosSandboxProvider,
  type CosmosTunnel,
  type CosmosTunnelStatus,
  type CreateBaseImageParams,
  type CreatePoolParams,
  type DuplicateBaseImageParams,
  type GetBaseImageVersionParams,
  type ListBaseImageBuildsParams,
  type ListBaseImageVersionsParams,
  type OpenTunnelParams,
  type RebuildBaseImageParams,
  type RebuildBaseImageResult,
  type StartCreateBaseImageParams,
  type StartCreateBaseImageResult,
  type StartEnvironmentOperationResult,
  type StartRebuildBaseImageParams,
  type StartReconcileBaseImageRepositoriesParams,
  type StartRefreshBaseImageParams,
  type StartUpdateEnvironmentSnapshotParams,
  type UpdateBaseImageParams,
  type UpdateEnvironmentSnapshotParams,
  type UpdateEnvironmentSnapshotResult,
  type UpdatePoolParams,
} from "../types.ts";

const ENV_GET_ENDPOINT = "/cloud-environments/environments/get";
const DEFAULT_VERSIONS_LIMIT = 50;
const MAX_VERSION_STRING_CHARS = 128;
const TUNNEL_STATUS_NAMES: ReadonlySet<CosmosTunnelStatus> = new Set(
  Object.values(COSMOS_TUNNEL_STATUS_BY_CODE),
);

/** Mutually exclusive reference to a base image, daemon pool, or unpooled daemon VM. */
export type CosmosEnvironmentRef =
  { baseImageId: string } | { daemonPoolId: string } | { daemonVmId: string };

export interface ListCloudEnvironmentsParams {
  kinds?: number[];
  spaceId?: string;
  searchQuery?: string;
  includeDeleted?: boolean;
  ownedOnly?: boolean;
  signal?: AbortSignal;
}

export interface GetEnvironmentResult {
  summary: CosmosCloudEnvironment;
  baseImage?: CosmosBaseImage;
  pool?: CosmosDaemonPool;
  daemon?: CosmosPoolDaemon;
}

function serializeVisibility(raw: unknown, endpoint: string): 1 | 2 {
  if (raw === "tenant" || raw === 1) return 1;
  if (raw === "user" || raw === 2) return 2;
  throw makeValidationError('Invalid visibility: expected "tenant", "user", 1, or 2.', endpoint);
}

function normalizeVisibility(raw: unknown): string | undefined {
  if (raw === 1 || raw === "1") return "tenant";
  if (raw === 2 || raw === "2") return "user";
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const upper = trimmed.toUpperCase();
  if (upper === "TENANT" || upper.endsWith("_TENANT")) return "tenant";
  if (upper === "USER" || upper.endsWith("_USER")) return "user";
  return trimmed;
}

function validateResourceVersion(raw: unknown, field: string, endpoint: string): string | number {
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      throw makeValidationError(
        `Invalid ${field}: must be a non-negative safe integer or non-empty string.`,
        endpoint,
      );
    }
    return raw;
  }
  return requireSingleLineText(raw, field, endpoint);
}

function parseVersionValue(raw: unknown, endpoint: string): string | number | undefined {
  const num = parseProtoInt64(raw);
  if (num !== undefined) return num;
  const str = asString(raw);
  if (str === undefined) return undefined;
  if (
    str.length > MAX_VERSION_STRING_CHARS ||
    SINGLE_LINE_DISALLOWED_RE.test(str) ||
    neutralizeUntrustedMarkers(str) !== str
  ) {
    throw makeInvalidResponseError(
      `Cosmos response contained an invalid version value (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return str;
}

function optionalResponseSingleLine(
  raw: unknown,
  field: string,
  endpoint: string,
): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "string" || raw.trim().length === 0 || SINGLE_LINE_DISALLOWED_RE.test(raw)) {
    throw makeInvalidResponseError(
      `Cosmos response omitted valid ${field} (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return raw;
}

function redactText(raw: string): string {
  const redacted = redactCosmosSecretObject(raw);
  return typeof redacted === "string" ? redacted : raw;
}

function assertPresentRefIdsMatch(
  raw: JsonRecord,
  keys: readonly string[],
  expectedId: string,
  label: string,
  endpoint: string,
): void {
  for (const key of keys) {
    const val = raw[key];
    if (val !== undefined && val !== null && val !== expectedId) {
      throw makeInvalidResponseError(
        `Cosmos response ${label}.${key} did not match requested id (${endpoint}).`,
        502,
        endpoint,
      );
    }
  }
}

function extractVerifiedEnvironmentGet(
  data: JsonRecord,
  expectedId: string | undefined,
  endpoint: string,
): {
  rawSummary: JsonRecord | undefined;
  rawBaseImage: JsonRecord | undefined;
  rawPool: JsonRecord | undefined;
  rawDaemon: JsonRecord | undefined;
} {
  const details = isRecord(data.details) ? data.details : undefined;
  const rawSummary = isRecord(data.summary) ? data.summary : undefined;
  const rawBaseImage = isRecord(details?.base_image)
    ? details.base_image
    : isRecord(data.environment)
      ? data.environment
      : undefined;
  const rawPool = isRecord(details?.pool)
    ? details.pool
    : isRecord(details?.daemon_pool)
      ? details.daemon_pool
      : isRecord(data.pool)
        ? data.pool
        : undefined;
  const rawDaemon = isRecord(details?.unpooled_daemon)
    ? details.unpooled_daemon
    : isRecord(details?.daemon)
      ? details.daemon
      : isRecord(details?.unpooled)
        ? details.unpooled
        : isRecord(data.daemon)
          ? data.daemon
          : undefined;
  if (expectedId !== undefined) {
    if (rawSummary)
      assertPresentRefIdsMatch(rawSummary, ["id"], expectedId, "environment summary", endpoint);
    if (rawBaseImage)
      assertPresentRefIdsMatch(
        rawBaseImage,
        ["image_id", "id"],
        expectedId,
        "base image",
        endpoint,
      );
    if (rawPool)
      assertPresentRefIdsMatch(rawPool, ["id", "pool_id"], expectedId, "daemon pool", endpoint);
  }
  return { rawSummary, rawBaseImage, rawPool, rawDaemon };
}

function serializeRepos(raw: unknown, endpoint: string): JsonRecord[] {
  if (!Array.isArray(raw)) {
    throw makeValidationError("Invalid repos: expected an array.", endpoint);
  }
  if (raw.length > MAX_ENVIRONMENT_REPOS) {
    throw makeValidationError(
      `Invalid repos: exceeds maximum of ${MAX_ENVIRONMENT_REPOS} entries.`,
      endpoint,
    );
  }
  return raw.map((item, idx) => {
    if (!isPlainObject(item)) {
      throw makeValidationError(`Invalid repos[${idx}]: expected an object.`, endpoint);
    }
    const repo: JsonRecord = {
      owner: requireSingleLineText(item.owner, `repos[${idx}].owner`, endpoint),
      name: requireSingleLineText(item.name, `repos[${idx}].name`, endpoint),
    };
    if (item.branch !== undefined) {
      const branch = validateSingleLineText(item.branch, `repos[${idx}].branch`, endpoint);
      if (branch) repo.branch = branch;
    }
    if (item.host !== undefined) {
      const host = validateSingleLineText(item.host, `repos[${idx}].host`, endpoint);
      if (host) repo.host = host;
    }
    if (item.project !== undefined) {
      const project = validateSingleLineText(item.project, `repos[${idx}].project`, endpoint);
      if (project) repo.project = project;
    }
    return repo;
  });
}

function parseRepos(raw: unknown): CosmosBaseImageRepo[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: CosmosBaseImageRepo[] = [];
  for (const item of raw) {
    if (!isRecord(item)) continue;
    const owner = asString(item.owner);
    const name = asString(item.name);
    if (!owner || !name) continue;
    const branch = asString(item.branch);
    const host = asString(item.host);
    const project = asString(item.project);
    out.push({
      owner,
      name,
      ...(branch ? { branch } : {}),
      ...(host ? { host } : {}),
      ...(project ? { project } : {}),
    });
  }
  return out;
}

function validateEnvironmentTags(
  raw: unknown,
  field: string,
  endpoint: string,
): Record<string, string> {
  const tags = validateTagRecord(raw, field, endpoint);
  const entries = Object.entries(tags);
  if (entries.length > MAX_ENVIRONMENT_TAGS) {
    throw makeValidationError(
      `Invalid ${field}: exceeds maximum of ${MAX_ENVIRONMENT_TAGS} entries.`,
      endpoint,
    );
  }
  for (const [key] of entries) {
    if (PROTOTYPE_KEYS.has(key)) {
      throw makeValidationError(`Invalid ${field}: disallowed key.`, endpoint);
    }
  }
  return tags;
}

function parseTags(raw: unknown): Record<string, string> {
  if (!isRecord(raw)) return {};
  return Object.fromEntries(
    Object.entries(raw).filter(
      (entry): entry is [string, string] =>
        !PROTOTYPE_KEYS.has(entry[0]) && typeof entry[1] === "string",
    ),
  );
}

// Single shared storage accessor for both names-only projection and raw RMW so approval and edits never diverge.
function extractRawBaseImageEnvVars(raw: JsonRecord, endpoint: string): unknown {
  const config = isRecord(raw.config) ? raw.config : undefined;
  const candidates = [
    raw.environment_variables,
    raw.environmentVariables,
    config?.environment_variables,
    config?.environmentVariables,
  ].filter((value) => value !== undefined && value !== null);
  if (candidates.length > 1) {
    throw makeInvalidResponseError(
      `Conflicting environment_variables storage in base image response (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return candidates[0];
}

interface MergeBaseImageEnvVarsOptions {
  readonly imageId: string;
  readonly expectedResourceVersion?: string | number;
  readonly upserts?: readonly CosmosEnvVarUpsert[];
  readonly deletes?: readonly string[];
  readonly endpoint: string;
  readonly signal?: AbortSignal;
}

// Canonical raw RMW bound to the requested image ID and resource_version from the single authoritative read.
async function mergeBaseImageEnvVars(
  transport: CosmosTransport,
  opts: MergeBaseImageEnvVarsOptions,
): Promise<{ envVariables: JsonRecord; resourceVersion: string | number }> {
  const { imageId, expectedResourceVersion, upserts, deletes, endpoint, signal } = opts;
  // Any failure during the pre-dispatch authoritative GET, verification, or canonical merge happens strictly
  // before the mutation POST is sent; preserve notDispatched: true so callers never report ambiguous delivery.
  try {
    const data = await transport.postJson(
      ENV_GET_ENDPOINT,
      { ref: { base_image_id: imageId } },
      { maxRetries: MAX_READ_RETRIES, signal },
    );
    const { rawSummary, rawBaseImage: authoritativeBaseImage } = extractVerifiedEnvironmentGet(
      data,
      imageId,
      endpoint,
    );
    if (!authoritativeBaseImage) {
      throw makeInvalidResponseError(
        `Cosmos environment get response omitted base image details (${endpoint}).`,
        502,
        endpoint,
      );
    }
    requireResponseId(
      authoritativeBaseImage.image_id ?? authoritativeBaseImage.id ?? rawSummary?.id,
      imageId,
      "base image",
      endpoint,
    );

    const readResourceVersion = parseVersionValue(
      authoritativeBaseImage.resource_version,
      endpoint,
    );
    if (
      expectedResourceVersion !== undefined &&
      readResourceVersion !== undefined &&
      String(expectedResourceVersion) !== String(readResourceVersion)
    ) {
      throw makeConflictError(
        "Base image resource version changed since last read; refresh and retry.",
        endpoint,
      );
    }
    const resolvedResourceVersion = expectedResourceVersion ?? readResourceVersion;
    if (resolvedResourceVersion === undefined) {
      throw makeInvalidResponseError(
        `Cosmos base image response omitted resource_version required to lock env-var update (${endpoint}).`,
        502,
        endpoint,
      );
    }

    const rawEnv = extractRawBaseImageEnvVars(authoritativeBaseImage, endpoint);
    const envVariables = mergeCanonicalEnvVars(rawEnv, upserts, deletes, endpoint);
    return { envVariables, resourceVersion: resolvedResourceVersion };
  } catch (err) {
    if (err instanceof CosmosApiError) {
      throw new CosmosApiError({
        message: err.message,
        status: err.status,
        code: err.code,
        retryable: err.retryable,
        endpoint: err.endpoint,
        notDispatched: true,
      });
    }
    throw err;
  }
}

function parseSandboxProvider(raw: unknown, endpoint: string): CosmosSandboxProvider | undefined {
  if (!isRecord(raw)) return undefined;
  const id = asString(raw.id);
  const slug = asString(raw.slug);
  if (!id && !slug) return undefined;
  const providerType = raw.provider_type;
  const isSystem =
    providerType === 1 || providerType === "CLOUD_SANDBOX_PROVIDER_TYPE_SYSTEM_MANAGED";
  const rv = parseVersionValue(raw.resource_version, endpoint);
  return {
    id: id ?? "",
    slug: slug ?? "",
    displayName: asString(raw.display_name) ?? slug ?? id ?? "",
    description: asRawString(raw.description),
    type: isSystem ? "system-managed" : "user-managed",
    enabled: raw.enabled === true,
    createdByUserId: asString(raw.created_by_user_id),
    createdAt: asString(raw.created_at),
    updatedAt: asString(raw.updated_at),
    resourceVersion: rv === undefined ? "" : String(rv),
    deletedAt: asString(raw.deleted_at),
    spaceIds: asStringArray(raw.space_ids),
    allSpaces: typeof raw.all_spaces === "boolean" ? raw.all_spaces : raw.space_ids === undefined,
  };
}

// Strict names-only projection: extracts envVarNames only and never retains raw wire objects or values.
function parseBaseImage(raw: JsonRecord, endpoint: string): CosmosBaseImage {
  const config = isRecord(raw.config) ? raw.config : undefined;
  const imageId = requireResponseId(raw.image_id ?? raw.id, undefined, "base image", endpoint);
  const refreshEnabled =
    typeof raw.refresh_enabled === "boolean"
      ? raw.refresh_enabled
      : typeof config?.refresh_enabled === "boolean"
        ? config.refresh_enabled
        : undefined;
  return {
    imageId,
    displayName:
      asString(raw.display_name) ?? asString(config?.display_name) ?? asString(raw.name) ?? imageId,
    description: asRawString(raw.description) ?? asRawString(config?.description),
    visibility: normalizeVisibility(raw.visibility ?? config?.visibility),
    sandboxProviderId: asString(raw.sandbox_provider_id) ?? asString(config?.sandbox_provider_id),
    sandboxProvider: parseSandboxProvider(raw.sandbox_provider, endpoint),
    currentVersion: parseVersionValue(raw.current_version, endpoint),
    status: asString(raw.lifecycle_status) ?? asString(raw.status),
    modalImageId: asString(raw.modal_image_id),
    resourceVersion: parseVersionValue(raw.resource_version, endpoint),
    baseImage: asString(raw.base_image) ?? asString(config?.base_image),
    refreshEnabled,
    repos: parseRepos(raw.repos ?? config?.repos),
    envVarNames: extractEnvVarNames(extractRawBaseImageEnvVars(raw, endpoint)),
    createdAt: asString(raw.created_at),
    updatedAt: asString(raw.updated_at),
    createdByUserName: asString(raw.created_by_user_name),
    spaceId: asString(raw.space_id) ?? asString(config?.space_id),
    tags: parseTags(raw.tags ?? config?.tags),
  };
}

function parseBaseImageConfig(raw: JsonRecord): CosmosBaseImageConfig {
  return {
    sandboxProviderId: asString(raw.sandbox_provider_id),
    displayName: asString(raw.display_name) ?? "",
    description: asRawString(raw.description),
    visibility: normalizeVisibility(raw.visibility),
    baseImage: asString(raw.base_image),
    refreshEnabled: typeof raw.refresh_enabled === "boolean" ? raw.refresh_enabled : undefined,
    repos: parseRepos(raw.repos) ?? [],
    envVarNames: extractEnvVarNames(raw.environment_variables),
    spaceId: asString(raw.space_id),
    tags: parseTags(raw.tags),
  };
}

function parseBaseImageVersion(raw: JsonRecord, endpoint: string): CosmosBaseImageVersion {
  const rv =
    parseVersionValue(raw.resource_version, endpoint) ??
    parseVersionField(raw.resource_version, endpoint);
  return {
    resourceVersion: rv,
    config: isRecord(raw.config) ? parseBaseImageConfig(raw.config) : undefined,
    modifiedBy: asString(raw.modified_by) ?? "",
    modifiedAt: asString(raw.modified_at),
    changeType: asString(raw.change_type) ?? "",
  };
}

function serializeCreateBaseImage(params: CreateBaseImageParams, endpoint: string): JsonRecord {
  const displayName = validateDisplayName(params.displayName, "displayName", endpoint);
  const sandboxProviderId =
    params.sandboxProviderId !== undefined
      ? requireSingleLineText(params.sandboxProviderId, "sandboxProviderId", endpoint)
      : undefined;
  const visibility =
    params.visibility !== undefined ? serializeVisibility(params.visibility, endpoint) : undefined;
  const repos = params.repos !== undefined ? serializeRepos(params.repos, endpoint) : undefined;
  const envUpserts =
    params.envVarUpserts !== undefined
      ? validateEnvVarUpserts(params.envVarUpserts, endpoint)
      : undefined;
  const tags =
    params.tags !== undefined ? validateEnvironmentTags(params.tags, "tags", endpoint) : {};
  const spaceId =
    params.spaceId !== undefined
      ? validateSingleLineText(params.spaceId, "spaceId", endpoint)
      : undefined;
  const baseImage =
    params.baseImage !== undefined
      ? validateSingleLineText(params.baseImage, "baseImage", endpoint)
      : undefined;
  const config: JsonRecord = {
    ...(sandboxProviderId ? { sandbox_provider_id: sandboxProviderId } : {}),
    display_name: displayName,
    ...(params.description !== undefined ? { description: params.description } : {}),
    ...(visibility !== undefined ? { visibility } : {}),
    ...(repos !== undefined ? { repos } : {}),
    ...(envUpserts && envUpserts.length > 0
      ? { environment_variables: { variables: envUpserts } }
      : {}),
    ...(params.refreshEnabled !== undefined ? { refresh_enabled: params.refreshEnabled } : {}),
    tags,
    ...(spaceId ? { space_id: spaceId } : {}),
  };
  return {
    config,
    ...(baseImage ? { base_image: baseImage } : {}),
  };
}

interface SerializeUpdateBaseImageOptions {
  readonly imageId: string;
  readonly expectedResourceVersion?: string | number;
  readonly fields: BaseImageMutationFields;
  readonly endpoint: string;
  readonly signal?: AbortSignal;
}

async function serializeUpdateBaseImage(
  transport: CosmosTransport,
  opts: SerializeUpdateBaseImageOptions,
): Promise<JsonRecord> {
  const { imageId, expectedResourceVersion, fields, endpoint, signal } = opts;
  const sandboxProviderId =
    fields.sandboxProviderId !== undefined
      ? requireSingleLineText(fields.sandboxProviderId, "sandboxProviderId", endpoint)
      : undefined;
  const displayName =
    fields.displayName !== undefined
      ? validateDisplayName(fields.displayName, "displayName", endpoint)
      : undefined;
  const visibility =
    fields.visibility !== undefined ? serializeVisibility(fields.visibility, endpoint) : undefined;
  const baseImage =
    fields.baseImage !== undefined
      ? validateSingleLineText(fields.baseImage, "baseImage", endpoint)
      : undefined;
  const repos = fields.repos !== undefined ? serializeRepos(fields.repos, endpoint) : undefined;
  const tags =
    fields.tags !== undefined ? validateEnvironmentTags(fields.tags, "tags", endpoint) : undefined;
  const spaceId =
    fields.spaceId !== undefined
      ? validateSingleLineText(fields.spaceId, "spaceId", endpoint)
      : undefined;
  if (fields.envVarUpserts !== undefined && !Array.isArray(fields.envVarUpserts)) {
    throw makeValidationError("Invalid envVarUpserts: expected an array.", endpoint);
  }
  if (fields.envVarDeletes !== undefined && !Array.isArray(fields.envVarDeletes)) {
    throw makeValidationError("Invalid envVarDeletes: expected an array.", endpoint);
  }
  const hasEnvEdits =
    (fields.envVarUpserts !== undefined && fields.envVarUpserts.length > 0) ||
    (fields.envVarDeletes !== undefined && fields.envVarDeletes.length > 0);
  const rmw = hasEnvEdits
    ? await mergeBaseImageEnvVars(transport, {
        imageId,
        expectedResourceVersion,
        upserts: fields.envVarUpserts,
        deletes: fields.envVarDeletes,
        endpoint,
        signal,
      })
    : undefined;
  const resolvedExpectedVersion = rmw ? rmw.resourceVersion : expectedResourceVersion;
  return {
    image_id: imageId,
    ...(sandboxProviderId ? { sandbox_provider_id: sandboxProviderId } : {}),
    ...(displayName !== undefined ? { display_name: displayName } : {}),
    ...(fields.description !== undefined ? { description: fields.description } : {}),
    ...(visibility !== undefined ? { visibility } : {}),
    ...(baseImage !== undefined ? { base_image: baseImage } : {}),
    ...(fields.refreshEnabled !== undefined ? { refresh_enabled: fields.refreshEnabled } : {}),
    ...(repos !== undefined ? { repos, has_repos: true } : {}),
    ...(rmw !== undefined ? { environment_variables: rmw.envVariables } : {}),
    ...(resolvedExpectedVersion !== undefined
      ? { expected_resource_version: resolvedExpectedVersion }
      : {}),
    ...(tags !== undefined ? { tags, has_tags: true } : {}),
    ...(spaceId !== undefined ? { space_id: spaceId } : {}),
  };
}

function normalizeEnvironmentKind(raw: unknown): CosmosCloudEnvironmentKind {
  if (raw === 1 || raw === "base_image" || raw === "BASE_IMAGE") return "base_image";
  if (raw === 2 || raw === "daemon_pool" || raw === "DAEMON_POOL") return "daemon_pool";
  if (raw === 3 || raw === "daemon" || raw === "unpooled_daemon" || raw === "DAEMON")
    return "daemon";
  return "unknown";
}

function parseCloudEnvironment(
  raw: JsonRecord,
  endpoint: string,
  opts?: { readonly format?: "summary" | "legacy" },
): CosmosCloudEnvironment {
  const isLegacy = opts?.format === "legacy";
  const id = isLegacy
    ? (asString(raw.image_id) ?? asString(raw.id) ?? "")
    : (asString(raw.id) ?? "");
  const status = isLegacy
    ? (asString(raw.lifecycle_status) ?? asString(raw.status))
    : (asString(raw.status) ?? asString(raw.lifecycle_status));
  const extras = isRecord(raw.extras) ? raw.extras : undefined;
  const rawPoolStatus = isRecord(extras?.pool_status)
    ? extras.pool_status
    : isRecord(raw.pool_status)
      ? raw.pool_status
      : undefined;
  const rawUnpooled = isRecord(extras?.unpooled)
    ? extras.unpooled
    : isRecord(raw.unpooled)
      ? raw.unpooled
      : isRecord(raw.daemon)
        ? raw.daemon
        : undefined;
  return {
    id,
    kind: isLegacy ? "base_image" : normalizeEnvironmentKind(raw.kind),
    displayName: asString(raw.display_name) ?? asString(raw.name) ?? id,
    description: asRawString(raw.description),
    visibility: normalizeVisibility(raw.visibility),
    sandboxProviderId: asString(raw.sandbox_provider_id),
    currentVersion: parseVersionValue(raw.current_version, endpoint),
    status,
    ...(rawPoolStatus
      ? {
          poolStatus: {
            daemonsOnline: asNumber(rawPoolStatus.daemons_online),
            slotsTotal: asNumber(rawPoolStatus.slots_total),
            slotsInUse: asNumber(rawPoolStatus.slots_in_use),
          },
        }
      : {}),
    ...(rawUnpooled
      ? {
          unpooled: {
            vmId: asString(rawUnpooled.vm_id),
            workspacePath: asString(rawUnpooled.workspace_path),
            maxAgents: asNumber(rawUnpooled.max_agents),
            currentAgentCount: asNumber(rawUnpooled.current_agent_count),
          },
        }
      : {}),
  };
}

function serializeEnvironmentRef(ref: CosmosEnvironmentRef): JsonRecord {
  if ("baseImageId" in ref) return { base_image_id: ref.baseImageId };
  if ("daemonPoolId" in ref) return { daemon_pool_id: ref.daemonPoolId };
  return { daemon_vm_id: ref.daemonVmId };
}

function parsePoolDaemon(raw: unknown): CosmosPoolDaemon | undefined {
  if (!isRecord(raw)) return undefined;
  const vmId = asString(raw.vm_id);
  if (!vmId) return undefined;
  return {
    vmId,
    name: asString(raw.name),
    slotsTotal: asNumber(raw.slots_total),
    slotsInUse: asNumber(raw.slots_in_use),
    workspacePath: asString(raw.workspace_path),
    connectedAt: asString(raw.connected_at),
    lastHeartbeat: asString(raw.last_heartbeat),
    poolId: asString(raw.pool_id),
    cliVersion: asString(raw.cli_version),
  };
}

function serializePoolConnector(
  connector: { connectorUserId?: string; connectorServiceAccount?: string },
  endpoint: string,
): JsonRecord | undefined {
  const userId =
    connector.connectorUserId !== undefined
      ? requireSingleLineText(connector.connectorUserId, "connectorUserId", endpoint)
      : undefined;
  const svcAccount =
    connector.connectorServiceAccount !== undefined
      ? requireSingleLineText(
          connector.connectorServiceAccount,
          "connectorServiceAccount",
          endpoint,
        )
      : undefined;
  if (userId !== undefined && svcAccount !== undefined) {
    throw makeValidationError(
      "Use only one of connectorUserId or connectorServiceAccount.",
      endpoint,
    );
  }
  if (userId !== undefined) return { user_id: userId };
  if (svcAccount !== undefined) return { service_account_name: svcAccount };
  return undefined;
}

function serializeWorkspaceIsolationPolicy(raw: unknown, endpoint: string): 0 | 1 | 2 {
  if (raw === "unspecified") return 0;
  if (raw === "isolated") return 1;
  if (raw === "shared") return 2;
  throw makeValidationError(
    'Invalid workspaceIsolationPolicy: expected "unspecified", "isolated", or "shared".',
    endpoint,
  );
}

function parseWorkspaceIsolation(raw: unknown): CosmosPoolWorkspaceIsolation {
  if (raw === 1 || raw === "1") return "isolated";
  if (raw === 2 || raw === "2") return "shared";
  if (typeof raw === "string") {
    const upper = raw.trim().toUpperCase();
    if (upper === "ISOLATED" || upper.endsWith("_ISOLATED")) return "isolated";
    if (upper === "SHARED" || upper.endsWith("_SHARED")) return "shared";
  }
  return "unspecified";
}

function parseDaemonPool(raw: JsonRecord, endpoint: string): CosmosDaemonPool {
  const id = requireResponseId(raw.id ?? raw.pool_id, undefined, "daemon pool", endpoint);
  const connector = isRecord(raw.connector) ? raw.connector : undefined;
  return {
    id,
    displayName: asString(raw.display_name) ?? asString(raw.name) ?? id,
    description: asRawString(raw.description),
    visibility: normalizeVisibility(raw.visibility),
    daemonConnectorUserId: asString(raw.daemon_connector_user_id) ?? asString(connector?.user_id),
    daemonConnectorServiceAccountName:
      asString(raw.daemon_connector_service_account_name) ??
      asString(connector?.service_account_name),
    spaceId: asString(raw.space_id),
    workspaceIsolation: parseWorkspaceIsolation(
      raw.workspace_isolation_policy ?? raw.workspace_isolation,
    ),
    createdByUserId: asString(raw.created_by_user_id),
    createdByUserName: asString(raw.created_by_user_name),
    createdAt: asString(raw.created_at),
    updatedAt: asString(raw.updated_at),
    resourceVersion: parseVersionValue(raw.resource_version, endpoint),
  };
}

function parseOperationType(raw: unknown): CosmosEnvironmentOperationType {
  if (raw === undefined) return "build";
  if (raw === 1 || raw === 2 || raw === "1" || raw === "2") return "build";
  if (raw === 3 || raw === "3") return "refresh";
  if (raw === 4 || raw === "4") return "reconcile";
  if (raw === 5 || raw === "5") return "update";
  if (typeof raw === "string") {
    const upper = raw
      .trim()
      .toUpperCase()
      .replace(/^(?:CLOUD_)?ENVIRONMENT_OPERATION_TYPE_/, "");
    if (upper === "BASE_IMAGE_REBUILD" || upper === "BASE_IMAGE_BUILD" || upper === "BUILD")
      return "build";
    if (upper === "REFRESH") return "refresh";
    if (upper === "REPOSITORY_RECONCILE" || upper === "RECONCILE") return "reconcile";
    if (upper === "UPDATE") return "update";
  }
  return "unknown";
}

function parseOperationState(raw: unknown): CosmosEnvironmentOperationState {
  if (raw === 1 || raw === "1") return "pending";
  if (raw === 2 || raw === "2") return "running";
  if (raw === 3 || raw === "3") return "cancel_requested";
  if (raw === 4 || raw === "4") return "succeeded";
  if (raw === 5 || raw === "5") return "failed";
  if (raw === 6 || raw === "6") return "canceled";
  if (typeof raw === "string") {
    const upper = raw
      .trim()
      .toUpperCase()
      .replace(/^(?:CLOUD_)?ENVIRONMENT_OPERATION_STATE_/, "");
    if (upper === "PENDING") return "pending";
    if (upper === "RUNNING") return "running";
    if (upper === "CANCEL_REQUESTED") return "cancel_requested";
    if (upper === "SUCCEEDED") return "succeeded";
    if (upper === "FAILED") return "failed";
    if (upper === "CANCELED" || upper === "CANCELLED") return "canceled";
  }
  return "unknown";
}

function parseOperationPhase(raw: unknown): CosmosEnvironmentOperationPhase {
  if (raw === 1 || raw === "1") return "queued";
  if (raw === 2 || raw === "2") return "preparing";
  if (raw === 3 || raw === "3" || raw === 6 || raw === "6") return "building";
  if (raw === 4 || raw === "4") return "promoting";
  if (typeof raw === "string") {
    const upper = raw
      .trim()
      .toUpperCase()
      .replace(/^(?:CLOUD_)?ENVIRONMENT_OPERATION_PHASE_/, "");
    if (upper === "QUEUED") return "queued";
    if (upper === "PREPARING") return "preparing";
    if (upper === "BUILDING") return "building";
    if (upper === "PROMOTING") return "promoting";
  }
  return "unknown";
}

function parseOperationResult(
  raw: unknown,
  opts: { readonly requirement: "required" | "optional"; readonly endpoint: string },
): CosmosEnvironmentOperationResult | undefined {
  const isRequired = opts.requirement === "required";
  if (!isRecord(raw)) {
    if (isRequired) {
      throw makeInvalidResponseError(
        `Cosmos succeeded operation response omitted result (${opts.endpoint}).`,
        502,
        opts.endpoint,
      );
    }
    return undefined;
  }
  const modalImageId = asString(raw.modal_image_id);
  const version = asString(raw.version);
  const resourceVersion = parseProtoInt64(raw.resource_version);
  if (
    !modalImageId ||
    SINGLE_LINE_DISALLOWED_RE.test(modalImageId) ||
    !version ||
    SINGLE_LINE_DISALLOWED_RE.test(version) ||
    resourceVersion === undefined
  ) {
    if (isRequired) {
      throw makeInvalidResponseError(
        `Cosmos succeeded operation response contained invalid result fields (${opts.endpoint}).`,
        502,
        opts.endpoint,
      );
    }
    return undefined;
  }
  return { modalImageId, version, resourceVersion };
}

function parseOperationError(raw: unknown): CosmosEnvironmentOperationError | undefined {
  if (!isRecord(raw)) return undefined;
  const rawMessage = asRawString(raw.message) ?? "";
  return {
    code: asNumber(raw.code) ?? 0,
    message: rawMessage.length > 0 ? redactText(rawMessage) : "",
    retryable: raw.retryable === true,
  };
}

function parseEnvironmentOperation(raw: JsonRecord, endpoint: string): CosmosEnvironmentOperation {
  const operationId = requireResponseId(
    raw.operation_id,
    undefined,
    "environment operation",
    endpoint,
  );
  const environmentId = requireResponseId(
    raw.environment_id,
    undefined,
    "environment operation target",
    endpoint,
  );
  const state = parseOperationState(raw.state);
  const result = parseOperationResult(raw.result, {
    requirement: state === "succeeded" ? "required" : "optional",
    endpoint,
  });
  return {
    operationId,
    environmentId,
    operationType: parseOperationType(raw.operation_type),
    state,
    phase: parseOperationPhase(raw.phase),
    ...(result ? { result } : {}),
    ...(isRecord(raw.error) ? { error: parseOperationError(raw.error) } : {}),
    createdAt: asString(raw.created_at),
    updatedAt: asString(raw.updated_at),
  };
}

/** Accepts only `localhost`, `::1`/`[::1]`, or canonical decimal IPv4 within `127.0.0.0/8`. */
export function validateLoopbackTunnelHost(host: string, endpoint: string): string {
  if (
    typeof host !== "string" ||
    host.length === 0 ||
    SINGLE_LINE_DISALLOWED_RE.test(host) ||
    /\s/.test(host)
  ) {
    throw makeValidationError(
      "Invalid localHost: must be localhost, ::1, [::1], or a canonical IPv4 address in 127.0.0.0/8.",
      endpoint,
    );
  }
  if (host.toLowerCase() === "localhost") return "localhost";
  if (host === "::1" || host === "[::1]") return "::1";
  const parts = host.split(".");
  if (parts.length === 4) {
    let valid = true;
    let first = -1;
    for (let i = 0; i < 4; i++) {
      const part = parts[i];
      if (part === undefined || !/^(?:0|[1-9][0-9]{0,2})$/.test(part)) {
        valid = false;
        break;
      }
      const octet = Number(part);
      if (octet < 0 || octet > 255) {
        valid = false;
        break;
      }
      if (i === 0) first = octet;
    }
    if (valid && first === 127) return host;
  }
  throw makeValidationError(
    "Invalid localHost: must be localhost, ::1, [::1], or a canonical IPv4 address in 127.0.0.0/8.",
    endpoint,
  );
}

function parseTunnelStatus(raw: unknown): CosmosTunnelStatus {
  if (typeof raw === "number") return COSMOS_TUNNEL_STATUS_BY_CODE[raw] ?? "unspecified";
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (/^[0-9]+$/.test(trimmed))
      return COSMOS_TUNNEL_STATUS_BY_CODE[Number(trimmed)] ?? "unspecified";
    const normalized = trimmed
      .toLowerCase()
      .replace(/^(?:cloud_)?tunnel_status_/, "") as CosmosTunnelStatus;
    if (TUNNEL_STATUS_NAMES.has(normalized)) return normalized;
  }
  return "unspecified";
}

function parseTunnel(raw: JsonRecord, endpoint: string): CosmosTunnel {
  const tunnelId = requireResponseId(raw.tunnel_id ?? raw.id, undefined, "tunnel", endpoint);
  return {
    tunnelId,
    agentId: asRawString(raw.agent_id) ?? "",
    vmId: asRawString(raw.vm_id) ?? "",
    localHost: asRawString(raw.local_host) ?? "",
    localPort: asNumber(raw.local_port) ?? 0,
    label: asRawString(raw.label) ?? "",
    mode: asNumber(raw.mode) ?? 0,
    status: parseTunnelStatus(raw.status),
    host: asRawString(raw.host) ?? "",
    createdAt: asRawString(raw.created_at) ?? "",
    expiresAt: asRawString(raw.expires_at) ?? "",
  };
}

function requireOperationRecord(data: JsonRecord, endpoint: string): CosmosEnvironmentOperation {
  if (!isRecord(data.operation)) {
    throw makeInvalidResponseError(
      `Cosmos response omitted operation (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return parseEnvironmentOperation(data.operation, endpoint);
}

/** Lists cloud environments (default kinds `[1, 2, 3]`, falling back to legacy `data.environments`); returns `unavailable: true` when unsupported. */
export async function listCloudEnvironments(
  transport: CosmosTransport,
  params?: ListCloudEnvironmentsParams,
): Promise<CosmosListCloudEnvironmentsResult> {
  const body: JsonRecord = {
    kinds: params?.kinds ?? [1, 2, 3],
  };
  if (params?.spaceId) body.space_id = params.spaceId;
  if (params?.searchQuery) body.search_query = params.searchQuery;
  if (params?.includeDeleted !== undefined) body.include_deleted = params.includeDeleted;
  if (params?.ownedOnly !== undefined) body.owned_only = params.ownedOnly;
  try {
    const data = await transport.postJson("/cloud-environments/environments/list", body, {
      maxRetries: MAX_READ_RETRIES,
      signal: params?.signal,
    });
    const environments: CosmosCloudEnvironment[] = [];
    if (Array.isArray(data.environment_summaries)) {
      for (const item of data.environment_summaries) {
        if (!isRecord(item)) continue;
        const parsed = parseCloudEnvironment(item, "/cloud-environments/environments/list");
        if (parsed.id.length > 0) environments.push(parsed);
      }
    }
    if (environments.length === 0 && Array.isArray(data.environments)) {
      for (const item of data.environments) {
        if (!isRecord(item)) continue;
        const parsed = parseCloudEnvironment(item, "/cloud-environments/environments/list", {
          format: "legacy",
        });
        if (parsed.id.length > 0) environments.push(parsed);
      }
    }
    return { environments };
  } catch (err) {
    if (isOptionalUnavailable(err)) return { environments: [], unavailable: true };
    throw err;
  }
}

function validateEnvironmentRef(
  ref: CosmosEnvironmentRef,
  endpoint: string,
): { readonly ref: CosmosEnvironmentRef; readonly expectedSummaryId?: string } {
  if ("baseImageId" in ref) {
    const baseImageId = requireSingleLineText(ref.baseImageId, "baseImageId", endpoint);
    return { ref: { baseImageId }, expectedSummaryId: baseImageId };
  }
  if ("daemonPoolId" in ref) {
    const daemonPoolId = requireSingleLineText(ref.daemonPoolId, "daemonPoolId", endpoint);
    return { ref: { daemonPoolId }, expectedSummaryId: daemonPoolId };
  }
  return { ref: { daemonVmId: requireSingleLineText(ref.daemonVmId, "daemonVmId", endpoint) } };
}

function buildFallbackSummary(
  baseImage: CosmosBaseImage | undefined,
  pool: CosmosDaemonPool | undefined,
): CosmosCloudEnvironment | undefined {
  if (baseImage) {
    return {
      id: baseImage.imageId,
      kind: "base_image",
      displayName: baseImage.displayName,
      description: baseImage.description,
      visibility: baseImage.visibility,
      sandboxProviderId: baseImage.sandboxProviderId,
      currentVersion: baseImage.currentVersion,
      status: baseImage.status,
    };
  }
  if (pool) {
    return {
      id: pool.id,
      kind: "daemon_pool",
      displayName: pool.displayName,
      description: pool.description,
      visibility: pool.visibility,
    };
  }
  return undefined;
}

function verifyEnvironmentGetEntities(
  ref: CosmosEnvironmentRef,
  baseImage: CosmosBaseImage | undefined,
  pool: CosmosDaemonPool | undefined,
  daemon: CosmosPoolDaemon | undefined,
): void {
  if ("baseImageId" in ref && baseImage) {
    requireResponseId(baseImage.imageId, ref.baseImageId, "base image", ENV_GET_ENDPOINT);
  }
  if ("daemonPoolId" in ref && pool) {
    requireResponseId(pool.id, ref.daemonPoolId, "daemon pool", ENV_GET_ENDPOINT);
  }
  if ("daemonVmId" in ref) {
    if (!daemon) {
      throw makeInvalidResponseError(
        `Cosmos environment get response omitted daemon details for ${ref.daemonVmId} (${ENV_GET_ENDPOINT}).`,
        502,
        ENV_GET_ENDPOINT,
      );
    }
    requireResponseId(daemon.vmId, ref.daemonVmId, "daemon", ENV_GET_ENDPOINT);
  }
}

/** Fetches a base image, daemon pool, or unpooled daemon by ref, verifying returned entity IDs match the request. */
export async function getEnvironment(
  transport: CosmosTransport,
  ref: CosmosEnvironmentRef,
  signal?: AbortSignal,
): Promise<GetEnvironmentResult> {
  const { ref: validatedRef, expectedSummaryId } = validateEnvironmentRef(ref, ENV_GET_ENDPOINT);
  const data = await transport.postJson(
    ENV_GET_ENDPOINT,
    { ref: serializeEnvironmentRef(validatedRef) },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  const { rawSummary, rawBaseImage, rawPool, rawDaemon } = extractVerifiedEnvironmentGet(
    data,
    expectedSummaryId,
    ENV_GET_ENDPOINT,
  );
  const parsedSummary = rawSummary
    ? parseCloudEnvironment(rawSummary, ENV_GET_ENDPOINT)
    : undefined;
  if (parsedSummary && parsedSummary.id.length === 0) {
    throw makeInvalidResponseError(
      `Cosmos environment get response omitted summary.id (${ENV_GET_ENDPOINT}).`,
      502,
      ENV_GET_ENDPOINT,
    );
  }
  const baseImage = rawBaseImage
    ? parseBaseImage(
        parsedSummary &&
          (rawBaseImage.image_id === undefined || rawBaseImage.image_id === null) &&
          (rawBaseImage.id === undefined || rawBaseImage.id === null)
          ? { ...rawBaseImage, image_id: parsedSummary.id }
          : rawBaseImage,
        ENV_GET_ENDPOINT,
      )
    : undefined;
  const pool = rawPool
    ? parseDaemonPool(
        rawSummary
          ? { ...rawSummary, ...rawPool, id: rawPool.id ?? rawPool.pool_id ?? parsedSummary?.id }
          : rawPool,
        ENV_GET_ENDPOINT,
      )
    : undefined;
  const daemon = parsePoolDaemon(rawDaemon);
  const summary = parsedSummary ?? buildFallbackSummary(baseImage, pool);
  if (!summary) {
    throw makeInvalidResponseError(
      `Cosmos environment get response omitted summary (${ENV_GET_ENDPOINT}).`,
      502,
      ENV_GET_ENDPOINT,
    );
  }
  verifyEnvironmentGetEntities(validatedRef, baseImage, pool, daemon);
  return {
    summary,
    ...(baseImage ? { baseImage } : {}),
    ...(pool ? { pool } : {}),
    ...(daemon ? { daemon } : {}),
  };
}

/** Synchronously creates a base image (default 10 min timeout, zero retries) and returns names-only env-var projection. */
export async function createBaseImage(
  transport: CosmosTransport,
  params: CreateBaseImageParams,
): Promise<CosmosBaseImage> {
  const endpoint = "/cloud-environments/base-images/create";
  const body = serializeCreateBaseImage(params, endpoint);
  const data = await transport.postJson(endpoint, body, {
    maxRetries: 0,
    timeoutMs: params.timeoutMs ?? COSMOS_IMAGE_BUILD_TIMEOUT_MS,
    signal: params.signal,
  });
  return parsePostWriteResponse(() => {
    if (!isRecord(data.environment)) {
      throw makeInvalidResponseError(
        `Cosmos response omitted environment (${endpoint}).`,
        502,
        endpoint,
      );
    }
    return parseBaseImage(data.environment, endpoint);
  });
}

/** Starts an async base-image creation operation with `idempotencyKey`; zero automatic retries. */
export async function startCreateBaseImage(
  transport: CosmosTransport,
  params: StartCreateBaseImageParams,
): Promise<StartCreateBaseImageResult> {
  const endpoint = "/cloud-environments/base-images/create/start";
  const idempotencyKey = validateIdempotencyKey(params.idempotencyKey, endpoint);
  const registryCredentialName =
    params.registryCredentialName !== undefined
      ? validateSingleLineText(params.registryCredentialName, "registryCredentialName", endpoint)
      : undefined;
  const body: JsonRecord = {
    ...serializeCreateBaseImage(params, endpoint),
    idempotency_key: idempotencyKey,
    ...(registryCredentialName ? { registry_credential_name: registryCredentialName } : {}),
  };
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return parsePostWriteResponse(() => {
    if (!isRecord(data.environment)) {
      throw makeInvalidResponseError(
        `Cosmos response omitted environment (${endpoint}).`,
        502,
        endpoint,
      );
    }
    return {
      environment: parseBaseImage(data.environment, endpoint),
      operation: requireOperationRecord(data, endpoint),
      idempotencyKey,
    };
  });
}

/** Updates a base image with `expectedResourceVersion` optimistic lock and canonical RMW for env-var edits; zero retries on write. */
export async function updateBaseImage(
  transport: CosmosTransport,
  params: UpdateBaseImageParams,
): Promise<CosmosBaseImage> {
  const endpoint = "/cloud-environments/base-images/update";
  const imageId = requireSingleLineText(params.imageId, "imageId", endpoint);
  const expectedResourceVersion = validateResourceVersion(
    params.expectedResourceVersion,
    "expectedResourceVersion",
    endpoint,
  );
  const body = await serializeUpdateBaseImage(transport, {
    imageId,
    expectedResourceVersion,
    fields: params,
    endpoint,
    signal: params.signal,
  });
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return parsePostWriteResponse(() => {
    const rawEnv = isRecord(data.environment) ? data.environment : data;
    const parsed = parseBaseImage(rawEnv, endpoint);
    requireResponseId(parsed.imageId, imageId, "base image", endpoint);
    return parsed;
  });
}

/** Deletes a base image; zero automatic retries. */
export async function deleteBaseImage(
  transport: CosmosTransport,
  imageId: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/cloud-environments/base-images/delete";
  const id = requireSingleLineText(imageId, "imageId", endpoint);
  await transport.postJson(
    endpoint,
    { image_id: id },
    { maxRetries: 0, allowEmptyBody: true, signal },
  );
}

/** Duplicates a base image under `newDisplayName`; zero automatic retries. */
export async function duplicateBaseImage(
  transport: CosmosTransport,
  params: DuplicateBaseImageParams,
): Promise<CosmosBaseImage> {
  const endpoint = "/cloud-environments/base-images/duplicate";
  const sourceImageId = requireSingleLineText(params.sourceImageId, "sourceImageId", endpoint);
  const newDisplayName = validateDisplayName(params.newDisplayName, "newDisplayName", endpoint);
  const visibility =
    params.visibility !== undefined ? serializeVisibility(params.visibility, endpoint) : undefined;
  const data = await transport.postJson(
    endpoint,
    {
      source_image_id: sourceImageId,
      new_display_name: newDisplayName,
      ...(visibility !== undefined ? { visibility } : {}),
    },
    { maxRetries: 0, signal: params.signal },
  );
  return parsePostWriteResponse(() => {
    const rawEnv = isRecord(data.environment)
      ? data.environment
      : isRecord(data.image)
        ? data.image
        : undefined;
    if (!rawEnv) {
      throw makeInvalidResponseError(
        `Cosmos response omitted environment (${endpoint}).`,
        502,
        endpoint,
      );
    }
    return parseBaseImage(rawEnv, endpoint);
  });
}

/** Restores a deleted base image and verifies returned `imageId`; zero automatic retries. */
export async function restoreBaseImage(
  transport: CosmosTransport,
  imageId: string,
  signal?: AbortSignal,
): Promise<CosmosBaseImage> {
  const endpoint = "/cloud-environments/base-images/restore";
  const id = requireSingleLineText(imageId, "imageId", endpoint);
  const data = await transport.postJson(endpoint, { image_id: id }, { maxRetries: 0, signal });
  return parsePostWriteResponse(() => {
    if (!isRecord(data.environment)) {
      throw makeInvalidResponseError(
        `Cosmos response omitted environment (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const parsed = parseBaseImage(data.environment, endpoint);
    requireResponseId(parsed.imageId, id, "base image", endpoint);
    return parsed;
  });
}

/** Synchronously rebuilds a base image (default 10 min timeout); zero automatic retries. */
export async function rebuildBaseImage(
  transport: CosmosTransport,
  params: RebuildBaseImageParams,
): Promise<RebuildBaseImageResult> {
  const endpoint = "/cloud-environments/base-images/rebuild";
  const imageId = requireSingleLineText(params.imageId, "imageId", endpoint);
  const baseImageRef =
    params.baseImageRef !== undefined
      ? validateSingleLineText(params.baseImageRef, "baseImageRef", endpoint)
      : undefined;
  const body: JsonRecord = {
    image_id: imageId,
    ...(params.provisionScript !== undefined ? { provision_script: params.provisionScript } : {}),
    ...(params.vmStartupScript !== undefined ? { vm_startup_script: params.vmStartupScript } : {}),
    ...(baseImageRef ? { base_image_ref: baseImageRef } : {}),
    ...(params.useDefaultScripts !== undefined
      ? { use_default_scripts: params.useDefaultScripts }
      : {}),
  };
  const data = await transport.postJson(endpoint, body, {
    maxRetries: 0,
    timeoutMs: params.timeoutMs ?? COSMOS_IMAGE_BUILD_TIMEOUT_MS,
    signal: params.signal,
  });
  return parsePostWriteResponse(() => {
    const modalImageId = optionalResponseSingleLine(
      data.modal_image_id,
      "modal_image_id",
      endpoint,
    );
    const updatedAt = asString(data.updated_at);
    return {
      ...(modalImageId !== undefined ? { modalImageId } : {}),
      ...(updatedAt !== undefined ? { updatedAt } : {}),
    };
  });
}

/** Starts an async base-image rebuild operation with `idempotencyKey`; zero automatic retries. */
export async function startRebuildBaseImage(
  transport: CosmosTransport,
  params: StartRebuildBaseImageParams,
): Promise<StartEnvironmentOperationResult> {
  const endpoint = "/cloud-environments/base-images/rebuild/start";
  const environmentId = requireSingleLineText(params.environmentId, "environmentId", endpoint);
  const idempotencyKey = validateIdempotencyKey(params.idempotencyKey, endpoint);
  const baseImageRef =
    params.baseImageRef !== undefined
      ? validateSingleLineText(params.baseImageRef, "baseImageRef", endpoint)
      : undefined;
  const registryCredentialName =
    params.registryCredentialName !== undefined
      ? validateSingleLineText(params.registryCredentialName, "registryCredentialName", endpoint)
      : undefined;
  const body: JsonRecord = {
    environment_id: environmentId,
    idempotency_key: idempotencyKey,
    ...(params.provisionScript !== undefined ? { provision_script: params.provisionScript } : {}),
    ...(params.vmStartupScript !== undefined ? { vm_startup_script: params.vmStartupScript } : {}),
    ...(baseImageRef ? { base_image_ref: baseImageRef } : {}),
    ...(registryCredentialName ? { registry_credential_name: registryCredentialName } : {}),
  };
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return {
    operation: parsePostWriteResponse(() => requireOperationRecord(data, endpoint)),
    idempotencyKey,
  };
}

/** Synchronously refreshes a base image; zero automatic retries. */
export async function refreshBaseImage(
  transport: CosmosTransport,
  imageId: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/cloud-environments/base-images/refresh";
  const id = requireSingleLineText(imageId, "imageId", endpoint);
  await transport.postJson(
    endpoint,
    { image_id: id },
    { maxRetries: 0, allowEmptyBody: true, signal },
  );
}

/** Starts an async base-image refresh operation with `idempotencyKey`; zero automatic retries. */
export async function startRefreshBaseImage(
  transport: CosmosTransport,
  params: StartRefreshBaseImageParams,
): Promise<StartEnvironmentOperationResult> {
  const endpoint = "/cloud-environments/base-images/refresh/start";
  const environmentId = requireSingleLineText(params.environmentId, "environmentId", endpoint);
  const idempotencyKey = validateIdempotencyKey(params.idempotencyKey, endpoint);
  const data = await transport.postJson(
    endpoint,
    { environment_id: environmentId, idempotency_key: idempotencyKey },
    { maxRetries: 0, signal: params.signal },
  );
  return {
    operation: parsePostWriteResponse(() => requireOperationRecord(data, endpoint)),
    idempotencyKey,
  };
}

/** Synchronously updates an environment snapshot guarded by `expectedCurrentVersion` and `idempotencyKey` (default 10 min timeout, zero retries). */
export async function updateEnvironmentSnapshot(
  transport: CosmosTransport,
  params: UpdateEnvironmentSnapshotParams,
): Promise<UpdateEnvironmentSnapshotResult> {
  const endpoint = "/cloud-environments/base-images/update-snapshot";
  const imageId = requireSingleLineText(params.environmentId, "environmentId", endpoint);
  const expectedCurrentVersion = requireSingleLineText(
    params.expectedCurrentVersion,
    "expectedCurrentVersion",
    endpoint,
  );
  if (typeof params.script !== "string" || params.script.trim().length === 0) {
    throw makeValidationError("Invalid script: expected a non-empty string.", endpoint);
  }
  const idempotencyKey = validateIdempotencyKey(params.idempotencyKey, endpoint);
  const data = await transport.postJson(
    endpoint,
    {
      image_id: imageId,
      idempotency_key: idempotencyKey,
      script: params.script,
      expected_current_version: expectedCurrentVersion,
    },
    {
      maxRetries: 0,
      timeoutMs: params.timeoutMs ?? COSMOS_IMAGE_BUILD_TIMEOUT_MS,
      signal: params.signal,
    },
  );
  return parsePostWriteResponse(() => {
    const modalImageId = optionalResponseSingleLine(
      data.modal_image_id,
      "modal_image_id",
      endpoint,
    );
    const rawVersion =
      typeof data.version === "number" && Number.isFinite(data.version)
        ? String(data.version)
        : data.version;
    const version = optionalResponseSingleLine(rawVersion, "version", endpoint);
    return {
      ...(modalImageId !== undefined ? { modalImageId } : {}),
      ...(version !== undefined ? { version } : {}),
      idempotencyKey,
    };
  });
}

/** Starts an async snapshot update guarded by `expectedCurrentVersion` and `idempotencyKey`; zero automatic retries. */
export async function startUpdateEnvironmentSnapshot(
  transport: CosmosTransport,
  params: StartUpdateEnvironmentSnapshotParams,
): Promise<StartEnvironmentOperationResult> {
  const endpoint = "/cloud-environments/base-images/update-snapshot/start";
  const environmentId = requireSingleLineText(params.environmentId, "environmentId", endpoint);
  const expectedCurrentVersion = requireSingleLineText(
    params.expectedCurrentVersion,
    "expectedCurrentVersion",
    endpoint,
  );
  if (typeof params.script !== "string" || params.script.trim().length === 0) {
    throw makeValidationError("Invalid script: expected a non-empty string.", endpoint);
  }
  const idempotencyKey = validateIdempotencyKey(params.idempotencyKey, endpoint);
  const data = await transport.postJson(
    endpoint,
    {
      environment_id: environmentId,
      idempotency_key: idempotencyKey,
      script: params.script,
      expected_current_version: expectedCurrentVersion,
    },
    { maxRetries: 0, signal: params.signal },
  );
  return {
    operation: parsePostWriteResponse(() => requireOperationRecord(data, endpoint)),
    idempotencyKey,
  };
}

/** Starts an async base-image repository reconcile with canonical env-var RMW and `idempotencyKey`; zero automatic retries. */
export async function startReconcileBaseImageRepositories(
  transport: CosmosTransport,
  params: StartReconcileBaseImageRepositoriesParams,
): Promise<StartEnvironmentOperationResult> {
  const endpoint = "/cloud-environments/base-images/repositories/reconcile/start";
  const imageId = requireSingleLineText(params.environmentId, "environmentId", endpoint);
  const idempotencyKey = validateIdempotencyKey(params.idempotencyKey, endpoint);
  const expectedResourceVersion =
    params.expectedResourceVersion !== undefined
      ? validateResourceVersion(params.expectedResourceVersion, "expectedResourceVersion", endpoint)
      : undefined;
  const expectedCurrentVersion =
    params.expectedCurrentVersion !== undefined
      ? requireSingleLineText(params.expectedCurrentVersion, "expectedCurrentVersion", endpoint)
      : undefined;
  const update = await serializeUpdateBaseImage(transport, {
    imageId,
    expectedResourceVersion,
    fields: params,
    endpoint,
    signal: params.signal,
  });
  const data = await transport.postJson(
    endpoint,
    {
      update,
      idempotency_key: idempotencyKey,
      ...(expectedCurrentVersion !== undefined
        ? { expected_current_version: expectedCurrentVersion }
        : {}),
    },
    { maxRetries: 0, signal: params.signal },
  );
  return {
    operation: parsePostWriteResponse(() => requireOperationRecord(data, endpoint)),
    idempotencyKey,
  };
}

/** Lists base-image builds capped at `MAX_ENVIRONMENT_BUILDS` (sets `truncated: true`), redacting error messages and optional update scripts. */
export async function listBaseImageBuilds(
  transport: CosmosTransport,
  params: ListBaseImageBuildsParams,
): Promise<{ builds: CosmosBaseImageBuild[]; truncated?: true }> {
  const endpoint = "/cloud-environments/base-images/builds/list";
  const imageId = requireSingleLineText(params.imageId, "imageId", endpoint);
  const data = await transport.postJson(
    endpoint,
    {
      image_id: imageId,
      ...(params.includeUpdateScripts ? { include_update_scripts: true } : {}),
    },
    { maxRetries: MAX_READ_RETRIES, signal: params.signal },
  );
  const rawBuilds = Array.isArray(data.builds) ? data.builds : [];
  const builds: CosmosBaseImageBuild[] = [];
  let truncated = false;
  for (const item of rawBuilds) {
    if (!isRecord(item)) continue;
    if (builds.length >= MAX_ENVIRONMENT_BUILDS) {
      truncated = true;
      break;
    }
    const rawUpdateScript = asRawString(item.update_script);
    const updateScript =
      params.includeUpdateScripts === true && rawUpdateScript !== undefined
        ? redactText(rawUpdateScript)
        : undefined;
    const rawErrorMessage = asString(item.error_message);
    const version =
      asString(item.version) ??
      (typeof item.version === "number" && Number.isFinite(item.version)
        ? String(item.version)
        : "");
    builds.push({
      imageId: asString(item.image_id) ?? imageId,
      version,
      gcpImageUrl: asString(item.gcp_image_url),
      upstreamDigest: asString(item.upstream_digest),
      createdAt: asString(item.created_at),
      status: asString(item.lifecycle_status) ?? asString(item.status),
      errorMessage: rawErrorMessage !== undefined ? redactText(rawErrorMessage) : undefined,
      modalImageId: asString(item.modal_image_id),
      ...(updateScript !== undefined ? { updateScript } : {}),
      hasUpdateScript: Boolean(item.has_update_script ?? item.update_script),
    });
  }
  return truncated ? { builds, truncated: true } : { builds };
}

/** Lists base-image versions (default 50, capped at `MAX_ENVIRONMENT_VERSIONS_LIMIT`). */
export async function listBaseImageVersions(
  transport: CosmosTransport,
  params: ListBaseImageVersionsParams,
): Promise<{ versions: CosmosBaseImageVersion[] }> {
  const endpoint = "/cloud-environments/base-images/versions/list";
  const imageId = requireSingleLineText(params.imageId, "imageId", endpoint);
  const limit =
    params.limit !== undefined
      ? Math.min(
          requirePositiveSafeInt(params.limit, "limit", endpoint),
          MAX_ENVIRONMENT_VERSIONS_LIMIT,
        )
      : DEFAULT_VERSIONS_LIMIT;
  const data = await transport.postJson(
    endpoint,
    { image_id: imageId, limit },
    { maxRetries: MAX_READ_RETRIES, signal: params.signal },
  );
  const rawVersions = Array.isArray(data.versions) ? data.versions : [];
  const versions: CosmosBaseImageVersion[] = [];
  for (const item of rawVersions) {
    if (!isRecord(item)) continue;
    versions.push(parseBaseImageVersion(item, endpoint));
  }
  return { versions };
}

/** Fetches a specific base-image version, verifying returned `resourceVersion` matches the request. */
export async function getBaseImageVersion(
  transport: CosmosTransport,
  params: GetBaseImageVersionParams,
): Promise<CosmosBaseImageVersion> {
  const endpoint = "/cloud-environments/base-images/versions/get";
  const imageId = requireSingleLineText(params.imageId, "imageId", endpoint);
  const resourceVersion = validateResourceVersion(
    params.resourceVersion,
    "resourceVersion",
    endpoint,
  );
  const data = await transport.postJson(
    endpoint,
    { image_id: imageId, resource_version: resourceVersion },
    { maxRetries: MAX_READ_RETRIES, signal: params.signal },
  );
  if (!isRecord(data.version)) {
    throw makeInvalidResponseError(`Cosmos response omitted version (${endpoint}).`, 502, endpoint);
  }
  const rawVersion = data.version;
  // Upstream auggie-v2.mjs version responses define only resource_version, config, modified_by,
  // modified_at, and change_type, so image_id may be omitted; never fall back to row id.
  if (rawVersion.image_id !== undefined && rawVersion.image_id !== null) {
    requireResponseId(rawVersion.image_id, imageId, "base image version", endpoint);
  }
  const parsed = parseBaseImageVersion(rawVersion, endpoint);
  if (
    parsed.resourceVersion === undefined ||
    String(parsed.resourceVersion) !== String(resourceVersion)
  ) {
    throw makeInvalidResponseError(
      `Cosmos base image version response returned mismatched resource_version (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return parsed;
}

/** Lists connected daemons in `poolId` with read retries. */
export async function listPoolDaemons(
  transport: CosmosTransport,
  poolId: string,
  signal?: AbortSignal,
): Promise<{ daemons: CosmosPoolDaemon[] }> {
  const endpoint = "/cloud-environments/pools/daemons/list";
  const id = requireSingleLineText(poolId, "poolId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { pool_id: id },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  const rawDaemons = Array.isArray(data.daemons) ? data.daemons : [];
  const daemons: CosmosPoolDaemon[] = [];
  for (const item of rawDaemons) {
    const parsed = parsePoolDaemon(item);
    if (parsed) daemons.push(parsed);
  }
  return { daemons };
}

/** Creates a daemon pool; zero automatic retries. */
export async function createPool(
  transport: CosmosTransport,
  params: CreatePoolParams,
): Promise<CosmosDaemonPool> {
  const endpoint = "/cloud-environments/pools/create";
  const displayName = validateDisplayName(params.displayName, "displayName", endpoint);
  const visibility =
    params.visibility !== undefined ? serializeVisibility(params.visibility, endpoint) : undefined;
  const connector = serializePoolConnector(params, endpoint);
  const isolation =
    params.workspaceIsolationPolicy !== undefined
      ? serializeWorkspaceIsolationPolicy(params.workspaceIsolationPolicy, endpoint)
      : undefined;
  const spaceId =
    params.spaceId !== undefined
      ? validateSingleLineText(params.spaceId, "spaceId", endpoint)
      : undefined;
  const body: JsonRecord = {
    display_name: displayName,
    ...(params.description !== undefined ? { description: params.description } : {}),
    ...(visibility !== undefined ? { visibility } : {}),
    ...(connector ? { connector } : {}),
    ...(isolation !== undefined ? { workspace_isolation_policy: isolation } : {}),
    ...(spaceId ? { space_id: spaceId } : {}),
  };
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return parsePostWriteResponse(() => {
    if (!isRecord(data.pool)) {
      throw makeInvalidResponseError(`Cosmos response omitted pool (${endpoint}).`, 502, endpoint);
    }
    return parseDaemonPool(data.pool, endpoint);
  });
}

/** Updates a daemon pool with `expectedResourceVersion` optimistic lock and verifies returned `id`; zero automatic retries. */
export async function updatePool(
  transport: CosmosTransport,
  params: UpdatePoolParams,
): Promise<CosmosDaemonPool> {
  const endpoint = "/cloud-environments/pools/update";
  const poolId = requireSingleLineText(params.poolId, "poolId", endpoint);
  const expectedResourceVersion = validateResourceVersion(
    params.expectedResourceVersion,
    "expectedResourceVersion",
    endpoint,
  );
  const displayName =
    params.displayName !== undefined
      ? validateDisplayName(params.displayName, "displayName", endpoint)
      : undefined;
  const visibility =
    params.visibility !== undefined ? serializeVisibility(params.visibility, endpoint) : undefined;
  const connector = serializePoolConnector(params, endpoint);
  const isolation =
    params.workspaceIsolationPolicy !== undefined
      ? serializeWorkspaceIsolationPolicy(params.workspaceIsolationPolicy, endpoint)
      : undefined;
  const spaceId =
    params.spaceId !== undefined
      ? validateSingleLineText(params.spaceId, "spaceId", endpoint)
      : undefined;
  const body: JsonRecord = {
    id: poolId,
    expected_resource_version: expectedResourceVersion,
    ...(displayName !== undefined ? { display_name: displayName } : {}),
    ...(params.description !== undefined ? { description: params.description } : {}),
    ...(visibility !== undefined ? { visibility } : {}),
    ...(connector ? { connector } : {}),
    ...(isolation !== undefined ? { workspace_isolation_policy: isolation } : {}),
    ...(spaceId !== undefined ? { space_id: spaceId } : {}),
  };
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return parsePostWriteResponse(() => {
    const rawPool = isRecord(data.pool) ? data.pool : data;
    const parsed = parseDaemonPool(rawPool, endpoint);
    requireResponseId(parsed.id, poolId, "daemon pool", endpoint);
    return parsed;
  });
}

/** Deletes a daemon pool; zero automatic retries. */
export async function deletePool(
  transport: CosmosTransport,
  poolId: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/cloud-environments/pools/delete";
  const id = requireSingleLineText(poolId, "poolId", endpoint);
  await transport.postJson(endpoint, { id }, { maxRetries: 0, allowEmptyBody: true, signal });
}

/** Fetches an environment operation by ID, verifying returned `operationId` matches. */
export async function getEnvironmentOperation(
  transport: CosmosTransport,
  operationId: string,
  signal?: AbortSignal,
): Promise<CosmosEnvironmentOperation> {
  const endpoint = "/cloud-environments/operations/get";
  const id = requireSingleLineText(operationId, "operationId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { operation_id: id },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  const op = requireOperationRecord(data, endpoint);
  requireResponseId(op.operationId, id, "environment operation", endpoint);
  return op;
}

/** Fetches the active operation for `environmentId`, or `undefined` if none is running. */
export async function getActiveEnvironmentOperation(
  transport: CosmosTransport,
  environmentId: string,
  signal?: AbortSignal,
): Promise<CosmosEnvironmentOperation | undefined> {
  const endpoint = "/cloud-environments/operations/active/get";
  const id = requireSingleLineText(environmentId, "environmentId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { environment_id: id },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  if (data.operation === undefined || data.operation === null) return undefined;
  if (!isRecord(data.operation)) {
    throw makeInvalidResponseError(
      `Cosmos response returned malformed operation (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return parseEnvironmentOperation(data.operation, endpoint);
}

/** Requests cancellation of an environment operation and verifies returned `operationId`; zero automatic retries. */
export async function cancelEnvironmentOperation(
  transport: CosmosTransport,
  operationId: string,
  signal?: AbortSignal,
): Promise<CosmosEnvironmentOperation> {
  const endpoint = "/cloud-environments/operations/cancel";
  const id = requireSingleLineText(operationId, "operationId", endpoint);
  const data = await transport.postJson(endpoint, { operation_id: id }, { maxRetries: 0, signal });
  return parsePostWriteResponse(() => {
    const op = requireOperationRecord(data, endpoint);
    requireResponseId(op.operationId, id, "environment operation", endpoint);
    return op;
  });
}

/** Opens a cloud tunnel to a validated loopback host (default `127.0.0.1`) and port `1..65535`; zero automatic retries. */
export async function openTunnel(
  transport: CosmosTransport,
  params: OpenTunnelParams,
): Promise<CosmosTunnel> {
  const endpoint = "/cloud-tunnels/tunnels/open";
  const agentId = requireSingleLineText(params.agentId, "agentId", endpoint);
  if (
    typeof params.localPort !== "number" ||
    !Number.isSafeInteger(params.localPort) ||
    params.localPort < 1 ||
    params.localPort > 65535
  ) {
    throw makeValidationError(
      "Invalid localPort: must be an integer between 1 and 65535.",
      endpoint,
    );
  }
  const localHost =
    params.localHost !== undefined
      ? validateLoopbackTunnelHost(params.localHost, endpoint)
      : "127.0.0.1";
  const label =
    params.label !== undefined
      ? validateSingleLineText(params.label, "label", endpoint)
      : undefined;
  const data = await transport.postJson(
    endpoint,
    {
      agent_id: agentId,
      local_port: params.localPort,
      local_host: localHost,
      ...(label ? { label } : {}),
      activate: params.activate ?? true,
    },
    { maxRetries: 0, signal: params.signal },
  );
  return parsePostWriteResponse(() => {
    if (!isRecord(data.tunnel)) {
      throw makeInvalidResponseError(
        `Cosmos response omitted tunnel (${endpoint}).`,
        502,
        endpoint,
      );
    }
    return parseTunnel(data.tunnel, endpoint);
  });
}

/** Closes a cloud tunnel and verifies returned `tunnelId` if present; zero automatic retries. */
export async function closeTunnel(
  transport: CosmosTransport,
  params: CloseTunnelParams,
): Promise<{ tunnel?: CosmosTunnel }> {
  const endpoint = "/cloud-tunnels/tunnels/close";
  const tunnelId = requireSingleLineText(params.tunnelId, "tunnelId", endpoint);
  const reason =
    params.reason !== undefined
      ? validateSingleLineText(params.reason, "reason", endpoint)
      : undefined;
  const data = await transport.postJson(
    endpoint,
    {
      tunnel_id: tunnelId,
      ...(reason ? { reason } : {}),
    },
    { maxRetries: 0, signal: params.signal },
  );
  return parsePostWriteResponse(() => {
    if (!isRecord(data.tunnel)) return {};
    const tunnel = parseTunnel(data.tunnel, endpoint);
    requireResponseId(tunnel.tunnelId, tunnelId, "tunnel", endpoint);
    return { tunnel };
  });
}

/** Lists cloud tunnels for `agentId` with read retries. */
export async function listTunnels(
  transport: CosmosTransport,
  agentId: string,
  signal?: AbortSignal,
): Promise<{ tunnels: CosmosTunnel[] }> {
  const endpoint = "/cloud-tunnels/tunnels/list";
  const id = requireSingleLineText(agentId, "agentId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { agent_id: id },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  const rawTunnels = Array.isArray(data.tunnels) ? data.tunnels : [];
  const tunnels: CosmosTunnel[] = [];
  for (const item of rawTunnels) {
    if (!isRecord(item)) continue;
    tunnels.push(parseTunnel(item, endpoint));
  }
  return { tunnels };
}
