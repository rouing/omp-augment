/**
 * @module cosmos/tools/env-net
 * Tool registrations for cloud environments, operations, loopback Poseidon
 * tunnels, and private networks.
 *
 * Layer boundary: acyclic over `client-core`, `client/env`, `client/networks`,
 * `format`, `mutations/env-net`, `tools-shared`, and `types` (no runtime import
 * of `client.ts`, `tools.ts`, or `ui.ts`).
 */

import { ENV_VAR_NAME_RE, MAX_ENV_VAR_NAME_CHARS } from "../client-core.ts";
import {
  getActiveEnvironmentOperation,
  getBaseImageVersion,
  getEnvironment,
  getEnvironmentOperation,
  listBaseImageBuilds,
  listBaseImageVersions,
  listTunnels,
  type CosmosEnvironmentRef,
} from "../client/env.ts";
import {
  getPrivateNetwork,
  getPrivateNetworkPolicy,
  listPrivateNetworkActivity,
  listPrivateNetworkInstallTokens,
  listPrivateNetworkReplicas,
  listPrivateNetworkRoutes,
  listPrivateNetworks,
} from "../client/networks.ts";
import {
  APPROVAL_PAYLOAD_CAP_NOTE,
  MAX_TRANSCRIPT_TOTAL_CHARS,
  UNTRUSTED_ENVIRONMENT_LABEL,
  UNTRUSTED_NETWORK_LABEL,
  UNTRUSTED_TUNNEL_LABEL,
  clipTextToBudget,
} from "../format.ts";
import {
  MAX_PORT,
  manageEnvironmentMutationSpec,
  manageNetworkMutationSpec,
  manageTunnelMutationSpec,
  parseResourceVersion,
  type ManageEnvironmentResult,
  type ManageNetworkResult,
  type ManageTunnelResult,
} from "../mutations/env-net.ts";
import {
  MAX_METADATA_FIELD_CHARS,
  MAX_RESOURCE_ID_CHARS,
  assertAllowedKeys,
  budgetedFramedPayload,
  budgetedItemPayload,
  budgetedListPayload,
  capArrayByBudget,
  cleanId,
  cleanMetadata,
  makeJsonResult,
  neutralizeText,
  parseOptionalLimit,
  readOptionalBoolean,
  readOptionalString,
  renderWithinBudget,
  singleLineIdSchema,
  summarizeEnvironment,
  summarizePoolDaemon,
  tagMapSchema,
  validateOptionalId,
  validateRequiredId,
  type BudgetedReadPayload,
  type CosmosReadToolHandlerArgs,
  type CosmosToolResult,
  type CosmosToolsApiLike,
} from "../tools-shared.ts";
import {
  COSMOS_NETWORK_PRINCIPAL_TYPES,
  MAX_ENVIRONMENT_REPOS,
  MAX_ENVIRONMENT_TAGS,
  MAX_ENVIRONMENT_VERSIONS_LIMIT,
  MAX_NETWORK_PRINCIPALS,
  MAX_SOURCE_CIDRS,
  type CosmosPrivateNetworkMutationAck,
} from "../types.ts";
import {
  capUnknownRecordForOutput,
  summarizeBaseImage,
  summarizeBaseImageBuild,
  summarizeBaseImageVersion,
  summarizeDaemonPool,
  summarizeFederationRule,
  summarizeInstallTokenMeta,
  summarizeNetworkActivity,
  summarizeNetworkCa,
  summarizeNetworkPolicy,
  summarizeNetworkReplica,
  summarizeNetworkRoute,
  summarizeOperation,
  summarizePrincipal,
  summarizePrivateNetwork,
  summarizeTunnel,
} from "../read-projections.ts";
import type { CosmosOpsToolsDeps } from "./ops.ts";

const MAX_ACTIVITY_PAGE_SIZE = 200;

const ENV_GET_KEYS = new Set(["action", "baseImageId", "daemonPoolId", "daemonVmId"]);
const ENV_BUILDS_KEYS = new Set(["action", "imageId", "includeUpdateScripts"]);
const ENV_VERSIONS_KEYS = new Set(["action", "imageId", "limit"]);
const ENV_GET_VERSION_KEYS = new Set(["action", "imageId", "resourceVersion"]);
const ENV_GET_OP_KEYS = new Set(["action", "operationId"]);
const ENV_ACTIVE_OP_KEYS = new Set(["action", "environmentId"]);

const NET_LIST_KEYS = new Set(["action", "includeArchived"]);
const NET_GET_KEYS = new Set(["action", "tunnelId"]);
const NET_POLICY_KEYS = new Set(["action"]);
const NET_REPLICAS_KEYS = new Set(["action", "tunnelId"]);
const NET_ACTIVITY_KEYS = new Set(["action", "tunnelId", "pageSize", "pageToken"]);
const NET_INSTALL_TOKENS_KEYS = new Set(["action", "tunnelId"]);
const NET_ROUTES_KEYS = new Set(["action", "tunnelId"]);

// --- Output Sanitizers & Summarizers (mutation-only; read projections live in ../read-projections.ts) ---

function summarizeNetworkAck(ack: CosmosPrivateNetworkMutationAck, maxChars: number) {
  const message = clipTextToBudget(
    neutralizeText(ack.message),
    Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars)),
  );
  const dataCap = ack.data
    ? capUnknownRecordForOutput(ack.data, Math.max(0, Math.floor(maxChars / 2)))
    : undefined;
  return {
    recognized: ack.recognized,
    message: message.text,
    ...(message.truncated ? { messageTruncated: true } : {}),
    ...(dataCap
      ? {
          data: dataCap.record,
          ...(dataCap.truncated ? { dataTruncated: true } : {}),
          ...(dataCap.omittedCount > 0 ? { dataOmittedCount: dataCap.omittedCount } : {}),
        }
      : {}),
  };
}

function summarizeOptionalModalImageId(modalImageId: string | undefined): {
  modalImageId?: string;
  modalImageIdOmitted?: true;
} {
  if (modalImageId === undefined) return {};
  const cleaned = cleanId(modalImageId);
  if (cleaned.length === 0) return {};
  if (cleaned.length > MAX_RESOURCE_ID_CHARS) return { modalImageIdOmitted: true };
  return { modalImageId: cleaned };
}

// --- Read Tool Handlers (branded BudgetedReadPayload) ---

async function handleGetEnvironment(
  params: Record<string, unknown>,
  signal: AbortSignal | undefined,
  transport: CosmosReadToolHandlerArgs["transport"],
): Promise<BudgetedReadPayload> {
  assertAllowedKeys(params, ENV_GET_KEYS, "get");
  const baseImageId = validateOptionalId(params.baseImageId, "baseImageId");
  const daemonPoolId = validateOptionalId(params.daemonPoolId, "daemonPoolId");
  const daemonVmId = validateOptionalId(params.daemonVmId, "daemonVmId");
  const refs: CosmosEnvironmentRef[] = [];
  if (baseImageId !== undefined) refs.push({ baseImageId });
  if (daemonPoolId !== undefined) refs.push({ daemonPoolId });
  if (daemonVmId !== undefined) refs.push({ daemonVmId });
  if (refs.length !== 1 || !refs[0]) {
    throw new Error(
      "Invalid get: specify exactly one of baseImageId, daemonPoolId, or daemonVmId.",
    );
  }
  const res = await getEnvironment(transport, refs[0], signal);
  return budgetedFramedPayload((budget) => ({
    untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
    summary: summarizeEnvironment(res.summary, budget),
    ...(res.baseImage ? { baseImage: summarizeBaseImage(res.baseImage, budget) } : {}),
    ...(res.pool ? { pool: summarizeDaemonPool(res.pool, budget) } : {}),
    ...(res.daemon ? { daemon: summarizePoolDaemon(res.daemon) } : {}),
  }));
}

function handleInspectEnvironment({
  params,
  signal,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  const action = readOptionalString(params, "action");
  switch (action) {
    case "get":
      return handleGetEnvironment(params, signal, transport);
    case "builds":
      return handleListBuilds(params, signal, transport);
    case "versions":
      return handleListVersions(params, signal, transport);
    case "get_version":
      return handleGetVersion(params, signal, transport);
    case "get_operation":
      return handleGetOperation(params, signal, transport);
    case "active_operation":
      return handleActiveOperation(params, signal, transport);
    case undefined:
    default:
      throw new Error(
        'Invalid action: expected "get", "builds", "versions", "get_version", "get_operation", or "active_operation".',
      );
  }
}

async function handleListBuilds(
  params: Record<string, unknown>,
  signal: AbortSignal | undefined,
  transport: CosmosReadToolHandlerArgs["transport"],
): Promise<BudgetedReadPayload> {
  assertAllowedKeys(params, ENV_BUILDS_KEYS, "builds");
  const imageId = validateRequiredId(params.imageId, "imageId");
  const includeUpdateScripts = readOptionalBoolean(params, "includeUpdateScripts") ?? false;
  const res = await listBaseImageBuilds(transport, { imageId, includeUpdateScripts, signal });
  return budgetedListPayload(
    {
      untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
      imageId,
      ...(res.truncated
        ? {
            buildsTruncated: true as const,
            buildsTruncatedNote:
              "Only the first 200 builds are shown (client cap reached; exact omitted count unknown).",
          }
        : {}),
    },
    "builds",
    res.builds,
    (build, remaining) =>
      renderWithinBudget(remaining, remaining, (budget) =>
        summarizeBaseImageBuild(build, includeUpdateScripts, budget),
      ),
  );
}

async function handleListVersions(
  params: Record<string, unknown>,
  signal: AbortSignal | undefined,
  transport: CosmosReadToolHandlerArgs["transport"],
): Promise<BudgetedReadPayload> {
  assertAllowedKeys(params, ENV_VERSIONS_KEYS, "versions");
  const imageId = validateRequiredId(params.imageId, "imageId");
  const limit = parseOptionalLimit(params.limit, "limit", MAX_ENVIRONMENT_VERSIONS_LIMIT);
  const res = await listBaseImageVersions(transport, { imageId, limit, signal });
  return budgetedListPayload(
    { untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL, imageId },
    "versions",
    res.versions,
    (ver, remaining) =>
      renderWithinBudget(remaining, remaining, (budget) => summarizeBaseImageVersion(ver, budget)),
  );
}

async function handleGetVersion(
  params: Record<string, unknown>,
  signal: AbortSignal | undefined,
  transport: CosmosReadToolHandlerArgs["transport"],
): Promise<BudgetedReadPayload> {
  assertAllowedKeys(params, ENV_GET_VERSION_KEYS, "get_version");
  const imageId = validateRequiredId(params.imageId, "imageId");
  const resourceVersion = parseResourceVersion(params.resourceVersion, "resourceVersion");
  const ver = await getBaseImageVersion(transport, { imageId, resourceVersion, signal });
  return budgetedItemPayload(
    { untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL, imageId },
    "version",
    { resourceVersion: ver.resourceVersion, modifiedBy: "", changeType: "" },
    (remaining) =>
      renderWithinBudget(remaining, remaining, (budget) => summarizeBaseImageVersion(ver, budget)),
  );
}

async function handleGetOperation(
  params: Record<string, unknown>,
  signal: AbortSignal | undefined,
  transport: CosmosReadToolHandlerArgs["transport"],
): Promise<BudgetedReadPayload> {
  assertAllowedKeys(params, ENV_GET_OP_KEYS, "get_operation");
  const operationId = validateRequiredId(params.operationId, "operationId");
  const op = await getEnvironmentOperation(transport, operationId, signal);
  return budgetedItemPayload(
    { untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL },
    "operation",
    {
      operationId: cleanId(op.operationId),
      environmentId: cleanId(op.environmentId),
      operationType: op.operationType,
      state: op.state,
      phase: op.phase,
    },
    (remaining) =>
      renderWithinBudget(remaining, remaining, (budget) => summarizeOperation(op, budget)),
  );
}

async function handleActiveOperation(
  params: Record<string, unknown>,
  signal: AbortSignal | undefined,
  transport: CosmosReadToolHandlerArgs["transport"],
): Promise<BudgetedReadPayload> {
  assertAllowedKeys(params, ENV_ACTIVE_OP_KEYS, "active_operation");
  const environmentId = validateRequiredId(params.environmentId, "environmentId");
  const op = await getActiveEnvironmentOperation(transport, environmentId, signal);
  if (op === undefined) {
    return budgetedFramedPayload(() => ({
      untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
      active: false as const,
    }));
  }
  return budgetedItemPayload(
    { untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL, active: true as const },
    "operation",
    {
      operationId: cleanId(op.operationId),
      environmentId: cleanId(op.environmentId),
      operationType: op.operationType,
      state: op.state,
      phase: op.phase,
    },
    (remaining) =>
      renderWithinBudget(remaining, remaining, (budget) => summarizeOperation(op, budget)),
  );
}

async function handleListTunnels({
  params,
  signal,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  const agentId = validateRequiredId(params.agentId, "agentId");
  const res = await listTunnels(transport, agentId, signal);
  return budgetedListPayload(
    { untrustedContentLabel: UNTRUSTED_TUNNEL_LABEL, agentId },
    "tunnels",
    res.tunnels,
    (tunnel, remaining) =>
      renderWithinBudget(remaining, remaining, (budget) => summarizeTunnel(tunnel, budget)),
  );
}

async function handleGetPrivateNetwork(
  params: Record<string, unknown>,
  signal: AbortSignal | undefined,
  transport: CosmosReadToolHandlerArgs["transport"],
): Promise<BudgetedReadPayload> {
  assertAllowedKeys(params, NET_GET_KEYS, "get");
  const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
  const res = await getPrivateNetwork(transport, tunnelId, signal);
  // Explicitly omit setupUrl — return ONLY allowlisted fields.
  return budgetedFramedPayload((budget) => {
    const cas = capArrayByBudget(res.cas.map(summarizeNetworkCa), Math.floor(budget / 4));
    const rules = capArrayByBudget(
      res.federationRules.map(summarizeFederationRule),
      Math.floor(budget / 4),
    );
    const grants = capArrayByBudget(
      res.defaultGrants.map(summarizePrincipal),
      Math.floor(budget / 6),
    );
    return {
      untrustedContentLabel: UNTRUSTED_NETWORK_LABEL,
      network: summarizePrivateNetwork(res.network, Math.floor(budget / 3)),
      cas: cas.items,
      ...(cas.omittedCount > 0 ? { casOmittedCount: cas.omittedCount } : {}),
      federationRules: rules.items,
      ...(rules.omittedCount > 0 ? { federationRulesOmittedCount: rules.omittedCount } : {}),
      defaultGrants: grants.items,
      ...(grants.omittedCount > 0 ? { defaultGrantsOmittedCount: grants.omittedCount } : {}),
    };
  });
}

async function handleNetworkActivity(
  params: Record<string, unknown>,
  signal: AbortSignal | undefined,
  transport: CosmosReadToolHandlerArgs["transport"],
): Promise<BudgetedReadPayload> {
  assertAllowedKeys(params, NET_ACTIVITY_KEYS, "activity");
  const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
  const pageSize = parseOptionalLimit(params.pageSize, "pageSize", MAX_ACTIVITY_PAGE_SIZE);
  const pageToken = validateOptionalId(params.pageToken, "pageToken");
  const res = await listPrivateNetworkActivity(transport, {
    tunnelId,
    pageSize,
    pageToken,
    signal,
  });
  return budgetedListPayload(
    {
      untrustedContentLabel: UNTRUSTED_NETWORK_LABEL,
      tunnelId,
      nextPageToken: res.nextPageToken,
    },
    "events",
    res.events,
    (item, remaining) =>
      renderWithinBudget(remaining, remaining, (budget) => summarizeNetworkActivity(item, budget)),
  );
}

async function handleInspectNetwork({
  params,
  signal,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  const action = readOptionalString(params, "action");
  switch (action) {
    case "list": {
      assertAllowedKeys(params, NET_LIST_KEYS, "list");
      const includeArchived = readOptionalBoolean(params, "includeArchived");
      const res = await listPrivateNetworks(transport, { includeArchived, signal });
      return budgetedListPayload(
        { untrustedContentLabel: UNTRUSTED_NETWORK_LABEL },
        "networks",
        res.networks,
        (net, remaining) =>
          renderWithinBudget(remaining, remaining, (budget) =>
            summarizePrivateNetwork(net, budget),
          ),
      );
    }
    case "get":
      return handleGetPrivateNetwork(params, signal, transport);
    case "policy": {
      assertAllowedKeys(params, NET_POLICY_KEYS, "policy");
      const policy = await getPrivateNetworkPolicy(transport, signal);
      return budgetedFramedPayload(() => ({
        untrustedContentLabel: UNTRUSTED_NETWORK_LABEL,
        ...summarizeNetworkPolicy(policy),
      }));
    }
    case "replicas": {
      assertAllowedKeys(params, NET_REPLICAS_KEYS, "replicas");
      const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
      const res = await listPrivateNetworkReplicas(transport, tunnelId, signal);
      return budgetedListPayload(
        { untrustedContentLabel: UNTRUSTED_NETWORK_LABEL, tunnelId },
        "replicas",
        res.replicas,
        (replica, remaining) =>
          renderWithinBudget(remaining, remaining, (budget) =>
            summarizeNetworkReplica(replica, budget),
          ),
      );
    }
    case "activity":
      return handleNetworkActivity(params, signal, transport);
    case "install_tokens": {
      assertAllowedKeys(params, NET_INSTALL_TOKENS_KEYS, "install_tokens");
      const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
      const res = await listPrivateNetworkInstallTokens(transport, tunnelId, signal);
      return budgetedListPayload(
        { untrustedContentLabel: UNTRUSTED_NETWORK_LABEL, tunnelId },
        "tokens",
        res.tokens,
        (meta) => summarizeInstallTokenMeta(meta),
      );
    }
    case "routes": {
      assertAllowedKeys(params, NET_ROUTES_KEYS, "routes");
      const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
      const res = await listPrivateNetworkRoutes(transport, tunnelId, signal);
      return budgetedListPayload(
        { untrustedContentLabel: UNTRUSTED_NETWORK_LABEL, tunnelId },
        "routes",
        res.routes,
        (route, remaining) =>
          renderWithinBudget(remaining, remaining, (budget) =>
            summarizeNetworkRoute(route, budget),
          ),
      );
    }
    case undefined:
    default:
      throw new Error(
        'Invalid action: expected "list", "get", "policy", "replicas", "activity", "install_tokens", or "routes".',
      );
  }
}

// --- Mutating Tool Presenters ---

function presentManageEnvironmentResult(result: ManageEnvironmentResult): CosmosToolResult {
  switch (result.kind) {
    case "base_image":
      return makeJsonResult(
        budgetedItemPayload(
          { untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL },
          "baseImage",
          { imageId: cleanId(result.image.imageId) },
          (remaining) =>
            renderWithinBudget(remaining, remaining, (budget) =>
              summarizeBaseImage(result.image, budget),
            ),
        ),
      );
    case "operation":
      return makeJsonResult(
        budgetedFramedPayload(
          (budget) => ({
            untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
            operation: summarizeOperation(result.operation, budget),
            ...(result.idempotencyKey !== undefined
              ? { idempotencyKey: result.idempotencyKey }
              : {}),
            ...(result.environment
              ? { baseImage: summarizeBaseImage(result.environment, Math.floor(budget / 2)) }
              : {}),
          }),
          MAX_TRANSCRIPT_TOTAL_CHARS,
        ),
      );
    case "rebuild_sync":
      return makeJsonResult({
        untrusted: true as const,
        untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
        ...summarizeOptionalModalImageId(result.modalImageId),
        ...(result.updatedAt !== undefined ? { updatedAt: cleanMetadata(result.updatedAt) } : {}),
      });
    case "refresh_sync":
      return makeJsonResult({
        untrusted: true as const,
        untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
        imageId: result.imageId,
        refreshed: true as const,
      });
    case "snapshot_sync": {
      const cleanedVersion = cleanMetadata(result.version);
      return makeJsonResult({
        untrusted: true as const,
        untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
        ...summarizeOptionalModalImageId(result.modalImageId),
        ...(cleanedVersion !== undefined ? { version: cleanedVersion } : {}),
        idempotencyKey: result.idempotencyKey,
      });
    }
    case "pool":
      return makeJsonResult(
        budgetedItemPayload(
          { untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL },
          "pool",
          { id: cleanId(result.pool.id) },
          (remaining) =>
            renderWithinBudget(remaining, remaining, (budget) =>
              summarizeDaemonPool(result.pool, budget),
            ),
        ),
      );
  }
}

function presentManageTunnelResult(result: ManageTunnelResult): CosmosToolResult {
  if (result.kind === "closed" && !result.tunnel) {
    return makeJsonResult({
      untrusted: true as const,
      untrustedContentLabel: UNTRUSTED_TUNNEL_LABEL,
      tunnelId: result.tunnelId,
      closed: true as const,
    });
  }
  const tunnel = result.tunnel;
  if (!tunnel) {
    return makeJsonResult({
      untrusted: true as const,
      untrustedContentLabel: UNTRUSTED_TUNNEL_LABEL,
      closed: true as const,
    });
  }
  return makeJsonResult(
    budgetedItemPayload(
      {
        untrustedContentLabel: UNTRUSTED_TUNNEL_LABEL,
        ...(result.kind === "closed" ? { closed: true as const } : {}),
      },
      "tunnel",
      { tunnelId: cleanId(tunnel.tunnelId), agentId: cleanId(tunnel.agentId) },
      (remaining) =>
        renderWithinBudget(remaining, remaining, (budget) => summarizeTunnel(tunnel, budget)),
    ),
  );
}

function presentManageNetworkResult(result: ManageNetworkResult): CosmosToolResult {
  if (result.kind === "network") {
    return makeJsonResult(
      budgetedItemPayload(
        {
          untrustedContentLabel: UNTRUSTED_NETWORK_LABEL,
          ...(result.idempotencyKey !== undefined ? { idempotencyKey: result.idempotencyKey } : {}),
        },
        "network",
        { tunnelId: cleanId(result.network.tunnelId) },
        (remaining) =>
          renderWithinBudget(remaining, remaining, (budget) =>
            summarizePrivateNetwork(result.network, budget),
          ),
      ),
    );
  }
  return makeJsonResult(
    budgetedItemPayload(
      {
        untrustedContentLabel: UNTRUSTED_NETWORK_LABEL,
        ...(result.idempotencyKey !== undefined ? { idempotencyKey: result.idempotencyKey } : {}),
      },
      "ack",
      { recognized: result.ack.recognized, message: "" },
      (remaining) =>
        renderWithinBudget(remaining, remaining, (budget) =>
          summarizeNetworkAck(result.ack, budget),
        ),
    ),
  );
}

// --- TypeBox Schema Builders ---

function buildInspectEnvironmentSchema<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
): TObject {
  const idField = (description: string) => singleLineIdSchema(Type, description);
  const resourceVersionSchema = Type.Union([
    Type.Number({ minimum: 0, description: "Non-negative integer resource version." }),
    idField("Resource version string."),
  ]);
  return Type.Object(
    {
      action: Type.Union([
        Type.Literal("get"),
        Type.Literal("builds"),
        Type.Literal("versions"),
        Type.Literal("get_version"),
        Type.Literal("get_operation"),
        Type.Literal("active_operation"),
      ]),
      baseImageId: Type.Optional(
        idField('Base image ID (action: "get", XOR with daemonPoolId/daemonVmId).'),
      ),
      daemonPoolId: Type.Optional(
        idField('Daemon pool ID (action: "get", XOR with baseImageId/daemonVmId).'),
      ),
      daemonVmId: Type.Optional(
        idField('Daemon VM ID (action: "get", XOR with baseImageId/daemonPoolId).'),
      ),
      imageId: Type.Optional(
        idField('Base image ID (actions: "builds", "versions", "get_version").'),
      ),
      includeUpdateScripts: Type.Optional(
        Type.Boolean({ description: 'Include update scripts in "builds" output (budget-capped).' }),
      ),
      limit: Type.Optional(
        Type.Number({
          minimum: 1,
          maximum: MAX_ENVIRONMENT_VERSIONS_LIMIT,
          description: "Max versions to return (1..200).",
        }),
      ),
      resourceVersion: Type.Optional(resourceVersionSchema),
      operationId: Type.Optional(idField('Environment operation ID (action: "get_operation").')),
      environmentId: Type.Optional(idField('Environment ID (action: "active_operation").')),
    },
    { additionalProperties: false },
  );
}

function buildInspectNetworkSchema<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
): TObject {
  const idField = (description: string) => singleLineIdSchema(Type, description);
  return Type.Object(
    {
      action: Type.Union([
        Type.Literal("list"),
        Type.Literal("get"),
        Type.Literal("policy"),
        Type.Literal("replicas"),
        Type.Literal("activity"),
        Type.Literal("install_tokens"),
        Type.Literal("routes"),
      ]),
      includeArchived: Type.Optional(
        Type.Boolean({ description: 'Include archived networks (action: "list").' }),
      ),
      tunnelId: Type.Optional(idField("Private network tunnel ID.")),
      pageSize: Type.Optional(
        Type.Number({
          minimum: 1,
          maximum: MAX_ACTIVITY_PAGE_SIZE,
          description: "Activity page size (1..200).",
        }),
      ),
      pageToken: Type.Optional(idField('Optional pagination token (action: "activity").')),
    },
    { additionalProperties: false },
  );
}

function buildManageEnvActionProps<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
): Record<string, TSchema> {
  const idField = (description: string) => singleLineIdSchema(Type, description);
  const resourceVersionSchema = Type.Union([
    Type.Number({ minimum: 0, description: "Non-negative integer resource version." }),
    idField("Resource version string."),
  ]);
  const repoSchema = Type.Object(
    {
      owner: idField("Repository owner."),
      name: idField("Repository name."),
      branch: Type.Optional(idField("Optional branch name.")),
      host: Type.Optional(idField("Optional Git host.")),
      project: Type.Optional(idField("Optional project name.")),
    },
    { additionalProperties: false },
  );
  return {
    imageId: Type.Optional(idField("Target base image ID.")),
    sourceImageId: Type.Optional(idField('Source base image ID (action: "duplicate_base_image").')),
    environmentId: Type.Optional(idField("Target environment ID.")),
    poolId: Type.Optional(idField("Target daemon pool ID.")),
    operationId: Type.Optional(idField('Operation ID (action: "cancel_operation").')),
    expectedResourceVersion: Type.Optional(resourceVersionSchema),
    expectedCurrentVersion: Type.Optional(
      idField("Expected current image version for optimistic concurrency."),
    ),
    displayName: Type.Optional(idField("Display name.")),
    newDisplayName: Type.Optional(
      idField('Display name for duplicate (action: "duplicate_base_image").'),
    ),
    description: Type.Optional(Type.String({ description: "Description text." })),
    sandboxProviderId: Type.Optional(idField("Sandbox provider ID.")),
    baseImage: Type.Optional(idField("Base image reference.")),
    baseImageRef: Type.Optional(idField("Base image reference for rebuild.")),
    refreshEnabled: Type.Optional(Type.Boolean({ description: "Enable scheduled image refresh." })),
    repos: Type.Optional(Type.Array(repoSchema, { maxItems: MAX_ENVIRONMENT_REPOS })),
    spaceId: Type.Optional(idField("Space ID.")),
  };
}

function buildManageEnvironmentSchema<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
): TObject {
  const idField = (description: string) => singleLineIdSchema(Type, description);
  const visibilitySchema = Type.Union([
    Type.Literal("tenant"),
    Type.Literal("user"),
    Type.Literal(1),
    Type.Literal(2),
  ]);
  const workspaceIsolationSchema = Type.Union([
    Type.Literal("unspecified"),
    Type.Literal("isolated"),
    Type.Literal("shared"),
  ]);
  return Type.Object(
    {
      action: Type.Union([
        Type.Literal("create_base_image"),
        Type.Literal("update_base_image"),
        Type.Literal("duplicate_base_image"),
        Type.Literal("restore_base_image"),
        Type.Literal("rebuild_base_image"),
        Type.Literal("refresh_base_image"),
        Type.Literal("update_snapshot"),
        Type.Literal("reconcile_repositories"),
        Type.Literal("cancel_operation"),
        Type.Literal("create_pool"),
        Type.Literal("update_pool"),
      ]),
      ...buildManageEnvActionProps(Type),
      visibility: Type.Optional(visibilitySchema),
      envVarDeletes: Type.Optional(
        Type.Array(
          Type.String({
            minLength: 1,
            maxLength: MAX_ENV_VAR_NAME_CHARS,
            pattern: ENV_VAR_NAME_RE.source,
          }),
          {
            description: "Names-only env vars to delete (values are never accepted via LLM tools).",
          },
        ),
      ),
      tags: Type.Optional(
        tagMapSchema(
          Type,
          `Single-line string key/value tags (max ${MAX_ENVIRONMENT_TAGS} entries).`,
        ),
      ),
      provisionScript: Type.Optional(
        Type.String({ description: "Provision script executed on the VM during rebuild." }),
      ),
      vmStartupScript: Type.Optional(
        Type.String({ description: "VM startup script executed during rebuild." }),
      ),
      script: Type.Optional(
        Type.String({ description: "Snapshot update script executed on the VM." }),
      ),
      useDefaultScripts: Type.Optional(
        Type.Boolean({ description: "Sync rebuild only: use default scripts." }),
      ),
      registryCredentialName: Type.Optional(
        idField("Async /start only: registry credential name."),
      ),
      sync: Type.Optional(
        Type.Boolean({
          description: "Opt in to synchronous route instead of default async /start.",
        }),
      ),
      idempotencyKey: Type.Optional(
        idField("Optional idempotency key (1..128 printable non-whitespace ASCII)."),
      ),
      connectorUserId: Type.Optional(
        idField("Pool connector user ID (XOR with connectorServiceAccount)."),
      ),
      connectorServiceAccount: Type.Optional(
        idField("Pool connector service account name (XOR with connectorUserId)."),
      ),
      workspaceIsolationPolicy: Type.Optional(workspaceIsolationSchema),
    },
    { additionalProperties: false },
  );
}

function buildManageTunnelSchema<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
): TObject {
  const idField = (description: string) => singleLineIdSchema(Type, description);
  return Type.Object(
    {
      action: Type.Union([Type.Literal("open"), Type.Literal("close")]),
      agentId: Type.Optional(idField('Target Cosmos agent/session ID (action: "open").')),
      localPort: Type.Optional(
        Type.Number({
          minimum: 1,
          maximum: MAX_PORT,
          description: 'TCP port 1..65535 on the cloud agent VM (action: "open").',
        }),
      ),
      localHost: Type.Optional(
        idField(
          'Loopback host on the cloud agent VM (localhost, ::1, [::1], or 127.0.0.0/8; defaults to "127.0.0.1").',
        ),
      ),
      label: Type.Optional(idField("Optional tunnel label.")),
      activate: Type.Optional(
        Type.Boolean({ description: "Activate tunnel immediately (default true)." }),
      ),
      tunnelId: Type.Optional(idField('Tunnel ID to close (action: "close").')),
      reason: Type.Optional(idField('Optional reason for closing (action: "close").')),
    },
    { additionalProperties: false },
  );
}

function buildManageNetworkSchema<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
): TObject {
  const idField = (description: string) => singleLineIdSchema(Type, description);
  const principalSchema = Type.Object(
    {
      principalType: Type.Union(
        COSMOS_NETWORK_PRINCIPAL_TYPES.map((t) => Type.Literal(t)),
        { description: "Principal type." },
      ),
      principalId: Type.Optional(
        Type.String({
          description: "Principal ID (must be empty or omitted for SELF and TENANT).",
        }),
      ),
    },
    { additionalProperties: false },
  );
  return Type.Object(
    {
      action: Type.Union([
        Type.Literal("create"),
        Type.Literal("update"),
        Type.Literal("set_source_cidrs"),
        Type.Literal("revoke_install_token"),
        Type.Literal("register_ca"),
        Type.Literal("approve_ca"),
        Type.Literal("revoke_ca"),
        Type.Literal("revoke_server_cert"),
        Type.Literal("create_federation_rule"),
        Type.Literal("delete_federation_rule"),
        Type.Literal("grant_route"),
        Type.Literal("set_default_grants"),
      ]),
      tunnelId: Type.Optional(idField("Target private network tunnel ID.")),
      name: Type.Optional(idField("Private network display name.")),
      autoApproveCa: Type.Optional(
        Type.Boolean({ description: "Auto-approve submitted CA certificates." }),
      ),
      idempotencyKey: Type.Optional(
        idField("Optional idempotency key (1..128 printable non-whitespace ASCII)."),
      ),
      expectedVersion: Type.Optional(
        Type.Number({
          minimum: 1,
          description: "Expected network version for optimistic concurrency.",
        }),
      ),
      sourceCidrs: Type.Optional(
        Type.Array(idField("IPv4 or IPv6 CIDR (no /0)."), { maxItems: MAX_SOURCE_CIDRS }),
      ),
      tokenId: Type.Optional(
        idField('Install token ID to revoke (action: "revoke_install_token").'),
      ),
      certificatePem: Type.Optional(
        Type.String({ description: 'CA certificate PEM (action: "register_ca").' }),
      ),
      fingerprint: Type.Optional(idField("Certificate fingerprint.")),
      issuer: Type.Optional(
        idField('OIDC issuer https:// URL (action: "create_federation_rule").'),
      ),
      subject: Type.Optional(idField('OIDC subject claim (action: "create_federation_rule").')),
      jwksJson: Type.Optional(
        Type.String({
          description: 'Optional JWKS JSON object string (action: "create_federation_rule").',
        }),
      ),
      ruleId: Type.Optional(idField('Federation rule ID (action: "delete_federation_rule").')),
      route: Type.Optional(idField('Route name (action: "grant_route").')),
      principal: Type.Optional(principalSchema),
      granted: Type.Optional(
        Type.Boolean({
          description: 'Grant (true) or revoke (false) route access (action: "grant_route").',
        }),
      ),
      expectedRouteGeneration: Type.Optional(
        Type.Number({
          minimum: 1,
          description: "Expected route generation for optimistic concurrency.",
        }),
      ),
      principals: Type.Optional(Type.Array(principalSchema, { maxItems: MAX_NETWORK_PRINCIPALS })),
    },
    { additionalProperties: false },
  );
}

// --- Tool Registration ---

/** Registers environment, tunnel, and private-network read and approval-gated mutating tools. */
export function registerCosmosEnvNetTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
): void {
  const { Type } = pi.typebox;

  deps.registerReadTool({
    name: "cosmos_inspect_environment",
    label: "Cosmos: Inspect Environment",
    description:
      "Inspect an Augment Cosmos base image, daemon pool, daemon VM, builds, versions (env var names only, never values), or operations.",
    parameters: buildInspectEnvironmentSchema(Type),
    handler: handleInspectEnvironment,
  });

  deps.registerReadTool({
    name: "cosmos_list_tunnels",
    label: "Cosmos: List Tunnels",
    description: "List Poseidon loopback tunnels attached to an Augment Cosmos cloud session.",
    parameters: Type.Object(
      { agentId: singleLineIdSchema(Type, "Target Cosmos agent/session ID.") },
      { additionalProperties: false },
    ),
    handler: handleListTunnels,
  });

  deps.registerReadTool({
    name: "cosmos_inspect_network",
    label: "Cosmos: Inspect Private Network",
    description:
      "Inspect Augment Cosmos private networks, CAs, federation rules, connector policy, replicas, activity, install-token metadata, and routes (never returns setupUrl or secret tokens).",
    parameters: buildInspectNetworkSchema(Type),
    handler: handleInspectNetwork,
  });

  deps.registerMutatingTool({
    name: "cosmos_manage_environment",
    label: "Cosmos: Manage Environment",
    description: `Create, update, rebuild, refresh, reconcile, restore, duplicate, cancel operations on base images or manage daemon pools (opt-in; requires enableInfraNetworkTools and interactive TUI one-shot approval; env var values are forbidden and TUI-only). ${APPROVAL_PAYLOAD_CAP_NOTE}`,
    parameters: buildManageEnvironmentSchema(Type),
    spec: manageEnvironmentMutationSpec,
    parseInput: ({ params }) => params,
    presentResult: ({ result }) => presentManageEnvironmentResult(result),
  });

  deps.registerMutatingTool({
    name: "cosmos_manage_tunnel",
    label: "Cosmos: Manage Tunnel",
    description: `Open or close a Poseidon loopback tunnel for an Augment Cosmos cloud session (opt-in; requires enableInfraNetworkTools and interactive TUI one-shot approval). ${APPROVAL_PAYLOAD_CAP_NOTE}`,
    parameters: buildManageTunnelSchema(Type),
    spec: manageTunnelMutationSpec,
    parseInput: ({ params }) => params,
    presentResult: ({ result }) => presentManageTunnelResult(result),
  });

  deps.registerMutatingTool({
    name: "cosmos_manage_network",
    label: "Cosmos: Manage Private Network",
    description:
      "Create/update private networks, configure source CIDRs, manage CAs/server certs/federation rules, revoke install tokens, and manage route/default grants (opt-in; requires enableInfraNetworkTools and interactive TUI one-shot approval; install-token creation is TUI-only via /cosmos networks).",
    parameters: buildManageNetworkSchema(Type),
    spec: manageNetworkMutationSpec,
    parseInput: ({ params }) => params,
    presentResult: ({ result }) => presentManageNetworkResult(result),
  });
}
