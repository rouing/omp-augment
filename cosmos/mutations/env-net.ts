/**
 * @module cosmos/mutations/env-net
 * Shared mutation specifications for Cosmos environments, operations,
 * Poseidon tunnels, and private networks.
 *
 * Layer boundary: acyclic over `client-core`, `client/*`, `format`,
 * `tools-shared`, `types`, and `./types` (never imports `tools/*` or facades).
 */

import { X509Certificate, createHash, randomUUID } from "node:crypto";
import {
  CosmosApiError,
  isPlainObject,
  requireNonNegativeSafeInt,
  requirePositiveSafeInt,
  validateIdempotencyKey,
} from "../client-core.ts";
import {
  cancelEnvironmentOperation,
  closeTunnel,
  createBaseImage,
  createPool,
  duplicateBaseImage,
  getBaseImageVersion,
  getEnvironment,
  getEnvironmentOperation,
  openTunnel,
  rebuildBaseImage,
  refreshBaseImage,
  restoreBaseImage,
  startCreateBaseImage,
  startRebuildBaseImage,
  startReconcileBaseImageRepositories,
  startRefreshBaseImage,
  startUpdateEnvironmentSnapshot,
  updateBaseImage,
  updateEnvironmentSnapshot,
  updatePool,
  validateLoopbackTunnelHost,
} from "../client/env.ts";
import {
  approvePrivateNetworkCa,
  createPrivateNetwork,
  createPrivateNetworkFederationRule,
  deletePrivateNetworkFederationRule,
  getPrivateNetwork,
  grantPrivateNetworkRoute,
  listPrivateNetworkInstallTokens,
  listPrivateNetworkRoutes,
  registerPrivateNetworkCa,
  revokePrivateNetworkCa,
  revokePrivateNetworkInstallToken,
  revokePrivateNetworkServerCert,
  setPrivateNetworkDefaultGrants,
  setPrivateNetworkSourceCidrs,
  updatePrivateNetwork,
  validateCertificatePem,
  validateJwksJson,
  validateNetworkPrincipal,
  validateOidcIssuerUrl,
  validateSourceCidr,
} from "../client/networks.ts";
import { cleanOneLine, type ApprovalPromptField } from "../format.ts";
import {
  MAX_METADATA_FIELD_CHARS,
  MAX_RESOURCE_ID_CHARS,
  assertAllowedKeys,
  assertNoRedactionOrSecretPlaceholders,
  cleanMetadata,
  parseEnvVarDeletes,
  parseTagMap,
  readOptionalBoolean,
  readOptionalString,
  validateOptionalId,
  validateRequiredId,
  validateSingleLineInput,
} from "../tools-shared.ts";
import {
  IDEMPOTENCY_KEY_RE,
  MAX_ENVIRONMENT_REPOS,
  MAX_NETWORK_PRINCIPALS,
  MAX_SOURCE_CIDRS,
  type CosmosBaseImage,
  type CosmosBaseImageRepo,
  type CosmosBaseImageVisibility,
  type CosmosDaemonPool,
  type CosmosEnvironmentOperation,
  type CosmosNetworkGrant,
  type CosmosNetworkPrincipal,
  type CosmosPoolWorkspaceIsolation,
  type CosmosPrivateNetwork,
  type CosmosPrivateNetworkMutationAck,
  type CosmosTunnel,
} from "../types.ts";
import {
  LOOKUP_UNAVAILABLE,
  cancelledMutation,
  formatEnvVarDeletesWarning,
  preparedMutation,
  type CosmosMutationSpec,
  type MutationPrepareOutcome,
  type PreparedCosmosMutation,
} from "./types.ts";

/** Maximum valid TCP port number for loopback Poseidon tunnels. */
export const MAX_PORT = 65_535;
const MAX_RESOURCE_VERSION_CHARS = 128;
const MAX_DISCLOSED_JWKS_KEYS = 20;

const REPO_ITEM_KEYS = new Set(["owner", "name", "branch", "host", "project"]);
const PRINCIPAL_ITEM_KEYS = new Set(["principalType", "principalId"]);

const MANAGE_ENV_CREATE_IMAGE_KEYS = new Set([
  "action",
  "displayName",
  "description",
  "visibility",
  "sandboxProviderId",
  "baseImage",
  "refreshEnabled",
  "repos",
  "tags",
  "spaceId",
  "sync",
  "idempotencyKey",
  "registryCredentialName",
]);
const MANAGE_ENV_UPDATE_IMAGE_KEYS = new Set([
  "action",
  "imageId",
  "expectedResourceVersion",
  "sandboxProviderId",
  "displayName",
  "description",
  "visibility",
  "baseImage",
  "refreshEnabled",
  "repos",
  "envVarDeletes",
  "tags",
  "spaceId",
]);
const MANAGE_ENV_DUPLICATE_IMAGE_KEYS = new Set([
  "action",
  "sourceImageId",
  "newDisplayName",
  "visibility",
]);
const MANAGE_ENV_RESTORE_IMAGE_KEYS = new Set(["action", "imageId"]);
const MANAGE_ENV_REBUILD_IMAGE_KEYS = new Set([
  "action",
  "imageId",
  "provisionScript",
  "vmStartupScript",
  "baseImageRef",
  "useDefaultScripts",
  "registryCredentialName",
  "sync",
  "idempotencyKey",
]);
const MANAGE_ENV_REFRESH_IMAGE_KEYS = new Set(["action", "imageId", "sync", "idempotencyKey"]);
const MANAGE_ENV_UPDATE_SNAPSHOT_KEYS = new Set([
  "action",
  "environmentId",
  "script",
  "expectedCurrentVersion",
  "sync",
  "idempotencyKey",
]);
const MANAGE_ENV_RECONCILE_REPOS_KEYS = new Set([
  "action",
  "environmentId",
  "expectedResourceVersion",
  "expectedCurrentVersion",
  "idempotencyKey",
  "sandboxProviderId",
  "displayName",
  "description",
  "visibility",
  "baseImage",
  "refreshEnabled",
  "repos",
  "envVarDeletes",
  "tags",
  "spaceId",
]);
const MANAGE_ENV_CANCEL_OP_KEYS = new Set(["action", "operationId"]);
const MANAGE_ENV_CREATE_POOL_KEYS = new Set([
  "action",
  "displayName",
  "description",
  "visibility",
  "connectorUserId",
  "connectorServiceAccount",
  "workspaceIsolationPolicy",
  "spaceId",
]);
const MANAGE_ENV_UPDATE_POOL_KEYS = new Set([
  "action",
  "poolId",
  "expectedResourceVersion",
  "displayName",
  "description",
  "visibility",
  "connectorUserId",
  "connectorServiceAccount",
  "workspaceIsolationPolicy",
  "spaceId",
]);

const TUNNEL_OPEN_KEYS = new Set([
  "action",
  "agentId",
  "localPort",
  "localHost",
  "label",
  "activate",
]);
const TUNNEL_CLOSE_KEYS = new Set(["action", "tunnelId", "reason"]);

const NET_CREATE_KEYS = new Set(["action", "name", "autoApproveCa", "idempotencyKey"]);
const NET_UPDATE_KEYS = new Set(["action", "tunnelId", "expectedVersion", "name", "autoApproveCa"]);
const NET_SET_CIDRS_KEYS = new Set(["action", "tunnelId", "sourceCidrs", "expectedVersion"]);
const NET_REVOKE_TOKEN_KEYS = new Set(["action", "tunnelId", "tokenId"]);
const NET_REGISTER_CA_KEYS = new Set(["action", "tunnelId", "certificatePem"]);
const NET_CERT_FP_KEYS = new Set(["action", "tunnelId", "fingerprint"]);
const NET_CREATE_FED_RULE_KEYS = new Set([
  "action",
  "tunnelId",
  "issuer",
  "subject",
  "jwksJson",
  "idempotencyKey",
]);
const NET_DELETE_FED_RULE_KEYS = new Set(["action", "tunnelId", "ruleId"]);
const NET_GRANT_ROUTE_KEYS = new Set([
  "action",
  "tunnelId",
  "route",
  "principal",
  "granted",
  "expectedRouteGeneration",
]);
const NET_SET_DEFAULT_GRANTS_KEYS = new Set([
  "action",
  "tunnelId",
  "expectedVersion",
  "principals",
]);

/** Discriminated result union for `manageEnvironmentMutationSpec` (`operation` for async LROs, `*_sync` for synchronous completion). */
export type ManageEnvironmentResult =
  | { readonly kind: "base_image"; readonly image: CosmosBaseImage }
  | {
      readonly kind: "operation";
      readonly operation: CosmosEnvironmentOperation;
      readonly idempotencyKey?: string;
      readonly environment?: CosmosBaseImage;
    }
  | { readonly kind: "rebuild_sync"; readonly modalImageId?: string; readonly updatedAt?: string }
  | { readonly kind: "refresh_sync"; readonly imageId: string }
  | {
      readonly kind: "snapshot_sync";
      readonly modalImageId?: string;
      readonly version?: string;
      readonly idempotencyKey: string;
    }
  | { readonly kind: "pool"; readonly pool: CosmosDaemonPool };

/** Discriminated result union for `manageTunnelMutationSpec`. */
export type ManageTunnelResult =
  | { readonly kind: "opened"; readonly tunnel: CosmosTunnel }
  | { readonly kind: "closed"; readonly tunnelId: string; readonly tunnel?: CosmosTunnel };

/** Discriminated result union for `manageNetworkMutationSpec`, carrying `idempotencyKey` when supplied or generated. */
export type ManageNetworkResult =
  | {
      readonly kind: "network";
      readonly network: CosmosPrivateNetwork;
      readonly idempotencyKey?: string;
    }
  | {
      readonly kind: "ack";
      readonly ack: CosmosPrivateNetworkMutationAck;
      readonly idempotencyKey?: string;
    };

type EnvPrepareOutcome = MutationPrepareOutcome<PreparedCosmosMutation<ManageEnvironmentResult>>;
type TunnelPrepareOutcome = MutationPrepareOutcome<PreparedCosmosMutation<ManageTunnelResult>>;
type NetworkPrepareOutcome = MutationPrepareOutcome<PreparedCosmosMutation<ManageNetworkResult>>;
type EnvPrepareArgs = Parameters<
  CosmosMutationSpec<Record<string, unknown>, ManageEnvironmentResult>["prepare"]
>[0];
type TunnelPrepareArgs = Parameters<
  CosmosMutationSpec<Record<string, unknown>, ManageTunnelResult>["prepare"]
>[0];
type NetworkPrepareArgs = Parameters<
  CosmosMutationSpec<Record<string, unknown>, ManageNetworkResult>["prepare"]
>[0];

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function scriptApprovalFields(label: string, script: string): ApprovalPromptField[] {
  const bytes = Buffer.byteLength(script, "utf8");
  return [
    { label: `${label} SHA-256`, value: sha256Hex(script), exact: true },
    { label: `${label} Size`, value: `${bytes} bytes (${script.length} chars)`, exact: true },
    { label, value: script, kind: "payload" },
  ];
}

function buildAmbiguousNote(
  baseNote: string,
  action: string,
  idempotencyKey?: string,
  expectedResourceVersion?: string | number,
): string {
  const parts = [baseNote];
  if (expectedResourceVersion !== undefined) {
    const rv =
      cleanMetadata(String(expectedResourceVersion), MAX_RESOURCE_VERSION_CHARS) ?? "(invalid)";
    parts.push(`expected resource version: ${rv}`);
  }
  if (idempotencyKey !== undefined) {
    parts.push(
      action === "reconcile_repositories"
        ? `idempotency key: ${idempotencyKey} — inspect the active operation first before retrying`
        : `idempotency key: ${idempotencyKey} — retry with this key and identical parameters, or inspect first`,
    );
  }
  return parts.join("; ");
}

function parseVisibility(raw: unknown): CosmosBaseImageVisibility | 1 | 2 | undefined {
  if (raw === undefined) return undefined;
  if (raw === "tenant" || raw === "user" || raw === 1 || raw === 2) return raw;
  throw new Error('Invalid visibility: expected "tenant", "user", 1, or 2.');
}

function parseWorkspaceIsolation(raw: unknown): CosmosPoolWorkspaceIsolation | undefined {
  if (raw === undefined) return undefined;
  if (raw === "unspecified" || raw === "isolated" || raw === "shared") return raw;
  throw new Error(
    'Invalid workspaceIsolationPolicy: expected "unspecified", "isolated", or "shared".',
  );
}

/** Validates an optimistic-concurrency resource version (non-negative safe integer or bounded single-line string). */
export function parseResourceVersion(raw: unknown, fieldName: string): string | number {
  if (typeof raw === "number") {
    return requireNonNegativeSafeInt(raw, fieldName, "tool");
  }
  return validateSingleLineInput(raw, fieldName, {
    required: true,
    maxLength: MAX_RESOURCE_ID_CHARS,
  });
}

function parseOptionalResourceVersion(
  raw: unknown,
  fieldName: string,
): string | number | undefined {
  if (raw === undefined) return undefined;
  return parseResourceVersion(raw, fieldName);
}

function parseOptionalEnvIdempotencyKey(raw: unknown): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string" || !IDEMPOTENCY_KEY_RE.test(raw)) {
    throw new Error(
      "Invalid idempotencyKey: must be 1..128 printable non-whitespace ASCII characters.",
    );
  }
  return raw;
}

function parsePort(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 1 || raw > MAX_PORT) {
    throw new Error(`Invalid localPort: must be an integer between 1 and ${MAX_PORT}.`);
  }
  return raw;
}

function parseNonEmptyScript(raw: unknown, fieldName: string): string {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new Error(`Invalid ${fieldName}: expected a non-empty string.`);
  }
  return raw;
}

function parseRepos(raw: unknown): CosmosBaseImageRepo[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new Error("Invalid repos: expected an array.");
  }
  if (raw.length > MAX_ENVIRONMENT_REPOS) {
    throw new Error(`Invalid repos: exceeds maximum of ${MAX_ENVIRONMENT_REPOS} entries.`);
  }
  return raw.map((item, idx) => {
    if (!isPlainObject(item)) {
      throw new Error(`Invalid repos[${idx}]: expected a plain object.`);
    }
    assertAllowedKeys(item, REPO_ITEM_KEYS, `repos[${idx}]`);
    const owner = validateSingleLineInput(item.owner, `repos[${idx}].owner`, {
      required: true,
      maxLength: MAX_METADATA_FIELD_CHARS,
    });
    const name = validateSingleLineInput(item.name, `repos[${idx}].name`, {
      required: true,
      maxLength: MAX_METADATA_FIELD_CHARS,
    });
    const branch = validateSingleLineInput(item.branch, `repos[${idx}].branch`, {
      maxLength: MAX_METADATA_FIELD_CHARS,
    });
    const host = validateSingleLineInput(item.host, `repos[${idx}].host`, {
      maxLength: MAX_METADATA_FIELD_CHARS,
    });
    const project = validateSingleLineInput(item.project, `repos[${idx}].project`, {
      maxLength: MAX_METADATA_FIELD_CHARS,
    });
    return {
      owner,
      name,
      ...(branch !== undefined ? { branch } : {}),
      ...(host !== undefined ? { host } : {}),
      ...(project !== undefined ? { project } : {}),
    };
  });
}

function parseConnectorXor(params: Record<string, unknown>): {
  connectorUserId?: string;
  connectorServiceAccount?: string;
} {
  const connectorUserId = validateOptionalId(params.connectorUserId, "connectorUserId");
  const connectorServiceAccount = validateOptionalId(
    params.connectorServiceAccount,
    "connectorServiceAccount",
  );
  if (connectorUserId !== undefined && connectorServiceAccount !== undefined) {
    throw new Error(
      "Invalid connector: specify at most one of connectorUserId or connectorServiceAccount.",
    );
  }
  return { connectorUserId, connectorServiceAccount };
}

function parseSinglePrincipal(
  raw: unknown,
  endpoint: string,
  fieldName: string,
): CosmosNetworkPrincipal {
  if (!isPlainObject(raw)) {
    throw new Error(
      `Invalid ${fieldName}: expected a plain object with principalType and optional principalId.`,
    );
  }
  assertAllowedKeys(raw, PRINCIPAL_ITEM_KEYS, fieldName);
  return validateNetworkPrincipal(raw, endpoint);
}

function parsePrincipals(raw: unknown, endpoint: string): CosmosNetworkPrincipal[] {
  if (!Array.isArray(raw)) {
    throw new Error("Invalid principals: expected an array.");
  }
  if (raw.length > MAX_NETWORK_PRINCIPALS) {
    throw new Error(`Invalid principals: exceeds maximum of ${MAX_NETWORK_PRINCIPALS} entries.`);
  }
  return raw.map((item, idx) => parseSinglePrincipal(item, endpoint, `principals[${idx}]`));
}

function parseSourceCidrs(raw: unknown, endpoint: string): string[] {
  if (!Array.isArray(raw)) {
    throw new Error("Invalid sourceCidrs: expected an array.");
  }
  if (raw.length > MAX_SOURCE_CIDRS) {
    throw new Error(`Invalid sourceCidrs: exceeds maximum of ${MAX_SOURCE_CIDRS} entries.`);
  }
  return raw.map((cidr) => validateSourceCidr(cidr, endpoint));
}

function formatPrincipal(principal: CosmosNetworkGrant): string {
  return principal.principalId
    ? `${principal.principalType}:${principal.principalId}`
    : principal.principalType;
}

function resolveExpectedVersion(
  supplied: number | undefined,
  current: number | undefined,
  label: string,
): number {
  if (supplied === undefined) {
    if (current === undefined || !Number.isSafeInteger(current) || current < 1) {
      throw new Error(
        `Cannot safely update: current ${label} is missing and none was supplied; refusing unguarded mutation.`,
      );
    }
    return current;
  }
  if (current !== undefined && current !== supplied) {
    throw new Error(
      `Conflict: supplied ${label} (${supplied}) does not match current ${label} (${current}). Re-inspect and retry.`,
    );
  }
  return supplied;
}

function resolveExpectedResourceVersion(
  supplied: string | number | undefined,
  current: string | number | undefined,
  label: string,
): string | number {
  if (current !== undefined) {
    if (typeof current === "number") {
      if (!Number.isSafeInteger(current) || current < 0) {
        throw new Error(
          `Cannot safely update: current ${label} is invalid; refusing unguarded mutation.`,
        );
      }
    } else if (
      current.length === 0 ||
      current.length > MAX_RESOURCE_VERSION_CHARS ||
      cleanOneLine(current, "", MAX_RESOURCE_VERSION_CHARS) !== current
    ) {
      throw new Error(
        `Cannot safely update: current ${label} is invalid or exceeds ${MAX_RESOURCE_VERSION_CHARS} characters; refusing unguarded mutation.`,
      );
    }
  }
  if (supplied === undefined) {
    if (current === undefined) {
      throw new Error(
        `Cannot safely update: current ${label} is missing and none was supplied; refusing unguarded mutation.`,
      );
    }
    return current;
  }
  if (current !== undefined && String(current) !== String(supplied)) {
    const safeSupplied = cleanMetadata(String(supplied), 64) ?? "(invalid)";
    const safeCurrent = cleanMetadata(String(current), 64) ?? "(invalid)";
    throw new Error(
      `Conflict: supplied ${label} (${safeSupplied}) does not match current ${label} (${safeCurrent}). Re-inspect and retry.`,
    );
  }
  return supplied;
}

// --- Environment Mutation Preflight Handlers ---

function buildOptionalBaseImageFields(opts: {
  displayName?: string;
  description?: string;
  visibility?: CosmosBaseImageVisibility | 1 | 2;
  sandboxProviderId?: string;
  baseImage?: string;
  refreshEnabled?: boolean;
  tags?: Record<string, string>;
  spaceId?: string;
}): ApprovalPromptField[] {
  return [
    ...(opts.displayName !== undefined
      ? [{ label: "Display Name", value: opts.displayName, exact: true }]
      : []),
    ...(opts.description !== undefined
      ? [{ label: "Description", value: opts.description, kind: "payload" as const }]
      : []),
    ...(opts.visibility !== undefined
      ? [{ label: "Visibility", value: String(opts.visibility), exact: true }]
      : []),
    ...(opts.sandboxProviderId !== undefined
      ? [{ label: "Sandbox Provider ID", value: opts.sandboxProviderId, exact: true }]
      : []),
    ...(opts.baseImage !== undefined
      ? [{ label: "Base Image", value: opts.baseImage, exact: true }]
      : []),
    ...(opts.refreshEnabled !== undefined
      ? [{ label: "Refresh Enabled", value: String(opts.refreshEnabled), exact: true }]
      : []),
    ...(opts.tags !== undefined
      ? [{ label: "Tags", value: "", kind: "json" as const, json: opts.tags }]
      : []),
    ...(opts.spaceId !== undefined
      ? [{ label: "Space ID", value: opts.spaceId, exact: true }]
      : []),
  ];
}

function prepareCreateBaseImage({ input, transport }: EnvPrepareArgs): EnvPrepareOutcome {
  assertAllowedKeys(input, MANAGE_ENV_CREATE_IMAGE_KEYS, "create_base_image");
  const sync = readOptionalBoolean(input, "sync") ?? false;
  const displayName = validateSingleLineInput(input.displayName, "displayName", {
    required: true,
    maxLength: MAX_METADATA_FIELD_CHARS,
    displayName: true,
  });
  const description = readOptionalString(input, "description");
  const visibility = parseVisibility(input.visibility);
  const sandboxProviderId = validateOptionalId(input.sandboxProviderId, "sandboxProviderId");
  const baseImage = validateSingleLineInput(input.baseImage, "baseImage", {
    maxLength: MAX_METADATA_FIELD_CHARS,
  });
  const refreshEnabled = readOptionalBoolean(input, "refreshEnabled");
  const repos = parseRepos(input.repos);
  const tags = parseTagMap(input.tags);
  const spaceId = validateOptionalId(input.spaceId, "spaceId");
  const suppliedIdempotencyKey = parseOptionalEnvIdempotencyKey(input.idempotencyKey);
  const registryCredentialName = validateSingleLineInput(
    input.registryCredentialName,
    "registryCredentialName",
    { maxLength: MAX_METADATA_FIELD_CHARS },
  );
  if (sync && (suppliedIdempotencyKey !== undefined || registryCredentialName !== undefined)) {
    throw new Error(
      "Invalid create_base_image: idempotencyKey and registryCredentialName are only supported when sync is false.",
    );
  }
  const idempotencyKey = sync ? undefined : (suppliedIdempotencyKey ?? randomUUID());
  const baseFields = {
    displayName,
    description,
    visibility,
    sandboxProviderId,
    baseImage,
    refreshEnabled,
    repos,
    tags,
    spaceId,
  };
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "create_base_image", exact: true },
    { label: "Mode", value: sync ? "sync" : "async (/start)", exact: true },
    ...buildOptionalBaseImageFields(baseFields),
    ...(repos !== undefined
      ? [{ label: "Repos", value: "", kind: "json" as const, json: repos }]
      : []),
    ...(registryCredentialName !== undefined
      ? [{ label: "Registry Credential", value: registryCredentialName, exact: true }]
      : []),
    ...(idempotencyKey !== undefined
      ? [{ label: "Idempotency Key", value: idempotencyKey, exact: true }]
      : []),
  ];
  return preparedMutation({
    prompt: { actionLabel: "Create Cosmos Base Image", fields },
    ambiguousNote: buildAmbiguousNote(
      "the remote action may already have taken effect",
      "create_base_image",
      idempotencyKey,
    ),
    dispatch: async (_freshSettings, opSignal) => {
      if (sync) {
        return {
          kind: "base_image",
          image: await createBaseImage(transport, { ...baseFields, signal: opSignal }),
        };
      }
      const started = await startCreateBaseImage(transport, {
        ...baseFields,
        idempotencyKey,
        registryCredentialName,
        signal: opSignal,
      });
      return {
        kind: "operation",
        operation: started.operation,
        idempotencyKey: started.idempotencyKey,
        environment: started.environment,
      };
    },
  });
}

function buildUpdateBaseImageFields(
  imageId: string,
  expectedResourceVersion: string | number,
  current: CosmosBaseImage | undefined,
  patch: {
    displayName?: string;
    description?: string;
    visibility?: CosmosBaseImageVisibility | 1 | 2;
    sandboxProviderId?: string;
    baseImage?: string;
    refreshEnabled?: boolean;
    repos?: CosmosBaseImageRepo[];
    envVarDeletes?: string[];
    tags?: Record<string, string>;
    spaceId?: string;
  },
): ApprovalPromptField[] {
  return [
    { label: "Action", value: "update_base_image", exact: true },
    { label: "Image ID", value: imageId, exact: true },
    { label: "Expected Resource Version", value: String(expectedResourceVersion), exact: true },
    ...(patch.displayName !== undefined
      ? [
          {
            label: "Current Display Name",
            value: current?.displayName ?? "(unknown)",
            exact: true,
          },
          { label: "New Display Name", value: patch.displayName, exact: true },
        ]
      : []),
    ...(patch.description !== undefined
      ? [
          {
            label: "Current Description",
            value: current?.description ?? "(none)",
            kind: "payload" as const,
            existingValue: true,
          },
          { label: "New Description", value: patch.description, kind: "payload" as const },
        ]
      : []),
    ...(patch.visibility !== undefined
      ? [
          { label: "Current Visibility", value: current?.visibility ?? "(unknown)", exact: true },
          { label: "New Visibility", value: String(patch.visibility), exact: true },
        ]
      : []),
    ...(patch.sandboxProviderId !== undefined
      ? [
          {
            label: "Current Sandbox Provider",
            value: current?.sandboxProviderId ?? "(none)",
            exact: true,
          },
          { label: "New Sandbox Provider", value: patch.sandboxProviderId, exact: true },
        ]
      : []),
    ...(patch.baseImage !== undefined
      ? [
          { label: "Current Base Image", value: current?.baseImage ?? "(none)", exact: true },
          { label: "New Base Image", value: patch.baseImage, exact: true },
        ]
      : []),
    ...(patch.refreshEnabled !== undefined
      ? [
          {
            label: "Current Refresh Enabled",
            value: String(current?.refreshEnabled ?? "unknown"),
            exact: true,
          },
          { label: "New Refresh Enabled", value: String(patch.refreshEnabled), exact: true },
        ]
      : []),
    ...(patch.repos !== undefined
      ? [
          { label: "Current Repos", value: "", kind: "json" as const, json: current?.repos ?? [] },
          { label: "New Repos", value: "", kind: "json" as const, json: patch.repos },
        ]
      : []),
    ...(patch.envVarDeletes !== undefined && patch.envVarDeletes.length > 0
      ? [
          {
            label: "Current Env Var Names",
            value: "",
            kind: "json" as const,
            json: current?.envVarNames ?? [],
          },
          {
            label: "Delete Env Var Names",
            value: "",
            kind: "json" as const,
            json: patch.envVarDeletes,
          },
        ]
      : []),
    ...(patch.tags !== undefined
      ? [
          { label: "Current Tags", value: "", kind: "json" as const, json: current?.tags ?? {} },
          { label: "New Tags", value: "", kind: "json" as const, json: patch.tags },
        ]
      : []),
    ...(patch.spaceId !== undefined
      ? [
          { label: "Current Space ID", value: current?.spaceId ?? "(none)", exact: true },
          { label: "New Space ID", value: patch.spaceId, exact: true },
        ]
      : []),
  ];
}

async function prepareUpdateBaseImage({
  input,
  transport,
  signal,
}: EnvPrepareArgs): Promise<EnvPrepareOutcome> {
  assertAllowedKeys(input, MANAGE_ENV_UPDATE_IMAGE_KEYS, "update_base_image");
  const imageId = validateRequiredId(input.imageId, "imageId");
  const suppliedRv = parseOptionalResourceVersion(
    input.expectedResourceVersion,
    "expectedResourceVersion",
  );
  const sandboxProviderId = validateOptionalId(input.sandboxProviderId, "sandboxProviderId");
  const displayName = validateSingleLineInput(input.displayName, "displayName", {
    maxLength: MAX_METADATA_FIELD_CHARS,
    displayName: true,
  });
  const description = readOptionalString(input, "description");
  const visibility = parseVisibility(input.visibility);
  const baseImage = validateSingleLineInput(input.baseImage, "baseImage", {
    maxLength: MAX_METADATA_FIELD_CHARS,
  });
  const refreshEnabled = readOptionalBoolean(input, "refreshEnabled");
  const repos = parseRepos(input.repos);
  const envVarDeletes = parseEnvVarDeletes(input.envVarDeletes);
  const tags = parseTagMap(input.tags);
  const spaceId = validateOptionalId(input.spaceId, "spaceId");
  if (
    sandboxProviderId === undefined &&
    displayName === undefined &&
    description === undefined &&
    visibility === undefined &&
    baseImage === undefined &&
    refreshEnabled === undefined &&
    repos === undefined &&
    (envVarDeletes === undefined || envVarDeletes.length === 0) &&
    tags === undefined &&
    spaceId === undefined
  ) {
    throw new Error("Invalid update_base_image: specify at least one field to update.");
  }
  const currentRes = await getEnvironment(transport, { baseImageId: imageId }, signal);
  const current = currentRes.baseImage;
  const expectedResourceVersion = resolveExpectedResourceVersion(
    suppliedRv,
    current?.resourceVersion,
    "resourceVersion",
  );
  const header = envVarDeletes ? formatEnvVarDeletesWarning(envVarDeletes) : undefined;
  const fields = buildUpdateBaseImageFields(imageId, expectedResourceVersion, current, {
    displayName,
    description,
    visibility,
    sandboxProviderId,
    baseImage,
    refreshEnabled,
    repos,
    envVarDeletes,
    tags,
    spaceId,
  });
  return preparedMutation({
    prompt: { actionLabel: "Update Cosmos Base Image", fields, ...(header ? { header } : {}) },
    ambiguousNote: "the remote action may already have taken effect",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "base_image",
      image: await updateBaseImage(transport, {
        imageId,
        expectedResourceVersion,
        sandboxProviderId,
        displayName,
        description,
        visibility,
        baseImage,
        refreshEnabled,
        repos,
        envVarDeletes,
        tags,
        spaceId,
        signal: opSignal,
      }),
    }),
  });
}

function prepareDuplicateBaseImage({ input, transport }: EnvPrepareArgs): EnvPrepareOutcome {
  assertAllowedKeys(input, MANAGE_ENV_DUPLICATE_IMAGE_KEYS, "duplicate_base_image");
  const sourceImageId = validateRequiredId(input.sourceImageId, "sourceImageId");
  const newDisplayName = validateSingleLineInput(input.newDisplayName, "newDisplayName", {
    required: true,
    maxLength: MAX_METADATA_FIELD_CHARS,
    displayName: true,
  });
  const visibility = parseVisibility(input.visibility);
  return preparedMutation({
    prompt: {
      actionLabel: "Duplicate Cosmos Base Image",
      fields: [
        { label: "Action", value: "duplicate_base_image", exact: true },
        { label: "Source Image ID", value: sourceImageId, exact: true },
        { label: "New Display Name", value: newDisplayName, exact: true },
        ...(visibility !== undefined
          ? [{ label: "Visibility", value: String(visibility), exact: true }]
          : []),
      ],
    },
    ambiguousNote: "the remote action may already have taken effect",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "base_image",
      image: await duplicateBaseImage(transport, {
        sourceImageId,
        newDisplayName,
        visibility,
        signal: opSignal,
      }),
    }),
  });
}

async function prepareRestoreBaseImage({
  input,
  transport,
  signal,
}: EnvPrepareArgs): Promise<EnvPrepareOutcome> {
  assertAllowedKeys(input, MANAGE_ENV_RESTORE_IMAGE_KEYS, "restore_base_image");
  const imageId = validateRequiredId(input.imageId, "imageId");
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "restore_base_image", exact: true },
    { label: "Image ID", value: imageId, exact: true },
  ];
  try {
    const env = await getEnvironment(transport, { baseImageId: imageId }, signal);
    const img = env.baseImage;
    fields.push(
      { label: "Display Name", value: img?.displayName ?? env.summary.displayName, exact: true },
      { label: "Status", value: img?.status ?? env.summary.status ?? "(unknown)", exact: true },
    );
    const targetRv = img?.resourceVersion;
    if (targetRv !== undefined) {
      fields.push({ label: "Resource Version", value: String(targetRv), exact: true });
      try {
        const ver = await getBaseImageVersion(transport, {
          imageId,
          resourceVersion: targetRv,
          signal,
        });
        fields.push(
          { label: "Version Change Type", value: ver.changeType, exact: true },
          { label: "Version Modified By", value: ver.modifiedBy, exact: true },
          ...(ver.modifiedAt !== undefined
            ? [{ label: "Version Modified At", value: ver.modifiedAt, exact: true }]
            : []),
        );
      } catch (err) {
        if (signal.aborted) throw err;
        fields.push({ label: "Version Details", value: LOOKUP_UNAVAILABLE });
      }
    }
  } catch (err) {
    if (signal.aborted) throw err;
    fields.push({ label: "Metadata Lookup", value: LOOKUP_UNAVAILABLE });
  }
  return preparedMutation({
    prompt: { actionLabel: "Restore Cosmos Base Image", fields },
    ambiguousNote: "the remote action may already have taken effect",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "base_image",
      image: await restoreBaseImage(transport, imageId, opSignal),
    }),
  });
}

function prepareRebuildBaseImage({ input, transport }: EnvPrepareArgs): EnvPrepareOutcome {
  assertAllowedKeys(input, MANAGE_ENV_REBUILD_IMAGE_KEYS, "rebuild_base_image");
  const sync = readOptionalBoolean(input, "sync") ?? false;
  const imageId = validateRequiredId(input.imageId, "imageId");
  const provisionScript = readOptionalString(input, "provisionScript");
  const vmStartupScript = readOptionalString(input, "vmStartupScript");
  const baseImageRef = validateSingleLineInput(input.baseImageRef, "baseImageRef", {
    maxLength: MAX_METADATA_FIELD_CHARS,
  });
  const useDefaultScripts = readOptionalBoolean(input, "useDefaultScripts");
  const registryCredentialName = validateSingleLineInput(
    input.registryCredentialName,
    "registryCredentialName",
    { maxLength: MAX_METADATA_FIELD_CHARS },
  );
  const suppliedIdempotencyKey = parseOptionalEnvIdempotencyKey(input.idempotencyKey);
  if (sync && (suppliedIdempotencyKey !== undefined || registryCredentialName !== undefined)) {
    throw new Error(
      "Invalid rebuild_base_image: idempotencyKey and registryCredentialName are only supported when sync is false.",
    );
  }
  if (!sync && useDefaultScripts !== undefined) {
    throw new Error(
      "Invalid rebuild_base_image: useDefaultScripts is only supported when sync is true.",
    );
  }
  const idempotencyKey = sync ? undefined : (suppliedIdempotencyKey ?? randomUUID());
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "rebuild_base_image", exact: true },
    { label: "Mode", value: sync ? "sync" : "async (/start)", exact: true },
    { label: "Image ID", value: imageId, exact: true },
    ...(baseImageRef !== undefined
      ? [{ label: "Base Image Ref", value: baseImageRef, exact: true }]
      : []),
    ...(useDefaultScripts !== undefined
      ? [{ label: "Use Default Scripts", value: String(useDefaultScripts), exact: true }]
      : []),
    ...(registryCredentialName !== undefined
      ? [{ label: "Registry Credential", value: registryCredentialName, exact: true }]
      : []),
    ...(idempotencyKey !== undefined
      ? [{ label: "Idempotency Key", value: idempotencyKey, exact: true }]
      : []),
    ...(provisionScript !== undefined
      ? scriptApprovalFields("Provision Script", provisionScript)
      : []),
    ...(vmStartupScript !== undefined
      ? scriptApprovalFields("VM Startup Script", vmStartupScript)
      : []),
  ];
  return preparedMutation({
    prompt: {
      actionLabel: "Rebuild Cosmos Base Image",
      header: "WARNING: Rebuilding executes the displayed scripts inside a cloud build VM.",
      fields,
    },
    ambiguousNote: buildAmbiguousNote(
      "the remote action may already have taken effect",
      "rebuild_base_image",
      idempotencyKey,
    ),
    dispatch: async (_freshSettings, opSignal) => {
      if (sync) {
        const res = await rebuildBaseImage(transport, {
          imageId,
          provisionScript,
          vmStartupScript,
          baseImageRef,
          useDefaultScripts,
          signal: opSignal,
        });
        return { kind: "rebuild_sync", modalImageId: res.modalImageId, updatedAt: res.updatedAt };
      }
      const started = await startRebuildBaseImage(transport, {
        environmentId: imageId,
        idempotencyKey,
        provisionScript,
        vmStartupScript,
        baseImageRef,
        registryCredentialName,
        signal: opSignal,
      });
      return {
        kind: "operation",
        operation: started.operation,
        idempotencyKey: started.idempotencyKey,
      };
    },
  });
}

function prepareRefreshBaseImage({ input, transport }: EnvPrepareArgs): EnvPrepareOutcome {
  assertAllowedKeys(input, MANAGE_ENV_REFRESH_IMAGE_KEYS, "refresh_base_image");
  const sync = readOptionalBoolean(input, "sync") ?? false;
  const imageId = validateRequiredId(input.imageId, "imageId");
  const suppliedIdempotencyKey = parseOptionalEnvIdempotencyKey(input.idempotencyKey);
  if (sync && suppliedIdempotencyKey !== undefined) {
    throw new Error(
      "Invalid refresh_base_image: idempotencyKey is only supported when sync is false.",
    );
  }
  const idempotencyKey = sync ? undefined : (suppliedIdempotencyKey ?? randomUUID());
  return preparedMutation({
    prompt: {
      actionLabel: "Refresh Cosmos Base Image",
      fields: [
        { label: "Action", value: "refresh_base_image", exact: true },
        { label: "Mode", value: sync ? "sync" : "async (/start)", exact: true },
        { label: "Image ID", value: imageId, exact: true },
        ...(idempotencyKey !== undefined
          ? [{ label: "Idempotency Key", value: idempotencyKey, exact: true }]
          : []),
      ],
    },
    ambiguousNote: buildAmbiguousNote(
      "the remote action may already have taken effect",
      "refresh_base_image",
      idempotencyKey,
    ),
    dispatch: async (_freshSettings, opSignal) => {
      if (sync) {
        await refreshBaseImage(transport, imageId, opSignal);
        return { kind: "refresh_sync", imageId };
      }
      const started = await startRefreshBaseImage(transport, {
        environmentId: imageId,
        idempotencyKey,
        signal: opSignal,
      });
      return {
        kind: "operation",
        operation: started.operation,
        idempotencyKey: started.idempotencyKey,
      };
    },
  });
}

function prepareUpdateSnapshot({ input, transport }: EnvPrepareArgs): EnvPrepareOutcome {
  assertAllowedKeys(input, MANAGE_ENV_UPDATE_SNAPSHOT_KEYS, "update_snapshot");
  const sync = readOptionalBoolean(input, "sync") ?? false;
  const environmentId = validateRequiredId(input.environmentId, "environmentId");
  const script = parseNonEmptyScript(input.script, "script");
  const expectedCurrentVersion = validateSingleLineInput(
    input.expectedCurrentVersion,
    "expectedCurrentVersion",
    { required: true, maxLength: MAX_RESOURCE_ID_CHARS },
  );
  const idempotencyKey = parseOptionalEnvIdempotencyKey(input.idempotencyKey) ?? randomUUID();
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "update_snapshot", exact: true },
    { label: "Mode", value: sync ? "sync" : "async (/start)", exact: true },
    { label: "Environment ID", value: environmentId, exact: true },
    { label: "Expected Current Version", value: expectedCurrentVersion, exact: true },
    { label: "Idempotency Key", value: idempotencyKey, exact: true },
    ...scriptApprovalFields("Script", script),
  ];
  return preparedMutation({
    prompt: {
      actionLabel: "Update Cosmos Environment Snapshot",
      header: "WARNING: Updating a snapshot executes the displayed script inside the cloud VM.",
      fields,
    },
    ambiguousNote: buildAmbiguousNote(
      "the remote action may already have taken effect",
      "update_snapshot",
      idempotencyKey,
    ),
    dispatch: async (_freshSettings, opSignal) => {
      if (sync) {
        const res = await updateEnvironmentSnapshot(transport, {
          environmentId,
          script,
          expectedCurrentVersion,
          idempotencyKey,
          signal: opSignal,
        });
        return {
          kind: "snapshot_sync",
          modalImageId: res.modalImageId,
          version: res.version,
          idempotencyKey: res.idempotencyKey,
        };
      }
      const started = await startUpdateEnvironmentSnapshot(transport, {
        environmentId,
        script,
        expectedCurrentVersion,
        idempotencyKey,
        signal: opSignal,
      });
      return {
        kind: "operation",
        operation: started.operation,
        idempotencyKey: started.idempotencyKey,
      };
    },
  });
}

async function prepareReconcileRepositories({
  input,
  transport,
  signal,
}: EnvPrepareArgs): Promise<EnvPrepareOutcome> {
  assertAllowedKeys(input, MANAGE_ENV_RECONCILE_REPOS_KEYS, "reconcile_repositories");
  const environmentId = validateRequiredId(input.environmentId, "environmentId");
  const suppliedRv = parseOptionalResourceVersion(
    input.expectedResourceVersion,
    "expectedResourceVersion",
  );
  const expectedCurrentVersion = validateSingleLineInput(
    input.expectedCurrentVersion,
    "expectedCurrentVersion",
    { maxLength: MAX_RESOURCE_ID_CHARS },
  );
  const idempotencyKey = parseOptionalEnvIdempotencyKey(input.idempotencyKey) ?? randomUUID();
  const patch = {
    sandboxProviderId: validateOptionalId(input.sandboxProviderId, "sandboxProviderId"),
    displayName: validateSingleLineInput(input.displayName, "displayName", {
      maxLength: MAX_METADATA_FIELD_CHARS,
      displayName: true,
    }),
    description: readOptionalString(input, "description"),
    visibility: parseVisibility(input.visibility),
    baseImage: validateSingleLineInput(input.baseImage, "baseImage", {
      maxLength: MAX_METADATA_FIELD_CHARS,
    }),
    refreshEnabled: readOptionalBoolean(input, "refreshEnabled"),
    repos: parseRepos(input.repos),
    envVarDeletes: parseEnvVarDeletes(input.envVarDeletes),
    tags: parseTagMap(input.tags),
    spaceId: validateOptionalId(input.spaceId, "spaceId"),
  };
  const currentRes = await getEnvironment(transport, { baseImageId: environmentId }, signal);
  const current = currentRes.baseImage;
  const expectedResourceVersion = resolveExpectedResourceVersion(
    suppliedRv,
    current?.resourceVersion,
    "resourceVersion",
  );
  const header = patch.envVarDeletes ? formatEnvVarDeletesWarning(patch.envVarDeletes) : undefined;
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "reconcile_repositories", exact: true },
    { label: "Environment ID", value: environmentId, exact: true },
    { label: "Expected Resource Version", value: String(expectedResourceVersion), exact: true },
    ...(expectedCurrentVersion !== undefined
      ? [{ label: "Expected Current Version", value: expectedCurrentVersion, exact: true }]
      : []),
    { label: "Idempotency Key", value: idempotencyKey, exact: true },
    ...buildOptionalBaseImageFields(patch),
    { label: "Current Repos", value: "", kind: "json" as const, json: current?.repos ?? [] },
    ...(patch.repos !== undefined
      ? [{ label: "New Repos", value: "", kind: "json" as const, json: patch.repos }]
      : []),
    {
      label: "Current Env Var Names",
      value: "",
      kind: "json" as const,
      json: current?.envVarNames ?? [],
    },
    ...(patch.envVarDeletes !== undefined && patch.envVarDeletes.length > 0
      ? [
          {
            label: "Delete Env Var Names",
            value: "",
            kind: "json" as const,
            json: patch.envVarDeletes,
          },
        ]
      : []),
  ];
  return preparedMutation({
    prompt: {
      actionLabel: "Reconcile Cosmos Base Image Repositories",
      fields,
      ...(header ? { header } : {}),
    },
    ambiguousNote: buildAmbiguousNote(
      "the remote action may already have taken effect",
      "reconcile_repositories",
      idempotencyKey,
      expectedResourceVersion,
    ),
    dispatch: async (_freshSettings, opSignal) => {
      const started = await startReconcileBaseImageRepositories(transport, {
        environmentId,
        expectedResourceVersion,
        expectedCurrentVersion,
        idempotencyKey,
        ...patch,
        signal: opSignal,
      });
      return {
        kind: "operation",
        operation: started.operation,
        idempotencyKey: started.idempotencyKey,
      };
    },
  });
}

async function prepareCancelOperation({
  input,
  transport,
  signal,
}: EnvPrepareArgs): Promise<EnvPrepareOutcome> {
  assertAllowedKeys(input, MANAGE_ENV_CANCEL_OP_KEYS, "cancel_operation");
  const operationId = validateRequiredId(input.operationId, "operationId");
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "cancel_operation", exact: true },
    { label: "Operation ID", value: operationId, exact: true },
  ];
  try {
    const op = await getEnvironmentOperation(transport, operationId, signal);
    fields.push(
      { label: "Environment ID", value: op.environmentId, exact: true },
      { label: "Operation Type", value: op.operationType, exact: true },
      { label: "State", value: op.state, exact: true },
      { label: "Phase", value: op.phase, exact: true },
      ...(op.createdAt !== undefined
        ? [{ label: "Created At", value: op.createdAt, exact: true }]
        : []),
      ...(op.updatedAt !== undefined
        ? [{ label: "Updated At", value: op.updatedAt, exact: true }]
        : []),
    );
  } catch (err) {
    if (signal.aborted) throw err;
    if (err instanceof CosmosApiError && err.status === 404) {
      return cancelledMutation(`Environment operation "${operationId}" was not found.`);
    }
    fields.push({ label: "Metadata Lookup", value: LOOKUP_UNAVAILABLE });
  }
  return preparedMutation({
    prompt: { actionLabel: "Cancel Cosmos Environment Operation", fields },
    ambiguousNote: "the remote action may already have taken effect",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "operation",
      operation: await cancelEnvironmentOperation(transport, operationId, opSignal),
    }),
  });
}

function prepareCreatePool({ input, transport }: EnvPrepareArgs): EnvPrepareOutcome {
  assertAllowedKeys(input, MANAGE_ENV_CREATE_POOL_KEYS, "create_pool");
  const displayName = validateSingleLineInput(input.displayName, "displayName", {
    required: true,
    maxLength: MAX_METADATA_FIELD_CHARS,
    displayName: true,
  });
  const description = readOptionalString(input, "description");
  const visibility = parseVisibility(input.visibility);
  const { connectorUserId, connectorServiceAccount } = parseConnectorXor(input);
  const workspaceIsolationPolicy = parseWorkspaceIsolation(input.workspaceIsolationPolicy);
  const spaceId = validateOptionalId(input.spaceId, "spaceId");
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "create_pool", exact: true },
    { label: "Display Name", value: displayName, exact: true },
    ...(description !== undefined
      ? [{ label: "Description", value: description, kind: "payload" as const }]
      : []),
    ...(visibility !== undefined
      ? [{ label: "Visibility", value: String(visibility), exact: true }]
      : []),
    ...(connectorUserId !== undefined
      ? [{ label: "Connector User ID", value: connectorUserId, exact: true }]
      : []),
    ...(connectorServiceAccount !== undefined
      ? [{ label: "Connector Service Account", value: connectorServiceAccount, exact: true }]
      : []),
    ...(workspaceIsolationPolicy !== undefined
      ? [{ label: "Workspace Isolation", value: workspaceIsolationPolicy, exact: true }]
      : []),
    ...(spaceId !== undefined ? [{ label: "Space ID", value: spaceId, exact: true }] : []),
  ];
  return preparedMutation({
    prompt: { actionLabel: "Create Cosmos Daemon Pool", fields },
    ambiguousNote: "the remote action may already have taken effect",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "pool",
      pool: await createPool(transport, {
        displayName,
        description,
        visibility,
        connectorUserId,
        connectorServiceAccount,
        workspaceIsolationPolicy,
        spaceId,
        signal: opSignal,
      }),
    }),
  });
}

function buildUpdatePoolFields(
  poolId: string,
  expectedResourceVersion: string | number,
  current: CosmosDaemonPool | undefined,
  patch: {
    displayName?: string;
    description?: string;
    visibility?: CosmosBaseImageVisibility | 1 | 2;
    connectorUserId?: string;
    connectorServiceAccount?: string;
    workspaceIsolationPolicy?: CosmosPoolWorkspaceIsolation;
    spaceId?: string;
  },
): ApprovalPromptField[] {
  const currentConnector = current?.daemonConnectorUserId
    ? `user:${current.daemonConnectorUserId}`
    : current?.daemonConnectorServiceAccountName
      ? `serviceAccount:${current.daemonConnectorServiceAccountName}`
      : "(none)";
  return [
    { label: "Action", value: "update_pool", exact: true },
    { label: "Pool ID", value: poolId, exact: true },
    { label: "Expected Resource Version", value: String(expectedResourceVersion), exact: true },
    ...(patch.displayName !== undefined
      ? [
          {
            label: "Current Display Name",
            value: current?.displayName ?? "(unknown)",
            exact: true,
          },
          { label: "New Display Name", value: patch.displayName, exact: true },
        ]
      : []),
    ...(patch.description !== undefined
      ? [
          {
            label: "Current Description",
            value: current?.description ?? "(none)",
            kind: "payload" as const,
            existingValue: true,
          },
          { label: "New Description", value: patch.description, kind: "payload" as const },
        ]
      : []),
    ...(patch.visibility !== undefined
      ? [
          { label: "Current Visibility", value: current?.visibility ?? "(unknown)", exact: true },
          { label: "New Visibility", value: String(patch.visibility), exact: true },
        ]
      : []),
    ...(patch.connectorUserId !== undefined
      ? [
          { label: "Current Connector", value: currentConnector, exact: true },
          { label: "New Connector", value: `user:${patch.connectorUserId}`, exact: true },
        ]
      : []),
    ...(patch.connectorServiceAccount !== undefined
      ? [
          { label: "Current Connector", value: currentConnector, exact: true },
          {
            label: "New Connector",
            value: `serviceAccount:${patch.connectorServiceAccount}`,
            exact: true,
          },
        ]
      : []),
    ...(patch.workspaceIsolationPolicy !== undefined
      ? [
          {
            label: "Current Workspace Isolation",
            value: current?.workspaceIsolation ?? "unspecified",
            exact: true,
          },
          { label: "New Workspace Isolation", value: patch.workspaceIsolationPolicy, exact: true },
        ]
      : []),
    ...(patch.spaceId !== undefined
      ? [
          { label: "Current Space ID", value: current?.spaceId ?? "(none)", exact: true },
          { label: "New Space ID", value: patch.spaceId, exact: true },
        ]
      : []),
  ];
}

async function prepareUpdatePool({
  input,
  transport,
  signal,
}: EnvPrepareArgs): Promise<EnvPrepareOutcome> {
  assertAllowedKeys(input, MANAGE_ENV_UPDATE_POOL_KEYS, "update_pool");
  const poolId = validateRequiredId(input.poolId, "poolId");
  const suppliedRv = parseOptionalResourceVersion(
    input.expectedResourceVersion,
    "expectedResourceVersion",
  );
  const patch = {
    displayName: validateSingleLineInput(input.displayName, "displayName", {
      maxLength: MAX_METADATA_FIELD_CHARS,
      displayName: true,
    }),
    description: readOptionalString(input, "description"),
    visibility: parseVisibility(input.visibility),
    ...parseConnectorXor(input),
    workspaceIsolationPolicy: parseWorkspaceIsolation(input.workspaceIsolationPolicy),
    spaceId: validateOptionalId(input.spaceId, "spaceId"),
  };
  if (
    patch.displayName === undefined &&
    patch.description === undefined &&
    patch.visibility === undefined &&
    patch.connectorUserId === undefined &&
    patch.connectorServiceAccount === undefined &&
    patch.workspaceIsolationPolicy === undefined &&
    patch.spaceId === undefined
  ) {
    throw new Error("Invalid update_pool: specify at least one field to update.");
  }
  const currentRes = await getEnvironment(transport, { daemonPoolId: poolId }, signal);
  const expectedResourceVersion = resolveExpectedResourceVersion(
    suppliedRv,
    currentRes.pool?.resourceVersion,
    "resourceVersion",
  );
  return preparedMutation({
    prompt: {
      actionLabel: "Update Cosmos Daemon Pool",
      fields: buildUpdatePoolFields(poolId, expectedResourceVersion, currentRes.pool, patch),
    },
    ambiguousNote: "the remote action may already have taken effect",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "pool",
      pool: await updatePool(transport, {
        poolId,
        expectedResourceVersion,
        ...patch,
        signal: opSignal,
      }),
    }),
  });
}

/**
 * Shared mutation spec for base images, snapshots, repository reconciliation, operations, and daemon pools.
 * Rejects redaction/secret placeholders (including env secrets) before dispatch and discloses
 * script SHA-256 digests and sizes in approval prompts.
 */
export const manageEnvironmentMutationSpec: CosmosMutationSpec<
  Record<string, unknown>,
  ManageEnvironmentResult
> = {
  channel: "shared",
  actionLabel: "Manage Cosmos Environment",
  prepare: async (args) => {
    assertNoRedactionOrSecretPlaceholders(args.input, "params", { forbidEnvSecrets: true });
    const action = readOptionalString(args.input, "action");
    switch (action) {
      case "create_base_image":
        return prepareCreateBaseImage(args);
      case "update_base_image":
        return prepareUpdateBaseImage(args);
      case "duplicate_base_image":
        return prepareDuplicateBaseImage(args);
      case "restore_base_image":
        return prepareRestoreBaseImage(args);
      case "rebuild_base_image":
        return prepareRebuildBaseImage(args);
      case "refresh_base_image":
        return prepareRefreshBaseImage(args);
      case "update_snapshot":
        return prepareUpdateSnapshot(args);
      case "reconcile_repositories":
        return prepareReconcileRepositories(args);
      case "cancel_operation":
        return prepareCancelOperation(args);
      case "create_pool":
        return prepareCreatePool(args);
      case "update_pool":
        return prepareUpdatePool(args);
      case undefined:
      default:
        throw new Error(
          'Invalid action: expected "create_base_image", "update_base_image", "duplicate_base_image", "restore_base_image", "rebuild_base_image", "refresh_base_image", "update_snapshot", "reconcile_repositories", "cancel_operation", "create_pool", or "update_pool".',
        );
    }
  },
};

// --- Tunnel Mutation Preflight Handlers ---

function prepareOpenTunnel({ input, transport }: TunnelPrepareArgs): TunnelPrepareOutcome {
  assertAllowedKeys(input, TUNNEL_OPEN_KEYS, "open");
  const agentId = validateRequiredId(input.agentId, "agentId");
  const localPort = parsePort(input.localPort);
  const rawHost =
    input.localHost !== undefined ? readOptionalString(input, "localHost") : undefined;
  const localHost =
    rawHost !== undefined
      ? validateLoopbackTunnelHost(rawHost, "/cloud-tunnels/tunnels/open")
      : "127.0.0.1";
  const hostPort = localHost.includes(":")
    ? `[${localHost}]:${localPort}`
    : `${localHost}:${localPort}`;
  const label = validateSingleLineInput(input.label, "label", {
    maxLength: MAX_METADATA_FIELD_CHARS,
  });
  const activate = readOptionalBoolean(input, "activate") ?? true;
  return preparedMutation({
    prompt: {
      actionLabel: "Open Cosmos Poseidon Tunnel",
      header: `NETWORK EXPOSURE: exposes loopback port ${hostPort} on the cloud agent VM through a tunnel host.`,
      fields: [
        { label: "Action", value: "open", exact: true },
        { label: "Agent ID", value: agentId, exact: true },
        { label: "VM Loopback Host", value: localHost, exact: true },
        { label: "VM Port", value: String(localPort), exact: true },
        ...(label !== undefined ? [{ label: "Label", value: label, exact: true }] : []),
        { label: "Activate", value: String(activate), exact: true },
      ],
    },
    ambiguousNote: "the tunnel may already be open",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "opened",
      tunnel: await openTunnel(transport, {
        agentId,
        localPort,
        localHost,
        label,
        activate,
        signal: opSignal,
      }),
    }),
  });
}

function prepareCloseTunnel({ input, transport }: TunnelPrepareArgs): TunnelPrepareOutcome {
  assertAllowedKeys(input, TUNNEL_CLOSE_KEYS, "close");
  const tunnelId = validateRequiredId(input.tunnelId, "tunnelId");
  const reason = validateSingleLineInput(input.reason, "reason", {
    maxLength: MAX_METADATA_FIELD_CHARS,
  });
  return preparedMutation({
    prompt: {
      actionLabel: "Close Cosmos Poseidon Tunnel",
      header:
        "NETWORK EXPOSURE: Closing a Poseidon tunnel terminates active forwarded connections.",
      fields: [
        { label: "Action", value: "close", exact: true },
        { label: "Tunnel ID", value: tunnelId, exact: true },
        ...(reason !== undefined
          ? [{ label: "Reason", value: reason, kind: "payload" as const }]
          : []),
      ],
    },
    ambiguousNote: "the tunnel may already be closed",
    dispatch: async (_freshSettings, opSignal) => {
      const res = await closeTunnel(transport, { tunnelId, reason, signal: opSignal });
      return { kind: "closed", tunnelId, ...(res.tunnel ? { tunnel: res.tunnel } : {}) };
    },
  });
}

/** Shared mutation spec for opening and closing loopback-restricted Poseidon tunnels. */
export const manageTunnelMutationSpec: CosmosMutationSpec<
  Record<string, unknown>,
  ManageTunnelResult
> = {
  channel: "shared",
  actionLabel: "Manage Cosmos Tunnel",
  prepare: (args) => {
    const action = readOptionalString(args.input, "action");
    switch (action) {
      case "open":
        return Promise.resolve(prepareOpenTunnel(args));
      case "close":
        return Promise.resolve(prepareCloseTunnel(args));
      case undefined:
      default:
        throw new Error('Invalid action: expected "open" or "close".');
    }
  },
};

// --- Network X.509 / JWKS / Live-Row Disclosure Helpers (S3-8) ---

function parseX509CertificateFields(certificatePem: string): ApprovalPromptField[] | undefined {
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(certificatePem);
  } catch {
    return undefined;
  }
  return [
    { label: "Certificate Subject", value: cleanOneLine(cert.subject, "(empty)"), exact: true },
    { label: "Certificate Issuer", value: cleanOneLine(cert.issuer, "(empty)"), exact: true },
    {
      label: "Certificate Valid From",
      value: cleanOneLine(cert.validFrom, "(unknown)"),
      exact: true,
    },
    { label: "Certificate Valid To", value: cleanOneLine(cert.validTo, "(unknown)"), exact: true },
    {
      label: "Certificate SHA-256",
      value: cleanOneLine(cert.fingerprint256, "(unknown)"),
      exact: true,
    },
  ];
}

function parseJwksDisclosureFields(jwksJson: string): ApprovalPromptField[] | string {
  const parsed: unknown = JSON.parse(jwksJson);
  const keys =
    isPlainObject(parsed) && Array.isArray(parsed.keys)
      ? parsed.keys.filter((k): k is Record<string, unknown> => isPlainObject(k))
      : [];
  if (keys.length > MAX_DISCLOSED_JWKS_KEYS) {
    return `Invalid jwksJson: contains ${keys.length} keys; at most ${MAX_DISCLOSED_JWKS_KEYS} keys can be reviewed and submitted per approval.`;
  }
  const summaries = keys.map((key, idx) => {
    const parts = [
      typeof key.kid === "string" ? `kid=${cleanOneLine(key.kid, "(empty)", 64)}` : "kid=(none)",
      typeof key.kty === "string" ? `kty=${cleanOneLine(key.kty, "(empty)", 32)}` : "kty=(none)",
      typeof key.alg === "string" ? `alg=${cleanOneLine(key.alg, "(empty)", 32)}` : "alg=(none)",
      typeof key.use === "string" ? `use=${cleanOneLine(key.use, "(empty)", 32)}` : "use=(none)",
    ];
    return `#${idx + 1}: ${parts.join(" ")}`;
  });
  return [
    { label: "JWKS SHA-256", value: sha256Hex(jwksJson), exact: true },
    { label: "JWKS Bytes", value: String(Buffer.byteLength(jwksJson, "utf8")), exact: true },
    { label: "JWKS Key Count", value: String(keys.length), exact: true },
    ...(summaries.length > 0
      ? [{ label: "JWKS Keys", value: "", kind: "json" as const, json: summaries }]
      : []),
  ];
}

async function resolveCaRowFields(
  args: NetworkPrepareArgs,
  tunnelId: string,
  fingerprint: string,
): Promise<ApprovalPromptField[]> {
  try {
    const current = await getPrivateNetwork(args.transport, tunnelId, args.signal);
    const matched = current.cas.find((ca) => ca.fingerprint === fingerprint);
    const fields: ApprovalPromptField[] = [
      { label: "Network Name", value: current.network.name, exact: true },
    ];
    if (!matched) {
      fields.push({ label: "CA Record", value: "(not found in current CA list)" });
      return fields;
    }
    fields.push(
      ...(matched.status !== undefined
        ? [{ label: "CA Status", value: matched.status, exact: true }]
        : []),
      ...(matched.subject !== undefined
        ? [{ label: "CA Subject", value: matched.subject, exact: true }]
        : []),
      ...(matched.issuer !== undefined
        ? [{ label: "CA Issuer", value: matched.issuer, exact: true }]
        : []),
      ...(matched.notBefore !== undefined
        ? [{ label: "CA Valid From", value: matched.notBefore, exact: true }]
        : []),
      ...(matched.notAfter !== undefined
        ? [{ label: "CA Valid To", value: matched.notAfter, exact: true }]
        : []),
    );
    return fields;
  } catch (err) {
    if (args.signal.aborted) throw err;
    return [{ label: "CA Record", value: LOOKUP_UNAVAILABLE }];
  }
}

async function resolveServerCertNetworkFields(
  args: NetworkPrepareArgs,
  tunnelId: string,
): Promise<ApprovalPromptField[]> {
  try {
    const current = await getPrivateNetwork(args.transport, tunnelId, args.signal);
    return [
      { label: "Network Name", value: current.network.name, exact: true },
      ...(current.network.status !== undefined
        ? [{ label: "Network Status", value: current.network.status, exact: true }]
        : []),
    ];
  } catch (err) {
    if (args.signal.aborted) throw err;
    return [{ label: "Network Metadata", value: LOOKUP_UNAVAILABLE }];
  }
}

async function resolveInstallTokenRowFields(
  args: NetworkPrepareArgs,
  tunnelId: string,
  tokenId: string,
): Promise<ApprovalPromptField[]> {
  const fields: ApprovalPromptField[] = [];
  try {
    const current = await getPrivateNetwork(args.transport, tunnelId, args.signal);
    fields.push({ label: "Network Name", value: current.network.name, exact: true });
  } catch (err) {
    if (args.signal.aborted) throw err;
    fields.push({ label: "Network Name", value: LOOKUP_UNAVAILABLE });
  }
  try {
    const listed = await listPrivateNetworkInstallTokens(args.transport, tunnelId, args.signal);
    const matched = listed.tokens.find((tok) => tok.tokenId === tokenId);
    if (!matched) {
      fields.push({ label: "Token Record", value: "(not found in current token list)" });
      return fields;
    }
    fields.push(
      ...(matched.status !== undefined
        ? [{ label: "Token Status", value: matched.status, exact: true }]
        : []),
      ...(matched.createdAt !== undefined
        ? [{ label: "Created At", value: matched.createdAt, exact: true }]
        : []),
      ...(matched.expiresAt !== undefined
        ? [{ label: "Expires At", value: matched.expiresAt, exact: true }]
        : []),
      ...(matched.usedAt !== undefined
        ? [{ label: "Used At", value: matched.usedAt, exact: true }]
        : []),
      ...(matched.createdBy !== undefined
        ? [{ label: "Created By", value: matched.createdBy, exact: true }]
        : []),
    );
    return fields;
  } catch (err) {
    if (args.signal.aborted) throw err;
    fields.push({ label: "Token Record", value: LOOKUP_UNAVAILABLE });
    return fields;
  }
}

async function resolveFederationRuleRowFields(
  args: NetworkPrepareArgs,
  tunnelId: string,
  ruleId: string,
): Promise<ApprovalPromptField[]> {
  try {
    const current = await getPrivateNetwork(args.transport, tunnelId, args.signal);
    const matched = current.federationRules.find((rule) => rule.ruleId === ruleId);
    const fields: ApprovalPromptField[] = [
      { label: "Network Name", value: current.network.name, exact: true },
    ];
    if (!matched) {
      fields.push({ label: "Rule Record", value: "(not found in current federation rules)" });
      return fields;
    }
    fields.push(
      { label: "Rule Issuer", value: matched.issuer, exact: true },
      { label: "Rule Subject", value: matched.subject, exact: true },
      { label: "Has JWKS", value: String(matched.hasJwks), exact: true },
      ...(matched.createdAt !== undefined
        ? [{ label: "Created At", value: matched.createdAt, exact: true }]
        : []),
    );
    return fields;
  } catch (err) {
    if (args.signal.aborted) throw err;
    return [{ label: "Rule Record", value: LOOKUP_UNAVAILABLE }];
  }
}

// --- Network Mutation Preflight Handlers ---

const NET_CERT_FP_ACTIONS: Readonly<
  Record<
    "approve_ca" | "revoke_ca" | "revoke_server_cert",
    {
      readonly invoke: typeof approvePrivateNetworkCa;
      readonly title: string;
      readonly fingerprintLabel: string;
      readonly header: string;
      readonly pastState: string;
    }
  >
> = {
  approve_ca: {
    invoke: approvePrivateNetworkCa,
    title: "Approve Cosmos Private Network CA",
    fingerprintLabel: "CA Fingerprint",
    header:
      "NETWORK SECURITY: Approving this CA certificate trusts certificates it signs on this private network.",
    pastState: "the CA may already be approved",
  },
  revoke_ca: {
    invoke: revokePrivateNetworkCa,
    title: "Revoke Cosmos Private Network CA",
    fingerprintLabel: "CA Fingerprint",
    header:
      "NETWORK SECURITY: Revoking this CA distrusts certificates signed by it on this private network.",
    pastState: "the CA may already be revoked",
  },
  revoke_server_cert: {
    invoke: revokePrivateNetworkServerCert,
    title: "Revoke Cosmos Private Network Server Certificate",
    fingerprintLabel: "Server Cert Fingerprint",
    header:
      "NETWORK SECURITY: Revoking this server certificate immediately invalidates it for this private network.",
    pastState: "the certificate may already be revoked",
  },
};

function prepareCreateNetwork({ input, transport }: NetworkPrepareArgs): NetworkPrepareOutcome {
  assertAllowedKeys(input, NET_CREATE_KEYS, "create");
  const name = validateSingleLineInput(input.name, "name", {
    required: true,
    maxLength: MAX_METADATA_FIELD_CHARS,
    displayName: true,
  });
  const autoApproveCa = readOptionalBoolean(input, "autoApproveCa");
  const idempotencyKey = validateIdempotencyKey(
    input.idempotencyKey,
    "/cloud-networks/networks/create",
  );
  return preparedMutation({
    prompt: {
      actionLabel: "Create Cosmos Private Network",
      ...(autoApproveCa === true
        ? { header: "NETWORK SECURITY: auto-approves connector CAs without manual review" }
        : {}),
      fields: [
        { label: "Action", value: "create", exact: true },
        { label: "Name", value: name, exact: true },
        ...(autoApproveCa !== undefined
          ? [{ label: "Auto-Approve CA", value: String(autoApproveCa), exact: true }]
          : []),
        { label: "Idempotency Key", value: idempotencyKey, exact: true },
      ],
    },
    ambiguousNote: buildAmbiguousNote(
      "the network may already have been created",
      "create_network",
      idempotencyKey,
    ),
    dispatch: async (_freshSettings, opSignal) => {
      const res = await createPrivateNetwork(transport, {
        name,
        autoApproveCa,
        idempotencyKey,
        signal: opSignal,
      });
      return { kind: "network", network: res.network, idempotencyKey: res.idempotencyKey };
    },
  });
}

async function prepareUpdateNetwork({
  input,
  transport,
  signal,
}: NetworkPrepareArgs): Promise<NetworkPrepareOutcome> {
  assertAllowedKeys(input, NET_UPDATE_KEYS, "update");
  const tunnelId = validateRequiredId(input.tunnelId, "tunnelId");
  const name = validateSingleLineInput(input.name, "name", {
    maxLength: MAX_METADATA_FIELD_CHARS,
    displayName: true,
  });
  const autoApproveCa = readOptionalBoolean(input, "autoApproveCa");
  if (name === undefined && autoApproveCa === undefined) {
    throw new Error("Invalid update: specify at least one of name or autoApproveCa.");
  }
  const suppliedVersion =
    input.expectedVersion !== undefined
      ? requirePositiveSafeInt(
          input.expectedVersion,
          "expectedVersion",
          "/cloud-networks/networks/update",
        )
      : undefined;
  const current = await getPrivateNetwork(transport, tunnelId, signal);
  const expectedVersion = resolveExpectedVersion(
    suppliedVersion,
    current.network.version,
    "version",
  );
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "update", exact: true },
    { label: "Tunnel ID", value: tunnelId, exact: true },
    { label: "Expected Version", value: String(expectedVersion), exact: true },
    ...(name !== undefined
      ? [
          { label: "Current Name", value: current.network.name, exact: true },
          { label: "New Name", value: name, exact: true },
        ]
      : []),
    ...(autoApproveCa !== undefined
      ? [
          {
            label: "Current Auto-Approve CA",
            value: String(current.network.autoApproveCa ?? "unknown"),
            exact: true,
          },
          { label: "New Auto-Approve CA", value: String(autoApproveCa), exact: true },
        ]
      : []),
  ];
  return preparedMutation({
    prompt: {
      actionLabel: "Update Cosmos Private Network",
      ...(autoApproveCa === true
        ? { header: "NETWORK SECURITY: auto-approves connector CAs without manual review" }
        : {}),
      fields,
    },
    ambiguousNote: "the network may already have been updated",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "network",
      network: (
        await updatePrivateNetwork(transport, {
          tunnelId,
          expectedVersion,
          name,
          autoApproveCa,
          signal: opSignal,
        })
      ).network,
    }),
  });
}

async function prepareSetSourceCidrs({
  input,
  transport,
  signal,
}: NetworkPrepareArgs): Promise<NetworkPrepareOutcome> {
  assertAllowedKeys(input, NET_SET_CIDRS_KEYS, "set_source_cidrs");
  const tunnelId = validateRequiredId(input.tunnelId, "tunnelId");
  const endpoint = "/cloud-networks/networks/set-source-cidrs";
  const sourceCidrs = parseSourceCidrs(input.sourceCidrs, endpoint);
  const suppliedVersion =
    input.expectedVersion !== undefined
      ? requirePositiveSafeInt(input.expectedVersion, "expectedVersion", endpoint)
      : undefined;
  const current = await getPrivateNetwork(transport, tunnelId, signal);
  const expectedVersion = resolveExpectedVersion(
    suppliedVersion,
    current.network.version,
    "version",
  );
  return preparedMutation({
    prompt: {
      actionLabel: "Set Cosmos Private Network Source CIDRs",
      header:
        sourceCidrs.length === 0
          ? "NETWORK SECURITY: REMOVES ALL SOURCE IP RESTRICTIONS"
          : "NETWORK SECURITY: Changing source CIDRs modifies which IP ranges may connect to this private network.",
      fields: [
        { label: "Action", value: "set_source_cidrs", exact: true },
        { label: "Tunnel ID", value: tunnelId, exact: true },
        { label: "Network Name", value: current.network.name, exact: true },
        { label: "Expected Version", value: String(expectedVersion), exact: true },
        {
          label: "Current Source CIDRs",
          value: "",
          kind: "json",
          json: current.network.sourceCidrs,
        },
        { label: "New Source CIDRs", value: "", kind: "json", json: sourceCidrs },
      ],
    },
    ambiguousNote: "the network may already have been updated",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "network",
      network: (
        await setPrivateNetworkSourceCidrs(transport, {
          tunnelId,
          sourceCidrs,
          expectedVersion,
          signal: opSignal,
        })
      ).network,
    }),
  });
}

async function prepareRevokeInstallToken(args: NetworkPrepareArgs): Promise<NetworkPrepareOutcome> {
  assertAllowedKeys(args.input, NET_REVOKE_TOKEN_KEYS, "revoke_install_token");
  const tunnelId = validateRequiredId(args.input.tunnelId, "tunnelId");
  const tokenId = validateRequiredId(args.input.tokenId, "tokenId");
  const rowFields = await resolveInstallTokenRowFields(args, tunnelId, tokenId);
  return preparedMutation({
    prompt: {
      actionLabel: "Revoke Cosmos Private Network Install Token",
      header:
        "NETWORK SECURITY: Revoking an install token permanently disables its use for connector enrollment.",
      fields: [
        { label: "Action", value: "revoke_install_token", exact: true },
        { label: "Tunnel ID", value: tunnelId, exact: true },
        { label: "Token ID", value: tokenId, exact: true },
        ...rowFields,
      ],
    },
    ambiguousNote: "the token may already be revoked",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "ack",
      ack: await revokePrivateNetworkInstallToken(args.transport, {
        tunnelId,
        tokenId,
        signal: opSignal,
      }),
    }),
  });
}

function prepareRegisterCa({ input, transport }: NetworkPrepareArgs): NetworkPrepareOutcome {
  assertAllowedKeys(input, NET_REGISTER_CA_KEYS, "register_ca");
  const tunnelId = validateRequiredId(input.tunnelId, "tunnelId");
  const certificatePem = validateCertificatePem(
    input.certificatePem,
    "/cloud-networks/cas/register",
  );
  const x509Fields = parseX509CertificateFields(certificatePem);
  if (!x509Fields) {
    return cancelledMutation("Invalid certificatePem: failed to parse X.509 certificate.");
  }
  const pemHash = sha256Hex(certificatePem);
  const pemBytes = Buffer.byteLength(certificatePem, "utf8");
  return preparedMutation({
    prompt: {
      actionLabel: "Register Cosmos Private Network CA",
      header:
        "NETWORK SECURITY: Registering a CA certificate changes the trust store for this private network.",
      fields: [
        { label: "Action", value: "register_ca", exact: true },
        { label: "Tunnel ID", value: tunnelId, exact: true },
        ...x509Fields,
        { label: "Certificate PEM SHA-256", value: pemHash, exact: true },
        { label: "Certificate PEM Bytes", value: String(pemBytes), exact: true },
      ],
    },
    ambiguousNote: "the CA may already be registered",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "ack",
      ack: await registerPrivateNetworkCa(transport, {
        tunnelId,
        certificatePem,
        signal: opSignal,
      }),
    }),
  });
}

async function prepareCertFingerprintAction(
  args: NetworkPrepareArgs,
  action: "approve_ca" | "revoke_ca" | "revoke_server_cert",
): Promise<NetworkPrepareOutcome> {
  assertAllowedKeys(args.input, NET_CERT_FP_KEYS, action);
  const spec = NET_CERT_FP_ACTIONS[action];
  const tunnelId = validateRequiredId(args.input.tunnelId, "tunnelId");
  const fingerprint = validateRequiredId(args.input.fingerprint, "fingerprint");
  const rowFields =
    action === "revoke_server_cert"
      ? await resolveServerCertNetworkFields(args, tunnelId)
      : await resolveCaRowFields(args, tunnelId, fingerprint);
  return preparedMutation({
    prompt: {
      actionLabel: spec.title,
      header: spec.header,
      fields: [
        { label: "Action", value: action, exact: true },
        { label: "Tunnel ID", value: tunnelId, exact: true },
        { label: spec.fingerprintLabel, value: fingerprint, exact: true },
        ...rowFields,
      ],
    },
    ambiguousNote: spec.pastState,
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "ack",
      ack: await spec.invoke(args.transport, { tunnelId, fingerprint, signal: opSignal }),
    }),
  });
}

function prepareCreateFederationRule({
  input,
  transport,
}: NetworkPrepareArgs): NetworkPrepareOutcome {
  assertAllowedKeys(input, NET_CREATE_FED_RULE_KEYS, "create_federation_rule");
  const endpoint = "/cloud-networks/federation-rules/create";
  const tunnelId = validateRequiredId(input.tunnelId, "tunnelId");
  const issuer = validateOidcIssuerUrl(input.issuer, endpoint);
  const subject = validateSingleLineInput(input.subject, "subject", {
    required: true,
    maxLength: MAX_METADATA_FIELD_CHARS,
  });
  const jwksJson =
    input.jwksJson !== undefined ? validateJwksJson(input.jwksJson, endpoint) : undefined;
  const idempotencyKey = validateIdempotencyKey(input.idempotencyKey, endpoint);
  const jwksResult = jwksJson !== undefined ? parseJwksDisclosureFields(jwksJson) : [];
  if (typeof jwksResult === "string") {
    return cancelledMutation(jwksResult);
  }
  const jwksFields = jwksResult;
  return preparedMutation({
    prompt: {
      actionLabel: "Create Cosmos Private Network Federation Rule",
      header:
        "NETWORK SECURITY: Creating an OIDC federation rule grants token-exchange trust on this private network.",
      fields: [
        { label: "Action", value: "create_federation_rule", exact: true },
        { label: "Tunnel ID", value: tunnelId, exact: true },
        { label: "Issuer", value: issuer, exact: true },
        { label: "Subject", value: subject, exact: true },
        { label: "Has JWKS", value: String(jwksJson !== undefined), exact: true },
        ...jwksFields,
        { label: "Idempotency Key", value: idempotencyKey, exact: true },
      ],
    },
    ambiguousNote: buildAmbiguousNote(
      "the rule may already have been created",
      "create_federation_rule",
      idempotencyKey,
    ),
    dispatch: async (_freshSettings, opSignal) => {
      const res = await createPrivateNetworkFederationRule(transport, {
        tunnelId,
        issuer,
        subject,
        jwksJson,
        idempotencyKey,
        signal: opSignal,
      });
      return { kind: "ack", ack: res, idempotencyKey: res.idempotencyKey };
    },
  });
}

async function prepareDeleteFederationRule(
  args: NetworkPrepareArgs,
): Promise<NetworkPrepareOutcome> {
  assertAllowedKeys(args.input, NET_DELETE_FED_RULE_KEYS, "delete_federation_rule");
  const tunnelId = validateRequiredId(args.input.tunnelId, "tunnelId");
  const ruleId = validateRequiredId(args.input.ruleId, "ruleId");
  const rowFields = await resolveFederationRuleRowFields(args, tunnelId, ruleId);
  return preparedMutation({
    prompt: {
      actionLabel: "Delete Cosmos Private Network Federation Rule",
      header:
        "NETWORK SECURITY: Deleting this federation rule revokes OIDC trust for matching identities.",
      fields: [
        { label: "Action", value: "delete_federation_rule", exact: true },
        { label: "Tunnel ID", value: tunnelId, exact: true },
        { label: "Rule ID", value: ruleId, exact: true },
        ...rowFields,
      ],
    },
    ambiguousNote: "the rule may already be deleted",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "ack",
      ack: await deletePrivateNetworkFederationRule(args.transport, {
        tunnelId,
        ruleId,
        signal: opSignal,
      }),
    }),
  });
}

async function prepareGrantRoute({
  input,
  transport,
  signal,
}: NetworkPrepareArgs): Promise<NetworkPrepareOutcome> {
  assertAllowedKeys(input, NET_GRANT_ROUTE_KEYS, "grant_route");
  const endpoint = "/cloud-networks/routes/grant";
  const tunnelId = validateRequiredId(input.tunnelId, "tunnelId");
  const routeName = validateSingleLineInput(input.route, "route", {
    required: true,
    maxLength: MAX_METADATA_FIELD_CHARS,
  });
  const principal = parseSinglePrincipal(input.principal, endpoint, "principal");
  const granted = readOptionalBoolean(input, "granted");
  if (granted === undefined) {
    throw new Error("Invalid grant_route: granted boolean is required.");
  }
  const suppliedGen =
    input.expectedRouteGeneration !== undefined
      ? requirePositiveSafeInt(input.expectedRouteGeneration, "expectedRouteGeneration", endpoint)
      : undefined;
  const routesRes = await listPrivateNetworkRoutes(transport, tunnelId, signal);
  const matched = routesRes.routes.find((r) => r.name === routeName);
  if (!matched) {
    throw new Error(
      `Route "${cleanOneLine(routeName, routeName, 120)}" was not found on network ${tunnelId}.`,
    );
  }
  const expectedRouteGeneration = resolveExpectedVersion(
    suppliedGen,
    matched.routeGeneration,
    "routeGeneration",
  );
  return preparedMutation({
    prompt: {
      actionLabel: granted
        ? "Grant Cosmos Private Network Route Access"
        : "Revoke Cosmos Private Network Route Access",
      header: "ACCESS CHANGE: Modifying route access on this private network.",
      fields: [
        { label: "Action", value: "grant_route", exact: true },
        { label: "Tunnel ID", value: tunnelId, exact: true },
        { label: "Route", value: routeName, exact: true },
        { label: "Expected Route Generation", value: String(expectedRouteGeneration), exact: true },
        {
          label: "Current Route Grants",
          value: "",
          kind: "json",
          json: matched.grants.map(formatPrincipal),
        },
        { label: "Principal", value: formatPrincipal(principal), exact: true },
        { label: "Granted", value: String(granted), exact: true },
      ],
    },
    ambiguousNote: "the grant may already have been updated",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "ack",
      ack: await grantPrivateNetworkRoute(transport, {
        tunnelId,
        route: routeName,
        principal,
        granted,
        expectedRouteGeneration,
        signal: opSignal,
      }),
    }),
  });
}

async function prepareSetDefaultGrants({
  input,
  transport,
  signal,
}: NetworkPrepareArgs): Promise<NetworkPrepareOutcome> {
  assertAllowedKeys(input, NET_SET_DEFAULT_GRANTS_KEYS, "set_default_grants");
  const endpoint = "/cloud-networks/routes/default-grant";
  const tunnelId = validateRequiredId(input.tunnelId, "tunnelId");
  const principals = parsePrincipals(input.principals, endpoint);
  const suppliedVersion =
    input.expectedVersion !== undefined
      ? requirePositiveSafeInt(input.expectedVersion, "expectedVersion", endpoint)
      : undefined;
  const current = await getPrivateNetwork(transport, tunnelId, signal);
  const expectedVersion = resolveExpectedVersion(
    suppliedVersion,
    current.network.version,
    "version",
  );
  return preparedMutation({
    prompt: {
      actionLabel: "Set Cosmos Private Network Default Grants",
      header: "ACCESS CHANGE: Replacing default route grants on this private network.",
      fields: [
        { label: "Action", value: "set_default_grants", exact: true },
        { label: "Tunnel ID", value: tunnelId, exact: true },
        { label: "Network Name", value: current.network.name, exact: true },
        { label: "Expected Version", value: String(expectedVersion), exact: true },
        {
          label: "Current Default Grants",
          value: "",
          kind: "json",
          json: current.defaultGrants.map(formatPrincipal),
        },
        {
          label: "New Default Grants",
          value: "",
          kind: "json",
          json: principals.map(formatPrincipal),
        },
      ],
    },
    ambiguousNote: "the grants may already have been updated",
    dispatch: async (_freshSettings, opSignal) => ({
      kind: "ack",
      ack: await setPrivateNetworkDefaultGrants(transport, {
        tunnelId,
        expectedVersion,
        principals,
        signal: opSignal,
      }),
    }),
  });
}

/**
 * Shared mutation spec for private network configuration, CAs, certificates, federation rules,
 * route grants, and default grants. Discloses parsed X.509/JWKS fields in approval prompts;
 * install-token creation remains TUI-only via `/cosmos networks`.
 */
export const manageNetworkMutationSpec: CosmosMutationSpec<
  Record<string, unknown>,
  ManageNetworkResult
> = {
  channel: "shared",
  actionLabel: "Manage Cosmos Private Network",
  prepare: async (args) => {
    const action = readOptionalString(args.input, "action");
    switch (action) {
      case "create":
        return prepareCreateNetwork(args);
      case "update":
        return prepareUpdateNetwork(args);
      case "set_source_cidrs":
        return prepareSetSourceCidrs(args);
      case "revoke_install_token":
        return prepareRevokeInstallToken(args);
      case "register_ca":
        return prepareRegisterCa(args);
      case "approve_ca":
      case "revoke_ca":
      case "revoke_server_cert":
        return prepareCertFingerprintAction(args, action);
      case "create_federation_rule":
        return prepareCreateFederationRule(args);
      case "delete_federation_rule":
        return prepareDeleteFederationRule(args);
      case "grant_route":
        return prepareGrantRoute(args);
      case "set_default_grants":
        return prepareSetDefaultGrants(args);
      case undefined:
      default:
        throw new Error(
          'Invalid action: expected "create", "update", "set_source_cidrs", "revoke_install_token", "register_ca", "approve_ca", "revoke_ca", "revoke_server_cert", "create_federation_rule", "delete_federation_rule", "grant_route", or "set_default_grants" (install-token creation is TUI-only via /cosmos networks).',
        );
    }
  },
};
