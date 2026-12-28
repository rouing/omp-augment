// Acyclic Cosmos tool registrations: cloud environments, operations, tunnels, and private networks.
// Imports only leaf modules (no runtime import of client.ts, tools.ts, or ui.ts).

import { createHash, randomUUID } from "node:crypto";
import {
  CosmosApiError,
  ENV_VAR_NAME_RE,
  MAX_ENV_VAR_NAME_CHARS,
  PROTOTYPE_KEYS,
  REDACTION_MARKER_RE,
  REDACTED_VALUE,
  canonicalizeKey,
  canonicalizeSecurityKey,
  isExplicitRejectionError,
  isPlainObject,
  requireNonNegativeSafeInt,
} from "../client-core.ts";
import {
  validateLoopbackTunnelHost,
  type CosmosEnvironmentRef,
  type GetEnvironmentResult,
} from "../client/env.ts";
import {
  validateCertificatePem,
  validateExpectedPositiveInt,
  validateJwksJson,
  validateNetworkIdempotencyKey,
  validateNetworkPrincipal,
  validateOidcIssuerUrl,
  validateSourceCidr,
} from "../client/networks.ts";
import {
  MAX_TRANSCRIPT_TOTAL_CHARS,
  UNTRUSTED_ENVIRONMENT_LABEL,
  UNTRUSTED_NETWORK_LABEL,
  UNTRUSTED_TUNNEL_LABEL,
  buildActionApprovalPrompt,
  cleanOneLine,
  clipTextToBudget,
  type ApprovalPromptField,
} from "../format.ts";
import {
  MAX_METADATA_FIELD_CHARS,
  MAX_RESOURCE_ID_CHARS,
  SINGLE_LINE_SCHEMA_PATTERN,
  assertAllowedKeys,
  budgetedItemPayload,
  budgetedListPayload,
  capArrayByBudget,
  capRecordForOutput,
  capStringArrayForOutput,
  cleanId,
  cleanMetadata,
  clipName,
  formatErrorMessage,
  makeErrorResult,
  makeJsonResult,
  neutralizeText,
  readOptionalBoolean,
  readOptionalString,
  renderWithinBudget,
  summarizeEnvironment,
  validateOptionalId,
  validateRequiredId,
  validateSingleLineInput,
  type CosmosToolsApiLike,
} from "../tools-shared.ts";
import {
  COSMOS_NETWORK_PRINCIPAL_TYPES,
  IDEMPOTENCY_KEY_RE,
  MAX_ENVIRONMENT_REPOS,
  MAX_ENVIRONMENT_TAGS,
  MAX_ENVIRONMENT_VERSIONS_LIMIT,
  MAX_NETWORK_PRINCIPALS,
  MAX_SOURCE_CIDRS,
  type CosmosBaseImage,
  type CosmosBaseImageBuild,
  type CosmosBaseImageConfig,
  type CosmosBaseImageRepo,
  type CosmosBaseImageVersion,
  type CosmosBaseImageVisibility,
  type CosmosDaemonPool,
  type CosmosEnvironmentOperation,
  type CosmosNetworkGrant,
  type CosmosNetworkPrincipal,
  type CosmosPoolDaemon,
  type CosmosPoolWorkspaceIsolation,
  type CosmosPrivateNetwork,
  type CosmosPrivateNetworkActivityItem,
  type CosmosPrivateNetworkCa,
  type CosmosPrivateNetworkFederationRule,
  type CosmosPrivateNetworkInstallTokenMeta,
  type CosmosPrivateNetworkMutationAck,
  type CosmosPrivateNetworkPolicy,
  type CosmosPrivateNetworkReplica,
  type CosmosPrivateNetworkReplicaRoute,
  type CosmosPrivateNetworkRoute,
  type CosmosTunnel,
} from "../types.ts";
import type { CosmosOpsToolsDeps } from "./ops.ts";

const REDACTED_VALUE_LOWER = REDACTED_VALUE.toLowerCase();
const MAX_ACTIVITY_PAGE_SIZE = 200;
const MAX_SCRIPT_PREVIEW_CHARS = 1_200;
const MAX_PORT = 65_535;
const OVERSIZED_PAYLOAD_ERROR =
  "Cosmos response cannot fit the output limit because an identifier or pagination token is too large.";

const ENV_SECRET_REJECTION_MESSAGE =
  "Environment variable values cannot be supplied via LLM tools; use /cosmos envs in the interactive TUI.";

const FORBIDDEN_ENV_SECRET_KEYS: ReadonlySet<string> = new Set([
  "envvarupserts",
  "environmentvariables",
  "envvars",
]);

// --- Per-action allowlists ---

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
const MANAGE_ENV_DUPLICATE_IMAGE_KEYS = new Set(["action", "sourceImageId", "newDisplayName", "visibility"]);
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

const TUNNEL_OPEN_KEYS = new Set(["action", "agentId", "localPort", "localHost", "label", "activate"]);
const TUNNEL_CLOSE_KEYS = new Set(["action", "tunnelId", "reason"]);

const NET_CREATE_KEYS = new Set(["action", "name", "autoApproveCa", "idempotencyKey"]);
const NET_UPDATE_KEYS = new Set(["action", "tunnelId", "expectedVersion", "name", "autoApproveCa"]);
const NET_SET_CIDRS_KEYS = new Set(["action", "tunnelId", "sourceCidrs", "expectedVersion"]);
const NET_REVOKE_TOKEN_KEYS = new Set(["action", "tunnelId", "tokenId"]);
const NET_REGISTER_CA_KEYS = new Set(["action", "tunnelId", "certificatePem"]);
const NET_CERT_FP_KEYS = new Set(["action", "tunnelId", "fingerprint"]);
const NET_CREATE_FED_RULE_KEYS = new Set(["action", "tunnelId", "issuer", "subject", "jwksJson", "idempotencyKey"]);
const NET_DELETE_FED_RULE_KEYS = new Set(["action", "tunnelId", "ruleId"]);
const NET_GRANT_ROUTE_KEYS = new Set(["action", "tunnelId", "route", "principal", "granted", "expectedRouteGeneration"]);
const NET_SET_DEFAULT_GRANTS_KEYS = new Set(["action", "tunnelId", "expectedVersion", "principals"]);

// --- Security & Validation Helpers ---

function assertNoForbiddenEnvSecrets(value: unknown, path: string, seen = new WeakSet<object>()): void {
  if (typeof value === "string") {
    if (value.toLowerCase().includes(REDACTED_VALUE_LOWER) || REDACTION_MARKER_RE.test(value)) {
      throw new Error(ENV_SECRET_REJECTION_MESSAGE);
    }
    return;
  }
  if (typeof value !== "object" || value === null) return;
  if (seen.has(value)) {
    throw new Error(`Invalid ${path}: circular reference is not allowed.`);
  }
  seen.add(value);
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoForbiddenEnvSecrets(value[i], `${path}[${i}]`, seen);
    }
    return;
  }
  for (const [key, entry] of Object.entries(value)) {
    if (PROTOTYPE_KEYS.has(key)) {
      throw new Error(`Invalid ${path}: forbidden key "${key}".`);
    }
    const normalized = canonicalizeSecurityKey(key);
    if (
      FORBIDDEN_ENV_SECRET_KEYS.has(normalized) ||
      key.toLowerCase().includes(REDACTED_VALUE_LOWER) ||
      REDACTION_MARKER_RE.test(key)
    ) {
      throw new Error(ENV_SECRET_REJECTION_MESSAGE);
    }
    assertNoForbiddenEnvSecrets(entry, `${path}.${key}`, seen);
  }
}

// Defense-in-depth strip so setupUrl / setup_url can never appear and untrusted strings/keys are neutralized.
function sanitizeUnknownValue(
  value: unknown,
  state: { truncated: boolean; omittedCount: number },
  seen = new WeakSet<object>(),
): unknown {
  if (typeof value === "string") return neutralizeText(value);
  if (typeof value !== "object" || value === null) return value;
  if (seen.has(value)) return undefined;
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeUnknownValue(item, state, seen));
  }
  const out: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (PROTOTYPE_KEYS.has(key) || canonicalizeKey(key) === "setupurl") continue;
    if (neutralizeText(key) !== key) {
      state.truncated = true;
      state.omittedCount++;
      continue;
    }
    out[key] = sanitizeUnknownValue(entry, state, seen);
  }
  return out;
}

function capUnknownRecordForOutput(
  record: Readonly<Record<string, unknown>>,
  maxJsonChars: number,
): { record: Record<string, unknown>; truncated: boolean; omittedCount: number } {
  const budget = Math.max(2, maxJsonChars);
  const out: Record<string, unknown> = {};
  let used = 2; // "{}"
  const state = { truncated: false, omittedCount: 0 };
  let count = 0;
  for (const [key, rawVal] of Object.entries(record)) {
    if (PROTOTYPE_KEYS.has(key) || canonicalizeKey(key) === "setupurl") continue;
    if (neutralizeText(key) !== key) {
      state.truncated = true;
      state.omittedCount++;
      continue;
    }
    const cleaned = sanitizeUnknownValue(rawVal, state);
    const entryLen = (JSON.stringify({ [key]: cleaned }) ?? "{}").length - 2 + (count > 0 ? 1 : 0);
    if (used + entryLen > budget) {
      state.truncated = true;
      state.omittedCount++;
      continue;
    }
    out[key] = cleaned;
    used += entryLen;
    count++;
  }
  return { record: out, truncated: state.truncated, omittedCount: state.omittedCount };
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function scriptApprovalFields(label: string, script: string): ApprovalPromptField[] {
  const bytes = Buffer.byteLength(script, "utf8");
  const clipped = clipTextToBudget(neutralizeText(script), MAX_SCRIPT_PREVIEW_CHARS);
  return [
    { label: `${label} SHA-256`, value: sha256Hex(script), exact: true },
    { label: `${label} Size`, value: `${bytes} bytes (${script.length} chars)`, exact: true },
    {
      label: `${label} Preview${clipped.truncated ? " (truncated)" : ""}`,
      value: clipped.text,
      kind: "payload",
    },
  ];
}

function parseVisibility(raw: unknown): CosmosBaseImageVisibility | 1 | 2 | undefined {
  if (raw === undefined) return undefined;
  if (raw === "tenant" || raw === "user" || raw === 1 || raw === 2) return raw;
  throw new Error('Invalid visibility: expected "tenant", "user", 1, or 2.');
}

function parseWorkspaceIsolation(raw: unknown): CosmosPoolWorkspaceIsolation | undefined {
  if (raw === undefined) return undefined;
  if (raw === "unspecified" || raw === "isolated" || raw === "shared") return raw;
  throw new Error('Invalid workspaceIsolationPolicy: expected "unspecified", "isolated", or "shared".');
}

function parseResourceVersion(raw: unknown, fieldName: string): string | number {
  if (typeof raw === "number") {
    return requireNonNegativeSafeInt(raw, fieldName, "tool");
  }
  return validateSingleLineInput(raw, fieldName, {
    required: true,
    maxLength: MAX_RESOURCE_ID_CHARS,
  }) as string;
}

function parseOptionalResourceVersion(raw: unknown, fieldName: string): string | number | undefined {
  if (raw === undefined) return undefined;
  return parseResourceVersion(raw, fieldName);
}

function parseOptionalEnvIdempotencyKey(raw: unknown): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string" || !IDEMPOTENCY_KEY_RE.test(raw)) {
    throw new Error("Invalid idempotencyKey: must be 1..128 printable non-whitespace ASCII characters.");
  }
  return raw;
}

function parseOptionalPositiveLimit(raw: unknown, fieldName: string, max: number): number | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 1 || raw > max) {
    throw new Error(`Invalid ${fieldName}: must be an integer between 1 and ${max}.`);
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

function parseOptionalScript(raw: unknown, fieldName: string): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") {
    throw new Error(`Invalid ${fieldName}: expected a string.`);
  }
  return raw;
}

function parseOptionalRawDescription(raw: unknown): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") {
    throw new Error("Invalid description: expected a string.");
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
    }) as string;
    const name = validateSingleLineInput(item.name, `repos[${idx}].name`, {
      required: true,
      maxLength: MAX_METADATA_FIELD_CHARS,
    }) as string;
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

function parseTagsMap(raw: unknown): Record<string, string> | undefined {
  if (raw === undefined) return undefined;
  if (!isPlainObject(raw)) {
    throw new Error("Invalid tags: expected a plain object mapping string keys to string values.");
  }
  const entries = Object.entries(raw);
  if (entries.length > MAX_ENVIRONMENT_TAGS) {
    throw new Error(`Invalid tags: exceeds maximum of ${MAX_ENVIRONMENT_TAGS} entries.`);
  }
  const out: Record<string, string> = {};
  for (const [key, value] of entries) {
    if (PROTOTYPE_KEYS.has(key)) {
      throw new Error("Invalid tags: forbidden key.");
    }
    if (key.trim().length === 0 || key !== key.trim()) {
      throw new Error("Invalid tags: keys must be non-empty single-line text without leading/trailing whitespace.");
    }
    validateSingleLineInput(key, "tags key", { required: true, maxLength: MAX_METADATA_FIELD_CHARS });
    if (typeof value !== "string") {
      throw new Error("Invalid tags: values must be single-line strings.");
    }
    validateSingleLineInput(value, "tags value", { maxLength: MAX_METADATA_FIELD_CHARS });
    out[key] = value;
  }
  return out;
}

function parseEnvVarDeletes(raw: unknown): string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new Error("Invalid envVarDeletes: expected an array of environment variable names.");
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < raw.length; i++) {
    const name: unknown = raw[i];
    if (
      typeof name !== "string" ||
      name === REDACTED_VALUE ||
      name.length === 0 ||
      name.length > MAX_ENV_VAR_NAME_CHARS ||
      !ENV_VAR_NAME_RE.test(name)
    ) {
      throw new Error(
        `Invalid envVarDeletes[${i}]: expected a valid environment variable name (1..${MAX_ENV_VAR_NAME_CHARS} ASCII identifier chars).`,
      );
    }
    if (!seen.has(name)) {
      seen.add(name);
      out.push(name);
    }
  }
  return out;
}

function parseConnectorXor(params: Record<string, unknown>): {
  connectorUserId?: string;
  connectorServiceAccount?: string;
} {
  const connectorUserId = validateOptionalId(params.connectorUserId, "connectorUserId");
  const connectorServiceAccount = validateOptionalId(params.connectorServiceAccount, "connectorServiceAccount");
  if (connectorUserId !== undefined && connectorServiceAccount !== undefined) {
    throw new Error("Invalid connector: specify at most one of connectorUserId or connectorServiceAccount.");
  }
  return { connectorUserId, connectorServiceAccount };
}

function parseSinglePrincipal(raw: unknown, endpoint: string, fieldName: string): CosmosNetworkPrincipal {
  if (!isPlainObject(raw)) {
    throw new Error(`Invalid ${fieldName}: expected a plain object with principalType and optional principalId.`);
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
  return principal.principalId ? `${principal.principalType}:${principal.principalId}` : principal.principalType;
}

// --- Output Summarizers (strict allowlists, neutralized, names-only env vars, no setupUrl) ---

function summarizeRepos(repos: readonly CosmosBaseImageRepo[] | undefined, maxChars: number) {
  if (!repos || repos.length === 0) return { items: [], omittedCount: 0 };
  const mapped = repos.map((repo) => ({
    owner: cleanOneLine(repo.owner, "", MAX_METADATA_FIELD_CHARS),
    name: cleanOneLine(repo.name, "", MAX_METADATA_FIELD_CHARS),
    ...(repo.branch !== undefined ? { branch: cleanOneLine(repo.branch, "", MAX_METADATA_FIELD_CHARS) } : {}),
    ...(repo.host !== undefined ? { host: cleanOneLine(repo.host, "", MAX_METADATA_FIELD_CHARS) } : {}),
    ...(repo.project !== undefined ? { project: cleanOneLine(repo.project, "", MAX_METADATA_FIELD_CHARS) } : {}),
  }));
  return capArrayByBudget(mapped, maxChars);
}

function summarizeBaseImage(img: CosmosBaseImage, maxChars: number) {
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const displayName = clipName(img.displayName, textCap);
  const description =
    img.description !== undefined ? clipTextToBudget(neutralizeText(img.description), textCap) : undefined;
  const envCapped = capStringArrayForOutput(img.envVarNames);
  const envBudgeted = capArrayByBudget(envCapped.items, Math.max(0, Math.floor(maxChars / 4)));
  const envOmittedCount = envCapped.omittedCount + envBudgeted.omittedCount;
  const repos = summarizeRepos(img.repos, Math.max(0, Math.floor(maxChars / 3)));
  const tags = capRecordForOutput(
    img.tags,
    Math.min(MAX_ENVIRONMENT_TAGS, Math.max(0, Math.floor(maxChars / 40))),
    textCap,
  );
  const provider = img.sandboxProvider
    ? {
        id: cleanId(img.sandboxProvider.id) ?? "",
        slug: cleanMetadata(img.sandboxProvider.slug) ?? "",
        displayName: cleanMetadata(img.sandboxProvider.displayName) ?? "",
        type: img.sandboxProvider.type,
        enabled: img.sandboxProvider.enabled,
      }
    : undefined;
  return {
    imageId: cleanId(img.imageId) ?? "",
    displayName: displayName.text,
    ...(displayName.truncated ? { displayNameTruncated: true } : {}),
    ...(description !== undefined
      ? { description: description.text, ...(description.truncated ? { descriptionTruncated: true } : {}) }
      : {}),
    ...(img.visibility !== undefined ? { visibility: cleanMetadata(img.visibility) } : {}),
    ...(img.sandboxProviderId !== undefined ? { sandboxProviderId: cleanId(img.sandboxProviderId) } : {}),
    ...(provider ? { sandboxProvider: provider } : {}),
    ...(img.currentVersion !== undefined ? { currentVersion: img.currentVersion } : {}),
    ...(img.status !== undefined ? { status: cleanMetadata(img.status) } : {}),
    ...(img.modalImageId !== undefined ? { modalImageId: cleanId(img.modalImageId) } : {}),
    ...(img.resourceVersion !== undefined ? { resourceVersion: img.resourceVersion } : {}),
    ...(img.baseImage !== undefined ? { baseImage: cleanMetadata(img.baseImage) } : {}),
    ...(img.refreshEnabled !== undefined ? { refreshEnabled: img.refreshEnabled } : {}),
    ...(img.repos !== undefined
      ? { repos: repos.items, ...(repos.omittedCount > 0 ? { reposOmittedCount: repos.omittedCount } : {}) }
      : {}),
    envVarNames: envBudgeted.items,
    ...(envOmittedCount > 0 ? { envVarNamesOmittedCount: envOmittedCount } : {}),
    ...(img.createdAt !== undefined ? { createdAt: cleanMetadata(img.createdAt) } : {}),
    ...(img.updatedAt !== undefined ? { updatedAt: cleanMetadata(img.updatedAt) } : {}),
    ...(img.createdByUserName !== undefined ? { createdByUserName: cleanMetadata(img.createdByUserName) } : {}),
    ...(img.spaceId !== undefined ? { spaceId: cleanId(img.spaceId) } : {}),
    tags: tags.record,
    ...(tags.omittedCount > 0 || tags.valuesClipped ? { tagsTruncated: true } : {}),
  };
}

function summarizeBaseImageConfig(cfg: CosmosBaseImageConfig, maxChars: number) {
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const displayName = clipName(cfg.displayName, textCap);
  const description =
    cfg.description !== undefined ? clipTextToBudget(neutralizeText(cfg.description), textCap) : undefined;
  const envCapped = capStringArrayForOutput(cfg.envVarNames);
  const envBudgeted = capArrayByBudget(envCapped.items, Math.max(0, Math.floor(maxChars / 4)));
  const envOmittedCount = envCapped.omittedCount + envBudgeted.omittedCount;
  const repos = summarizeRepos(cfg.repos, Math.max(0, Math.floor(maxChars / 3)));
  const tags = capRecordForOutput(
    cfg.tags,
    Math.min(MAX_ENVIRONMENT_TAGS, Math.max(0, Math.floor(maxChars / 40))),
    textCap,
  );
  return {
    ...(cfg.sandboxProviderId !== undefined ? { sandboxProviderId: cleanId(cfg.sandboxProviderId) } : {}),
    displayName: displayName.text,
    ...(displayName.truncated ? { displayNameTruncated: true } : {}),
    ...(description !== undefined
      ? { description: description.text, ...(description.truncated ? { descriptionTruncated: true } : {}) }
      : {}),
    ...(cfg.visibility !== undefined ? { visibility: cleanMetadata(cfg.visibility) } : {}),
    ...(cfg.baseImage !== undefined ? { baseImage: cleanMetadata(cfg.baseImage) } : {}),
    ...(cfg.refreshEnabled !== undefined ? { refreshEnabled: cfg.refreshEnabled } : {}),
    repos: repos.items,
    ...(repos.omittedCount > 0 ? { reposOmittedCount: repos.omittedCount } : {}),
    envVarNames: envBudgeted.items,
    ...(envOmittedCount > 0 ? { envVarNamesOmittedCount: envOmittedCount } : {}),
    ...(cfg.spaceId !== undefined ? { spaceId: cleanId(cfg.spaceId) } : {}),
    tags: tags.record,
    ...(tags.omittedCount > 0 || tags.valuesClipped ? { tagsTruncated: true } : {}),
  };
}

function summarizeBaseImageVersion(ver: CosmosBaseImageVersion, maxChars: number) {
  return {
    resourceVersion: ver.resourceVersion,
    modifiedBy: cleanMetadata(ver.modifiedBy) ?? "",
    ...(ver.modifiedAt !== undefined ? { modifiedAt: cleanMetadata(ver.modifiedAt) } : {}),
    changeType: cleanMetadata(ver.changeType) ?? "",
    ...(ver.config ? { config: summarizeBaseImageConfig(ver.config, maxChars) } : {}),
  };
}

function summarizeBaseImageBuild(build: CosmosBaseImageBuild, includeScripts: boolean, maxChars: number) {
  const errorMessage =
    build.errorMessage !== undefined
      ? clipTextToBudget(neutralizeText(build.errorMessage), Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars)))
      : undefined;
  const scriptCap = includeScripts && build.updateScript !== undefined
    ? clipTextToBudget(neutralizeText(build.updateScript), Math.max(0, Math.floor(maxChars / 2)))
    : undefined;
  return {
    imageId: cleanId(build.imageId) ?? "",
    version: cleanMetadata(build.version) ?? "",
    ...(build.gcpImageUrl !== undefined ? { gcpImageUrl: cleanMetadata(build.gcpImageUrl) } : {}),
    ...(build.upstreamDigest !== undefined ? { upstreamDigest: cleanMetadata(build.upstreamDigest) } : {}),
    ...(build.createdAt !== undefined ? { createdAt: cleanMetadata(build.createdAt) } : {}),
    ...(build.status !== undefined ? { status: cleanMetadata(build.status) } : {}),
    ...(errorMessage !== undefined
      ? { errorMessage: errorMessage.text, ...(errorMessage.truncated ? { errorMessageTruncated: true } : {}) }
      : {}),
    ...(build.modalImageId !== undefined ? { modalImageId: cleanId(build.modalImageId) } : {}),
    hasUpdateScript: build.hasUpdateScript,
    ...(scriptCap !== undefined
      ? { updateScript: scriptCap.text, ...(scriptCap.truncated ? { updateScriptTruncated: true } : {}) }
      : {}),
  };
}

function summarizeOperation(op: CosmosEnvironmentOperation, maxChars: number) {
  const errMsg = op.error
    ? clipTextToBudget(neutralizeText(op.error.message), Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars)))
    : undefined;
  return {
    operationId: cleanId(op.operationId) ?? "",
    environmentId: cleanId(op.environmentId) ?? "",
    operationType: op.operationType,
    state: op.state,
    phase: op.phase,
    ...(op.result
      ? {
          result: {
            modalImageId: cleanId(op.result.modalImageId) ?? "",
            version: cleanMetadata(op.result.version) ?? "",
            resourceVersion: op.result.resourceVersion,
          },
        }
      : {}),
    ...(op.error && errMsg !== undefined
      ? {
          error: {
            code: op.error.code,
            message: errMsg.text,
            ...(errMsg.truncated ? { messageTruncated: true } : {}),
            retryable: op.error.retryable,
          },
        }
      : {}),
    ...(op.createdAt !== undefined ? { createdAt: cleanMetadata(op.createdAt) } : {}),
    ...(op.updatedAt !== undefined ? { updatedAt: cleanMetadata(op.updatedAt) } : {}),
  };
}

function summarizeDaemonPool(pool: CosmosDaemonPool, maxChars: number) {
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const displayName = clipName(pool.displayName, textCap);
  const description =
    pool.description !== undefined ? clipTextToBudget(neutralizeText(pool.description), textCap) : undefined;
  return {
    id: cleanId(pool.id) ?? "",
    displayName: displayName.text,
    ...(displayName.truncated ? { displayNameTruncated: true } : {}),
    ...(description !== undefined
      ? { description: description.text, ...(description.truncated ? { descriptionTruncated: true } : {}) }
      : {}),
    ...(pool.visibility !== undefined ? { visibility: cleanMetadata(pool.visibility) } : {}),
    ...(pool.daemonConnectorUserId !== undefined ? { daemonConnectorUserId: cleanId(pool.daemonConnectorUserId) } : {}),
    ...(pool.daemonConnectorServiceAccountName !== undefined
      ? { daemonConnectorServiceAccountName: cleanMetadata(pool.daemonConnectorServiceAccountName) }
      : {}),
    ...(pool.spaceId !== undefined ? { spaceId: cleanId(pool.spaceId) } : {}),
    workspaceIsolation: pool.workspaceIsolation,
    ...(pool.createdByUserId !== undefined ? { createdByUserId: cleanId(pool.createdByUserId) } : {}),
    ...(pool.createdByUserName !== undefined ? { createdByUserName: cleanMetadata(pool.createdByUserName) } : {}),
    ...(pool.createdAt !== undefined ? { createdAt: cleanMetadata(pool.createdAt) } : {}),
    ...(pool.updatedAt !== undefined ? { updatedAt: cleanMetadata(pool.updatedAt) } : {}),
    ...(pool.resourceVersion !== undefined ? { resourceVersion: pool.resourceVersion } : {}),
  };
}

function summarizePoolDaemon(daemon: CosmosPoolDaemon) {
  return {
    vmId: cleanId(daemon.vmId) ?? "",
    ...(daemon.name !== undefined ? { name: cleanMetadata(daemon.name) } : {}),
    ...(daemon.slotsTotal !== undefined ? { slotsTotal: daemon.slotsTotal } : {}),
    ...(daemon.slotsInUse !== undefined ? { slotsInUse: daemon.slotsInUse } : {}),
    ...(daemon.workspacePath !== undefined ? { workspacePath: cleanMetadata(daemon.workspacePath) } : {}),
    ...(daemon.connectedAt !== undefined ? { connectedAt: cleanMetadata(daemon.connectedAt) } : {}),
    ...(daemon.lastHeartbeat !== undefined ? { lastHeartbeat: cleanMetadata(daemon.lastHeartbeat) } : {}),
    ...(daemon.poolId !== undefined ? { poolId: cleanId(daemon.poolId) } : {}),
    ...(daemon.cliVersion !== undefined ? { cliVersion: cleanMetadata(daemon.cliVersion) } : {}),
  };
}

function summarizeEnvironmentGetResult(res: GetEnvironmentResult) {
  const payload = renderWithinBudget(MAX_TRANSCRIPT_TOTAL_CHARS, MAX_TRANSCRIPT_TOTAL_CHARS, (budget) => ({
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
    summary: summarizeEnvironment(res.summary),
    ...(res.baseImage ? { baseImage: summarizeBaseImage(res.baseImage, budget) } : {}),
    ...(res.pool ? { pool: summarizeDaemonPool(res.pool, budget) } : {}),
    ...(res.daemon ? { daemon: summarizePoolDaemon(res.daemon) } : {}),
  }));
  if ((JSON.stringify(payload) ?? "").length > MAX_TRANSCRIPT_TOTAL_CHARS) {
    throw new Error(OVERSIZED_PAYLOAD_ERROR);
  }
  return payload;
}

function summarizeTunnel(tunnel: CosmosTunnel, maxChars: number) {
  const labelCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const label = clipTextToBudget(neutralizeText(tunnel.label), labelCap);
  return {
    tunnelId: cleanId(tunnel.tunnelId) ?? "",
    agentId: cleanId(tunnel.agentId) ?? "",
    vmId: cleanId(tunnel.vmId) ?? "",
    localHost: cleanMetadata(tunnel.localHost) ?? "",
    localPort: tunnel.localPort,
    label: label.text,
    ...(label.truncated ? { labelTruncated: true } : {}),
    mode: tunnel.mode,
    status: tunnel.status,
    host: cleanMetadata(tunnel.host) ?? "",
    createdAt: cleanMetadata(tunnel.createdAt) ?? "",
    expiresAt: cleanMetadata(tunnel.expiresAt) ?? "",
  };
}

function summarizePrincipal(principal: CosmosNetworkGrant): CosmosNetworkGrant {
  return {
    principalType: cleanMetadata(principal.principalType) ?? "",
    principalId: cleanId(principal.principalId) ?? "",
  };
}

function summarizePrivateNetwork(network: CosmosPrivateNetwork, maxChars: number) {
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const name = clipName(network.name, textCap);
  const cidrs = capArrayByBudget(
    network.sourceCidrs.map((c) => cleanMetadata(c) ?? ""),
    Math.max(0, Math.floor(maxChars / 2)),
  );
  const healthReasons = network.health
    ? capArrayByBudget(
        network.health.reasons.map((r) => cleanMetadata(r) ?? ""),
        Math.max(0, Math.floor(maxChars / 4)),
      )
    : undefined;
  return {
    tunnelId: cleanId(network.tunnelId) ?? "",
    name: name.text,
    ...(name.truncated ? { nameTruncated: true } : {}),
    ...(network.status !== undefined ? { status: cleanMetadata(network.status) } : {}),
    ...(network.version !== undefined ? { version: network.version } : {}),
    ...(network.tunnelDomain !== undefined ? { tunnelDomain: cleanMetadata(network.tunnelDomain) } : {}),
    ...(network.autoApproveCa !== undefined ? { autoApproveCa: network.autoApproveCa } : {}),
    sourceCidrs: cidrs.items,
    ...(cidrs.omittedCount > 0 ? { sourceCidrsOmittedCount: cidrs.omittedCount } : {}),
    ...(network.health && healthReasons
      ? {
          health: {
            ...(network.health.status !== undefined ? { status: cleanMetadata(network.health.status) } : {}),
            reasons: healthReasons.items,
            ...(healthReasons.omittedCount > 0 ? { reasonsOmittedCount: healthReasons.omittedCount } : {}),
          },
        }
      : {}),
    ...(network.createdAt !== undefined ? { createdAt: cleanMetadata(network.createdAt) } : {}),
    ...(network.updatedAt !== undefined ? { updatedAt: cleanMetadata(network.updatedAt) } : {}),
    ...(network.archivedAt !== undefined ? { archivedAt: cleanMetadata(network.archivedAt) } : {}),
  };
}

function summarizeNetworkCa(ca: CosmosPrivateNetworkCa) {
  return {
    fingerprint: cleanId(ca.fingerprint) ?? "",
    ...(ca.status !== undefined ? { status: cleanMetadata(ca.status) } : {}),
    ...(ca.subject !== undefined ? { subject: cleanMetadata(ca.subject) } : {}),
    ...(ca.issuer !== undefined ? { issuer: cleanMetadata(ca.issuer) } : {}),
    ...(ca.notBefore !== undefined ? { notBefore: cleanMetadata(ca.notBefore) } : {}),
    ...(ca.notAfter !== undefined ? { notAfter: cleanMetadata(ca.notAfter) } : {}),
    ...(ca.createdAt !== undefined ? { createdAt: cleanMetadata(ca.createdAt) } : {}),
  };
}

function summarizeFederationRule(rule: CosmosPrivateNetworkFederationRule) {
  return {
    ruleId: cleanId(rule.ruleId) ?? "",
    issuer: cleanMetadata(rule.issuer) ?? "",
    subject: cleanMetadata(rule.subject) ?? "",
    hasJwks: rule.hasJwks,
    ...(rule.createdAt !== undefined ? { createdAt: cleanMetadata(rule.createdAt) } : {}),
  };
}

function summarizeNetworkPolicy(policy: CosmosPrivateNetworkPolicy) {
  return {
    ...(policy.connectorChart !== undefined ? { connectorChart: cleanMetadata(policy.connectorChart) } : {}),
    ...(policy.latestConnectorVersion !== undefined
      ? { latestConnectorVersion: cleanMetadata(policy.latestConnectorVersion) }
      : {}),
    ...(policy.connectorImage !== undefined ? { connectorImage: cleanMetadata(policy.connectorImage) } : {}),
    ...(policy.connectorBinary !== undefined ? { connectorBinary: cleanMetadata(policy.connectorBinary) } : {}),
  };
}

function summarizeNetworkReplicaRoute(route: CosmosPrivateNetworkReplicaRoute, maxChars: number) {
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  return {
    route: cleanMetadata(route.route, textCap) ?? "",
    ...(route.egress !== undefined ? { egress: cleanMetadata(route.egress, textCap) } : {}),
    ...(route.lastErrorReason !== undefined
      ? { lastErrorReason: cleanMetadata(route.lastErrorReason, textCap) }
      : {}),
    ...(route.lastErrorAt !== undefined ? { lastErrorAt: cleanMetadata(route.lastErrorAt, textCap) } : {}),
  };
}

function summarizeNetworkReplica(replica: CosmosPrivateNetworkReplica, maxChars: number) {
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const routes = capArrayByBudget(
    replica.routes.map((r) => summarizeNetworkReplicaRoute(r, textCap)),
    Math.max(0, Math.floor(maxChars / 2)),
  );
  return {
    ...(replica.replicaId !== undefined ? { replicaId: cleanId(replica.replicaId) } : {}),
    attached: replica.attached,
    ...(replica.connectorVersion !== undefined ? { connectorVersion: cleanMetadata(replica.connectorVersion) } : {}),
    ...(replica.configHash !== undefined ? { configHash: cleanMetadata(replica.configHash) } : {}),
    ...(replica.connectedAt !== undefined ? { connectedAt: cleanMetadata(replica.connectedAt) } : {}),
    ...(replica.lastHeartbeatAt !== undefined ? { lastHeartbeatAt: cleanMetadata(replica.lastHeartbeatAt) } : {}),
    ...(replica.statusReportedAt !== undefined ? { statusReportedAt: cleanMetadata(replica.statusReportedAt) } : {}),
    ...(replica.status !== undefined ? { status: cleanMetadata(replica.status) } : {}),
    routes: routes.items,
    ...(routes.omittedCount > 0 ? { routesOmittedCount: routes.omittedCount } : {}),
  };
}

function summarizeNetworkActivity(item: CosmosPrivateNetworkActivityItem, maxChars: number) {
  const summary =
    item.summary !== undefined
      ? clipTextToBudget(neutralizeText(item.summary), Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars)))
      : undefined;
  const detailsCap = item.details
    ? capUnknownRecordForOutput(item.details, Math.max(0, Math.floor(maxChars / 2)))
    : undefined;
  return {
    ...(item.id !== undefined ? { id: cleanId(item.id) } : {}),
    ...(item.eventType !== undefined ? { eventType: cleanMetadata(item.eventType) } : {}),
    ...(item.actor !== undefined ? { actor: cleanMetadata(item.actor) } : {}),
    ...(item.timestamp !== undefined ? { timestamp: cleanMetadata(item.timestamp) } : {}),
    ...(summary !== undefined
      ? { summary: summary.text, ...(summary.truncated ? { summaryTruncated: true } : {}) }
      : {}),
    ...(detailsCap
      ? {
          details: detailsCap.record,
          ...(detailsCap.truncated ? { detailsTruncated: true } : {}),
          ...(detailsCap.omittedCount > 0 ? { detailsOmittedCount: detailsCap.omittedCount } : {}),
        }
      : {}),
  };
}

function summarizeInstallTokenMeta(meta: CosmosPrivateNetworkInstallTokenMeta) {
  return {
    tokenId: cleanId(meta.tokenId) ?? "",
    ...(meta.createdAt !== undefined ? { createdAt: cleanMetadata(meta.createdAt) } : {}),
    ...(meta.expiresAt !== undefined ? { expiresAt: cleanMetadata(meta.expiresAt) } : {}),
    ...(meta.revokedAt !== undefined ? { revokedAt: cleanMetadata(meta.revokedAt) } : {}),
    ...(meta.usedAt !== undefined ? { usedAt: cleanMetadata(meta.usedAt) } : {}),
    ...(meta.createdBy !== undefined ? { createdBy: cleanMetadata(meta.createdBy) } : {}),
    ...(meta.status !== undefined ? { status: cleanMetadata(meta.status) } : {}),
  };
}

function summarizeNetworkRoute(route: CosmosPrivateNetworkRoute, maxChars: number) {
  const grants = capArrayByBudget(
    route.grants.map(summarizePrincipal),
    Math.max(0, Math.floor(maxChars / 2)),
  );
  return {
    name: cleanMetadata(route.name) ?? "",
    ...(route.routeGeneration !== undefined ? { routeGeneration: route.routeGeneration } : {}),
    ...(route.upstream !== undefined ? { upstream: cleanMetadata(route.upstream) } : {}),
    ...(route.status !== undefined ? { status: cleanMetadata(route.status) } : {}),
    grants: grants.items,
    ...(grants.omittedCount > 0 ? { grantsOmittedCount: grants.omittedCount } : {}),
  };
}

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

const MAX_RESOURCE_VERSION_CHARS = 128;

function formatAmbiguousMutationError(
  action: string,
  note: string,
  err: unknown,
  idempotencyKey?: string,
  expectedResourceVersion?: string | number,
): string {
  if (err instanceof CosmosApiError && err.notDispatched === true) {
    return `Cosmos ${action} failed before the mutation was sent (not applied). Refresh state before retrying. Details: ${formatErrorMessage(err)}`;
  }
  if (isExplicitRejectionError(err)) {
    return `Cosmos ${action} was rejected (not applied). Refresh state before retrying. Details: ${formatErrorMessage(err)}`;
  }
  const rvHint = expectedResourceVersion !== undefined
    ? ` Expected resource version: ${cleanMetadata(String(expectedResourceVersion), MAX_RESOURCE_VERSION_CHARS) ?? "(invalid)"}.`
    : "";
  const keyHint = idempotencyKey !== undefined
    ? (action === "reconcile_repositories"
        ? ` Idempotency key: ${idempotencyKey} — inspect the active operation first before retrying (with this key and the pinned expected resource version).`
        : ` Idempotency key: ${idempotencyKey} — retry with this key and identical parameters, or inspect first.`)
    : "";
  return `Cosmos ${action} did not return a confirmed response (${note}).${rvHint}${keyHint} Details: ${formatErrorMessage(err)}`;
}

function summarizeOptionalModalImageId(
  modalImageId: string | undefined,
): { modalImageId?: string; modalImageIdOmitted?: true } {
  if (modalImageId === undefined) return {};
  const cleaned = cleanId(modalImageId);
  if (cleaned === undefined || cleaned.length === 0) return {};
  if (cleaned.length > MAX_RESOURCE_ID_CHARS) return { modalImageIdOmitted: true };
  return { modalImageId: cleaned };
}

const NET_CERT_FP_ACTIONS: Readonly<Record<
  "approve_ca" | "revoke_ca" | "revoke_server_cert",
  {
    method: "approvePrivateNetworkCa" | "revokePrivateNetworkCa" | "revokePrivateNetworkServerCert";
    title: string;
    fingerprintLabel: string;
    header: string;
    pastState: string;
  }
>> = {
  approve_ca: {
    method: "approvePrivateNetworkCa",
    title: "Approve Cosmos Private Network CA",
    fingerprintLabel: "CA Fingerprint",
    header: "NETWORK SECURITY: Approving this CA certificate trusts certificates it signs on this private network.",
    pastState: "the CA may already be approved",
  },
  revoke_ca: {
    method: "revokePrivateNetworkCa",
    title: "Revoke Cosmos Private Network CA",
    fingerprintLabel: "CA Fingerprint",
    header: "NETWORK SECURITY: Revoking this CA distrusts certificates signed by it on this private network.",
    pastState: "the CA may already be revoked",
  },
  revoke_server_cert: {
    method: "revokePrivateNetworkServerCert",
    title: "Revoke Cosmos Private Network Server Certificate",
    fingerprintLabel: "Server Cert Fingerprint",
    header: "NETWORK SECURITY: Revoking this server certificate immediately invalidates it for this private network.",
    pastState: "the certificate may already be revoked",
  },
};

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
      typeof current !== "string" ||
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

function buildBaseImageResult(image: CosmosBaseImage) {
  return budgetedItemPayload(
    { untrusted: true as const, untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL },
    "baseImage",
    { imageId: cleanId(image.imageId) ?? "" },
    (remaining) => renderWithinBudget(remaining, remaining, (budget) => summarizeBaseImage(image, budget)),
  );
}

function buildOperationResult(operation: CosmosEnvironmentOperation, idempotencyKey?: string, environment?: CosmosBaseImage) {
  const payload = renderWithinBudget(MAX_TRANSCRIPT_TOTAL_CHARS, MAX_TRANSCRIPT_TOTAL_CHARS, (budget) => ({
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
    operation: summarizeOperation(operation, budget),
    ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
    ...(environment ? { baseImage: summarizeBaseImage(environment, Math.floor(budget / 2)) } : {}),
  }));
  if ((JSON.stringify(payload) ?? "").length > MAX_TRANSCRIPT_TOTAL_CHARS) {
    throw new Error(OVERSIZED_PAYLOAD_ERROR);
  }
  return payload;
}

function buildPoolResult(pool: CosmosDaemonPool) {
  return budgetedItemPayload(
    { untrusted: true as const, untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL },
    "pool",
    { id: cleanId(pool.id) ?? "" },
    (remaining) => renderWithinBudget(remaining, remaining, (budget) => summarizeDaemonPool(pool, budget)),
  );
}

function buildNetworkResult(network: CosmosPrivateNetwork, idempotencyKey?: string) {
  return budgetedItemPayload(
    {
      untrusted: true as const,
      untrustedContentLabel: UNTRUSTED_NETWORK_LABEL,
      ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
    },
    "network",
    { tunnelId: cleanId(network.tunnelId) ?? "" },
    (remaining) => renderWithinBudget(remaining, remaining, (budget) => summarizePrivateNetwork(network, budget)),
  );
}

function buildNetworkAckResult(ack: CosmosPrivateNetworkMutationAck, idempotencyKey?: string) {
  return budgetedItemPayload(
    {
      untrusted: true as const,
      untrustedContentLabel: UNTRUSTED_NETWORK_LABEL,
      ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
    },
    "ack",
    { recognized: ack.recognized, message: "" },
    (remaining) => renderWithinBudget(remaining, remaining, (budget) => summarizeNetworkAck(ack, budget)),
  );
}

// --- Tool Registration ---

export function registerCosmosEnvNetTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
): void {
  const { Type } = pi.typebox;

  const singleLineIdSchema = (description: string) =>
    Type.String({ minLength: 1, pattern: SINGLE_LINE_SCHEMA_PATTERN, description });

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

  const resourceVersionSchema = Type.Union([
    Type.Number({ minimum: 0, description: "Non-negative integer resource version." }),
    singleLineIdSchema("Resource version string."),
  ]);

  const repoSchema = Type.Object(
    {
      owner: singleLineIdSchema("Repository owner."),
      name: singleLineIdSchema("Repository name."),
      branch: Type.Optional(singleLineIdSchema("Optional branch name.")),
      host: Type.Optional(singleLineIdSchema("Optional Git host.")),
      project: Type.Optional(singleLineIdSchema("Optional project name.")),
    },
    { additionalProperties: false },
  );

  const principalSchema = Type.Object(
    {
      principalType: Type.Union(
        COSMOS_NETWORK_PRINCIPAL_TYPES.map((t) => Type.Literal(t)),
        { description: "Principal type." },
      ),
      principalId: Type.Optional(
        Type.String({ description: "Principal ID (must be empty or omitted for SELF and TENANT)." }),
      ),
    },
    { additionalProperties: false },
  );

  // =========================================================================
  // 1. READ: cosmos_inspect_environment
  // =========================================================================
  deps.registerReadTool(
    "cosmos_inspect_environment",
    "Cosmos: Inspect Environment",
    "Inspect an Augment Cosmos base image, daemon pool, daemon VM, builds, versions (env var names only, never values), or operations.",
    Type.Object(
      {
        action: Type.Union([
          Type.Literal("get"),
          Type.Literal("builds"),
          Type.Literal("versions"),
          Type.Literal("get_version"),
          Type.Literal("get_operation"),
          Type.Literal("active_operation"),
        ]),
        baseImageId: Type.Optional(singleLineIdSchema('Base image ID (action: "get", XOR with daemonPoolId/daemonVmId).')),
        daemonPoolId: Type.Optional(singleLineIdSchema('Daemon pool ID (action: "get", XOR with baseImageId/daemonVmId).')),
        daemonVmId: Type.Optional(singleLineIdSchema('Daemon VM ID (action: "get", XOR with baseImageId/daemonPoolId).')),
        imageId: Type.Optional(singleLineIdSchema('Base image ID (actions: "builds", "versions", "get_version").')),
        includeUpdateScripts: Type.Optional(Type.Boolean({ description: 'Include update scripts in "builds" output (budget-capped).' })),
        limit: Type.Optional(
          Type.Number({ minimum: 1, maximum: MAX_ENVIRONMENT_VERSIONS_LIMIT, description: 'Max versions to return (1..200).' }),
        ),
        resourceVersion: Type.Optional(resourceVersionSchema),
        operationId: Type.Optional(singleLineIdSchema('Environment operation ID (action: "get_operation").')),
        environmentId: Type.Optional(singleLineIdSchema('Environment ID (action: "active_operation").')),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, _settings, client) => {
      const action = readOptionalString(params, "action");
      switch (action) {
        case "get": {
          assertAllowedKeys(params, ENV_GET_KEYS, "get");
          if (!client.getEnvironment) {
            throw new Error("Cosmos client does not support getEnvironment.");
          }
          const baseImageId = validateOptionalId(params.baseImageId, "baseImageId");
          const daemonPoolId = validateOptionalId(params.daemonPoolId, "daemonPoolId");
          const daemonVmId = validateOptionalId(params.daemonVmId, "daemonVmId");
          const refs: CosmosEnvironmentRef[] = [];
          if (baseImageId !== undefined) refs.push({ baseImageId });
          if (daemonPoolId !== undefined) refs.push({ daemonPoolId });
          if (daemonVmId !== undefined) refs.push({ daemonVmId });
          if (refs.length !== 1 || !refs[0]) {
            throw new Error("Invalid get: specify exactly one of baseImageId, daemonPoolId, or daemonVmId.");
          }
          const res = await client.getEnvironment(refs[0], signal);
          return summarizeEnvironmentGetResult(res);
        }
        case "builds": {
          assertAllowedKeys(params, ENV_BUILDS_KEYS, "builds");
          if (!client.listBaseImageBuilds) {
            throw new Error("Cosmos client does not support listBaseImageBuilds.");
          }
          const imageId = validateRequiredId(params.imageId, "imageId");
          const includeUpdateScripts = readOptionalBoolean(params, "includeUpdateScripts") ?? false;
          const res = await client.listBaseImageBuilds({ imageId, includeUpdateScripts, signal });
          return budgetedListPayload(
            { untrusted: true as const, untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL, imageId },
            "builds",
            res.builds,
            (build, remaining) =>
              renderWithinBudget(remaining, remaining, (budget) =>
                summarizeBaseImageBuild(build, includeUpdateScripts, budget),
              ),
          );
        }
        case "versions": {
          assertAllowedKeys(params, ENV_VERSIONS_KEYS, "versions");
          if (!client.listBaseImageVersions) {
            throw new Error("Cosmos client does not support listBaseImageVersions.");
          }
          const imageId = validateRequiredId(params.imageId, "imageId");
          const limit = parseOptionalPositiveLimit(params.limit, "limit", MAX_ENVIRONMENT_VERSIONS_LIMIT);
          const res = await client.listBaseImageVersions({ imageId, limit, signal });
          return budgetedListPayload(
            { untrusted: true as const, untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL, imageId },
            "versions",
            res.versions,
            (ver, remaining) =>
              renderWithinBudget(remaining, remaining, (budget) => summarizeBaseImageVersion(ver, budget)),
          );
        }
        case "get_version": {
          assertAllowedKeys(params, ENV_GET_VERSION_KEYS, "get_version");
          if (!client.getBaseImageVersion) {
            throw new Error("Cosmos client does not support getBaseImageVersion.");
          }
          const imageId = validateRequiredId(params.imageId, "imageId");
          const resourceVersion = parseResourceVersion(params.resourceVersion, "resourceVersion");
          const ver = await client.getBaseImageVersion({ imageId, resourceVersion, signal });
          return budgetedItemPayload(
            { untrusted: true as const, untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL, imageId },
            "version",
            { resourceVersion: ver.resourceVersion, modifiedBy: "", changeType: "" },
            (remaining) =>
              renderWithinBudget(remaining, remaining, (budget) => summarizeBaseImageVersion(ver, budget)),
          );
        }
        case "get_operation": {
          assertAllowedKeys(params, ENV_GET_OP_KEYS, "get_operation");
          if (!client.getEnvironmentOperation) {
            throw new Error("Cosmos client does not support getEnvironmentOperation.");
          }
          const operationId = validateRequiredId(params.operationId, "operationId");
          const op = await client.getEnvironmentOperation(operationId, signal);
          return budgetedItemPayload(
            { untrusted: true as const, untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL },
            "operation",
            {
              operationId: cleanId(op.operationId) ?? "",
              environmentId: cleanId(op.environmentId) ?? "",
              operationType: op.operationType,
              state: op.state,
              phase: op.phase,
            },
            (remaining) => renderWithinBudget(remaining, remaining, (budget) => summarizeOperation(op, budget)),
          );
        }
        case "active_operation": {
          assertAllowedKeys(params, ENV_ACTIVE_OP_KEYS, "active_operation");
          if (!client.getActiveEnvironmentOperation) {
            throw new Error("Cosmos client does not support getActiveEnvironmentOperation.");
          }
          const environmentId = validateRequiredId(params.environmentId, "environmentId");
          const op = await client.getActiveEnvironmentOperation(environmentId, signal);
          if (op === undefined) {
            return {
              untrusted: true as const,
              untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
              active: false as const,
            };
          }
          return budgetedItemPayload(
            { untrusted: true as const, untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL, active: true as const },
            "operation",
            {
              operationId: cleanId(op.operationId) ?? "",
              environmentId: cleanId(op.environmentId) ?? "",
              operationType: op.operationType,
              state: op.state,
              phase: op.phase,
            },
            (remaining) => renderWithinBudget(remaining, remaining, (budget) => summarizeOperation(op, budget)),
          );
        }
        default:
          throw new Error(
            'Invalid action: expected "get", "builds", "versions", "get_version", "get_operation", or "active_operation".',
          );
      }
    },
  );

  // =========================================================================
  // 2. READ: cosmos_list_tunnels
  // =========================================================================
  deps.registerReadTool(
    "cosmos_list_tunnels",
    "Cosmos: List Tunnels",
    "List Poseidon loopback tunnels attached to an Augment Cosmos cloud session.",
    Type.Object(
      {
        agentId: singleLineIdSchema("Target Cosmos agent/session ID."),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, _settings, client) => {
      if (!client.listTunnels) {
        throw new Error("Cosmos client does not support listTunnels.");
      }
      const agentId = validateRequiredId(params.agentId, "agentId");
      const res = await client.listTunnels(agentId, signal);
      return budgetedListPayload(
        { untrusted: true as const, untrustedContentLabel: UNTRUSTED_TUNNEL_LABEL, agentId },
        "tunnels",
        res.tunnels,
        (tunnel, remaining) => renderWithinBudget(remaining, remaining, (budget) => summarizeTunnel(tunnel, budget)),
      );
    },
  );

  // =========================================================================
  // 3. READ: cosmos_inspect_network
  // =========================================================================
  deps.registerReadTool(
    "cosmos_inspect_network",
    "Cosmos: Inspect Private Network",
    "Inspect Augment Cosmos private networks, CAs, federation rules, connector policy, replicas, activity, install-token metadata, and routes (never returns setupUrl or secret tokens).",
    Type.Object(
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
        includeArchived: Type.Optional(Type.Boolean({ description: 'Include archived networks (action: "list").' })),
        tunnelId: Type.Optional(singleLineIdSchema("Private network tunnel ID.")),
        pageSize: Type.Optional(
          Type.Number({ minimum: 1, maximum: MAX_ACTIVITY_PAGE_SIZE, description: 'Activity page size (1..200).' }),
        ),
        pageToken: Type.Optional(singleLineIdSchema('Optional pagination token (action: "activity").')),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, _settings, client) => {
      const action = readOptionalString(params, "action");
      switch (action) {
        case "list": {
          assertAllowedKeys(params, NET_LIST_KEYS, "list");
          if (!client.listPrivateNetworks) {
            throw new Error("Cosmos client does not support listPrivateNetworks.");
          }
          const includeArchived = readOptionalBoolean(params, "includeArchived");
          const res = await client.listPrivateNetworks({ includeArchived, signal });
          return budgetedListPayload(
            { untrusted: true as const, untrustedContentLabel: UNTRUSTED_NETWORK_LABEL },
            "networks",
            res.networks,
            (net, remaining) =>
              renderWithinBudget(remaining, remaining, (budget) => summarizePrivateNetwork(net, budget)),
          );
        }
        case "get": {
          assertAllowedKeys(params, NET_GET_KEYS, "get");
          if (!client.getPrivateNetwork) {
            throw new Error("Cosmos client does not support getPrivateNetwork.");
          }
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const res = await client.getPrivateNetwork(tunnelId, signal);
          // Explicitly omit setupUrl — return ONLY allowlisted fields.
          const payload = renderWithinBudget(MAX_TRANSCRIPT_TOTAL_CHARS, MAX_TRANSCRIPT_TOTAL_CHARS, (budget) => {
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
              untrusted: true as const,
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
          if ((JSON.stringify(payload) ?? "").length > MAX_TRANSCRIPT_TOTAL_CHARS) {
            throw new Error(OVERSIZED_PAYLOAD_ERROR);
          }
          return payload;
        }
        case "policy": {
          assertAllowedKeys(params, NET_POLICY_KEYS, "policy");
          if (!client.getPrivateNetworkPolicy) {
            throw new Error("Cosmos client does not support getPrivateNetworkPolicy.");
          }
          const policy = await client.getPrivateNetworkPolicy(signal);
          return {
            untrusted: true as const,
            untrustedContentLabel: UNTRUSTED_NETWORK_LABEL,
            ...summarizeNetworkPolicy(policy),
          };
        }
        case "replicas": {
          assertAllowedKeys(params, NET_REPLICAS_KEYS, "replicas");
          if (!client.listPrivateNetworkReplicas) {
            throw new Error("Cosmos client does not support listPrivateNetworkReplicas.");
          }
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const res = await client.listPrivateNetworkReplicas(tunnelId, signal);
          return budgetedListPayload(
            { untrusted: true as const, untrustedContentLabel: UNTRUSTED_NETWORK_LABEL, tunnelId },
            "replicas",
            res.replicas,
            (replica, remaining) =>
              renderWithinBudget(remaining, remaining, (budget) => summarizeNetworkReplica(replica, budget)),
          );
        }
        case "activity": {
          assertAllowedKeys(params, NET_ACTIVITY_KEYS, "activity");
          if (!client.listPrivateNetworkActivity) {
            throw new Error("Cosmos client does not support listPrivateNetworkActivity.");
          }
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const pageSize = parseOptionalPositiveLimit(params.pageSize, "pageSize", MAX_ACTIVITY_PAGE_SIZE);
          const pageToken = validateOptionalId(params.pageToken, "pageToken");
          const res = await client.listPrivateNetworkActivity({ tunnelId, pageSize, pageToken, signal });
          return budgetedListPayload(
            {
              untrusted: true as const,
              untrustedContentLabel: UNTRUSTED_NETWORK_LABEL,
              tunnelId,
              ...(res.nextPageToken !== undefined ? { nextPageToken: res.nextPageToken } : {}),
            },
            "events",
            res.events,
            (item, remaining) =>
              renderWithinBudget(remaining, remaining, (budget) => summarizeNetworkActivity(item, budget)),
          );
        }
        case "install_tokens": {
          assertAllowedKeys(params, NET_INSTALL_TOKENS_KEYS, "install_tokens");
          if (!client.listPrivateNetworkInstallTokens) {
            throw new Error("Cosmos client does not support listPrivateNetworkInstallTokens.");
          }
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const res = await client.listPrivateNetworkInstallTokens(tunnelId, signal);
          return budgetedListPayload(
            { untrusted: true as const, untrustedContentLabel: UNTRUSTED_NETWORK_LABEL, tunnelId },
            "tokens",
            res.tokens,
            (meta) => summarizeInstallTokenMeta(meta),
          );
        }
        case "routes": {
          assertAllowedKeys(params, NET_ROUTES_KEYS, "routes");
          if (!client.listPrivateNetworkRoutes) {
            throw new Error("Cosmos client does not support listPrivateNetworkRoutes.");
          }
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const res = await client.listPrivateNetworkRoutes(tunnelId, signal);
          return budgetedListPayload(
            { untrusted: true as const, untrustedContentLabel: UNTRUSTED_NETWORK_LABEL, tunnelId },
            "routes",
            res.routes,
            (route, remaining) =>
              renderWithinBudget(remaining, remaining, (budget) => summarizeNetworkRoute(route, budget)),
          );
        }
        default:
          throw new Error(
            'Invalid action: expected "list", "get", "policy", "replicas", "activity", "install_tokens", or "routes".',
          );
      }
    },
  );

  // =========================================================================
  // 4. MUTATING: cosmos_manage_environment
  // =========================================================================
  deps.registerMutatingTool(
    "cosmos_manage_environment",
    "Cosmos: Manage Environment",
    "Create, update, rebuild, refresh, reconcile, restore, duplicate, cancel operations on base images or manage daemon pools (opt-in; requires enableInfraNetworkTools and interactive TUI one-shot approval; env var values are forbidden and TUI-only).",
    Type.Object(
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
        imageId: Type.Optional(singleLineIdSchema("Target base image ID.")),
        sourceImageId: Type.Optional(singleLineIdSchema('Source base image ID (action: "duplicate_base_image").')),
        environmentId: Type.Optional(singleLineIdSchema("Target environment ID.")),
        poolId: Type.Optional(singleLineIdSchema("Target daemon pool ID.")),
        operationId: Type.Optional(singleLineIdSchema('Operation ID (action: "cancel_operation").')),
        expectedResourceVersion: Type.Optional(resourceVersionSchema),
        expectedCurrentVersion: Type.Optional(singleLineIdSchema("Expected current image version for optimistic concurrency.")),
        displayName: Type.Optional(singleLineIdSchema("Display name.")),
        newDisplayName: Type.Optional(singleLineIdSchema('Display name for duplicate (action: "duplicate_base_image").')),
        description: Type.Optional(Type.String({ description: "Description text." })),
        visibility: Type.Optional(visibilitySchema),
        sandboxProviderId: Type.Optional(singleLineIdSchema("Sandbox provider ID.")),
        baseImage: Type.Optional(singleLineIdSchema("Base image reference.")),
        baseImageRef: Type.Optional(singleLineIdSchema("Base image reference for rebuild.")),
        refreshEnabled: Type.Optional(Type.Boolean({ description: "Enable scheduled image refresh." })),
        repos: Type.Optional(Type.Array(repoSchema, { maxItems: MAX_ENVIRONMENT_REPOS })),
        envVarDeletes: Type.Optional(
          Type.Array(
            Type.String({ minLength: 1, maxLength: MAX_ENV_VAR_NAME_CHARS, pattern: ENV_VAR_NAME_RE.source }),
            { description: "Names-only env vars to delete (values are never accepted via LLM tools)." },
          ),
        ),
        tags: Type.Optional(
          Type.Object(
            {},
            {
              additionalProperties: Type.String({
                maxLength: MAX_METADATA_FIELD_CHARS,
                pattern: "^[^\\r\\n\\t\\x00-\\x1f\\x7f\\u2028\\u2029]*$",
                description: "Single-line tag value.",
              }),
              description: `Single-line string key/value tags (max ${MAX_ENVIRONMENT_TAGS} entries).`,
            },
          ),
        ),
        spaceId: Type.Optional(singleLineIdSchema("Space ID.")),
        provisionScript: Type.Optional(Type.String({ description: "Provision script executed on the VM during rebuild." })),
        vmStartupScript: Type.Optional(Type.String({ description: "VM startup script executed during rebuild." })),
        script: Type.Optional(Type.String({ description: "Snapshot update script executed on the VM." })),
        useDefaultScripts: Type.Optional(Type.Boolean({ description: "Sync rebuild only: use default scripts." })),
        registryCredentialName: Type.Optional(singleLineIdSchema("Async /start only: registry credential name.")),
        sync: Type.Optional(Type.Boolean({ description: "Opt in to synchronous route instead of default async /start." })),
        idempotencyKey: Type.Optional(singleLineIdSchema("Optional idempotency key (1..128 printable non-whitespace ASCII).")),
        connectorUserId: Type.Optional(singleLineIdSchema("Pool connector user ID (XOR with connectorServiceAccount).")),
        connectorServiceAccount: Type.Optional(singleLineIdSchema("Pool connector service account name (XOR with connectorUserId).")),
        workspaceIsolationPolicy: Type.Optional(workspaceIsolationSchema),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      // Block forbidden env-var value keys & [REDACTED] placeholders before anything else.
      assertNoForbiddenEnvSecrets(params, "params");
      const action = readOptionalString(params, "action");

      switch (action) {
        case "create_base_image": {
          assertAllowedKeys(params, MANAGE_ENV_CREATE_IMAGE_KEYS, "create_base_image");
          const sync = readOptionalBoolean(params, "sync") ?? false;
          const displayName = validateSingleLineInput(params.displayName, "displayName", {
            required: true,
            maxLength: MAX_METADATA_FIELD_CHARS,
          }) as string;
          const description = parseOptionalRawDescription(params.description);
          const visibility = parseVisibility(params.visibility);
          const sandboxProviderId = validateOptionalId(params.sandboxProviderId, "sandboxProviderId");
          const baseImage = validateSingleLineInput(params.baseImage, "baseImage", { maxLength: MAX_METADATA_FIELD_CHARS });
          const refreshEnabled = readOptionalBoolean(params, "refreshEnabled");
          const repos = parseRepos(params.repos);
          const tags = parseTagsMap(params.tags);
          const spaceId = validateOptionalId(params.spaceId, "spaceId");
          const suppliedIdempotencyKey = parseOptionalEnvIdempotencyKey(params.idempotencyKey);
          const registryCredentialName = validateSingleLineInput(
            params.registryCredentialName,
            "registryCredentialName",
            { maxLength: MAX_METADATA_FIELD_CHARS },
          );
          if (sync && (suppliedIdempotencyKey !== undefined || registryCredentialName !== undefined)) {
            throw new Error("Invalid create_base_image: idempotencyKey and registryCredentialName are only supported when sync is false.");
          }
          const idempotencyKey = sync ? undefined : (suppliedIdempotencyKey ?? randomUUID());
          if (sync ? !client.createBaseImage : !client.startCreateBaseImage) {
            throw new Error(`Cosmos client does not support ${sync ? "createBaseImage" : "startCreateBaseImage"}.`);
          }
          const createSync = client.createBaseImage?.bind(client);
          const createAsync = client.startCreateBaseImage?.bind(client);
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: "create_base_image", exact: true },
            { label: "Mode", value: sync ? "sync" : "async (/start)", exact: true },
            { label: "Display Name", value: displayName, exact: true },
            ...(description !== undefined ? [{ label: "Description", value: description, kind: "payload" as const }] : []),
            ...(visibility !== undefined ? [{ label: "Visibility", value: String(visibility), exact: true }] : []),
            ...(sandboxProviderId !== undefined ? [{ label: "Sandbox Provider ID", value: sandboxProviderId, exact: true }] : []),
            ...(baseImage !== undefined ? [{ label: "Base Image", value: baseImage, exact: true }] : []),
            ...(refreshEnabled !== undefined ? [{ label: "Refresh Enabled", value: String(refreshEnabled), exact: true }] : []),
            ...(repos !== undefined ? [{ label: "Repos", value: "", kind: "json" as const, json: repos }] : []),
            ...(tags !== undefined ? [{ label: "Tags", value: "", kind: "json" as const, json: tags }] : []),
            ...(spaceId !== undefined ? [{ label: "Space ID", value: spaceId, exact: true }] : []),
            ...(registryCredentialName !== undefined ? [{ label: "Registry Credential", value: registryCredentialName, exact: true }] : []),
            ...(idempotencyKey !== undefined ? [{ label: "Idempotency Key", value: idempotencyKey, exact: true }] : []),
          ];
          return {
            prompt: buildActionApprovalPrompt("Create Cosmos Base Image", fields),
            commit: async (_freshSettings, pollSignal) => {
              try {
                if (sync && createSync) {
                  const created = await createSync({
                    displayName,
                    description,
                    visibility,
                    sandboxProviderId,
                    baseImage,
                    refreshEnabled,
                    repos,
                    tags,
                    spaceId,
                    signal: pollSignal,
                  });
                  return makeJsonResult(buildBaseImageResult(created));
                }
                if (!createAsync) throw new Error("Cosmos client does not support startCreateBaseImage.");
                const started = await createAsync({
                  displayName,
                  description,
                  visibility,
                  sandboxProviderId,
                  baseImage,
                  refreshEnabled,
                  repos,
                  tags,
                  spaceId,
                  idempotencyKey,
                  registryCredentialName,
                  signal: pollSignal,
                });
                return makeJsonResult(buildOperationResult(started.operation, started.idempotencyKey, started.environment));
              } catch (err) {
                return makeErrorResult(
                  formatAmbiguousMutationError(
                    "create_base_image",
                    "the remote action may already have taken effect",
                    err,
                    idempotencyKey,
                  ),
                );
              }
            },
          };
        }

        case "update_base_image": {
          assertAllowedKeys(params, MANAGE_ENV_UPDATE_IMAGE_KEYS, "update_base_image");
          if (!client.getEnvironment || !client.updateBaseImage) {
            throw new Error("Cosmos client does not support getEnvironment/updateBaseImage.");
          }
          const updateBaseImage = client.updateBaseImage.bind(client);
          const imageId = validateRequiredId(params.imageId, "imageId");
          const suppliedRv = parseOptionalResourceVersion(params.expectedResourceVersion, "expectedResourceVersion");
          const sandboxProviderId = validateOptionalId(params.sandboxProviderId, "sandboxProviderId");
          const displayName = validateSingleLineInput(params.displayName, "displayName", { maxLength: MAX_METADATA_FIELD_CHARS });
          const description = parseOptionalRawDescription(params.description);
          const visibility = parseVisibility(params.visibility);
          const baseImage = validateSingleLineInput(params.baseImage, "baseImage", { maxLength: MAX_METADATA_FIELD_CHARS });
          const refreshEnabled = readOptionalBoolean(params, "refreshEnabled");
          const repos = parseRepos(params.repos);
          const envVarDeletes = parseEnvVarDeletes(params.envVarDeletes);
          const tags = parseTagsMap(params.tags);
          const spaceId = validateOptionalId(params.spaceId, "spaceId");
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
          const currentRes = await client.getEnvironment({ baseImageId: imageId }, signal);
          const current = currentRes.baseImage;
          const expectedResourceVersion = resolveExpectedResourceVersion(
            suppliedRv,
            current?.resourceVersion,
            "resourceVersion",
          );
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: "update_base_image", exact: true },
            { label: "Image ID", value: imageId, exact: true },
            { label: "Expected Resource Version", value: String(expectedResourceVersion), exact: true },
            ...(displayName !== undefined
              ? [
                  { label: "Current Display Name", value: current?.displayName ?? "(unknown)", exact: true },
                  { label: "New Display Name", value: displayName, exact: true },
                ]
              : []),
            ...(description !== undefined
              ? [
                  { label: "Current Description", value: current?.description ?? "(none)", kind: "payload" as const },
                  { label: "New Description", value: description, kind: "payload" as const },
                ]
              : []),
            ...(visibility !== undefined
              ? [
                  { label: "Current Visibility", value: current?.visibility ?? "(unknown)", exact: true },
                  { label: "New Visibility", value: String(visibility), exact: true },
                ]
              : []),
            ...(sandboxProviderId !== undefined
              ? [
                  { label: "Current Sandbox Provider", value: current?.sandboxProviderId ?? "(none)", exact: true },
                  { label: "New Sandbox Provider", value: sandboxProviderId, exact: true },
                ]
              : []),
            ...(baseImage !== undefined
              ? [
                  { label: "Current Base Image", value: current?.baseImage ?? "(none)", exact: true },
                  { label: "New Base Image", value: baseImage, exact: true },
                ]
              : []),
            ...(refreshEnabled !== undefined
              ? [
                  { label: "Current Refresh Enabled", value: String(current?.refreshEnabled ?? "unknown"), exact: true },
                  { label: "New Refresh Enabled", value: String(refreshEnabled), exact: true },
                ]
              : []),
            ...(repos !== undefined
              ? [
                  { label: "Current Repos", value: "", kind: "json" as const, json: current?.repos ?? [] },
                  { label: "New Repos", value: "", kind: "json" as const, json: repos },
                ]
              : []),
            ...(envVarDeletes !== undefined && envVarDeletes.length > 0
              ? [
                  { label: "Current Env Var Names", value: "", kind: "json" as const, json: current?.envVarNames ?? [] },
                  { label: "Delete Env Var Names", value: "", kind: "json" as const, json: envVarDeletes },
                ]
              : []),
            ...(tags !== undefined
              ? [
                  { label: "Current Tags", value: "", kind: "json" as const, json: current?.tags ?? {} },
                  { label: "New Tags", value: "", kind: "json" as const, json: tags },
                ]
              : []),
            ...(spaceId !== undefined
              ? [
                  { label: "Current Space ID", value: current?.spaceId ?? "(none)", exact: true },
                  { label: "New Space ID", value: spaceId, exact: true },
                ]
              : []),
          ];
          return {
            prompt: buildActionApprovalPrompt("Update Cosmos Base Image", fields),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const updated = await updateBaseImage({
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
                  signal: pollSignal,
                });
                return makeJsonResult(buildBaseImageResult(updated));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos update_base_image did not return a confirmed response (the remote action may already have taken effect). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        case "duplicate_base_image": {
          assertAllowedKeys(params, MANAGE_ENV_DUPLICATE_IMAGE_KEYS, "duplicate_base_image");
          if (!client.duplicateBaseImage) {
            throw new Error("Cosmos client does not support duplicateBaseImage.");
          }
          const duplicateBaseImage = client.duplicateBaseImage.bind(client);
          const sourceImageId = validateRequiredId(params.sourceImageId, "sourceImageId");
          const newDisplayName = validateSingleLineInput(params.newDisplayName, "newDisplayName", {
            required: true,
            maxLength: MAX_METADATA_FIELD_CHARS,
          }) as string;
          const visibility = parseVisibility(params.visibility);
          return {
            prompt: buildActionApprovalPrompt("Duplicate Cosmos Base Image", [
              { label: "Action", value: "duplicate_base_image", exact: true },
              { label: "Source Image ID", value: sourceImageId, exact: true },
              { label: "New Display Name", value: newDisplayName, exact: true },
              ...(visibility !== undefined ? [{ label: "Visibility", value: String(visibility), exact: true }] : []),
            ]),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const dup = await duplicateBaseImage({ sourceImageId, newDisplayName, visibility, signal: pollSignal });
                return makeJsonResult(buildBaseImageResult(dup));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos duplicate_base_image did not return a confirmed response (the remote action may already have taken effect). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        case "restore_base_image": {
          assertAllowedKeys(params, MANAGE_ENV_RESTORE_IMAGE_KEYS, "restore_base_image");
          if (!client.restoreBaseImage) {
            throw new Error("Cosmos client does not support restoreBaseImage.");
          }
          const restoreBaseImage = client.restoreBaseImage.bind(client);
          const imageId = validateRequiredId(params.imageId, "imageId");
          return {
            prompt: buildActionApprovalPrompt("Restore Cosmos Base Image", [
              { label: "Action", value: "restore_base_image", exact: true },
              { label: "Image ID", value: imageId, exact: true },
            ]),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const restored = await restoreBaseImage(imageId, pollSignal);
                return makeJsonResult(buildBaseImageResult(restored));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos restore_base_image did not return a confirmed response (the remote action may already have taken effect). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        case "rebuild_base_image": {
          assertAllowedKeys(params, MANAGE_ENV_REBUILD_IMAGE_KEYS, "rebuild_base_image");
          const sync = readOptionalBoolean(params, "sync") ?? false;
          const imageId = validateRequiredId(params.imageId, "imageId");
          const provisionScript = parseOptionalScript(params.provisionScript, "provisionScript");
          const vmStartupScript = parseOptionalScript(params.vmStartupScript, "vmStartupScript");
          const baseImageRef = validateSingleLineInput(params.baseImageRef, "baseImageRef", {
            maxLength: MAX_METADATA_FIELD_CHARS,
          });
          const useDefaultScripts = readOptionalBoolean(params, "useDefaultScripts");
          const registryCredentialName = validateSingleLineInput(
            params.registryCredentialName,
            "registryCredentialName",
            { maxLength: MAX_METADATA_FIELD_CHARS },
          );
          const suppliedIdempotencyKey = parseOptionalEnvIdempotencyKey(params.idempotencyKey);
          if (sync && (suppliedIdempotencyKey !== undefined || registryCredentialName !== undefined)) {
            throw new Error("Invalid rebuild_base_image: idempotencyKey and registryCredentialName are only supported when sync is false.");
          }
          if (!sync && useDefaultScripts !== undefined) {
            throw new Error("Invalid rebuild_base_image: useDefaultScripts is only supported when sync is true.");
          }
          const idempotencyKey = sync ? undefined : (suppliedIdempotencyKey ?? randomUUID());
          if (sync ? !client.rebuildBaseImage : !client.startRebuildBaseImage) {
            throw new Error(`Cosmos client does not support ${sync ? "rebuildBaseImage" : "startRebuildBaseImage"}.`);
          }
          const rebuildSync = client.rebuildBaseImage?.bind(client);
          const rebuildAsync = client.startRebuildBaseImage?.bind(client);
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: "rebuild_base_image", exact: true },
            { label: "Mode", value: sync ? "sync" : "async (/start)", exact: true },
            { label: "Image ID", value: imageId, exact: true },
            ...(baseImageRef !== undefined ? [{ label: "Base Image Ref", value: baseImageRef, exact: true }] : []),
            ...(useDefaultScripts !== undefined
              ? [{ label: "Use Default Scripts", value: String(useDefaultScripts), exact: true }]
              : []),
            ...(registryCredentialName !== undefined
              ? [{ label: "Registry Credential", value: registryCredentialName, exact: true }]
              : []),
            ...(idempotencyKey !== undefined ? [{ label: "Idempotency Key", value: idempotencyKey, exact: true }] : []),
            ...(provisionScript !== undefined ? scriptApprovalFields("Provision Script", provisionScript) : []),
            ...(vmStartupScript !== undefined ? scriptApprovalFields("VM Startup Script", vmStartupScript) : []),
          ];
          return {
            prompt: buildActionApprovalPrompt("Rebuild Cosmos Base Image", fields, {
              header: "WARNING: Rebuilding executes the displayed scripts inside a cloud build VM.",
            }),
            commit: async (_freshSettings, pollSignal) => {
              try {
                if (sync && rebuildSync) {
                  const res = await rebuildSync({
                    imageId,
                    provisionScript,
                    vmStartupScript,
                    baseImageRef,
                    useDefaultScripts,
                    signal: pollSignal,
                  });
                  return makeJsonResult({
                    untrusted: true as const,
                    untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
                    ...summarizeOptionalModalImageId(res.modalImageId),
                    ...(res.updatedAt !== undefined ? { updatedAt: cleanMetadata(res.updatedAt) } : {}),
                  });
                }
                if (!rebuildAsync) throw new Error("Cosmos client does not support startRebuildBaseImage.");
                const started = await rebuildAsync({
                  environmentId: imageId,
                  idempotencyKey,
                  provisionScript,
                  vmStartupScript,
                  baseImageRef,
                  registryCredentialName,
                  signal: pollSignal,
                });
                return makeJsonResult(buildOperationResult(started.operation, started.idempotencyKey));
              } catch (err) {
                return makeErrorResult(
                  formatAmbiguousMutationError(
                    "rebuild_base_image",
                    "the remote action may already have taken effect",
                    err,
                    idempotencyKey,
                  ),
                );
              }
            },
          };
        }

        case "refresh_base_image": {
          assertAllowedKeys(params, MANAGE_ENV_REFRESH_IMAGE_KEYS, "refresh_base_image");
          const sync = readOptionalBoolean(params, "sync") ?? false;
          const imageId = validateRequiredId(params.imageId, "imageId");
          const suppliedIdempotencyKey = parseOptionalEnvIdempotencyKey(params.idempotencyKey);
          if (sync && suppliedIdempotencyKey !== undefined) {
            throw new Error("Invalid refresh_base_image: idempotencyKey is only supported when sync is false.");
          }
          const idempotencyKey = sync ? undefined : (suppliedIdempotencyKey ?? randomUUID());
          if (sync ? !client.refreshBaseImage : !client.startRefreshBaseImage) {
            throw new Error(`Cosmos client does not support ${sync ? "refreshBaseImage" : "startRefreshBaseImage"}.`);
          }
          const refreshSync = client.refreshBaseImage?.bind(client);
          const refreshAsync = client.startRefreshBaseImage?.bind(client);
          return {
            prompt: buildActionApprovalPrompt("Refresh Cosmos Base Image", [
              { label: "Action", value: "refresh_base_image", exact: true },
              { label: "Mode", value: sync ? "sync" : "async (/start)", exact: true },
              { label: "Image ID", value: imageId, exact: true },
              ...(idempotencyKey !== undefined ? [{ label: "Idempotency Key", value: idempotencyKey, exact: true }] : []),
            ]),
            commit: async (_freshSettings, pollSignal) => {
              try {
                if (sync && refreshSync) {
                  await refreshSync(imageId, pollSignal);
                  return makeJsonResult({
                    untrusted: true as const,
                    untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
                    imageId,
                    refreshed: true as const,
                  });
                }
                if (!refreshAsync) throw new Error("Cosmos client does not support startRefreshBaseImage.");
                const started = await refreshAsync({ environmentId: imageId, idempotencyKey, signal: pollSignal });
                return makeJsonResult(buildOperationResult(started.operation, started.idempotencyKey));
              } catch (err) {
                return makeErrorResult(
                  formatAmbiguousMutationError(
                    "refresh_base_image",
                    "the remote action may already have taken effect",
                    err,
                    idempotencyKey,
                  ),
                );
              }
            },
          };
        }

        case "update_snapshot": {
          assertAllowedKeys(params, MANAGE_ENV_UPDATE_SNAPSHOT_KEYS, "update_snapshot");
          const sync = readOptionalBoolean(params, "sync") ?? false;
          const environmentId = validateRequiredId(params.environmentId, "environmentId");
          const script = parseNonEmptyScript(params.script, "script");
          const expectedCurrentVersion = validateSingleLineInput(
            params.expectedCurrentVersion,
            "expectedCurrentVersion",
            { required: true, maxLength: MAX_RESOURCE_ID_CHARS },
          ) as string;
          const idempotencyKey = parseOptionalEnvIdempotencyKey(params.idempotencyKey) ?? randomUUID();
          if (sync ? !client.updateEnvironmentSnapshot : !client.startUpdateEnvironmentSnapshot) {
            throw new Error(
              `Cosmos client does not support ${sync ? "updateEnvironmentSnapshot" : "startUpdateEnvironmentSnapshot"}.`,
            );
          }
          const updateSync = client.updateEnvironmentSnapshot?.bind(client);
          const updateAsync = client.startUpdateEnvironmentSnapshot?.bind(client);
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: "update_snapshot", exact: true },
            { label: "Mode", value: sync ? "sync" : "async (/start)", exact: true },
            { label: "Environment ID", value: environmentId, exact: true },
            { label: "Expected Current Version", value: expectedCurrentVersion, exact: true },
            { label: "Idempotency Key", value: idempotencyKey, exact: true },
            ...scriptApprovalFields("Script", script),
          ];
          return {
            prompt: buildActionApprovalPrompt("Update Cosmos Environment Snapshot", fields, {
              header: "WARNING: Updating a snapshot executes the displayed script inside the cloud VM.",
            }),
            commit: async (_freshSettings, pollSignal) => {
              try {
                if (sync && updateSync) {
                  const res = await updateSync({
                    environmentId,
                    script,
                    expectedCurrentVersion,
                    idempotencyKey,
                    signal: pollSignal,
                  });
                  const cleanedVersion = cleanMetadata(res.version);
                  return makeJsonResult({
                    untrusted: true as const,
                    untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
                    ...summarizeOptionalModalImageId(res.modalImageId),
                    ...(cleanedVersion !== undefined ? { version: cleanedVersion } : {}),
                    idempotencyKey: res.idempotencyKey,
                  });
                }
                if (!updateAsync) throw new Error("Cosmos client does not support startUpdateEnvironmentSnapshot.");
                const started = await updateAsync({
                  environmentId,
                  script,
                  expectedCurrentVersion,
                  idempotencyKey,
                  signal: pollSignal,
                });
                return makeJsonResult(buildOperationResult(started.operation, started.idempotencyKey));
              } catch (err) {
                return makeErrorResult(
                  formatAmbiguousMutationError(
                    "update_snapshot",
                    "the remote action may already have taken effect",
                    err,
                    idempotencyKey,
                  ),
                );
              }
            },
          };
        }

        case "reconcile_repositories": {
          assertAllowedKeys(params, MANAGE_ENV_RECONCILE_REPOS_KEYS, "reconcile_repositories");
          if (!client.getEnvironment || !client.startReconcileBaseImageRepositories) {
            throw new Error("Cosmos client does not support getEnvironment/startReconcileBaseImageRepositories.");
          }
          const reconcile = client.startReconcileBaseImageRepositories.bind(client);
          const environmentId = validateRequiredId(params.environmentId, "environmentId");
          const suppliedRv = parseOptionalResourceVersion(
            params.expectedResourceVersion,
            "expectedResourceVersion",
          );
          const expectedCurrentVersion = validateSingleLineInput(
            params.expectedCurrentVersion,
            "expectedCurrentVersion",
            { maxLength: MAX_RESOURCE_ID_CHARS },
          );
          const idempotencyKey = parseOptionalEnvIdempotencyKey(params.idempotencyKey) ?? randomUUID();
          const sandboxProviderId = validateOptionalId(params.sandboxProviderId, "sandboxProviderId");
          const displayName = validateSingleLineInput(params.displayName, "displayName", { maxLength: MAX_METADATA_FIELD_CHARS });
          const description = parseOptionalRawDescription(params.description);
          const visibility = parseVisibility(params.visibility);
          const baseImage = validateSingleLineInput(params.baseImage, "baseImage", { maxLength: MAX_METADATA_FIELD_CHARS });
          const refreshEnabled = readOptionalBoolean(params, "refreshEnabled");
          const repos = parseRepos(params.repos);
          const envVarDeletes = parseEnvVarDeletes(params.envVarDeletes);
          const tags = parseTagsMap(params.tags);
          const spaceId = validateOptionalId(params.spaceId, "spaceId");
          const currentRes = await client.getEnvironment({ baseImageId: environmentId }, signal);
          const current = currentRes.baseImage;
          const expectedResourceVersion = resolveExpectedResourceVersion(
            suppliedRv,
            current?.resourceVersion,
            "resourceVersion",
          );
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: "reconcile_repositories", exact: true },
            { label: "Environment ID", value: environmentId, exact: true },
            { label: "Expected Resource Version", value: String(expectedResourceVersion), exact: true },
            ...(expectedCurrentVersion !== undefined
              ? [{ label: "Expected Current Version", value: expectedCurrentVersion, exact: true }]
              : []),
            { label: "Idempotency Key", value: idempotencyKey, exact: true },
            ...(displayName !== undefined ? [{ label: "Display Name", value: displayName, exact: true }] : []),
            ...(description !== undefined ? [{ label: "Description", value: description, kind: "payload" as const }] : []),
            ...(visibility !== undefined ? [{ label: "Visibility", value: String(visibility), exact: true }] : []),
            ...(sandboxProviderId !== undefined ? [{ label: "Sandbox Provider ID", value: sandboxProviderId, exact: true }] : []),
            ...(baseImage !== undefined ? [{ label: "Base Image", value: baseImage, exact: true }] : []),
            ...(refreshEnabled !== undefined ? [{ label: "Refresh Enabled", value: String(refreshEnabled), exact: true }] : []),
            { label: "Current Repos", value: "", kind: "json" as const, json: current?.repos ?? [] },
            ...(repos !== undefined ? [{ label: "New Repos", value: "", kind: "json" as const, json: repos }] : []),
            { label: "Current Env Var Names", value: "", kind: "json" as const, json: current?.envVarNames ?? [] },
            ...(envVarDeletes !== undefined && envVarDeletes.length > 0
              ? [{ label: "Delete Env Var Names", value: "", kind: "json" as const, json: envVarDeletes }]
              : []),
            ...(tags !== undefined ? [{ label: "Tags", value: "", kind: "json" as const, json: tags }] : []),
            ...(spaceId !== undefined ? [{ label: "Space ID", value: spaceId, exact: true }] : []),
          ];
          return {
            prompt: buildActionApprovalPrompt("Reconcile Cosmos Base Image Repositories", fields),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const started = await reconcile({
                  environmentId,
                  expectedResourceVersion,
                  expectedCurrentVersion,
                  idempotencyKey,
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
                  signal: pollSignal,
                });
                return makeJsonResult(buildOperationResult(started.operation, started.idempotencyKey));
              } catch (err) {
                return makeErrorResult(
                  formatAmbiguousMutationError(
                    "reconcile_repositories",
                    "the remote action may already have taken effect",
                    err,
                    idempotencyKey,
                    expectedResourceVersion,
                  ),
                );
              }
            },
          };
        }

        case "cancel_operation": {
          assertAllowedKeys(params, MANAGE_ENV_CANCEL_OP_KEYS, "cancel_operation");
          if (!client.cancelEnvironmentOperation) {
            throw new Error("Cosmos client does not support cancelEnvironmentOperation.");
          }
          const cancel = client.cancelEnvironmentOperation.bind(client);
          const operationId = validateRequiredId(params.operationId, "operationId");
          return {
            prompt: buildActionApprovalPrompt("Cancel Cosmos Environment Operation", [
              { label: "Action", value: "cancel_operation", exact: true },
              { label: "Operation ID", value: operationId, exact: true },
            ]),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const op = await cancel(operationId, pollSignal);
                return makeJsonResult(buildOperationResult(op));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos cancel_operation did not return a confirmed response (the remote action may already have taken effect). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        case "create_pool": {
          assertAllowedKeys(params, MANAGE_ENV_CREATE_POOL_KEYS, "create_pool");
          if (!client.createPool) {
            throw new Error("Cosmos client does not support createPool.");
          }
          const createPool = client.createPool.bind(client);
          const displayName = validateSingleLineInput(params.displayName, "displayName", {
            required: true,
            maxLength: MAX_METADATA_FIELD_CHARS,
          }) as string;
          const description = parseOptionalRawDescription(params.description);
          const visibility = parseVisibility(params.visibility);
          const { connectorUserId, connectorServiceAccount } = parseConnectorXor(params);
          const workspaceIsolationPolicy = parseWorkspaceIsolation(params.workspaceIsolationPolicy);
          const spaceId = validateOptionalId(params.spaceId, "spaceId");
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: "create_pool", exact: true },
            { label: "Display Name", value: displayName, exact: true },
            ...(description !== undefined ? [{ label: "Description", value: description, kind: "payload" as const }] : []),
            ...(visibility !== undefined ? [{ label: "Visibility", value: String(visibility), exact: true }] : []),
            ...(connectorUserId !== undefined ? [{ label: "Connector User ID", value: connectorUserId, exact: true }] : []),
            ...(connectorServiceAccount !== undefined
              ? [{ label: "Connector Service Account", value: connectorServiceAccount, exact: true }]
              : []),
            ...(workspaceIsolationPolicy !== undefined
              ? [{ label: "Workspace Isolation", value: workspaceIsolationPolicy, exact: true }]
              : []),
            ...(spaceId !== undefined ? [{ label: "Space ID", value: spaceId, exact: true }] : []),
          ];
          return {
            prompt: buildActionApprovalPrompt("Create Cosmos Daemon Pool", fields),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const pool = await createPool({
                  displayName,
                  description,
                  visibility,
                  connectorUserId,
                  connectorServiceAccount,
                  workspaceIsolationPolicy,
                  spaceId,
                  signal: pollSignal,
                });
                return makeJsonResult(buildPoolResult(pool));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos create_pool did not return a confirmed response (the remote action may already have taken effect). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        case "update_pool": {
          assertAllowedKeys(params, MANAGE_ENV_UPDATE_POOL_KEYS, "update_pool");
          if (!client.getEnvironment || !client.updatePool) {
            throw new Error("Cosmos client does not support getEnvironment/updatePool.");
          }
          const updatePool = client.updatePool.bind(client);
          const poolId = validateRequiredId(params.poolId, "poolId");
          const suppliedRv = parseOptionalResourceVersion(params.expectedResourceVersion, "expectedResourceVersion");
          const displayName = validateSingleLineInput(params.displayName, "displayName", { maxLength: MAX_METADATA_FIELD_CHARS });
          const description = parseOptionalRawDescription(params.description);
          const visibility = parseVisibility(params.visibility);
          const { connectorUserId, connectorServiceAccount } = parseConnectorXor(params);
          const workspaceIsolationPolicy = parseWorkspaceIsolation(params.workspaceIsolationPolicy);
          const spaceId = validateOptionalId(params.spaceId, "spaceId");
          if (
            displayName === undefined &&
            description === undefined &&
            visibility === undefined &&
            connectorUserId === undefined &&
            connectorServiceAccount === undefined &&
            workspaceIsolationPolicy === undefined &&
            spaceId === undefined
          ) {
            throw new Error("Invalid update_pool: specify at least one field to update.");
          }
          const currentRes = await client.getEnvironment({ daemonPoolId: poolId }, signal);
          const current = currentRes.pool;
          const expectedResourceVersion = resolveExpectedResourceVersion(
            suppliedRv,
            current?.resourceVersion,
            "resourceVersion",
          );
          const currentConnector = current?.daemonConnectorUserId
            ? `user:${current.daemonConnectorUserId}`
            : current?.daemonConnectorServiceAccountName
              ? `serviceAccount:${current.daemonConnectorServiceAccountName}`
              : "(none)";
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: "update_pool", exact: true },
            { label: "Pool ID", value: poolId, exact: true },
            { label: "Expected Resource Version", value: String(expectedResourceVersion), exact: true },
            ...(displayName !== undefined
              ? [
                  { label: "Current Display Name", value: current?.displayName ?? "(unknown)", exact: true },
                  { label: "New Display Name", value: displayName, exact: true },
                ]
              : []),
            ...(description !== undefined
              ? [
                  { label: "Current Description", value: current?.description ?? "(none)", kind: "payload" as const },
                  { label: "New Description", value: description, kind: "payload" as const },
                ]
              : []),
            ...(visibility !== undefined
              ? [
                  { label: "Current Visibility", value: current?.visibility ?? "(unknown)", exact: true },
                  { label: "New Visibility", value: String(visibility), exact: true },
                ]
              : []),
            ...(connectorUserId !== undefined
              ? [
                  { label: "Current Connector", value: currentConnector, exact: true },
                  { label: "New Connector", value: `user:${connectorUserId}`, exact: true },
                ]
              : []),
            ...(connectorServiceAccount !== undefined
              ? [
                  { label: "Current Connector", value: currentConnector, exact: true },
                  { label: "New Connector", value: `serviceAccount:${connectorServiceAccount}`, exact: true },
                ]
              : []),
            ...(workspaceIsolationPolicy !== undefined
              ? [
                  { label: "Current Workspace Isolation", value: current?.workspaceIsolation ?? "unspecified", exact: true },
                  { label: "New Workspace Isolation", value: workspaceIsolationPolicy, exact: true },
                ]
              : []),
            ...(spaceId !== undefined
              ? [
                  { label: "Current Space ID", value: current?.spaceId ?? "(none)", exact: true },
                  { label: "New Space ID", value: spaceId, exact: true },
                ]
              : []),
          ];
          return {
            prompt: buildActionApprovalPrompt("Update Cosmos Daemon Pool", fields),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const updated = await updatePool({
                  poolId,
                  expectedResourceVersion,
                  displayName,
                  description,
                  visibility,
                  connectorUserId,
                  connectorServiceAccount,
                  workspaceIsolationPolicy,
                  spaceId,
                  signal: pollSignal,
                });
                return makeJsonResult(buildPoolResult(updated));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos update_pool did not return a confirmed response (the remote action may already have taken effect). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        default:
          throw new Error(
            'Invalid action: expected "create_base_image", "update_base_image", "duplicate_base_image", "restore_base_image", "rebuild_base_image", "refresh_base_image", "update_snapshot", "reconcile_repositories", "cancel_operation", "create_pool", or "update_pool".',
          );
      }
    },
  );

  // =========================================================================
  // 5. MUTATING: cosmos_manage_tunnel
  // =========================================================================
  deps.registerMutatingTool(
    "cosmos_manage_tunnel",
    "Cosmos: Manage Tunnel",
    "Open or close a Poseidon loopback tunnel for an Augment Cosmos cloud session (opt-in; requires enableInfraNetworkTools and interactive TUI one-shot approval).",
    Type.Object(
      {
        action: Type.Union([Type.Literal("open"), Type.Literal("close")]),
        agentId: Type.Optional(singleLineIdSchema('Target Cosmos agent/session ID (action: "open").')),
        localPort: Type.Optional(Type.Number({ minimum: 1, maximum: MAX_PORT, description: 'TCP port 1..65535 on the cloud agent VM (action: "open").' })),
        localHost: Type.Optional(singleLineIdSchema('Loopback host on the cloud agent VM (localhost, ::1, [::1], or 127.0.0.0/8; defaults to "127.0.0.1").')),
        label: Type.Optional(singleLineIdSchema("Optional tunnel label.")),
        activate: Type.Optional(Type.Boolean({ description: "Activate tunnel immediately (default true)." })),
        tunnelId: Type.Optional(singleLineIdSchema('Tunnel ID to close (action: "close").')),
        reason: Type.Optional(singleLineIdSchema('Optional reason for closing (action: "close").')),
      },
      { additionalProperties: false },
    ),
    async (params, _signal, _onUpdate, _ctx, _settings, client) => {
      const action = readOptionalString(params, "action");
      switch (action) {
        case "open": {
          assertAllowedKeys(params, TUNNEL_OPEN_KEYS, "open");
          if (!client.openTunnel) {
            throw new Error("Cosmos client does not support openTunnel.");
          }
          const openTunnel = client.openTunnel.bind(client);
          const agentId = validateRequiredId(params.agentId, "agentId");
          const localPort = parsePort(params.localPort);
          const rawHost = params.localHost !== undefined ? readOptionalString(params, "localHost") : undefined;
          const localHost =
            rawHost !== undefined ? validateLoopbackTunnelHost(rawHost, "/cloud-tunnels/tunnels/open") : "127.0.0.1";
          const hostPort = localHost.includes(":") ? `[${localHost}]:${localPort}` : `${localHost}:${localPort}`;
          const label = validateSingleLineInput(params.label, "label", { maxLength: MAX_METADATA_FIELD_CHARS });
          const activate = readOptionalBoolean(params, "activate") ?? true;
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: "open", exact: true },
            { label: "Agent ID", value: agentId, exact: true },
            { label: "VM Loopback Host", value: localHost, exact: true },
            { label: "VM Port", value: String(localPort), exact: true },
            ...(label !== undefined ? [{ label: "Label", value: label, exact: true }] : []),
            { label: "Activate", value: String(activate), exact: true },
          ];
          return {
            prompt: buildActionApprovalPrompt("Open Cosmos Poseidon Tunnel", fields, {
              header: `NETWORK EXPOSURE: exposes loopback port ${hostPort} on the cloud agent VM through a tunnel host.`,
            }),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const tunnel = await openTunnel({ agentId, localPort, localHost, label, activate, signal: pollSignal });
                return makeJsonResult(
                  budgetedItemPayload(
                    { untrusted: true as const, untrustedContentLabel: UNTRUSTED_TUNNEL_LABEL },
                    "tunnel",
                    { tunnelId: cleanId(tunnel.tunnelId) ?? "", agentId: cleanId(tunnel.agentId) ?? "" },
                    (remaining) =>
                      renderWithinBudget(remaining, remaining, (budget) => summarizeTunnel(tunnel, budget)),
                  ),
                );
              } catch (err) {
                return makeErrorResult(
                  `Cosmos open_tunnel did not return a confirmed response (the tunnel may already be open). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }
        case "close": {
          assertAllowedKeys(params, TUNNEL_CLOSE_KEYS, "close");
          if (!client.closeTunnel) {
            throw new Error("Cosmos client does not support closeTunnel.");
          }
          const closeTunnel = client.closeTunnel.bind(client);
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const reason = validateSingleLineInput(params.reason, "reason", { maxLength: MAX_METADATA_FIELD_CHARS });
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: "close", exact: true },
            { label: "Tunnel ID", value: tunnelId, exact: true },
            ...(reason !== undefined ? [{ label: "Reason", value: reason, kind: "payload" as const }] : []),
          ];
          return {
            prompt: buildActionApprovalPrompt("Close Cosmos Poseidon Tunnel", fields, {
              header: "NETWORK EXPOSURE: Closing a Poseidon tunnel terminates active forwarded connections.",
            }),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const res = await closeTunnel({ tunnelId, reason, signal: pollSignal });
                if (!res.tunnel) {
                  return makeJsonResult({
                    untrusted: true as const,
                    untrustedContentLabel: UNTRUSTED_TUNNEL_LABEL,
                    tunnelId,
                    closed: true as const,
                  });
                }
                const tunnel = res.tunnel;
                return makeJsonResult(
                  budgetedItemPayload(
                    { untrusted: true as const, untrustedContentLabel: UNTRUSTED_TUNNEL_LABEL, closed: true as const },
                    "tunnel",
                    { tunnelId: cleanId(tunnel.tunnelId) ?? "", agentId: cleanId(tunnel.agentId) ?? "" },
                    (remaining) =>
                      renderWithinBudget(remaining, remaining, (budget) => summarizeTunnel(tunnel, budget)),
                  ),
                );
              } catch (err) {
                return makeErrorResult(
                  `Cosmos close_tunnel did not return a confirmed response (the tunnel may already be closed). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }
        default:
          throw new Error('Invalid action: expected "open" or "close".');
      }
    },
  );

  // =========================================================================
  // 6. MUTATING: cosmos_manage_network
  // =========================================================================
  deps.registerMutatingTool(
    "cosmos_manage_network",
    "Cosmos: Manage Private Network",
    "Create/update private networks, configure source CIDRs, manage CAs/server certs/federation rules, revoke install tokens, and manage route/default grants (opt-in; requires enableInfraNetworkTools and interactive TUI one-shot approval; install-token creation is TUI-only via /cosmos networks).",
    Type.Object(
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
        tunnelId: Type.Optional(singleLineIdSchema("Target private network tunnel ID.")),
        name: Type.Optional(singleLineIdSchema("Private network display name.")),
        autoApproveCa: Type.Optional(Type.Boolean({ description: "Auto-approve submitted CA certificates." })),
        idempotencyKey: Type.Optional(singleLineIdSchema("Optional idempotency key (1..128 printable non-whitespace ASCII).")),
        expectedVersion: Type.Optional(Type.Number({ minimum: 1, description: "Expected network version for optimistic concurrency." })),
        sourceCidrs: Type.Optional(
          Type.Array(singleLineIdSchema("IPv4 or IPv6 CIDR (no /0)."), { maxItems: MAX_SOURCE_CIDRS }),
        ),
        tokenId: Type.Optional(singleLineIdSchema('Install token ID to revoke (action: "revoke_install_token").')),
        certificatePem: Type.Optional(Type.String({ description: 'CA certificate PEM (action: "register_ca").' })),
        fingerprint: Type.Optional(singleLineIdSchema("Certificate fingerprint.")),
        issuer: Type.Optional(singleLineIdSchema('OIDC issuer https:// URL (action: "create_federation_rule").')),
        subject: Type.Optional(singleLineIdSchema('OIDC subject claim (action: "create_federation_rule").')),
        jwksJson: Type.Optional(Type.String({ description: 'Optional JWKS JSON object string (action: "create_federation_rule").' })),
        ruleId: Type.Optional(singleLineIdSchema('Federation rule ID (action: "delete_federation_rule").')),
        route: Type.Optional(singleLineIdSchema('Route name (action: "grant_route").')),
        principal: Type.Optional(principalSchema),
        granted: Type.Optional(Type.Boolean({ description: 'Grant (true) or revoke (false) route access (action: "grant_route").' })),
        expectedRouteGeneration: Type.Optional(Type.Number({ minimum: 1, description: "Expected route generation for optimistic concurrency." })),
        principals: Type.Optional(Type.Array(principalSchema, { maxItems: MAX_NETWORK_PRINCIPALS })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      const action = readOptionalString(params, "action");
      switch (action) {
        case "create": {
          assertAllowedKeys(params, NET_CREATE_KEYS, "create");
          if (!client.createPrivateNetwork) {
            throw new Error("Cosmos client does not support createPrivateNetwork.");
          }
          const createNet = client.createPrivateNetwork.bind(client);
          const name = validateSingleLineInput(params.name, "name", {
            required: true,
            maxLength: MAX_METADATA_FIELD_CHARS,
          }) as string;
          const autoApproveCa = readOptionalBoolean(params, "autoApproveCa");
          const idempotencyKey = validateNetworkIdempotencyKey(
            params.idempotencyKey,
            "/cloud-networks/networks/create",
          );
          return {
            prompt: buildActionApprovalPrompt(
              "Create Cosmos Private Network",
              [
                { label: "Action", value: "create", exact: true },
                { label: "Name", value: name, exact: true },
                ...(autoApproveCa !== undefined
                  ? [{ label: "Auto-Approve CA", value: String(autoApproveCa), exact: true }]
                  : []),
                { label: "Idempotency Key", value: idempotencyKey, exact: true },
              ],
              autoApproveCa === true
                ? { header: "NETWORK SECURITY: auto-approves connector CAs without manual review" }
                : undefined,
            ),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const res = await createNet({ name, autoApproveCa, idempotencyKey, signal: pollSignal });
                return makeJsonResult(buildNetworkResult(res.network, res.idempotencyKey));
              } catch (err) {
                return makeErrorResult(
                  formatAmbiguousMutationError(
                    "create_network",
                    "the network may already have been created",
                    err,
                    idempotencyKey,
                  ),
                );
              }
            },
          };
        }

        case "update": {
          assertAllowedKeys(params, NET_UPDATE_KEYS, "update");
          if (!client.getPrivateNetwork || !client.updatePrivateNetwork) {
            throw new Error("Cosmos client does not support getPrivateNetwork/updatePrivateNetwork.");
          }
          const updateNet = client.updatePrivateNetwork.bind(client);
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const name = validateSingleLineInput(params.name, "name", { maxLength: MAX_METADATA_FIELD_CHARS });
          const autoApproveCa = readOptionalBoolean(params, "autoApproveCa");
          if (name === undefined && autoApproveCa === undefined) {
            throw new Error("Invalid update: specify at least one of name or autoApproveCa.");
          }
          const suppliedVersion =
            params.expectedVersion !== undefined
              ? validateExpectedPositiveInt(params.expectedVersion, "expectedVersion", "/cloud-networks/networks/update")
              : undefined;
          const current = await client.getPrivateNetwork(tunnelId, signal);
          const expectedVersion = resolveExpectedVersion(suppliedVersion, current.network.version, "version");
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
                  { label: "Current Auto-Approve CA", value: String(current.network.autoApproveCa ?? "unknown"), exact: true },
                  { label: "New Auto-Approve CA", value: String(autoApproveCa), exact: true },
                ]
              : []),
          ];
          return {
            prompt: buildActionApprovalPrompt(
              "Update Cosmos Private Network",
              fields,
              autoApproveCa === true
                ? { header: "NETWORK SECURITY: auto-approves connector CAs without manual review" }
                : undefined,
            ),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const res = await updateNet({ tunnelId, expectedVersion, name, autoApproveCa, signal: pollSignal });
                return makeJsonResult(buildNetworkResult(res.network));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos update_network did not return a confirmed response (the network may already have been updated). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        case "set_source_cidrs": {
          assertAllowedKeys(params, NET_SET_CIDRS_KEYS, "set_source_cidrs");
          if (!client.getPrivateNetwork || !client.setPrivateNetworkSourceCidrs) {
            throw new Error("Cosmos client does not support getPrivateNetwork/setPrivateNetworkSourceCidrs.");
          }
          const setCidrs = client.setPrivateNetworkSourceCidrs.bind(client);
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const endpoint = "/cloud-networks/networks/set-source-cidrs";
          const sourceCidrs = parseSourceCidrs(params.sourceCidrs, endpoint);
          const suppliedVersion =
            params.expectedVersion !== undefined
              ? validateExpectedPositiveInt(params.expectedVersion, "expectedVersion", endpoint)
              : undefined;
          const current = await client.getPrivateNetwork(tunnelId, signal);
          const expectedVersion = resolveExpectedVersion(suppliedVersion, current.network.version, "version");
          return {
            prompt: buildActionApprovalPrompt(
              "Set Cosmos Private Network Source CIDRs",
              [
                { label: "Action", value: "set_source_cidrs", exact: true },
                { label: "Tunnel ID", value: tunnelId, exact: true },
                { label: "Network Name", value: current.network.name, exact: true },
                { label: "Expected Version", value: String(expectedVersion), exact: true },
                { label: "Current Source CIDRs", value: "", kind: "json", json: current.network.sourceCidrs },
                { label: "New Source CIDRs", value: "", kind: "json", json: sourceCidrs },
              ],
              {
                header:
                  sourceCidrs.length === 0
                    ? "NETWORK SECURITY: REMOVES ALL SOURCE IP RESTRICTIONS"
                    : "NETWORK SECURITY: Changing source CIDRs modifies which IP ranges may connect to this private network.",
              },
            ),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const res = await setCidrs({ tunnelId, sourceCidrs, expectedVersion, signal: pollSignal });
                return makeJsonResult(buildNetworkResult(res.network));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos set_source_cidrs did not return a confirmed response (the network may already have been updated). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        case "revoke_install_token": {
          assertAllowedKeys(params, NET_REVOKE_TOKEN_KEYS, "revoke_install_token");
          if (!client.revokePrivateNetworkInstallToken) {
            throw new Error("Cosmos client does not support revokePrivateNetworkInstallToken.");
          }
          const revokeToken = client.revokePrivateNetworkInstallToken.bind(client);
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const tokenId = validateRequiredId(params.tokenId, "tokenId");
          return {
            prompt: buildActionApprovalPrompt(
              "Revoke Cosmos Private Network Install Token",
              [
                { label: "Action", value: "revoke_install_token", exact: true },
                { label: "Tunnel ID", value: tunnelId, exact: true },
                { label: "Token ID", value: tokenId, exact: true },
              ],
              {
                header: "NETWORK SECURITY: Revoking an install token permanently disables its use for connector enrollment.",
              },
            ),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const ack = await revokeToken({ tunnelId, tokenId, signal: pollSignal });
                return makeJsonResult(buildNetworkAckResult(ack));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos revoke_install_token did not return a confirmed response (the token may already be revoked). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        case "register_ca": {
          assertAllowedKeys(params, NET_REGISTER_CA_KEYS, "register_ca");
          if (!client.registerPrivateNetworkCa) {
            throw new Error("Cosmos client does not support registerPrivateNetworkCa.");
          }
          const registerCa = client.registerPrivateNetworkCa.bind(client);
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const certificatePem = validateCertificatePem(params.certificatePem, "/cloud-networks/cas/register");
          const pemHash = sha256Hex(certificatePem);
          const pemBytes = Buffer.byteLength(certificatePem, "utf8");
          return {
            prompt: buildActionApprovalPrompt(
              "Register Cosmos Private Network CA",
              [
                { label: "Action", value: "register_ca", exact: true },
                { label: "Tunnel ID", value: tunnelId, exact: true },
                { label: "Certificate PEM SHA-256", value: pemHash, exact: true },
                { label: "Certificate PEM Bytes", value: String(pemBytes), exact: true },
              ],
              {
                header: "NETWORK SECURITY: Registering a CA certificate changes the trust store for this private network.",
              },
            ),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const ack = await registerCa({ tunnelId, certificatePem, signal: pollSignal });
                return makeJsonResult(buildNetworkAckResult(ack));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos register_ca did not return a confirmed response (the CA may already be registered). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        case "approve_ca":
        case "revoke_ca":
        case "revoke_server_cert": {
          assertAllowedKeys(params, NET_CERT_FP_KEYS, action);
          const spec = NET_CERT_FP_ACTIONS[action];
          const fn = client[spec.method]?.bind(client);
          if (!fn) {
            throw new Error(`Cosmos client does not support ${spec.method}.`);
          }
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const fingerprint = validateRequiredId(params.fingerprint, "fingerprint");
          return {
            prompt: buildActionApprovalPrompt(
              spec.title,
              [
                { label: "Action", value: action, exact: true },
                { label: "Tunnel ID", value: tunnelId, exact: true },
                { label: spec.fingerprintLabel, value: fingerprint, exact: true },
              ],
              { header: spec.header },
            ),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const ack = await fn({ tunnelId, fingerprint, signal: pollSignal });
                return makeJsonResult(buildNetworkAckResult(ack));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos ${action} did not return a confirmed response (${spec.pastState}). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        case "create_federation_rule": {
          assertAllowedKeys(params, NET_CREATE_FED_RULE_KEYS, "create_federation_rule");
          if (!client.createPrivateNetworkFederationRule) {
            throw new Error("Cosmos client does not support createPrivateNetworkFederationRule.");
          }
          const createRule = client.createPrivateNetworkFederationRule.bind(client);
          const endpoint = "/cloud-networks/federation-rules/create";
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const issuer = validateOidcIssuerUrl(params.issuer, endpoint);
          const subject = validateSingleLineInput(params.subject, "subject", {
            required: true,
            maxLength: MAX_METADATA_FIELD_CHARS,
          }) as string;
          const jwksJson = params.jwksJson !== undefined ? validateJwksJson(params.jwksJson, endpoint) : undefined;
          const idempotencyKey = validateNetworkIdempotencyKey(params.idempotencyKey, endpoint);
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: "create_federation_rule", exact: true },
            { label: "Tunnel ID", value: tunnelId, exact: true },
            { label: "Issuer", value: issuer, exact: true },
            { label: "Subject", value: subject, exact: true },
            { label: "Has JWKS", value: String(jwksJson !== undefined), exact: true },
            ...(jwksJson !== undefined
              ? [
                  { label: "JWKS SHA-256", value: sha256Hex(jwksJson), exact: true },
                  { label: "JWKS Bytes", value: String(Buffer.byteLength(jwksJson, "utf8")), exact: true },
                ]
              : []),
            { label: "Idempotency Key", value: idempotencyKey, exact: true },
          ];
          return {
            prompt: buildActionApprovalPrompt("Create Cosmos Private Network Federation Rule", fields, {
              header:
                "NETWORK SECURITY: Creating an OIDC federation rule grants token-exchange trust on this private network.",
            }),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const res = await createRule({ tunnelId, issuer, subject, jwksJson, idempotencyKey, signal: pollSignal });
                return makeJsonResult(buildNetworkAckResult(res, res.idempotencyKey));
              } catch (err) {
                return makeErrorResult(
                  formatAmbiguousMutationError(
                    "create_federation_rule",
                    "the rule may already have been created",
                    err,
                    idempotencyKey,
                  ),
                );
              }
            },
          };
        }

        case "delete_federation_rule": {
          assertAllowedKeys(params, NET_DELETE_FED_RULE_KEYS, "delete_federation_rule");
          if (!client.deletePrivateNetworkFederationRule) {
            throw new Error("Cosmos client does not support deletePrivateNetworkFederationRule.");
          }
          const deleteRule = client.deletePrivateNetworkFederationRule.bind(client);
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const ruleId = validateRequiredId(params.ruleId, "ruleId");
          return {
            prompt: buildActionApprovalPrompt(
              "Delete Cosmos Private Network Federation Rule",
              [
                { label: "Action", value: "delete_federation_rule", exact: true },
                { label: "Tunnel ID", value: tunnelId, exact: true },
                { label: "Rule ID", value: ruleId, exact: true },
              ],
              {
                header: "NETWORK SECURITY: Deleting this federation rule revokes OIDC trust for matching identities.",
              },
            ),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const ack = await deleteRule({ tunnelId, ruleId, signal: pollSignal });
                return makeJsonResult(buildNetworkAckResult(ack));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos delete_federation_rule did not return a confirmed response (the rule may already be deleted). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        case "grant_route": {
          assertAllowedKeys(params, NET_GRANT_ROUTE_KEYS, "grant_route");
          if (!client.listPrivateNetworkRoutes || !client.grantPrivateNetworkRoute) {
            throw new Error("Cosmos client does not support listPrivateNetworkRoutes/grantPrivateNetworkRoute.");
          }
          const grantRoute = client.grantPrivateNetworkRoute.bind(client);
          const endpoint = "/cloud-networks/routes/grant";
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const routeName = validateSingleLineInput(params.route, "route", {
            required: true,
            maxLength: MAX_METADATA_FIELD_CHARS,
          }) as string;
          const principal = parseSinglePrincipal(params.principal, endpoint, "principal");
          const granted = readOptionalBoolean(params, "granted");
          if (granted === undefined) {
            throw new Error("Invalid grant_route: granted boolean is required.");
          }
          const suppliedGen =
            params.expectedRouteGeneration !== undefined
              ? validateExpectedPositiveInt(params.expectedRouteGeneration, "expectedRouteGeneration", endpoint)
              : undefined;
          const routesRes = await client.listPrivateNetworkRoutes(tunnelId, signal);
          const matched = routesRes.routes.find((r) => r.name === routeName);
          if (!matched) {
            throw new Error(`Route "${cleanOneLine(routeName, routeName, 120)}" was not found on network ${tunnelId}.`);
          }
          const expectedRouteGeneration = resolveExpectedVersion(
            suppliedGen,
            matched.routeGeneration,
            "routeGeneration",
          );
          return {
            prompt: buildActionApprovalPrompt(
              granted ? "Grant Cosmos Private Network Route Access" : "Revoke Cosmos Private Network Route Access",
              [
                { label: "Action", value: "grant_route", exact: true },
                { label: "Tunnel ID", value: tunnelId, exact: true },
                { label: "Route", value: routeName, exact: true },
                { label: "Expected Route Generation", value: String(expectedRouteGeneration), exact: true },
                { label: "Current Route Grants", value: "", kind: "json", json: matched.grants.map(formatPrincipal) },
                { label: "Principal", value: formatPrincipal(principal), exact: true },
                { label: "Granted", value: String(granted), exact: true },
              ],
              {
                header: "ACCESS CHANGE: Modifying route access on this private network.",
              },
            ),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const ack = await grantRoute({
                  tunnelId,
                  route: routeName,
                  principal,
                  granted,
                  expectedRouteGeneration,
                  signal: pollSignal,
                });
                return makeJsonResult(buildNetworkAckResult(ack));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos grant_route did not return a confirmed response (the grant may already have been updated). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        case "set_default_grants": {
          assertAllowedKeys(params, NET_SET_DEFAULT_GRANTS_KEYS, "set_default_grants");
          if (!client.getPrivateNetwork || !client.setPrivateNetworkDefaultGrants) {
            throw new Error("Cosmos client does not support getPrivateNetwork/setPrivateNetworkDefaultGrants.");
          }
          const setDefaultGrants = client.setPrivateNetworkDefaultGrants.bind(client);
          const endpoint = "/cloud-networks/routes/default-grant";
          const tunnelId = validateRequiredId(params.tunnelId, "tunnelId");
          const principals = parsePrincipals(params.principals, endpoint);
          const suppliedVersion =
            params.expectedVersion !== undefined
              ? validateExpectedPositiveInt(params.expectedVersion, "expectedVersion", endpoint)
              : undefined;
          const current = await client.getPrivateNetwork(tunnelId, signal);
          const expectedVersion = resolveExpectedVersion(suppliedVersion, current.network.version, "version");
          const newLabels = principals.map(formatPrincipal);
          const currentLabels = current.defaultGrants.map(formatPrincipal);
          return {
            prompt: buildActionApprovalPrompt(
              "Set Cosmos Private Network Default Grants",
              [
                { label: "Action", value: "set_default_grants", exact: true },
                { label: "Tunnel ID", value: tunnelId, exact: true },
                { label: "Network Name", value: current.network.name, exact: true },
                { label: "Expected Version", value: String(expectedVersion), exact: true },
                { label: "Current Default Grants", value: "", kind: "json", json: currentLabels },
                { label: "New Default Grants", value: "", kind: "json", json: newLabels },
              ],
              {
                header: "ACCESS CHANGE: Replacing default route grants on this private network.",
              },
            ),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const ack = await setDefaultGrants({ tunnelId, expectedVersion, principals, signal: pollSignal });
                return makeJsonResult(buildNetworkAckResult(ack));
              } catch (err) {
                return makeErrorResult(
                  `Cosmos set_default_grants did not return a confirmed response (the grants may already have been updated). Details: ${formatErrorMessage(err)}`,
                );
              }
            },
          };
        }

        default:
          throw new Error(
            'Invalid action: expected "create", "update", "set_source_cidrs", "revoke_install_token", "register_ca", "approve_ca", "revoke_ca", "revoke_server_cert", "create_federation_rule", "delete_federation_rule", "grant_route", or "set_default_grants" (install-token creation is TUI-only via /cosmos networks).',
          );
      }
    },
  );
}
