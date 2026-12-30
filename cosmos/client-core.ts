/**
 * @module cosmos/client-core
 * Shared wire/transport contract for Augment Cosmos: {@link CosmosApiError}, {@link CosmosTransport},
 * capped response reading, error-body suppression prefixes, field coercion helpers, core wire parsers,
 * and input/response validation utilities.
 * Depends on `redaction` and `types` (no dependency on `client.ts` or runtime facades).
 */

import { randomUUID } from "node:crypto";
import {
  CONTROL_CHAR_RE,
  REDACTION_MARKER_RE,
  SINGLE_LINE_DISALLOWED_RE,
  hasDisallowedDisplayNameChars,
  isPlainObject,
} from "./redaction.ts";
import { MAX_VFS_PATH_CHARS } from "./types/vfs-kb.ts";
import {
  COSMOS_AGENT_STATUSES,
  COSMOS_EXECUTION_ENV_BY_CODE,
  IDEMPOTENCY_KEY_RE,
  isRecord,
  type CosmosAgent,
  type CosmosAgentStatus,
  type CosmosCloneRepo,
  type CosmosContentBlock,
  type CosmosExecutionEnvironment,
  type CosmosExpert,
  type CosmosExpertConfig,
  type CosmosExpertUsageEntry,
  type CosmosMessage,
  type CosmosModelInfo,
  type CosmosResident,
  type CosmosResidentConfig,
  type CosmosResidentEnvironmentOverride,
  type CosmosResidentOverrides,
  type CosmosResidentPresence,
  type CosmosResidentSession,
  type CosmosRoutingTarget,
  type CosmosScope,
  type CosmosSessionConfig,
  type CosmosSkillPins,
  type CosmosSpace,
  type CosmosSpaceSummary,
  type CosmosVmConfig,
} from "./types.ts";

export {
  CONTROL_CHAR_RE,
  MAX_ERROR_SNIPPET_CHARS,
  MAX_REDACT_DEPTH,
  REDACTED_SECRET_KEYS,
  REDACTED_VALUE,
  REDACTION_MARKER_RE,
  SINGLE_LINE_DISALLOWED_RE,
  canonicalizeKey,
  canonicalizeSecurityKey,
  hasDisallowedDisplayNameChars,
  isPlainObject,
  isRedactedOutputKey,
  isSecretLikeKey,
  redactCosmosSecretObject,
  redactSecretLeaves,
  sanitizeCosmosErrorMessage,
  sanitizeErrorSnippet,
  sanitizeForDisplay,
  scrubSecretStrings,
  sliceSafeUtf16,
  stripControlChars,
} from "./redaction.ts";

/** Default per-attempt HTTP timeout in milliseconds. */
export const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
/** Default base delay in milliseconds for exponential retry backoff. */
export const DEFAULT_RETRY_BASE_DELAY_MS = 200;
/** Default maximum response body size in bytes (16 MiB). */
export const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
/** Maximum non-suppressed error body bytes read for diagnostics (64 KiB). */
export const DEFAULT_MAX_ERROR_BODY_BYTES = 64 * 1024;
/** Default retry count for idempotent read endpoints. */
export const MAX_READ_RETRIES = 2;
/** Maximum character length for a Cosmos agent display name. */
export const MAX_AGENT_NAME_CHARS = 120;
/** Maximum character length for an environment variable name. */
export const MAX_ENV_VAR_NAME_CHARS = 128;
/** POSIX-style environment variable identifier pattern. */
export const ENV_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

export const RETRYABLE_HTTP_STATUSES: ReadonlySet<number> = new Set([429, 502, 503, 504]);
export const OPTIONAL_UNAVAILABLE_STATUSES: ReadonlySet<number> = new Set([403, 404, 501]);

export const SUPPRESS_ERROR_BODY_PREFIXES = [
  "/cloud-spaces/",
  "/cloud-projects/",
  "/cloud-groups/",
  "/cloud-residents/",
  "/cloud-agents/artifacts/",
  "/cloud-experts/experts/",
  "/cloud-triggers/event-sources/",
  "/cloud-events/",
  "/cloud-webhooks/",
  "/cloud-networks/",
  "/cloud-environments/base-images/",
  "/cloud-environments/environments/",
  "/cloud-environments/pools/",
  "/cloud-environments/operations/",
  "/cloud-tunnels/",
  "/cloud-integrations/",
  "/cloud-triggers/workflows/",
  "/cloud-agents/vfs/",
  "/cloud-agents/kb/",
  "/cloud-agents/skills/",
  "/cloud-agents/agents/refresh-git-credentials",
  "/cloud-agents/agents/request-mcp-server",
  "/settings/",
] as const;

/** Returns `true` if server error bodies for `endpoint` must be discarded to avoid echoing secrets or capability URLs. */
export function shouldSuppressErrorBody(endpoint: string): boolean {
  return SUPPRESS_ERROR_BODY_PREFIXES.some((prefix) => endpoint.startsWith(prefix));
}

export const PROTOTYPE_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const EXECUTION_ENV_BY_NAME: Readonly<Record<string, CosmosExecutionEnvironment>> = {
  CLI: "CLI",
  MODAL_VM: "cloud VM",
  DAEMON: "local daemon",
  UNSPECIFIED: "unspecified",
};

export type JsonRecord = Record<string, unknown>;

export interface CosmosPostOptions {
  maxRetries: number;
  signal?: AbortSignal;
  allowEmptyBody?: boolean;
  timeoutMs?: number;
  maxResponseBytes?: number;
  errorRewrite?: { readonly status: number; readonly pattern: RegExp; readonly message: string };
}

export interface CosmosPostRawOptions {
  maxRetries: number;
  signal?: AbortSignal;
  timeoutMs?: number;
  contentType?: string;
  accept?: string;
  duplex?: "half";
  maxResponseBytes?: number;
  discardResponseBody?: boolean;
  errorRewrite?: { readonly status: number; readonly pattern: RegExp; readonly message: string };
}

export interface CosmosRawResponse {
  status: number;
  contentType: string;
  bytes: Uint8Array;
}

/** Origin-pinned HTTP transport abstraction implemented by `cosmos/client.ts`. */
export interface CosmosTransport {
  readonly tenantOrigin: string;
  postJson: (endpoint: string, body: JsonRecord, opts: CosmosPostOptions) => Promise<JsonRecord>;
  postUnknown: (
    endpoint: string,
    body: JsonRecord,
    options?: CosmosPostOptions,
  ) => Promise<unknown>;
  postRaw: (
    endpoint: string,
    body: string | ReadableStream<Uint8Array>,
    opts: CosmosPostRawOptions,
  ) => Promise<CosmosRawResponse>;
}

/** Initialization fields for {@link CosmosApiError}. `notDispatched` marks errors thrown before any HTTP request was sent. */
export interface CosmosApiErrorInit {
  message: string;
  readonly remoteDetail?: string;
  status: number;
  code: string;
  retryable: boolean;
  endpoint: string;
  readonly fromServer?: boolean;
  readonly notDispatched?: boolean;
}

/** Structured error raised for Cosmos transport, validation, HTTP, and wire-parse failures. */
export class CosmosApiError extends Error {
  readonly remoteDetail?: string;
  readonly status: number;
  readonly code: string;
  readonly retryable: boolean;
  readonly endpoint: string;
  readonly fromServer?: boolean;
  readonly notDispatched?: boolean;

  constructor(init: CosmosApiErrorInit) {
    const remoteDetail =
      init.remoteDetail && init.remoteDetail.length > 0 ? init.remoteDetail : undefined;
    super(remoteDetail ? `${init.message} — ${remoteDetail}` : init.message);
    this.name = "CosmosApiError";
    this.status = init.status;
    this.code = init.code;
    this.retryable = init.retryable;
    this.endpoint = init.endpoint;
    this.remoteDetail = remoteDetail;
    if (init.fromServer) this.fromServer = true;
    if (init.notDispatched) this.notDispatched = true;
  }
}

/**
 * Strict classification order:
 * 1. `notDispatched` -> not applied (never sent)
 * 2. `MUTATION_REJECTED` at any status (e.g. 2xx `success:false` or 502) -> rejected
 * 3. `fromServer` HTTP 4xx (except 408/429) -> rejected
 * 4. Everything else -> ambiguous
 */
export function isExplicitRejectionError(err: unknown): boolean {
  if (!(err instanceof CosmosApiError)) return false;
  if (err.notDispatched === true) return true;
  if (err.code === "MUTATION_REJECTED") return true;
  return (
    err.fromServer === true &&
    err.status >= 400 &&
    err.status < 500 &&
    err.status !== 408 &&
    err.status !== 429
  );
}

export function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

export function asRawString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

export function asNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

export function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string");
}

export function asStringRecord(value: unknown): Record<string, string> {
  if (!isRecord(value)) return {};
  return Object.fromEntries(
    Object.entries(value).filter(
      (entry): entry is [string, string] => typeof entry[1] === "string",
    ),
  );
}

export function lookupField(obj: JsonRecord, keys: readonly string[]): unknown {
  for (const key of keys) {
    if (key in obj && obj[key] !== undefined) return obj[key];
  }
  return undefined;
}

export function lookupString(obj: JsonRecord, keys: readonly string[]): string | undefined {
  return asRawString(lookupField(obj, keys));
}

export function classifyHttpStatus(status: number): {
  code: string;
  hint: string;
  retryable: boolean;
} {
  if (status === 401)
    return { code: "UNAUTHORIZED", hint: "Run 'omp login augment' and retry.", retryable: false };
  if (status === 403)
    return { code: "FORBIDDEN", hint: "Insufficient role or tenant access.", retryable: false };
  if (status === 404)
    return { code: "NOT_FOUND", hint: "Resource not found or feature disabled.", retryable: false };
  if (status === 409)
    return { code: "CONFLICT", hint: "Request conflicted with current state.", retryable: false };
  if (status === 400 || status === 422)
    return { code: "BAD_REQUEST", hint: "Request rejected as invalid.", retryable: false };
  if (status === 429)
    return { code: "RATE_LIMITED", hint: "Rate limited; retry later.", retryable: true };
  if (status >= 500) {
    return {
      code: "SERVER_ERROR",
      hint: "Cosmos service error.",
      retryable: RETRYABLE_HTTP_STATUSES.has(status),
    };
  }
  return { code: "HTTP_ERROR", hint: `Unexpected HTTP status ${status}.`, retryable: false };
}

export function normalizeAgentStatus(raw: unknown): CosmosAgentStatus {
  if (typeof raw === "number") return COSMOS_AGENT_STATUSES[raw] ?? "UNKNOWN";
  if (typeof raw === "string") {
    const trimmed = raw
      .trim()
      .toUpperCase()
      .replace(/^CLOUD_AGENT_STATUS_/, "");
    return COSMOS_AGENT_STATUSES.find((status) => status === trimmed) ?? "UNKNOWN";
  }
  return "UNKNOWN";
}

export function normalizeScope(raw: unknown): CosmosScope {
  if (raw === 1) return "TENANT";
  if (raw === 2) return "USER";
  if (typeof raw !== "string") return "UNKNOWN";
  const upper = raw.trim().toUpperCase();
  if (upper === "TENANT" || upper.endsWith("_TENANT")) return "TENANT";
  if (upper === "USER" || upper.endsWith("_USER")) return "USER";
  return "UNKNOWN";
}

export function normalizeExecutionEnvironment(raw: unknown): CosmosExecutionEnvironment {
  if (typeof raw === "number") return COSMOS_EXECUTION_ENV_BY_CODE[raw] ?? "unspecified";
  if (typeof raw === "string") {
    const upper = raw
      .trim()
      .toUpperCase()
      .replace(/^AGENT_EXECUTION_ENVIRONMENT_/, "");
    return EXECUTION_ENV_BY_NAME[upper] ?? "unspecified";
  }
  return "unspecified";
}

export function parseSpaceSummary(raw: unknown): CosmosSpaceSummary | undefined {
  if (!isRecord(raw)) return undefined;
  const spaceId = asRawString(raw.space_id) ?? "";
  const displayName = asRawString(raw.display_name) ?? "";
  if (!spaceId && !displayName) return undefined;
  return { spaceId, displayName };
}

export function parseSpace(raw: unknown): CosmosSpace {
  const obj = isRecord(raw) ? raw : {};
  return {
    spaceId: asRawString(obj.space_id) ?? "",
    displayName: asRawString(obj.display_name) ?? "",
    normalizedName: asRawString(obj.normalized_name) ?? "",
    slug: asRawString(obj.slug) ?? "",
    createdAt: asRawString(obj.created_at) ?? "",
    updatedAt: asRawString(obj.updated_at) ?? "",
    createdBy: asRawString(obj.created_by) ?? "",
    pinnedExpertIds: asStringArray(obj.pinned_expert_ids),
  };
}

/** Extracts and returns only env-var names so secret values are never forwarded into prompts, cards, or transcripts. */
export function extractEnvVarNames(raw: unknown): string[] {
  const names = new Set<string>();
  const add = (candidate: unknown): void => {
    const name = asString(candidate);
    if (name) names.add(name);
  };
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (isRecord(item)) add(item.name);
      if (typeof item === "string") {
        const eqIdx = item.indexOf("=");
        add((eqIdx === -1 ? item : item.slice(0, eqIdx)).trim());
      }
    }
    return [...names];
  }
  if (!isRecord(raw)) return [];
  if (raw.variables === null && Object.keys(raw).length === 1) return [];
  if (Array.isArray(raw.variables)) {
    for (const item of raw.variables) {
      if (isRecord(item)) add(item.name);
    }
    return [...names];
  }
  for (const key of Object.keys(raw)) add(key);
  return [...names];
}

function parseCloneRepos(raw: unknown): CosmosCloneRepo[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: CosmosCloneRepo[] = [];
  for (const item of raw) {
    if (!isRecord(item)) continue;
    const owner = asString(item.owner);
    const name = asString(item.name);
    if (!owner || !name) continue;
    const branch = asString(item.branch);
    out.push(branch ? { owner, name, branch } : { owner, name });
  }
  return out;
}

export function parseVmConfig(raw: unknown): CosmosVmConfig | undefined {
  if (!isRecord(raw)) return undefined;
  const resources = isRecord(raw.resources) ? raw.resources : undefined;
  return {
    baseImage: asString(raw.base_image),
    baseImageId: asString(raw.base_image_id),
    snapshotId: asString(raw.snapshot_id),
    imageSource: asString(raw.image_source),
    cpuCores: asNumber(raw.cpu_cores) ?? (resources ? asNumber(resources.cpu_cores) : undefined),
    memoryMib: asNumber(raw.memory_mib) ?? (resources ? asNumber(resources.memory_mib) : undefined),
    timeoutSeconds: asNumber(raw.timeout_seconds),
    idleTimeoutSeconds: asNumber(raw.idle_timeout_seconds),
    installGitCredentials:
      typeof raw.install_git_credentials === "boolean" ? raw.install_git_credentials : undefined,
    installUserSecrets:
      typeof raw.install_user_secrets === "boolean" ? raw.install_user_secrets : undefined,
    cloneRepos: parseCloneRepos(raw.clone_repos),
    envVarNames: extractEnvVarNames(raw.environment_variables),
  };
}

export function parseSessionConfig(raw: unknown): CosmosSessionConfig | undefined {
  if (!isRecord(raw)) return undefined;
  return {
    model: asString(raw.model),
    reasoningEffort: asString(raw.reasoning_effort),
    includeDefaultSystemPrompt:
      typeof raw.include_default_system_prompt === "boolean"
        ? raw.include_default_system_prompt
        : undefined,
    systemPrompt: asRawString(raw.system_prompt),
    visibility: asString(raw.visibility),
    autoCleanupOnIdle:
      typeof raw.auto_cleanup_on_idle === "boolean" ? raw.auto_cleanup_on_idle : undefined,
  };
}

export function parseExpertConfig(raw: unknown): CosmosExpertConfig | undefined {
  if (!isRecord(raw)) return undefined;
  const routing = isRecord(raw.routing_target) ? raw.routing_target : undefined;
  const poolId = routing ? asString(routing.pool_id) : undefined;
  const daemonVmId = poolId
    ? undefined
    : ((routing ? asString(routing.daemon_vm_id) : undefined) ?? asString(raw.daemon_vm_id));
  const builtinCapabilities = Array.isArray(raw.builtin_capabilities)
    ? raw.builtin_capabilities
        .filter(
          (item): item is string | number => typeof item === "string" || typeof item === "number",
        )
        .map(String)
    : [];
  const tags = asStringRecord(raw.tags);
  const mcpConfigIds = Array.isArray(raw.mcp_config_ids)
    ? asStringArray(raw.mcp_config_ids)
    : undefined;
  const skillPins: CosmosSkillPins | undefined =
    raw.has_skill_pins === true
      ? { skillIds: asStringArray(raw.skill_ids), onlyPinned: raw.only_pinned_skills === true }
      : undefined;
  return {
    name: asString(raw.name),
    description: asRawString(raw.description),
    initialMessages: asStringArray(raw.initial_messages),
    builtinCapabilities,
    capabilityNames: Array.isArray(raw.capability_names)
      ? asStringArray(raw.capability_names)
      : undefined,
    useAllBuiltinCapabilities: raw.use_all_builtin_capabilities === true,
    capabilityInstanceIds: asStringArray(raw.capability_instance_ids),
    sessionConfig: parseSessionConfig(raw.session_config),
    vmConfig: parseVmConfig(raw.vm_config),
    daemonVmId,
    poolId,
    workerExpertIds: asStringArray(raw.worker_expert_ids),
    useAllExpertsAsWorkers: raw.use_all_experts_as_workers === true,
    userInstructions: asRawString(raw.user_instructions),
    placeholderText: asRawString(raw.placeholder_text),
    mcpConfigIds,
    mcpConfigIdsCount: Array.isArray(raw.mcp_config_ids) ? raw.mcp_config_ids.length : 0,
    skillPins,
    hidden: raw.hidden === true,
    tags: Object.keys(tags).length > 0 ? tags : undefined,
  };
}

export function parseExpert(raw: unknown): CosmosExpert {
  const obj = isRecord(raw) ? raw : {};
  return {
    expertId: asRawString(obj.expert_id) ?? "",
    slug: asString(obj.slug),
    scope: normalizeScope(obj.scope),
    config: parseExpertConfig(obj.config),
    userId: asString(obj.user_id),
    createdAt: asString(obj.created_at),
    updatedAt: asString(obj.updated_at),
    resourceVersion: parseProtoInt64(obj.resource_version),
    deletedAt: asString(obj.deleted_at),
    effectiveRole: asString(obj.effective_role),
    spaceSummary: parseSpaceSummary(obj.space_summary),
  };
}

export function parseAgent(raw: unknown): CosmosAgent {
  const obj = isRecord(raw) ? raw : {};
  const capabilities = Array.isArray(obj.capabilities)
    ? obj.capabilities.filter((item): item is number => typeof item === "number")
    : undefined;
  const tags = Array.isArray(obj.tags) ? asStringArray(obj.tags) : undefined;
  return {
    agentId: asString(obj.agent_id) ?? "",
    agentName: asString(obj.agent_name) ?? "",
    status: normalizeAgentStatus(obj.status),
    capabilities,
    createdAt: asString(obj.created_at),
    updatedAt: asString(obj.updated_at),
    tags,
    expertId: asString(obj.expert_id),
    spaceId: asString(obj.space_id),
    workflowId: asString(obj.workflow_id),
    model: asString(obj.model),
    reasoningEffort: asString(obj.reasoning_effort),
    environmentId: asString(obj.environment_id),
    daemonId: asString(obj.daemon_id),
    daemonPoolId: asString(obj.daemon_pool_id),
    parentAgentId: asString(obj.parent_agent_id),
    archived: typeof obj.archived === "boolean" ? obj.archived : undefined,
    executionEnvironment:
      obj.execution_environment === undefined
        ? undefined
        : normalizeExecutionEnvironment(obj.execution_environment),
    residentId: asString(obj.resident_id),
    vmStatus: asString(obj.vm_status),
    vmErrorMessage: asString(obj.vm_error_message),
  };
}

function lookupWireField(obj: JsonRecord, snake: string, alias?: string): unknown {
  const camel = snake.replace(/_([a-z])/g, (_, ch: string) => ch.toUpperCase());
  const pascal = `${camel[0]?.toUpperCase() ?? ""}${camel.slice(1)}`;
  if (Object.hasOwn(obj, snake) && obj[snake] !== undefined) return obj[snake];
  if (camel !== snake && Object.hasOwn(obj, camel) && obj[camel] !== undefined) return obj[camel];
  if (pascal !== camel && Object.hasOwn(obj, pascal) && obj[pascal] !== undefined)
    return obj[pascal];
  if (alias !== undefined && Object.hasOwn(obj, alias) && obj[alias] !== undefined)
    return obj[alias];
  return undefined;
}

function lookupWireString(obj: JsonRecord, snake: string, alias?: string): string | undefined {
  return asRawString(lookupWireField(obj, snake, alias));
}

export function parseContentBlock(raw: unknown): CosmosContentBlock | null {
  if (typeof raw === "string") {
    return raw.trim().length > 0 ? { kind: "text", text: raw } : null;
  }
  if (!isRecord(raw)) return null;
  const container = isRecord(raw.block) ? raw.block : raw;

  const textVariant = lookupWireField(container, "text");
  if (typeof textVariant === "string") return { kind: "text", text: textVariant };
  if (isRecord(textVariant)) {
    const text = lookupWireString(textVariant, "text", "content");
    return text === undefined ? null : { kind: "text", text };
  }

  const toolUse = lookupWireField(container, "tool_use");
  if (isRecord(toolUse)) {
    const toolUseId = lookupWireString(toolUse, "tool_use_id", "id") ?? "";
    const toolName = lookupWireString(toolUse, "tool_name", "name") ?? "";
    const rawInput = lookupWireField(toolUse, "input_json", "input");
    const inputJson =
      typeof rawInput === "string"
        ? rawInput.trim().length > 0
          ? rawInput
          : "{}"
        : rawInput === undefined
          ? "{}"
          : JSON.stringify(rawInput);
    if (!toolUseId && !toolName) return null;
    return { kind: "tool_use", toolUseId, toolName, inputJson };
  }

  const toolResult = lookupWireField(container, "tool_result");
  if (isRecord(toolResult)) {
    const toolUseId = lookupWireString(toolResult, "tool_use_id", "id");
    if (!toolUseId) return null;
    return {
      kind: "tool_result",
      toolUseId,
      content: lookupWireString(toolResult, "content", "text") ?? "",
      isError: lookupWireField(toolResult, "is_error") === true,
    };
  }

  // Thinking blocks deliberately drop encrypted_content / encryptedContent.
  const thinking = lookupWireField(container, "thinking");
  if (isRecord(thinking)) {
    const content = lookupWireString(thinking, "content", "text");
    const summary = lookupWireString(thinking, "summary");
    const provider = lookupWireString(thinking, "provider");
    if (content === undefined && summary === undefined) return null;
    return {
      kind: "thinking",
      content: content ?? "",
      ...(summary === undefined ? {} : { summary }),
      ...(provider === undefined ? {} : { provider }),
    };
  }

  const externalEvent = lookupWireField(container, "external_event");
  if (isRecord(externalEvent)) {
    const source = lookupWireString(externalEvent, "source") ?? "";
    const eventType = lookupWireString(externalEvent, "event_type") ?? "";
    const summary = lookupWireString(externalEvent, "summary") ?? "";
    if (!source && !eventType && !summary) return null;
    return { kind: "external_event", source, eventType, summary };
  }

  return null;
}

export function parseMessage(raw: unknown): CosmosMessage {
  const obj = isRecord(raw) ? raw : {};
  const id = lookupString(obj, ["id", "message_id", "messageId"]) ?? "";
  const role = lookupString(obj, ["role", "sender", "author"]) ?? "unknown";
  const createdAt = lookupString(obj, ["created_at", "createdAt", "timestamp"]);
  const rawContent = obj.content;
  const blocks: CosmosContentBlock[] = [];
  if (Array.isArray(rawContent)) {
    for (const item of rawContent) {
      const parsed = parseContentBlock(item);
      if (parsed) blocks.push(parsed);
    }
  }
  if (!Array.isArray(rawContent) && typeof rawContent === "string" && rawContent.length > 0) {
    blocks.push({ kind: "text", text: rawContent });
  }
  const text = blocks
    .filter((block): block is { kind: "text"; text: string } => block.kind === "text")
    .map((block) => block.text)
    .join("\n");
  return { id, role, createdAt, blocks, text };
}

const VM_CONFIG_RECOGNIZED_KEYS: readonly string[] = [
  "base_image",
  "baseImage",
  "base_image_id",
  "baseImageId",
  "snapshot_id",
  "snapshotId",
  "image_source",
  "imageSource",
  "cpu_cores",
  "cpuCores",
  "memory_mib",
  "memoryMib",
  "timeout_seconds",
  "timeoutSeconds",
  "idle_timeout_seconds",
  "idleTimeoutSeconds",
  "install_git_credentials",
  "installGitCredentials",
  "install_user_secrets",
  "installUserSecrets",
  "clone_repos",
  "cloneRepos",
  "env_vars",
  "envVars",
  "environment_variables",
];

const MAX_VM_CONFIG_INSPECT_NODES = 1_024;

function hasRecognizedValue(val: unknown): boolean {
  return val !== undefined && val !== null && !(typeof val === "string" && val.length === 0);
}

function isDefaultScalar(val: unknown): boolean {
  return val === undefined || val === null || val === false || val === 0 || val === "";
}

// Returns -1 when a direct non-default scalar or non-empty array is found, otherwise the count
// of direct nested records to enqueue on the next BFS frontier.
function countNestedOrDetectNonDefault(record: JsonRecord): number {
  let nestedCount = 0;
  for (const key in record) {
    if (!Object.hasOwn(record, key)) continue;
    const child = record[key];
    if (isDefaultScalar(child)) continue;
    if (Array.isArray(child)) {
      if (child.length > 0) return -1;
      continue;
    }
    if (isRecord(child)) {
      nestedCount += 1;
      continue;
    }
    return -1;
  }
  return nestedCount;
}

// Iterative level-atomic BFS over nested records: inspects all direct scalars/arrays in the
// current depth level first and admits the entire next level only if it fits within the node
// budget, keeping budget exhaustion permutation-invariant across siblings at every depth.
function hasNonDefaultValue(root: unknown): boolean {
  if (isDefaultScalar(root)) return false;
  if (Array.isArray(root)) return root.length > 0;
  if (!isRecord(root)) return true;

  const queue: JsonRecord[] = [root];
  let levelStart = 0;
  while (levelStart < queue.length) {
    const levelEnd = queue.length;
    let nextLevelCount = 0;
    for (let i = levelStart; i < levelEnd; i += 1) {
      const record = queue[i];
      if (!record) continue;
      const count = countNestedOrDetectNonDefault(record);
      if (count === -1) return true;
      nextLevelCount += count;
    }
    if (nextLevelCount === 0 || queue.length + nextLevelCount > MAX_VM_CONFIG_INSPECT_NODES) {
      return false;
    }
    for (let i = levelStart; i < levelEnd; i += 1) {
      const record = queue[i];
      if (!record) continue;
      for (const key in record) {
        if (!Object.hasOwn(record, key)) continue;
        const child = record[key];
        if (isRecord(child)) queue.push(child);
      }
    }
    levelStart = levelEnd;
  }
  return false;
}

function hasMatchingVmConfigField(vm: JsonRecord, nonDefaultOnly: boolean): boolean {
  const check = nonDefaultOnly ? hasNonDefaultValue : hasRecognizedValue;
  if (isRecord(vm.resources)) {
    const resMatched = nonDefaultOnly
      ? hasNonDefaultValue(vm.resources)
      : Object.keys(vm.resources).length > 0;
    if (resMatched) return true;
  }
  for (const key of VM_CONFIG_RECOGNIZED_KEYS) {
    if (Object.hasOwn(vm, key) && check(vm[key])) return true;
  }
  return false;
}

export function parseResidentOverrides(raw: unknown): CosmosResidentOverrides | undefined {
  if (!isRecord(raw)) return undefined;
  const hasDaemonOrPool = Boolean(asString(raw.daemon_vm_id) || asString(raw.daemon_pool_id));
  let environment: CosmosResidentEnvironmentOverride | undefined;
  if (isRecord(raw.vm_config) && hasMatchingVmConfigField(raw.vm_config, hasDaemonOrPool)) {
    const vm = raw.vm_config;
    const resources = isRecord(vm.resources) ? vm.resources : undefined;
    environment = {
      type: "base_image",
      baseImageId: asString(lookupWireField(vm, "base_image_id")),
      cpuCores: resources ? asNumber(resources.cpu_cores) : undefined,
      memoryMib: resources ? asNumber(resources.memory_mib) : undefined,
    };
  }
  if (!environment && asString(raw.daemon_vm_id)) {
    environment = { type: "daemon", daemonVmId: asString(raw.daemon_vm_id) ?? "" };
  }
  if (!environment && asString(raw.daemon_pool_id)) {
    environment = { type: "pool", daemonPoolId: asString(raw.daemon_pool_id) ?? "" };
  }
  return {
    model: asString(raw.model),
    reasoningEffort: asString(raw.reasoning_effort),
    environment,
  };
}

function parseResidentPresence(raw: unknown): CosmosResidentPresence | undefined {
  if (!isRecord(raw)) return undefined;
  if (!isRecord(raw.slack)) return {};
  const slack = raw.slack;
  return {
    slack: {
      mentionable: slack.mentionable === true,
      usergroupHandle: asString(slack.usergroup_handle),
      homeChannelId: asString(slack.home_channel_id),
      directMessagesEnabled:
        typeof slack.direct_messages_enabled === "boolean"
          ? slack.direct_messages_enabled
          : undefined,
    },
  };
}

export function parseResidentConfig(raw: unknown): CosmosResidentConfig | undefined {
  if (!isRecord(raw)) return undefined;
  return {
    name: asString(raw.name),
    description: asRawString(raw.description),
    expertId: asString(raw.expert_id),
    initialMessage: asRawString(raw.initial_message),
    overrides: parseResidentOverrides(raw.overrides),
    runAsUserId: asString(raw.run_as_user_id),
    presence: parseResidentPresence(raw.presence),
    icon: asString(raw.icon),
    tags: asStringRecord(raw.tags),
  };
}

export function parseResident(raw: unknown): CosmosResident {
  const obj = isRecord(raw) ? raw : {};
  const presenceStatus = isRecord(obj.presence_status) ? obj.presence_status : undefined;
  const slackStatus =
    presenceStatus && isRecord(presenceStatus.slack) ? presenceStatus.slack : undefined;
  return {
    residentId: asRawString(obj.resident_id) ?? "",
    scope: normalizeScope(obj.scope),
    config: parseResidentConfig(obj.config),
    userId: asString(obj.user_id),
    createdAt: asString(obj.created_at),
    updatedAt: asString(obj.updated_at),
    resourceVersion: parseProtoInt64(obj.resource_version),
    currentAgentId: asString(obj.current_agent_id),
    startedAt: asString(obj.started_at),
    effectiveRole: asString(obj.effective_role),
    deletedAt: asString(obj.deleted_at),
    spaceSummary: parseSpaceSummary(obj.space_summary),
    presenceError: slackStatus ? asString(slackStatus.error) : undefined,
  };
}

export function parseResidentSession(raw: unknown): CosmosResidentSession {
  const obj = isRecord(raw) ? raw : {};
  return {
    agentId: asRawString(obj.agent_id) ?? "",
    status: asRawString(obj.status) ?? "",
    startedAt: asString(obj.started_at),
    endedAt: asString(obj.ended_at),
  };
}

export function parseModelInfo(raw: unknown): CosmosModelInfo | undefined {
  if (!isRecord(raw)) return undefined;
  const id = asString(raw.internal_name) ?? asString(raw.name);
  if (!id) return undefined;
  return { id, displayName: asString(raw.name) ?? id };
}

export function parseUsageSection(raw: unknown): CosmosExpertUsageEntry[] {
  if (!Array.isArray(raw)) return [];
  const entries: CosmosExpertUsageEntry[] = [];
  for (const item of raw) {
    if (!isRecord(item) || !item.expert) continue;
    entries.push({
      expert: parseExpert(item.expert),
      lastUsedAt: asString(item.last_used_at),
      weeklyActiveUsers: asNumber(item.weekly_active_users),
    });
  }
  return entries;
}

export function serializeRoutingTarget(target: CosmosRoutingTarget): JsonRecord {
  if ("poolId" in target && target.poolId !== undefined) return { pool_id: target.poolId };
  return { daemon_vm_id: target.daemonVmId };
}

export function makeAbortedError(endpoint: string): CosmosApiError {
  return new CosmosApiError({
    message: `Cosmos request aborted for ${endpoint}.`,
    status: 0,
    code: "ABORTED",
    retryable: false,
    endpoint,
  });
}

/** Builds a non-retryable HTTP 404 `NOT_FOUND` {@link CosmosApiError}. */
export function makeNotFoundError(kind: string, id: string, endpoint: string): CosmosApiError {
  return new CosmosApiError({
    message: `Cosmos ${kind} not found: ${id}`,
    status: 404,
    code: "NOT_FOUND",
    retryable: false,
    endpoint,
  });
}

/** Builds a non-retryable `INVALID_RESPONSE` {@link CosmosApiError} for malformed or unexpected server payloads. */
export function makeInvalidResponseError(
  message: string,
  status: number,
  endpoint: string,
): CosmosApiError {
  return new CosmosApiError({
    message,
    status,
    code: "INVALID_RESPONSE",
    retryable: false,
    endpoint,
  });
}

/** Builds a non-retryable `INVALID_INPUT` {@link CosmosApiError} with `notDispatched: true` (default HTTP status 400). */
export function makeValidationError(
  message: string,
  endpoint: string,
  status = 400,
): CosmosApiError {
  return new CosmosApiError({
    message,
    status,
    code: "INVALID_INPUT",
    retryable: false,
    endpoint,
    notDispatched: true,
  });
}

/** Builds a client-side `INVALID_INPUT` {@link CosmosApiError} with `status: 0` and `notDispatched: true`. */
export function makeInputError(message: string, endpoint: string): CosmosApiError {
  return makeValidationError(message, endpoint, 0);
}

const POST_WRITE_HINT =
  "The change may already have taken effect; inspect the resource before retrying.";

/**
 * Runs a response parser after a mutating request.
 * On dispatched `INVALID_RESPONSE` errors, appends a hint warning that the write may already have taken effect.
 */
export function parsePostWriteResponse<T>(parse: () => T): T {
  try {
    return parse();
  } catch (err) {
    if (
      err instanceof CosmosApiError &&
      err.code === "INVALID_RESPONSE" &&
      err.notDispatched !== true
    ) {
      const suffix = err.remoteDetail ? ` — ${err.remoteDetail}` : "";
      const baseMessage =
        suffix && err.message.endsWith(suffix) ? err.message.slice(0, -suffix.length) : err.message;
      const message = baseMessage.includes(POST_WRITE_HINT)
        ? baseMessage
        : `${baseMessage} ${POST_WRITE_HINT}`;
      const wrapped = new CosmosApiError({
        message,
        remoteDetail: err.remoteDetail,
        status: err.status,
        code: err.code,
        retryable: err.retryable,
        endpoint: err.endpoint,
        fromServer: err.fromServer,
        notDispatched: err.notDispatched,
      });
      wrapped.cause = err;
      throw wrapped;
    }
    throw err;
  }
}

const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;

/**
 * Validates that `rawPath` is a non-empty POSIX relative path within {@link MAX_VFS_PATH_CHARS}
 * with no control chars, leading slash, backslashes, Windows drive prefix, empty segments, or `.`/`..`.
 */
export function assertStructuralVfsPath(rawPath: string, endpoint: string): void {
  if (typeof rawPath !== "string" || rawPath.length === 0) {
    throw makeInputError("Invalid VFS path: must be a non-empty POSIX relative path.", endpoint);
  }
  if (rawPath.length > MAX_VFS_PATH_CHARS) {
    throw makeInputError(`Invalid VFS path: exceeds ${MAX_VFS_PATH_CHARS} characters.`, endpoint);
  }
  if (CONTROL_CHAR_RE.test(rawPath)) {
    throw makeInputError("Invalid VFS path: control characters are not allowed.", endpoint);
  }
  if (rawPath.startsWith("/")) {
    throw makeInputError("Invalid VFS path: leading slash is not allowed.", endpoint);
  }
  if (rawPath.includes("\\")) {
    throw makeInputError("Invalid VFS path: backslashes are not allowed.", endpoint);
  }
  if (WINDOWS_DRIVE_RE.test(rawPath)) {
    throw makeInputError("Invalid VFS path: Windows drive prefixes are not allowed.", endpoint);
  }
  for (const segment of rawPath.split("/")) {
    if (segment.length === 0) {
      throw makeInputError("Invalid VFS path: empty segments are not allowed.", endpoint);
    }
    if (segment === "." || segment === "..") {
      throw makeInputError(`Invalid VFS path: "${segment}" segments are not allowed.`, endpoint);
    }
  }
}

export function makeConflictError(
  message: string,
  endpoint: string,
  notDispatched?: boolean,
): CosmosApiError {
  return new CosmosApiError({
    message,
    status: 409,
    code: "CONFLICT",
    retryable: false,
    endpoint,
    notDispatched,
  });
}

function validateSingleLine(
  raw: unknown,
  field: string,
  endpoint: string,
  opts: {
    required?: boolean;
    maxChars?: number;
    displayName?: boolean;
    status?: number;
  } = {},
): string {
  if (typeof raw !== "string") {
    throw makeValidationError(`Invalid ${field}: expected a string.`, endpoint, opts.status);
  }
  const hasDisallowed = opts.displayName
    ? hasDisallowedDisplayNameChars(raw)
    : SINGLE_LINE_DISALLOWED_RE.test(raw);
  if (hasDisallowed) {
    throw makeValidationError(
      `Invalid ${field}: must be single-line text without control or invisible characters or newlines.`,
      endpoint,
      opts.status,
    );
  }
  const trimmed = raw.trim();
  if (opts.required && trimmed.length === 0) {
    throw makeValidationError(
      `Invalid ${field}: must be non-empty single-line text.`,
      endpoint,
      opts.status,
    );
  }
  if (opts.maxChars !== undefined && trimmed.length > opts.maxChars) {
    throw makeValidationError(
      `Invalid ${field}: exceeds maximum length of ${opts.maxChars} characters.`,
      endpoint,
      opts.status,
    );
  }
  return trimmed;
}

/** Validates a required single-line string (optional `maxChars` cap); throws `INVALID_INPUT` when missing or invalid. */
export function requireSingleLineText(
  raw: unknown,
  field: string,
  endpoint: string,
  maxChars?: number,
): string {
  return validateSingleLine(raw, field, endpoint, { required: true, maxChars });
}

/** Validates a single-line string that may be blank (optional maxChars cap); returns the trimmed value. Throws INVALID_INPUT for non-strings, including undefined. */
export function validateSingleLineText(
  raw: unknown,
  field: string,
  endpoint: string,
  maxChars?: number,
): string {
  return validateSingleLine(raw, field, endpoint, { maxChars });
}

/** Validate a human-facing display name; enforces `maxChars` only when explicitly passed. */
export function validateDisplayName(
  raw: unknown,
  field: string,
  endpoint: string,
  maxChars?: number,
): string {
  return validateSingleLine(raw, field, endpoint, { required: true, maxChars, displayName: true });
}

/** Asserts `raw` is a safe integer `>= 1`, throwing `INVALID_INPUT` otherwise. */
export function requirePositiveSafeInt(raw: unknown, field: string, endpoint: string): number {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw <= 0) {
    throw makeValidationError(`Invalid ${field}: must be a positive safe integer.`, endpoint);
  }
  return raw;
}

/** Asserts `raw` is a safe integer `>= 0`, throwing `INVALID_INPUT` otherwise. */
export function requireNonNegativeSafeInt(raw: unknown, field: string, endpoint: string): number {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0) {
    throw makeValidationError(`Invalid ${field}: must be a non-negative safe integer.`, endpoint);
  }
  return raw;
}

const WHITESPACE_RE = /\s/;

/** Returns `true` for non-empty `https:` URLs with a hostname and no whitespace, control chars, or userinfo. */
export function isValidHttpsUrl(raw: string): boolean {
  if (raw.length === 0 || SINGLE_LINE_DISALLOWED_RE.test(raw) || WHITESPACE_RE.test(raw))
    return false;
  try {
    const parsed = new URL(raw);
    return (
      parsed.protocol === "https:" &&
      parsed.hostname.length > 0 &&
      parsed.username === "" &&
      parsed.password === ""
    );
  } catch {
    return false;
  }
}

/** Options for {@link validateHttpsUrl}. `onError` selects 400 validation vs 502 invalid-response error semantics. */
export interface ValidateHttpsUrlOptions {
  readonly field: string;
  readonly endpoint: string;
  readonly allowEmpty?: boolean;
  readonly onError?: "validation" | "invalid_response";
}

/**
 * Validates an `https:` URL free of whitespace, control characters, and userinfo.
 * Throws a validation error (400) or 502 invalid-response error according to `opts.onError`.
 */
export function validateHttpsUrl(raw: unknown, opts: ValidateHttpsUrlOptions): string {
  if (opts.allowEmpty === true && (raw === undefined || raw === null || raw === "")) {
    return "";
  }
  if (typeof raw !== "string" || !isValidHttpsUrl(raw)) {
    const message = `Invalid ${opts.field}: expected a valid https: URL without whitespace, control characters, or userinfo (${opts.endpoint}).`;
    if (opts.onError === "invalid_response") {
      throw makeInvalidResponseError(message, 502, opts.endpoint);
    }
    throw makeValidationError(message, opts.endpoint);
  }
  return raw;
}

/** Returns `raw` if valid (1..128 printable ASCII chars without whitespace), or a fresh UUID when `raw === undefined`. */
export function validateIdempotencyKey(raw: unknown, endpoint: string): string {
  if (raw === undefined) return randomUUID();
  if (typeof raw !== "string" || !IDEMPOTENCY_KEY_RE.test(raw)) {
    throw makeValidationError(
      "Invalid idempotencyKey: must be 1..128 printable ASCII characters without whitespace.",
      endpoint,
    );
  }
  return raw;
}

/**
 * Validates a plain-object string-to-string tag record: keys must be non-empty trimmed single-line
 * text without control/invisible characters, and values must be single-line strings without
 * control/invisible characters or newlines. Throws `INVALID_INPUT` on violation.
 */
export function validateTagRecord(
  raw: unknown,
  field: string,
  endpoint: string,
): Record<string, string> {
  if (!isPlainObject(raw)) {
    throw makeValidationError(`Invalid ${field}: expected a plain object.`, endpoint);
  }
  const entries: Array<[string, string]> = [];
  for (const [key, value] of Object.entries(raw)) {
    if (key.trim().length === 0 || key !== key.trim() || SINGLE_LINE_DISALLOWED_RE.test(key)) {
      throw makeValidationError(
        `Invalid ${field}: tag keys must be non-empty single-line text without leading/trailing whitespace or control or invisible characters.`,
        endpoint,
      );
    }
    if (typeof value !== "string" || SINGLE_LINE_DISALLOWED_RE.test(value)) {
      throw makeValidationError(
        `Invalid ${field}: tag values must be single-line text without control or invisible characters or newlines.`,
        endpoint,
      );
    }
    entries.push([key, value]);
  }
  return Object.fromEntries(entries);
}

/** Validates a required agent display name up to {@link MAX_AGENT_NAME_CHARS} chars (throws with `status: 0`). */
export function validateSingleLineName(raw: unknown, fieldName: string, endpoint: string): string {
  return validateSingleLine(raw, fieldName, endpoint, {
    required: true,
    maxChars: MAX_AGENT_NAME_CHARS,
    displayName: true,
    status: 0,
  });
}

/** Recursively clones JSON-compatible arrays and plain records into fresh containers. */
export function cloneJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(cloneJsonValue);
  if (!isRecord(value)) return value;
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, cloneJsonValue(v)]));
}

/** Name/value pair for an environment variable upsert. */
export interface CosmosEnvVarEntry {
  name: string;
  value: string;
}

function validateEnvVarName(name: unknown, endpoint: string): string {
  if (
    typeof name !== "string" ||
    name.length === 0 ||
    name.length > MAX_ENV_VAR_NAME_CHARS ||
    !ENV_VAR_NAME_RE.test(name)
  ) {
    throw makeInputError(
      `Invalid environment variable name: must match /^[A-Za-z_][A-Za-z0-9_]*$/ and be <= ${MAX_ENV_VAR_NAME_CHARS} chars.`,
      endpoint,
    );
  }
  return name;
}

/** Validates an array of environment variable upserts, rejecting non-objects, invalid names, duplicates, and non-string values. */
export function validateEnvVarUpserts(
  upserts: readonly CosmosEnvVarEntry[],
  endpoint: string,
): CosmosEnvVarEntry[] {
  if (!Array.isArray(upserts)) {
    throw makeInputError("Invalid envVarUpserts: expected an array.", endpoint);
  }
  const seen = new Set<string>();
  const out: CosmosEnvVarEntry[] = [];
  for (const entry of upserts) {
    if (!isRecord(entry)) {
      throw makeInputError("Invalid envVarUpserts entry: expected an object.", endpoint);
    }
    const name = validateEnvVarName(entry.name, endpoint);
    if (seen.has(name)) {
      throw makeInputError(
        `Duplicate environment variable name in envVarUpserts: ${name}.`,
        endpoint,
      );
    }
    if (typeof entry.value !== "string") {
      throw makeInputError(
        `Invalid environment variable value for ${name}: expected a string.`,
        endpoint,
      );
    }
    if (REDACTION_MARKER_RE.test(entry.value)) {
      throw makeInputError(
        "Refusing to write redacted placeholder as environment variable value.",
        endpoint,
      );
    }
    seen.add(name);
    out.push({ name, value: entry.value });
  }
  return out;
}

interface CanonicalEnvVarEntry {
  readonly name: string;
  readonly record: JsonRecord;
}

// Fail closed on non-canonical shapes so a delta merge never drops secrets or sibling keys.
function extractCanonicalEnvVars(
  raw: unknown,
  endpoint: string,
): { existing: CanonicalEnvVarEntry[]; container: JsonRecord } {
  if (raw === undefined || raw === null) {
    return { existing: [], container: {} };
  }
  if (!isPlainObject(raw)) {
    throw makeInvalidResponseError(
      "Existing environment_variables has a non-canonical shape; refusing delta update to avoid dropping secrets.",
      502,
      endpoint,
    );
  }
  const keys = Object.keys(raw);
  if (keys.length === 0) {
    return { existing: [], container: {} };
  }
  if (!Object.hasOwn(raw, "variables")) {
    throw makeInvalidResponseError(
      "Existing environment_variables is missing canonical variables array; refusing delta update to avoid dropping secrets.",
      502,
      endpoint,
    );
  }
  if (raw.variables === null) {
    if (keys.length === 1) {
      return { existing: [], container: {} };
    }
    throw makeInvalidResponseError(
      "Existing environment_variables has null variables with sibling keys; refusing delta update to avoid dropping secrets.",
      502,
      endpoint,
    );
  }
  if (!Array.isArray(raw.variables)) {
    throw makeInvalidResponseError(
      "Existing environment_variables.variables is not an array; refusing delta update to avoid dropping secrets.",
      502,
      endpoint,
    );
  }
  const existing: CanonicalEnvVarEntry[] = [];
  for (const item of raw.variables) {
    const hasInvalidValue =
      isPlainObject(item) &&
      Object.hasOwn(item, "value") &&
      item.value !== undefined &&
      typeof item.value !== "string";
    if (
      !isPlainObject(item) ||
      typeof item.name !== "string" ||
      item.name.trim().length === 0 ||
      hasInvalidValue
    ) {
      throw makeInvalidResponseError(
        "Existing environment_variables contains an invalid entry; refusing delta update to avoid dropping secrets.",
        502,
        endpoint,
      );
    }
    existing.push({ name: item.name, record: item });
  }
  return { existing, container: raw };
}

export function mergeCanonicalEnvVars(
  rawEnvVars: unknown,
  upserts: readonly CosmosEnvVarEntry[] | undefined,
  deletes: readonly string[] | undefined,
  endpoint: string,
): JsonRecord {
  const validatedUpserts = upserts === undefined ? [] : validateEnvVarUpserts(upserts, endpoint);
  const deleteSet = new Set<string>();
  if (deletes !== undefined) {
    if (!Array.isArray(deletes)) {
      throw makeInputError("Invalid envVarDeletes: expected an array of strings.", endpoint);
    }
    for (const rawName of deletes) {
      deleteSet.add(validateEnvVarName(rawName, endpoint));
    }
  }
  for (const entry of validatedUpserts) {
    if (deleteSet.has(entry.name)) {
      throw makeInputError(
        `Environment variable ${entry.name} cannot appear in both envVarUpserts and envVarDeletes.`,
        endpoint,
      );
    }
  }

  const { existing, container } = extractCanonicalEnvVars(rawEnvVars, endpoint);
  if (deleteSet.size > 0) {
    const existingNames = new Set(existing.map((item) => item.name));
    for (const name of deleteSet) {
      if (!existingNames.has(name)) {
        throw makeValidationError(
          `Cannot delete environment variable ${name}: not present in existing configuration.`,
          endpoint,
        );
      }
    }
  }
  const upsertByName = new Map(validatedUpserts.map((entry) => [entry.name, entry.value]));
  const applied = new Set<string>();
  const variables: JsonRecord[] = [];
  for (const { name, record } of existing) {
    if (deleteSet.has(name)) continue;
    const nextValue = upsertByName.get(name);
    if (nextValue !== undefined) {
      if (!applied.has(name)) {
        variables.push({ ...record, name, value: nextValue });
        applied.add(name);
      }
      continue;
    }
    variables.push(record);
  }
  for (const entry of validatedUpserts) {
    if (!applied.has(entry.name)) {
      variables.push({ name: entry.name, value: entry.value });
    }
  }
  return { ...container, variables };
}

const CANONICAL_INT64_RE = /^-?(?:0|[1-9][0-9]*)$/;

/** Parses a safe integer number or canonical decimal int64 string, returning `undefined` for unsafe/non-canonical values. */
export function parseProtoInt64(raw: unknown): number | undefined {
  if (typeof raw === "number") {
    return Number.isSafeInteger(raw) ? raw : undefined;
  }
  if (typeof raw === "string" && CANONICAL_INT64_RE.test(raw)) {
    const n = Number(raw);
    return Number.isSafeInteger(n) && String(n) === raw ? n : undefined;
  }
  return undefined;
}

/** Parses a non-negative `resource_version` field (defaulting `undefined`/`null` to `0`); throws 502 if invalid. */
export function parseVersionField(raw: unknown, endpoint: string): number {
  if (raw === undefined || raw === null) return 0;
  const parsed = parseProtoInt64(raw);
  if (parsed === undefined || parsed < 0) {
    throw makeInvalidResponseError("Invalid resource_version in Cosmos response.", 502, endpoint);
  }
  return parsed;
}

/**
 * Reads a response body chunk-by-chunk up to `maxBytes` bytes, canceling the stream on overflow.
 * Throws `RESPONSE_TOO_LARGE` when `onOverflow === "throw"` (default) or returns the truncated prefix for `"truncate"`.
 */
export async function readResponseBytesCapped(
  response: Response,
  maxBytes: number,
  endpoint: string,
  signal?: AbortSignal,
  onOverflow: "throw" | "truncate" = "throw",
): Promise<Uint8Array> {
  if (signal?.aborted) throw makeAbortedError(endpoint);
  const makeTooLarge = () =>
    new CosmosApiError({
      message: `Cosmos response exceeded ${maxBytes} bytes (${endpoint}).`,
      status: response.status,
      code: "RESPONSE_TOO_LARGE",
      retryable: false,
      endpoint,
    });
  if (!response.body) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      if (signal?.aborted) {
        await reader.cancel().catch(() => {});
        throw makeAbortedError(endpoint);
      }
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      if (total + value.byteLength > maxBytes) {
        await reader.cancel().catch(() => {});
        if (onOverflow === "throw") throw makeTooLarge();
        if (maxBytes > total) {
          chunks.push(value.subarray(0, maxBytes - total));
          total = maxBytes;
        }
        break;
      }
      total += value.byteLength;
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  if (chunks.length === 0) return new Uint8Array(0);
  const first = chunks[0];
  if (chunks.length === 1 && first) return first;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export function isOptionalUnavailable(err: unknown): boolean {
  return err instanceof CosmosApiError && OPTIONAL_UNAVAILABLE_STATUSES.has(err.status);
}

export function requireResponseId(
  actual: unknown,
  expectedId: string | undefined,
  kind: string,
  endpoint: string,
): string {
  if (
    typeof actual !== "string" ||
    actual.trim().length === 0 ||
    SINGLE_LINE_DISALLOWED_RE.test(actual)
  ) {
    throw makeInvalidResponseError(
      expectedId !== undefined
        ? `Cosmos ${kind} response ID mismatch for ${expectedId} (${endpoint}).`
        : `Cosmos ${kind} response was missing a valid ID (${endpoint}).`,
      502,
      endpoint,
    );
  }
  if (expectedId !== undefined && actual !== expectedId) {
    throw makeInvalidResponseError(
      `Cosmos ${kind} response ID mismatch for ${expectedId} (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return actual;
}

export function requireEntityRecord(
  raw: unknown,
  idField: string,
  expectedId: string,
  kind: string,
  endpoint: string,
): JsonRecord {
  if (raw === undefined || raw === null) {
    throw makeNotFoundError(kind, expectedId, endpoint);
  }
  if (!isRecord(raw)) {
    throw makeInvalidResponseError(
      `Cosmos ${kind} response was not an object (${endpoint}).`,
      502,
      endpoint,
    );
  }
  requireResponseId(raw[idField], expectedId, kind, endpoint);
  return raw;
}

export interface FetchResourceVersionsOptions<T> {
  readonly endpoint: string;
  readonly idField: string;
  readonly idParam: string;
  readonly id: string;
  readonly limit?: number;
  readonly signal?: AbortSignal;
  readonly parseVersion: (raw: unknown, endpoint: string) => T;
}

/** Lists resource versions from `opts.endpoint` using `MAX_READ_RETRIES` and maps entries via `opts.parseVersion`. */
export async function fetchResourceVersions<T>(
  transport: CosmosTransport,
  opts: FetchResourceVersionsOptions<T>,
): Promise<{ versions: T[] }> {
  const id = requireSingleLineText(opts.id, opts.idParam, opts.endpoint);
  const body: JsonRecord = {
    [opts.idField]: id,
    ...(opts.limit !== undefined
      ? { limit: requirePositiveSafeInt(opts.limit, "limit", opts.endpoint) }
      : {}),
  };
  const data = await transport.postJson(opts.endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: opts.signal,
  });
  return {
    versions: Array.isArray(data.versions)
      ? data.versions.map((item) => opts.parseVersion(item, opts.endpoint))
      : [],
  };
}

export interface FetchResourceVersionOptions<T extends { readonly resourceVersion: number }> {
  readonly endpoint: string;
  readonly kind: string;
  readonly idField: string;
  readonly idParam: string;
  readonly id: string;
  readonly resourceVersion: number;
  readonly signal?: AbortSignal;
  readonly parseVersion: (raw: unknown, endpoint: string) => T;
}

/**
 * Fetches a single resource version and verifies that the returned `resourceVersion` matches the request.
 * Throws a 404 error when `data.version` is absent or a 502 error on version mismatch.
 */
export async function fetchResourceVersion<T extends { readonly resourceVersion: number }>(
  transport: CosmosTransport,
  opts: FetchResourceVersionOptions<T>,
): Promise<T> {
  const id = requireSingleLineText(opts.id, opts.idParam, opts.endpoint);
  const resourceVersion = requireNonNegativeSafeInt(
    opts.resourceVersion,
    "resourceVersion",
    opts.endpoint,
  );
  const data = await transport.postJson(
    opts.endpoint,
    { [opts.idField]: id, resource_version: resourceVersion },
    { maxRetries: MAX_READ_RETRIES, signal: opts.signal },
  );
  if (data.version === undefined || data.version === null) {
    throw makeNotFoundError(`${opts.kind} version`, `${id}@${resourceVersion}`, opts.endpoint);
  }
  const version = opts.parseVersion(data.version, opts.endpoint);
  if (version.resourceVersion !== resourceVersion) {
    throw makeInvalidResponseError(
      `Cosmos ${opts.kind} version response returned mismatched resource_version (expected ${resourceVersion}, actual ${version.resourceVersion}).`,
      502,
      opts.endpoint,
    );
  }
  return version;
}
