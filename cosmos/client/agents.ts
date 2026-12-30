/**
 * @module cosmos/client/agents
 * Transport-backed agent lifecycle, pinning, session config/tags, and hosted artifact operations
 * for Augment Cosmos. Depends on `../client-core.ts`, `../../provider/models.ts`, and `../types.ts`.
 * Non-idempotent mutations run with `maxRetries: 0`.
 */

import { randomUUID } from "node:crypto";

import {
  CosmosApiError,
  MAX_READ_RETRIES,
  SINGLE_LINE_DISALLOWED_RE,
  asNumber,
  asString,
  isOptionalUnavailable,
  makeInputError,
  makeInvalidResponseError,
  normalizeAgentStatus,
  parseAgent,
  parseMessage,
  parseModelInfo,
  parsePostWriteResponse,
  requireEntityRecord,
  requirePositiveSafeInt,
  requireResponseId,
  requireSingleLineText,
  sanitizeErrorSnippet,
  serializeRoutingTarget,
  validateHttpsUrl,
  validateIdempotencyKey,
  validateSingleLineName,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import { parseModelRegistry } from "../../provider/models.ts";
import {
  isRecord,
  type CosmosAgent,
  type CosmosAgentsListResult,
  type CosmosArtifactUploadInit,
  type CosmosGetMessagesResult,
  type CosmosHostedArtifact,
  type CosmosHostedArtifactVisibility,
  type CosmosListModelsResult,
  type CosmosModelInfo,
  type CosmosPinnedSession,
  type CosmosPinnedSessionsResult,
  type CosmosRoutingTarget,
  type CosmosStandaloneAgentParams,
} from "../types.ts";

const MAX_WORKER_PAGES = 20;
const STANDALONE_AGENT_LOOP_TYPE = 2;
const HOSTED_ARTIFACT_VISIBILITY_SECRET_URL = 1;
const REFRESH_GIT_CREDENTIALS_TIMEOUT_MS = 15_000;
const MAX_REFRESH_GIT_CREDENTIALS_BYTES = 256;
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;

export interface CreateAgentFromExpertParams {
  expertId: string;
  agentName?: string;
  initialMessage?: string;
  idempotencyKey?: string;
  spaceId?: string;
  routingTarget?: CosmosRoutingTarget;
  signal?: AbortSignal;
}

export interface ListAgentsParams {
  limit?: number;
  parentAgentId?: string;
  includeOlacShared?: boolean;
  spaceId?: string;
  searchQuery?: string;
  includeArchived?: boolean;
  expertId?: string;
  createdAfter?: string;
  createdBefore?: string;
  includeShared?: boolean;
  pageToken?: string;
  signal?: AbortSignal;
}

export interface GetMessagesParams {
  agentId: string;
  limit?: number;
  signal?: AbortSignal;
}

export interface SendMessageParams {
  agentId: string;
  message: string;
  signal?: AbortSignal;
}

export interface UpdateSessionConfigParams {
  agentId: string;
  model: string;
  signal?: AbortSignal;
}

export interface ListWorkerSessionsOptions {
  limit?: number;
  includeArchived?: boolean;
  signal?: AbortSignal;
}

export interface CreateArtifactUploadParams {
  mediaType: string;
  sizeBytes: number;
  sha256Hex: string;
  label?: string;
  filename?: string;
  signal?: AbortSignal;
}

export interface FinalizeHostedArtifactParams {
  hostedArtifactId: string;
  filename?: string;
  signal?: AbortSignal;
}

export interface UpdateSessionTagParams {
  agentId: string;
  key: string;
  value?: string;
  delete?: boolean;
  signal?: AbortSignal;
}

export interface RequestSessionMcpServerParams {
  agentId: string;
  mcpConfigId: string;
  requestId?: string;
  signal?: AbortSignal;
}

export interface RefreshGitCredentialsParams {
  agentId?: string;
  daemonVmId?: string;
  requestId?: string;
  skipCache?: boolean;
  owner?: string;
  signal?: AbortSignal;
}

function resolveRequestId(raw: string | undefined, endpoint: string): string {
  if (raw === undefined) return randomUUID();
  if (typeof raw !== "string" || SINGLE_LINE_DISALLOWED_RE.test(raw)) {
    throw makeInputError(
      "Invalid requestId: must be a printable single-line string without control characters or newlines.",
      endpoint,
    );
  }
  return raw.trim() || randomUUID();
}

/**
 * Lists worker sessions under `parentAgentId`, deduplicating by `agentId` and capping pagination
 * at `MAX_WORKER_PAGES` (20 pages) and `limit` at 100 per page.
 */
export async function listWorkerSessions(
  transport: CosmosTransport,
  parentAgentId: string,
  opts?: ListWorkerSessionsOptions,
): Promise<{ workers: CosmosAgent[]; truncated: boolean }> {
  const endpoint = "/cloud-agents/agents/list";
  const validatedParentId = requireSingleLineText(parentAgentId, "parentAgentId", endpoint);
  const limit =
    opts?.limit !== undefined
      ? Math.min(requirePositiveSafeInt(opts.limit, "limit", endpoint), 100)
      : 100;
  const includeArchived = opts?.includeArchived ?? true;
  const workers: CosmosAgent[] = [];
  const seenAgentIds = new Set<string>();
  const seenTokens = new Set<string>();
  let pageToken: string | undefined;

  for (let page = 0; ; page++) {
    const body: JsonRecord = {
      parent_agent_id: validatedParentId,
      include_archived: includeArchived,
      limit,
    };
    if (pageToken) body.page_token = pageToken;
    const data = await transport.postJson(endpoint, body, {
      maxRetries: MAX_READ_RETRIES,
      signal: opts?.signal,
    });
    if (Array.isArray(data.agents)) {
      for (const item of data.agents) {
        const agent = parseAgent(item);
        if (
          agent.agentId.length === 0 ||
          agent.parentAgentId !== validatedParentId ||
          seenAgentIds.has(agent.agentId)
        ) {
          continue;
        }
        seenAgentIds.add(agent.agentId);
        workers.push(agent);
      }
    }
    const hasMore = data.has_more === true;
    const nextToken = asString(data.next_page_token)?.trim();
    if (!hasMore || !nextToken || seenTokens.has(nextToken)) {
      return { workers, truncated: hasMore };
    }
    if (page >= MAX_WORKER_PAGES - 1) {
      return { workers, truncated: true };
    }
    seenTokens.add(nextToken);
    pageToken = nextToken;
  }
}

/** Renames an agent; non-idempotent mutation with zero automatic retries. */
export async function renameAgent(
  transport: CosmosTransport,
  agentId: string,
  newName: string,
  signal?: AbortSignal,
): Promise<CosmosAgent> {
  const endpoint = "/cloud-agents/agents/rename";
  const id = requireSingleLineText(agentId, "agentId", endpoint);
  const trimmed = validateSingleLineName(newName, "newName", endpoint);
  const data = await transport.postJson(
    endpoint,
    { agent_id: id, new_name: trimmed },
    { maxRetries: 0, signal },
  );
  return parsePostWriteResponse(() => {
    if (!isRecord(data.agent)) {
      throw makeInvalidResponseError(
        `Cosmos rename response omitted agent (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const agent = parseAgent(data.agent);
    if (agent.agentId.length === 0 || agent.agentId !== id) {
      throw makeInvalidResponseError(
        `Cosmos rename response returned invalid or mismatched agent_id (${endpoint}).`,
        502,
        endpoint,
      );
    }
    return agent;
  });
}

/** Archives an agent; non-idempotent mutation with zero automatic retries. */
export async function archiveAgent(
  transport: CosmosTransport,
  agentId: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/cloud-agents/agents/archive";
  const id = requireSingleLineText(agentId, "agentId", endpoint);
  await transport.postJson(
    endpoint,
    { agent_id: id },
    { maxRetries: 0, signal, allowEmptyBody: true },
  );
}

/** Unarchives an agent; non-idempotent mutation with zero automatic retries. */
export async function unarchiveAgent(
  transport: CosmosTransport,
  agentId: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/cloud-agents/agents/unarchive";
  const id = requireSingleLineText(agentId, "agentId", endpoint);
  await transport.postJson(
    endpoint,
    { agent_id: id },
    { maxRetries: 0, signal, allowEmptyBody: true },
  );
}

/** Deletes an agent; non-idempotent mutation with zero automatic retries. Throws `DELETE_FAILED` when `success === false`. */
export async function deleteAgent(
  transport: CosmosTransport,
  agentId: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/cloud-agents/agents/delete";
  const id = requireSingleLineText(agentId, "agentId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { agent_id: id },
    { maxRetries: 0, signal, allowEmptyBody: true },
  );
  if (data.success === false) {
    const rawError = asString(data.error_message);
    const detail = rawError ? sanitizeErrorSnippet(rawError) : "";
    throw new CosmosApiError({
      message: `Failed to delete agent ${id}.`,
      remoteDetail: detail || undefined,
      status: 502,
      code: "DELETE_FAILED",
      retryable: false,
      endpoint,
    });
  }
}

/** Pins a Poseidon session; non-idempotent mutation with zero automatic retries. */
export async function pinSession(
  transport: CosmosTransport,
  sessionId: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/settings/pin-poseidon-session";
  const id = requireSingleLineText(sessionId, "sessionId", endpoint);
  await transport.postJson(
    endpoint,
    { session_id: id },
    { maxRetries: 0, signal, allowEmptyBody: true },
  );
}

/** Unpins a Poseidon session; non-idempotent mutation with zero automatic retries. */
export async function unpinSession(
  transport: CosmosTransport,
  sessionId: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/settings/unpin-poseidon-session";
  const id = requireSingleLineText(sessionId, "sessionId", endpoint);
  await transport.postJson(
    endpoint,
    { session_id: id },
    { maxRetries: 0, signal, allowEmptyBody: true },
  );
}

/** Fetches pinned sessions; returns `{ pinned: [], unavailable: true }` when the endpoint is unsupported. */
export async function getPinnedSessions(
  transport: CosmosTransport,
  signal?: AbortSignal,
): Promise<CosmosPinnedSessionsResult> {
  try {
    const data = await transport.postJson(
      "/settings/get-poseidon-user-settings",
      {},
      { maxRetries: MAX_READ_RETRIES, signal },
    );
    const rawPinned = Array.isArray(data.pinned_order) ? data.pinned_order : [];
    const pinned: CosmosPinnedSession[] = [];
    for (const item of rawPinned) {
      if (!isRecord(item)) continue;
      const sessionId = asString(item.session_id);
      if (!sessionId) continue;
      const projectId = asString(item.project_id);
      pinned.push(projectId ? { sessionId, projectId } : { sessionId });
    }
    return { pinned };
  } catch (err) {
    if (isOptionalUnavailable(err)) return { pinned: [], unavailable: true };
    throw err;
  }
}

/** Creates a standalone agent without routing/space/effort fields; zero automatic retries. */
export async function createStandaloneAgent(
  transport: CosmosTransport,
  params: CosmosStandaloneAgentParams,
): Promise<CosmosAgent> {
  const endpoint = "/cloud-agents/agents/create";
  const agentName = validateSingleLineName(params.agentName, "agentName", endpoint);
  const sessionConfig: JsonRecord = {
    agent_loop_type: STANDALONE_AGENT_LOOP_TYPE,
    ...(params.model ? { model: params.model } : {}),
  };
  const body: JsonRecord = {
    agent_name: agentName,
    capabilities: params.capabilities ?? [],
    tags: params.tags ?? [],
    session_config: sessionConfig,
    ...(params.initialMessage ? { initial_message: params.initialMessage } : {}),
  };
  const data = await transport.postJson(endpoint, body, {
    maxRetries: 0,
    signal: params.signal,
  });
  return parsePostWriteResponse(() => {
    if (!isRecord(data.agent)) {
      throw makeInvalidResponseError(
        `Cosmos create-agent response omitted agent (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const agent = parseAgent(data.agent);
    if (agent.agentId.length === 0) {
      throw makeInvalidResponseError(
        `Cosmos create-agent response omitted agent_id (${endpoint}).`,
        502,
        endpoint,
      );
    }
    return { ...agent, agentName: agent.agentName || agentName };
  });
}

function normalizeHostedArtifactVisibility(raw: unknown): CosmosHostedArtifactVisibility {
  if (
    raw === 1 ||
    raw === "secret-url" ||
    raw === "SECRET_URL" ||
    raw === "HOSTED_ARTIFACT_VISIBILITY_SECRET_URL"
  ) {
    return "secret-url";
  }
  if (
    raw === 2 ||
    raw === "tenant" ||
    raw === "TENANT" ||
    raw === "HOSTED_ARTIFACT_VISIBILITY_TENANT"
  ) {
    return "tenant";
  }
  return "unknown";
}

function parseRequiredHeaders(raw: unknown, endpoint: string): Record<string, string> {
  if (raw === undefined || raw === null) return {};
  if (!isRecord(raw)) {
    throw makeInvalidResponseError(
      `Cosmos create-upload response returned invalid required_headers (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const entries: Array<[string, string]> = [];
  for (const [key, value] of Object.entries(raw)) {
    if (typeof value !== "string") {
      throw makeInvalidResponseError(
        `Cosmos create-upload response returned non-string required_headers value (${endpoint}).`,
        502,
        endpoint,
      );
    }
    entries.push([key, value]);
  }
  // Object.fromEntries preserves "__proto__" as an own property so header validation rejects it fail-closed.
  return Object.fromEntries(entries);
}

/** Initializes a `secret-url` (`visibility: 1`) hosted artifact upload; requires 64-char hex SHA-256 and zero retries. */
export async function createArtifactUpload(
  transport: CosmosTransport,
  params: CreateArtifactUploadParams,
): Promise<CosmosArtifactUploadInit> {
  const endpoint = "/cloud-agents/artifacts/create-upload";
  const mediaType = requireSingleLineText(params.mediaType, "mediaType", endpoint);
  const sizeBytes = requirePositiveSafeInt(params.sizeBytes, "sizeBytes", endpoint);
  if (typeof params.sha256Hex !== "string" || !SHA256_HEX_RE.test(params.sha256Hex)) {
    throw makeInputError(
      "Invalid sha256Hex: must be a 64-character hexadecimal SHA-256 digest.",
      endpoint,
    );
  }
  const body: JsonRecord = {
    visibility: HOSTED_ARTIFACT_VISIBILITY_SECRET_URL,
    media_type: mediaType,
    size_bytes: sizeBytes,
    sha256_hex: params.sha256Hex,
    ...(params.label ? { label: params.label } : {}),
    ...(params.filename ? { filename: params.filename } : {}),
  };
  const data = await transport.postJson(endpoint, body, {
    maxRetries: 0,
    signal: params.signal,
  });
  return parsePostWriteResponse(() => {
    const hostedArtifactId = asString(data.hosted_artifact_id);
    const signedPutUrl = asString(data.signed_put_url);
    if (!hostedArtifactId || !signedPutUrl || signedPutUrl.trim().length === 0) {
      throw makeInvalidResponseError(
        `Cosmos create-upload response omitted hosted_artifact_id or signed_put_url (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const requiredHeaders = parseRequiredHeaders(data.required_headers, endpoint);
    const signedUrlExpiresAt = asString(data.signed_url_expires_at);
    return {
      hostedArtifactId,
      signedPutUrl,
      requiredHeaders,
      ...(signedUrlExpiresAt ? { signedUrlExpiresAt } : {}),
    };
  });
}

/** Finalizes an uploaded hosted artifact and validates its returned `canonical_url` as HTTPS; zero retries. */
export async function finalizeHostedArtifact(
  transport: CosmosTransport,
  params: FinalizeHostedArtifactParams,
): Promise<CosmosHostedArtifact> {
  const endpoint = "/cloud-agents/artifacts/finalize";
  const hostedArtifactId = requireSingleLineText(
    params.hostedArtifactId,
    "hostedArtifactId",
    endpoint,
  );
  const body: JsonRecord = {
    hosted_artifact_id: hostedArtifactId,
    ...(params.filename ? { filename: params.filename } : {}),
  };
  const data = await transport.postJson(endpoint, body, {
    maxRetries: 0,
    signal: params.signal,
  });
  return parsePostWriteResponse(() => {
    if (!isRecord(data.artifact)) {
      throw makeInvalidResponseError(
        `Cosmos finalize response omitted artifact (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const artifact = data.artifact;
    const responseArtifactId = requireResponseId(
      artifact.hosted_artifact_id,
      hostedArtifactId,
      "hosted artifact",
      endpoint,
    );
    const canonicalUrl = validateHttpsUrl(artifact.canonical_url, {
      field: "canonical_url",
      endpoint,
      onError: "invalid_response",
    });
    const parsedSize =
      typeof artifact.size_bytes === "string" && artifact.size_bytes.trim().length > 0
        ? Number(artifact.size_bytes)
        : artifact.size_bytes;
    return {
      hostedArtifactId: responseArtifactId,
      visibility: normalizeHostedArtifactVisibility(artifact.visibility),
      mediaType: asString(artifact.media_type) ?? "",
      sizeBytes: asNumber(parsedSize) ?? 0,
      sha256Hex: asString(artifact.sha256_hex) ?? "",
      label: asString(artifact.label),
      ownerUserId: asString(artifact.owner_user_id),
      canonicalUrl,
      createdAt: asString(artifact.created_at),
      expiresAt: asString(artifact.expires_at),
    };
  });
}

/** Internal cleanup mutation for deleting a hosted artifact by ID or HTTPS canonical URL; zero retries, never exposed as an LLM tool. */
export async function deleteHostedArtifact(
  transport: CosmosTransport,
  idOrCanonicalUrl: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/cloud-agents/artifacts/delete";
  const target = requireSingleLineText(idOrCanonicalUrl, "hostedArtifactId", endpoint);
  const body: JsonRecord = target.startsWith("https://")
    ? { canonical_url: target }
    : { hosted_artifact_id: target };
  await transport.postJson(endpoint, body, {
    maxRetries: 0,
    signal,
    allowEmptyBody: true,
  });
}

/** Sets or deletes a single session tag (`value` must be omitted/empty when `delete` is true); zero retries. */
export async function updateSessionTag(
  transport: CosmosTransport,
  params: UpdateSessionTagParams,
): Promise<CosmosAgent> {
  const endpoint = "/cloud-agents/agents/update-session-tags";
  const agentId = requireSingleLineText(params.agentId, "agentId", endpoint);
  const key = requireSingleLineText(params.key, "key", endpoint);
  const isDelete = params.delete === true;
  let value: string;
  if (isDelete) {
    if (params.value !== undefined && params.value !== "") {
      throw makeInputError(
        "Invalid value: must be omitted or empty when delete is true.",
        endpoint,
      );
    }
    value = "";
  } else {
    value = requireSingleLineText(params.value, "value", endpoint);
  }
  const data = await transport.postJson(
    endpoint,
    { agent_id: agentId, key, value, delete: isDelete },
    { maxRetries: 0, signal: params.signal },
  );
  return parsePostWriteResponse(() => {
    if (!isRecord(data.agent)) {
      throw makeInvalidResponseError(
        `Cosmos update-session-tags response omitted agent (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const agent = parseAgent(data.agent);
    if (agent.agentId.length === 0 || agent.agentId !== agentId) {
      throw makeInvalidResponseError(
        `Cosmos update-session-tags response returned invalid or mismatched agent_id (${endpoint}).`,
        502,
        endpoint,
      );
    }
    return agent;
  });
}

/** Requests attaching an MCP server to a session (10 s timeout); zero automatic retries. */
export async function requestSessionMcpServer(
  transport: CosmosTransport,
  params: RequestSessionMcpServerParams,
): Promise<{ status: string; requestId: string }> {
  const endpoint = "/cloud-agents/agents/request-mcp-server";
  const agentId = requireSingleLineText(params.agentId, "agentId", endpoint);
  const mcpConfigId = requireSingleLineText(params.mcpConfigId, "mcpConfigId", endpoint);
  const requestId = resolveRequestId(params.requestId, endpoint);
  const res = await transport.postJson(
    endpoint,
    { agent_id: agentId, mcp_config_id: mcpConfigId, request_id: requestId },
    { maxRetries: 0, timeoutMs: 10_000, signal: params.signal },
  );
  return {
    status: typeof res.status === "string" ? res.status : "unknown",
    requestId,
  };
}

/** Refreshes server-side `github.com` git credentials (15 s timeout, 256 B field cap, zero retries); supply exactly one of `agentId` or `daemonVmId`. */
export async function refreshGitCredentials(
  transport: CosmosTransport,
  params: RefreshGitCredentialsParams,
): Promise<{ ok: true; requestId: string }> {
  const endpoint = "/cloud-agents/agents/refresh-git-credentials";
  const hasAgentId = params.agentId !== undefined;
  const hasDaemonVmId = params.daemonVmId !== undefined;
  if (hasAgentId === hasDaemonVmId) {
    throw makeInputError("Invalid target: provide exactly one of agentId or daemonVmId.", endpoint);
  }
  const agentId = hasAgentId
    ? requireSingleLineText(params.agentId, "agentId", endpoint)
    : undefined;
  const daemonVmId = hasDaemonVmId
    ? requireSingleLineText(params.daemonVmId, "daemonVmId", endpoint)
    : undefined;
  const requestId = resolveRequestId(params.requestId, endpoint);
  let owner: string | undefined;
  if (params.owner !== undefined) {
    if (typeof params.owner !== "string" || SINGLE_LINE_DISALLOWED_RE.test(params.owner)) {
      throw makeInputError(
        "Invalid owner: must be a printable single-line string without control characters or newlines.",
        endpoint,
      );
    }
    owner = params.owner.trim() || undefined;
  }
  const github: JsonRecord = owner ? { host: "github.com", owner } : { host: "github.com" };
  const body: JsonRecord = {
    ...(agentId !== undefined ? { agent_id: agentId } : { daemon_vm_id: daemonVmId }),
    request_id: requestId,
    skip_cache: params.skipCache === true,
    github,
  };
  for (const [label, val] of [
    ["agentId", agentId],
    ["daemonVmId", daemonVmId],
    ["owner", owner],
  ] as const) {
    if (val === undefined) continue;
    const len = Buffer.byteLength(val, "utf8");
    if (len > MAX_REFRESH_GIT_CREDENTIALS_BYTES) {
      throw makeInputError(
        `Invalid ${label}: exceeds ${MAX_REFRESH_GIT_CREDENTIALS_BYTES} bytes (${len} bytes).`,
        endpoint,
      );
    }
  }
  await transport.postRaw(endpoint, JSON.stringify(body), {
    contentType: "application/json",
    maxRetries: 0,
    timeoutMs: REFRESH_GIT_CREDENTIALS_TIMEOUT_MS,
    discardResponseBody: true,
    signal: params.signal,
  });
  return { ok: true, requestId };
}

/** Creates an agent from an expert with `send_initial_messages: false`, reusing `idempotency_key` across retries. */
export async function createAgentFromExpert(
  transport: CosmosTransport,
  params: CreateAgentFromExpertParams,
): Promise<{ agentId: string; agentName: string }> {
  const endpoint = "/cloud-experts/experts/create-agent";
  const expertId = requireSingleLineText(params.expertId, "expertId", endpoint);
  const idempotencyKey = validateIdempotencyKey(params.idempotencyKey, endpoint);
  const body: JsonRecord = {
    expert_id: expertId,
    idempotency_key: idempotencyKey,
    send_initial_messages: false,
  };
  if (params.agentName) body.agent_name = params.agentName;
  if (params.initialMessage) body.initial_message = params.initialMessage;
  if (params.spaceId) body.space_id = requireSingleLineText(params.spaceId, "spaceId", endpoint);
  if (params.routingTarget) body.routing_target = serializeRoutingTarget(params.routingTarget);
  const data = await transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: params.signal,
  });
  const agent = isRecord(data.agent) ? data.agent : undefined;
  const agentId = agent ? asString(agent.agent_id) : undefined;
  if (!agentId) {
    throw makeInvalidResponseError("Cosmos create-agent response omitted agent_id.", 502, endpoint);
  }
  return {
    agentId,
    agentName: asString(agent?.agent_name) ?? "",
  };
}

/** Lists agents with optional scope/filter criteria and read retries. */
export async function listAgents(
  transport: CosmosTransport,
  params: ListAgentsParams = {},
): Promise<CosmosAgentsListResult> {
  const endpoint = "/cloud-agents/agents/list";
  const body: JsonRecord = {};
  if (params.limit !== undefined)
    body.limit = requirePositiveSafeInt(params.limit, "limit", endpoint);
  if (params.parentAgentId)
    body.parent_agent_id = requireSingleLineText(params.parentAgentId, "parentAgentId", endpoint);
  if (params.includeOlacShared !== undefined) body.include_olac_shared = params.includeOlacShared;
  if (params.spaceId) body.space_id = requireSingleLineText(params.spaceId, "spaceId", endpoint);
  if (params.searchQuery) body.search_query = params.searchQuery;
  if (params.includeArchived !== undefined) body.include_archived = params.includeArchived;
  if (params.expertId)
    body.expert_id = requireSingleLineText(params.expertId, "expertId", endpoint);
  if (params.createdAfter) body.created_after = params.createdAfter;
  if (params.createdBefore) body.created_before = params.createdBefore;
  if (params.includeShared !== undefined) body.include_shared = params.includeShared;
  if (params.pageToken) body.page_token = params.pageToken;
  const data = await transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: params.signal,
  });
  return {
    agents: Array.isArray(data.agents) ? data.agents.map(parseAgent) : [],
    hasMore: data.has_more === true,
    nextPageToken: asString(data.next_page_token),
  };
}

/** Fetches a single agent, verifying the returned `agent_id` matches `agentId`. */
export async function getAgent(
  transport: CosmosTransport,
  agentId: string,
  signal?: AbortSignal,
): Promise<CosmosAgent> {
  const endpoint = "/cloud-agents/agents/get";
  const id = requireSingleLineText(agentId, "agentId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { agent_id: id },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  return parseAgent(requireEntityRecord(data.agent, "agent_id", id, "agent", endpoint));
}

/** Fetches messages for an agent with `include_replay_fidelity: true` and read retries. */
export async function getMessages(
  transport: CosmosTransport,
  params: GetMessagesParams,
): Promise<CosmosGetMessagesResult> {
  const endpoint = "/cloud-agents/agents/get-messages";
  const agentId = requireSingleLineText(params.agentId, "agentId", endpoint);
  const body: JsonRecord = {
    agent_id: agentId,
    include_replay_fidelity: true,
  };
  if (params.limit !== undefined)
    body.limit = requirePositiveSafeInt(params.limit, "limit", endpoint);
  const data = await transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: params.signal,
  });
  return {
    messages: Array.isArray(data.messages) ? data.messages.map(parseMessage) : [],
    hasNext: data.has_next === true,
    hasNewer: data.has_newer === true,
    firstMessageId: asString(data.first_message_id),
    lastMessageId: asString(data.last_message_id),
    agentStatus:
      data.agent_status === undefined ? undefined : normalizeAgentStatus(data.agent_status),
    queuePaused: typeof data.queue_paused === "boolean" ? data.queue_paused : undefined,
    oldestTimestamp: asString(data.oldest_timestamp),
    newestTimestamp: asString(data.newest_timestamp),
  };
}

/** Batch-fetches finite message counts keyed by `agentId`; short-circuits to `{}` for empty input. */
export async function batchGetMessageCounts(
  transport: CosmosTransport,
  agentIds: readonly string[],
  signal?: AbortSignal,
): Promise<Record<string, number>> {
  if (agentIds.length === 0) return {};
  const data = await transport.postJson(
    "/cloud-agents/agents/batch-get-message-counts",
    { agent_ids: [...agentIds] },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  const out: Record<string, number> = {};
  if (!isRecord(data.counts_by_agent_id)) return out;
  for (const [key, value] of Object.entries(data.counts_by_agent_id)) {
    if (typeof value === "number" && Number.isFinite(value)) out[key] = value;
  }
  return out;
}

/** Sends a message to an agent; non-idempotent mutation with zero automatic retries. */
export async function sendMessage(
  transport: CosmosTransport,
  params: SendMessageParams,
): Promise<void> {
  const endpoint = "/cloud-agents/agents/send-message";
  const agentId = requireSingleLineText(params.agentId, "agentId", endpoint);
  await transport.postJson(
    endpoint,
    { agent_id: agentId, message: params.message },
    { maxRetries: 0, signal: params.signal, allowEmptyBody: true },
  );
}

/** Fetches available models, merging `feature_flags.model_info_registry` metadata ahead of `data.models[]`. */
export async function getModels(
  transport: CosmosTransport,
  signal?: AbortSignal,
): Promise<CosmosListModelsResult> {
  const data = await transport.postJson(
    "/get-models",
    {},
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  const defaultModel = asString(data.default_model) ?? "";
  const byId = new Map<string, CosmosModelInfo>();

  const featureFlags = isRecord(data.feature_flags) ? data.feature_flags : undefined;
  const rawRegistry = featureFlags?.model_info_registry ?? featureFlags?.modelInfoRegistry;
  let parsedRegistry: Record<string, unknown> | undefined;
  if (typeof rawRegistry === "string" && rawRegistry.trim().length > 0) {
    try {
      const candidate: unknown = JSON.parse(rawRegistry);
      if (isRecord(candidate)) parsedRegistry = candidate;
    } catch {
      parsedRegistry = undefined;
    }
  }
  if (isRecord(rawRegistry)) {
    parsedRegistry = rawRegistry;
  }
  if (parsedRegistry) {
    try {
      const parsed = parseModelRegistry(parsedRegistry, transport.tenantOrigin);
      for (const model of parsed.models) {
        const rawEntry = parsedRegistry[model.id];
        const shortName = isRecord(rawEntry) ? asString(rawEntry.shortName) : undefined;
        const effortLevels = model.thinking ? [...model.thinking.efforts] : undefined;
        const defaultEffortLevel = model.thinking?.defaultLevel;
        byId.set(model.id, {
          id: model.id,
          displayName: model.name,
          ...(shortName ? { shortName } : {}),
          ...(effortLevels && effortLevels.length > 0 ? { effortLevels } : {}),
          ...(defaultEffortLevel ? { defaultEffortLevel } : {}),
        });
      }
    } catch {
      // Fall through to data.models[] when registry metadata cannot be parsed.
    }
  }

  if (Array.isArray(data.models)) {
    for (const item of data.models) {
      const info = parseModelInfo(item);
      if (!info || byId.has(info.id)) continue;
      byId.set(info.id, info);
    }
  }

  return { defaultModel, models: [...byId.values()] };
}

/** Updates an agent session's model; non-idempotent mutation with zero automatic retries. */
export async function updateSessionConfig(
  transport: CosmosTransport,
  params: UpdateSessionConfigParams,
): Promise<void> {
  const endpoint = "/cloud-agents/agents/update-session-config";
  const agentId = requireSingleLineText(params.agentId, "agentId", endpoint);
  const model = requireSingleLineText(params.model, "model", endpoint);
  await transport.postJson(
    endpoint,
    { agent_id: agentId, session_config: { model } },
    { maxRetries: 0, signal: params.signal, allowEmptyBody: true },
  );
}
