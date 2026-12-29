// Transport-backed agent lifecycle, pinning, and hosted artifact operations for Augment Cosmos.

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
  parseAgent,
  requirePostRaw,
  sanitizeErrorSnippet,
  validateSingleLineName,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import { nonEmptyString } from "../../shared/utils.ts";
import {
  isRecord,
  type CosmosAgent,
  type CosmosArtifactUploadInit,
  type CosmosHostedArtifact,
  type CosmosHostedArtifactVisibility,
  type CosmosPinnedSession,
  type CosmosStandaloneAgentParams,
} from "../types.ts";

const MAX_WORKER_PAGES = 20;
const STANDALONE_AGENT_LOOP_TYPE = 2;
const HOSTED_ARTIFACT_VISIBILITY_SECRET_URL = 1;
const REFRESH_GIT_CREDENTIALS_TIMEOUT_MS = 15_000;
const MAX_REFRESH_GIT_CREDENTIALS_BYTES = 256;
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;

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

function requireSingleLine(raw: unknown, fieldName: string, endpoint: string): string {
  const trimmed = nonEmptyString(raw);
  if (!trimmed || typeof raw !== "string" || SINGLE_LINE_DISALLOWED_RE.test(raw)) {
    throw makeInputError(
      `Invalid ${fieldName}: must be a non-empty printable single-line string without control characters or newlines.`,
      endpoint,
    );
  }
  return trimmed;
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

export async function listWorkerSessions(
  transport: CosmosTransport,
  parentAgentId: string,
  opts?: ListWorkerSessionsOptions,
): Promise<{ workers: CosmosAgent[]; truncated: boolean }> {
  const rawLimit = opts?.limit;
  const limit =
    typeof rawLimit === "number" && Number.isFinite(rawLimit)
      ? Math.min(Math.max(Math.trunc(rawLimit), 1), 100)
      : 100;
  const includeArchived = opts?.includeArchived ?? true;
  const workers: CosmosAgent[] = [];
  const seenAgentIds = new Set<string>();
  const seenTokens = new Set<string>();
  let pageToken: string | undefined;

  for (let page = 0; page < MAX_WORKER_PAGES; page++) {
    const body: JsonRecord = {
      parent_agent_id: parentAgentId,
      include_archived: includeArchived,
      limit,
    };
    if (pageToken) body.page_token = pageToken;
    const data = await transport.postJson("/cloud-agents/agents/list", body, {
      maxRetries: MAX_READ_RETRIES,
      signal: opts?.signal,
    });
    if (Array.isArray(data.agents)) {
      for (const item of data.agents) {
        const agent = parseAgent(item);
        if (agent.agentId.length === 0 || agent.parentAgentId !== parentAgentId || seenAgentIds.has(agent.agentId)) {
          continue;
        }
        seenAgentIds.add(agent.agentId);
        workers.push(agent);
      }
    }
    const hasMore = data.has_more === true;
    const nextToken = asString(data.next_page_token)?.trim();
    if (!hasMore || !nextToken || seenTokens.has(nextToken)) {
      return { workers, truncated: false };
    }
    if (page === MAX_WORKER_PAGES - 1) {
      return { workers, truncated: true };
    }
    seenTokens.add(nextToken);
    pageToken = nextToken;
  }

  return { workers, truncated: false };
}

// Non-idempotent mutation: zero automatic retries.
export async function renameAgent(
  transport: CosmosTransport,
  agentId: string,
  newName: string,
  signal?: AbortSignal,
): Promise<CosmosAgent> {
  const endpoint = "/cloud-agents/agents/rename";
  const trimmed = validateSingleLineName(newName, "newName", endpoint);
  const data = await transport.postJson(
    endpoint,
    { agent_id: agentId, new_name: trimmed },
    { maxRetries: 0, signal },
  );
  if (!isRecord(data.agent)) {
    throw makeInvalidResponseError(
      `Cosmos rename response omitted agent; the remote rename may already have taken effect (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const agent = parseAgent(data.agent);
  if (agent.agentId.length === 0 || agent.agentId !== agentId) {
    throw makeInvalidResponseError(
      `Cosmos rename response returned invalid or mismatched agent_id; the remote rename may already have taken effect (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return agent;
}

// Non-idempotent mutation: zero automatic retries.
export async function archiveAgent(
  transport: CosmosTransport,
  agentId: string,
  signal?: AbortSignal,
): Promise<void> {
  await transport.postJson(
    "/cloud-agents/agents/archive",
    { agent_id: agentId },
    { maxRetries: 0, signal, allowEmptyBody: true },
  );
}

// Non-idempotent mutation: zero automatic retries.
export async function unarchiveAgent(
  transport: CosmosTransport,
  agentId: string,
  signal?: AbortSignal,
): Promise<void> {
  await transport.postJson(
    "/cloud-agents/agents/unarchive",
    { agent_id: agentId },
    { maxRetries: 0, signal, allowEmptyBody: true },
  );
}

// Non-idempotent mutation: zero automatic retries.
export async function deleteAgent(
  transport: CosmosTransport,
  agentId: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/cloud-agents/agents/delete";
  const data = await transport.postJson(
    endpoint,
    { agent_id: agentId },
    { maxRetries: 0, signal, allowEmptyBody: true },
  );
  if (data.success === false) {
    const rawError = asString(data.error_message);
    const detail = rawError ? sanitizeErrorSnippet(rawError) : "";
    throw new CosmosApiError({
      message: `Failed to delete agent ${agentId}.`,
      remoteDetail: detail || undefined,
      status: 502,
      code: "DELETE_FAILED",
      retryable: false,
      endpoint,
    });
  }
}

// Non-idempotent mutation: zero automatic retries.
export async function pinSession(
  transport: CosmosTransport,
  sessionId: string,
  signal?: AbortSignal,
): Promise<void> {
  await transport.postJson(
    "/settings/pin-poseidon-session",
    { session_id: sessionId },
    { maxRetries: 0, signal, allowEmptyBody: true },
  );
}

// Non-idempotent mutation: zero automatic retries.
export async function unpinSession(
  transport: CosmosTransport,
  sessionId: string,
  signal?: AbortSignal,
): Promise<void> {
  await transport.postJson(
    "/settings/unpin-poseidon-session",
    { session_id: sessionId },
    { maxRetries: 0, signal, allowEmptyBody: true },
  );
}

export async function getPinnedSessions(
  transport: CosmosTransport,
  signal?: AbortSignal,
): Promise<{ pinned: CosmosPinnedSession[]; unavailable?: boolean }> {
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

// Non-idempotent mutation: zero automatic retries; strict standalone payload without routing/space/effort.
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
  if (!isRecord(data.agent)) {
    throw makeInvalidResponseError(
      `Cosmos create-agent response omitted agent; the remote agent may already have been created (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const agent = parseAgent(data.agent);
  if (agent.agentId.length === 0) {
    throw makeInvalidResponseError(
      `Cosmos create-agent response omitted agent_id; the remote agent may already have been created (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return { ...agent, agentName: agent.agentName || agentName };
}

function normalizeHostedArtifactVisibility(raw: unknown): CosmosHostedArtifactVisibility {
  if (raw === 1 || raw === "secret-url" || raw === "SECRET_URL" || raw === "HOSTED_ARTIFACT_VISIBILITY_SECRET_URL") {
    return "secret-url";
  }
  if (raw === 2 || raw === "tenant" || raw === "TENANT" || raw === "HOSTED_ARTIFACT_VISIBILITY_TENANT") {
    return "tenant";
  }
  return "unknown";
}

function validateCanonicalArtifactUrl(raw: unknown, endpoint: string): string {
  if (typeof raw !== "string" || raw.length === 0 || /\s/.test(raw) || SINGLE_LINE_DISALLOWED_RE.test(raw)) {
    throw makeInvalidResponseError(
      `Cosmos finalize response returned missing or invalid canonical_url (${endpoint}).`,
      502,
      endpoint,
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw makeInvalidResponseError(
      `Cosmos finalize response returned invalid canonical_url (${endpoint}).`,
      502,
      endpoint,
    );
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.hostname.length === 0 ||
    parsed.username.length > 0 ||
    parsed.password.length > 0
  ) {
    throw makeInvalidResponseError(
      `Cosmos finalize response returned disallowed canonical_url (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return raw;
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

// Non-idempotent mutation: zero automatic retries; always creates secret-url (visibility: 1) uploads.
export async function createArtifactUpload(
  transport: CosmosTransport,
  params: CreateArtifactUploadParams,
): Promise<CosmosArtifactUploadInit> {
  const endpoint = "/cloud-agents/artifacts/create-upload";
  const mediaType = typeof params.mediaType === "string" ? params.mediaType.trim() : "";
  if (mediaType.length === 0 || SINGLE_LINE_DISALLOWED_RE.test(params.mediaType)) {
    throw makeInputError("Invalid mediaType: must be a non-empty single-line MIME type.", endpoint);
  }
  if (!Number.isSafeInteger(params.sizeBytes) || params.sizeBytes <= 0) {
    throw makeInputError("Invalid sizeBytes: must be a finite positive integer.", endpoint);
  }
  if (typeof params.sha256Hex !== "string" || !SHA256_HEX_RE.test(params.sha256Hex)) {
    throw makeInputError("Invalid sha256Hex: must be a 64-character hexadecimal SHA-256 digest.", endpoint);
  }
  const body: JsonRecord = {
    visibility: HOSTED_ARTIFACT_VISIBILITY_SECRET_URL,
    media_type: mediaType,
    size_bytes: params.sizeBytes,
    sha256_hex: params.sha256Hex,
    ...(params.label ? { label: params.label } : {}),
    ...(params.filename ? { filename: params.filename } : {}),
  };
  const data = await transport.postJson(endpoint, body, {
    maxRetries: 0,
    signal: params.signal,
  });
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
}

// Non-idempotent mutation: zero automatic retries.
export async function finalizeHostedArtifact(
  transport: CosmosTransport,
  params: FinalizeHostedArtifactParams,
): Promise<CosmosHostedArtifact> {
  const endpoint = "/cloud-agents/artifacts/finalize";
  const body: JsonRecord = {
    hosted_artifact_id: params.hostedArtifactId,
    ...(params.filename ? { filename: params.filename } : {}),
  };
  const data = await transport.postJson(endpoint, body, {
    maxRetries: 0,
    signal: params.signal,
  });
  if (!isRecord(data.artifact)) {
    throw makeInvalidResponseError(
      `Cosmos finalize response omitted artifact (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const artifact = data.artifact;
  const hostedArtifactId = asString(artifact.hosted_artifact_id);
  if (!hostedArtifactId) {
    throw makeInvalidResponseError(
      `Cosmos finalize response omitted artifact.hosted_artifact_id (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const canonicalUrl = validateCanonicalArtifactUrl(artifact.canonical_url, endpoint);
  const parsedSize =
    typeof artifact.size_bytes === "string" && artifact.size_bytes.trim().length > 0
      ? Number(artifact.size_bytes)
      : artifact.size_bytes;
  return {
    hostedArtifactId,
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
}

// Non-idempotent internal cleanup mutation: zero automatic retries; never exposed as an LLM tool.
export async function deleteHostedArtifact(
  transport: CosmosTransport,
  idOrCanonicalUrl: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/cloud-agents/artifacts/delete";
  const body: JsonRecord = idOrCanonicalUrl.startsWith("https://")
    ? { canonical_url: idOrCanonicalUrl }
    : { hosted_artifact_id: idOrCanonicalUrl };
  await transport.postJson(endpoint, body, {
    maxRetries: 0,
    signal,
    allowEmptyBody: true,
  });
}

// Non-idempotent mutation: zero automatic retries.
export async function updateSessionTag(
  transport: CosmosTransport,
  params: UpdateSessionTagParams,
): Promise<CosmosAgent> {
  const endpoint = "/cloud-agents/agents/update-session-tags";
  const agentId = requireSingleLine(params.agentId, "agentId", endpoint);
  const key = requireSingleLine(params.key, "key", endpoint);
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
    value = requireSingleLine(params.value, "value", endpoint);
  }
  const data = await transport.postJson(
    endpoint,
    { agent_id: agentId, key, value, delete: isDelete },
    { maxRetries: 0, signal: params.signal },
  );
  if (!isRecord(data.agent)) {
    throw makeInvalidResponseError(
      `Cosmos update-session-tags response omitted agent; the remote tag update may already have taken effect (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const agent = parseAgent(data.agent);
  if (agent.agentId.length === 0 || agent.agentId !== agentId) {
    throw makeInvalidResponseError(
      `Cosmos update-session-tags response returned invalid or mismatched agent_id; the remote tag update may already have taken effect (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return agent;
}

// Non-idempotent mutation: zero automatic retries.
export async function requestSessionMcpServer(
  transport: CosmosTransport,
  params: RequestSessionMcpServerParams,
): Promise<{ status: string; requestId: string }> {
  const endpoint = "/cloud-agents/agents/request-mcp-server";
  const agentId = requireSingleLine(params.agentId, "agentId", endpoint);
  const mcpConfigId = requireSingleLine(params.mcpConfigId, "mcpConfigId", endpoint);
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

// Non-idempotent mutation: zero automatic retries; server-side refresh only with hardcoded github.com host.
export async function refreshGitCredentials(
  transport: CosmosTransport,
  params: RefreshGitCredentialsParams,
): Promise<{ ok: true; requestId: string }> {
  const endpoint = "/cloud-agents/agents/refresh-git-credentials";
  const hasAgentId = params.agentId !== undefined;
  const hasDaemonVmId = params.daemonVmId !== undefined;
  if (hasAgentId === hasDaemonVmId) {
    throw makeInputError(
      "Invalid target: provide exactly one of agentId or daemonVmId.",
      endpoint,
    );
  }
  const agentId = hasAgentId ? requireSingleLine(params.agentId, "agentId", endpoint) : undefined;
  const daemonVmId = hasDaemonVmId ? requireSingleLine(params.daemonVmId, "daemonVmId", endpoint) : undefined;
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
  const postRaw = requirePostRaw(transport, endpoint);
  await postRaw(endpoint, JSON.stringify(body), {
    contentType: "application/json",
    maxRetries: 0,
    timeoutMs: REFRESH_GIT_CREDENTIALS_TIMEOUT_MS,
    discardResponseBody: true,
    signal: params.signal,
  });
  return { ok: true, requestId };
}
