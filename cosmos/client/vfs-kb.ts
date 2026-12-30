/**
 * @module cosmos/client/vfs-kb
 * Transport-backed VFS and Knowledge Base client operations for Augment Cosmos.
 * Depends on `../kb-sync.ts`, `../client-core.ts`, `../../shared/utils.ts`, `../types/core.ts`, and `../types/vfs-kb.ts`.
 * Enforces strict base64 decoding, VFS path/scope validation, and hard transfer/sync size limits.
 */

import { createHash, randomUUID, timingSafeEqual } from "node:crypto";

import { assertSafeKbSyncRelativePath } from "../kb-sync.ts";
import {
  CosmosApiError,
  MAX_READ_RETRIES,
  SINGLE_LINE_DISALLOWED_RE,
  asNumber,
  asRawString,
  asString,
  assertStructuralVfsPath,
  makeConflictError,
  makeInputError,
  makeInvalidResponseError,
  parsePostWriteResponse,
  parseProtoInt64,
  sanitizeErrorSnippet,
  type CosmosRawResponse,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import { nonEmptyString } from "../../shared/utils.ts";
import { isRecord } from "../types/core.ts";
import {
  MAX_KB_SYNC_FILES,
  MAX_KB_SYNC_TOTAL_BYTES,
  MAX_VFS_BINARY_READ_BYTES,
  VFS_COMMENT_KIND,
  VFS_REACTION_OP,
  VFS_TRANSFER_TIMEOUT_MS,
  VFS_UPLOAD_CHUNK_BYTES,
  type CosmosKbManifest,
  type CosmosKbPreview,
  type CosmosKbPreviewEntry,
  type CosmosKbSnapshot,
  type CosmosVfsAppendCommentParams,
  type CosmosVfsChange,
  type CosmosVfsCommentEvent,
  type CosmosVfsCommentInput,
  type CosmosVfsCommentKind,
  type CosmosVfsCommitResult,
  type CosmosVfsFetchChangesResult,
  type CosmosVfsFetchContentParams,
  type CosmosVfsFileContent,
  type CosmosVfsFileIdentity,
  type CosmosVfsFileVersion,
  type CosmosVfsFilesystemId,
  type CosmosVfsListCommentsParams,
  type CosmosVfsReactionOp,
  type CosmosVfsReadVersionResult,
  type CosmosVfsResolvedIdentity,
  type CosmosVfsScope,
  type CosmosVfsUploadResult,
  type CosmosVfsVersionedFile,
  type ResolvedVfsTarget,
} from "../types/vfs-kb.ts";

const VFS_BASE = "/cloud-agents/vfs";
const VFS_UPLOAD_MIME = "application/vnd.augment.vfs-upload";
const KB_MANIFEST_TIMEOUT_MS = 30_000;
const KB_SYNC_TIMEOUT_MS = 120_000;
const KB_SYNC_MAX_RESPONSE_BYTES = Math.ceil(MAX_KB_SYNC_TOTAL_BYTES * 1.4) + 2 * 1024 * 1024;
const VALID_COMMENT_KINDS = new Set<number>(Object.values(VFS_COMMENT_KIND));
const VALID_REACTION_OPS = new Set<number>(Object.values(VFS_REACTION_OP));

function isCommentKind(value: unknown): value is CosmosVfsCommentKind {
  return typeof value === "number" && Number.isSafeInteger(value) && VALID_COMMENT_KINDS.has(value);
}

function isReactionOp(value: unknown): value is CosmosVfsReactionOp {
  return typeof value === "number" && Number.isSafeInteger(value) && VALID_REACTION_OPS.has(value);
}

function measureBase64Strict(raw: string, label: string, endpoint: string): number {
  if (typeof raw !== "string") {
    throw makeInvalidResponseError(
      `Invalid base64 encoding for ${label} (${endpoint}).`,
      502,
      endpoint,
    );
  }
  if (raw.length === 0) return 0;
  if (raw.length % 4 !== 0) {
    throw makeInvalidResponseError(
      `Invalid base64 encoding for ${label} (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const pad = raw.endsWith("==") ? 2 : raw.endsWith("=") ? 1 : 0;
  const body = pad > 0 ? raw.slice(0, -pad) : raw;
  if (/[^A-Za-z0-9+/]/.test(body)) {
    throw makeInvalidResponseError(
      `Invalid base64 encoding for ${label} (${endpoint}).`,
      502,
      endpoint,
    );
  }
  if (pad > 0) {
    const tail = raw.slice(-4);
    if (Buffer.from(tail, "base64").toString("base64") !== tail) {
      throw makeInvalidResponseError(
        `Invalid base64 encoding for ${label} (${endpoint}).`,
        502,
        endpoint,
      );
    }
  }
  return (raw.length / 4) * 3 - pad;
}

function decodeBase64Strict(raw: string, label: string, endpoint: string): Uint8Array {
  const byteLength = measureBase64Strict(raw, label, endpoint);
  if (byteLength === 0) return new Uint8Array(0);
  const buf = Buffer.from(raw, "base64");
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function decodeVfsContentBytes(
  rawContent: unknown,
  parsedSize: number | undefined,
  label: string,
  endpoint: string,
): Uint8Array {
  if (rawContent === undefined) {
    if (parsedSize !== undefined && parsedSize > 0) {
      throw makeInvalidResponseError(
        `Missing content for non-empty ${label} (${endpoint}).`,
        502,
        endpoint,
      );
    }
    return new Uint8Array(0);
  }
  if (typeof rawContent !== "string") {
    throw makeInvalidResponseError(
      `Invalid content type for ${label} (${endpoint}): expected base64 string.`,
      502,
      endpoint,
    );
  }
  return decodeBase64Strict(rawContent, label, endpoint);
}

function parseMtime(raw: unknown): string | undefined {
  if (typeof raw === "number" && Number.isFinite(raw)) return String(raw);
  return asString(raw);
}

function decodeSha256Value(raw: unknown, endpoint: string): Uint8Array {
  if (typeof raw === "string") {
    const bytes = decodeBase64Strict(raw, "sha256", endpoint);
    if (bytes.byteLength !== 32) {
      throw makeInvalidResponseError(
        `Invalid sha256 length (${bytes.byteLength}) in ${endpoint}.`,
        502,
        endpoint,
      );
    }
    return bytes;
  }
  if (Array.isArray(raw)) {
    if (raw.length !== 32) {
      throw makeInvalidResponseError(
        `Invalid sha256 byte array length (${raw.length}) in ${endpoint}.`,
        502,
        endpoint,
      );
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      const value: unknown = raw[i];
      if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > 255) {
        throw makeInvalidResponseError(
          `Invalid sha256 byte at index ${i} in ${endpoint}.`,
          502,
          endpoint,
        );
      }
      out[i] = value;
    }
    return out;
  }
  throw makeInvalidResponseError(`Missing or invalid sha256 in ${endpoint}.`, 502, endpoint);
}

function requireNonEmptyString(raw: unknown, field: string, endpoint: string): string {
  const value = nonEmptyString(raw);
  if (!value) {
    throw makeInputError(`Invalid ${field}: must be a non-empty string.`, endpoint);
  }
  return value;
}

/** Normalizes VFS `filesystemId` (`"tenant"` -> `"org"`) and requires a single-line `spaceId` when `filesystemId === "space"`. */
export function validateVfsScope(
  input: { filesystemId: string; spaceId?: string },
  endpoint = VFS_BASE,
): CosmosVfsScope {
  const rawFs =
    typeof input.filesystemId === "string" ? input.filesystemId.trim().toLowerCase() : "";
  const normalized: CosmosVfsFilesystemId | undefined =
    rawFs === "tenant"
      ? "org"
      : rawFs === "user" || rawFs === "org" || rawFs === "space"
        ? rawFs
        : undefined;
  if (!normalized) {
    throw makeInputError(`Invalid VFS filesystemId: expected "user", "org", or "space".`, endpoint);
  }
  if (normalized === "space") {
    const trimmedSpaceId = typeof input.spaceId === "string" ? input.spaceId.trim() : "";
    if (trimmedSpaceId.length === 0 || SINGLE_LINE_DISALLOWED_RE.test(input.spaceId ?? "")) {
      throw makeInputError(
        `VFS filesystemId "space" requires a non-empty single-line spaceId.`,
        endpoint,
      );
    }
    return { filesystemId: normalized, spaceId: trimmedSpaceId };
  }
  return { filesystemId: normalized, spaceId: "" };
}

/** Validates a VFS relative path against structural traversal rules and disallowed control/bidi/invisible characters. */
export function validateVfsPath(rawPath: string, endpoint = VFS_BASE): string {
  assertStructuralVfsPath(rawPath, endpoint);
  if (SINGLE_LINE_DISALLOWED_RE.test(rawPath)) {
    throw makeInputError(
      "Invalid VFS path: control, bidi, line-separator, or invisible format characters are not allowed (use fileId to target this file if the action supports it).",
      endpoint,
    );
  }
  return rawPath;
}

/** Validates a non-empty VFS path prefix, allowing an optional trailing `/`. */
export function validateVfsPathPrefix(raw: unknown, endpoint = VFS_BASE): string {
  if (typeof raw !== "string" || raw.length === 0) {
    throw makeInputError(
      "Invalid VFS path prefix: must be a non-empty POSIX relative path.",
      endpoint,
    );
  }
  const body = raw.endsWith("/") ? raw.slice(0, -1) : raw;
  validateVfsPath(body, endpoint);
  return raw;
}

/** Formats a human-readable VFS scope label (`space:<id>`, `filesystemId`, or `"unknown"`). */
export function formatVfsScopeLabel(scope: { filesystemId?: string; spaceId?: string }): string {
  if (scope.filesystemId === "space") {
    return `space:${scope.spaceId ?? ""}`;
  }
  return scope.filesystemId || "unknown";
}

/** Resolves a VFS target either by `fileId` (mutually exclusive with scope/path) or by `(filesystemId, spaceId?, path?)`. */
export function resolveVfsTarget(
  input: { fileId?: unknown; filesystemId?: unknown; spaceId?: unknown; path?: unknown },
  opts?: { requirePathOrFileId?: boolean; endpoint?: string },
): ResolvedVfsTarget {
  const endpoint = opts?.endpoint ?? VFS_BASE;
  const hasFileId = input.fileId !== undefined && input.fileId !== "";
  const hasFilesystemId = input.filesystemId !== undefined && input.filesystemId !== "";
  const hasSpaceId = input.spaceId !== undefined && input.spaceId !== "";
  const hasPath = input.path !== undefined && input.path !== "";
  if (hasFileId) {
    if (hasFilesystemId || hasSpaceId || hasPath) {
      throw makeInputError("Cannot combine fileId with filesystemId, spaceId, or path.", endpoint);
    }
    const validFileId = requireNonEmptyString(input.fileId, "fileId", endpoint);
    if (SINGLE_LINE_DISALLOWED_RE.test(validFileId)) {
      throw makeInputError(
        "Invalid fileId: control, bidi, line-separator, or invisible format characters are not allowed.",
        endpoint,
      );
    }
    return {
      mode: "file_id",
      filesystemId: "",
      spaceId: "",
      fileId: validFileId,
      scopeLabel: `file:${validFileId}`,
    };
  }
  if (typeof input.filesystemId !== "string" || input.filesystemId.trim().length === 0) {
    throw makeInputError('Invalid VFS filesystemId: expected "user", "org", or "space".', endpoint);
  }
  const scope = validateVfsScope(
    {
      filesystemId: input.filesystemId,
      spaceId: typeof input.spaceId === "string" ? input.spaceId : undefined,
    },
    endpoint,
  );
  if (hasPath) {
    if (typeof input.path !== "string") {
      throw makeInputError("Invalid VFS path: must be a non-empty POSIX relative path.", endpoint);
    }
    const validPath = validateVfsPath(input.path, endpoint);
    return {
      mode: "path",
      filesystemId: scope.filesystemId,
      spaceId: scope.spaceId,
      path: validPath,
      scopeLabel: formatVfsScopeLabel(scope),
    };
  }
  if (opts?.requirePathOrFileId) {
    throw makeInputError("Provide either fileId or filesystemId + path.", endpoint);
  }
  return {
    mode: "scope_only",
    filesystemId: scope.filesystemId,
    spaceId: scope.spaceId,
    scopeLabel: formatVfsScopeLabel(scope),
  };
}

function parseCommentEvent(raw: unknown, endpoint: string): CosmosVfsCommentEvent {
  if (!isRecord(raw)) {
    throw makeInvalidResponseError(`Invalid comment event in ${endpoint}.`, 502, endpoint);
  }
  if (!isCommentKind(raw.kind)) {
    throw makeInvalidResponseError(`Invalid comment event kind in ${endpoint}.`, 502, endpoint);
  }
  const reactionOp = isReactionOp(raw.reaction_op) ? raw.reaction_op : undefined;
  return {
    eventId: asString(raw.event_id) ?? asString(raw.eventId),
    commentId: asString(raw.comment_id) ?? asString(raw.commentId),
    parentId: asString(raw.parent_id) ?? asString(raw.parentId),
    fileId: asString(raw.file_id),
    path: asString(raw.path),
    kind: raw.kind,
    body: asRawString(raw.body),
    authorId: asString(raw.author_id) ?? asString(raw.authorId),
    authorDisplayName: asString(raw.author_display_name) ?? asString(raw.authorDisplayName),
    agentId: asString(raw.agent_id),
    createdAt: asString(raw.created_at) ?? asString(raw.createdAt),
    anchor: isRecord(raw.anchor) ? raw.anchor : undefined,
    reactionEmoji: asString(raw.reaction_emoji),
    reactionOp,
  };
}

function serializeCommentEvent(
  event: CosmosVfsCommentInput,
  target: ResolvedVfsTarget,
  endpoint: string,
): JsonRecord {
  if (!isCommentKind(event.kind)) {
    throw makeInputError(`Invalid comment event kind: expected integer 1..7.`, endpoint);
  }
  const commentId = nonEmptyString(event.commentId);
  const parentId = nonEmptyString(event.parentId);
  const reactionEmoji = nonEmptyString(event.reactionEmoji);

  if (event.kind === VFS_COMMENT_KIND.EDITED && !commentId) {
    throw makeInputError("EDITED comment event (kind 2) requires commentId.", endpoint);
  }
  if (
    (event.kind === VFS_COMMENT_KIND.RESOLVED ||
      event.kind === VFS_COMMENT_KIND.DELETED ||
      event.kind === VFS_COMMENT_KIND.REANCHORED ||
      event.kind === VFS_COMMENT_KIND.REOPENED) &&
    !commentId
  ) {
    throw makeInputError(`Comment event kind ${event.kind} requires commentId.`, endpoint);
  }
  if (event.kind === VFS_COMMENT_KIND.REACTION) {
    if (!commentId)
      throw makeInputError("REACTION comment event (kind 7) requires commentId.", endpoint);
    if (!reactionEmoji)
      throw makeInputError("REACTION comment event (kind 7) requires reactionEmoji.", endpoint);
    if (!isReactionOp(event.reactionOp)) {
      throw makeInputError(
        "REACTION comment event (kind 7) requires reactionOp (1=add, 2=remove).",
        endpoint,
      );
    }
  } else if (event.reactionEmoji !== undefined || event.reactionOp !== undefined) {
    throw makeInputError(
      "reactionEmoji and reactionOp are only valid on REACTION events (kind 7).",
      endpoint,
    );
  }

  if (event.parentId !== undefined && !parentId) {
    throw makeInputError("parentId must be a non-empty string when provided.", endpoint);
  }

  const out: JsonRecord = { kind: event.kind };
  if (commentId !== undefined) out.comment_id = commentId;
  if (parentId !== undefined) out.parent_id = parentId;
  if (target.fileId !== undefined) {
    out.file_id = target.fileId;
  } else if (target.path !== undefined) {
    out.path = target.path;
  }
  if (event.body !== undefined) out.body = event.body;
  if (event.anchor !== undefined) out.anchor = event.anchor;
  if (event.kind === VFS_COMMENT_KIND.REACTION) {
    out.reaction_emoji = reactionEmoji;
    out.reaction_op = event.reactionOp;
  }
  return out;
}

/** Fetches VFS changes strictly after `afterSeq` (non-negative safe int) with optional `pathPrefix`. */
export async function fetchVfsChanges(
  transport: CosmosTransport,
  params: {
    filesystemId: string;
    spaceId?: string;
    afterSeq?: number;
    pathPrefix?: string;
    signal?: AbortSignal;
  },
): Promise<CosmosVfsFetchChangesResult> {
  const endpoint = `${VFS_BASE}/fetch-changes`;
  const scope = validateVfsScope(params, endpoint);
  const afterSeq = params.afterSeq ?? 0;
  if (!Number.isSafeInteger(afterSeq) || afterSeq < 0) {
    throw makeInputError("afterSeq must be a non-negative safe integer.", endpoint);
  }
  const pathPrefix = params.pathPrefix
    ? validateVfsPathPrefix(params.pathPrefix, endpoint)
    : undefined;
  const body: JsonRecord = {
    filesystem_id: scope.filesystemId,
    space_id: scope.spaceId,
    after_seq: afterSeq,
    ...(pathPrefix ? { path_prefix: pathPrefix } : {}),
  };
  const raw = await transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: params.signal,
  });
  const latestSeq = parseProtoInt64(raw.latest_seq) ?? 0;
  const changes: CosmosVfsChange[] = [];
  if (Array.isArray(raw.changes)) {
    for (const item of raw.changes) {
      if (!isRecord(item)) continue;
      changes.push({
        path: asRawString(item.path) ?? "",
        seq: parseProtoInt64(item.seq) ?? 0,
        size: parseProtoInt64(item.size) ?? 0,
        mtime: parseMtime(item.mtime),
        deleted: typeof item.deleted === "boolean" ? item.deleted : undefined,
      });
    }
  }
  return { latestSeq, changes };
}

/** Fetches VFS file contents by `fileId` or `(filesystemId, paths)` with strict base64 decoding. */
export async function fetchVfsContent(
  transport: CosmosTransport,
  params: CosmosVfsFetchContentParams,
): Promise<{ files: CosmosVfsFileContent[] }> {
  const endpoint = `${VFS_BASE}/fetch-content`;
  let body: JsonRecord;
  if ("fileId" in params) {
    const fileId = requireNonEmptyString(params.fileId, "fileId", endpoint);
    body = { file_id: fileId };
  } else {
    const scope = validateVfsScope(params, endpoint);
    if (!Array.isArray(params.paths) || params.paths.length === 0) {
      throw makeInputError("paths must be a non-empty array of VFS relative paths.", endpoint);
    }
    const validPaths = params.paths.map((p: string) => validateVfsPath(p, endpoint));
    body = {
      filesystem_id: scope.filesystemId,
      space_id: scope.spaceId,
      paths: validPaths,
    };
  }
  const raw = await transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: params.signal,
  });
  const files: CosmosVfsFileContent[] = [];
  if (Array.isArray(raw.files)) {
    for (const [index, item] of raw.files.entries()) {
      if (!isRecord(item)) continue;
      const itemPath = asRawString(item.path) ?? "";
      const seq = parseProtoInt64(item.seq);
      const size = parseProtoInt64(item.size);
      const fileId = asString(item.file_id);
      const mtime = parseMtime(item.mtime);
      const content = decodeVfsContentBytes(item.content, size, `files[${index}]`, endpoint);
      files.push({
        path: itemPath,
        content,
        ...(seq !== undefined ? { seq } : {}),
        ...(size !== undefined ? { size } : {}),
        ...(fileId !== undefined ? { fileId } : {}),
        ...(mtime !== undefined ? { mtime } : {}),
      });
    }
  }
  return { files };
}

/** Lists versioned files in a VFS scope with optional deletion inclusion, prefix, and page token. */
export async function listVfsVersionedFiles(
  transport: CosmosTransport,
  params: {
    filesystemId: string;
    spaceId?: string;
    includeDeleted?: boolean;
    pageToken?: string;
    pathPrefix?: string;
    signal?: AbortSignal;
  },
): Promise<{ files: CosmosVfsVersionedFile[]; nextPageToken?: string }> {
  const endpoint = `${VFS_BASE}/list-versioned-files`;
  const scope = validateVfsScope(params, endpoint);
  const pathPrefix = params.pathPrefix
    ? validateVfsPathPrefix(params.pathPrefix, endpoint)
    : undefined;
  const pageToken = nonEmptyString(params.pageToken);
  const body: JsonRecord = {
    filesystem_id: scope.filesystemId,
    space_id: scope.spaceId,
    include_deleted: Boolean(params.includeDeleted),
    ...(pageToken ? { page_token: pageToken } : {}),
    ...(pathPrefix ? { path_prefix: pathPrefix } : {}),
  };
  const raw = await transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: params.signal,
  });
  const files: CosmosVfsVersionedFile[] = [];
  if (Array.isArray(raw.files)) {
    for (const item of raw.files) {
      if (!isRecord(item)) continue;
      files.push({
        path: asRawString(item.path) ?? "",
        versionCount: asNumber(item.version_count) ?? 0,
        latestTimestamp: asRawString(item.latest_timestamp) ?? "",
        deleted: typeof item.deleted === "boolean" ? item.deleted : undefined,
      });
    }
  }
  return { files, nextPageToken: asString(raw.next_page_token) };
}

/** Lists version history entries for a single VFS path. */
export async function listVfsFileVersions(
  transport: CosmosTransport,
  params: {
    filesystemId: string;
    spaceId?: string;
    path: string;
    pageToken?: string;
    signal?: AbortSignal;
  },
): Promise<{ versions: CosmosVfsFileVersion[]; nextPageToken?: string }> {
  const endpoint = `${VFS_BASE}/list-file-versions`;
  const scope = validateVfsScope(params, endpoint);
  const validPath = validateVfsPath(params.path, endpoint);
  const pageToken = nonEmptyString(params.pageToken);
  const body: JsonRecord = {
    filesystem_id: scope.filesystemId,
    space_id: scope.spaceId,
    path: validPath,
    ...(pageToken ? { page_token: pageToken } : {}),
  };
  const raw = await transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: params.signal,
  });
  const versions: CosmosVfsFileVersion[] = [];
  if (Array.isArray(raw.versions)) {
    for (const item of raw.versions) {
      if (!isRecord(item)) continue;
      versions.push({
        timestamp: asRawString(item.timestamp) ?? "",
        seq: parseProtoInt64(item.seq) ?? 0,
        size: parseProtoInt64(item.size) ?? 0,
        deleted: typeof item.deleted === "boolean" ? item.deleted : undefined,
        modifiedBy: asString(item.modified_by),
        modifiedByUserId: asString(item.modified_by_user_id),
        modifiedByUserName: asString(item.modified_by_user_name),
        agentId: asString(item.agent_id),
      });
    }
  }
  return { versions, nextPageToken: asString(raw.next_page_token) };
}

/** Reads a historical VFS file version at `timestamp` (and optional positive `seq`) with strict base64 decoding. */
export async function readVfsFileVersion(
  transport: CosmosTransport,
  params: {
    filesystemId: string;
    spaceId?: string;
    path: string;
    timestamp: string;
    seq?: number;
    signal?: AbortSignal;
  },
): Promise<CosmosVfsReadVersionResult> {
  const endpoint = `${VFS_BASE}/read-file-version`;
  const scope = validateVfsScope(params, endpoint);
  const validPath = validateVfsPath(params.path, endpoint);
  const timestamp = requireNonEmptyString(params.timestamp, "timestamp", endpoint);
  const body: JsonRecord = {
    filesystem_id: scope.filesystemId,
    space_id: scope.spaceId,
    path: validPath,
    timestamp,
    ...(typeof params.seq === "number" && Number.isSafeInteger(params.seq) && params.seq > 0
      ? { seq: params.seq }
      : {}),
  };
  const raw = await transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: params.signal,
  });
  const parsedSize = parseProtoInt64(raw.size);
  const content = decodeVfsContentBytes(raw.content, parsedSize, validPath, endpoint);
  const modifiedBy = asString(raw.modified_by);
  const pathValue = asString(raw.path);
  const fileId = asString(raw.file_id);
  const mtime = parseMtime(raw.mtime);
  const modifiedAt = asString(raw.modified_at);
  return {
    content,
    seq: parseProtoInt64(raw.seq) ?? 0,
    size: parsedSize ?? 0,
    ...(modifiedBy !== undefined ? { modifiedBy } : {}),
    ...(pathValue !== undefined ? { path: pathValue } : {}),
    ...(fileId !== undefined ? { fileId } : {}),
    ...(mtime !== undefined ? { mtime } : {}),
    ...(modifiedAt !== undefined ? { modifiedAt } : {}),
  };
}

/** Deletes a VFS file with optimistic concurrency (`baseSeq`); zero automatic retries. */
export async function deleteVfsFile(
  transport: CosmosTransport,
  params: {
    filesystemId: string;
    spaceId?: string;
    path: string;
    baseSeq: number;
    modifiedBy: string;
    signal?: AbortSignal;
  },
): Promise<CosmosVfsCommitResult> {
  const endpoint = `${VFS_BASE}/commit-changes`;
  const scope = validateVfsScope(params, endpoint);
  const validPath = validateVfsPath(params.path, endpoint);
  const modifiedBy = requireNonEmptyString(params.modifiedBy, "modifiedBy", endpoint);
  if (!Number.isSafeInteger(params.baseSeq)) {
    throw makeInputError(`Invalid baseSeq for ${validPath}: must be a safe integer.`, endpoint);
  }
  const body: JsonRecord = {
    filesystem_id: scope.filesystemId,
    space_id: scope.spaceId,
    file_changes: [{ path: validPath, content: "", deleted: true, base_seq: params.baseSeq }],
    modified_by: modifiedBy,
  };
  const raw = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  if (raw.skipped_files !== undefined) {
    if (!Array.isArray(raw.skipped_files)) {
      throw makeConflictError(
        "VFS delete response contained a malformed skipped_files field; the change may already have taken effect.",
        endpoint,
      );
    }
    if (raw.skipped_files.length > 0) {
      const sole: unknown = raw.skipped_files.length === 1 ? raw.skipped_files[0] : undefined;
      if (
        isRecord(sole) &&
        asRawString(sole.path) === validPath &&
        (sole.reason === undefined || typeof sole.reason === "string")
      ) {
        const reason = sanitizeErrorSnippet(asRawString(sole.reason) ?? "skipped");
        throw new CosmosApiError({
          message: `VFS delete skipped ${sanitizeErrorSnippet(validPath)} (${reason}).`,
          status: 409,
          code: "MUTATION_REJECTED",
          retryable: false,
          endpoint,
        });
      }
      throw makeConflictError(
        `VFS delete response contained unexpected skipped_files (${raw.skipped_files.length} entry/entries); the change may already have taken effect.`,
        endpoint,
      );
    }
  }
  const newSeq = parseProtoInt64(raw.new_seq);
  return newSeq !== undefined ? { newSeq } : {};
}
/** Ensures a stable `fileId` exists for a VFS path; zero automatic retries. */
export async function ensureVfsFileIdentity(
  transport: CosmosTransport,
  params: {
    filesystemId: string;
    spaceId?: string;
    path: string;
    signal?: AbortSignal;
  },
): Promise<CosmosVfsFileIdentity> {
  const endpoint = `${VFS_BASE}/ensure-file-identity`;
  const scope = validateVfsScope(params, endpoint);
  const validPath = validateVfsPath(params.path, endpoint);
  const body: JsonRecord = {
    filesystem_id: scope.filesystemId,
    space_id: scope.spaceId,
    path: validPath,
  };
  const raw = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  if (!isRecord(raw.identity)) {
    throw makeInvalidResponseError(`Missing identity object in ${endpoint}.`, 502, endpoint);
  }
  const fileId = asString(raw.identity.file_id);
  if (!fileId) {
    throw makeInvalidResponseError(`Missing file_id in ${endpoint} response.`, 502, endpoint);
  }
  return {
    fileId,
    currentPath: asRawString(raw.identity.current_path) ?? "",
    webAppBaseUrl: asString(raw.web_app_base_url),
    appPathPrefix: asString(raw.app_path_prefix),
  };
}

/** Resolves a stable `fileId` to its current scope, path, owner, and deletion status. */
export async function resolveVfsFileIdentity(
  transport: CosmosTransport,
  params: { fileId: string; signal?: AbortSignal },
): Promise<CosmosVfsResolvedIdentity> {
  const endpoint = `${VFS_BASE}/resolve-file-identity`;
  const fileId = requireNonEmptyString(params.fileId, "fileId", endpoint);
  const raw = await transport.postJson(
    endpoint,
    { file_id: fileId },
    { maxRetries: MAX_READ_RETRIES, signal: params.signal },
  );
  if (!isRecord(raw.identity)) {
    throw makeInvalidResponseError(`Missing identity object in ${endpoint}.`, 502, endpoint);
  }
  return {
    filesystemId: asRawString(raw.identity.filesystem_id) ?? "",
    spaceId: asRawString(raw.identity.space_id) ?? "",
    ownerUserId: asRawString(raw.identity.owner_user_id) ?? "",
    currentPath: asRawString(raw.identity.current_path) ?? "",
    deleted: raw.identity.deleted === true,
    callerUserId: asRawString(raw.caller_user_id) ?? "",
  };
}

/** Lists comment events for a VFS target with optional pagination token. */
export async function listVfsComments(
  transport: CosmosTransport,
  params: CosmosVfsListCommentsParams,
): Promise<{ events: CosmosVfsCommentEvent[]; nextPageToken?: string }> {
  const endpoint = `${VFS_BASE}/list-comments`;
  const target = resolveVfsTarget(params, { endpoint });
  const pageToken = nonEmptyString(params.pageToken);
  const body: JsonRecord = {
    filesystem_id: target.filesystemId,
    space_id: target.spaceId,
    ...(target.path !== undefined ? { path: target.path } : {}),
    ...(target.fileId !== undefined ? { file_id: target.fileId } : {}),
    ...(pageToken ? { page_token: pageToken } : {}),
  };
  const raw = await transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: params.signal,
  });
  const events: CosmosVfsCommentEvent[] = [];
  if (Array.isArray(raw.events)) {
    for (const item of raw.events) {
      events.push(parseCommentEvent(item, endpoint));
    }
  }
  return {
    events,
    nextPageToken: asString(raw.next_page_token) ?? asString(raw.nextPageToken),
  };
}

/** Appends a comment event (`CREATED`/`EDITED` require `path` or `fileId`); zero automatic retries. */
export async function appendVfsComment(
  transport: CosmosTransport,
  params: CosmosVfsAppendCommentParams,
): Promise<{ event: CosmosVfsCommentEvent }> {
  const endpoint = `${VFS_BASE}/append-comment`;
  const requireTarget =
    params.event.kind === VFS_COMMENT_KIND.CREATED || params.event.kind === VFS_COMMENT_KIND.EDITED;
  const target = resolveVfsTarget(params, { requirePathOrFileId: requireTarget, endpoint });
  const serialized = serializeCommentEvent(params.event, target, endpoint);
  const raw = await transport.postJson(
    endpoint,
    {
      filesystem_id: target.filesystemId,
      space_id: target.spaceId,
      event: serialized,
    },
    { maxRetries: 0, signal: params.signal },
  );
  return parsePostWriteResponse(() => ({ event: parseCommentEvent(raw.event, endpoint) }));
}

function buildVfsUploadStream(
  header: JsonRecord,
  payloadBytes: Uint8Array,
): ReadableStream<Uint8Array> {
  const headerBytes = Buffer.from(JSON.stringify(header), "utf8");
  const prefix = new Uint8Array(4);
  new DataView(prefix.buffer).setUint32(0, headerBytes.byteLength, false);

  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(prefix);
      controller.enqueue(
        new Uint8Array(headerBytes.buffer, headerBytes.byteOffset, headerBytes.byteLength),
      );
      for (let offset = 0; offset < payloadBytes.byteLength; offset += VFS_UPLOAD_CHUNK_BYTES) {
        controller.enqueue(
          payloadBytes.subarray(
            offset,
            Math.min(offset + VFS_UPLOAD_CHUNK_BYTES, payloadBytes.byteLength),
          ),
        );
      }
      controller.close();
    },
  });
}

function parseUploadVfsResponse(
  raw: CosmosRawResponse,
  payloadBytes: Uint8Array,
  validPath: string,
  endpoint: string,
): CosmosVfsUploadResult {
  return parsePostWriteResponse(() => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(Buffer.from(raw.bytes).toString("utf8"));
    } catch {
      throw makeInvalidResponseError(`Invalid JSON response from ${endpoint}.`, 502, endpoint);
    }
    if (!isRecord(parsed)) {
      throw makeInvalidResponseError(
        `Expected JSON object response from ${endpoint}.`,
        502,
        endpoint,
      );
    }
    const fileId = asString(parsed.file_id);
    if (!fileId) {
      throw makeInvalidResponseError(`Missing file_id in ${endpoint} response.`, 502, endpoint);
    }
    const seq = parseProtoInt64(parsed.seq);
    if (seq === undefined || seq <= 0) {
      throw makeInvalidResponseError(`Invalid seq in ${endpoint} response.`, 502, endpoint);
    }
    const size = parseProtoInt64(parsed.size);
    if (size === undefined || size !== payloadBytes.byteLength) {
      throw makeInvalidResponseError(
        `Uploaded size mismatch in ${endpoint}: expected ${payloadBytes.byteLength}.`,
        502,
        endpoint,
      );
    }
    const remoteDigest = decodeSha256Value(parsed.sha256, endpoint);
    const localDigest = createHash("sha256").update(payloadBytes).digest();
    if (!timingSafeEqual(localDigest, remoteDigest)) {
      throw makeInvalidResponseError(
        `SHA-256 verification failed for uploaded file ${validPath}.`,
        502,
        endpoint,
      );
    }
    return { fileId, seq, size, sha256Hex: localDigest.toString("hex") };
  });
}

/**
 * Streams a VFS file upload (`application/vnd.augment.vfs-upload`, zero retries, default 10 min timeout).
 * `baseSeq` must be `-1` (new file) or a positive safe int (`0` rejected); verifies returned size and SHA-256 in constant time.
 */
export async function uploadVfsFile(
  transport: CosmosTransport,
  params: {
    filesystemId: string;
    spaceId?: string;
    path: string;
    baseSeq: number;
    bytes: Uint8Array;
    modifiedBy: string;
    requestId?: string;
    agentId?: string;
    maxBytes?: number;
    timeoutMs?: number;
    signal?: AbortSignal;
  },
): Promise<CosmosVfsUploadResult> {
  const endpoint = `${VFS_BASE}/upload-file`;
  const scope = validateVfsScope(params, endpoint);
  const validPath = validateVfsPath(params.path, endpoint);
  if (!Number.isSafeInteger(params.baseSeq) || (params.baseSeq !== -1 && params.baseSeq <= 0)) {
    throw makeInputError(
      "baseSeq must be -1 (new file) or a positive safe integer (0 is rejected).",
      endpoint,
    );
  }
  const modifiedBy = requireNonEmptyString(params.modifiedBy, "modifiedBy", endpoint);
  const maxBytes = params.maxBytes ?? MAX_VFS_BINARY_READ_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw makeInputError("maxBytes must be a non-negative safe integer.", endpoint);
  }
  if (params.bytes.byteLength > maxBytes) {
    throw makeInputError(
      `Upload payload (${params.bytes.byteLength} bytes) exceeds limit (${maxBytes} bytes).`,
      endpoint,
    );
  }
  const header: JsonRecord = {
    filesystem_id: scope.filesystemId,
    space_id: scope.spaceId,
    path: validPath,
    base_seq: params.baseSeq,
    request_id: nonEmptyString(params.requestId) ?? randomUUID(),
    declared_size: params.bytes.byteLength,
    modified_by: modifiedBy,
    agent_id: params.agentId ?? "",
  };
  let raw: CosmosRawResponse;
  try {
    raw = await transport.postRaw(endpoint, buildVfsUploadStream(header, params.bytes), {
      contentType: VFS_UPLOAD_MIME,
      duplex: "half",
      maxRetries: 0,
      timeoutMs: params.timeoutMs ?? VFS_TRANSFER_TIMEOUT_MS,
      signal: params.signal,
    });
  } catch (err) {
    if (err instanceof CosmosApiError && err.status === 400) {
      throw new CosmosApiError({
        message:
          "VFS upload rejected (HTTP 400). If baseSeq was supplied, re-read the file before retrying.",
        status: 400,
        code: err.code,
        retryable: false,
        endpoint,
        ...(err.fromServer ? { fromServer: true } : {}),
        ...(err.notDispatched ? { notDispatched: true } : {}),
      });
    }
    throw err;
  }
  return parseUploadVfsResponse(raw, params.bytes, validPath, endpoint);
}

/** Fetches the Knowledge Base manifest (`version` and `sha256`, 30 s timeout). */
export async function getKbManifest(
  transport: CosmosTransport,
  opts?: { signal?: AbortSignal },
): Promise<CosmosKbManifest> {
  const endpoint = "/cloud-agents/kb/manifest";
  const raw = await transport.postJson(
    endpoint,
    {},
    { timeoutMs: KB_MANIFEST_TIMEOUT_MS, maxRetries: MAX_READ_RETRIES, signal: opts?.signal },
  );
  if (!isRecord(raw.manifest)) {
    throw makeInvalidResponseError(`Missing manifest object in ${endpoint}.`, 502, endpoint);
  }
  const version = asString(raw.manifest.version);
  const sha256 = asString(raw.manifest.sha256);
  if (!version || !sha256) {
    throw makeInvalidResponseError(`Invalid manifest fields in ${endpoint}.`, 502, endpoint);
  }
  return { version, sha256 };
}

interface KbSyncAccumulator {
  readonly seen: Set<string>;
  readonly liveFilesLower: Set<string>;
  readonly liveDirsLower: Set<string>;
  nonDeletedCount: number;
  totalBytes: number;
}

interface ParsedKbSyncEntry {
  readonly entry: CosmosKbPreviewEntry;
  readonly rawContent?: string;
}

function parseKbSyncEntry(
  entry: unknown,
  index: number,
  endpoint: string,
  acc: KbSyncAccumulator,
): ParsedKbSyncEntry {
  const entryLabel = `files[${index}]`;
  if (!isRecord(entry) || typeof entry.path !== "string") {
    throw makeInvalidResponseError(
      `Malformed KB sync entry ${entryLabel} in ${endpoint}.`,
      502,
      endpoint,
    );
  }
  let validPath: string;
  try {
    assertStructuralVfsPath(entry.path, endpoint);
    validPath = entry.path;
  } catch (err) {
    throw makeInvalidResponseError(
      err instanceof Error
        ? `${entryLabel}: ${err.message}`
        : `Invalid KB sync path for ${entryLabel} (${endpoint}).`,
      502,
      endpoint,
    );
  }
  if (acc.seen.has(validPath)) {
    throw makeInvalidResponseError(
      `Duplicate KB sync path for ${entryLabel} in ${endpoint}.`,
      502,
      endpoint,
    );
  }
  acc.seen.add(validPath);
  if (entry.deleted !== undefined && typeof entry.deleted !== "boolean") {
    throw makeInvalidResponseError(
      `Malformed KB sync deleted flag for ${entryLabel} in ${endpoint}.`,
      502,
      endpoint,
    );
  }
  if (entry.deleted === true) {
    if (entry.content !== undefined) {
      if (typeof entry.content !== "string") {
        throw makeInvalidResponseError(
          `Malformed KB sync content for ${entryLabel} in ${endpoint}.`,
          502,
          endpoint,
        );
      }
      measureBase64Strict(entry.content, entryLabel, endpoint);
    }
    return { entry: { path: validPath, deleted: true, sizeBytes: 0 } };
  }
  assertSafeKbSyncRelativePath(validPath, entryLabel, endpoint, "response");
  const lowerPath = validPath.toLowerCase();
  if (acc.liveFilesLower.has(lowerPath)) {
    throw makeInvalidResponseError(
      `KB sync case-fold path collision at ${entryLabel} in ${endpoint}.`,
      502,
      endpoint,
    );
  }
  if (acc.liveDirsLower.has(lowerPath)) {
    throw makeInvalidResponseError(
      `KB sync path collision at ${entryLabel} in ${endpoint}: conflicts with a nested directory path.`,
      502,
      endpoint,
    );
  }
  const parts = validPath.split("/");
  let prefix = "";
  for (let i = 0; i < parts.length - 1; i += 1) {
    prefix = i === 0 ? (parts[i] ?? "") : `${prefix}/${parts[i] ?? ""}`;
    const lowerPrefix = prefix.toLowerCase();
    if (acc.liveFilesLower.has(lowerPrefix)) {
      throw makeInvalidResponseError(
        `KB sync path collision at ${entryLabel} in ${endpoint}: conflicts with a parent file path.`,
        502,
        endpoint,
      );
    }
    acc.liveDirsLower.add(lowerPrefix);
  }
  acc.liveFilesLower.add(lowerPath);
  if (typeof entry.content !== "string") {
    throw makeInvalidResponseError(
      `Malformed KB sync content for ${entryLabel} in ${endpoint}.`,
      502,
      endpoint,
    );
  }
  const sizeBytes = measureBase64Strict(entry.content, entryLabel, endpoint);
  acc.nonDeletedCount += 1;
  if (acc.nonDeletedCount > MAX_KB_SYNC_FILES) {
    throw makeInvalidResponseError(
      `KB sync exceeded MAX_KB_SYNC_FILES (${MAX_KB_SYNC_FILES}).`,
      502,
      endpoint,
    );
  }
  if (sizeBytes > MAX_KB_SYNC_TOTAL_BYTES - acc.totalBytes) {
    throw makeInvalidResponseError(
      `KB sync exceeded MAX_KB_SYNC_TOTAL_BYTES (${MAX_KB_SYNC_TOTAL_BYTES}).`,
      502,
      endpoint,
    );
  }
  acc.totalBytes += sizeBytes;
  return { entry: { path: validPath, deleted: false, sizeBytes }, rawContent: entry.content };
}

async function fetchKbSyncEntries<TEntry extends CosmosKbPreviewEntry>(
  transport: CosmosTransport,
  opts: { signal?: AbortSignal } | undefined,
  buildEntry: (parsed: CosmosKbPreviewEntry, rawContent: string | undefined) => TEntry,
): Promise<{ version: string; files: TEntry[]; nonDeletedCount: number; totalBytes: number }> {
  const endpoint = "/cloud-agents/kb/sync";
  const raw = await transport.postJson(
    endpoint,
    {},
    {
      timeoutMs: KB_SYNC_TIMEOUT_MS,
      maxRetries: MAX_READ_RETRIES,
      maxResponseBytes: KB_SYNC_MAX_RESPONSE_BYTES,
      signal: opts?.signal,
    },
  );
  if (!Array.isArray(raw.files)) {
    throw makeInvalidResponseError(
      `Malformed KB sync response: "files" must be an array (${endpoint}).`,
      502,
      endpoint,
    );
  }
  if (typeof raw.version !== "string") {
    throw makeInvalidResponseError(
      `Malformed KB sync response: "version" must be a string (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const acc: KbSyncAccumulator = {
    seen: new Set<string>(),
    liveFilesLower: new Set<string>(),
    liveDirsLower: new Set<string>(),
    nonDeletedCount: 0,
    totalBytes: 0,
  };
  const files: TEntry[] = [];
  for (const [index, rawEntry] of raw.files.entries()) {
    const { entry, rawContent } = parseKbSyncEntry(rawEntry, index, endpoint, acc);
    files.push(buildEntry(entry, rawContent));
  }
  return {
    version: raw.version,
    files,
    nonDeletedCount: acc.nonDeletedCount,
    totalBytes: acc.totalBytes,
  };
}

/** Fetches a Knowledge Base sync preview without retaining decoded file bytes (120 s timeout, enforces file/byte caps and path-collision checks). */
export async function fetchKbSyncPreview(
  transport: CosmosTransport,
  opts?: { signal?: AbortSignal },
): Promise<CosmosKbPreview> {
  return fetchKbSyncEntries(transport, opts, (entry) => entry);
}

/** Fetches a full Knowledge Base snapshot with decoded bytes (120 s timeout, enforces file/byte caps and path-collision checks). */
export async function fetchKbSyncSnapshot(
  transport: CosmosTransport,
  opts?: { signal?: AbortSignal },
): Promise<CosmosKbSnapshot> {
  return fetchKbSyncEntries(transport, opts, (entry, rawContent) => {
    if (entry.deleted || rawContent === undefined || rawContent.length === 0) {
      return { ...entry, content: new Uint8Array(0) };
    }
    const buf = Buffer.from(rawContent, "base64");
    return { ...entry, content: new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength) };
  });
}
