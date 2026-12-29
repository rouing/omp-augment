// Transport-backed VFS and Knowledge Base client module (acyclic leaf over client-core, types/vfs-kb, types/core).

import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeSync,
  type Stats,
} from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  CONTROL_CHAR_RE,
  CosmosApiError,
  MAX_READ_RETRIES,
  SINGLE_LINE_DISALLOWED_RE,
  asNumber,
  asRawString,
  asString,
  makeConflictError,
  makeInputError,
  makeInvalidResponseError,
  parseProtoInt64,
  requirePostRaw,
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
  MAX_VFS_FRAME_BYTES,
  MAX_VFS_PATH_CHARS,
  VFS_COMMENT_KIND,
  VFS_REACTION_OP,
  VFS_TRANSFER_TIMEOUT_MS,
  VFS_UPLOAD_CHUNK_BYTES,
  type ApplyKbSnapshotParams,
  type CosmosKbFileEntry,
  type CosmosKbLocalSyncResult,
  type CosmosKbManifest,
  type CosmosKbSnapshot,
  type CosmosVfsAppendCommentParams,
  type CosmosVfsChange,
  type CosmosVfsCommentEvent,
  type CosmosVfsCommentInput,
  type CosmosVfsCommentKind,
  type CosmosVfsCommitResult,
  type CosmosVfsDownloadSelector,
  type CosmosVfsDownloadedFile,
  type CosmosVfsFetchChangesResult,
  type CosmosVfsFetchContentParams,
  type CosmosVfsFileChangeInput,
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
const VFS_DOWNLOAD_MIME = "application/vnd.augment.vfs-download+protobuf";
const VFS_UPLOAD_MIME = "application/vnd.augment.vfs-upload";
const KB_MANIFEST_TIMEOUT_MS = 30_000;
const KB_SYNC_TIMEOUT_MS = 120_000;
const KB_SYNC_MAX_RESPONSE_BYTES = Math.ceil(MAX_KB_SYNC_TOTAL_BYTES * 1.4) + 2 * 1024 * 1024;
const KB_STATE_FILE = ".kb-state";
const MAX_DOWNLOAD_SELECTORS = 100;
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;
const VALID_COMMENT_KINDS = new Set<number>(Object.values(VFS_COMMENT_KIND));
const VALID_REACTION_OPS = new Set<number>(Object.values(VFS_REACTION_OP));
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

function isCommentKind(value: unknown): value is CosmosVfsCommentKind {
  return typeof value === "number" && Number.isSafeInteger(value) && VALID_COMMENT_KINDS.has(value);
}

function isReactionOp(value: unknown): value is CosmosVfsReactionOp {
  return typeof value === "number" && Number.isSafeInteger(value) && VALID_REACTION_OPS.has(value);
}

function decodeBase64Strict(raw: string, label: string, endpoint: string): Uint8Array {
  if (typeof raw !== "string") {
    throw makeInvalidResponseError(`Invalid base64 encoding for ${label} (${endpoint}).`, 502, endpoint);
  }
  if (raw.length === 0) return new Uint8Array(0);
  if (/\s/.test(raw) || raw.length % 4 !== 0) {
    throw makeInvalidResponseError(`Invalid base64 encoding for ${label} (${endpoint}).`, 502, endpoint);
  }
  const buf = Buffer.from(raw, "base64");
  if (buf.toString("base64") !== raw) {
    throw makeInvalidResponseError(`Invalid base64 encoding for ${label} (${endpoint}).`, 502, endpoint);
  }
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
      throw makeInvalidResponseError(`Missing content for non-empty ${label} (${endpoint}).`, 502, endpoint);
    }
    return new Uint8Array(0);
  }
  if (typeof rawContent !== "string") {
    throw makeInvalidResponseError(`Invalid content type for ${label} (${endpoint}): expected base64 string.`, 502, endpoint);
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
      throw makeInvalidResponseError(`Invalid sha256 length (${bytes.byteLength}) in ${endpoint}.`, 502, endpoint);
    }
    return bytes;
  }
  if (Array.isArray(raw)) {
    if (raw.length !== 32) {
      throw makeInvalidResponseError(`Invalid sha256 byte array length (${raw.length}) in ${endpoint}.`, 502, endpoint);
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      const value: unknown = raw[i];
      if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > 255) {
        throw makeInvalidResponseError(`Invalid sha256 byte at index ${i} in ${endpoint}.`, 502, endpoint);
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

export function validateVfsScope(
  input: { filesystemId: string; spaceId?: string },
  endpoint = VFS_BASE,
): CosmosVfsScope {
  const rawFs = typeof input.filesystemId === "string" ? input.filesystemId.trim().toLowerCase() : "";
  const normalized: CosmosVfsFilesystemId | undefined =
    rawFs === "tenant" ? "org" : rawFs === "user" || rawFs === "org" || rawFs === "space" ? rawFs : undefined;
  if (!normalized) {
    throw makeInputError(`Invalid VFS filesystemId: expected "user", "org", or "space".`, endpoint);
  }
  if (normalized === "space") {
    const trimmedSpaceId = typeof input.spaceId === "string" ? input.spaceId.trim() : "";
    if (trimmedSpaceId.length === 0 || SINGLE_LINE_DISALLOWED_RE.test(input.spaceId ?? "")) {
      throw makeInputError(`VFS filesystemId "space" requires a non-empty single-line spaceId.`, endpoint);
    }
    return { filesystemId: normalized, spaceId: trimmedSpaceId };
  }
  return { filesystemId: normalized, spaceId: "" };
}

export function validateVfsPath(
  rawPath: string,
  endpoint = VFS_BASE,
  options?: { allowInvisibleChars?: boolean },
): string {
  if (typeof rawPath !== "string" || rawPath.length === 0) {
    throw makeInputError("Invalid VFS path: must be a non-empty POSIX relative path.", endpoint);
  }
  if (rawPath.length > MAX_VFS_PATH_CHARS) {
    throw makeInputError(`Invalid VFS path: exceeds ${MAX_VFS_PATH_CHARS} characters.`, endpoint);
  }
  if (CONTROL_CHAR_RE.test(rawPath)) {
    throw makeInputError(
      "Invalid VFS path: control characters are not allowed (use fileId to target this file if the action supports it).",
      endpoint,
    );
  }
  if (!options?.allowInvisibleChars && SINGLE_LINE_DISALLOWED_RE.test(rawPath)) {
    throw makeInputError(
      "Invalid VFS path: control, bidi, line-separator, or invisible format characters are not allowed (use fileId to target this file if the action supports it).",
      endpoint,
    );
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
  const segments = rawPath.split("/");
  for (const segment of segments) {
    if (segment.length === 0) {
      throw makeInputError("Invalid VFS path: empty segments are not allowed.", endpoint);
    }
    if (segment === "." || segment === "..") {
      throw makeInputError(`Invalid VFS path: "${segment}" segments are not allowed.`, endpoint);
    }
  }
  return rawPath;
}

export function validateVfsPathPrefix(raw: unknown, endpoint = VFS_BASE): string {
  if (typeof raw !== "string" || raw.length === 0) {
    throw makeInputError("Invalid VFS path prefix: must be a non-empty POSIX relative path.", endpoint);
  }
  const body = raw.endsWith("/") ? raw.slice(0, -1) : raw;
  validateVfsPath(body, endpoint);
  return raw;
}

export function formatVfsScopeLabel(scope: {
  filesystemId?: string;
  spaceId?: string;
}): string {
  if (scope.filesystemId === "space") {
    return `space:${scope.spaceId ?? ""}`;
  }
  return scope.filesystemId || "unknown";
}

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
      throw makeInputError(
        "Cannot combine fileId with filesystemId, spaceId, or path.",
        endpoint,
      );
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
    throw makeInputError(
      'Invalid VFS filesystemId: expected "user", "org", or "space".',
      endpoint,
    );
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
    if (!commentId) throw makeInputError("REACTION comment event (kind 7) requires commentId.", endpoint);
    if (!reactionEmoji) throw makeInputError("REACTION comment event (kind 7) requires reactionEmoji.", endpoint);
    if (!isReactionOp(event.reactionOp)) {
      throw makeInputError("REACTION comment event (kind 7) requires reactionOp (1=add, 2=remove).", endpoint);
    }
  } else if (event.reactionEmoji !== undefined || event.reactionOp !== undefined) {
    throw makeInputError("reactionEmoji and reactionOp are only valid on REACTION events (kind 7).", endpoint);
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

// 1. POST /cloud-agents/vfs/fetch-changes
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
  const pathPrefix = params.pathPrefix ? validateVfsPathPrefix(params.pathPrefix, endpoint) : undefined;
  const body: JsonRecord = {
    filesystem_id: scope.filesystemId,
    space_id: scope.spaceId,
    after_seq: afterSeq,
    ...(pathPrefix ? { path_prefix: pathPrefix } : {}),
  };
  const raw = await transport.postJson(endpoint, body, { maxRetries: MAX_READ_RETRIES, signal: params.signal });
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

// 2. POST /cloud-agents/vfs/fetch-content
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
    const validPaths = params.paths.map((p) => validateVfsPath(p, endpoint));
    body = {
      filesystem_id: scope.filesystemId,
      space_id: scope.spaceId,
      paths: validPaths,
    };
  }
  const raw = await transport.postJson(endpoint, body, { maxRetries: MAX_READ_RETRIES, signal: params.signal });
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

// 3. POST /cloud-agents/vfs/list-versioned-files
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
  const pathPrefix = params.pathPrefix ? validateVfsPathPrefix(params.pathPrefix, endpoint) : undefined;
  const pageToken = nonEmptyString(params.pageToken);
  const body: JsonRecord = {
    filesystem_id: scope.filesystemId,
    space_id: scope.spaceId,
    include_deleted: Boolean(params.includeDeleted),
    ...(pageToken ? { page_token: pageToken } : {}),
    ...(pathPrefix ? { path_prefix: pathPrefix } : {}),
  };
  const raw = await transport.postJson(endpoint, body, { maxRetries: MAX_READ_RETRIES, signal: params.signal });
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

// 4. POST /cloud-agents/vfs/list-file-versions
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
  const raw = await transport.postJson(endpoint, body, { maxRetries: MAX_READ_RETRIES, signal: params.signal });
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

// 5. POST /cloud-agents/vfs/read-file-version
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
  const raw = await transport.postJson(endpoint, body, { maxRetries: MAX_READ_RETRIES, signal: params.signal });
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

// 6. POST /cloud-agents/vfs/commit-changes
export async function commitVfsChanges(
  transport: CosmosTransport,
  params: {
    filesystemId: string;
    spaceId?: string;
    fileChanges: readonly CosmosVfsFileChangeInput[];
    modifiedBy: string;
    agentId?: string;
    signal?: AbortSignal;
  },
): Promise<CosmosVfsCommitResult> {
  const endpoint = `${VFS_BASE}/commit-changes`;
  const scope = validateVfsScope(params, endpoint);
  const modifiedBy = requireNonEmptyString(params.modifiedBy, "modifiedBy", endpoint);
  if (!Array.isArray(params.fileChanges) || params.fileChanges.length === 0) {
    throw makeInputError("fileChanges must be a non-empty array.", endpoint);
  }
  const requestedCounts = new Map<string, number>();
  const serializedChanges: JsonRecord[] = params.fileChanges.map((change) => {
    const validPath = validateVfsPath(change.path, endpoint);
    requestedCounts.set(validPath, (requestedCounts.get(validPath) ?? 0) + 1);
    if (!Number.isSafeInteger(change.baseSeq)) {
      throw makeInputError(`Invalid baseSeq for ${validPath}: must be a safe integer.`, endpoint);
    }
    const isDeleted = Boolean(change.deleted);
    const contentB64 =
      isDeleted || change.content === undefined
        ? ""
        : Buffer.from(
            change.content.buffer,
            change.content.byteOffset,
            change.content.byteLength,
          ).toString("base64");
    return {
      path: validPath,
      content: contentB64,
      deleted: isDeleted,
      base_seq: change.baseSeq,
    };
  });
  const agentId = nonEmptyString(params.agentId);
  const body: JsonRecord = {
    filesystem_id: scope.filesystemId,
    space_id: scope.spaceId,
    file_changes: serializedChanges,
    modified_by: modifiedBy,
    ...(agentId ? { agent_id: agentId } : {}),
  };
  const raw = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  if (raw.skipped_files !== undefined) {
    if (!Array.isArray(raw.skipped_files)) {
      throw makeConflictError("VFS commit response contained a malformed skipped_files field.", endpoint);
    }
    if (raw.skipped_files.length > 0) {
      const parts: string[] = [];
      const skippedCounts = new Map<string, number>();
      let malformed = false;
      for (const item of raw.skipped_files) {
        if (!isRecord(item)) {
          malformed = true;
          parts.push("unknown entry");
          continue;
        }
        const rawPath = asRawString(item.path);
        if (!rawPath) {
          malformed = true;
        } else {
          skippedCounts.set(rawPath, (skippedCounts.get(rawPath) ?? 0) + 1);
        }
        const p = sanitizeErrorSnippet(rawPath ?? "unknown");
        const r = sanitizeErrorSnippet(asRawString(item.reason) ?? "skipped");
        parts.push(`${p} (${r})`);
      }
      const detail = sanitizeErrorSnippet(parts.join(", "));
      const message = `VFS commit skipped ${raw.skipped_files.length} file(s): ${detail}`;
      const allSkipped =
        !malformed &&
        requestedCounts.size > 0 &&
        skippedCounts.size === requestedCounts.size &&
        [...requestedCounts].every(([reqPath, reqCount]) => skippedCounts.get(reqPath) === reqCount);
      if (allSkipped) {
        throw new CosmosApiError({
          message,
          status: 409,
          code: "MUTATION_REJECTED",
          retryable: false,
          endpoint,
        });
      }
      throw makeConflictError(message, endpoint);
    }
  }
  const newSeq = parseProtoInt64(raw.new_seq);
  return newSeq !== undefined ? { newSeq } : {};
}

// 7. POST /cloud-agents/vfs/ensure-file-identity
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

// 8. POST /cloud-agents/vfs/resolve-file-identity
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

// 9. POST /cloud-agents/vfs/list-comments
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
  const raw = await transport.postJson(endpoint, body, { maxRetries: MAX_READ_RETRIES, signal: params.signal });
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

// 10. POST /cloud-agents/vfs/append-comment
export async function appendVfsComment(
  transport: CosmosTransport,
  params: CosmosVfsAppendCommentParams,
): Promise<{ event: CosmosVfsCommentEvent }> {
  const endpoint = `${VFS_BASE}/append-comment`;
  const requireTarget =
    params.event.kind === VFS_COMMENT_KIND.CREATED ||
    params.event.kind === VFS_COMMENT_KIND.EDITED;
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
  return { event: parseCommentEvent(raw.event, endpoint) };
}

// Zero-dependency protobuf wire helpers for download-files frames.
function readVarintBigInt(
  bytes: Uint8Array,
  offset: number,
  end: number,
  endpoint: string,
): { value: bigint; nextOffset: number } {
  let result = 0n;
  let shift = 0n;
  for (let i = 0; i < 10; i += 1) {
    if (offset >= end) {
      throw makeInvalidResponseError(`Truncated protobuf varint in ${endpoint}.`, 502, endpoint);
    }
    const byte = bytes[offset];
    if (byte === undefined) {
      throw makeInvalidResponseError(`Truncated protobuf varint in ${endpoint}.`, 502, endpoint);
    }
    offset += 1;
    if (i === 9 && byte > 1) {
      throw makeInvalidResponseError(`Overflowing protobuf varint in ${endpoint}.`, 502, endpoint);
    }
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result, nextOffset: offset };
    }
    shift += 7n;
  }
  throw makeInvalidResponseError(`Unterminated protobuf varint in ${endpoint}.`, 502, endpoint);
}

function readVarintSafe(
  bytes: Uint8Array,
  offset: number,
  end: number,
  endpoint: string,
): { value: number; nextOffset: number } {
  const { value, nextOffset } = readVarintBigInt(bytes, offset, end, endpoint);
  if (value > MAX_SAFE_BIGINT) {
    throw makeInvalidResponseError(`Protobuf varint exceeds safe integer range in ${endpoint}.`, 502, endpoint);
  }
  return { value: Number(value), nextOffset };
}

function readLengthDelimited(
  bytes: Uint8Array,
  offset: number,
  end: number,
  endpoint: string,
): { slice: Uint8Array; nextOffset: number } {
  const { value: len, nextOffset } = readVarintSafe(bytes, offset, end, endpoint);
  if (len > end - nextOffset) {
    throw makeInvalidResponseError(`Truncated protobuf length-delimited field in ${endpoint}.`, 502, endpoint);
  }
  return { slice: bytes.subarray(nextOffset, nextOffset + len), nextOffset: nextOffset + len };
}

function skipUnknownField(
  bytes: Uint8Array,
  offset: number,
  end: number,
  wireType: number,
  endpoint: string,
): number {
  if (wireType === 0) {
    return readVarintBigInt(bytes, offset, end, endpoint).nextOffset;
  }
  if (wireType === 1) {
    if (end - offset < 8) {
      throw makeInvalidResponseError(`Truncated protobuf 64-bit field in ${endpoint}.`, 502, endpoint);
    }
    return offset + 8;
  }
  if (wireType === 2) {
    return readLengthDelimited(bytes, offset, end, endpoint).nextOffset;
  }
  if (wireType === 5) {
    if (end - offset < 4) {
      throw makeInvalidResponseError(`Truncated protobuf 32-bit field in ${endpoint}.`, 502, endpoint);
    }
    return offset + 4;
  }
  throw makeInvalidResponseError(`Unsupported protobuf wire type ${wireType} in ${endpoint}.`, 502, endpoint);
}

function readTag(
  bytes: Uint8Array,
  offset: number,
  end: number,
  endpoint: string,
): { fieldNumber: number; wireType: number; nextOffset: number } {
  const { value: tag, nextOffset } = readVarintSafe(bytes, offset, end, endpoint);
  const fieldNumber = Math.floor(tag / 8);
  const wireType = tag & 7;
  if (fieldNumber === 0) {
    throw makeInvalidResponseError(`Invalid protobuf field number 0 in ${endpoint}.`, 502, endpoint);
  }
  return { fieldNumber, wireType, nextOffset };
}

function decodeFileHeaderSubmessage(
  msg: Uint8Array,
  endpoint: string,
): { seq: number; size: number } {
  let offset = 0;
  let seq = 0;
  let size = 0;
  while (offset < msg.byteLength) {
    const tag = readTag(msg, offset, msg.byteLength, endpoint);
    offset = tag.nextOffset;
    if (tag.fieldNumber === 1) {
      if (tag.wireType !== 0) {
        throw makeInvalidResponseError(`Invalid wire type for file.seq in ${endpoint}.`, 502, endpoint);
      }
      const res = readVarintSafe(msg, offset, msg.byteLength, endpoint);
      seq = res.value;
      offset = res.nextOffset;
    } else if (tag.fieldNumber === 2) {
      if (tag.wireType !== 0) {
        throw makeInvalidResponseError(`Invalid wire type for file.size in ${endpoint}.`, 502, endpoint);
      }
      const res = readVarintSafe(msg, offset, msg.byteLength, endpoint);
      size = res.value;
      offset = res.nextOffset;
    } else {
      offset = skipUnknownField(msg, offset, msg.byteLength, tag.wireType, endpoint);
    }
  }
  return { seq, size };
}

function decodeChunkSubmessage(
  msg: Uint8Array,
  endpoint: string,
): { offset: number; content: Uint8Array } {
  let pos = 0;
  let chunkOffset = 0;
  let content: Uint8Array = new Uint8Array(0);
  while (pos < msg.byteLength) {
    const tag = readTag(msg, pos, msg.byteLength, endpoint);
    pos = tag.nextOffset;
    if (tag.fieldNumber === 1) {
      if (tag.wireType !== 0) {
        throw makeInvalidResponseError(`Invalid wire type for chunk.offset in ${endpoint}.`, 502, endpoint);
      }
      const res = readVarintSafe(msg, pos, msg.byteLength, endpoint);
      chunkOffset = res.value;
      pos = res.nextOffset;
    } else if (tag.fieldNumber === 2) {
      if (tag.wireType !== 2) {
        throw makeInvalidResponseError(`Invalid wire type for chunk.content in ${endpoint}.`, 502, endpoint);
      }
      const res = readLengthDelimited(msg, pos, msg.byteLength, endpoint);
      content = res.slice;
      pos = res.nextOffset;
    } else {
      pos = skipUnknownField(msg, pos, msg.byteLength, tag.wireType, endpoint);
    }
  }
  return { offset: chunkOffset, content };
}

function decodeFileCompleteSubmessage(msg: Uint8Array, endpoint: string): Uint8Array {
  let pos = 0;
  let sha256: Uint8Array = new Uint8Array(0);
  while (pos < msg.byteLength) {
    const tag = readTag(msg, pos, msg.byteLength, endpoint);
    pos = tag.nextOffset;
    if (tag.fieldNumber === 1) {
      if (tag.wireType !== 2) {
        throw makeInvalidResponseError(`Invalid wire type for file_complete.sha256 in ${endpoint}.`, 502, endpoint);
      }
      const res = readLengthDelimited(msg, pos, msg.byteLength, endpoint);
      sha256 = res.slice;
      pos = res.nextOffset;
    } else {
      pos = skipUnknownField(msg, pos, msg.byteLength, tag.wireType, endpoint);
    }
  }
  return sha256;
}

function decodeBatchCompleteSubmessage(msg: Uint8Array, endpoint: string): number {
  let pos = 0;
  let fileCount = 0;
  while (pos < msg.byteLength) {
    const tag = readTag(msg, pos, msg.byteLength, endpoint);
    pos = tag.nextOffset;
    if (tag.fieldNumber === 1) {
      if (tag.wireType !== 0) {
        throw makeInvalidResponseError(`Invalid wire type for batch_complete.file_count in ${endpoint}.`, 502, endpoint);
      }
      const res = readVarintSafe(msg, pos, msg.byteLength, endpoint);
      fileCount = res.value;
      pos = res.nextOffset;
    } else {
      pos = skipUnknownField(msg, pos, msg.byteLength, tag.wireType, endpoint);
    }
  }
  return fileCount;
}

export function decodeVfsDownloadStream(
  bytes: Uint8Array,
  requested: readonly CosmosVfsDownloadSelector[],
  maxTotalBytes: number,
): CosmosVfsDownloadedFile[] {
  const endpoint = `${VFS_BASE}/download-files`;
  if (requested.length < 1 || requested.length > MAX_DOWNLOAD_SELECTORS) {
    throw makeInputError(`files selector count must be between 1 and ${MAX_DOWNLOAD_SELECTORS}.`, endpoint);
  }
  if (!Number.isSafeInteger(maxTotalBytes) || maxTotalBytes < 0) {
    throw makeInputError("maxTotalBytes must be a non-negative safe integer.", endpoint);
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let cursor = 0;
  let expectedFileIndex = 0;
  let totalDeclaredBytes = 0;
  let batchComplete = false;
  let active:
    | {
        fileIndex: number;
        seq: number;
        size: number;
        chunks: Uint8Array[];
        receivedBytes: number;
      }
    | undefined;
  const results: CosmosVfsDownloadedFile[] = [];

  while (cursor < bytes.byteLength) {
    if (batchComplete) {
      throw makeInvalidResponseError(`Unexpected trailing bytes after batch_complete in ${endpoint}.`, 502, endpoint);
    }
    if (bytes.byteLength - cursor < 4) {
      throw makeInvalidResponseError(`Truncated frame length prefix in ${endpoint}.`, 502, endpoint);
    }
    const frameLen = view.getUint32(cursor, false);
    cursor += 4;
    if (frameLen === 0 || frameLen > MAX_VFS_FRAME_BYTES) {
      throw makeInvalidResponseError(
        `Invalid frame length ${frameLen} (expected 1..${MAX_VFS_FRAME_BYTES}) in ${endpoint}.`,
        502,
        endpoint,
      );
    }
    if (bytes.byteLength - cursor < frameLen) {
      throw makeInvalidResponseError(`Truncated frame payload in ${endpoint}.`, 502, endpoint);
    }
    const frameEnd = cursor + frameLen;
    let fileIndex = 0;
    let kind: "file" | "chunk" | "file_complete" | "batch_complete" | undefined;
    let payload: Uint8Array = new Uint8Array(0);

    while (cursor < frameEnd) {
      const tag = readTag(bytes, cursor, frameEnd, endpoint);
      cursor = tag.nextOffset;
      if (tag.fieldNumber === 1) {
        if (tag.wireType !== 0) {
          throw makeInvalidResponseError(`Invalid wire type for file_index in ${endpoint}.`, 502, endpoint);
        }
        const res = readVarintSafe(bytes, cursor, frameEnd, endpoint);
        fileIndex = res.value;
        cursor = res.nextOffset;
      } else if (tag.fieldNumber >= 2 && tag.fieldNumber <= 5) {
        if (tag.wireType !== 2) {
          throw makeInvalidResponseError(`Invalid wire type for frame payload field ${tag.fieldNumber} in ${endpoint}.`, 502, endpoint);
        }
        if (kind !== undefined) {
          throw makeInvalidResponseError(`Frame contained multiple payload variants in ${endpoint}.`, 502, endpoint);
        }
        const res = readLengthDelimited(bytes, cursor, frameEnd, endpoint);
        payload = res.slice;
        cursor = res.nextOffset;
        kind =
          tag.fieldNumber === 2
            ? "file"
            : tag.fieldNumber === 3
              ? "chunk"
              : tag.fieldNumber === 4
                ? "file_complete"
                : "batch_complete";
      } else {
        cursor = skipUnknownField(bytes, cursor, frameEnd, tag.wireType, endpoint);
      }
    }

    if (kind === undefined) {
      throw makeInvalidResponseError(`Frame missing payload variant in ${endpoint}.`, 502, endpoint);
    }

    if (kind === "file") {
      if (active) {
        throw makeInvalidResponseError(`Received file header before previous file_complete in ${endpoint}.`, 502, endpoint);
      }
      if (fileIndex !== expectedFileIndex || expectedFileIndex >= requested.length) {
        throw makeInvalidResponseError(
          `Unexpected file_index ${fileIndex} (expected ${expectedFileIndex}) in ${endpoint}.`,
          502,
          endpoint,
        );
      }
      const selector = requested[fileIndex];
      const header = decodeFileHeaderSubmessage(payload, endpoint);
      if (!Number.isSafeInteger(header.seq) || header.seq <= 0) {
        throw makeInvalidResponseError(`Invalid file seq ${header.seq} in ${endpoint}.`, 502, endpoint);
      }
      if (selector && "path" in selector && selector.seq !== undefined && header.seq !== selector.seq) {
        throw makeInvalidResponseError(
          `File seq mismatch for ${selector.path}: expected ${selector.seq}, got ${header.seq}.`,
          502,
          endpoint,
        );
      }
      if (!Number.isSafeInteger(header.size) || header.size < 0) {
        throw makeInvalidResponseError(`Invalid file size ${header.size} in ${endpoint}.`, 502, endpoint);
      }
      if (header.size > maxTotalBytes - totalDeclaredBytes) {
        throw makeInvalidResponseError(`Download stream exceeded maxTotalBytes (${maxTotalBytes}).`, 502, endpoint);
      }
      totalDeclaredBytes += header.size;
      active = { fileIndex, seq: header.seq, size: header.size, chunks: [], receivedBytes: 0 };
    } else if (kind === "chunk") {
      if (!active) {
        throw makeInvalidResponseError(`Received chunk without active file header in ${endpoint}.`, 502, endpoint);
      }
      if (fileIndex !== active.fileIndex) {
        throw makeInvalidResponseError(
          `Chunk file_index ${fileIndex} did not match active file ${active.fileIndex} in ${endpoint}.`,
          502,
          endpoint,
        );
      }
      const chunk = decodeChunkSubmessage(payload, endpoint);
      if (chunk.content.byteLength === 0 || chunk.content.byteLength > VFS_UPLOAD_CHUNK_BYTES) {
        throw makeInvalidResponseError(
          `Invalid chunk length ${chunk.content.byteLength} (expected 1..${VFS_UPLOAD_CHUNK_BYTES}) in ${endpoint}.`,
          502,
          endpoint,
        );
      }
      if (chunk.offset !== active.receivedBytes) {
        throw makeInvalidResponseError(
          `Non-contiguous chunk offset ${chunk.offset} (expected ${active.receivedBytes}) in ${endpoint}.`,
          502,
          endpoint,
        );
      }
      if (chunk.content.byteLength > active.size - active.receivedBytes) {
        throw makeInvalidResponseError(`Chunk overflows declared file size ${active.size} in ${endpoint}.`, 502, endpoint);
      }
      active.chunks.push(chunk.content);
      active.receivedBytes += chunk.content.byteLength;
    } else if (kind === "file_complete") {
      if (!active) {
        throw makeInvalidResponseError(`Received file_complete without active file header in ${endpoint}.`, 502, endpoint);
      }
      if (fileIndex !== active.fileIndex) {
        throw makeInvalidResponseError(
          `file_complete file_index ${fileIndex} did not match active file ${active.fileIndex} in ${endpoint}.`,
          502,
          endpoint,
        );
      }
      if (active.receivedBytes !== active.size) {
        throw makeInvalidResponseError(
          `Incomplete file bytes: received ${active.receivedBytes}, declared ${active.size} in ${endpoint}.`,
          502,
          endpoint,
        );
      }
      const expectedSha256 = decodeFileCompleteSubmessage(payload, endpoint);
      if (expectedSha256.byteLength !== 32) {
        throw makeInvalidResponseError(`Invalid file_complete sha256 length (${expectedSha256.byteLength}) in ${endpoint}.`, 502, endpoint);
      }
      const assembled = new Uint8Array(active.size);
      let writeOffset = 0;
      for (const chunk of active.chunks) {
        assembled.set(chunk, writeOffset);
        writeOffset += chunk.byteLength;
      }
      const actualDigest = createHash("sha256").update(assembled).digest();
      if (!timingSafeEqual(actualDigest, expectedSha256)) {
        throw makeInvalidResponseError(`SHA-256 verification failed for downloaded file index ${active.fileIndex}.`, 502, endpoint);
      }
      const selector = requested[active.fileIndex];
      results.push({
        fileIndex: active.fileIndex,
        ...(selector && "path" in selector
          ? { path: selector.path }
          : selector
            ? { fileId: selector.fileId }
            : {}),
        seq: active.seq,
        size: active.size,
        sha256Hex: actualDigest.toString("hex"),
        content: assembled,
      });
      active = undefined;
      expectedFileIndex += 1;
    } else {
      if (active) {
        throw makeInvalidResponseError(`Received batch_complete before active file_complete in ${endpoint}.`, 502, endpoint);
      }
      const fileCount = decodeBatchCompleteSubmessage(payload, endpoint);
      if (fileCount !== requested.length || expectedFileIndex !== requested.length) {
        throw makeInvalidResponseError(
          `batch_complete file_count mismatch: got ${fileCount} (received ${expectedFileIndex}, expected ${requested.length}).`,
          502,
          endpoint,
        );
      }
      batchComplete = true;
    }
  }

  if (active) {
    throw makeInvalidResponseError(`Download stream truncated before file_complete in ${endpoint}.`, 502, endpoint);
  }
  if (!batchComplete) {
    throw makeInvalidResponseError(`Download stream truncated before batch_complete in ${endpoint}.`, 502, endpoint);
  }
  return results;
}

// 11. POST /cloud-agents/vfs/download-files
export async function downloadVfsFiles(
  transport: CosmosTransport,
  params: {
    filesystemId?: string;
    spaceId?: string;
    files: readonly CosmosVfsDownloadSelector[];
    maxBytes?: number;
    timeoutMs?: number;
    signal?: AbortSignal;
  },
): Promise<CosmosVfsDownloadedFile[]> {
  const endpoint = `${VFS_BASE}/download-files`;
  const postRaw = requirePostRaw(transport, endpoint);
  if (!Array.isArray(params.files) || params.files.length < 1 || params.files.length > MAX_DOWNLOAD_SELECTORS) {
    throw makeInputError(`files must contain between 1 and ${MAX_DOWNLOAD_SELECTORS} selectors.`, endpoint);
  }
  const maxBytes = params.maxBytes ?? MAX_VFS_BINARY_READ_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw makeInputError("maxBytes must be a non-negative safe integer.", endpoint);
  }

  let hasFileId = false;
  let hasPath = false;
  const validatedSelectors: CosmosVfsDownloadSelector[] = [];
  const wireFiles: JsonRecord[] = [];
  for (const selector of params.files) {
    if ("fileId" in selector) {
      hasFileId = true;
      const fileId = requireNonEmptyString(selector.fileId, "fileId", endpoint);
      validatedSelectors.push({ fileId });
      wireFiles.push({ file_id: fileId });
    } else {
      hasPath = true;
      const validPath = validateVfsPath(selector.path, endpoint);
      if (selector.seq !== undefined && (!Number.isSafeInteger(selector.seq) || selector.seq <= 0)) {
        throw makeInputError(`Invalid seq for download selector ${validPath}: must be a positive safe integer.`, endpoint);
      }
      const timestamp = selector.timestamp !== undefined ? requireNonEmptyString(selector.timestamp, "timestamp", endpoint) : undefined;
      validatedSelectors.push({
        path: validPath,
        ...(selector.seq !== undefined ? { seq: selector.seq } : {}),
        ...(timestamp !== undefined ? { timestamp } : {}),
      });
      wireFiles.push({
        path: validPath,
        ...(selector.seq !== undefined ? { seq: selector.seq } : {}),
        ...(timestamp !== undefined ? { timestamp } : {}),
      });
    }
  }

  if (hasFileId && hasPath) {
    throw makeInputError("Cannot mix fileId and path selectors in a single download request.", endpoint);
  }

  let filesystemId = "";
  let spaceId = "";
  if (hasFileId) {
    if (nonEmptyString(params.filesystemId) || nonEmptyString(params.spaceId)) {
      throw makeInputError("Cannot specify filesystemId or spaceId with fileId selectors.", endpoint);
    }
  } else {
    if (!params.filesystemId) {
      throw makeInputError("filesystemId is required for path selectors.", endpoint);
    }
    const scope = validateVfsScope({ filesystemId: params.filesystemId, spaceId: params.spaceId }, endpoint);
    filesystemId = scope.filesystemId;
    spaceId = scope.spaceId;
  }

  const raw = await postRaw(
    endpoint,
    JSON.stringify({ filesystem_id: filesystemId, space_id: spaceId, files: wireFiles }),
    {
      contentType: "application/json",
      accept: VFS_DOWNLOAD_MIME,
      timeoutMs: params.timeoutMs ?? VFS_TRANSFER_TIMEOUT_MS,
      maxRetries: MAX_READ_RETRIES,
      maxResponseBytes: maxBytes + Math.ceil(maxBytes / 128) + 64 * 1024,
      signal: params.signal,
    },
  );
  const mediaType = raw.contentType.split(";")[0]?.trim().toLowerCase() ?? "";
  if (mediaType !== VFS_DOWNLOAD_MIME) {
    throw makeInvalidResponseError(
      `Unexpected content-type from ${endpoint} (expected ${VFS_DOWNLOAD_MIME}).`,
      502,
      endpoint,
    );
  }
  return decodeVfsDownloadStream(raw.bytes, validatedSelectors, maxBytes);
}

// 12. POST /cloud-agents/vfs/upload-file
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
  const postRaw = requirePostRaw(transport, endpoint);
  const scope = validateVfsScope(params, endpoint);
  const validPath = validateVfsPath(params.path, endpoint);
  if (!Number.isSafeInteger(params.baseSeq) || (params.baseSeq !== -1 && params.baseSeq <= 0)) {
    throw makeInputError("baseSeq must be -1 (new file) or a positive safe integer (0 is rejected).", endpoint);
  }
  const modifiedBy = requireNonEmptyString(params.modifiedBy, "modifiedBy", endpoint);
  const maxBytes = params.maxBytes ?? MAX_VFS_BINARY_READ_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw makeInputError("maxBytes must be a non-negative safe integer.", endpoint);
  }
  if (params.bytes.byteLength > maxBytes) {
    throw makeInputError(`Upload payload (${params.bytes.byteLength} bytes) exceeds limit (${maxBytes} bytes).`, endpoint);
  }
  const requestId = nonEmptyString(params.requestId) ?? randomUUID();

  const header: JsonRecord = {
    filesystem_id: scope.filesystemId,
    space_id: scope.spaceId,
    path: validPath,
    base_seq: params.baseSeq,
    request_id: requestId,
    declared_size: params.bytes.byteLength,
    modified_by: modifiedBy,
    agent_id: params.agentId ?? "",
  };
  const headerBytes = Buffer.from(JSON.stringify(header), "utf8");
  const prefix = new Uint8Array(4);
  new DataView(prefix.buffer).setUint32(0, headerBytes.byteLength, false);
  const payloadBytes = params.bytes;

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(prefix);
      controller.enqueue(new Uint8Array(headerBytes.buffer, headerBytes.byteOffset, headerBytes.byteLength));
      for (let offset = 0; offset < payloadBytes.byteLength; offset += VFS_UPLOAD_CHUNK_BYTES) {
        controller.enqueue(
          payloadBytes.subarray(offset, Math.min(offset + VFS_UPLOAD_CHUNK_BYTES, payloadBytes.byteLength)),
        );
      }
      controller.close();
    },
  });

  let raw: CosmosRawResponse;
  try {
    raw = await postRaw(endpoint, stream, {
      contentType: VFS_UPLOAD_MIME,
      duplex: "half",
      maxRetries: 0,
      timeoutMs: params.timeoutMs ?? VFS_TRANSFER_TIMEOUT_MS,
      signal: params.signal,
    });
  } catch (err) {
    if (err instanceof CosmosApiError && err.status === 400) {
      throw new CosmosApiError({
        message: "Cosmos VFS upload rejected; baseSeq may be stale, re-read the file and retry.",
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

  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(raw.bytes).toString("utf8"));
  } catch {
    throw makeInvalidResponseError(`Invalid JSON response from ${endpoint}.`, 502, endpoint);
  }
  if (!isRecord(parsed)) {
    throw makeInvalidResponseError(`Expected JSON object response from ${endpoint}.`, 502, endpoint);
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
    throw makeInvalidResponseError(`SHA-256 verification failed for uploaded file ${validPath}.`, 502, endpoint);
  }
  return {
    fileId,
    seq,
    size,
    sha256Hex: localDigest.toString("hex"),
  };
}

// KB 1. POST /cloud-agents/kb/manifest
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

// KB 2. POST /cloud-agents/kb/sync
export async function fetchKbSyncSnapshot(
  transport: CosmosTransport,
  opts?: { signal?: AbortSignal },
): Promise<CosmosKbSnapshot> {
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
    throw makeInvalidResponseError(`Malformed KB sync response: "files" must be an array (${endpoint}).`, 502, endpoint);
  }
  if (typeof raw.version !== "string") {
    throw makeInvalidResponseError(`Malformed KB sync response: "version" must be a string (${endpoint}).`, 502, endpoint);
  }
  const seen = new Set<string>();
  const liveFiles = new Set<string>();
  const liveDirs = new Set<string>();
  const files: CosmosKbFileEntry[] = [];
  let nonDeletedCount = 0;
  let totalBytes = 0;
  for (const [index, entry] of raw.files.entries()) {
    const entryLabel = `files[${index}]`;
    if (!isRecord(entry)) {
      throw makeInvalidResponseError(`Malformed KB sync entry ${entryLabel} in ${endpoint}.`, 502, endpoint);
    }
    if (typeof entry.path !== "string") {
      throw makeInvalidResponseError(`Malformed KB sync entry path for ${entryLabel} in ${endpoint}.`, 502, endpoint);
    }
    let validPath: string;
    try {
      validPath = validateVfsPath(entry.path, endpoint, { allowInvisibleChars: true });
    } catch (err) {
      throw makeInvalidResponseError(
        err instanceof Error ? `${entryLabel}: ${err.message}` : `Invalid KB sync path for ${entryLabel} (${endpoint}).`,
        502,
        endpoint,
      );
    }
    if (seen.has(validPath)) {
      throw makeInvalidResponseError(`Duplicate KB sync path for ${entryLabel} in ${endpoint}.`, 502, endpoint);
    }
    seen.add(validPath);
    if (entry.deleted !== undefined && typeof entry.deleted !== "boolean") {
      throw makeInvalidResponseError(`Malformed KB sync deleted flag for ${entryLabel} in ${endpoint}.`, 502, endpoint);
    }
    if (entry.deleted === true) {
      if (entry.content !== undefined) {
        if (typeof entry.content !== "string") {
          throw makeInvalidResponseError(`Malformed KB sync content for ${entryLabel} in ${endpoint}.`, 502, endpoint);
        }
        decodeBase64Strict(entry.content, entryLabel, endpoint);
      }
      files.push({ path: validPath, deleted: true, content: new Uint8Array(0), sizeBytes: 0 });
      continue;
    }
    assertSafeKbSyncRelativePath(validPath, entryLabel, endpoint, "response");
    if (liveDirs.has(validPath)) {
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
      if (liveFiles.has(prefix)) {
        throw makeInvalidResponseError(
          `KB sync path collision at ${entryLabel} in ${endpoint}: conflicts with a parent file path.`,
          502,
          endpoint,
        );
      }
      liveDirs.add(prefix);
    }
    liveFiles.add(validPath);
    if (typeof entry.content !== "string") {
      throw makeInvalidResponseError(`Malformed KB sync content for ${entryLabel} in ${endpoint}.`, 502, endpoint);
    }
    const decoded = decodeBase64Strict(entry.content, entryLabel, endpoint);
    nonDeletedCount += 1;
    if (nonDeletedCount > MAX_KB_SYNC_FILES) {
      throw makeInvalidResponseError(`KB sync exceeded MAX_KB_SYNC_FILES (${MAX_KB_SYNC_FILES}).`, 502, endpoint);
    }
    if (decoded.byteLength > MAX_KB_SYNC_TOTAL_BYTES - totalBytes) {
      throw makeInvalidResponseError(`KB sync exceeded MAX_KB_SYNC_TOTAL_BYTES (${MAX_KB_SYNC_TOTAL_BYTES}).`, 502, endpoint);
    }
    totalBytes += decoded.byteLength;
    files.push({ path: validPath, deleted: false, content: decoded, sizeBytes: decoded.byteLength });
  }
  return { version: raw.version, files, nonDeletedCount, totalBytes };
}

function isStrictlyInside(candidate: string, root: string): boolean {
  const rel = path.relative(root, candidate);
  return rel.length > 0 && !rel.startsWith("..") && !path.isAbsolute(rel);
}

function isErrnoCode(err: unknown, code: string): boolean {
  return err instanceof Error && "code" in err && (err as NodeJS.ErrnoException).code === code;
}

function safeRealpathIfExists(p: string): string | undefined {
  try {
    return realpathSync(p);
  } catch (err) {
    if (isErrnoCode(err, "ENOENT")) return undefined;
    throw err;
  }
}

function assertSafeKbSyncRelativePath(
  validPath: string,
  label: string,
  endpoint: string,
  errorKind: "response" | "input",
): void {
  const throwErr = (message: string): never => {
    throw errorKind === "response"
      ? makeInvalidResponseError(message, 502, endpoint)
      : makeInputError(message, endpoint);
  };
  if (validPath === KB_STATE_FILE || validPath.startsWith(`${KB_STATE_FILE}/`)) {
    throwErr(`KB sync contains reserved path at ${label} in ${endpoint}.`);
  }
  if (SINGLE_LINE_DISALLOWED_RE.test(validPath)) {
    throwErr(
      `KB sync path contains disallowed control, bidi, line-separator, or invisible format characters at ${label} in ${endpoint}.`,
    );
  }
  if (validPath.split("/").some((segment) => segment.startsWith("."))) {
    throwErr(`KB sync path contains disallowed dot-segment at ${label} in ${endpoint}.`);
  }
}

export function validateKbTargetDir(
  targetDir: string,
  options?: { allowedRoot?: string; restrictToRoot?: boolean },
): string {
  const endpoint = "/cloud-agents/kb/sync";
  if (typeof targetDir !== "string" || targetDir.trim().length === 0 || SINGLE_LINE_DISALLOWED_RE.test(targetDir)) {
    throw makeInputError(
      "Invalid KB targetDir: must be a non-empty single-line path without control or invisible characters.",
      endpoint,
    );
  }
  const resolved = path.resolve(targetDir);
  const homeResolved = path.resolve(os.homedir());
  const homeReal = safeRealpathIfExists(homeResolved) ?? homeResolved;
  const fsRoot = path.parse(resolved).root;
  if (resolved === fsRoot || resolved === homeResolved || resolved === homeReal) {
    throw makeInputError("Refusing to sync KB directly into filesystem root or home directory.", endpoint);
  }

  let rootReal: string | undefined;
  if (options?.restrictToRoot) {
    if (!options.allowedRoot || options.allowedRoot.trim().length === 0) {
      throw makeInputError("KB sync requires a non-empty allowedRoot when restricted to root.", endpoint);
    }
    try {
      rootReal = realpathSync(options.allowedRoot);
    } catch {
      throw makeInputError("KB sync allowedRoot does not exist or cannot be resolved.", endpoint);
    }
    if (resolved === rootReal || !isStrictlyInside(resolved, rootReal)) {
      throw makeInputError("KB targetDir must be strictly inside allowedRoot.", endpoint);
    }
    if (path.relative(rootReal, resolved).split(path.sep).some((seg) => seg.startsWith("."))) {
      throw makeInputError("KB targetDir must not contain dot-directory segments under allowedRoot.", endpoint);
    }
  }

  // Inspect target itself without following a symlink leaf.
  let targetStat: Stats | undefined;
  try {
    targetStat = lstatSync(resolved);
  } catch (err) {
    if (!isErrnoCode(err, "ENOENT")) throw err;
  }
  if (targetStat) {
    if (targetStat.isSymbolicLink() || !targetStat.isDirectory()) {
      throw makeInputError("KB targetDir must be a real directory (not a symlink or file).", endpoint);
    }
  }

  // Parent must exist and be a real directory without escaping allowedRoot.
  const parentDir = path.dirname(resolved);
  let parentReal: string;
  try {
    const parentStat = lstatSync(parentDir);
    if (!parentStat.isDirectory() && !parentStat.isSymbolicLink()) {
      throw makeInputError("KB targetDir parent must be an existing directory.", endpoint);
    }
    parentReal = realpathSync(parentDir);
  } catch (err) {
    if (err instanceof CosmosApiError) throw err;
    throw makeInputError("KB targetDir parent directory does not exist or cannot be resolved.", endpoint);
  }
  const effectiveTarget = path.join(parentReal, path.basename(resolved));
  const effectiveRoot = path.parse(effectiveTarget).root;
  if (effectiveTarget === effectiveRoot || effectiveTarget === homeResolved || effectiveTarget === homeReal) {
    throw makeInputError("Refusing to sync KB directly into filesystem root or home directory.", endpoint);
  }
  if (rootReal !== undefined) {
    if (effectiveTarget === rootReal || !isStrictlyInside(effectiveTarget, rootReal)) {
      throw makeInputError("KB targetDir escapes allowedRoot via symlink.", endpoint);
    }
    if (path.relative(rootReal, effectiveTarget).split(path.sep).some((seg) => seg.startsWith("."))) {
      throw makeInputError("KB targetDir must not resolve into dot-directory segments under allowedRoot.", endpoint);
    }
  }

  if (targetStat) {
    const entries = readdirSync(effectiveTarget);
    if (entries.length > 0) {
      const statePath = path.join(effectiveTarget, KB_STATE_FILE);
      let stateRaw: string;
      try {
        const stateStat = lstatSync(statePath);
        if (stateStat.isSymbolicLink() || !stateStat.isFile()) {
          throw makeInputError(`Non-empty KB targetDir must contain a regular ${KB_STATE_FILE} marker.`, endpoint);
        }
        stateRaw = readFileSync(statePath, "utf8");
      } catch (err) {
        if (err instanceof CosmosApiError) throw err;
        throw makeInputError(`Non-empty KB targetDir is missing a valid ${KB_STATE_FILE} marker.`, endpoint);
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(stateRaw);
      } catch {
        throw makeInputError(`KB targetDir ${KB_STATE_FILE} marker is not valid JSON.`, endpoint);
      }
      if (!isRecord(parsed) || typeof parsed.version !== "string") {
        throw makeInputError(`KB targetDir ${KB_STATE_FILE} marker must be a JSON object with a string version.`, endpoint);
      }
    }
  }

  return effectiveTarget;
}

export function listLocalKbRemovals(targetDir: string, snapshot: CosmosKbSnapshot): string[] {
  const resolved = path.resolve(targetDir);
  let rootStat: Stats;
  try {
    rootStat = lstatSync(resolved);
  } catch (err) {
    if (isErrnoCode(err, "ENOENT")) return [];
    throw err;
  }
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) return [];

  const keep = new Set<string>();
  for (const file of snapshot.files) {
    if (!file.deleted) keep.add(file.path);
  }

  const removals: string[] = [];
  const stack: string[] = [resolved];
  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) continue;
    const entries = readdirSync(current);
    for (const name of entries) {
      const fullPath = path.join(current, name);
      const entryStat = lstatSync(fullPath);
      if (!entryStat.isSymbolicLink() && entryStat.isDirectory()) {
        stack.push(fullPath);
        continue;
      }
      const rel = path.relative(resolved, fullPath).split(path.sep).join("/");
      if (rel === KB_STATE_FILE) continue;
      if (!keep.has(rel)) removals.push(rel);
    }
  }
  removals.sort();
  return removals;
}

function writeFileNoFollow(filePath: string, data: Uint8Array): void {
  const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW;
  const fd = openSync(filePath, flags, 0o600);
  try {
    let offset = 0;
    while (offset < data.byteLength) {
      const written = writeSync(fd, data, offset, data.byteLength - offset);
      if (written <= 0) {
        throw new Error(`Short write while staging ${filePath}.`);
      }
      offset += written;
    }
  } finally {
    closeSync(fd);
  }
}

export function applyKbSnapshotToDir(params: ApplyKbSnapshotParams): CosmosKbLocalSyncResult {
  const endpoint = "/cloud-agents/kb/sync";
  const resolvedTarget = validateKbTargetDir(params.targetDir, {
    allowedRoot: params.allowedRoot,
    restrictToRoot: params.restrictToRoot,
  });
  if (resolvedTarget !== params.targetDir) {
    throw makeConflictError(
      "KB targetDir changed since approval; re-run sync to re-approve the new target.",
      endpoint,
      true,
    );
  }

  const nonDeleted: CosmosKbFileEntry[] = [];
  const seen = new Set<string>();
  let totalBytes = 0;
  for (const entry of params.snapshot.files) {
    const validPath = validateVfsPath(entry.path, endpoint, { allowInvisibleChars: true });
    const displayPath = sanitizeErrorSnippet(validPath) || "(hidden)";
    if (seen.has(validPath)) {
      throw makeInputError(`Duplicate KB snapshot path "${displayPath}".`, endpoint);
    }
    seen.add(validPath);
    if (entry.deleted === true) continue;
    assertSafeKbSyncRelativePath(validPath, `"${displayPath}"`, endpoint, "input");
    if (nonDeleted.length >= MAX_KB_SYNC_FILES) {
      throw makeInputError(`KB snapshot exceeds MAX_KB_SYNC_FILES (${MAX_KB_SYNC_FILES}).`, endpoint);
    }
    if (entry.content.byteLength > MAX_KB_SYNC_TOTAL_BYTES - totalBytes) {
      throw makeInputError(`KB snapshot exceeds MAX_KB_SYNC_TOTAL_BYTES (${MAX_KB_SYNC_TOTAL_BYTES}).`, endpoint);
    }
    totalBytes += entry.content.byteLength;
    nonDeleted.push(entry);
  }

  if (params.snapshot.nonDeletedCount === 0 || nonDeleted.length === 0) {
    return {
      published: false,
      reason: "remote snapshot has no files; local copy left unchanged",
      filesWritten: 0,
      localFilesRemoved: 0,
    };
  }

  let targetExists = false;
  try {
    lstatSync(resolvedTarget);
    targetExists = true;
  } catch (err) {
    if (!isErrnoCode(err, "ENOENT")) throw err;
  }

  const parentDir = path.dirname(resolvedTarget);
  const stagingDir = path.join(parentDir, `.kb-stage-${randomUUID()}`);
  const backupDir = path.join(parentDir, `.kb-backup-${randomUUID()}`);
  mkdirSync(stagingDir, { mode: 0o700 });

  let filesWritten = 0;
  let localFilesRemoved = 0;
  try {
    const stagingReal = realpathSync(stagingDir);
    for (const entry of nonDeleted) {
      const destPath = path.join(stagingReal, ...entry.path.split("/"));
      const destParent = path.dirname(destPath);
      mkdirSync(destParent, { recursive: true, mode: 0o700 });
      const destParentReal = realpathSync(destParent);
      if (destParentReal !== stagingReal && !isStrictlyInside(destParentReal, stagingReal)) {
        throw makeInputError(`KB staging path escaped staging directory for "${sanitizeErrorSnippet(entry.path) || "(hidden)"}".`, endpoint);
      }
      writeFileNoFollow(path.join(destParentReal, path.basename(destPath)), entry.content);
      filesWritten += 1;
    }
    const stateJson = JSON.stringify({
      version: params.snapshot.version,
      fileCount: filesWritten,
      totalBytes,
      syncedAt: new Date().toISOString(),
    });
    writeFileNoFollow(path.join(stagingReal, KB_STATE_FILE), Buffer.from(stateJson, "utf8"));

    const approvedSet = new Set(params.approvedRemovals);
    const currentRemovals = targetExists ? listLocalKbRemovals(resolvedTarget, params.snapshot) : [];
    const unapproved = currentRemovals.filter((rel) => !approvedSet.has(rel));
    if (unapproved.length > 0) {
      throw makeConflictError(
        `KB sync aborted: ${unapproved.length} unapproved local file removal(s) appeared after approval.`,
        endpoint,
        true,
      );
    }
    localFilesRemoved = currentRemovals.length;

    if (targetExists) {
      renameSync(resolvedTarget, backupDir);
      try {
        renameSync(stagingDir, resolvedTarget);
      } catch (swapErr) {
        try {
          renameSync(backupDir, resolvedTarget);
        } catch {
          throw new Error(
            `KB swap failed and rollback failed; previous contents remain in backup directory "${backupDir}".`,
            { cause: swapErr },
          );
        }
        throw swapErr;
      }
      try {
        rmSync(backupDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup after committed swap.
      }
    } else {
      renameSync(stagingDir, resolvedTarget);
    }
  } catch (err) {
    try {
      rmSync(stagingDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup of abandoned staging directory.
    }
    throw err;
  }

  return {
    published: true,
    version: params.snapshot.version,
    targetDir: resolvedTarget,
    filesWritten,
    localFilesRemoved,
  };
}
