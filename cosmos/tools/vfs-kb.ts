/**
 * @module cosmos/tools/vfs-kb
 * VFS read/write/comment/versioning, KB preview/sync, and LLM local file upload
 * tool registrations.
 *
 * Layer boundary: acyclic over `client/vfs-kb`, `format`, `mutations/vfs-kb`,
 * `tools-shared`, `types/vfs-kb`, and `uploads` (no runtime import of `client.ts`,
 * `tools.ts`, or `ui.ts`).
 */

import { realpath } from "node:fs/promises";
import path from "node:path";

import {
  fetchKbSyncPreview,
  fetchVfsChanges,
  fetchVfsContent,
  getKbManifest,
  listVfsComments,
  listVfsFileVersions,
  listVfsVersionedFiles,
  readVfsFileVersion,
  resolveVfsFileIdentity,
  resolveVfsTarget,
  validateVfsPath,
  validateVfsPathPrefix,
  validateVfsScope,
} from "../client/vfs-kb.ts";
import {
  APPROVAL_PAYLOAD_CAP_NOTE,
  UNTRUSTED_KB_PREVIEW_HEADER,
  UNTRUSTED_VFS_COMMENTS_HEADER,
  UNTRUSTED_VFS_TEXT_HEADER,
  formatUntrustedKbPreview,
  formatUntrustedVfsComments,
  formatUntrustedVfsText,
} from "../format.ts";
import {
  parseUploadLocalFileMutationInput,
  parseVfsWriteMutationInput,
  syncKbMutationSpec,
  uploadLocalFileMutationSpec,
  vfsWriteMutationSpec,
  type SyncKbMutationInput,
  type UploadLocalFileMutationResult,
  type VfsWriteMutationResult,
} from "../mutations/vfs-kb.ts";
import {
  SINGLE_LINE_SCHEMA_PATTERN,
  VFS_PATH_ALTERED_NOTE,
  boundedUrl,
  budgetedFramedPayload,
  budgetedListPayload,
  cleanAckField,
  cleanId,
  cleanMetadata,
  cleanNextPageTokenField,
  cleanVfsPathField,
  makeErrorResult,
  makeJsonResult,
  readOptionalBoolean,
  readOptionalString,
  renderWithinBudget,
  singleLineIdSchema,
  validateOptionalId,
  validateRequiredId,
  type BudgetedReadPayload,
  type CosmosReadToolHandlerArgs,
  type CosmosToolResult,
  type CosmosToolsApiLike,
  type CosmosTypeBoxBuilderLike,
} from "../tools-shared.ts";
import {
  MAX_VFS_LLM_READ_CHARS,
  MAX_VFS_PATH_CHARS,
  type CosmosKbLocalSyncResult,
  type CosmosVfsScope,
} from "../types/vfs-kb.ts";
import { LLM_UPLOAD_SECRET_DENYLIST_NOTE } from "../uploads.ts";
import type { CosmosOpsToolsDeps } from "./ops.ts";

const MAX_KB_PREVIEW_ITEMS = 200;

function resolveTargetDirAgainstCwd(
  rawTargetDir: string,
  rawCwd: string,
  allowedRoot: string,
): string {
  if (rawTargetDir.trim().length === 0) {
    throw new Error("Invalid targetDir: must be a non-empty path.");
  }
  if (!path.isAbsolute(rawTargetDir)) {
    return path.resolve(allowedRoot, rawTargetDir);
  }
  const normalizedCwd = path.resolve(rawCwd);
  const cwdPrefix = normalizedCwd.endsWith(path.sep)
    ? normalizedCwd
    : `${normalizedCwd}${path.sep}`;
  if (rawTargetDir.startsWith(cwdPrefix)) {
    return `${allowedRoot}${path.sep}${rawTargetDir.slice(cwdPrefix.length)}`;
  }
  return rawTargetDir;
}

async function parseSyncKbInput(
  params: Record<string, unknown>,
  ctx: { readonly cwd?: string },
): Promise<SyncKbMutationInput> {
  const rawTargetDir = readOptionalString(params, "targetDir");
  if (rawTargetDir === undefined) {
    throw new Error("Invalid targetDir: must be a non-empty string.");
  }
  if (typeof ctx.cwd !== "string" || ctx.cwd.trim().length === 0) {
    throw new Error("Blocked cosmos_sync_kb: working directory (cwd) is unavailable.");
  }
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- canonicalizing ctx.cwd before strict root containment checks
  const allowedRoot = await realpath(ctx.cwd);
  return {
    candidateDir: resolveTargetDirAgainstCwd(rawTargetDir, ctx.cwd, allowedRoot),
    rootPolicy: { kind: "confined", allowedRoot },
  };
}

async function handleVfsResolveIdentity({
  params,
  signal,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  const fileId = validateRequiredId(params.fileId, "fileId");
  const res = await resolveVfsFileIdentity(transport, { fileId, signal });
  const currentPath = cleanVfsPathField(res.currentPath);
  return budgetedFramedPayload(() => ({
    untrustedContentLabel: UNTRUSTED_VFS_TEXT_HEADER,
    filesystemId: cleanId(res.filesystemId) ?? "",
    spaceId: cleanId(res.spaceId) ?? "",
    ownerUserId: cleanId(res.ownerUserId) ?? "",
    currentPath: currentPath.path,
    ...(currentPath.pathAltered ? { pathAltered: true as const, note: VFS_PATH_ALTERED_NOTE } : {}),
    deleted: res.deleted,
    callerUserId: cleanId(res.callerUserId) ?? "",
  }));
}

async function handleVfsReadContent({
  params,
  signal,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  const target = resolveVfsTarget(
    {
      fileId: params.fileId,
      filesystemId: params.filesystemId,
      spaceId: params.spaceId,
      path: params.path,
    },
    { requirePathOrFileId: true },
  );
  const res =
    target.mode === "file_id"
      ? await fetchVfsContent(transport, { fileId: target.fileId ?? "", signal })
      : await fetchVfsContent(transport, {
          filesystemId: target.filesystemId,
          spaceId: target.spaceId,
          paths: [target.path ?? ""],
          signal,
        });
  const anyPathAltered = res.files.some(
    (file) => cleanVfsPathField(file.path).pathAltered === true,
  );
  return budgetedListPayload(
    {
      untrustedContentLabel: UNTRUSTED_VFS_TEXT_HEADER,
      ...(anyPathAltered ? { note: VFS_PATH_ALTERED_NOTE } : {}),
    },
    "files",
    res.files,
    (file, remaining) =>
      renderWithinBudget(MAX_VFS_LLM_READ_CHARS, remaining, (budget) => {
        const pathInfo = cleanVfsPathField(file.path);
        const fileId = cleanId(file.fileId);
        const formatted = formatUntrustedVfsText(file.content, {
          path: pathInfo.path,
          fileId,
          maxChars: budget,
        });
        return {
          path: pathInfo.path,
          ...(pathInfo.pathAltered ? { pathAltered: true as const } : {}),
          ...(fileId !== undefined ? { fileId } : {}),
          seq: file.seq,
          contentText: formatted.text,
          truncated: formatted.truncated,
          binary: formatted.binary,
        };
      }),
  );
}

async function handleVfsComments({
  params,
  signal,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  const target = resolveVfsTarget({
    fileId: params.fileId,
    filesystemId: params.filesystemId,
    spaceId: params.spaceId,
    path: params.path,
  });
  const pageToken = validateOptionalId(params.pageToken, "pageToken");
  const res = await listVfsComments(transport, {
    ...(target.mode === "file_id"
      ? { fileId: target.fileId }
      : { filesystemId: target.filesystemId, spaceId: target.spaceId, path: target.path }),
    pageToken,
    signal,
  });
  const pageTokenField = cleanNextPageTokenField(res.nextPageToken);
  return budgetedFramedPayload((budget) => ({
    untrustedContentLabel: UNTRUSTED_VFS_COMMENTS_HEADER,
    count: res.events.length,
    commentsText: formatUntrustedVfsComments(res.events, Math.min(MAX_VFS_LLM_READ_CHARS, budget)),
    ...pageTokenField,
  }));
}

async function handleVfsList(
  scope: CosmosVfsScope,
  { params, signal, transport }: CosmosReadToolHandlerArgs,
): Promise<BudgetedReadPayload> {
  const includeDeleted = readOptionalBoolean(params, "includeDeleted") === true;
  const versioned = readOptionalBoolean(params, "versioned") === true;
  const rawPrefix = readOptionalString(params, "pathPrefix");
  const pathPrefix = rawPrefix !== undefined ? validateVfsPathPrefix(rawPrefix) : undefined;
  const pageToken = validateOptionalId(params.pageToken, "pageToken");

  if (includeDeleted || versioned) {
    const res = await listVfsVersionedFiles(transport, {
      filesystemId: scope.filesystemId,
      spaceId: scope.spaceId,
      includeDeleted,
      pageToken,
      pathPrefix,
      signal,
    });
    const anyPathAltered = res.files.some(
      (file) => cleanVfsPathField(file.path).pathAltered === true,
    );
    return budgetedListPayload(
      {
        untrustedContentLabel: UNTRUSTED_VFS_TEXT_HEADER,
        ...cleanNextPageTokenField(res.nextPageToken),
        ...(anyPathAltered ? { note: VFS_PATH_ALTERED_NOTE } : {}),
      },
      "files",
      res.files,
      (file) => ({
        ...cleanVfsPathField(file.path),
        versionCount: file.versionCount,
        latestTimestamp: cleanMetadata(file.latestTimestamp) ?? "",
        ...(file.deleted !== undefined ? { deleted: file.deleted } : {}),
      }),
    );
  }

  const afterSeq = params.afterSeq === undefined ? 0 : params.afterSeq;
  if (typeof afterSeq !== "number" || !Number.isSafeInteger(afterSeq) || afterSeq < 0) {
    throw new Error("Invalid afterSeq: expected a non-negative safe integer.");
  }
  const res = await fetchVfsChanges(transport, {
    filesystemId: scope.filesystemId,
    spaceId: scope.spaceId,
    afterSeq,
    pathPrefix,
    signal,
  });
  const anyPathAltered = res.changes.some(
    (change) => cleanVfsPathField(change.path).pathAltered === true,
  );
  return budgetedListPayload(
    {
      untrustedContentLabel: UNTRUSTED_VFS_TEXT_HEADER,
      latestSeq: res.latestSeq,
      ...(anyPathAltered ? { note: VFS_PATH_ALTERED_NOTE } : {}),
    },
    "changes",
    res.changes,
    (change) => ({
      ...cleanVfsPathField(change.path),
      seq: change.seq,
      size: change.size,
      ...(change.mtime !== undefined ? { mtime: cleanMetadata(change.mtime) } : {}),
      ...(change.deleted !== undefined ? { deleted: change.deleted } : {}),
    }),
  );
}

async function handleVfsListVersions(
  scope: CosmosVfsScope,
  { params, signal, transport }: CosmosReadToolHandlerArgs,
): Promise<BudgetedReadPayload> {
  const rawPath = readOptionalString(params, "path");
  if (rawPath === undefined) throw new Error("Invalid path: required for list_versions.");
  const validPath = validateVfsPath(rawPath);
  const pathInfo = cleanVfsPathField(validPath);
  const pageToken = validateOptionalId(params.pageToken, "pageToken");
  const res = await listVfsFileVersions(transport, {
    filesystemId: scope.filesystemId,
    spaceId: scope.spaceId,
    path: validPath,
    pageToken,
    signal,
  });
  return budgetedListPayload(
    {
      untrustedContentLabel: UNTRUSTED_VFS_TEXT_HEADER,
      ...pathInfo,
      ...(pathInfo.pathAltered ? { note: VFS_PATH_ALTERED_NOTE } : {}),
      ...cleanNextPageTokenField(res.nextPageToken),
    },
    "versions",
    res.versions,
    (version) => ({
      timestamp: cleanMetadata(version.timestamp) ?? "",
      seq: version.seq,
      size: version.size,
      ...(version.deleted !== undefined ? { deleted: version.deleted } : {}),
      ...(version.modifiedBy !== undefined
        ? { modifiedBy: cleanMetadata(version.modifiedBy) }
        : {}),
      ...(version.modifiedByUserId !== undefined
        ? { modifiedByUserId: cleanId(version.modifiedByUserId) }
        : {}),
      ...(version.modifiedByUserName !== undefined
        ? { modifiedByUserName: cleanMetadata(version.modifiedByUserName) }
        : {}),
      ...(version.agentId !== undefined ? { agentId: cleanId(version.agentId) } : {}),
    }),
  );
}

async function handleVfsReadVersion(
  scope: CosmosVfsScope,
  { params, signal, transport }: CosmosReadToolHandlerArgs,
): Promise<BudgetedReadPayload> {
  const rawPath = readOptionalString(params, "path");
  if (rawPath === undefined) throw new Error("Invalid path: required for read_version.");
  const validPath = validateVfsPath(rawPath);
  const timestamp = validateRequiredId(params.timestamp, "timestamp");
  let seq: number | undefined;
  if (params.seq !== undefined) {
    if (typeof params.seq !== "number" || !Number.isSafeInteger(params.seq) || params.seq <= 0) {
      throw new Error("Invalid seq: expected a positive safe integer.");
    }
    seq = params.seq;
  }
  const res = await readVfsFileVersion(transport, {
    filesystemId: scope.filesystemId,
    spaceId: scope.spaceId,
    path: validPath,
    timestamp,
    seq,
    signal,
  });
  const pathInfo = cleanVfsPathField(validPath);
  const modifiedBy = cleanMetadata(res.modifiedBy);
  return budgetedFramedPayload((budget) => {
    const formatted = formatUntrustedVfsText(res.content, {
      path: pathInfo.path,
      maxChars: Math.min(MAX_VFS_LLM_READ_CHARS, budget),
    });
    return {
      untrustedContentLabel: UNTRUSTED_VFS_TEXT_HEADER,
      ...pathInfo,
      ...(pathInfo.pathAltered ? { note: VFS_PATH_ALTERED_NOTE } : {}),
      seq: res.seq,
      size: res.size,
      ...(modifiedBy !== undefined ? { modifiedBy } : {}),
      contentText: formatted.text,
      truncated: formatted.truncated,
      binary: formatted.binary,
    };
  });
}

async function handleVfsRead(args: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  const action = args.params.action;
  if (action === "resolve_identity") return handleVfsResolveIdentity(args);
  if (action === "read") return handleVfsReadContent(args);
  if (action === "comments") return handleVfsComments(args);

  const scope = validateVfsScope({
    filesystemId: validateRequiredId(args.params.filesystemId, "filesystemId"),
    spaceId: validateOptionalId(args.params.spaceId, "spaceId"),
  });
  if (action === "list") return handleVfsList(scope, args);
  if (action === "list_versions") return handleVfsListVersions(scope, args);
  if (action === "read_version") return handleVfsReadVersion(scope, args);
  throw new Error(
    "Invalid action: expected one of list, list_versions, read, read_version, comments, resolve_identity.",
  );
}

async function handleKbInspect({
  params,
  signal,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  if (params.action === "manifest") {
    const manifest = await getKbManifest(transport, { signal });
    return budgetedFramedPayload(() => ({
      untrustedContentLabel: UNTRUSTED_KB_PREVIEW_HEADER,
      version: cleanMetadata(manifest.version) ?? "",
      sha256: cleanId(manifest.sha256) ?? "",
    }));
  }
  if (params.action === "preview_sync") {
    const snapshot = await fetchKbSyncPreview(transport, { signal });
    const version = cleanMetadata(snapshot.version) ?? "";
    return budgetedFramedPayload((budget) => {
      const formatted = formatUntrustedKbPreview(snapshot, {
        maxChars: Math.min(MAX_VFS_LLM_READ_CHARS, budget),
        maxItems: MAX_KB_PREVIEW_ITEMS,
      });
      return {
        untrustedContentLabel: UNTRUSTED_KB_PREVIEW_HEADER,
        version,
        nonDeletedCount: snapshot.nonDeletedCount,
        deletedCount: snapshot.files.length - snapshot.nonDeletedCount,
        totalFiles: snapshot.files.length,
        totalBytes: snapshot.totalBytes,
        previewTruncated: formatted.truncated,
        omittedFilesCount: formatted.omittedCount,
        preview: formatted.text,
      };
    });
  }
  throw new Error('Invalid action: expected "manifest" or "preview_sync".');
}

function presentVfsWriteResult(result: VfsWriteMutationResult): CosmosToolResult {
  if (result.action === "commit_text") {
    const pathInfo = cleanVfsPathField(result.path);
    return makeJsonResult(
      budgetedFramedPayload(() => ({
        action: result.action,
        scope: cleanMetadata(result.scopeLabel) ?? "",
        ...pathInfo,
        ...(pathInfo.pathAltered ? { note: VFS_PATH_ALTERED_NOTE } : {}),
        ...cleanAckField("fileId", result.result.fileId ?? ""),
        seq: result.result.seq,
        size: result.result.size,
        ...cleanAckField("sha256Hex", result.result.sha256Hex ?? ""),
      })),
    );
  }
  if (result.action === "ensure_identity") {
    const pathInfo = cleanVfsPathField(result.path);
    const currentPathInfo = cleanVfsPathField(result.identity.currentPath);
    return makeJsonResult(
      budgetedFramedPayload(() => ({
        action: result.action,
        scope: cleanMetadata(result.scopeLabel) ?? "",
        ...pathInfo,
        ...(pathInfo.pathAltered || currentPathInfo.pathAltered
          ? { note: VFS_PATH_ALTERED_NOTE }
          : {}),
        identity: {
          ...cleanAckField("fileId", result.identity.fileId ?? ""),
          ...cleanAckField("currentPath", result.identity.currentPath),
          ...(currentPathInfo.pathAltered ? { pathAltered: true as const } : {}),
          ...(result.identity.webAppBaseUrl !== undefined
            ? { webAppBaseUrl: boundedUrl(result.identity.webAppBaseUrl) }
            : {}),
          ...cleanAckField("appPathPrefix", result.identity.appPathPrefix),
        },
      })),
    );
  }
  return makeJsonResult(
    budgetedFramedPayload(() => ({
      action: result.action,
      scope: cleanMetadata(result.scopeLabel, 120) ?? "",
      ...(result.event.eventId && (cleanId(result.event.eventId) ?? "").length > 0
        ? cleanAckField("eventId", result.event.eventId)
        : {}),
      ...(result.event.commentId && (cleanId(result.event.commentId) ?? "").length > 0
        ? cleanAckField("commentId", result.event.commentId)
        : {}),
      ...(result.event.createdAt && (cleanId(result.event.createdAt) ?? "").length > 0
        ? cleanAckField("createdAt", result.event.createdAt)
        : {}),
    })),
  );
}

function presentSyncKbResult(result: CosmosKbLocalSyncResult): CosmosToolResult {
  if (!result.published) {
    return makeErrorResult(result.reason);
  }
  return makeJsonResult(
    budgetedFramedPayload(() => ({
      published: true,
      ...cleanAckField("version", result.version ?? ""),
      targetDir: cleanMetadata(result.targetDir) ?? "",
      filesWritten: result.filesWritten,
      localFilesRemoved: result.localFilesRemoved,
      ...(result.restoredFromBackupPath !== undefined
        ? { restoredFromBackupPath: cleanMetadata(result.restoredFromBackupPath) ?? "" }
        : {}),
      ...(result.backupCleanupWarning !== undefined
        ? { backupCleanupWarning: cleanMetadata(result.backupCleanupWarning) ?? "" }
        : {}),
    })),
  );
}

function presentUploadResult(result: UploadLocalFileMutationResult): CosmosToolResult {
  if (result.target === "hosted_artifact") {
    const { artifact } = result;
    return makeJsonResult(
      budgetedFramedPayload(() => ({
        target: result.target,
        relativePath: cleanMetadata(result.relativePath) ?? "",
        sizeBytes: result.sizeBytes,
        mediaType: cleanMetadata(result.mediaType) ?? "",
        ...cleanAckField("sha256Hex", result.sha256Hex),
        artifact: {
          ...cleanAckField("hostedArtifactId", artifact.hostedArtifactId ?? ""),
          visibility: artifact.visibility,
          mediaType: cleanMetadata(artifact.mediaType) ?? "",
          sizeBytes: artifact.sizeBytes,
          ...cleanAckField("sha256Hex", artifact.sha256Hex ?? ""),
          ...(artifact.label !== undefined ? { label: cleanMetadata(artifact.label) } : {}),
          ...cleanAckField("ownerUserId", artifact.ownerUserId),
          canonicalUrl: boundedUrl(artifact.canonicalUrl),
          ...(artifact.createdAt !== undefined
            ? { createdAt: cleanMetadata(artifact.createdAt) }
            : {}),
          ...(artifact.expiresAt !== undefined
            ? { expiresAt: cleanMetadata(artifact.expiresAt) }
            : {}),
        },
        ...(result.agentId ? cleanAckField("agentId", result.agentId) : {}),
      })),
    );
  }
  const pathInfo = cleanVfsPathField(result.vfsPath);
  return makeJsonResult(
    budgetedFramedPayload(() => ({
      target: result.target,
      relativePath: cleanMetadata(result.relativePath) ?? "",
      sizeBytes: result.sizeBytes,
      mediaType: cleanMetadata(result.mediaType) ?? "",
      scope: cleanMetadata(result.scopeLabel) ?? "",
      vfsPath: pathInfo.path,
      ...(pathInfo.pathAltered ? { pathAltered: true as const, note: VFS_PATH_ALTERED_NOTE } : {}),
      ...cleanAckField("fileId", result.uploaded.fileId ?? ""),
      seq: result.uploaded.seq,
      size: result.uploaded.size,
      ...cleanAckField("sha256Hex", result.uploaded.sha256Hex ?? ""),
    })),
  );
}

interface VfsKbSchemas<TSchema> {
  readonly idSchema: (description: string) => TSchema;
  readonly vfsPathSchema: (description: string) => TSchema;
  readonly filesystemIdSchema: TSchema;
}

function buildVfsReadParameters<TSchema, TObject extends TSchema>(
  Type: CosmosTypeBoxBuilderLike<TSchema, TObject>,
  s: VfsKbSchemas<TSchema>,
): TObject {
  return Type.Object(
    {
      action: Type.Union(
        [
          Type.Literal("list"),
          Type.Literal("list_versions"),
          Type.Literal("read"),
          Type.Literal("read_version"),
          Type.Literal("comments"),
          Type.Literal("resolve_identity"),
        ],
        { description: "Read operation to perform on the VFS." },
      ),
      filesystemId: Type.Optional(s.filesystemIdSchema),
      spaceId: Type.Optional(s.idSchema('Space ID (required when filesystemId is "space").')),
      path: Type.Optional(s.vfsPathSchema("POSIX relative VFS file path.")),
      pathPrefix: Type.Optional(
        s.vfsPathSchema("Optional POSIX relative path prefix filter for list."),
      ),
      fileId: Type.Optional(s.idSchema("Opaque VFS file ID.")),
      afterSeq: Type.Optional(
        Type.Number({
          minimum: 0,
          description: "Fetch changes after this sequence number (list).",
        }),
      ),
      includeDeleted: Type.Optional(
        Type.Boolean({ description: "List versioned files including deleted entries (list)." }),
      ),
      versioned: Type.Optional(
        Type.Boolean({ description: "Use list-versioned-files endpoint (list)." }),
      ),
      pageToken: Type.Optional(s.idSchema("Optional pagination token.")),
      timestamp: Type.Optional(s.idSchema("Version timestamp (read_version).")),
      seq: Type.Optional(
        Type.Number({
          minimum: 1,
          description: "Optional version sequence number (read_version).",
        }),
      ),
    },
    { additionalProperties: false },
  );
}

function buildVfsWriteParameters<TSchema, TObject extends TSchema>(
  Type: CosmosTypeBoxBuilderLike<TSchema, TObject>,
  s: VfsKbSchemas<TSchema>,
): TObject {
  return Type.Object(
    {
      action: Type.Union(
        [
          Type.Literal("commit_text"),
          Type.Literal("ensure_identity"),
          Type.Literal("append_comment"),
        ],
        { description: "VFS write action to perform." },
      ),
      filesystemId: Type.Optional(s.filesystemIdSchema),
      spaceId: Type.Optional(s.idSchema('Space ID (required when filesystemId is "space").')),
      path: Type.Optional(s.vfsPathSchema("POSIX relative VFS file path.")),
      content: Type.Optional(Type.String({ description: "UTF-8 text content for commit_text." })),
      baseSeq: Type.Optional(
        Type.Number({
          description:
            "Base sequence number (-1 for new file, or positive integer > 0; 0 is rejected).",
        }),
      ),
      fileId: Type.Optional(s.idSchema("Opaque VFS file ID (append_comment).")),
      kind: Type.Optional(
        Type.Number({
          minimum: 1,
          maximum: 7,
          description:
            "Comment event kind: 1=CREATED, 2=EDITED, 3=RESOLVED, 5=REANCHORED, 6=REOPENED, 7=REACTION (4=DELETED is rejected).",
        }),
      ),
      commentId: Type.Optional(s.idSchema("Target comment ID (required for kinds 2, 3, 5, 6, 7).")),
      parentId: Type.Optional(s.idSchema("Parent comment ID for threaded replies (kind 1).")),
      body: Type.Optional(Type.String({ description: "Comment body text." })),
      anchorJson: Type.Optional(
        Type.String({ description: "Optional JSON object string for comment anchor metadata." }),
      ),
      reactionEmoji: Type.Optional(s.idSchema("Emoji string for reaction (kind 7).")),
      reactionOp: Type.Optional(
        Type.Union([Type.Literal(1), Type.Literal(2)], {
          description: "Reaction op for kind 7: 1=ADD, 2=REMOVE.",
        }),
      ),
    },
    { additionalProperties: false },
  );
}

function buildUploadParameters<TSchema, TObject extends TSchema>(
  Type: CosmosTypeBoxBuilderLike<TSchema, TObject>,
  s: VfsKbSchemas<TSchema>,
): TObject {
  return Type.Object(
    {
      filePath: s.idSchema("Local file path inside ctx.cwd (symlinks and secret paths blocked)."),
      target: Type.Union([Type.Literal("hosted_artifact"), Type.Literal("vfs")], {
        description: "Upload destination.",
      }),
      agentId: Type.Optional(
        s.idSchema("Optional cloud session agent ID label (hosted_artifact only)."),
      ),
      filesystemId: Type.Optional(s.filesystemIdSchema),
      spaceId: Type.Optional(
        s.idSchema('Space ID (required when target is "vfs" and filesystemId is "space").'),
      ),
      vfsPath: Type.Optional(
        s.vfsPathSchema('POSIX relative destination path (required when target is "vfs").'),
      ),
      baseSeq: Type.Optional(
        Type.Number({
          description:
            'Base sequence number for target "vfs" (-1 for new file or > 0; 0 is rejected).',
        }),
      ),
    },
    { additionalProperties: false },
  );
}

/** Registers VFS, KB, and local file upload tools with confined root resolution and untrusted payload framing. */
export function registerCosmosVfsKbTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: Pick<CosmosOpsToolsDeps<TSchema, TObject>, "registerReadTool" | "registerMutatingTool">,
): void {
  const { Type } = pi.typebox;
  const s: VfsKbSchemas<TSchema> = {
    idSchema: (description: string) => singleLineIdSchema(Type, description),
    vfsPathSchema: (description: string) =>
      Type.String({
        minLength: 1,
        maxLength: MAX_VFS_PATH_CHARS,
        pattern: SINGLE_LINE_SCHEMA_PATTERN,
        description,
      }),
    filesystemIdSchema: Type.String({
      minLength: 1,
      pattern: SINGLE_LINE_SCHEMA_PATTERN,
      description: 'VFS filesystem scope: "user", "org" (or "tenant"), or "space".',
    }),
  };

  deps.registerReadTool({
    name: "cosmos_vfs_read",
    label: "Cosmos: VFS Read",
    description:
      "Inspect Augment Cosmos VFS files, version history, comments, and file identities (content and comments are returned framed as untrusted data).",
    parameters: buildVfsReadParameters(Type, s),
    handler: handleVfsRead,
  });

  deps.registerMutatingTool({
    name: "cosmos_vfs_write",
    label: "Cosmos: VFS Write",
    description: `Write text to a Cosmos VFS file, ensure a stable file identity, or append a non-delete comment event (requires interactive TUI one-shot approval). ${APPROVAL_PAYLOAD_CAP_NOTE} Use cosmos_delete_resource for vfs_file or vfs_comment deletions.`,
    parameters: buildVfsWriteParameters(Type, s),
    spec: vfsWriteMutationSpec,
    parseInput: ({ params }) => parseVfsWriteMutationInput(params),
    presentResult: ({ result }) => presentVfsWriteResult(result),
  });

  deps.registerReadTool({
    name: "cosmos_kb_inspect",
    label: "Cosmos: Inspect Knowledge Base",
    description:
      "Inspect the Augment Cosmos Knowledge Base manifest or preview a KB sync snapshot (file list framed as untrusted data).",
    parameters: Type.Object(
      {
        action: Type.Union([Type.Literal("manifest"), Type.Literal("preview_sync")], {
          description: "KB inspection action.",
        }),
      },
      { additionalProperties: false },
    ),
    handler: handleKbInspect,
  });

  deps.registerMutatingTool({
    name: "cosmos_sync_kb",
    label: "Cosmos: Sync Knowledge Base",
    description:
      "Sync the remote Augment Cosmos Knowledge Base into a directory strictly inside ctx.cwd (opt-in; requires enableInfraNetworkTools and interactive TUI one-shot approval).",
    parameters: Type.Object(
      {
        targetDir: s.idSchema(
          "Target directory strictly inside ctx.cwd (must be new, empty, or contain a valid .kb-state marker).",
        ),
      },
      { additionalProperties: false },
    ),
    spec: syncKbMutationSpec,
    parseInput: ({ params, ctx }) => parseSyncKbInput(params, ctx),
    presentResult: ({ result }) => presentSyncKbResult(result),
  });

  deps.registerMutatingTool({
    name: "cosmos_upload_local_file",
    label: "Cosmos: Upload Local File",
    description: `Upload a local file inside ctx.cwd to a Cosmos hosted artifact or VFS path (opt-in; requires enableLocalFileUploadTool and interactive TUI one-shot approval). ${LLM_UPLOAD_SECRET_DENYLIST_NOTE}`,
    parameters: buildUploadParameters(Type, s),
    spec: uploadLocalFileMutationSpec,
    parseInput: ({ params, ctx }) => parseUploadLocalFileMutationInput(params, ctx.cwd),
    presentResult: ({ result }) => presentUploadResult(result),
  });
}
