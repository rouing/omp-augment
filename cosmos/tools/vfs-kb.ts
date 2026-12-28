// Acyclic VFS, KB, and LLM local file upload tool registrations.
// Imports only leaf modules (no runtime import of client.ts, tools.ts, or ui.ts).

import { createHash } from "node:crypto";
import { realpath } from "node:fs/promises";
import path from "node:path";

import {
  applyKbSnapshotToDir,
  formatVfsScopeLabel,
  listLocalKbRemovals,
  resolveVfsTarget,
  validateKbTargetDir,
  validateVfsPath,
  validateVfsPathPrefix,
  validateVfsScope,
} from "../client/vfs-kb.ts";
import {
  APPROVAL_PAYLOAD_CAP_NOTE,
  UNTRUSTED_KB_PREVIEW_HEADER,
  UNTRUSTED_VFS_COMMENTS_HEADER,
  UNTRUSTED_VFS_TEXT_HEADER,
  buildActionApprovalPrompt,
  cleanOneLine,
  formatUntrustedKbPreview,
  formatUntrustedVfsComments,
  formatUntrustedVfsText,
  type ApprovalPromptField,
} from "../format.ts";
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
  formatErrorMessage,
  makeErrorResult,
  makeJsonResult,
  readOptionalBoolean,
  readOptionalString,
  renderWithinBudget,
  validateOptionalId,
  validateRequiredId,
  type CosmosToolsApiLike,
} from "../tools-shared.ts";
import {
  MAX_VFS_BINARY_READ_BYTES,
  MAX_VFS_LLM_READ_CHARS,
  MAX_VFS_PATH_CHARS,
  VFS_COMMENT_KIND,
  VFS_REACTION_OP,
  type CosmosVfsCommentInput,
  type CosmosVfsReactionOp,
} from "../types/vfs-kb.ts";
import {
  LLM_UPLOAD_SECRET_DENYLIST_NOTE,
  readLocalFileForLlmUpload,
  uploadHostedBytes,
  type CosmosArtifactClientLike,
} from "../uploads.ts";
import type { CosmosOpsToolsDeps } from "./ops.ts";

const UPLOAD_VISIBILITY_DISCLOSURE =
  "Anyone with the link may be able to open these files. Tenant-only links are not supported.";

function parseVfsBaseSeq(raw: unknown, defaultValue: number): number {
  if (raw === undefined) return defaultValue;
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || (raw !== -1 && raw <= 0)) {
    throw new Error("Invalid baseSeq: expected -1 (new file) or a positive safe integer (0 is rejected).");
  }
  return raw;
}

function parseAnchorJson(raw: unknown): Record<string, unknown> | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new Error("Invalid anchorJson: expected a non-empty JSON object string.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Invalid anchorJson: must be valid JSON.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid anchorJson: expected a JSON object.");
  }
  return parsed as Record<string, unknown>;
}

function describeNonDeleteCommentAction(
  kind: number,
  parentId: string | undefined,
  reactionOp: CosmosVfsReactionOp | undefined,
): string {
  switch (kind) {
    case VFS_COMMENT_KIND.CREATED:
      return parentId ? "Reply to VFS comment" : "Create VFS comment";
    case VFS_COMMENT_KIND.EDITED:
      return "Edit VFS comment";
    case VFS_COMMENT_KIND.RESOLVED:
      return "Resolve VFS comment";
    case VFS_COMMENT_KIND.REANCHORED:
      return "Reanchor VFS comment";
    case VFS_COMMENT_KIND.REOPENED:
      return "Reopen VFS comment";
    case VFS_COMMENT_KIND.REACTION:
      return reactionOp === VFS_REACTION_OP.REMOVE ? "Remove VFS reaction" : "Add VFS reaction";
    default:
      throw new Error(`Invalid comment kind: ${String(kind)}.`);
  }
}

function resolveTargetDirAgainstCwd(rawTargetDir: string, rawCwd: string, allowedRoot: string): string {
  if (typeof rawTargetDir !== "string" || rawTargetDir.trim().length === 0) {
    throw new Error("Invalid targetDir: must be a non-empty path.");
  }
  if (!path.isAbsolute(rawTargetDir)) {
    return path.resolve(allowedRoot, rawTargetDir);
  }
  const normalizedCwd = path.resolve(rawCwd);
  const cwdPrefix = normalizedCwd.endsWith(path.sep) ? normalizedCwd : `${normalizedCwd}${path.sep}`;
  if (rawTargetDir.startsWith(cwdPrefix)) {
    return `${allowedRoot}${path.sep}${rawTargetDir.slice(cwdPrefix.length)}`;
  }
  return rawTargetDir;
}

export function registerCosmosVfsKbTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: Pick<CosmosOpsToolsDeps<TSchema, TObject>, "registerReadTool" | "registerMutatingTool">,
): void {
  const { Type } = pi.typebox;
  const singleLineIdSchema = (description: string) =>
    Type.String({ minLength: 1, pattern: SINGLE_LINE_SCHEMA_PATTERN, description });
  const vfsPathSchema = (description: string) =>
    Type.String({
      minLength: 1,
      maxLength: MAX_VFS_PATH_CHARS,
      pattern: SINGLE_LINE_SCHEMA_PATTERN,
      description,
    });
  const filesystemIdSchema = Type.String({
    minLength: 1,
    pattern: SINGLE_LINE_SCHEMA_PATTERN,
    description: 'VFS filesystem scope: "user", "org" (or "tenant"), or "space".',
  });

  deps.registerReadTool(
    "cosmos_vfs_read",
    "Cosmos: VFS Read",
    "Inspect Augment Cosmos VFS files, version history, comments, and file identities (content and comments are returned framed as untrusted data).",
    Type.Object(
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
        filesystemId: Type.Optional(filesystemIdSchema),
        spaceId: Type.Optional(singleLineIdSchema('Space ID (required when filesystemId is "space").')),
        path: Type.Optional(vfsPathSchema("POSIX relative VFS file path.")),
        pathPrefix: Type.Optional(vfsPathSchema("Optional POSIX relative path prefix filter for list.")),
        fileId: Type.Optional(singleLineIdSchema("Opaque VFS file ID.")),
        afterSeq: Type.Optional(Type.Number({ minimum: 0, description: "Fetch changes after this sequence number (list)." })),
        includeDeleted: Type.Optional(Type.Boolean({ description: "List versioned files including deleted entries (list)." })),
        versioned: Type.Optional(Type.Boolean({ description: "Use list-versioned-files endpoint (list)." })),
        pageToken: Type.Optional(singleLineIdSchema("Optional pagination token.")),
        timestamp: Type.Optional(singleLineIdSchema("Version timestamp (read_version).")),
        seq: Type.Optional(Type.Number({ minimum: 1, description: "Optional version sequence number (read_version)." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, _settings, client) => {
      const action = params.action;

      if (action === "resolve_identity") {
        if (!client.resolveVfsFileIdentity) {
          throw new Error("Cosmos client does not support resolveVfsFileIdentity.");
        }
        const fileId = validateRequiredId(params.fileId, "fileId");
        const res = await client.resolveVfsFileIdentity({ fileId, signal });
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

      if (action === "read") {
        if (!client.fetchVfsContent) {
          throw new Error("Cosmos client does not support fetchVfsContent.");
        }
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
            ? await client.fetchVfsContent({ fileId: target.fileId ?? "", signal })
            : await client.fetchVfsContent({
                filesystemId: target.filesystemId,
                spaceId: target.spaceId,
                paths: [target.path ?? ""],
                signal,
              });
        const anyPathAltered = res.files.some((file) => cleanVfsPathField(file.path).pathAltered === true);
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
                seq: file.seq,
                size: file.size,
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

      if (action === "comments") {
        if (!client.listVfsComments) {
          throw new Error("Cosmos client does not support listVfsComments.");
        }
        const target = resolveVfsTarget({
          fileId: params.fileId,
          filesystemId: params.filesystemId,
          spaceId: params.spaceId,
          path: params.path,
        });
        const pageToken = validateOptionalId(params.pageToken, "pageToken");
        const res = await client.listVfsComments({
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

      const rawFilesystemId = validateRequiredId(params.filesystemId, "filesystemId");
      const rawSpaceId = validateOptionalId(params.spaceId, "spaceId");
      const scope = validateVfsScope({ filesystemId: rawFilesystemId, spaceId: rawSpaceId });

      if (action === "list") {
        const includeDeleted = readOptionalBoolean(params, "includeDeleted") === true;
        const versioned = readOptionalBoolean(params, "versioned") === true;
        const rawPrefix = readOptionalString(params, "pathPrefix");
        const pathPrefix = rawPrefix !== undefined ? validateVfsPathPrefix(rawPrefix) : undefined;
        const pageToken = validateOptionalId(params.pageToken, "pageToken");

        if (includeDeleted || versioned) {
          if (!client.listVfsVersionedFiles) {
            throw new Error("Cosmos client does not support listVfsVersionedFiles.");
          }
          const res = await client.listVfsVersionedFiles({
            filesystemId: scope.filesystemId,
            spaceId: scope.spaceId,
            includeDeleted,
            pageToken,
            pathPrefix,
            signal,
          });
          const anyPathAltered = res.files.some((file) => cleanVfsPathField(file.path).pathAltered === true);
          return budgetedListPayload(
            {
              untrustedContentLabel: UNTRUSTED_VFS_TEXT_HEADER,
              ...cleanNextPageTokenField(res.nextPageToken),
              ...(anyPathAltered ? { note: VFS_PATH_ALTERED_NOTE } : {}),
            },
            "files",
            res.files,
            (file) => {
              const pathInfo = cleanVfsPathField(file.path);
              return {
                ...pathInfo,
                versionCount: file.versionCount,
                latestTimestamp: cleanMetadata(file.latestTimestamp) ?? "",
                ...(file.deleted !== undefined ? { deleted: file.deleted } : {}),
              };
            },
          );
        }

        if (!client.fetchVfsChanges) {
          throw new Error("Cosmos client does not support fetchVfsChanges.");
        }
        const afterSeq = params.afterSeq === undefined ? 0 : params.afterSeq;
        if (typeof afterSeq !== "number" || !Number.isSafeInteger(afterSeq) || afterSeq < 0) {
          throw new Error("Invalid afterSeq: expected a non-negative safe integer.");
        }
        const res = await client.fetchVfsChanges({
          filesystemId: scope.filesystemId,
          spaceId: scope.spaceId,
          afterSeq,
          pathPrefix,
          signal,
        });
        const anyPathAltered = res.changes.some((change) => cleanVfsPathField(change.path).pathAltered === true);
        return budgetedListPayload(
          {
            untrustedContentLabel: UNTRUSTED_VFS_TEXT_HEADER,
            latestSeq: res.latestSeq,
            ...(anyPathAltered ? { note: VFS_PATH_ALTERED_NOTE } : {}),
          },
          "changes",
          res.changes,
          (change) => {
            const pathInfo = cleanVfsPathField(change.path);
            return {
              ...pathInfo,
              seq: change.seq,
              size: change.size,
              ...(change.mtime !== undefined ? { mtime: cleanMetadata(change.mtime) } : {}),
              ...(change.deleted !== undefined ? { deleted: change.deleted } : {}),
            };
          },
        );
      }

      if (action === "list_versions") {
        if (!client.listVfsFileVersions) {
          throw new Error("Cosmos client does not support listVfsFileVersions.");
        }
        const rawPath = readOptionalString(params, "path");
        if (rawPath === undefined) throw new Error("Invalid path: required for list_versions.");
        const validPath = validateVfsPath(rawPath);
        const pathInfo = cleanVfsPathField(validPath);
        const pageToken = validateOptionalId(params.pageToken, "pageToken");
        const res = await client.listVfsFileVersions({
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
            ...(version.modifiedBy !== undefined ? { modifiedBy: cleanMetadata(version.modifiedBy) } : {}),
            ...(version.modifiedByUserId !== undefined ? { modifiedByUserId: cleanId(version.modifiedByUserId) } : {}),
            ...(version.modifiedByUserName !== undefined ? { modifiedByUserName: cleanMetadata(version.modifiedByUserName) } : {}),
            ...(version.agentId !== undefined ? { agentId: cleanId(version.agentId) } : {}),
          }),
        );
      }

      if (action === "read_version") {
        if (!client.readVfsFileVersion) {
          throw new Error("Cosmos client does not support readVfsFileVersion.");
        }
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
        const res = await client.readVfsFileVersion({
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
            seq: res.seq,
            size: res.size,
            modifiedBy,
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

      throw new Error(
        "Invalid action: expected one of list, list_versions, read, read_version, comments, resolve_identity.",
      );
    },
  );

  deps.registerMutatingTool(
    "cosmos_vfs_write",
    "Cosmos: VFS Write",
    `Write text to a Cosmos VFS file, ensure a stable file identity, or append a non-delete comment event (requires interactive TUI one-shot approval). ${APPROVAL_PAYLOAD_CAP_NOTE} Use cosmos_delete_resource for vfs_file or vfs_comment deletions.`,
    Type.Object(
      {
        action: Type.Union(
          [
            Type.Literal("commit_text"),
            Type.Literal("ensure_identity"),
            Type.Literal("append_comment"),
          ],
          { description: "VFS write action to perform." },
        ),
        filesystemId: Type.Optional(filesystemIdSchema),
        spaceId: Type.Optional(singleLineIdSchema('Space ID (required when filesystemId is "space").')),
        path: Type.Optional(vfsPathSchema("POSIX relative VFS file path.")),
        content: Type.Optional(Type.String({ description: "UTF-8 text content for commit_text." })),
        baseSeq: Type.Optional(Type.Number({ description: "Base sequence number (-1 for new file, or positive integer > 0; 0 is rejected)." })),
        fileId: Type.Optional(singleLineIdSchema("Opaque VFS file ID (append_comment).")),
        kind: Type.Optional(Type.Number({ minimum: 1, maximum: 7, description: "Comment event kind: 1=CREATED, 2=EDITED, 3=RESOLVED, 5=REANCHORED, 6=REOPENED, 7=REACTION (4=DELETED is rejected)." })),
        commentId: Type.Optional(singleLineIdSchema("Target comment ID (required for kinds 2, 3, 5, 6, 7).")),
        parentId: Type.Optional(singleLineIdSchema("Parent comment ID for threaded replies (kind 1).")),
        body: Type.Optional(Type.String({ description: "Comment body text." })),
        anchorJson: Type.Optional(Type.String({ description: "Optional JSON object string for comment anchor metadata." })),
        reactionEmoji: Type.Optional(singleLineIdSchema("Emoji string for reaction (kind 7).")),
        reactionOp: Type.Optional(Type.Union([Type.Literal(1), Type.Literal(2)], { description: "Reaction op for kind 7: 1=ADD, 2=REMOVE." })),
      },
      { additionalProperties: false },
    ),
    async (params, _signal, _onUpdate, _ctx, _settings, client) => {
      const action = params.action;

      if (action === "commit_text") {
        if (!client.uploadVfsFile) {
          throw new Error("Cosmos client does not support uploadVfsFile.");
        }
        const uploadVfsFile = client.uploadVfsFile.bind(client);
        const scope = validateVfsScope({
          filesystemId: validateRequiredId(params.filesystemId, "filesystemId"),
          spaceId: validateOptionalId(params.spaceId, "spaceId"),
        });
        const scopeLabel = formatVfsScopeLabel(scope);
        const rawPath = readOptionalString(params, "path");
        if (rawPath === undefined) throw new Error("Invalid path: required for commit_text.");
        const validPath = validateVfsPath(rawPath);
        if (typeof params.content !== "string") {
          throw new Error("Invalid content: expected a UTF-8 string.");
        }
        const baseSeq = parseVfsBaseSeq(params.baseSeq, -1);
        const bytes = Buffer.from(params.content, "utf8");
        const sha256Hex = createHash("sha256").update(bytes).digest("hex");
        return {
          prompt: buildActionApprovalPrompt("Write VFS Text File", [
            { label: "Scope", value: scopeLabel, exact: true },
            { label: "Path", value: validPath, exact: true },
            { label: "Base Seq", value: String(baseSeq) },
            { label: "Size", value: `${bytes.byteLength} bytes` },
            { label: "SHA-256", value: sha256Hex, exact: true },
            { label: "Content", value: params.content, kind: "payload" },
          ]),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const res = await uploadVfsFile({
                filesystemId: scope.filesystemId,
                spaceId: scope.spaceId,
                path: validPath,
                baseSeq,
                bytes,
                modifiedBy: "user",
                signal: pollSignal,
              });
              const pathInfo = cleanVfsPathField(validPath);
              return makeJsonResult(
                budgetedFramedPayload(() => ({
                  action,
                  scope: cleanMetadata(scopeLabel) ?? "",
                  ...pathInfo,
                  ...(pathInfo.pathAltered ? { note: VFS_PATH_ALTERED_NOTE } : {}),
                  ...cleanAckField("fileId", res.fileId ?? ""),
                  seq: res.seq,
                  size: res.size,
                  ...cleanAckField("sha256Hex", res.sha256Hex ?? ""),
                })),
              );
            } catch (err) {
              return makeErrorResult(
                `Cosmos VFS write failed or did not return a confirmed response. Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      if (action === "ensure_identity") {
        if (!client.ensureVfsFileIdentity) {
          throw new Error("Cosmos client does not support ensureVfsFileIdentity.");
        }
        const ensureVfsFileIdentity = client.ensureVfsFileIdentity.bind(client);
        const scope = validateVfsScope({
          filesystemId: validateRequiredId(params.filesystemId, "filesystemId"),
          spaceId: validateOptionalId(params.spaceId, "spaceId"),
        });
        const scopeLabel = formatVfsScopeLabel(scope);
        const rawPath = readOptionalString(params, "path");
        if (rawPath === undefined) throw new Error("Invalid path: required for ensure_identity.");
        const validPath = validateVfsPath(rawPath);
        return {
          prompt: buildActionApprovalPrompt("Ensure VFS File Identity", [
            { label: "Scope", value: scopeLabel, exact: true },
            { label: "Path", value: validPath, exact: true },
          ]),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const identity = await ensureVfsFileIdentity({
                filesystemId: scope.filesystemId,
                spaceId: scope.spaceId,
                path: validPath,
                signal: pollSignal,
              });
              const pathInfo = cleanVfsPathField(validPath);
              const currentPathInfo = cleanVfsPathField(identity.currentPath);
              return makeJsonResult(
                budgetedFramedPayload(() => ({
                  action,
                  scope: cleanMetadata(scopeLabel) ?? "",
                  ...pathInfo,
                  ...(pathInfo.pathAltered || currentPathInfo.pathAltered ? { note: VFS_PATH_ALTERED_NOTE } : {}),
                  identity: {
                    ...cleanAckField("fileId", identity.fileId ?? ""),
                    ...cleanAckField("currentPath", identity.currentPath),
                    ...(currentPathInfo.pathAltered ? { pathAltered: true as const } : {}),
                    ...(identity.webAppBaseUrl !== undefined ? { webAppBaseUrl: boundedUrl(identity.webAppBaseUrl) } : {}),
                    ...cleanAckField("appPathPrefix", identity.appPathPrefix),
                  },
                })),
              );
            } catch (err) {
              return makeErrorResult(`Cosmos ensure_identity failed. Details: ${formatErrorMessage(err)}`);
            }
          },
        };
      }

      if (action === "append_comment") {
        if (!client.appendVfsComment) {
          throw new Error("Cosmos client does not support appendVfsComment.");
        }
        const appendVfsComment = client.appendVfsComment.bind(client);
        const kind = params.kind;
        if (typeof kind !== "number" || !Number.isSafeInteger(kind) || kind < 1 || kind > 7) {
          throw new Error("Invalid kind: expected integer 1..7 (excluding 4=DELETED).");
        }
        if (kind === VFS_COMMENT_KIND.DELETED) {
          throw new Error(
            'Comment kind 4 (DELETED) is blocked in cosmos_vfs_write; use cosmos_delete_resource with resourceType: "vfs_comment".',
          );
        }

        const target = resolveVfsTarget(
          {
            fileId: params.fileId,
            filesystemId: params.filesystemId,
            spaceId: params.spaceId,
            path: params.path,
          },
          {
            requirePathOrFileId:
              kind === VFS_COMMENT_KIND.CREATED || kind === VFS_COMMENT_KIND.EDITED,
          },
        );
        const commentId = validateOptionalId(params.commentId, "commentId");
        const parentId = validateOptionalId(params.parentId, "parentId");
        const body = readOptionalString(params, "body");
        const anchor = parseAnchorJson(params.anchorJson);
        const reactionEmoji = validateOptionalId(params.reactionEmoji, "reactionEmoji");
        const rawReactionOp = params.reactionOp;

        if (kind === VFS_COMMENT_KIND.CREATED && (body === undefined || body.length === 0)) {
          throw new Error("Invalid body: non-empty body is required for CREATED comment event (kind 1).");
        }
        if (
          (kind === VFS_COMMENT_KIND.EDITED ||
            kind === VFS_COMMENT_KIND.RESOLVED ||
            kind === VFS_COMMENT_KIND.REANCHORED ||
            kind === VFS_COMMENT_KIND.REOPENED ||
            kind === VFS_COMMENT_KIND.REACTION) &&
          !commentId
        ) {
          throw new Error(`Invalid commentId: required for comment event kind ${kind}.`);
        }
        if (kind === VFS_COMMENT_KIND.EDITED && (body === undefined || body.length === 0)) {
          throw new Error("Invalid body: non-empty body is required for EDITED comment event (kind 2).");
        }
        if (kind === VFS_COMMENT_KIND.REANCHORED && !anchor) {
          throw new Error("Invalid anchorJson: required for REANCHORED comment event (kind 5).");
        }

        let reactionOp: CosmosVfsReactionOp | undefined;
        if (kind === VFS_COMMENT_KIND.REACTION) {
          if (!reactionEmoji) {
            throw new Error("Invalid reactionEmoji: required for REACTION event (kind 7).");
          }
          if (rawReactionOp !== VFS_REACTION_OP.ADD && rawReactionOp !== VFS_REACTION_OP.REMOVE) {
            throw new Error("Invalid reactionOp: expected 1 (ADD) or 2 (REMOVE) for REACTION event (kind 7).");
          }
          reactionOp = rawReactionOp;
        } else if (reactionEmoji !== undefined || rawReactionOp !== undefined) {
          throw new Error("reactionEmoji and reactionOp are only valid on REACTION events (kind 7).");
        }

        const event: CosmosVfsCommentInput = {
          kind: kind as CosmosVfsCommentInput["kind"],
          ...(commentId ? { commentId } : {}),
          ...(parentId ? { parentId } : {}),
          ...(body !== undefined ? { body } : {}),
          ...(anchor ? { anchor } : {}),
          ...(kind === VFS_COMMENT_KIND.REACTION ? { reactionEmoji, reactionOp } : {}),
        };

        const actionLabel = describeNonDeleteCommentAction(kind, parentId, reactionOp);
        const fields: ApprovalPromptField[] = [
          { label: "Scope", value: target.scopeLabel, exact: true },
          { label: "Wire Kind", value: String(kind) },
        ];
        if (target.path) fields.push({ label: "Path", value: target.path, exact: true });
        if (target.fileId) fields.push({ label: "File ID", value: target.fileId, exact: true });
        if (commentId) fields.push({ label: "Comment ID", value: commentId, exact: true });
        if (parentId) fields.push({ label: "Parent ID", value: parentId, exact: true });
        if (reactionEmoji) fields.push({ label: "Reaction Emoji", value: reactionEmoji, exact: true });
        if (reactionOp !== undefined) {
          fields.push({ label: "Reaction Op", value: reactionOp === VFS_REACTION_OP.ADD ? "1 (add)" : "2 (remove)" });
        }
        if (anchor) fields.push({ label: "Anchor", value: JSON.stringify(anchor), exact: true });
        if (body !== undefined) {
          fields.push({ label: "Body", value: body, kind: "payload" });
        }

        return {
          prompt: buildActionApprovalPrompt(actionLabel, fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const res = await appendVfsComment({
                ...(target.mode === "file_id"
                  ? { fileId: target.fileId }
                  : { filesystemId: target.filesystemId, spaceId: target.spaceId, path: target.path }),
                event,
                signal: pollSignal,
              });
              return makeJsonResult(
                budgetedFramedPayload(() => ({
                  action: cleanOneLine(action, "", 120),
                  scope: cleanOneLine(target.scopeLabel, "", 120),
                  ...(res.event.eventId && (cleanId(res.event.eventId) ?? "").length > 0
                    ? cleanAckField("eventId", res.event.eventId)
                    : {}),
                  ...(res.event.commentId && (cleanId(res.event.commentId) ?? "").length > 0
                    ? cleanAckField("commentId", res.event.commentId)
                    : {}),
                  ...(res.event.createdAt && (cleanId(res.event.createdAt) ?? "").length > 0
                    ? cleanAckField("createdAt", res.event.createdAt)
                    : {}),
                })),
              );
            } catch (err) {
              return makeErrorResult(
                `Cosmos append_comment did not return a confirmed response. Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      throw new Error("Invalid action: expected one of commit_text, ensure_identity, append_comment.");
    },
  );

  deps.registerReadTool(
    "cosmos_kb_inspect",
    "Cosmos: Inspect Knowledge Base",
    "Inspect the Augment Cosmos Knowledge Base manifest or preview a KB sync snapshot (file list framed as untrusted data).",
    Type.Object(
      {
        action: Type.Union(
          [Type.Literal("manifest"), Type.Literal("preview_sync")],
          { description: "KB inspection action." },
        ),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, _settings, client) => {
      if (params.action === "manifest") {
        if (!client.getKbManifest) {
          throw new Error("Cosmos client does not support getKbManifest.");
        }
        const manifest = await client.getKbManifest({ signal });
        return budgetedFramedPayload(() => ({
          untrustedContentLabel: UNTRUSTED_KB_PREVIEW_HEADER,
          version: cleanMetadata(manifest.version) ?? "",
          sha256: cleanId(manifest.sha256) ?? "",
        }));
      }
      if (params.action === "preview_sync") {
        if (!client.fetchKbSyncSnapshot) {
          throw new Error("Cosmos client does not support fetchKbSyncSnapshot.");
        }
        const snapshot = await client.fetchKbSyncSnapshot({ signal });
        const version = cleanMetadata(snapshot.version) ?? "";
        return budgetedFramedPayload((budget) => ({
          untrustedContentLabel: UNTRUSTED_KB_PREVIEW_HEADER,
          version,
          nonDeletedCount: snapshot.nonDeletedCount,
          deletedCount: snapshot.files.length - snapshot.nonDeletedCount,
          totalFiles: snapshot.files.length,
          totalBytes: snapshot.totalBytes,
          preview: formatUntrustedKbPreview(snapshot, Math.min(MAX_VFS_LLM_READ_CHARS, budget)),
        }));
      }
      throw new Error('Invalid action: expected "manifest" or "preview_sync".');
    },
  );

  deps.registerMutatingTool(
    "cosmos_sync_kb",
    "Cosmos: Sync Knowledge Base",
    "Sync the remote Augment Cosmos Knowledge Base into a directory strictly inside ctx.cwd (opt-in; requires enableInfraNetworkTools and interactive TUI one-shot approval).",
    Type.Object(
      {
        targetDir: Type.String({
          minLength: 1,
          pattern: SINGLE_LINE_SCHEMA_PATTERN,
          description: "Target directory strictly inside ctx.cwd (must be new, empty, or contain a valid .kb-state marker).",
        }),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, ctx, _settings, client) => {
      if (!client.fetchKbSyncSnapshot) {
        throw new Error("Cosmos client does not support fetchKbSyncSnapshot.");
      }
      const rawTargetDir = readOptionalString(params, "targetDir");
      if (rawTargetDir === undefined) {
        throw new Error("Invalid targetDir: must be a non-empty string.");
      }
      if (typeof ctx.cwd !== "string" || ctx.cwd.trim().length === 0) {
        throw new Error("Blocked cosmos_sync_kb: working directory (cwd) is unavailable.");
      }
      const allowedRoot = await realpath(ctx.cwd);
      const candidateDir = resolveTargetDirAgainstCwd(rawTargetDir, ctx.cwd, allowedRoot);
      const validatedTargetDir = validateKbTargetDir(candidateDir, {
        allowedRoot,
        restrictToRoot: true,
      });

      const snapshot = await client.fetchKbSyncSnapshot({ signal });
      if (snapshot.nonDeletedCount === 0) {
        throw new Error("remote snapshot has no files; local copy left unchanged");
      }
      const approvedRemovals = listLocalKbRemovals(validatedTargetDir, snapshot);

      return {
        prompt: buildActionApprovalPrompt("Sync Cosmos Knowledge Base", [
          { label: "Target Directory", value: validatedTargetDir, exact: true },
          { label: "Snapshot Version", value: snapshot.version, exact: true },
          { label: "Files To Write", value: String(snapshot.nonDeletedCount) },
          { label: "Total Bytes", value: String(snapshot.totalBytes) },
          { label: "Local Files To Be Removed", value: String(approvedRemovals.length) },
        ]),
        commit: async () => {
          try {
            const res = applyKbSnapshotToDir({
              targetDir: validatedTargetDir,
              snapshot,
              approvedRemovals,
              allowedRoot,
              restrictToRoot: true,
            });
            if (!res.published) {
              return makeErrorResult(res.reason);
            }
            return makeJsonResult(
              budgetedFramedPayload(() => ({
                published: true,
                ...cleanAckField("version", res.version ?? ""),
                targetDir: cleanMetadata(res.targetDir) ?? "",
                filesWritten: res.filesWritten,
                localFilesRemoved: res.localFilesRemoved,
              })),
            );
          } catch (err) {
            return makeErrorResult(`Cosmos KB sync failed. Details: ${formatErrorMessage(err)}`);
          }
        },
      };
    },
  );

  deps.registerMutatingTool(
    "cosmos_upload_local_file",
    "Cosmos: Upload Local File",
    `Upload a local file inside ctx.cwd to a Cosmos hosted artifact or VFS path (opt-in; requires enableLocalFileUploadTool and interactive TUI one-shot approval). ${LLM_UPLOAD_SECRET_DENYLIST_NOTE}`,
    Type.Object(
      {
        filePath: singleLineIdSchema("Local file path inside ctx.cwd (symlinks and secret paths blocked)."),
        target: Type.Union(
          [Type.Literal("hosted_artifact"), Type.Literal("vfs")],
          { description: "Upload destination." },
        ),
        agentId: Type.Optional(singleLineIdSchema("Optional cloud session agent ID label (hosted_artifact only).")),
        filesystemId: Type.Optional(filesystemIdSchema),
        spaceId: Type.Optional(singleLineIdSchema('Space ID (required when target is "vfs" and filesystemId is "space").')),
        vfsPath: Type.Optional(vfsPathSchema('POSIX relative destination path (required when target is "vfs").')),
        baseSeq: Type.Optional(Type.Number({ description: 'Base sequence number for target "vfs" (-1 for new file or > 0; 0 is rejected).' })),
      },
      { additionalProperties: false },
    ),
    async (params, _signal, _onUpdate, ctx, _settings, client) => {
      const target = params.target;
      if (target !== "hosted_artifact" && target !== "vfs") {
        throw new Error('Invalid target: expected "hosted_artifact" or "vfs".');
      }
      const filePath = validateRequiredId(params.filePath, "filePath");

      if (target === "hosted_artifact") {
        if (!client.createArtifactUpload || !client.finalizeHostedArtifact) {
          throw new Error("Cosmos client does not support hosted artifact uploads.");
        }
        const artifactClient: CosmosArtifactClientLike = {
          createArtifactUpload: client.createArtifactUpload.bind(client),
          finalizeHostedArtifact: client.finalizeHostedArtifact.bind(client),
          deleteHostedArtifact: client.deleteHostedArtifact?.bind(client),
        };
        const agentId = validateOptionalId(params.agentId, "agentId");
        const file = await readLocalFileForLlmUpload(filePath, ctx.cwd);
        if (file.sizeBytes === 0) {
          throw new Error("Cannot upload an empty file to hosted artifact.");
        }
        const fields: ApprovalPromptField[] = [
          { label: "Relative Path", value: file.relativePath, exact: true },
          { label: "Size", value: `${file.sizeBytes} bytes` },
          { label: "MIME Type", value: file.mediaType },
          { label: "SHA-256", value: file.sha256Hex, exact: true },
          { label: "Destination", value: "hosted_artifact" },
        ];
        if (agentId) fields.push({ label: "Target Session ID", value: agentId, exact: true });
        fields.push({ label: "Disclosure", value: UPLOAD_VISIBILITY_DISCLOSURE });
        const bytes = Buffer.from(file.bytes.buffer, file.bytes.byteOffset, file.bytes.byteLength);
        return {
          prompt: buildActionApprovalPrompt("Upload Local File to Hosted Artifact", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const artifact = await uploadHostedBytes({
                client: artifactClient,
                bytes,
                mediaType: file.mediaType,
                filename: file.filename,
                sha256Hex: file.sha256Hex,
                label: agentId ? `agent:${agentId}` : undefined,
                signal: pollSignal,
              });
              return makeJsonResult(
                budgetedFramedPayload(() => ({
                  target,
                  relativePath: cleanMetadata(file.relativePath) ?? "",
                  sizeBytes: file.sizeBytes,
                  mediaType: cleanMetadata(file.mediaType) ?? "",
                  ...cleanAckField("sha256Hex", file.sha256Hex ?? ""),
                  artifact: {
                    ...cleanAckField("hostedArtifactId", artifact.hostedArtifactId ?? ""),
                    visibility: artifact.visibility,
                    mediaType: cleanMetadata(artifact.mediaType) ?? "",
                    sizeBytes: artifact.sizeBytes,
                    ...cleanAckField("sha256Hex", artifact.sha256Hex ?? ""),
                    ...(artifact.label !== undefined ? { label: cleanMetadata(artifact.label) } : {}),
                    ...cleanAckField("ownerUserId", artifact.ownerUserId),
                    canonicalUrl: boundedUrl(artifact.canonicalUrl),
                    ...(artifact.createdAt !== undefined ? { createdAt: cleanMetadata(artifact.createdAt) } : {}),
                    ...(artifact.expiresAt !== undefined ? { expiresAt: cleanMetadata(artifact.expiresAt) } : {}),
                  },
                  ...(agentId ? cleanAckField("agentId", agentId) : {}),
                })),
              );
            } catch (err) {
              return makeErrorResult(`Cosmos hosted artifact upload failed. Details: ${formatErrorMessage(err)}`);
            }
          },
        };
      }

      if (!client.uploadVfsFile) {
        throw new Error("Cosmos client does not support uploadVfsFile.");
      }
      const uploadVfsFile = client.uploadVfsFile.bind(client);
      const scope = validateVfsScope({
        filesystemId: validateRequiredId(params.filesystemId, "filesystemId"),
        spaceId: validateOptionalId(params.spaceId, "spaceId"),
      });
      const rawVfsPath = readOptionalString(params, "vfsPath");
      if (rawVfsPath === undefined) {
        throw new Error('Invalid vfsPath: required when target is "vfs".');
      }
      const vfsPath = validateVfsPath(rawVfsPath);
      const baseSeq = parseVfsBaseSeq(params.baseSeq, -1);
      const file = await readLocalFileForLlmUpload(filePath, ctx.cwd, MAX_VFS_BINARY_READ_BYTES);
      const scopeLabel = formatVfsScopeLabel(scope);
      return {
        prompt: buildActionApprovalPrompt("Upload Local File to VFS", [
          { label: "Relative Path", value: file.relativePath, exact: true },
          { label: "Size", value: `${file.sizeBytes} bytes` },
          { label: "MIME Type", value: file.mediaType },
          { label: "SHA-256", value: file.sha256Hex, exact: true },
          { label: "Scope", value: scopeLabel, exact: true },
          { label: "VFS Path", value: vfsPath, exact: true },
          { label: "Base Seq", value: String(baseSeq) },
        ]),
        commit: async (_freshSettings, pollSignal) => {
          try {
            const uploaded = await uploadVfsFile({
              filesystemId: scope.filesystemId,
              spaceId: scope.spaceId,
              path: vfsPath,
              baseSeq,
              bytes: file.bytes,
              modifiedBy: "user",
              signal: pollSignal,
            });
            const pathInfo = cleanVfsPathField(vfsPath);
            return makeJsonResult(
              budgetedFramedPayload(() => ({
                target,
                relativePath: cleanMetadata(file.relativePath) ?? "",
                sizeBytes: file.sizeBytes,
                mediaType: cleanMetadata(file.mediaType) ?? "",
                scope: cleanMetadata(scopeLabel) ?? "",
                vfsPath: pathInfo.path,
                ...(pathInfo.pathAltered ? { pathAltered: true as const, note: VFS_PATH_ALTERED_NOTE } : {}),
                ...cleanAckField("fileId", uploaded.fileId ?? ""),
                seq: uploaded.seq,
                size: uploaded.size,
                ...cleanAckField("sha256Hex", uploaded.sha256Hex ?? ""),
              })),
            );
          } catch (err) {
            return makeErrorResult(`Cosmos VFS upload failed. Details: ${formatErrorMessage(err)}`);
          }
        },
      };
    },
  );
}
