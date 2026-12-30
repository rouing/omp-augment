// Shared mutation specs for VFS writes, local KB sync, and local file uploads.
// Imports only leaf modules (no runtime import of tools/*, client.ts, tools.ts, or ui.ts).

import { createHash } from "node:crypto";

import {
  appendVfsComment,
  ensureVfsFileIdentity,
  fetchKbSyncSnapshot,
  formatVfsScopeLabel,
  resolveVfsTarget,
  uploadVfsFile,
  validateVfsPath,
  validateVfsScope,
} from "../client/vfs-kb.ts";
import type { ApprovalPromptField } from "../format.ts";
import {
  applyKbSnapshotToDir,
  planKbLocalChanges,
  validateKbTargetDir,
} from "../kb-sync.ts";
import {
  readOptionalString,
  validateOptionalId,
  validateRequiredId,
} from "../tools-shared.ts";
import type { CosmosTransport } from "../client-core.ts";
import { isRecord, type CosmosHostedArtifact } from "../types.ts";
import {
  MAX_VFS_BINARY_READ_BYTES,
  VFS_COMMENT_KIND,
  VFS_REACTION_OP,
  type CosmosKbLocalEntry,
  type CosmosKbLocalSyncResult,
  type CosmosVfsCommentEvent,
  type CosmosVfsCommentInput,
  type CosmosVfsFileIdentity,
  type CosmosVfsReactionOp,
  type CosmosVfsScope,
  type CosmosVfsUploadResult,
  type ResolvedVfsTarget,
} from "../types/vfs-kb.ts";
import {
  readLocalFileForLlmUpload,
  uploadHostedBytes,
} from "../uploads.ts";
import {
  preparedMutation,
  type CosmosMutationSpec,
  type MutationPrepareOutcome,
  type PreparedCosmosMutation,
} from "./types.ts";

const UPLOAD_VISIBILITY_DISCLOSURE =
  "Anyone with the link may be able to open these files. Tenant-only links are not supported.";
const MAX_KB_PLAN_DISCLOSED_PATHS = 20;

export type VfsWriteMutationInput =
  | {
      readonly action: "commit_text";
      readonly scope: CosmosVfsScope;
      readonly scopeLabel: string;
      readonly path: string;
      readonly content: string;
      readonly baseSeq: number;
      readonly bytes: Buffer;
      readonly sha256Hex: string;
    }
  | {
      readonly action: "ensure_identity";
      readonly scope: CosmosVfsScope;
      readonly scopeLabel: string;
      readonly path: string;
    }
  | {
      readonly action: "append_comment";
      readonly target: ResolvedVfsTarget;
      readonly kind: CosmosVfsCommentInput["kind"];
      readonly commentId?: string;
      readonly parentId?: string;
      readonly body?: string;
      readonly anchor?: Record<string, unknown>;
      readonly reactionEmoji?: string;
      readonly reactionOp?: CosmosVfsReactionOp;
      readonly event: CosmosVfsCommentInput;
    };

export type VfsWriteMutationResult =
  | {
      readonly action: "commit_text";
      readonly scopeLabel: string;
      readonly path: string;
      readonly result: CosmosVfsUploadResult;
    }
  | {
      readonly action: "ensure_identity";
      readonly scopeLabel: string;
      readonly path: string;
      readonly identity: CosmosVfsFileIdentity;
    }
  | {
      readonly action: "append_comment";
      readonly scopeLabel: string;
      readonly event: CosmosVfsCommentEvent;
    };

export interface SyncKbMutationInput {
  readonly candidateDir: string;
  readonly allowedRoot: string;
}

export type UploadLocalFileMutationInput =
  | {
      readonly target: "hosted_artifact";
      readonly filePath: string;
      readonly cwd: string | undefined;
      readonly agentId?: string;
    }
  | {
      readonly target: "vfs";
      readonly filePath: string;
      readonly cwd: string | undefined;
      readonly scope: CosmosVfsScope;
      readonly scopeLabel: string;
      readonly vfsPath: string;
      readonly baseSeq: number;
    };

export type UploadLocalFileMutationResult =
  | {
      readonly target: "hosted_artifact";
      readonly relativePath: string;
      readonly sizeBytes: number;
      readonly mediaType: string;
      readonly sha256Hex: string;
      readonly artifact: CosmosHostedArtifact;
      readonly agentId?: string;
    }
  | {
      readonly target: "vfs";
      readonly relativePath: string;
      readonly sizeBytes: number;
      readonly mediaType: string;
      readonly scopeLabel: string;
      readonly vfsPath: string;
      readonly uploaded: CosmosVfsUploadResult;
    };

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
  if (!isRecord(parsed)) {
    throw new Error("Invalid anchorJson: expected a JSON object.");
  }
  return parsed;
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

function formatPlanEntriesSummary(entries: readonly CosmosKbLocalEntry[], includeHash: boolean): string {
  const shown = entries.slice(0, MAX_KB_PLAN_DISCLOSED_PATHS).map((entry) => {
    if (!includeHash) return entry.path;
    return entry.kind === "file"
      ? `${entry.path} (sha256:${entry.sha256.slice(0, 12)})`
      : `${entry.path} (symlink)`;
  });
  const omitted = entries.length - shown.length;
  return omitted > 0 ? `${shown.join(", ")} (+${omitted} more)` : shown.join(", ");
}

function parseAppendCommentInput(
  params: Record<string, unknown>,
): Extract<VfsWriteMutationInput, { action: "append_comment" }> {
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
    { requirePathOrFileId: kind === VFS_COMMENT_KIND.CREATED || kind === VFS_COMMENT_KIND.EDITED },
  );
  const commentId = validateOptionalId(params.commentId, "commentId");
  const parentId = validateOptionalId(params.parentId, "parentId");
  const body = readOptionalString(params, "body");
  const anchor = parseAnchorJson(params.anchorJson);
  const reactionEmoji = validateOptionalId(params.reactionEmoji, "reactionEmoji");
  const rawReactionOp = params.reactionOp;

  if ((kind === VFS_COMMENT_KIND.CREATED || kind === VFS_COMMENT_KIND.EDITED) && (body === undefined || body.length === 0)) {
    const label = kind === VFS_COMMENT_KIND.CREATED ? "CREATED comment event (kind 1)" : "EDITED comment event (kind 2)";
    throw new Error(`Invalid body: non-empty body is required for ${label}.`);
  }
  if (kind !== VFS_COMMENT_KIND.CREATED && !commentId) {
    throw new Error(`Invalid commentId: required for comment event kind ${kind}.`);
  }
  if (kind === VFS_COMMENT_KIND.REANCHORED && !anchor) {
    throw new Error("Invalid anchorJson: required for REANCHORED comment event (kind 5).");
  }

  let reactionOp: CosmosVfsReactionOp | undefined;
  if (kind === VFS_COMMENT_KIND.REACTION) {
    if (!reactionEmoji) throw new Error("Invalid reactionEmoji: required for REACTION event (kind 7).");
    if (rawReactionOp !== VFS_REACTION_OP.ADD && rawReactionOp !== VFS_REACTION_OP.REMOVE) {
      throw new Error("Invalid reactionOp: expected 1 (ADD) or 2 (REMOVE) for REACTION event (kind 7).");
    }
    reactionOp = rawReactionOp;
  } else if (reactionEmoji !== undefined || rawReactionOp !== undefined) {
    throw new Error("reactionEmoji and reactionOp are only valid on REACTION events (kind 7).");
  }

  const typedKind = kind as CosmosVfsCommentInput["kind"];
  const event: CosmosVfsCommentInput = {
    kind: typedKind,
    ...(commentId ? { commentId } : {}),
    ...(parentId ? { parentId } : {}),
    ...(body !== undefined ? { body } : {}),
    ...(anchor ? { anchor } : {}),
    ...(kind === VFS_COMMENT_KIND.REACTION ? { reactionEmoji, reactionOp } : {}),
  };
  return {
    action: "append_comment",
    target,
    kind: typedKind,
    commentId,
    parentId,
    body,
    anchor,
    reactionEmoji,
    reactionOp,
    event,
  };
}

export function parseVfsWriteMutationInput(params: Record<string, unknown>): VfsWriteMutationInput {
  const action = params.action;
  if (action === "commit_text") {
    const scope = validateVfsScope({
      filesystemId: validateRequiredId(params.filesystemId, "filesystemId"),
      spaceId: validateOptionalId(params.spaceId, "spaceId"),
    });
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
      action,
      scope,
      scopeLabel: formatVfsScopeLabel(scope),
      path: validPath,
      content: params.content,
      baseSeq,
      bytes,
      sha256Hex,
    };
  }
  if (action === "ensure_identity") {
    const scope = validateVfsScope({
      filesystemId: validateRequiredId(params.filesystemId, "filesystemId"),
      spaceId: validateOptionalId(params.spaceId, "spaceId"),
    });
    const rawPath = readOptionalString(params, "path");
    if (rawPath === undefined) throw new Error("Invalid path: required for ensure_identity.");
    return {
      action,
      scope,
      scopeLabel: formatVfsScopeLabel(scope),
      path: validateVfsPath(rawPath),
    };
  }
  if (action === "append_comment") {
    return parseAppendCommentInput(params);
  }
  throw new Error("Invalid action: expected one of commit_text, ensure_identity, append_comment.");
}

function prepareAppendComment(
  input: Extract<VfsWriteMutationInput, { action: "append_comment" }>,
  transport: CosmosTransport,
): MutationPrepareOutcome<PreparedCosmosMutation<VfsWriteMutationResult>> {
  const actionLabel = describeNonDeleteCommentAction(input.kind, input.parentId, input.reactionOp);
  const fields: ApprovalPromptField[] = [
    { label: "Scope", value: input.target.scopeLabel, exact: true },
    { label: "Wire Kind", value: String(input.kind) },
  ];
  if (input.target.path) fields.push({ label: "Path", value: input.target.path, exact: true });
  if (input.target.fileId) fields.push({ label: "File ID", value: input.target.fileId, exact: true });
  if (input.commentId) fields.push({ label: "Comment ID", value: input.commentId, exact: true });
  if (input.parentId) fields.push({ label: "Parent ID", value: input.parentId, exact: true });
  if (input.reactionEmoji) fields.push({ label: "Reaction Emoji", value: input.reactionEmoji, exact: true });
  if (input.reactionOp !== undefined) {
    fields.push({ label: "Reaction Op", value: input.reactionOp === VFS_REACTION_OP.ADD ? "1 (add)" : "2 (remove)" });
  }
  if (input.anchor) fields.push({ label: "Anchor", value: JSON.stringify(input.anchor), kind: "payload" });
  if (input.body !== undefined) fields.push({ label: "Body", value: input.body, kind: "payload" });

  return preparedMutation({
    prompt: { actionLabel, fields },
    ambiguousNote: "the remote comment event may already have been appended",
    dispatch: async (_freshSettings, opSignal) => {
      const res = await appendVfsComment(transport, {
        ...(input.target.mode === "file_id"
          ? { fileId: input.target.fileId }
          : {
              filesystemId: input.target.filesystemId,
              spaceId: input.target.spaceId,
              path: input.target.path,
            }),
        event: input.event,
        signal: opSignal,
      });
      return { action: "append_comment", scopeLabel: input.target.scopeLabel, event: res.event };
    },
  });
}

function prepareVfsWrite(
  input: VfsWriteMutationInput,
  transport: CosmosTransport,
): MutationPrepareOutcome<PreparedCosmosMutation<VfsWriteMutationResult>> {
  if (input.action === "commit_text") {
    return preparedMutation({
      prompt: {
        actionLabel: "Write VFS Text File",
        fields: [
          { label: "Scope", value: input.scopeLabel, exact: true },
          { label: "Path", value: input.path, exact: true },
          { label: "Base Seq", value: String(input.baseSeq) },
          { label: "Size", value: `${input.bytes.byteLength} bytes` },
          { label: "SHA-256", value: input.sha256Hex, exact: true },
          { label: "Content", value: input.content, kind: "payload" },
        ],
      },
      ambiguousNote: "the remote file write may already have taken effect",
      dispatch: async (_freshSettings, opSignal) => {
        const result = await uploadVfsFile(transport, {
          filesystemId: input.scope.filesystemId,
          spaceId: input.scope.spaceId,
          path: input.path,
          baseSeq: input.baseSeq,
          bytes: input.bytes,
          modifiedBy: "user",
          signal: opSignal,
        });
        return { action: "commit_text", scopeLabel: input.scopeLabel, path: input.path, result };
      },
    });
  }
  if (input.action === "ensure_identity") {
    return preparedMutation({
      prompt: {
        actionLabel: "Ensure VFS File Identity",
        fields: [
          { label: "Scope", value: input.scopeLabel, exact: true },
          { label: "Path", value: input.path, exact: true },
        ],
      },
      ambiguousNote: "the remote identity may already have been created",
      dispatch: async (_freshSettings, opSignal) => {
        const identity = await ensureVfsFileIdentity(transport, {
          filesystemId: input.scope.filesystemId,
          spaceId: input.scope.spaceId,
          path: input.path,
          signal: opSignal,
        });
        return { action: "ensure_identity", scopeLabel: input.scopeLabel, path: input.path, identity };
      },
    });
  }
  return prepareAppendComment(input, transport);
}

export const vfsWriteMutationSpec: CosmosMutationSpec<VfsWriteMutationInput, VfsWriteMutationResult> = {
  channel: "shared",
  actionLabel: "Cosmos VFS write",
  prepare({ input, transport }) {
    return Promise.resolve(prepareVfsWrite(input, transport));
  },
};

export const syncKbMutationSpec: CosmosMutationSpec<SyncKbMutationInput, CosmosKbLocalSyncResult> = {
  channel: "shared",
  actionLabel: "Cosmos KB sync",
  async prepare({ input, transport, signal }) {
    const validatedTargetDir = await validateKbTargetDir(input.candidateDir, {
      allowedRoot: input.allowedRoot,
      restrictToRoot: true,
      signal,
    });
    const snapshot = await fetchKbSyncSnapshot(transport, { signal });
    if (snapshot.nonDeletedCount === 0) {
      throw new Error("remote snapshot has no files; local copy left unchanged");
    }
    const plan = await planKbLocalChanges(validatedTargetDir, snapshot, { signal });
    const fields: ApprovalPromptField[] = [
      { label: "Target Directory", value: validatedTargetDir, exact: true },
      { label: "Snapshot Version", value: snapshot.version, exact: true },
      { label: "Files To Write", value: String(snapshot.nonDeletedCount) },
      { label: "Total Bytes", value: String(snapshot.totalBytes) },
      { label: "Local Files To Be Removed", value: String(plan.removals.length) },
      { label: "Local Files To Be Modified", value: String(plan.modified.length) },
    ];
    if (plan.removals.length > 0) {
      fields.push({ label: "Removals", value: formatPlanEntriesSummary(plan.removals, false), exact: true });
    }
    if (plan.modified.length > 0) {
      fields.push({ label: "Modified (Hash-Bound)", value: formatPlanEntriesSummary(plan.modified, true), exact: true });
    }
    if (plan.restoreBackupPath) {
      fields.push({ label: "Restore From Backup", value: plan.restoreBackupPath, exact: true });
    }
    if (plan.leftoverBackups.length > 0) {
      fields.push({ label: "Leftover Backups (Preserved)", value: plan.leftoverBackups.join(", "), exact: true });
    }
    if (plan.legacyUnscopedDirs.length > 0) {
      fields.push({ label: "Legacy Unscoped Dirs (Preserved)", value: plan.legacyUnscopedDirs.join(", "), exact: true });
    }
    return preparedMutation({
      prompt: { actionLabel: "Sync Cosmos Knowledge Base", fields },
      ambiguousNote: "local files may already have been swapped",
      dispatch: (_freshSettings, opSignal) =>
        applyKbSnapshotToDir({
          targetDir: validatedTargetDir,
          snapshot,
          approvedPlan: plan,
          allowedRoot: input.allowedRoot,
          restrictToRoot: true,
          signal: opSignal,
        }),
    });
  },
};

export function parseUploadLocalFileMutationInput(
  params: Record<string, unknown>,
  cwd: string | undefined,
): UploadLocalFileMutationInput {
  const target = params.target;
  if (target !== "hosted_artifact" && target !== "vfs") {
    throw new Error('Invalid target: expected "hosted_artifact" or "vfs".');
  }
  const filePath = validateRequiredId(params.filePath, "filePath");
  if (target === "hosted_artifact") {
    const agentId = validateOptionalId(params.agentId, "agentId");
    return { target, filePath, cwd, ...(agentId ? { agentId } : {}) };
  }
  const scope = validateVfsScope({
    filesystemId: validateRequiredId(params.filesystemId, "filesystemId"),
    spaceId: validateOptionalId(params.spaceId, "spaceId"),
  });
  const rawVfsPath = readOptionalString(params, "vfsPath");
  if (rawVfsPath === undefined) {
    throw new Error('Invalid vfsPath: required when target is "vfs".');
  }
  return {
    target,
    filePath,
    cwd,
    scope,
    scopeLabel: formatVfsScopeLabel(scope),
    vfsPath: validateVfsPath(rawVfsPath),
    baseSeq: parseVfsBaseSeq(params.baseSeq, -1),
  };
}

export const uploadLocalFileMutationSpec: CosmosMutationSpec<
  UploadLocalFileMutationInput,
  UploadLocalFileMutationResult
> = {
  channel: "shared",
  actionLabel: "Cosmos local file upload",
  async prepare({ input, transport }) {
    if (input.target === "hosted_artifact") {
      const file = await readLocalFileForLlmUpload(input.filePath, input.cwd);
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
      if (input.agentId) fields.push({ label: "Target Session ID", value: input.agentId, exact: true });
      fields.push({ label: "Disclosure", value: UPLOAD_VISIBILITY_DISCLOSURE });
      const bytes = Buffer.from(file.bytes.buffer, file.bytes.byteOffset, file.bytes.byteLength);
      return preparedMutation({
        prompt: { actionLabel: "Upload Local File to Hosted Artifact", fields },
        ambiguousNote: "the remote artifact upload may already have completed",
        dispatch: async (_freshSettings, opSignal) => {
          const artifact = await uploadHostedBytes({
            transport,
            bytes,
            mediaType: file.mediaType,
            filename: file.filename,
            sha256Hex: file.sha256Hex,
            label: input.agentId ? `agent:${input.agentId}` : undefined,
            signal: opSignal,
          });
          return {
            target: "hosted_artifact",
            relativePath: file.relativePath,
            sizeBytes: file.sizeBytes,
            mediaType: file.mediaType,
            sha256Hex: file.sha256Hex,
            artifact,
            ...(input.agentId ? { agentId: input.agentId } : {}),
          };
        },
      });
    }

    const file = await readLocalFileForLlmUpload(input.filePath, input.cwd, MAX_VFS_BINARY_READ_BYTES);
    return preparedMutation({
      prompt: {
        actionLabel: "Upload Local File to VFS",
        fields: [
          { label: "Relative Path", value: file.relativePath, exact: true },
          { label: "Size", value: `${file.sizeBytes} bytes` },
          { label: "MIME Type", value: file.mediaType },
          { label: "SHA-256", value: file.sha256Hex, exact: true },
          { label: "Scope", value: input.scopeLabel, exact: true },
          { label: "VFS Path", value: input.vfsPath, exact: true },
          { label: "Base Seq", value: String(input.baseSeq) },
        ],
      },
      ambiguousNote: "the remote VFS upload may already have completed",
      dispatch: async (_freshSettings, opSignal) => {
        const uploaded = await uploadVfsFile(transport, {
          filesystemId: input.scope.filesystemId,
          spaceId: input.scope.spaceId,
          path: input.vfsPath,
          baseSeq: input.baseSeq,
          bytes: file.bytes,
          modifiedBy: "user",
          signal: opSignal,
        });
        return {
          target: "vfs",
          relativePath: file.relativePath,
          sizeBytes: file.sizeBytes,
          mediaType: file.mediaType,
          scopeLabel: input.scopeLabel,
          vfsPath: input.vfsPath,
          uploaded,
        };
      },
    });
  },
};
