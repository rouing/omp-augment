/**
 * @module cosmos/mutations/vfs-kb
 * Shared mutation specs for VFS writes, local KB sync, and local file uploads.
 *
 * Layer boundary: acyclic over `client-core`, `client/vfs-kb`, `format`,
 * `kb-sync`, `tools-shared`, `types`, `uploads`, and `./types` (no runtime
 * import of `tools/*`, `client.ts`, `tools.ts`, or `ui.ts`).
 */

import { createHash } from "node:crypto";

import {
  appendVfsComment,
  ensureVfsFileIdentity,
  fetchKbSyncSnapshot,
  fetchVfsChanges,
  formatVfsScopeLabel,
  resolveVfsTarget,
  uploadVfsFile,
  validateVfsPath,
  validateVfsScope,
} from "../client/vfs-kb.ts";
import { formatExactIdentifier, type ApprovalPromptField } from "../format.ts";
import { applyKbSnapshotToDir, planKbLocalChanges, validateKbTargetDir } from "../kb-sync.ts";
import { readOptionalString, validateOptionalId, validateRequiredId } from "../tools-shared.ts";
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
  type PreparedUploadPayload,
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

/**
 * Validated input union for `vfsWriteMutationSpec`.
 * `commit_text.baseSeq` is `-1` for a new file or a positive safe integer (`0` rejected);
 * `append_comment` never accepts comment kind `4` (`DELETED`).
 */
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

/** Discriminated result returned by `vfsWriteMutationSpec` matching the requested `action`. */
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

/** Filesystem confinement policy for local KB sync destinations (`confined` for LLM calls, `interactive` for TUI). */
export type KbSyncRootPolicy =
  { readonly kind: "confined"; readonly allowedRoot: string } | { readonly kind: "interactive" };

/** Input for `syncKbMutationSpec`: target local directory and confinement policy. */
export interface SyncKbMutationInput {
  readonly candidateDir: string;
  readonly rootPolicy: KbSyncRootPolicy;
}

/**
 * Source channel for a VFS upload:
 * - `llm_path`: confined path read from `cwd` via {@link readLocalFileForLlmUpload} (secret denylist enforced)
 * - `interactive`: pre-read bytes supplied by the interactive TUI uploader
 */
export type VfsUploadSource =
  | {
      readonly kind: "llm_path";
      readonly filePath: string;
      readonly cwd: string | undefined;
    }
  | {
      readonly kind: "interactive";
      readonly localPath: string;
      readonly prepared: PreparedUploadPayload;
    };

/** Concurrency precondition for VFS uploads: explicit `baseSeq` (`-1` or `> 0`) or preflight `lookup`. */
export type VfsUploadBaseSeq =
  { readonly kind: "explicit"; readonly value: number } | { readonly kind: "lookup" };

/** Input union for uploading a local file either as a hosted artifact or into a VFS scope. */
export type UploadLocalFileMutationInput =
  | {
      readonly target: "hosted_artifact";
      readonly filePath: string;
      readonly cwd: string | undefined;
      readonly agentId?: string;
    }
  | {
      readonly target: "vfs";
      readonly source: VfsUploadSource;
      readonly scope: CosmosVfsScope;
      readonly scopeLabel: string;
      readonly vfsPath: string;
      readonly baseSeq: VfsUploadBaseSeq;
      readonly modifiedBy: string;
    };

/** Result union for `uploadLocalFileMutationSpec`, carrying `sizeBytes` and target-specific metadata. */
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
    throw new Error(
      "Invalid baseSeq: expected -1 (new file) or a positive safe integer (0 is rejected).",
    );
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

function formatPlanEntriesSummary(
  entries: readonly CosmosKbLocalEntry[],
  includeHash: boolean,
): string {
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

  if (
    (kind === VFS_COMMENT_KIND.CREATED || kind === VFS_COMMENT_KIND.EDITED) &&
    (body === undefined || body.length === 0)
  ) {
    const label =
      kind === VFS_COMMENT_KIND.CREATED
        ? "CREATED comment event (kind 1)"
        : "EDITED comment event (kind 2)";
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
    if (!reactionEmoji)
      throw new Error("Invalid reactionEmoji: required for REACTION event (kind 7).");
    if (rawReactionOp !== VFS_REACTION_OP.ADD && rawReactionOp !== VFS_REACTION_OP.REMOVE) {
      throw new Error(
        "Invalid reactionOp: expected 1 (ADD) or 2 (REMOVE) for REACTION event (kind 7).",
      );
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

/**
 * Validates raw `cosmos_vfs_write` parameters into a typed {@link VfsWriteMutationInput}.
 * Rejects `baseSeq: 0` (must be `-1` for new files or a positive safe integer) and blocks
 * comment kind 4 (`DELETED`), which belongs in `cosmos_delete_resource`.
 */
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
  if (input.target.fileId)
    fields.push({ label: "File ID", value: input.target.fileId, exact: true });
  if (input.commentId) fields.push({ label: "Comment ID", value: input.commentId, exact: true });
  if (input.parentId) fields.push({ label: "Parent ID", value: input.parentId, exact: true });
  if (input.reactionEmoji)
    fields.push({ label: "Reaction Emoji", value: input.reactionEmoji, exact: true });
  if (input.reactionOp !== undefined) {
    fields.push({
      label: "Reaction Op",
      value: input.reactionOp === VFS_REACTION_OP.ADD ? "1 (add)" : "2 (remove)",
    });
  }
  if (input.anchor)
    fields.push({ label: "Anchor", value: JSON.stringify(input.anchor), kind: "payload" });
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
        return {
          action: "ensure_identity",
          scopeLabel: input.scopeLabel,
          path: input.path,
          identity,
        };
      },
    });
  }
  return prepareAppendComment(input, transport);
}

/** Shared mutation spec for VFS text commits, file identity creation, and non-delete comment events. */
export const vfsWriteMutationSpec: CosmosMutationSpec<
  VfsWriteMutationInput,
  VfsWriteMutationResult
> = {
  channel: "shared",
  actionLabel: "Cosmos VFS write",
  prepare({ input, transport }) {
    return Promise.resolve(prepareVfsWrite(input, transport));
  },
};

/**
 * Shared mutation spec for syncing a remote KB snapshot to a local directory.
 * Enforces {@link KbSyncRootPolicy} confinement during preflight and aborts if the remote
 * snapshot contains zero non-deleted files so local copies are never wiped.
 */
export const syncKbMutationSpec: CosmosMutationSpec<SyncKbMutationInput, CosmosKbLocalSyncResult> =
  {
    channel: "shared",
    actionLabel: "Cosmos KB sync",
    async prepare({ input, transport, signal }) {
      const rootOptions =
        input.rootPolicy.kind === "confined"
          ? { allowedRoot: input.rootPolicy.allowedRoot, restrictToRoot: true as const }
          : {};
      const validatedTargetDir = await validateKbTargetDir(input.candidateDir, {
        ...rootOptions,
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
        fields.push({
          label: "Removals",
          value: formatPlanEntriesSummary(plan.removals, false),
          exact: true,
        });
      }
      if (plan.modified.length > 0) {
        fields.push({
          label: "Modified (Hash-Bound)",
          value: formatPlanEntriesSummary(plan.modified, true),
          exact: true,
        });
      }
      if (plan.restoreBackupPath) {
        fields.push({ label: "Restore From Backup", value: plan.restoreBackupPath, exact: true });
      }
      if (plan.leftoverBackups.length > 0) {
        fields.push({
          label: "Leftover Backups (Preserved)",
          value: plan.leftoverBackups.join(", "),
          exact: true,
        });
      }
      if (plan.legacyUnscopedDirs.length > 0) {
        fields.push({
          label: "Legacy Unscoped Dirs (Preserved)",
          value: plan.legacyUnscopedDirs.join(", "),
          exact: true,
        });
      }
      return preparedMutation({
        prompt: { actionLabel: "Sync Cosmos Knowledge Base", fields },
        ambiguousNote: "local files may already have been swapped",
        dispatch: (_freshSettings, opSignal) =>
          applyKbSnapshotToDir({
            targetDir: validatedTargetDir,
            snapshot,
            approvedPlan: plan,
            ...rootOptions,
            signal: opSignal,
          }),
      });
    },
  };

/** Validates raw `cosmos_upload_local_file` parameters for hosted artifact or VFS uploads. */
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
    source: { kind: "llm_path", filePath, cwd },
    scope,
    scopeLabel: formatVfsScopeLabel(scope),
    vfsPath: validateVfsPath(rawVfsPath),
    baseSeq: { kind: "explicit", value: parseVfsBaseSeq(params.baseSeq, -1) },
    modifiedBy: "user",
  };
}

async function resolveVfsUploadBaseSeq(
  transport: CosmosTransport,
  scope: CosmosVfsScope,
  vfsPath: string,
  baseSeq: VfsUploadBaseSeq,
  signal: AbortSignal,
): Promise<{ readonly value: number; readonly label: string }> {
  if (baseSeq.kind === "explicit") {
    const valid = parseVfsBaseSeq(baseSeq.value, -1);
    return { value: valid, label: String(valid) };
  }
  const changes = await fetchVfsChanges(transport, {
    filesystemId: scope.filesystemId,
    spaceId: scope.spaceId,
    afterSeq: 0,
    pathPrefix: vfsPath,
    signal,
  });
  const existing = changes.changes.find((c) => c.path === vfsPath && !c.deleted);
  if (existing && (!Number.isSafeInteger(existing.seq) || existing.seq <= 0)) {
    throw new Error(
      `Invalid existing VFS sequence for ${formatExactIdentifier(vfsPath)}: refusing to upload with baseSeq=-1.`,
    );
  }
  const resolved = existing ? existing.seq : -1;
  return {
    value: resolved,
    label: resolved === -1 ? "-1 (create new file)" : String(resolved),
  };
}

async function prepareVfsUpload(
  input: Extract<UploadLocalFileMutationInput, { target: "vfs" }>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<UploadLocalFileMutationResult>>> {
  const file =
    input.source.kind === "llm_path"
      ? await readLocalFileForLlmUpload(
          input.source.filePath,
          input.source.cwd,
          MAX_VFS_BINARY_READ_BYTES,
        )
      : (() => {
          if (input.source.prepared.sizeBytes > MAX_VFS_BINARY_READ_BYTES) {
            throw new Error(
              `File exceeds VFS upload limit (${input.source.prepared.sizeBytes} > ${MAX_VFS_BINARY_READ_BYTES} bytes).`,
            );
          }
          return {
            relativePath: input.source.localPath,
            sizeBytes: input.source.prepared.sizeBytes,
            mediaType: input.source.prepared.mediaType,
            sha256Hex: input.source.prepared.sha256Hex,
            bytes: input.source.prepared.bytes,
          };
        })();
  const resolvedBaseSeq = await resolveVfsUploadBaseSeq(
    transport,
    input.scope,
    input.vfsPath,
    input.baseSeq,
    signal,
  );
  const pathLabel = input.source.kind === "llm_path" ? "Relative Path" : "Local Path";
  return preparedMutation({
    prompt: {
      actionLabel: "Upload Local File to VFS",
      fields: [
        { label: pathLabel, value: file.relativePath, exact: true },
        { label: "Size", value: `${file.sizeBytes} bytes` },
        { label: "MIME Type", value: file.mediaType },
        { label: "SHA-256", value: file.sha256Hex, exact: true },
        { label: "Scope", value: input.scopeLabel, exact: true },
        { label: "VFS Path", value: input.vfsPath, exact: true },
        { label: "Base Seq", value: resolvedBaseSeq.label, exact: true },
      ],
    },
    ambiguousNote: "the remote VFS upload may already have completed",
    dispatch: async (_freshSettings, opSignal) => {
      const uploaded = await uploadVfsFile(transport, {
        filesystemId: input.scope.filesystemId,
        spaceId: input.scope.spaceId,
        path: input.vfsPath,
        baseSeq: resolvedBaseSeq.value,
        bytes: file.bytes,
        modifiedBy: input.modifiedBy,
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
}

/**
 * Shared mutation spec for uploading local files to hosted artifacts or VFS.
 * Rejects empty hosted-artifact uploads and discloses link-visibility semantics
 * (`Anyone with the link may be able to open these files`) in the approval prompt.
 */
export const uploadLocalFileMutationSpec: CosmosMutationSpec<
  UploadLocalFileMutationInput,
  UploadLocalFileMutationResult
> = {
  channel: "shared",
  actionLabel: "Cosmos local file upload",
  async prepare({ input, transport, signal }) {
    if (input.target === "vfs") {
      return prepareVfsUpload(input, transport, signal);
    }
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
    if (input.agentId)
      fields.push({ label: "Target Session ID", value: input.agentId, exact: true });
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
  },
};
