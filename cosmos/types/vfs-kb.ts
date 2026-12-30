/**
 * @module cosmos/types/vfs-kb
 * Normalized VFS and Knowledge Base domain types and hard transfer/sync limits.
 * Acyclic base module with no internal imports.
 */

/** Maximum accepted VFS path length in UTF-16 code units. */
export const MAX_VFS_PATH_CHARS = 1_024;
/** Chunk size in bytes for streaming VFS uploads. */
export const VFS_UPLOAD_CHUNK_BYTES = 256 * 1024;
/** Overall transfer timeout in milliseconds for VFS upload/download streams (10 min). */
export const VFS_TRANSFER_TIMEOUT_MS = 600_000;
/** Character cap for text reads returned to LLM tools. */
export const MAX_VFS_LLM_READ_CHARS = 32_000;
/** Hard byte cap for binary VFS reads (10 MiB). */
export const MAX_VFS_BINARY_READ_BYTES = 10 * 1024 * 1024;
/** Hard aggregate byte cap for a Knowledge Base snapshot sync (50 MiB). */
export const MAX_KB_SYNC_TOTAL_BYTES = 50 * 1024 * 1024;
/** Hard file-count cap for a Knowledge Base snapshot sync. */
export const MAX_KB_SYNC_FILES = 2_000;

/** Numeric wire enum for VFS comment event kinds. */
export const VFS_COMMENT_KIND = {
  CREATED: 1,
  EDITED: 2,
  RESOLVED: 3,
  DELETED: 4,
  REANCHORED: 5,
  REOPENED: 6,
  REACTION: 7,
} as const;

/** Numeric wire enum for VFS comment reaction operations. */
export const VFS_REACTION_OP = {
  ADD: 1,
  REMOVE: 2,
} as const;

export type CosmosVfsCommentKind = (typeof VFS_COMMENT_KIND)[keyof typeof VFS_COMMENT_KIND];
export type CosmosVfsReactionOp = (typeof VFS_REACTION_OP)[keyof typeof VFS_REACTION_OP];

export type CosmosVfsFilesystemId = "user" | "org" | "space";

export interface CosmosVfsScope {
  filesystemId: CosmosVfsFilesystemId;
  spaceId: string;
}

export interface CosmosVfsChange {
  path: string;
  seq: number;
  size: number;
  mtime?: string;
  deleted?: boolean;
}

export interface CosmosVfsFetchChangesResult {
  latestSeq: number;
  changes: CosmosVfsChange[];
}

export interface CosmosVfsFileContent {
  path: string;
  content: Uint8Array;
  seq?: number;
  size?: number;
  fileId?: string;
  mtime?: string;
}

export interface CosmosVfsVersionedFile {
  path: string;
  versionCount: number;
  latestTimestamp: string;
  deleted?: boolean;
}

export interface CosmosVfsFileVersion {
  timestamp: string;
  seq: number;
  size: number;
  deleted?: boolean;
  modifiedBy?: string;
  modifiedByUserId?: string;
  modifiedByUserName?: string;
  agentId?: string;
}

export interface CosmosVfsReadVersionResult {
  content: Uint8Array;
  seq: number;
  size: number;
  modifiedBy?: string;
  path?: string;
  fileId?: string;
  mtime?: string;
  modifiedAt?: string;
}

export interface CosmosVfsCommitResult {
  newSeq?: number;
}

export interface ResolvedVfsTarget {
  readonly mode: "file_id" | "path" | "scope_only";
  readonly filesystemId: string;
  readonly spaceId: string;
  readonly fileId?: string;
  readonly path?: string;
  readonly scopeLabel: string;
}

export interface CosmosVfsFileIdentity {
  fileId: string;
  currentPath: string;
  webAppBaseUrl?: string;
  appPathPrefix?: string;
}

export interface CosmosVfsResolvedIdentity {
  filesystemId: string;
  spaceId: string;
  ownerUserId: string;
  currentPath: string;
  deleted: boolean;
  callerUserId: string;
}

export interface CosmosVfsCommentEvent {
  eventId?: string;
  commentId?: string;
  parentId?: string;
  fileId?: string;
  path?: string;
  kind: CosmosVfsCommentKind;
  body?: string;
  authorId?: string;
  authorDisplayName?: string;
  agentId?: string;
  createdAt?: string;
  anchor?: Record<string, unknown>;
  reactionEmoji?: string;
  reactionOp?: CosmosVfsReactionOp;
}

export interface CosmosVfsCommentInput {
  kind: CosmosVfsCommentKind;
  commentId?: string;
  parentId?: string;
  body?: string;
  anchor?: Record<string, unknown>;
  reactionEmoji?: string;
  reactionOp?: CosmosVfsReactionOp;
}

export interface CosmosVfsListCommentsParams {
  filesystemId?: string;
  spaceId?: string;
  path?: string;
  fileId?: string;
  pageToken?: string;
  signal?: AbortSignal;
}

export interface CosmosVfsAppendCommentParams {
  filesystemId?: string;
  spaceId?: string;
  path?: string;
  fileId?: string;
  event: CosmosVfsCommentInput;
  signal?: AbortSignal;
}

/** Address VFS content either by stable `fileId` or by `(filesystemId, paths)`. */
export type CosmosVfsFetchContentParams =
  | { fileId: string; signal?: AbortSignal }
  | { filesystemId: string; spaceId?: string; paths: readonly string[]; signal?: AbortSignal };

export interface CosmosVfsUploadResult {
  fileId: string;
  seq: number;
  size: number;
  sha256Hex: string;
}

export interface CosmosKbManifest {
  version: string;
  sha256: string;
}

export interface CosmosKbFileEntry {
  path: string;
  deleted: boolean;
  content: Uint8Array;
  sizeBytes: number;
}

export interface CosmosKbSnapshot {
  version: string;
  files: CosmosKbFileEntry[];
  nonDeletedCount: number;
  totalBytes: number;
}

export type CosmosKbPreviewEntry = Omit<CosmosKbFileEntry, "content">;

export interface CosmosKbPreview {
  readonly version: string;
  readonly files: readonly CosmosKbPreviewEntry[];
  readonly nonDeletedCount: number;
  readonly totalBytes: number;
}

export type CosmosKbLocalEntry =
  | {
      readonly path: string;
      readonly kind: "file";
      readonly sha256: string;
    }
  | {
      readonly path: string;
      readonly kind: "symlink";
      readonly linkTarget: string;
      readonly identity: string;
    };

/** Pre-flight local diff plan whose `approvalDigest` binds apply to the reviewed filesystem state. */
export interface CosmosKbLocalPlan {
  readonly removals: CosmosKbLocalEntry[];
  readonly modified: CosmosKbLocalEntry[];
  readonly approvalDigest: string;
  readonly restoreBackupPath?: string;
  readonly leftoverBackups: string[];
  readonly legacyUnscopedDirs: string[];
}

/** Parameters for applying a KB snapshot only when live state still matches `approvedPlan`. */
export interface ApplyKbSnapshotParams {
  targetDir: string;
  snapshot: CosmosKbSnapshot;
  approvedPlan: CosmosKbLocalPlan;
  /** Containment root enforced when `restrictToRoot` is true. */
  allowedRoot?: string;
  restrictToRoot?: boolean;
  signal?: AbortSignal;
}

export type CosmosKbLocalSyncResult =
  | {
      published: false;
      reason: string;
      filesWritten: 0;
      localFilesRemoved: 0;
    }
  | {
      published: true;
      version: string;
      targetDir: string;
      filesWritten: number;
      localFilesRemoved: number;
      restoredFromBackupPath?: string;
      backupCleanupWarning?: string;
    };
