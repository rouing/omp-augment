// UI domain module: interactive /cosmos vfs and /cosmos kb flows (strictly acyclic leaf over ui-core/guards/format/client-vfs-kb/uploads/client-core/types).

import { createHash } from "node:crypto";
import { realpath } from "node:fs/promises";
import { resolve } from "node:path";
import {
  CONTROL_CHAR_RE,
  redactSecretLeaves,
  sanitizeCosmosErrorMessage,
  sanitizeForDisplay,
} from "../client-core.ts";
import {
  applyKbSnapshotToDir,
  formatVfsScopeLabel,
  listLocalKbRemovals,
  resolveVfsTarget,
  validateKbTargetDir,
  validateVfsPath,
  validateVfsScope,
} from "../client/vfs-kb.ts";
import {
  UNTRUSTED_VFS_TEXT_FOOTER,
  UNTRUSTED_VFS_TEXT_HEADER,
  buildActionApprovalPrompt,
  cleanOneLine,
  formatExactIdentifier,
  formatUntrustedCardLines,
  formatUntrustedKbPreview,
  formatUntrustedVfsComments,
  formatUntrustedVfsText,
} from "../format.ts";
import {
  isInteractiveTuiMainSession,
  runGuardedTuiOnlyMutation,
} from "../guards.ts";
import type { CosmosClientLike } from "../tools-shared.ts";
import {
  MAX_VFS_BINARY_READ_BYTES,
  VFS_COMMENT_KIND,
  isRecord,
  type CosmosVfsChange,
  type CosmosVfsCommentEvent,
  type CosmosVfsScope,
  type ResolvedVfsTarget,
} from "../types.ts";
import {
  MAX_LABEL_CHARS,
  pickFromList,
  resolveUiSpaceId,
  runLinkInspection,
  showDetailCard,
  type CosmosCommandContextLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
  type CosmosUiRuntime,
} from "../ui-core.ts";
import { readLocalFileForUpload } from "../uploads.ts";

const MAX_VFS_DISPLAY_CHARS = 8_000;
const MAX_VFS_PAGES = 20;
const DESTRUCTIVE_HEADER = "DESTRUCTIVE — CANNOT BE UNDONE";
const VFS_USAGE = "Usage: /cosmos vfs [user | org | space <spaceId>]";
const KB_USAGE = "Usage: /cosmos kb [manifest | preview | sync]";

export interface VfsKbFlowsDeps<TSettings extends { defaultSpaceId: string } = { defaultSpaceId: string }> {
  runtime: CosmosUiRuntime;
  loadSettings: (ctx?: CosmosCommandContextLike) => TSettings;
  getClient: (ctx: CosmosCommandContextLike, settings: TSettings) => Promise<CosmosClientLike>;
}

async function collectAllPages<T>(
  fetchPage: (pageToken: string | undefined) => Promise<{ items: readonly T[]; nextPageToken?: string }>,
  signal: AbortSignal,
): Promise<{ items: T[]; truncated: boolean }> {
  const items: T[] = [];
  const seenTokens = new Set<string>();
  let pageToken: string | undefined;

  for (let page = 0; page < MAX_VFS_PAGES; page++) {
    if (signal.aborted) {
      return { items, truncated: false };
    }
    const res = await fetchPage(pageToken);
    if (signal.aborted) {
      return { items, truncated: false };
    }
    items.push(...res.items);
    const nextToken = res.nextPageToken;
    if (!nextToken || nextToken.trim().length === 0) {
      return { items, truncated: false };
    }
    if (seenTokens.has(nextToken)) {
      return { items, truncated: true };
    }
    seenTokens.add(nextToken);
    pageToken = nextToken;
  }

  return { items, truncated: true };
}

function commentTargetParams(target: ResolvedVfsTarget): {
  fileId?: string;
  filesystemId?: string;
  spaceId?: string;
  path?: string;
} {
  if (target.mode === "file_id" && target.fileId) {
    return { fileId: target.fileId };
  }
  return {
    filesystemId: target.filesystemId,
    spaceId: target.spaceId,
    ...(target.path ? { path: target.path } : {}),
  };
}

function commentTargetFields(target: ResolvedVfsTarget): Array<{ label: string; value: string; exact: true }> {
  if (target.mode === "file_id" && target.fileId) {
    return [{ label: "File ID", value: target.fileId, exact: true }];
  }
  const fields: Array<{ label: string; value: string; exact: true }> = [
    { label: "Scope", value: target.scopeLabel, exact: true },
  ];
  if (target.path) {
    fields.push({ label: "Path", value: target.path, exact: true });
  }
  return fields;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "unknown";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

function resolveModifiedBy(ctx: CosmosCommandContextLike): string {
  const candidate = (ctx.agent?.name || ctx.agent?.id || "tui-user").trim();
  const safe = cleanOneLine(candidate, "tui-user", 80);
  return safe.length > 0 && !CONTROL_CHAR_RE.test(safe) ? safe : "tui-user";
}

function requireTextInput(raw: string, fieldName: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || CONTROL_CHAR_RE.test(trimmed)) {
    throw new Error(`Invalid ${fieldName}: must be a non-empty single-line value.`);
  }
  return trimmed;
}

async function promptText(
  ctx: CosmosCommandContextLike,
  title: string,
  placeholder: string,
  signal: AbortSignal,
): Promise<string | undefined> {
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("Interactive text input is unavailable.", "warning");
    return undefined;
  }
  const raw = await ctx.ui.input(title, placeholder, { signal });
  if (signal.aborted || raw === undefined) return undefined;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

async function promptCommentBody(
  ctx: CosmosCommandContextLike,
  title: string,
  signal: AbortSignal,
): Promise<string | undefined> {
  const raw = typeof ctx.ui?.editor === "function"
    ? await ctx.ui.editor(title, "", { signal }, { promptStyle: true })
    : typeof ctx.ui?.input === "function"
      ? await ctx.ui.input(title, "Enter comment…", { signal })
      : undefined;
  if (signal.aborted || raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    ctx.ui?.notify?.("Cancelled (empty comment).", "info");
    return undefined;
  }
  return raw;
}

function splitFirstToken(input: string): { head: string; tail: string } {
  const trimmed = input.trim();
  const idx = trimmed.search(/\s/);
  if (idx === -1) return { head: trimmed, tail: "" };
  return { head: trimmed.slice(0, idx), tail: trimmed.slice(idx).trim() };
}

function commentKindLabel(kind: number): string {
  if (kind === VFS_COMMENT_KIND.CREATED) return "created";
  if (kind === VFS_COMMENT_KIND.EDITED) return "edited";
  if (kind === VFS_COMMENT_KIND.RESOLVED) return "resolved";
  if (kind === VFS_COMMENT_KIND.DELETED) return "deleted";
  if (kind === VFS_COMMENT_KIND.REANCHORED) return "reanchored";
  if (kind === VFS_COMMENT_KIND.REOPENED) return "reopened";
  if (kind === VFS_COMMENT_KIND.REACTION) return "reaction";
  return `kind:${kind}`;
}

export function createVfsKbFlows<TSettings extends { defaultSpaceId: string } = { defaultSpaceId: string }>(
  deps: VfsKbFlowsDeps<TSettings>,
) {
  const { runtime, loadSettings, getClient } = deps;

  const resolveScope = async (
    ctx: CosmosCommandContextLike,
    rawArgs: string | undefined,
    signal: AbortSignal,
  ): Promise<CosmosVfsScope | undefined> => {
    const trimmed = rawArgs?.trim() ?? "";
    const settings = loadSettings(ctx);
    const activeSpaceId = (() => {
      try {
        return resolveUiSpaceId(settings, runtime);
      } catch {
        return undefined;
      }
    })();

    if (trimmed.length > 0) {
      const { head, tail } = splitFirstToken(trimmed);
      const lower = head.toLowerCase();
      if (lower === "user" || lower === "org" || lower === "tenant") {
        if (tail.length > 0) {
          ctx.ui?.notify?.(`Scope "${lower}" does not accept extra arguments.\n${VFS_USAGE}`, "warning");
          return undefined;
        }
        return validateVfsScope({ filesystemId: lower });
      }
      if (lower === "space") {
        const spaceId = tail.length > 0 ? tail : activeSpaceId;
        if (!spaceId) {
          const prompted = await promptText(ctx, "VFS Space ID", "Enter Space ID…", signal);
          if (!prompted) return undefined;
          return validateVfsScope({ filesystemId: "space", spaceId: prompted });
        }
        return validateVfsScope({ filesystemId: "space", spaceId });
      }
      ctx.ui?.notify?.(`Unknown VFS scope "${cleanOneLine(head, "unknown", 40)}".\n${VFS_USAGE}`, "warning");
      return undefined;
    }

    const scopeChoice = await pickFromList(
      ctx,
      "Cosmos VFS Scope",
      [
        { label: "user", description: "Personal user filesystem", value: "user" as const },
        { label: "org", description: "Organization-wide shared filesystem", value: "org" as const },
        {
          label: "space",
          description: activeSpaceId ? `Space filesystem (active: ${cleanOneLine(activeSpaceId)})` : "Space filesystem (prompt for Space ID)",
          value: "space" as const,
        },
      ],
      { noun: "scopes", signal },
    );
    if (!scopeChoice || signal.aborted) return undefined;
    if (scopeChoice !== "space") {
      return validateVfsScope({ filesystemId: scopeChoice });
    }
    const hint = activeSpaceId ? `Leave blank or enter Space ID (active: ${cleanOneLine(activeSpaceId)})` : "Enter Space ID…";
    const entered = await promptText(ctx, "VFS Space ID", hint, signal);
    const spaceId = entered ?? activeSpaceId;
    if (!spaceId || signal.aborted) return undefined;
    return validateVfsScope({ filesystemId: "space", spaceId });
  };

  const readFileFlow = async (
    ctx: CosmosCommandContextLike,
    client: CosmosClientLike,
    scope: CosmosVfsScope,
    rawPath: string | undefined,
    signal: AbortSignal,
  ): Promise<void> => {
    if (typeof client.fetchVfsContent !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support reading VFS files.", "error");
      return;
    }
    const pathInput = rawPath ?? await promptText(ctx, "Read VFS File", "path/to/file.md", signal);
    if (!pathInput || signal.aborted) return;
    const validPath = validateVfsPath(pathInput);
    const result = await fetchAndFormatVfsFile(client, scope, validPath, signal, false);
    if (result.status === "aborted" || result.status === "unsupported") return;
    if (result.status === "missing") {
      ctx.ui?.notify?.(`VFS file not found: ${cleanOneLine(validPath)}.`, "info");
      return;
    }
    const { file, formatted } = result;
    const notes: string[] = [];
    if (formatted.binary) notes.push("binary content");
    if (formatted.truncated) notes.push(`truncated to ${MAX_VFS_DISPLAY_CHARS} chars`);
    const lines = [
      `Scope: ${formatVfsScopeLabel(scope)} · seq:${file.seq ?? "unknown"}${notes.length > 0 ? ` · ${notes.join(", ")}` : ""}`,
      "",
      ...formatted.text.split("\n"),
    ];
    await showDetailCard(ctx, {
      title: `VFS File · ${cleanOneLine(file.path || validPath, validPath, 60)}`,
      lines,
      signal,
    });
  };

  const fileVersionsFlow = async (
    ctx: CosmosCommandContextLike,
    client: CosmosClientLike,
    scope: CosmosVfsScope,
    rawPath: string | undefined,
    signal: AbortSignal,
  ): Promise<void> => {
    if (typeof client.listVfsFileVersions !== "function" || typeof client.readVfsFileVersion !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support VFS file version history.", "error");
      return;
    }
    const pathInput = rawPath ?? await promptText(ctx, "VFS File Versions", "path/to/file.md", signal);
    if (!pathInput || signal.aborted) return;
    const validPath = validateVfsPath(pathInput);
    const { items: versions, truncated } = await collectAllPages(
      async (pageToken) => {
        if (typeof client.listVfsFileVersions !== "function") {
          return { items: [] };
        }
        const res = await client.listVfsFileVersions({
          filesystemId: scope.filesystemId,
          spaceId: scope.spaceId,
          path: validPath,
          ...(pageToken ? { pageToken } : {}),
          signal,
        });
        return { items: res.versions, nextPageToken: res.nextPageToken };
      },
      signal,
    );
    if (signal.aborted) return;
    if (truncated) {
      ctx.ui?.notify?.(`Version history truncated after ${versions.length} versions loaded; more may exist.`, "warning");
    }
    if (versions.length === 0) {
      ctx.ui?.notify?.(`No version history found for ${cleanOneLine(validPath)}.`, "info");
      return;
    }
    const picked = await pickFromList(
      ctx,
      `Versions · ${cleanOneLine(validPath, validPath, 48)}${truncated ? " (truncated)" : ""}`,
      versions.map((v) => ({
        label: `${cleanOneLine(v.timestamp, "(no timestamp)", 40)} [seq:${v.seq}]${v.deleted ? " [deleted]" : ""}`,
        description: `${formatBytes(v.size)}${v.modifiedByUserName || v.modifiedBy ? ` · by:${cleanOneLine(v.modifiedByUserName || v.modifiedBy, "", 40)}` : ""}`,
        value: v,
      })),
      { noun: "versions", signal },
    );
    if (!picked || signal.aborted) return;
    const versionContent = await client.readVfsFileVersion({
      filesystemId: scope.filesystemId,
      spaceId: scope.spaceId,
      path: validPath,
      timestamp: picked.timestamp,
      ...(picked.seq > 0 ? { seq: picked.seq } : {}),
      signal,
    });
    if (signal.aborted) return;
    const formatted = formatUntrustedVfsText(versionContent.content, {
      path: validPath,
      maxChars: MAX_VFS_DISPLAY_CHARS,
    });
    const notes: string[] = [];
    if (formatted.binary) notes.push("binary content");
    if (formatted.truncated) notes.push(`truncated to ${MAX_VFS_DISPLAY_CHARS} chars`);
    await showDetailCard(ctx, {
      title: `VFS Version · ${cleanOneLine(validPath, validPath, 48)} @ seq:${versionContent.seq}`,
      lines: [
        `Scope: ${formatVfsScopeLabel(scope)} · Timestamp: ${cleanOneLine(picked.timestamp, "", 48)} · Size: ${formatBytes(versionContent.size)}${notes.length > 0 ? ` · ${notes.join(", ")}` : ""}`,
        ...(versionContent.modifiedBy ? [`Modified by: ${cleanOneLine(versionContent.modifiedBy, "", 60)}`] : []),
        "",
        ...sanitizeForDisplay(formatted.text).split("\n"),
      ],
      signal,
    });
  };

  const deleteFileFlow = async (
    ctx: CosmosCommandContextLike,
    client: CosmosClientLike,
    scope: CosmosVfsScope,
    rawPath: string | undefined,
    knownBaseSeq: number | undefined,
    signal: AbortSignal,
  ): Promise<void> => {
    if (!isInteractiveTuiMainSession(ctx)) {
      ctx.ui?.notify?.("Deleting a VFS file requires an interactive TUI main session.", "warning");
      return;
    }
    if (typeof client.commitVfsChanges !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support committing VFS changes.", "error");
      return;
    }
    const pathInput = rawPath ?? await promptText(ctx, "Delete VFS File", "path/to/file.md", signal);
    if (!pathInput || signal.aborted) return;
    const validPath = validateVfsPath(pathInput);
    const scopeLabel = formatVfsScopeLabel(scope);

    const outcome = await runGuardedTuiOnlyMutation({
      action: "delete_vfs_file",
      ctx,
      getOwnerContext: runtime.getOwnerContext,
      getSessionEpoch: runtime.getSessionEpoch,
      signal,
      prepare: async () => {
        if (knownBaseSeq !== undefined && Number.isSafeInteger(knownBaseSeq) && knownBaseSeq > 0) {
          return { baseSeq: knownBaseSeq };
        }
        if (typeof client.fetchVfsChanges !== "function") {
          throw new Error("Cannot determine current VFS baseSeq because fetchVfsChanges is unavailable.");
        }
        const changes = await client.fetchVfsChanges({
          filesystemId: scope.filesystemId,
          spaceId: scope.spaceId,
          afterSeq: 0,
          pathPrefix: validPath,
          signal,
        });
        const match = changes.changes.find((c) => c.path === validPath);
        if (!match || match.deleted) {
          throw new Error(`Active VFS file ${formatExactIdentifier(validPath)} was not found in scope ${formatExactIdentifier(scopeLabel)}.`);
        }
        if (!Number.isSafeInteger(match.seq) || match.seq <= 0) {
          throw new Error(`Invalid VFS baseSeq for ${formatExactIdentifier(validPath)}: expected a positive integer sequence.`);
        }
        return { baseSeq: match.seq, size: match.size };
      },
      buildPrompt: (prepared: { baseSeq: number; size?: number }) => {
        const exactFields = [
          { label: "Scope", value: scopeLabel, exact: true },
          { label: "Path", value: validPath, exact: true },
          { label: "Base Seq", value: String(prepared.baseSeq), exact: true },
        ];
        return buildActionApprovalPrompt(
          "Delete VFS File",
          [
            { label: "Warning", value: `${DESTRUCTIVE_HEADER}: permanently deletes the remote VFS file.` },
            ...exactFields,
            ...(prepared.size !== undefined ? [{ label: "Size", value: formatBytes(prepared.size) }] : []),
          ],
          {
            header: DESTRUCTIVE_HEADER,
            compactFields: exactFields,
          },
        );
      },
      execute: async (prepared) => {
        const res = await client.commitVfsChanges?.({
          filesystemId: scope.filesystemId,
          spaceId: scope.spaceId,
          fileChanges: [{ path: validPath, deleted: true, baseSeq: prepared.baseSeq }],
          modifiedBy: resolveModifiedBy(ctx),
          signal,
        });
        return res;
      },
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    const newSeqLabel = outcome.value?.newSeq !== undefined ? String(outcome.value.newSeq) : "unknown";
    ctx.ui?.notify?.(
      `Deleted VFS file ${scopeLabel}:${cleanOneLine(validPath)} (newSeq=${newSeqLabel}).`,
      "info",
    );
  };

  const uploadFileFlow = async (
    ctx: CosmosCommandContextLike,
    client: CosmosClientLike,
    scope: CosmosVfsScope,
    signal: AbortSignal,
  ): Promise<void> => {
    if (!isInteractiveTuiMainSession(ctx)) {
      ctx.ui?.notify?.("Uploading to VFS requires an interactive TUI main session.", "warning");
      return;
    }
    if (typeof client.uploadVfsFile !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support uploading VFS files.", "error");
      return;
    }
    const localInput = await promptText(ctx, "Upload Local File to VFS", "path/to/local/file", signal);
    if (!localInput || signal.aborted) return;
    const baseDir = typeof ctx.cwd === "string" && ctx.cwd.trim().length > 0 ? ctx.cwd : process.cwd();
    const resolvedLocal = resolve(baseDir, localInput);
    const prepared = await readLocalFileForUpload(resolvedLocal);
    if (prepared.sizeBytes > MAX_VFS_BINARY_READ_BYTES) {
      ctx.ui?.notify?.(
        `File exceeds VFS upload limit (${formatBytes(prepared.sizeBytes)} > ${formatBytes(MAX_VFS_BINARY_READ_BYTES)}).`,
        "error",
      );
      return;
    }
    const remoteInput = await promptText(ctx, "Remote VFS Destination Path", prepared.filename, signal);
    if (!remoteInput || signal.aborted) return;
    const remotePath = validateVfsPath(remoteInput);
    const scopeLabel = formatVfsScopeLabel(scope);

    const outcome = await runGuardedTuiOnlyMutation({
      action: "upload_vfs_file",
      ctx,
      getOwnerContext: runtime.getOwnerContext,
      getSessionEpoch: runtime.getSessionEpoch,
      signal,
      prepare: async () => {
        if (typeof client.fetchVfsChanges !== "function") {
          throw new Error("Cannot determine current VFS baseSeq because fetchVfsChanges is unavailable.");
        }
        const changes = await client.fetchVfsChanges({
          filesystemId: scope.filesystemId,
          spaceId: scope.spaceId,
          afterSeq: 0,
          pathPrefix: remotePath,
          signal,
        });
        const existing = changes.changes.find((c) => c.path === remotePath && !c.deleted);
        if (!existing) {
          return { baseSeq: -1 };
        }
        if (!Number.isSafeInteger(existing.seq) || existing.seq <= 0) {
          throw new Error(`Invalid existing VFS sequence for ${formatExactIdentifier(remotePath)}: refusing to upload with baseSeq=-1.`);
        }
        return { baseSeq: existing.seq };
      },
      buildPrompt: ({ baseSeq }) => {
        const baseSeqLabel = baseSeq === -1 ? "-1 (create new file)" : String(baseSeq);
        const compactFields = [
          { label: "Scope", value: scopeLabel, exact: true },
          { label: "Local Path", value: resolvedLocal, exact: true },
          { label: "Remote Path", value: remotePath, exact: true },
          { label: "Base Seq", value: baseSeqLabel, exact: true },
          { label: "Size", value: formatBytes(prepared.sizeBytes) },
        ];
        return buildActionApprovalPrompt(
          "Upload Local File to Cosmos VFS",
          [
            { label: "Scope", value: scopeLabel, exact: true },
            { label: "Local Path", value: resolvedLocal, exact: true },
            { label: "Remote Path", value: remotePath, exact: true },
            { label: "Size", value: `${formatBytes(prepared.sizeBytes)} (${prepared.sizeBytes} bytes)` },
            { label: "SHA-256", value: prepared.sha256Hex, exact: true },
            { label: "Base Seq", value: baseSeqLabel, exact: true },
          ],
          { compactFields },
        );
      },
      execute: async ({ baseSeq }) => client.uploadVfsFile?.({
        filesystemId: scope.filesystemId,
        spaceId: scope.spaceId,
        path: remotePath,
        baseSeq,
        bytes: prepared.bytes,
        modifiedBy: resolveModifiedBy(ctx),
        signal,
      }),
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    const uploaded = outcome.value;
    ctx.ui?.notify?.(
      `Uploaded ${scopeLabel}:${cleanOneLine(remotePath)} (${formatBytes(uploaded?.size ?? prepared.sizeBytes)}, seq=${uploaded?.seq ?? 0}).`,
      "info",
    );
  };

  const commentsFlow = async (
    ctx: CosmosCommandContextLike,
    client: CosmosClientLike,
    scope: CosmosVfsScope,
    targetPath: string | undefined,
    signal: AbortSignal,
  ): Promise<void> => {
    if (typeof client.listVfsComments !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support listing VFS comments.", "error");
      return;
    }
    const validPath = targetPath ? validateVfsPath(targetPath) : undefined;
    const scopeLabel = formatVfsScopeLabel(scope);
    const { items: events, truncated } = await collectAllPages(
      async (pageToken) => {
        if (typeof client.listVfsComments !== "function") {
          return { items: [] };
        }
        const res = await client.listVfsComments({
          filesystemId: scope.filesystemId,
          spaceId: scope.spaceId,
          ...(validPath ? { path: validPath } : {}),
          ...(pageToken ? { pageToken } : {}),
          signal,
        });
        return { items: res.events, nextPageToken: res.nextPageToken };
      },
      signal,
    );
    if (signal.aborted) return;

    const truncationNotice = truncated
      ? [`[truncated after ${events.length} comments loaded; more may exist]`, ""]
      : [];
    const canMutate = isInteractiveTuiMainSession(ctx) && typeof client.appendVfsComment === "function";
    const commentIds = events.filter((e) => e.commentId && e.commentId.trim().length > 0);
    const framed = formatUntrustedVfsComments(events, MAX_VFS_DISPLAY_CHARS);
    const action = await showDetailCard(ctx, {
      title: `VFS Comments · ${scopeLabel}${validPath ? `:${cleanOneLine(validPath, validPath, 40)}` : ""}${truncated ? " (truncated)" : ""}`,
      lines: [...truncationNotice, ...sanitizeForDisplay(framed).split("\n")],
      extraActions: canMutate
        ? [
            { label: "Add comment", value: "add" },
            ...(commentIds.length > 0
              ? [
                  { label: "Reply to comment", value: "reply" },
                  { label: "Resolve comment", value: "resolve" },
                  { label: "Reopen comment", value: "reopen" },
                  { label: `Delete comment (${DESTRUCTIVE_HEADER})`, value: "delete" },
                ]
              : []),
          ]
        : [],
      signal,
    });
    if (action === "back" || signal.aborted) return;

    const pickCommentEvent = async (title: string): Promise<CosmosVfsCommentEvent | undefined> => {
      const items: CosmosListItem<CosmosVfsCommentEvent>[] = commentIds.map((ev) => {
        const author = ev.authorDisplayName ?? ev.authorId ?? ev.agentId;
        const meta = [
          author ? cleanOneLine(author, "", 40) : undefined,
          ev.createdAt ? cleanOneLine(ev.createdAt, "", 32) : undefined,
        ].filter((part): part is string => part !== undefined && part.length > 0);
        const bodyOrTarget = ev.body || ev.path || (ev.fileId ? `file:${ev.fileId}` : "");
        const desc = [
          ...meta,
          bodyOrTarget ? cleanOneLine(bodyOrTarget, "", 100) : undefined,
        ].filter((part): part is string => part !== undefined && part.length > 0).join(" · ");
        return {
          label: `${cleanOneLine(ev.commentId, "comment", 40)} [${commentKindLabel(ev.kind)}]`,
          description: desc,
          value: ev,
        };
      });
      return pickFromList(ctx, title, items, { noun: "comments", signal });
    };

    const resolveCommentEventTarget = (
      ev: CosmosVfsCommentEvent,
      requirePathOrFileId: boolean,
    ): ResolvedVfsTarget => {
      const eventPath = ev.path && ev.path.trim().length > 0 ? ev.path : undefined;
      const eventFileId = ev.fileId && ev.fileId.trim().length > 0 ? ev.fileId : undefined;
      if (eventPath) {
        return resolveVfsTarget(
          { filesystemId: scope.filesystemId, spaceId: scope.spaceId, path: eventPath },
          { requirePathOrFileId },
        );
      }
      if (eventFileId) {
        return resolveVfsTarget({ fileId: eventFileId }, { requirePathOrFileId });
      }
      return resolveVfsTarget(
        { filesystemId: scope.filesystemId, spaceId: scope.spaceId, ...(validPath ? { path: validPath } : {}) },
        { requirePathOrFileId },
      );
    };

    if (action === "add") {
      const commentPath = validPath ?? (await promptText(ctx, "Comment VFS Path", "path/to/file.md", signal));
      const normalizedPath = commentPath ? validateVfsPath(commentPath) : undefined;
      if (!normalizedPath || signal.aborted) return;
      const target = resolveVfsTarget(
        { filesystemId: scope.filesystemId, spaceId: scope.spaceId, path: normalizedPath },
        { requirePathOrFileId: true },
      );
      const body = await promptCommentBody(ctx, `Add Comment on ${cleanOneLine(normalizedPath)}`, signal);
      if (!body || signal.aborted) return;
      const outcome = await runGuardedTuiOnlyMutation({
        action: "add_vfs_comment",
        ctx,
        getOwnerContext: runtime.getOwnerContext,
        getSessionEpoch: runtime.getSessionEpoch,
        signal,
        buildPrompt: () => {
          const targetFields = commentTargetFields(target);
          return buildActionApprovalPrompt(
            "Add VFS Comment",
            [
              ...targetFields,
              { label: "Kind", value: "CREATED (1)" },
              { label: `Body (${body.length} chars)`, value: cleanOneLine(body, "(empty)", 160) },
            ],
            {
              compactFields: [
                ...targetFields,
                { label: "Kind", value: "CREATED (1)" },
              ],
            },
          );
        },
        execute: async () => client.appendVfsComment?.({
          ...commentTargetParams(target),
          event: { kind: VFS_COMMENT_KIND.CREATED, body },
          signal,
        }),
      });
      ctx.ui?.notify?.(outcome.ok ? "Added VFS comment." : outcome.reason, outcome.ok ? "info" : "warning");
      return;
    }

    if (action === "reply") {
      const parent = await pickCommentEvent("Reply to VFS Comment");
      if (!parent?.commentId || signal.aborted) return;
      const parentId = requireTextInput(parent.commentId, "commentId");
      const target = resolveCommentEventTarget(parent, true);
      const body = await promptCommentBody(ctx, `Reply to ${cleanOneLine(parentId)}`, signal);
      if (!body || signal.aborted) return;
      const outcome = await runGuardedTuiOnlyMutation({
        action: "reply_vfs_comment",
        ctx,
        getOwnerContext: runtime.getOwnerContext,
        getSessionEpoch: runtime.getSessionEpoch,
        signal,
        buildPrompt: () => {
          const targetFields = commentTargetFields(target);
          const compactFields = [
            ...targetFields,
            { label: "Parent Comment ID", value: parentId, exact: true },
          ];
          return buildActionApprovalPrompt(
            "Reply to VFS Comment",
            [
              ...compactFields,
              { label: "Kind", value: "CREATED (1)" },
              { label: `Body (${body.length} chars)`, value: cleanOneLine(body, "(empty)", 160) },
            ],
            { compactFields },
          );
        },
        execute: async () => client.appendVfsComment?.({
          ...commentTargetParams(target),
          event: {
            kind: VFS_COMMENT_KIND.CREATED,
            parentId,
            body,
          },
          signal,
        }),
      });
      ctx.ui?.notify?.(outcome.ok ? "Posted VFS comment reply." : outcome.reason, outcome.ok ? "info" : "warning");
      return;
    }

    if (action === "resolve" || action === "reopen" || action === "delete") {
      const selected = await pickCommentEvent(
        action === "delete" ? `Delete VFS Comment (${DESTRUCTIVE_HEADER})` : `${action === "resolve" ? "Resolve" : "Reopen"} VFS Comment`,
      );
      if (!selected?.commentId || signal.aborted) return;
      const commentId = requireTextInput(selected.commentId, "commentId");
      const target = resolveCommentEventTarget(selected, false);
      const kind = action === "resolve"
        ? VFS_COMMENT_KIND.RESOLVED
        : action === "reopen"
          ? VFS_COMMENT_KIND.REOPENED
          : VFS_COMMENT_KIND.DELETED;
      const isDelete = action === "delete";
      const outcome = await runGuardedTuiOnlyMutation({
        action: isDelete ? "delete_vfs_comment" : `${action}_vfs_comment`,
        ctx,
        getOwnerContext: runtime.getOwnerContext,
        getSessionEpoch: runtime.getSessionEpoch,
        signal,
        buildPrompt: () => {
          const targetFields = commentTargetFields(target);
          const compactFields = [
            ...targetFields,
            { label: "Comment ID", value: commentId, exact: true },
          ];
          return buildActionApprovalPrompt(
            isDelete ? "Delete VFS Comment" : `${action === "resolve" ? "Resolve" : "Reopen"} VFS Comment`,
            [
              ...(isDelete ? [{ label: "Warning", value: `${DESTRUCTIVE_HEADER}: permanently deletes the remote VFS comment.` }] : []),
              ...compactFields,
              { label: "Kind", value: `${commentKindLabel(kind)} (${kind})` },
            ],
            {
              ...(isDelete ? { header: DESTRUCTIVE_HEADER } : {}),
              compactFields,
            },
          );
        },
        execute: async () => client.appendVfsComment?.({
          ...commentTargetParams(target),
          event: { kind, commentId },
          signal,
        }),
      });
      if (!outcome.ok) {
        ctx.ui?.notify?.(outcome.reason, "warning");
        return;
      }
      ctx.ui?.notify?.(
        `${action === "delete" ? "Deleted" : action === "resolve" ? "Resolved" : "Reopened"} VFS comment ${cleanOneLine(commentId)}.`,
        "info",
      );
    }
  };

  const showFileActions = async (
    ctx: CosmosCommandContextLike,
    client: CosmosClientLike,
    scope: CosmosVfsScope,
    filePath: string,
    baseSeq: number | undefined,
    isDeleted: boolean,
    signal: AbortSignal,
  ): Promise<void> => {
    const canDelete = isInteractiveTuiMainSession(ctx) && !isDeleted;
    const choice = await pickFromList(
      ctx,
      `VFS · ${cleanOneLine(filePath, filePath, 50)}`,
      [
        { label: "Read file", value: "read" as const },
        { label: "File versions", value: "versions" as const },
        { label: "Comments", value: "comments" as const },
        ...(canDelete
          ? [{ label: "Delete file", description: DESTRUCTIVE_HEADER, value: "delete" as const }]
          : []),
      ],
      { noun: "actions", signal },
    );
    if (!choice || signal.aborted) return;
    if (choice === "read") {
      await readFileFlow(ctx, client, scope, filePath, signal);
      return;
    }
    if (choice === "versions") {
      await fileVersionsFlow(ctx, client, scope, filePath, signal);
      return;
    }
    if (choice === "comments") {
      await commentsFlow(ctx, client, scope, filePath, signal);
      return;
    }
    await deleteFileFlow(ctx, client, scope, filePath, baseSeq, signal);
  };

  const browseFilesFlow = async (
    ctx: CosmosCommandContextLike,
    client: CosmosClientLike,
    scope: CosmosVfsScope,
    versioned: boolean,
    signal: AbortSignal,
  ): Promise<void> => {
    if (versioned) {
      if (typeof client.listVfsVersionedFiles !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support listing versioned VFS files.", "error");
        return;
      }
      const { items: files, truncated } = await collectAllPages(
        async (pageToken) => {
          if (typeof client.listVfsVersionedFiles !== "function") {
            return { items: [] };
          }
          const res = await client.listVfsVersionedFiles({
            filesystemId: scope.filesystemId,
            spaceId: scope.spaceId,
            includeDeleted: true,
            ...(pageToken ? { pageToken } : {}),
            signal,
          });
          return { items: res.files, nextPageToken: res.nextPageToken };
        },
        signal,
      );
      if (signal.aborted) return;
      if (truncated) {
        ctx.ui?.notify?.(`Versioned files list truncated after ${files.length} versioned files loaded; more may exist.`, "warning");
      }
      const picked = await pickFromList(
        ctx,
        `VFS Versioned Files · ${formatVfsScopeLabel(scope)}${truncated ? " (truncated)" : ""}`,
        files.map((f) => ({
          label: `${cleanOneLine(f.path, "(unnamed)", MAX_LABEL_CHARS)}${f.deleted ? " [deleted]" : ""}`,
          description: `${f.versionCount} versions · latest:${cleanOneLine(f.latestTimestamp, "", 40)}`,
          value: f,
        })),
        { noun: "files", signal },
      );
      if (!picked || signal.aborted) return;
      await showFileActions(ctx, client, scope, picked.path, undefined, Boolean(picked.deleted), signal);
      return;
    }

    if (typeof client.fetchVfsChanges !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support listing VFS files.", "error");
      return;
    }
    const res = await client.fetchVfsChanges({
      filesystemId: scope.filesystemId,
      spaceId: scope.spaceId,
      afterSeq: 0,
      signal,
    });
    if (signal.aborted) return;
    const picked = await pickFromList<CosmosVfsChange>(
      ctx,
      `VFS Files · ${formatVfsScopeLabel(scope)}`,
      res.changes.map((c) => ({
        label: `${cleanOneLine(c.path, "(unnamed)", MAX_LABEL_CHARS)}${c.deleted ? " [deleted]" : ""}`,
        description: `${formatBytes(c.size)} · seq:${c.seq}${c.mtime ? ` · ${cleanOneLine(c.mtime, "", 32)}` : ""}`,
        value: c,
      })),
      { noun: "files", signal },
    );
    if (!picked || signal.aborted) return;
    await showFileActions(ctx, client, scope, picked.path, picked.deleted ? undefined : picked.seq, Boolean(picked.deleted), signal);
  };

  const browseVfs = async (
    ctx: CosmosCommandContextLike,
    signal?: AbortSignal,
    rawArgs?: string,
  ): Promise<void> => {
    const opSignal = signal ?? runtime.getLifecycleSignal();
    const scope = await resolveScope(ctx, rawArgs, opSignal);
    if (!scope || opSignal.aborted) return;
    const settings = loadSettings(ctx);
    const client = await getClient(ctx, settings);
    if (opSignal.aborted) return;

    const canMutate = isInteractiveTuiMainSession(ctx);
    const action = await pickFromList(
      ctx,
      `Cosmos VFS · ${formatVfsScopeLabel(scope)}`,
      [
        { label: "Browse files", description: "List files via fetchVfsChanges", value: "browse" as const },
        { label: "Browse versioned files", description: "List files with history via listVfsVersionedFiles", value: "versioned" as const },
        { label: "Read file by path", description: "Fetch and display file content", value: "read" as const },
        { label: "File versions by path", description: "Inspect historical versions of a file", value: "versions" as const },
        { label: "Comments", description: "List and manage VFS comments", value: "comments" as const },
        ...(canMutate
          ? [
              { label: "Upload local file", description: "Upload a local file with one-shot approval", value: "upload" as const },
              { label: "Delete file by path", description: DESTRUCTIVE_HEADER, value: "delete" as const },
            ]
          : []),
      ],
      { noun: "actions", signal: opSignal },
    );
    if (!action || opSignal.aborted) return;
    if (action === "browse") {
      await browseFilesFlow(ctx, client, scope, false, opSignal);
      return;
    }
    if (action === "versioned") {
      await browseFilesFlow(ctx, client, scope, true, opSignal);
      return;
    }
    if (action === "read") {
      await readFileFlow(ctx, client, scope, undefined, opSignal);
      return;
    }
    if (action === "versions") {
      await fileVersionsFlow(ctx, client, scope, undefined, opSignal);
      return;
    }
    if (action === "comments") {
      await commentsFlow(ctx, client, scope, undefined, opSignal);
      return;
    }
    if (action === "upload") {
      await uploadFileFlow(ctx, client, scope, opSignal);
      return;
    }
    await deleteFileFlow(ctx, client, scope, undefined, undefined, opSignal);
  };

  const showKbManifestFlow = async (
    ctx: CosmosCommandContextLike,
    client: CosmosClientLike,
    signal: AbortSignal,
  ): Promise<void> => {
    if (typeof client.getKbManifest !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support KB manifest inspection.", "error");
      return;
    }
    const manifest = await client.getKbManifest({ signal });
    if (signal.aborted) return;
    await showDetailCard(ctx, {
      title: "Cosmos Knowledge Base Manifest",
      lines: [
        `Version: ${cleanOneLine(manifest.version, "unknown", 120)}`,
        `SHA-256: ${cleanOneLine(manifest.sha256, "unknown", 128)}`,
      ],
      signal,
    });
  };

  const previewKbSnapshotFlow = async (
    ctx: CosmosCommandContextLike,
    client: CosmosClientLike,
    signal: AbortSignal,
  ): Promise<void> => {
    if (typeof client.fetchKbSyncSnapshot !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support KB snapshot preview.", "error");
      return;
    }
    const snapshot = await client.fetchKbSyncSnapshot({ signal });
    if (signal.aborted) return;
    const framed = formatUntrustedKbPreview(snapshot, MAX_VFS_DISPLAY_CHARS);
    await showDetailCard(ctx, {
      title: `KB Snapshot · ${cleanOneLine(snapshot.version, "unknown", 60)}`,
      lines: [
        `Files: ${snapshot.nonDeletedCount} · Total Bytes: ${formatBytes(snapshot.totalBytes)} (${snapshot.totalBytes} B)`,
        "",
        ...sanitizeForDisplay(framed).split("\n"),
      ],
      signal,
    });
  };

  const syncKbFlow = async (
    ctx: CosmosCommandContextLike,
    client: CosmosClientLike,
    signal: AbortSignal,
  ): Promise<void> => {
    if (!isInteractiveTuiMainSession(ctx)) {
      ctx.ui?.notify?.("Syncing the Knowledge Base locally requires an interactive TUI main session.", "warning");
      return;
    }
    if (typeof client.fetchKbSyncSnapshot !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support KB sync.", "error");
      return;
    }
    const rawTargetDir = await promptText(ctx, "Sync KB to Local Directory", "path/to/kb-dir", signal);
    if (!rawTargetDir || signal.aborted) return;

    const baseCwdRaw = typeof ctx.cwd === "string" && ctx.cwd.trim().length > 0 ? ctx.cwd : process.cwd();
    let validatedDir: string;
    try {
      const baseCwd = await realpath(baseCwdRaw);
      validatedDir = validateKbTargetDir(resolve(baseCwd, rawTargetDir));
    } catch (err) {
      ctx.ui?.notify?.(`Invalid KB target directory: ${sanitizeCosmosErrorMessage(err)}`, "error");
      return;
    }
    if (signal.aborted) return;

    const snapshot = await client.fetchKbSyncSnapshot({ signal });
    if (signal.aborted) return;
    if (snapshot.nonDeletedCount === 0 || snapshot.files.every((f) => f.deleted)) {
      ctx.ui?.notify?.("remote snapshot has no files; local copy left unchanged", "warning");
      return;
    }

    const approvedRemovals = listLocalKbRemovals(validatedDir, snapshot);
    const outcome = await runGuardedTuiOnlyMutation({
      action: "sync_kb",
      ctx,
      getOwnerContext: runtime.getOwnerContext,
      getSessionEpoch: runtime.getSessionEpoch,
      signal,
      buildPrompt: () => {
        const compactFields = [
          { label: "Target Directory", value: validatedDir, exact: true },
          { label: "Snapshot Version", value: snapshot.version, exact: true },
          { label: "Remote Files", value: String(snapshot.nonDeletedCount) },
          { label: "Local files to remove", value: String(approvedRemovals.length) },
        ];
        return buildActionApprovalPrompt(
          "Sync Cosmos Knowledge Base to Local Directory",
          [
            { label: "Target Directory", value: validatedDir, exact: true },
            { label: "Snapshot Version", value: snapshot.version, exact: true },
            { label: "Remote Files", value: `${snapshot.nonDeletedCount} (${formatBytes(snapshot.totalBytes)})` },
            { label: "Local files to remove", value: String(approvedRemovals.length) },
          ],
          { compactFields },
        );
      },
      execute: async () => applyKbSnapshotToDir({ targetDir: validatedDir, snapshot, approvedRemovals }),
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    const syncRes = outcome.value;
    if (!syncRes.published) {
      ctx.ui?.notify?.(syncRes.reason, "warning");
      return;
    }
    ctx.ui?.notify?.(
      `Synced KB v${cleanOneLine(syncRes.version)} to ${cleanOneLine(syncRes.targetDir)} (${syncRes.filesWritten} written, ${syncRes.localFilesRemoved} removed).`,
      "info",
    );
  };

  const browseKb = async (
    ctx: CosmosCommandContextLike,
    signal?: AbortSignal,
    rawArgs?: string,
  ): Promise<void> => {
    const opSignal = signal ?? runtime.getLifecycleSignal();
    const settings = loadSettings(ctx);
    const trimmed = rawArgs?.trim().toLowerCase() ?? "";

    let action: "manifest" | "preview" | "sync" | undefined;
    if (trimmed.length > 0) {
      if (trimmed === "manifest" || trimmed === "preview" || trimmed === "sync") {
        action = trimmed;
      } else {
        ctx.ui?.notify?.(`Unknown KB action "${cleanOneLine(trimmed, "unknown", 40)}".\n${KB_USAGE}`, "warning");
        return;
      }
    } else {
      const canMutate = isInteractiveTuiMainSession(ctx);
      action = await pickFromList(
        ctx,
        "Cosmos Knowledge Base",
        [
          { label: "Show KB Manifest", description: "Display current KB version and sha256", value: "manifest" as const },
          { label: "Preview KB Snapshot", description: "Inspect file count, total bytes, and top paths", value: "preview" as const },
          ...(canMutate
            ? [{ label: "Sync KB to local directory", description: "Mirror remote KB locally with one-shot approval", value: "sync" as const }]
            : []),
        ],
        { noun: "actions", signal: opSignal },
      );
    }
    if (!action || opSignal.aborted) return;

    const client = await getClient(ctx, settings);
    if (opSignal.aborted) return;
    if (action === "manifest") {
      await showKbManifestFlow(ctx, client, opSignal);
      return;
    }
    if (action === "preview") {
      await previewKbSnapshotFlow(ctx, client, opSignal);
      return;
    }
    await syncKbFlow(ctx, client, opSignal);
  };

  return {
    browseVfs,
    browseKb,
  };
}

async function fetchAndFormatVfsFile(
  client: CosmosClientLike,
  scope: CosmosVfsScope,
  validPath: string,
  signal: AbortSignal,
  redactSecrets: boolean,
) {
  if (typeof client.fetchVfsContent !== "function") {
    return { status: "unsupported" as const };
  }
  const res = await client.fetchVfsContent({
    filesystemId: scope.filesystemId,
    ...(scope.spaceId ? { spaceId: scope.spaceId } : {}),
    paths: [validPath],
    signal,
  });
  if (signal.aborted) return { status: "aborted" as const };
  const file = res.files[0];
  if (!file) return { status: "missing" as const };
  const formatted = formatUntrustedVfsText(file.content, {
    path: file.path || validPath,
    ...(file.fileId ? { fileId: file.fileId } : {}),
    maxChars: MAX_VFS_DISPLAY_CHARS,
    redactSecrets,
  });
  return { status: "ok" as const, file, formatted };
}

// Strictly read-only: displays framed untrusted VFS file text or binary metadata without raw bytes.
export async function inspectCosmosVfsFile(
  target: { scope: "user" | "org" | "space"; spaceId?: string; path: string },
  ctx: CosmosCommandContextLike,
  deps: CosmosLinkInspectorDeps,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos VFS file", async (client) => {
    const scope = validateVfsScope({ filesystemId: target.scope, spaceId: target.spaceId });
    const validPath = validateVfsPath(target.path);
    const result = await fetchAndFormatVfsFile(client, scope, validPath, opSignal, true);
    if (result.status === "aborted") return undefined;
    if (result.status === "unsupported") {
      ctx.ui?.notify?.("Cosmos client does not support inspecting VFS files.", "warning");
      return undefined;
    }
    if (result.status === "missing") {
      ctx.ui?.notify?.("VFS file not found.", "info");
      return undefined;
    }
    const { file, formatted } = result;
    const redactedMeta = redactSecretLeaves({
      path: file.path || validPath,
      fileId: file.fileId,
      mtime: file.mtime,
      seq: file.seq,
      size: file.size,
    });
    const safeMeta = isRecord(redactedMeta) ? redactedMeta : {};
    const safePath = typeof safeMeta.path === "string" ? safeMeta.path : undefined;
    const safeFileId = typeof safeMeta.fileId === "string" ? safeMeta.fileId : undefined;
    const safeMtime = typeof safeMeta.mtime === "string" ? safeMeta.mtime : undefined;
    const safeSeq = typeof safeMeta.seq === "number" ? safeMeta.seq : undefined;
    const safeSize = typeof safeMeta.size === "number" ? safeMeta.size : undefined;
    const displayPath = cleanOneLine(safePath, validPath, 160);
    const title = `VFS File · ${cleanOneLine(safePath, validPath, 60)}`;
    if (formatted.binary) {
      const sha256 = createHash("sha256").update(file.content).digest("hex");
      const metadataLines = [
        `Scope: ${formatVfsScopeLabel(scope)}`,
        `Path: ${displayPath}`,
        `Size: ${formatBytes(safeSize ?? file.content.byteLength)} (${String(file.content.byteLength)} bytes)`,
        `Seq: ${safeSeq !== undefined ? String(safeSeq) : "unknown"}`,
        ...(safeFileId ? [`File ID: ${cleanOneLine(safeFileId)}`] : []),
        ...(safeMtime ? [`Modified: ${cleanOneLine(safeMtime, "", 64)}`] : []),
        `SHA-256: ${sha256}`,
        "",
        "Binary / non-UTF-8 content (raw bytes omitted).",
      ];
      return {
        title,
        lines: [
          ...formatUntrustedCardLines(UNTRUSTED_VFS_TEXT_HEADER, metadataLines),
          "",
          UNTRUSTED_VFS_TEXT_FOOTER,
        ],
      };
    }
    return {
      title,
      lines: formatted.text.split("\n"),
    };
  });
}
