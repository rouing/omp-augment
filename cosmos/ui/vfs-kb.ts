/**
 * @module cosmos/ui/vfs-kb
 * Interactive `/cosmos vfs` and `/cosmos kb` flows and read-only VFS link inspection.
 * Strictly acyclic over `ui-core`, `mutations`, `format`, `client/vfs-kb`, `uploads`, `client-core`, and `types`.
 */

import { createHash } from "node:crypto";
import { realpath } from "node:fs/promises";
import { resolve } from "node:path";
import {
  SINGLE_LINE_DISALLOWED_RE,
  redactSecretLeaves,
  sanitizeCosmosErrorMessage,
  type CosmosTransport,
} from "../client-core.ts";
import {
  fetchKbSyncPreview,
  fetchVfsChanges,
  fetchVfsContent,
  formatVfsScopeLabel,
  getKbManifest,
  listVfsComments,
  listVfsFileVersions,
  listVfsVersionedFiles,
  readVfsFileVersion,
  resolveVfsTarget,
  validateVfsPath,
  validateVfsScope,
} from "../client/vfs-kb.ts";
import {
  UNTRUSTED_VFS_TEXT_FOOTER,
  UNTRUSTED_VFS_TEXT_HEADER,
  cleanOneLine,
  formatUntrustedCardLines,
  formatUntrustedKbPreview,
  formatUntrustedVfsComments,
  formatUntrustedVfsText,
} from "../format.ts";
import { isInteractiveTuiMainSession } from "../guards.ts";
import { deleteResourceMutationSpec } from "../mutations/destructive.ts";
import {
  syncKbMutationSpec,
  uploadLocalFileMutationSpec,
  vfsWriteMutationSpec,
} from "../mutations/vfs-kb.ts";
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
  promptOptionalLineInput,
  promptSingleLineInput,
  promptTextContent,
  resolveUiSpaceId,
  runLinkInspection,
  runUiMutation,
  showDetailCard,
  type CosmosCommandContextLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
  type CosmosUiFlowDeps,
} from "../ui-core.ts";
import { readLocalFileForUpload } from "../uploads.ts";

const MAX_VFS_DISPLAY_CHARS = 8_000;
const MAX_VFS_PAGES = 20;
const DESTRUCTIVE_HEADER = "DESTRUCTIVE — CANNOT BE UNDONE";
const VFS_USAGE = "Usage: /cosmos vfs [user | org | space <spaceId>]";
const KB_USAGE = "Usage: /cosmos kb [manifest | preview | sync]";

type CommentAction = "add" | "reply" | "resolve" | "reopen" | "delete";

async function collectAllPages<T>(
  fetchPage: (
    pageToken: string | undefined,
  ) => Promise<{ items: readonly T[]; nextPageToken?: string }>,
  signal: AbortSignal,
): Promise<{ items: T[]; truncated: boolean }> {
  const items: T[] = [];
  const seenTokens = new Set<string>();
  let pageToken: string | undefined;

  for (let page = 0; page < MAX_VFS_PAGES; page++) {
    if (signal.aborted) return { items, truncated: false };
    const res = await fetchPage(pageToken);
    if (signal.aborted) return { items, truncated: false };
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

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "unknown";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

function resolveModifiedBy(ctx: CosmosCommandContextLike): string {
  const candidate = (ctx.agent?.name || ctx.agent?.id || "tui-user").trim();
  const safe = cleanOneLine(candidate, "tui-user", 80);
  return safe.length > 0 && !SINGLE_LINE_DISALLOWED_RE.test(safe) ? safe : "tui-user";
}

function requireTextInput(raw: string, fieldName: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || SINGLE_LINE_DISALLOWED_RE.test(trimmed)) {
    throw new Error(`Invalid ${fieldName}: must be a non-empty single-line value.`);
  }
  return trimmed;
}

async function promptSpaceId(
  ctx: CosmosCommandContextLike,
  placeholder: string,
  signal: AbortSignal,
): Promise<{ readonly cancelled: true } | { readonly cancelled: false; readonly value: string }> {
  const res = await promptOptionalLineInput(ctx, "VFS Space ID", {
    placeholder,
    signal,
    validate: false,
    blankAsEmpty: true,
  });
  return res.cancelled ? res : { cancelled: false, value: res.value ?? "" };
}

async function promptCommentBody(
  ctx: CosmosCommandContextLike,
  title: string,
  signal: AbortSignal,
): Promise<string | undefined> {
  const raw = await promptTextContent(ctx, title, "", signal, {
    inputPlaceholder: "Enter comment…",
  });
  if (signal.aborted || raw === undefined) return undefined;
  if (raw.trim().length === 0) {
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

function resolveCommentEventTarget(
  scope: CosmosVfsScope,
  validPath: string | undefined,
  ev: CosmosVfsCommentEvent,
  requirePathOrFileId: boolean,
): ResolvedVfsTarget {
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
    {
      filesystemId: scope.filesystemId,
      spaceId: scope.spaceId,
      ...(validPath ? { path: validPath } : {}),
    },
    { requirePathOrFileId },
  );
}

function pickCommentEvent(
  ctx: CosmosCommandContextLike,
  title: string,
  commentIds: readonly CosmosVfsCommentEvent[],
  signal: AbortSignal,
): Promise<CosmosVfsCommentEvent | undefined> {
  const items: CosmosListItem<CosmosVfsCommentEvent>[] = commentIds.map((ev) => {
    const author = ev.authorDisplayName ?? ev.authorId ?? ev.agentId;
    const meta = [
      author ? cleanOneLine(author, "", 40) : undefined,
      ev.createdAt ? cleanOneLine(ev.createdAt, "", 32) : undefined,
    ].filter((part): part is string => part !== undefined && part.length > 0);
    const bodyOrTarget = ev.body || ev.path || (ev.fileId ? `file:${ev.fileId}` : "");
    const desc = [...meta, bodyOrTarget ? cleanOneLine(bodyOrTarget, "", 100) : undefined]
      .filter((part): part is string => part !== undefined && part.length > 0)
      .join(" · ");
    return {
      label: `${cleanOneLine(ev.commentId, "comment", 40)} [${commentKindLabel(ev.kind)}]`,
      description: desc,
      value: ev,
    };
  });
  return pickFromList(ctx, title, items, { noun: "comments", signal });
}

async function resolveScopeFromArgs(
  ctx: CosmosCommandContextLike,
  trimmed: string,
  activeSpaceId: string | undefined,
  signal: AbortSignal,
): Promise<CosmosVfsScope | undefined> {
  const { head, tail } = splitFirstToken(trimmed);
  const lower = head.toLowerCase();
  if (lower === "user" || lower === "org" || lower === "tenant") {
    if (tail.length > 0) {
      ctx.ui?.notify?.(
        `Scope "${lower}" does not accept extra arguments.\n${VFS_USAGE}`,
        "warning",
      );
      return undefined;
    }
    return validateVfsScope({ filesystemId: lower });
  }
  if (lower === "space") {
    const spaceId = tail.length > 0 ? tail : activeSpaceId;
    if (!spaceId) {
      const prompted = await promptSpaceId(ctx, "Enter Space ID…", signal);
      if (prompted.cancelled || prompted.value.length === 0) return undefined;
      return validateVfsScope({ filesystemId: "space", spaceId: prompted.value });
    }
    return validateVfsScope({ filesystemId: "space", spaceId });
  }
  ctx.ui?.notify?.(
    `Unknown VFS scope "${cleanOneLine(head, "unknown", 40)}".\n${VFS_USAGE}`,
    "warning",
  );
  return undefined;
}

async function runAddOrReplyComment(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  scope: CosmosVfsScope,
  validPath: string | undefined,
  commentIds: readonly CosmosVfsCommentEvent[],
  action: "add" | "reply",
  signal: AbortSignal,
): Promise<void> {
  if (action === "add") {
    const commentPath =
      validPath ??
      (await promptSingleLineInput(ctx, "Comment VFS Path", {
        placeholder: "path/to/file.md",
        signal,
        treatBlankAsCancel: true,
      }));
    const normalizedPath = commentPath ? validateVfsPath(commentPath) : undefined;
    if (!normalizedPath || signal.aborted) return;
    const target = resolveVfsTarget(
      { filesystemId: scope.filesystemId, spaceId: scope.spaceId, path: normalizedPath },
      { requirePathOrFileId: true },
    );
    const body = await promptCommentBody(
      ctx,
      `Add Comment on ${cleanOneLine(normalizedPath)}`,
      signal,
    );
    if (!body || signal.aborted) return;
    await runUiMutation({
      spec: vfsWriteMutationSpec,
      input: {
        action: "append_comment",
        target,
        kind: VFS_COMMENT_KIND.CREATED,
        body,
        event: { kind: VFS_COMMENT_KIND.CREATED, body },
      },
      deps,
      ctx,
      transport,
      opSignal: signal,
      notifyMessage: () => "Added VFS comment.",
    });
    return;
  }
  const parent = await pickCommentEvent(ctx, "Reply to VFS Comment", commentIds, signal);
  if (!parent?.commentId || signal.aborted) return;
  const parentId = requireTextInput(parent.commentId, "commentId");
  const target = resolveCommentEventTarget(scope, validPath, parent, true);
  const body = await promptCommentBody(ctx, `Reply to ${cleanOneLine(parentId)}`, signal);
  if (!body || signal.aborted) return;
  await runUiMutation({
    spec: vfsWriteMutationSpec,
    input: {
      action: "append_comment",
      target,
      kind: VFS_COMMENT_KIND.CREATED,
      parentId,
      body,
      event: { kind: VFS_COMMENT_KIND.CREATED, parentId, body },
    },
    deps,
    ctx,
    transport,
    opSignal: signal,
    notifyMessage: () => "Posted VFS comment reply.",
  });
}

async function runCommentMutationAction(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  scope: CosmosVfsScope,
  validPath: string | undefined,
  commentIds: readonly CosmosVfsCommentEvent[],
  action: CommentAction,
  signal: AbortSignal,
): Promise<void> {
  if (action === "add" || action === "reply") {
    await runAddOrReplyComment(deps, ctx, transport, scope, validPath, commentIds, action, signal);
    return;
  }
  const label = action === "delete" ? "Delete" : action === "resolve" ? "Resolve" : "Reopen";
  const selected = await pickCommentEvent(
    ctx,
    action === "delete" ? `Delete VFS Comment (${DESTRUCTIVE_HEADER})` : `${label} VFS Comment`,
    commentIds,
    signal,
  );
  if (!selected?.commentId || signal.aborted) return;
  const commentId = requireTextInput(selected.commentId, "commentId");
  const target = resolveCommentEventTarget(scope, validPath, selected, false);

  if (action === "delete") {
    const params: Record<string, unknown> = { resourceType: "vfs_comment", id: commentId };
    if (target.mode === "file_id" && target.fileId) {
      params.fileId = target.fileId;
    } else {
      params.filesystemId = target.filesystemId;
      if (target.spaceId) params.spaceId = target.spaceId;
      if (target.path) params.vfsPath = target.path;
    }
    await runUiMutation({
      spec: deleteResourceMutationSpec,
      input: { params },
      deps,
      ctx,
      transport,
      opSignal: signal,
      notifyMessage: () => `Deleted VFS comment ${cleanOneLine(commentId)}.`,
    });
    return;
  }
  const kind = action === "resolve" ? VFS_COMMENT_KIND.RESOLVED : VFS_COMMENT_KIND.REOPENED;
  await runUiMutation({
    spec: vfsWriteMutationSpec,
    input: {
      action: "append_comment",
      target,
      kind,
      commentId,
      event: { kind, commentId },
    },
    deps,
    ctx,
    transport,
    opSignal: signal,
    notifyMessage: () =>
      `${action === "resolve" ? "Resolved" : "Reopened"} VFS comment ${cleanOneLine(commentId)}.`,
  });
}

async function resolveScope(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  rawArgs: string | undefined,
  signal: AbortSignal,
): Promise<CosmosVfsScope | undefined> {
  const trimmed = rawArgs?.trim() ?? "";
  const settings = deps.loadSettings(ctx);
  let activeSpaceId: string | undefined;
  try {
    activeSpaceId = resolveUiSpaceId(settings, deps.runtime);
  } catch {
    activeSpaceId = undefined;
  }
  if (trimmed.length > 0) {
    return resolveScopeFromArgs(ctx, trimmed, activeSpaceId, signal);
  }
  const scopeChoice = await pickFromList(
    ctx,
    "Cosmos VFS Scope",
    [
      { label: "user", description: "Personal user filesystem", value: "user" as const },
      { label: "org", description: "Organization-wide shared filesystem", value: "org" as const },
      {
        label: "space",
        description: activeSpaceId
          ? `Space filesystem (active: ${cleanOneLine(activeSpaceId)})`
          : "Space filesystem (prompt for Space ID)",
        value: "space" as const,
      },
    ],
    { noun: "scopes", signal },
  );
  if (!scopeChoice || signal.aborted) return undefined;
  if (scopeChoice !== "space") {
    return validateVfsScope({ filesystemId: scopeChoice });
  }
  const hint = activeSpaceId
    ? `Leave blank or enter Space ID (active: ${cleanOneLine(activeSpaceId)})`
    : "Enter Space ID…";
  const entered = await promptSpaceId(ctx, hint, signal);
  if (entered.cancelled || signal.aborted) return undefined;
  const spaceId = entered.value.length > 0 ? entered.value : activeSpaceId;
  if (!spaceId) return undefined;
  return validateVfsScope({ filesystemId: "space", spaceId });
}

async function readFileFlow(
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  scope: CosmosVfsScope,
  rawPath: string | undefined,
  signal: AbortSignal,
): Promise<void> {
  const pathInput =
    rawPath ??
    (await promptSingleLineInput(ctx, "Read VFS File", {
      placeholder: "path/to/file.md",
      signal,
      treatBlankAsCancel: true,
    }));
  if (!pathInput || signal.aborted) return;
  const validPath = validateVfsPath(pathInput);
  const result = await fetchAndFormatVfsFile(transport, scope, validPath, signal, false);
  if (result.status === "aborted") return;
  if (result.status === "missing") {
    ctx.ui?.notify?.(`VFS file not found: ${cleanOneLine(validPath)}.`, "info");
    return;
  }
  const { file, formatted } = result;
  const notes: string[] = [];
  if (formatted.binary) notes.push("binary content");
  if (formatted.truncated) notes.push(`truncated to ${MAX_VFS_DISPLAY_CHARS} chars`);
  await showDetailCard(ctx, {
    title: `VFS File · ${cleanOneLine(file.path || validPath, validPath, 60)}`,
    lines: [
      `Scope: ${formatVfsScopeLabel(scope)} · seq:${file.seq ?? "unknown"}${notes.length > 0 ? ` · ${notes.join(", ")}` : ""}`,
      "",
      ...formatted.text.split("\n"),
    ],
    signal,
  });
}

async function fileVersionsFlow(
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  scope: CosmosVfsScope,
  rawPath: string | undefined,
  signal: AbortSignal,
): Promise<void> {
  const pathInput =
    rawPath ??
    (await promptSingleLineInput(ctx, "VFS File Versions", {
      placeholder: "path/to/file.md",
      signal,
      treatBlankAsCancel: true,
    }));
  if (!pathInput || signal.aborted) return;
  const validPath = validateVfsPath(pathInput);
  const { items: versions, truncated } = await collectAllPages(async (pageToken) => {
    const res = await listVfsFileVersions(transport, {
      filesystemId: scope.filesystemId,
      spaceId: scope.spaceId,
      path: validPath,
      ...(pageToken ? { pageToken } : {}),
      signal,
    });
    return { items: res.versions, nextPageToken: res.nextPageToken };
  }, signal);
  if (signal.aborted) return;
  if (truncated) {
    ctx.ui?.notify?.(
      `Version history truncated after ${versions.length} versions loaded; more may exist.`,
      "warning",
    );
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
  const versionContent = await readVfsFileVersion(transport, {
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
      ...(versionContent.modifiedBy
        ? [`Modified by: ${cleanOneLine(versionContent.modifiedBy, "", 60)}`]
        : []),
      "",
      ...formatted.text.split("\n"),
    ],
    signal,
  });
}

async function deleteFileFlow(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  scope: CosmosVfsScope,
  rawPath: string | undefined,
  knownBaseSeq: number | undefined,
  signal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Deleting a VFS file requires an interactive TUI main session.", "warning");
    return;
  }
  const pathInput =
    rawPath ??
    (await promptSingleLineInput(ctx, "Delete VFS File", {
      placeholder: "path/to/file.md",
      signal,
      treatBlankAsCancel: true,
    }));
  if (!pathInput || signal.aborted) return;
  const validPath = validateVfsPath(pathInput);
  const scopeLabel = formatVfsScopeLabel(scope);
  const params: Record<string, unknown> = {
    resourceType: "vfs_file",
    id: validPath,
    filesystemId: scope.filesystemId,
    ...(scope.spaceId ? { spaceId: scope.spaceId } : {}),
    ...(knownBaseSeq !== undefined && Number.isSafeInteger(knownBaseSeq) && knownBaseSeq > 0
      ? { baseSeq: knownBaseSeq }
      : {}),
  };
  await runUiMutation({
    spec: deleteResourceMutationSpec,
    input: { params },
    deps,
    ctx,
    transport,
    opSignal: signal,
    notifyMessage: (result) => {
      const newSeq =
        typeof result.payload.newSeq === "number" ? String(result.payload.newSeq) : "unknown";
      return `Deleted VFS file ${scopeLabel}:${cleanOneLine(validPath)} (newSeq=${newSeq}).`;
    },
  });
}

async function uploadFileFlow(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  scope: CosmosVfsScope,
  signal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Uploading to VFS requires an interactive TUI main session.", "warning");
    return;
  }
  const localInput = await promptSingleLineInput(ctx, "Upload Local File to VFS", {
    placeholder: "path/to/local/file",
    signal,
    treatBlankAsCancel: true,
  });
  if (!localInput || signal.aborted) return;
  const baseDir =
    typeof ctx.cwd === "string" && ctx.cwd.trim().length > 0 ? ctx.cwd : process.cwd();
  const resolvedLocal = resolve(baseDir, localInput);
  const prepared = await readLocalFileForUpload(resolvedLocal);
  if (prepared.sizeBytes > MAX_VFS_BINARY_READ_BYTES) {
    ctx.ui?.notify?.(
      `File exceeds VFS upload limit (${formatBytes(prepared.sizeBytes)} > ${formatBytes(MAX_VFS_BINARY_READ_BYTES)}).`,
      "error",
    );
    return;
  }
  const remoteInput = await promptSingleLineInput(ctx, "Remote VFS Destination Path", {
    placeholder: prepared.filename,
    signal,
    treatBlankAsCancel: true,
  });
  if (!remoteInput || signal.aborted) return;
  const remotePath = validateVfsPath(remoteInput);
  const scopeLabel = formatVfsScopeLabel(scope);
  await runUiMutation({
    spec: uploadLocalFileMutationSpec,
    input: {
      target: "vfs",
      source: { kind: "interactive", localPath: resolvedLocal, prepared },
      scope,
      scopeLabel,
      vfsPath: remotePath,
      baseSeq: { kind: "lookup" },
      modifiedBy: resolveModifiedBy(ctx),
    },
    deps,
    ctx,
    transport,
    opSignal: signal,
    notifyMessage: (result) =>
      result.target === "vfs"
        ? `Uploaded ${scopeLabel}:${cleanOneLine(remotePath)} (${formatBytes(result.uploaded.size)}, seq=${result.uploaded.seq}).`
        : `Uploaded ${cleanOneLine(result.relativePath)}.`,
  });
}

async function commentsFlow(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  scope: CosmosVfsScope,
  targetPath: string | undefined,
  signal: AbortSignal,
): Promise<void> {
  const validPath = targetPath ? validateVfsPath(targetPath) : undefined;
  const scopeLabel = formatVfsScopeLabel(scope);
  const { items: events, truncated } = await collectAllPages(async (pageToken) => {
    const res = await listVfsComments(transport, {
      filesystemId: scope.filesystemId,
      spaceId: scope.spaceId,
      ...(validPath ? { path: validPath } : {}),
      ...(pageToken ? { pageToken } : {}),
      signal,
    });
    return { items: res.events, nextPageToken: res.nextPageToken };
  }, signal);
  if (signal.aborted) return;
  const truncationNotice = truncated
    ? [`[truncated after ${events.length} comments loaded; more may exist]`, ""]
    : [];
  const canMutate = isInteractiveTuiMainSession(ctx);
  const commentIds = events.filter((e) => e.commentId && e.commentId.trim().length > 0);
  const framed = formatUntrustedVfsComments(events, MAX_VFS_DISPLAY_CHARS);
  const action = await showDetailCard<CommentAction>(ctx, {
    title: `VFS Comments · ${scopeLabel}${validPath ? `:${cleanOneLine(validPath, validPath, 40)}` : ""}${truncated ? " (truncated)" : ""}`,
    lines: [...truncationNotice, ...framed.split("\n")],
    extraActions: canMutate
      ? [
          { label: "Add comment", value: "add" },
          ...(commentIds.length > 0
            ? [
                { label: "Reply to comment", value: "reply" as const },
                { label: "Resolve comment", value: "resolve" as const },
                { label: "Reopen comment", value: "reopen" as const },
                { label: `Delete comment (${DESTRUCTIVE_HEADER})`, value: "delete" as const },
              ]
            : []),
        ]
      : [],
    signal,
  });
  if (action === "back" || action === "accept" || signal.aborted) return;
  await runCommentMutationAction(
    deps,
    ctx,
    transport,
    scope,
    validPath,
    commentIds,
    action,
    signal,
  );
}

async function showFileActions(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  scope: CosmosVfsScope,
  filePath: string,
  baseSeq: number | undefined,
  isDeleted: boolean,
  signal: AbortSignal,
): Promise<void> {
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
    await readFileFlow(ctx, transport, scope, filePath, signal);
    return;
  }
  if (choice === "versions") {
    await fileVersionsFlow(ctx, transport, scope, filePath, signal);
    return;
  }
  if (choice === "comments") {
    await commentsFlow(deps, ctx, transport, scope, filePath, signal);
    return;
  }
  await deleteFileFlow(deps, ctx, transport, scope, filePath, baseSeq, signal);
}

async function browseFilesFlow(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  scope: CosmosVfsScope,
  signal: AbortSignal,
): Promise<void> {
  const res = await fetchVfsChanges(transport, {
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
  await showFileActions(
    deps,
    ctx,
    transport,
    scope,
    picked.path,
    picked.deleted ? undefined : picked.seq,
    Boolean(picked.deleted),
    signal,
  );
}

async function browseVersionedFilesFlow(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  scope: CosmosVfsScope,
  signal: AbortSignal,
): Promise<void> {
  const { items: files, truncated } = await collectAllPages(async (pageToken) => {
    const res = await listVfsVersionedFiles(transport, {
      filesystemId: scope.filesystemId,
      spaceId: scope.spaceId,
      includeDeleted: true,
      ...(pageToken ? { pageToken } : {}),
      signal,
    });
    return { items: res.files, nextPageToken: res.nextPageToken };
  }, signal);
  if (signal.aborted) return;
  if (truncated) {
    ctx.ui?.notify?.(
      `Versioned files list truncated after ${files.length} versioned files loaded; more may exist.`,
      "warning",
    );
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
  await showFileActions(
    deps,
    ctx,
    transport,
    scope,
    picked.path,
    undefined,
    Boolean(picked.deleted),
    signal,
  );
}

async function browseVfsFlow(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  signal?: AbortSignal,
  rawArgs?: string,
): Promise<void> {
  const opSignal = signal ?? deps.runtime.getLifecycleSignal();
  const scope = await resolveScope(deps, ctx, rawArgs, opSignal);
  if (!scope || opSignal.aborted) return;
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return;
  const canMutate = isInteractiveTuiMainSession(ctx);
  const action = await pickFromList(
    ctx,
    `Cosmos VFS · ${formatVfsScopeLabel(scope)}`,
    [
      {
        label: "Browse files",
        description: "List files via fetchVfsChanges",
        value: "browse" as const,
      },
      {
        label: "Browse versioned files",
        description: "List files with history via listVfsVersionedFiles",
        value: "versioned" as const,
      },
      {
        label: "Read file by path",
        description: "Fetch and display file content",
        value: "read" as const,
      },
      {
        label: "File versions by path",
        description: "Inspect historical versions of a file",
        value: "versions" as const,
      },
      {
        label: "Comments",
        description: "List and manage VFS comments",
        value: "comments" as const,
      },
      ...(canMutate
        ? [
            {
              label: "Upload local file",
              description: "Upload a local file with one-shot approval",
              value: "upload" as const,
            },
            {
              label: "Delete file by path",
              description: DESTRUCTIVE_HEADER,
              value: "delete" as const,
            },
          ]
        : []),
    ],
    { noun: "actions", signal: opSignal },
  );
  if (!action || opSignal.aborted) return;
  if (action === "browse") {
    await browseFilesFlow(deps, ctx, transport, scope, opSignal);
  } else if (action === "versioned") {
    await browseVersionedFilesFlow(deps, ctx, transport, scope, opSignal);
  } else if (action === "read") {
    await readFileFlow(ctx, transport, scope, undefined, opSignal);
  } else if (action === "versions") {
    await fileVersionsFlow(ctx, transport, scope, undefined, opSignal);
  } else if (action === "comments") {
    await commentsFlow(deps, ctx, transport, scope, undefined, opSignal);
  } else if (action === "upload") {
    await uploadFileFlow(deps, ctx, transport, scope, opSignal);
  } else {
    await deleteFileFlow(deps, ctx, transport, scope, undefined, undefined, opSignal);
  }
}

async function showKbManifestFlow(
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<void> {
  const manifest = await getKbManifest(transport, { signal });
  if (signal.aborted) return;
  await showDetailCard(ctx, {
    title: "Cosmos Knowledge Base Manifest",
    lines: [
      `Version: ${cleanOneLine(manifest.version, "unknown", 120)}`,
      `SHA-256: ${cleanOneLine(manifest.sha256, "unknown", 128)}`,
    ],
    signal,
  });
}

async function previewKbSnapshotFlow(
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<void> {
  const snapshot = await fetchKbSyncPreview(transport, { signal });
  if (signal.aborted) return;
  const framed = formatUntrustedKbPreview(snapshot, { maxChars: MAX_VFS_DISPLAY_CHARS }).text;
  await showDetailCard(ctx, {
    title: `KB Snapshot · ${cleanOneLine(snapshot.version, "unknown", 60)}`,
    lines: [
      `Files: ${snapshot.nonDeletedCount} · Total Bytes: ${formatBytes(snapshot.totalBytes)} (${snapshot.totalBytes} B)`,
      "",
      ...framed.split("\n"),
    ],
    signal,
  });
}

async function syncKbFlow(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Syncing the Knowledge Base locally requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const rawTargetDir = await promptSingleLineInput(ctx, "Sync KB to Local Directory", {
    placeholder: "path/to/kb-dir",
    signal,
    treatBlankAsCancel: true,
  });
  if (!rawTargetDir || signal.aborted) return;
  const baseCwdRaw =
    typeof ctx.cwd === "string" && ctx.cwd.trim().length > 0 ? ctx.cwd : process.cwd();
  let candidateDir: string;
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- canonicalizes ctx.cwd/process.cwd before resolving relative KB target paths
    const baseCwd = await realpath(baseCwdRaw);
    candidateDir = resolve(baseCwd, rawTargetDir);
  } catch (err) {
    ctx.ui?.notify?.(`Invalid KB target directory: ${sanitizeCosmosErrorMessage(err)}`, "error");
    return;
  }
  if (signal.aborted) return;
  await runUiMutation({
    spec: syncKbMutationSpec,
    input: { candidateDir, rootPolicy: { kind: "interactive" } },
    deps,
    ctx,
    transport,
    opSignal: signal,
    presentResult: ({ result: syncRes }) => {
      if (!syncRes.published) {
        ctx.ui?.notify?.(syncRes.reason, "warning");
        return;
      }
      const extras = [
        ...(syncRes.restoredFromBackupPath
          ? [`restored from ${cleanOneLine(syncRes.restoredFromBackupPath)}`]
          : []),
        ...(syncRes.backupCleanupWarning ? [cleanOneLine(syncRes.backupCleanupWarning)] : []),
      ];
      const suffix = extras.length > 0 ? ` [${extras.join("; ")}]` : "";
      ctx.ui?.notify?.(
        `Synced KB v${cleanOneLine(syncRes.version)} to ${cleanOneLine(syncRes.targetDir)} (${syncRes.filesWritten} written, ${syncRes.localFilesRemoved} removed).${suffix}`,
        "info",
      );
    },
  });
}

async function browseKbFlow(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  signal?: AbortSignal,
  rawArgs?: string,
): Promise<void> {
  const opSignal = signal ?? deps.runtime.getLifecycleSignal();
  const settings = deps.loadSettings(ctx);
  const trimmed = rawArgs?.trim().toLowerCase() ?? "";
  let action: "manifest" | "preview" | "sync" | undefined;
  if (trimmed.length > 0) {
    if (trimmed === "manifest" || trimmed === "preview" || trimmed === "sync") {
      action = trimmed;
    } else {
      ctx.ui?.notify?.(
        `Unknown KB action "${cleanOneLine(trimmed, "unknown", 40)}".\n${KB_USAGE}`,
        "warning",
      );
      return;
    }
  } else {
    const canMutate = isInteractiveTuiMainSession(ctx);
    action = await pickFromList(
      ctx,
      "Cosmos Knowledge Base",
      [
        {
          label: "Show KB Manifest",
          description: "Display current KB version and sha256",
          value: "manifest" as const,
        },
        {
          label: "Preview KB Snapshot",
          description: "Inspect file count, total bytes, and top paths",
          value: "preview" as const,
        },
        ...(canMutate
          ? [
              {
                label: "Sync KB to local directory",
                description: "Mirror remote KB locally with one-shot approval",
                value: "sync" as const,
              },
            ]
          : []),
      ],
      { noun: "actions", signal: opSignal },
    );
  }
  if (!action || opSignal.aborted) return;
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return;
  if (action === "manifest") {
    await showKbManifestFlow(ctx, transport, opSignal);
  } else if (action === "preview") {
    await previewKbSnapshotFlow(ctx, transport, opSignal);
  } else {
    await syncKbFlow(deps, ctx, transport, opSignal);
  }
}

/**
 * Creates interactive `/cosmos vfs` and `/cosmos kb` flow entrypoints bound to `deps`.
 */
export function createVfsKbFlows(deps: CosmosUiFlowDeps) {
  return {
    browseVfs: (ctx: CosmosCommandContextLike, signal?: AbortSignal, rawArgs?: string) =>
      browseVfsFlow(deps, ctx, signal, rawArgs),
    browseKb: (ctx: CosmosCommandContextLike, signal?: AbortSignal, rawArgs?: string) =>
      browseKbFlow(deps, ctx, signal, rawArgs),
  };
}

async function fetchAndFormatVfsFile(
  transport: CosmosTransport,
  scope: CosmosVfsScope,
  validPath: string,
  signal: AbortSignal,
  redactSecrets: boolean,
) {
  const res = await fetchVfsContent(transport, {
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

/**
 * Read-only link inspector for a Cosmos VFS file.
 * Displays secret-redacted, untrusted-framed UTF-8 text (capped at `MAX_VFS_DISPLAY_CHARS`)
 * or metadata + SHA-256 digest for binary content (raw bytes omitted).
 */
export async function inspectCosmosVfsFile(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  target: { scope: "user" | "org" | "space"; spaceId?: string; path: string },
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos VFS file", async (transport) => {
    const scope = validateVfsScope({ filesystemId: target.scope, spaceId: target.spaceId });
    const validPath = validateVfsPath(target.path);
    const result = await fetchAndFormatVfsFile(transport, scope, validPath, opSignal, true);
    if (result.status === "aborted") return undefined;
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
