/**
 * @module cosmos/ui/sessions
 * Attached chat input/dispatch, turn-lock-coordinated background polling, session browsing,
 * lifecycle/worker actions, local file uploads, standalone launch, and read-only session inspection.
 */

import { resolve } from "node:path";
import {
  sanitizeCosmosErrorMessage,
  sanitizeForDisplay,
  scrubSecretStrings,
  type CosmosTransport,
} from "../client-core.ts";
import {
  archiveAgent,
  batchGetMessageCounts,
  createStandaloneAgent,
  getAgent,
  getMessages,
  getModels,
  getPinnedSessions,
  listAgents,
  listWorkerSessions,
  pinSession,
  renameAgent,
  sendMessage,
  unarchiveAgent,
  unpinSession,
  updateSessionConfig,
} from "../client/agents.ts";
import { getExpert } from "../client/experts.ts";
import {
  UNTRUSTED_TRANSCRIPT_HEADER,
  buildActionApprovalPrompt,
  cleanOneLine,
  clipTextToBudget,
  formatSessionTranscript,
  formatUntrustedCardLines,
  neutralizeUntrustedMarkers,
  type ApprovalPromptField,
} from "../format.ts";
import { isInteractiveTuiMainSession, requestOneShotApproval } from "../guards.ts";
import {
  deleteSessionMutationSpec,
  sendMessageMutationSpec,
  sessionOpsMutationSpec,
} from "../mutations/core.ts";
import { pollAgentUntilSettled } from "../poller.ts";
import type { CosmosSettings } from "../settings.ts";
import { startCosmosSubagent, type StartCosmosSubagentResult } from "../subagent.ts";
import {
  MAX_AGENT_NAME_CHARS,
  resolveRuntimeHelpers,
  trySaveAttachment,
  validateRequiredId,
  validateSingleLineInput,
  type CosmosDefaultTransportFactory,
} from "../tools-shared.ts";
import type { AttachedTurnLease, AttachedTurnLock } from "../turn-lock.ts";
import {
  isRecord,
  type CosmosAgent,
  type CosmosAgentStatus,
  type CosmosApprovalPrompt,
  type CosmosAttachmentEntry,
  type CosmosExpert,
  type CosmosListModelsResult,
  type CosmosMessage,
  type CosmosPollResult,
} from "../types.ts";
import {
  MAX_FOOTER_MODEL_CHARS,
  MAX_LABEL_CHARS,
  NO_FILTER_VALUE,
  formatCosmosFooterStatus,
  formatCosmosPollingStatus,
  pickFromList,
  postCosmosNotice,
  promptSingleLineInput,
  promptTextContent,
  resolveCosmosAdvisorLabel,
  resolveUiSpaceId,
  runDirectUiAction,
  runLinkInspection,
  runUiMutation,
  showDetailCard,
  syncOmpSessionName,
  toPickerItem,
  type BrowseSessionsOptions,
  type CosmosAttachmentState,
  type CosmosBackgroundPollOptions,
  type CosmosCommandApiLike,
  type CosmosCommandContextLike,
  type CosmosInputEventLike,
  type CosmosInputResultLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
  type CosmosUiFlowDeps,
  type CosmosUiRuntime,
} from "../ui-core.ts";
import {
  ALLOWED_IMAGE_MIME_TYPES,
  MAX_IMAGES_PER_TURN,
  cleanupUploadedArtifacts,
  decodeAndValidateImageAttachment,
  formatMarkdownArtifactLink,
  readLocalFileForUpload,
  uploadAttachedImages,
  uploadHostedBytes,
  type PreparedUploadPayload,
} from "../uploads.ts";

/** Notice shown after attaching to a Cosmos session explaining prompt routing and `/cosmos detach`. */
export const ATTACHED_HINT =
  "Plain prompts now route to this attached Cosmos session (use /cosmos detach to return to the local model).";
/** Upper bound on recent messages rendered in session detail transcripts. */
export const MAX_DETAIL_TRANSCRIPT_MESSAGES = 20;
const TRUNCATED_WORKERS_NOTE = "(showing first 20 pages — results truncated)";
const DEFAULT_ENV_DISCLOSURE = "Runs on the default Cosmos environment.";
const BUSY_TURN_MESSAGE = "Waiting for current Cosmos reply… (run /cosmos detach to cancel)";

export type AttachedMessageDispatcher = (
  attachment: CosmosAttachmentState,
  message: string,
  ctx: CosmosCommandContextLike,
  images?: readonly unknown[],
) => Promise<void> | undefined;

export interface RequestMcpArgs {
  readonly agentId?: string;
  readonly mcpConfigId?: string;
}

interface UploadApprovalItem {
  readonly filename: string;
  readonly mediaType: string;
  readonly sizeBytes: number;
}

function buildUploadApprovalPrompt(
  targetAgentId: string,
  agentName: string | undefined,
  items: readonly UploadApprovalItem[],
): CosmosApprovalPrompt {
  const fields: ApprovalPromptField[] = [
    { label: "Target Session ID", value: cleanOneLine(targetAgentId, "unknown") },
  ];
  if (agentName) {
    fields.push({
      label: "Session Name",
      value: cleanOneLine(agentName, "(unnamed)", MAX_AGENT_NAME_CHARS),
    });
  }
  if (items.length === 0) {
    fields.push({ label: "Files", value: "(none)" });
  } else {
    const lines = items.map((item) => {
      const name = cleanOneLine(item.filename, "(unnamed)", MAX_AGENT_NAME_CHARS);
      const mime = cleanOneLine(item.mediaType, "application/octet-stream", MAX_AGENT_NAME_CHARS);
      const sizeLabel =
        !Number.isFinite(item.sizeBytes) || item.sizeBytes < 0
          ? "unknown size"
          : item.sizeBytes < 1024
            ? `${item.sizeBytes} B`
            : item.sizeBytes < 1024 * 1024
              ? `${(item.sizeBytes / 1024).toFixed(1)} KiB`
              : `${(item.sizeBytes / (1024 * 1024)).toFixed(1)} MiB`;
      return `${name} (${mime}, ${sizeLabel})`;
    });
    fields.push({ label: `Files (${items.length})`, value: lines.join("\n"), kind: "payload" });
  }
  fields.push({
    label: "Disclosure",
    value:
      "Anyone with the link may be able to open these files. Tenant-only links are not supported.",
  });
  return buildActionApprovalPrompt("Upload Local Files to Cosmos", fields);
}

function hasCleanupFailedIds(err: unknown): boolean {
  return Boolean(
    err &&
    typeof err === "object" &&
    "cleanupFailedIds" in err &&
    Array.isArray(err.cleanupFailedIds) &&
    err.cleanupFailedIds.length > 0,
  );
}

async function cleanupUploadedArtifactsAndNotify(opts: {
  readonly ctx: CosmosCommandContextLike;
  readonly transport: CosmosTransport;
  readonly uploadedArtifactIds: readonly string[];
  readonly signal: AbortSignal;
  readonly cancelLabel: string;
  readonly driftPhase: string;
}): Promise<void> {
  const failedIds = await cleanupUploadedArtifacts(opts.transport, opts.uploadedArtifactIds);
  if (failedIds.length > 0) {
    const reason = opts.signal.aborted
      ? opts.cancelLabel
      : `Attached Cosmos session changed ${opts.driftPhase}`;
    opts.ctx.ui?.notify?.(
      `${reason}; cleanup of uploaded artifact(s) failed; link(s) may still be live.`,
      "warning",
    );
    return;
  }
  if (!opts.signal.aborted) {
    opts.ctx.ui?.notify?.(
      `Attached Cosmos session changed ${opts.driftPhase}; uploaded artifact(s) were cleaned up.`,
      "warning",
    );
  }
}

async function handleUploadFailure(opts: {
  readonly err: unknown;
  readonly sendAttempted: boolean;
  readonly driftCancelled: boolean;
  readonly ctx: CosmosCommandContextLike;
  readonly transport: CosmosTransport;
  readonly uploadedArtifactIds: readonly string[];
  readonly signal: AbortSignal;
  readonly cancelLabel: string;
  readonly failLabel: string;
  readonly postUploadSendFailLabel: string;
}): Promise<void> {
  if (opts.sendAttempted) {
    opts.ctx.ui?.notify?.(
      `${opts.postUploadSendFailLabel}: ${sanitizeCosmosErrorMessage(opts.err)}`,
      "error",
    );
    return;
  }
  const failedIds = await cleanupUploadedArtifacts(opts.transport, opts.uploadedArtifactIds);
  const errFailed = hasCleanupFailedIds(opts.err);
  const cleanupFailed = failedIds.length > 0 || errFailed;
  if (opts.driftCancelled && !opts.signal.aborted) {
    opts.ctx.ui?.notify?.(
      cleanupFailed
        ? "Attached Cosmos session changed during upload; cleanup of uploaded artifact(s) failed; link(s) may still be live."
        : "Attached Cosmos session changed during upload; uploaded artifacts were cleaned up.",
      "warning",
    );
    return;
  }
  if (opts.signal.aborted) {
    opts.ctx.ui?.notify?.(
      cleanupFailed
        ? `${opts.cancelLabel}; cleanup of uploaded artifact(s) failed; link(s) may still be live.`
        : `${opts.cancelLabel}.`,
      cleanupFailed ? "warning" : "info",
    );
    return;
  }
  const cleanupNote =
    failedIds.length > 0 && !errFailed
      ? " Cleanup of uploaded artifact(s) failed; link(s) may still be live."
      : "";
  opts.ctx.ui?.notify?.(
    `${opts.failLabel}: ${sanitizeCosmosErrorMessage(opts.err)}${cleanupNote}`,
    "error",
  );
}

function echoCosmosUserMessage(pi: CosmosCommandApiLike, content: string): void {
  if (typeof pi.sendMessage !== "function") return;
  pi.sendMessage(
    {
      customType: "cosmos-user",
      content: sanitizeForDisplay(content),
      display: true,
      excludeFromContext: true,
    },
    { triggerTurn: false },
  );
}

function hasEditorPaste(ui: CosmosCommandContextLike["ui"]): ui is NonNullable<
  CosmosCommandContextLike["ui"]
> & {
  supportsEditor: true;
  pasteToEditor: (text: string) => void;
} {
  return Boolean(
    ui &&
    "supportsEditor" in ui &&
    ui.supportsEditor === true &&
    "pasteToEditor" in ui &&
    typeof ui.pasteToEditor === "function",
  );
}

/** Formats a `CosmosAgent` as a sanitized picker row with optional pin badge and message count. */
export function formatSessionListItem(
  agent: CosmosAgent,
  messageCount?: number,
  isPinned = false,
): CosmosListItem<CosmosAgent> {
  const descParts: string[] = [];
  if (isPinned) descParts.push("pinned");
  if (agent.updatedAt) descParts.push(`updated:${cleanOneLine(agent.updatedAt, "", 32)}`);
  if (messageCount !== undefined)
    descParts.push(`${messageCount} ${messageCount === 1 ? "msg" : "msgs"}`);
  if (agent.archived) descParts.push("archived");
  descParts.push(`id:${cleanOneLine(agent.agentId)}`);
  if (agent.expertId) descParts.push(`expert:${cleanOneLine(agent.expertId)}`);
  const pinPrefix = isPinned ? "★ " : "";
  return {
    label: `${pinPrefix}${cleanOneLine(agent.agentName || agent.agentId, agent.agentId, 50)} [${cleanOneLine(agent.status, "UNKNOWN", 24)}]`,
    description: descParts.join(" · "),
    searchText: `${agent.agentId} ${agent.agentName} ${agent.expertId ?? ""}${isPinned ? " pinned" : ""}`,
    value: agent,
  };
}

/** Prompts for non-empty message text; notifies and returns `undefined` if cancelled, aborted, or blank. */
export async function promptMessage(
  ctx: CosmosCommandContextLike,
  title: string,
  signal: AbortSignal,
): Promise<string | undefined> {
  const raw = await promptTextContent(ctx, title, "", signal, {
    inputPlaceholder: "Enter message…",
  });
  if (signal.aborted || raw === undefined) return undefined;
  if (raw.trim().length === 0) {
    ctx.ui?.notify?.("Cancelled (empty message).", "info");
    return undefined;
  }
  return raw;
}

/** Formats session messages bounded by `MAX_DETAIL_TRANSCRIPT_MESSAGES`, `settings.defaultListLimit`, and `settings.transcriptMaxCharsPerBlock`. */
export function summarizeTranscriptForUi(
  messages: readonly CosmosMessage[],
  settings: CosmosSettings,
  forceTotalTruncated = false,
): string {
  const formatted = formatSessionTranscript(messages, {
    maxMessages: Math.min(MAX_DETAIL_TRANSCRIPT_MESSAGES, settings.defaultListLimit),
    maxCharsPerBlock: settings.transcriptMaxCharsPerBlock,
    forceTotalTruncated,
  });
  return formatted.formatted;
}

/** Formats a message's content blocks for display, clipping text blocks to `maxPerBlock` chars. */
export function formatMessageBlocks(
  msg: CosmosMessage,
  maxPerBlock: number,
): { text: string; hasText: boolean } {
  const lines: string[] = [];
  let hasText = false;
  for (const block of msg.blocks) {
    if (block.kind === "text") {
      const cleaned = sanitizeForDisplay(block.text).trim();
      if (cleaned.length > 0) {
        hasText = true;
        lines.push(clipTextToBudget(cleaned, maxPerBlock).text);
      }
      continue;
    }
    if (block.kind === "tool_use") {
      lines.push(`[tool: ${cleanOneLine(block.toolName, "tool", 60)}]`);
      continue;
    }
    if (block.kind === "tool_result") {
      const tag = block.isError ? "tool_result:error" : "tool_result";
      const cleaned = sanitizeForDisplay(block.content).trim();
      const body = cleaned.length > 0 ? ` ${clipTextToBudget(cleaned, maxPerBlock).text}` : "";
      lines.push(`[${tag}]${body}`);
      continue;
    }
    if (block.kind === "thinking") {
      const summary = block.summary ? cleanOneLine(block.summary, "", 160) : "";
      lines.push(summary.length > 0 ? `[thinking] ${summary}` : "[thinking]");
      continue;
    }
    if (block.kind === "external_event") {
      const cleaned = sanitizeForDisplay(block.summary).trim();
      const body = cleaned.length > 0 ? ` ${clipTextToBudget(cleaned, maxPerBlock).text}` : "";
      lines.push(
        `[event: ${cleanOneLine(block.source, "source", 40)}/${cleanOneLine(block.eventType, "event", 40)}]${body}`,
      );
    }
  }
  if (lines.length === 0) {
    const fallback = sanitizeForDisplay(msg.text).trim();
    if (fallback.length > 0) {
      return { text: clipTextToBudget(fallback, maxPerBlock).text, hasText: true };
    }
  }
  return { text: lines.join("\n"), hasText };
}

function formatCosmosReplyBody(
  messages: readonly CosmosMessage[],
  settings: CosmosSettings,
): string {
  const maxMessages = Math.min(MAX_DETAIL_TRANSCRIPT_MESSAGES, settings.defaultListLimit);
  const assistantMessages = messages
    .filter((msg) => msg.role.toLowerCase() === "assistant")
    .slice(-maxMessages);
  const maxPerBlock = Math.max(1, settings.transcriptMaxCharsPerBlock);

  const sections: string[] = [];
  let hasAssistantText = false;
  for (const msg of assistantMessages) {
    const formatted = formatMessageBlocks(msg, maxPerBlock);
    if (formatted.hasText) hasAssistantText = true;
    if (formatted.text.length > 0) sections.push(formatted.text);
  }
  if (hasAssistantText) {
    return sections.join("\n\n");
  }
  return sanitizeForDisplay(summarizeTranscriptForUi(messages, settings));
}

/** Updates the `"cosmos"` status bar slot for the current attachment, or clears it when `settings.showStatusBar` is false. */
export function setFooter(
  ctx: CosmosCommandContextLike,
  settings: CosmosSettings,
  attachment: CosmosAttachmentState | null,
): void {
  const text = settings.showStatusBar ? formatCosmosFooterStatus(attachment) : undefined;
  ctx.ui?.setStatus?.("cosmos", text);
}

/** Updates the `"cosmos"` status bar slot with live polling/sending/uploading status and elapsed seconds. */
export function setPollingFooter(
  ctx: CosmosCommandContextLike,
  settings: CosmosSettings,
  pollLabel: string,
  status: CosmosAgentStatus | "SENDING" | "UPLOADING",
  elapsedSeconds?: number,
  model?: string,
): void {
  const text = settings.showStatusBar
    ? formatCosmosPollingStatus(pollLabel, status, elapsedSeconds, model)
    : undefined;
  ctx.ui?.setStatus?.("cosmos", text);
}

function formatUnknownCutoffDetail(pollResult: CosmosPollResult): string {
  const parts: string[] = [];
  if (pollResult.vmStatus) {
    const cleaned = neutralizeUntrustedMarkers(
      cleanOneLine(scrubSecretStrings(pollResult.vmStatus), "", 120),
    );
    if (cleaned) parts.push(`vmStatus: ${cleaned}`);
  }
  if (pollResult.vmErrorMessage) {
    const cleaned = neutralizeUntrustedMarkers(
      cleanOneLine(scrubSecretStrings(pollResult.vmErrorMessage), "", 240),
    );
    if (cleaned) parts.push(`vmError: ${cleaned}`);
  }
  return parts.length > 0 ? ` (${parts.join("; ")})` : "";
}

/** Posts a settled poll's new messages as a `cosmos-reply` message and surfaces truncation or VM cutoff warnings. */
export function postCosmosPollOutcome(
  pi: CosmosCommandApiLike,
  ctx: CosmosCommandContextLike,
  agentId: string,
  label: string,
  pollResult: CosmosPollResult,
  settings: CosmosSettings,
): void {
  const displayId = cleanOneLine(agentId);
  if (pollResult.newMessages.length > 0 && typeof pi.sendMessage === "function") {
    const body = formatCosmosReplyBody(pollResult.newMessages, settings);
    const content = pollResult.newMessagesTruncated
      ? `${body}\n\n(some messages were omitted)`
      : body;
    pi.sendMessage(
      {
        customType: "cosmos-reply",
        content,
        display: true,
        excludeFromContext: true,
        details: {
          label: cleanOneLine(label || agentId, agentId, MAX_LABEL_CHARS),
          agentId,
          status: pollResult.status,
        },
      },
      { triggerTurn: false },
    );
    if (pollResult.unknownStateCutoff) {
      ctx.ui?.notify?.(
        `Stopped polling ${displayId} after consecutive UNKNOWN status responses${formatUnknownCutoffDetail(pollResult)}. Partial reply posted above.`,
        "warning",
      );
      return;
    }
    if (pollResult.timedOut) {
      ctx.ui?.notify?.(
        `Timed out waiting for ${displayId} (last status: ${pollResult.status}). Partial reply posted above.`,
        "warning",
      );
    }
    return;
  }
  const isWarning = pollResult.unknownStateCutoff || pollResult.timedOut;
  let statusNote = `Cosmos session ${displayId} reached ${pollResult.status}.`;
  if (pollResult.unknownStateCutoff) {
    statusNote = `Stopped polling ${displayId} after consecutive UNKNOWN status responses${formatUnknownCutoffDetail(pollResult)}.`;
  } else if (pollResult.timedOut) {
    statusNote = `Timed out waiting for ${displayId} (last status: ${pollResult.status}).`;
  }
  const emptySummary = pollResult.newMessagesTruncated
    ? "\nNo new reply observed (some messages were omitted)."
    : "\nNo new reply observed.";
  const summary =
    pollResult.newMessages.length > 0
      ? `\n${summarizeTranscriptForUi(pollResult.newMessages, settings, pollResult.newMessagesTruncated)}`
      : emptySummary;
  ctx.ui?.notify?.(`${statusNote}${summary}`, isWarning ? "warning" : "info");
}

function decodeAttachedImages(
  rawImages: readonly unknown[],
  ctx: CosmosCommandContextLike,
): PreparedUploadPayload[] | undefined {
  if (rawImages.length > MAX_IMAGES_PER_TURN) {
    ctx.ui?.notify?.(
      `Too many image attachments (${rawImages.length}). Maximum is ${MAX_IMAGES_PER_TURN} per turn.`,
      "error",
    );
    return undefined;
  }
  try {
    return rawImages.map((raw, index) => {
      if (!isRecord(raw) || typeof raw.data !== "string" || typeof raw.mimeType !== "string") {
        throw new Error(`Image attachment ${index + 1} is malformed.`);
      }
      return decodeAndValidateImageAttachment({ data: raw.data, mimeType: raw.mimeType }, index);
    });
  } catch (err) {
    ctx.ui?.notify?.(`Invalid image attachment: ${sanitizeCosmosErrorMessage(err)}`, "error");
    return undefined;
  }
}

interface AttachedTurnExecResult {
  readonly ok: true;
  readonly transport: CosmosTransport;
  readonly previousMessageIds: Set<string>;
}

async function approveUploadAndGetTransport(opts: {
  readonly ctx: CosmosCommandContextLike;
  readonly settings: CosmosSettings;
  readonly targetAgentId: string;
  readonly agentName: string | undefined;
  readonly items: readonly UploadApprovalItem[];
  readonly signal: AbortSignal;
  readonly lease: AttachedTurnLease | undefined;
  readonly interactiveError: string;
  readonly getTransport: (
    ctx: CosmosCommandContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>;
}): Promise<CosmosTransport | undefined> {
  const {
    ctx,
    settings,
    targetAgentId,
    agentName,
    items,
    signal,
    lease,
    interactiveError,
    getTransport,
  } = opts;
  const approval = await requestOneShotApproval(
    ctx,
    buildUploadApprovalPrompt(targetAgentId, agentName, items),
    signal,
  );
  if (!approval.approved) {
    ctx.ui?.notify?.(approval.reason, "info");
    return undefined;
  }
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(interactiveError, "warning");
    return undefined;
  }
  if (signal.aborted) return undefined;
  if (lease && !lease.isCurrent()) {
    ctx.ui?.notify?.("Attached Cosmos session changed before upload; cancelled.", "warning");
    return undefined;
  }
  const transport = await getTransport(ctx, settings);
  if (signal.aborted) return undefined;
  if (lease && !lease.isCurrent()) {
    ctx.ui?.notify?.("Attached Cosmos session changed before upload; cancelled.", "warning");
    return undefined;
  }
  return transport;
}

async function executeAttachedImageTurn(opts: {
  readonly pi: CosmosCommandApiLike;
  readonly runtime: CosmosUiRuntime;
  readonly ctx: CosmosCommandContextLike;
  readonly attachment: CosmosAttachmentState;
  readonly message: string;
  readonly decodedImages: readonly PreparedUploadPayload[];
  readonly settings: CosmosSettings;
  readonly footerAdvisor: string;
  readonly lease: AttachedTurnLease;
  readonly getTransport: (
    ctx: CosmosCommandContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>;
}): Promise<AttachedTurnExecResult | undefined> {
  const {
    pi,
    runtime,
    ctx,
    attachment,
    message,
    decodedImages,
    settings,
    footerAdvisor,
    lease,
    getTransport,
  } = opts;
  const agentId = lease.agentId;
  const signal = lease.signal;
  const transport = await approveUploadAndGetTransport({
    ctx,
    settings,
    targetAgentId: agentId,
    agentName: attachment.agentName,
    items: decodedImages.map(({ filename, mediaType, sizeBytes }) => ({
      filename,
      mediaType,
      sizeBytes,
    })),
    signal,
    lease,
    interactiveError:
      "Image uploads to an attached Cosmos session require an interactive TUI main session.",
    getTransport,
  });
  if (!transport) return undefined;

  setPollingFooter(ctx, settings, footerAdvisor, "UPLOADING", undefined, attachment.model);
  const uploadedArtifactIds: string[] = [];
  let sendAttempted = false;
  let driftCancelled = false;
  const cancelLabel = `Cosmos upload cancelled for ${cleanOneLine(agentId)}`;

  try {
    const uploaded = await uploadAttachedImages({
      transport,
      prepared: decodedImages,
      signal,
      timeoutMs: runtime.uploadTransportOptions?.timeoutMs,
      lookupImpl: runtime.uploadTransportOptions?.lookupImpl,
      requestImpl: runtime.uploadTransportOptions?.requestImpl,
      beforeItem: () => {
        if (signal.aborted || !lease.isCurrent()) {
          driftCancelled = true;
          throw new Error("Attached Cosmos session changed during upload.");
        }
      },
    });
    for (const item of uploaded) uploadedArtifactIds.push(item.artifact.hostedArtifactId);
    if (signal.aborted || !lease.isCurrent()) {
      await cleanupUploadedArtifactsAndNotify({
        ctx,
        transport,
        uploadedArtifactIds,
        signal,
        cancelLabel,
        driftPhase: "before send",
      });
      return undefined;
    }

    let previousMessageIds = new Set<string>();
    if (settings.defaultWaitForCompletion) {
      const baseline = await getMessages(transport, {
        agentId,
        limit: settings.defaultListLimit,
        signal,
      });
      previousMessageIds = new Set(baseline.messages.map((msg) => msg.id));
    }
    if (signal.aborted || !lease.isCurrent()) {
      await cleanupUploadedArtifactsAndNotify({
        ctx,
        transport,
        uploadedArtifactIds,
        signal,
        cancelLabel,
        driftPhase: "before send",
      });
      return undefined;
    }

    const markdownLinks = uploaded.map((item) =>
      formatMarkdownArtifactLink(item.filename, item.artifact.canonicalUrl, true),
    );
    const trimmedText = message.trim();
    const messageToSend =
      trimmedText.length > 0
        ? `${trimmedText}\n\n${markdownLinks.join("\n")}`
        : markdownLinks.join("\n");

    setPollingFooter(ctx, settings, footerAdvisor, "SENDING", undefined, attachment.model);
    sendAttempted = true;
    await sendMessage(transport, { agentId, message: messageToSend, signal });
    if (!signal.aborted && lease.isCurrent()) {
      postCosmosNotice(pi, ctx, `${decodedImages.length} image link(s) sent`);
      echoCosmosUserMessage(pi, messageToSend);
    }
    return { ok: true, transport, previousMessageIds };
  } catch (err) {
    await handleUploadFailure({
      err,
      sendAttempted,
      driftCancelled,
      ctx,
      transport,
      uploadedArtifactIds,
      signal,
      cancelLabel,
      failLabel: "Cosmos image upload failed",
      postUploadSendFailLabel:
        "Images uploaded, but Cosmos send-message failed; the uploaded link(s) may still be live",
    });
    return undefined;
  }
}

async function executeAttachedTextTurn(opts: {
  readonly pi: CosmosCommandApiLike;
  readonly ctx: CosmosCommandContextLike;
  readonly attachment: CosmosAttachmentState;
  readonly message: string;
  readonly settings: CosmosSettings;
  readonly footerAdvisor: string;
  readonly lease: AttachedTurnLease;
  readonly getTransport: (
    ctx: CosmosCommandContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>;
}): Promise<AttachedTurnExecResult | undefined> {
  const { pi, ctx, attachment, message, settings, footerAdvisor, lease, getTransport } = opts;
  const agentId = lease.agentId;
  const signal = lease.signal;

  setPollingFooter(ctx, settings, footerAdvisor, "SENDING", undefined, attachment.model);
  let transport: CosmosTransport;
  let previousMessageIds = new Set<string>();
  try {
    transport = await getTransport(ctx, settings);
    if (signal.aborted || !lease.isCurrent()) return undefined;
    if (settings.defaultWaitForCompletion) {
      const baseline = await getMessages(transport, {
        agentId,
        limit: settings.defaultListLimit,
        signal,
      });
      previousMessageIds = new Set(baseline.messages.map((msg) => msg.id));
    }
    if (signal.aborted || !lease.isCurrent()) return undefined;
  } catch (err) {
    if (!signal.aborted) {
      ctx.ui?.notify?.(`Message was NOT sent: ${sanitizeCosmosErrorMessage(err)}`, "error");
    }
    return undefined;
  }

  const sendRes = await runDirectUiAction({
    actionLabel: "Cosmos send-message",
    ambiguousNote: "the message may already have been sent; check session before retrying",
    ctx,
    opSignal: signal,
    run: () => sendMessage(transport, { agentId, message, signal }),
  });
  if (!sendRes.ok) return undefined;

  if (!signal.aborted && lease.isCurrent()) {
    echoCosmosUserMessage(pi, message);
  }
  return { ok: true, transport, previousMessageIds };
}

export interface PollRunOptions {
  ctx: CosmosCommandContextLike;
  transport: CosmosTransport;
  agentId: string;
  pollLabel: string;
  footerAdvisor?: string;
  previousMessageIds: ReadonlySet<string>;
  settings: CosmosSettings;
  signal: AbortSignal;
  lease?: AttachedTurnLease;
  syncAttachmentBase?: CosmosAttachmentEntry;
  refreshMetadataOnSettle?: boolean;
  model?: string;
}

/**
 * Creates a poll runner that updates the footer only while it owns the lease (unattached polls
 * never overwrite an attached session's status bar), persists best-effort metadata sync on settle,
 * and posts the outcome only if `opts.lease` is still current.
 */
export function createPollRunner(pi: CosmosCommandApiLike, runtime: CosmosUiRuntime) {
  return async (opts: PollRunOptions): Promise<void> => {
    const startedAt = Date.now();
    const footerLabel = opts.footerAdvisor || opts.pollLabel;
    // Unattached polls must never overwrite an attached session's footer.
    const ownsFooter = () =>
      !opts.signal.aborted &&
      (opts.lease ? opts.lease.isCurrent() : !runtime.getAttachment()?.agentId);
    const isCurrent = () => !opts.signal.aborted && (!opts.lease || opts.lease.isCurrent());
    if (ownsFooter()) {
      setPollingFooter(opts.ctx, opts.settings, footerLabel, "STARTING", 0, opts.model);
    }

    let pollResult: CosmosPollResult;
    try {
      pollResult = await pollAgentUntilSettled({
        transport: opts.transport,
        agentId: opts.agentId,
        previousMessageIds: opts.previousMessageIds,
        pollIntervalMs: opts.settings.pollIntervalSeconds * 1000,
        timeoutMs: opts.settings.pollTimeoutSeconds * 1000,
        signal: opts.signal,
        messageLimit: opts.settings.defaultListLimit,
        onProgress: (event) => {
          if (!ownsFooter()) return;
          setPollingFooter(
            opts.ctx,
            opts.settings,
            footerLabel,
            event.status,
            (Date.now() - startedAt) / 1000,
            opts.model,
          );
        },
      });
    } finally {
      if (ownsFooter()) setFooter(opts.ctx, opts.settings, runtime.getAttachment());
    }

    if (opts.signal.aborted || pollResult.aborted) {
      opts.ctx.ui?.notify?.(
        `Polling cancelled for Cosmos session ${cleanOneLine(opts.agentId)}.`,
        "info",
      );
      return;
    }
    if (!isCurrent()) return;

    if (opts.syncAttachmentBase) {
      let refreshedName: string | undefined;
      let refreshedModel: string | undefined;
      if (
        !pollResult.unknownStateCutoff &&
        (opts.refreshMetadataOnSettle ||
          !opts.syncAttachmentBase.agentName ||
          !opts.syncAttachmentBase.model)
      ) {
        try {
          const latestAgent = await getAgent(opts.transport, opts.agentId, opts.signal);
          if (isCurrent()) {
            refreshedName = latestAgent.agentName || undefined;
            refreshedModel = latestAgent.model || undefined;
          }
        } catch {
          // Best-effort metadata sync; never drop the settled reply.
        }
      }
      if (!isCurrent()) return;
      const lastMessageId = pollResult.messages.at(-1)?.id;
      const syncedEntry: CosmosAttachmentEntry = {
        version: 1,
        action: "sync",
        agentId: opts.agentId,
        ...(refreshedName ? { agentName: refreshedName } : {}),
        ...(refreshedModel ? { model: refreshedModel } : {}),
        lastStatus: pollResult.status,
        ...(lastMessageId ? { lastMessageId } : {}),
        updatedAt: new Date().toISOString(),
      };
      const syncRes = trySaveAttachment(pi, syncedEntry, runtime.onAttachment);
      if (syncRes.error) {
        opts.ctx.ui?.notify?.(
          `Warning: failed to persist session sync: ${syncRes.error}`,
          "warning",
        );
      }
      if (ownsFooter()) setFooter(opts.ctx, opts.settings, runtime.getAttachment());
    }
    if (isCurrent()) {
      postCosmosPollOutcome(pi, opts.ctx, opts.agentId, opts.pollLabel, pollResult, opts.settings);
    }
  };
}

/**
 * Starts a background poll under an acquired `AttachedTurnLease`, releasing the lease immediately
 * if `lease.signal` is already aborted.
 */
export function createBackgroundPollStarter(runPoll: (opts: PollRunOptions) => Promise<void>) {
  return (opts: CosmosBackgroundPollOptions): void => {
    const lease = opts.lease;
    const pollSignal = lease.signal;
    if (pollSignal.aborted) {
      lease.release();
      return;
    }
    try {
      setPollingFooter(
        opts.ctx,
        opts.settings,
        opts.footerAdvisor || opts.pollLabel,
        "STARTING",
        0,
        opts.model,
      );
    } catch (err) {
      lease.release();
      throw err;
    }
    void (async () => {
      try {
        await runPoll({
          ctx: opts.ctx,
          transport: opts.transport,
          agentId: opts.agentId,
          pollLabel: opts.pollLabel,
          footerAdvisor: opts.footerAdvisor,
          previousMessageIds: opts.previousMessageIds ?? new Set<string>(),
          settings: opts.settings,
          signal: pollSignal,
          lease,
          syncAttachmentBase: opts.syncAttachmentBase,
          refreshMetadataOnSettle: opts.refreshMetadataOnSettle,
          model: opts.model,
        });
      } catch (err) {
        if (pollSignal.aborted) {
          opts.ctx.ui?.notify?.(
            `Polling cancelled for Cosmos session ${cleanOneLine(opts.agentId)}.`,
            "info",
          );
          return;
        }
        opts.ctx.ui?.notify?.(`Cosmos error: ${sanitizeCosmosErrorMessage(err)}`, "error");
      } finally {
        lease.release();
      }
    })();
  };
}

/**
 * Creates a dispatcher that acquires `runtime.turnLock` for the attached agent before decoding
 * images, sending the prompt, and starting background polling. Image uploads are gated on
 * `isInteractiveTuiMainSession(ctx)`.
 */
export function createAttachedMessageDispatcher(
  pi: CosmosCommandApiLike,
  runtime: CosmosUiRuntime,
  defaultTransportFactory: CosmosDefaultTransportFactory,
): AttachedMessageDispatcher {
  const { loadSettings, getTransport } = resolveRuntimeHelpers(
    {
      sessionId: runtime.sessionId,
      loadSettings: runtime.loadSettings,
      transportFactory: runtime.transportFactory,
    },
    defaultTransportFactory,
  );
  const turnLock = runtime.turnLock;
  const startBackgroundPoll = createBackgroundPollStarter(createPollRunner(pi, runtime));

  return (attachment, message, ctx, images) => {
    const agentId = attachment.agentId;
    if (!agentId) return undefined;
    const rawImages = Array.isArray(images) && images.length > 0 ? images : undefined;
    if (rawImages && !isInteractiveTuiMainSession(ctx)) {
      ctx.ui?.notify?.(
        "Image uploads to an attached Cosmos session require an interactive TUI main session.",
        "warning",
      );
      return undefined;
    }
    if (turnLock.isInFlight()) {
      ctx.ui?.notify?.(BUSY_TURN_MESSAGE, "info");
      return undefined;
    }
    const decodedImages = rawImages ? decodeAttachedImages(rawImages, ctx) : [];
    if (decodedImages === undefined) return undefined;

    const rawLabel = attachment.agentName || attachment.expertName || agentId;
    const footerAdvisor = resolveCosmosAdvisorLabel(attachment);
    const settings = loadSettings(ctx);

    const lease = turnLock.tryAcquire(agentId, runtime.getLifecycleSignal());
    if (!lease) {
      if (turnLock.isInFlight()) ctx.ui?.notify?.(BUSY_TURN_MESSAGE, "info");
      return undefined;
    }

    const run = async (): Promise<void> => {
      let handedOffLease = false;
      try {
        const execResult = rawImages
          ? await executeAttachedImageTurn({
              pi,
              runtime,
              ctx,
              attachment,
              message,
              decodedImages,
              settings,
              footerAdvisor,
              lease,
              getTransport,
            })
          : await executeAttachedTextTurn({
              pi,
              ctx,
              attachment,
              message,
              settings,
              footerAdvisor,
              lease,
              getTransport,
            });
        if (!execResult) return;
        if (!settings.defaultWaitForCompletion || lease.signal.aborted || !lease.isCurrent()) {
          if (!lease.signal.aborted && lease.isCurrent()) {
            ctx.ui?.notify?.(`Message sent to Cosmos session ${cleanOneLine(agentId)}.`, "info");
          }
          return;
        }
        handedOffLease = true;
        startBackgroundPoll({
          ctx,
          transport: execResult.transport,
          agentId,
          pollLabel: rawLabel,
          footerAdvisor,
          previousMessageIds: execResult.previousMessageIds,
          settings,
          lease,
          syncAttachmentBase: attachment,
          model: attachment.model,
        });
      } catch (err) {
        if (lease.signal.aborted) {
          ctx.ui?.notify?.(`Cosmos turn cancelled for ${cleanOneLine(agentId)}.`, "info");
          return;
        }
        ctx.ui?.notify?.(`Cosmos error: ${sanitizeCosmosErrorMessage(err)}`, "error");
      } finally {
        try {
          if (!handedOffLease && !lease.signal.aborted && lease.isCurrent()) {
            setFooter(ctx, settings, runtime.getAttachment());
          }
        } finally {
          if (!handedOffLease) lease.release();
        }
      }
    };

    return run();
  };
}

function handleBusyInteractivePrompt(
  turnLock: AttachedTurnLock,
  agentId: string,
  text: string,
  ctx: CosmosCommandContextLike,
  images: readonly unknown[] | undefined,
): CosmosInputResultLike {
  const hasImages = images !== undefined && images.length > 0;
  if (hasEditorPaste(ctx.ui)) {
    if (!hasImages) {
      ctx.ui.pasteToEditor(text);
      ctx.ui.notify?.(
        "Cosmos reply still in progress — restored your message to the editor.",
        "info",
      );
      return { handled: true };
    }
    if (text.length > 0) {
      ctx.ui.pasteToEditor(text);
      ctx.ui.notify?.(
        "Cosmos reply still in progress — restored your message text to the editor (re-attach images before resending).",
        "warning",
      );
      return { handled: true };
    }
    ctx.ui.notify?.(
      "Cosmos reply still in progress — image prompt was not queued (wait for the current reply or run /cosmos detach).",
      "warning",
    );
    return { handled: true };
  }

  if (turnLock.queuePrompt({ agentId, text, ...(hasImages ? { images } : {}) })) {
    ctx.ui?.notify?.(
      "Cosmos reply still in progress — queued your message (1 slot) to send when the current reply finishes.",
      "info",
    );
    return { handled: true };
  }
  ctx.ui?.notify?.(
    "Cosmos reply still in progress and a message is already queued (1-slot limit) — your new message was not sent.",
    "warning",
  );
  return { handled: true };
}

/**
 * Intercepts plain interactive main-TUI prompts while attached to a Cosmos session and dispatches
 * them asynchronously so OMP's input-handler timeout never fires during approval, upload, or polling.
 * Registers a queued-prompt drainer on `runtime` to replay prompts queued while `turnLock` is held.
 */
export function createCosmosInputHandlerCore(
  pi: CosmosCommandApiLike,
  runtime: CosmosUiRuntime,
  defaultTransportFactory: CosmosDefaultTransportFactory,
): (event: CosmosInputEventLike, ctx: CosmosCommandContextLike) => CosmosInputResultLike {
  const turnLock = runtime.turnLock;
  const dispatchAttachedMessage = createAttachedMessageDispatcher(
    pi,
    runtime,
    defaultTransportFactory,
  );

  const drainQueuedPrompt = (releasedAgentId: string): void => {
    const queued = turnLock.takeQueuedPrompt(releasedAgentId);
    if (!queued) return;
    const attached = runtime.getAttachment();
    if (!attached?.agentId || attached.agentId !== releasedAgentId) return;
    if (runtime.getLifecycleSignal().aborted) return;
    const liveCtx = runtime.getOwnerContext();
    if (!liveCtx || !isInteractiveTuiMainSession(liveCtx)) return;
    void dispatchAttachedMessage(attached, queued.text, liveCtx, queued.images);
  };
  runtime.registerQueuedPromptDrainer(drainQueuedPrompt);

  return (event, ctx) => {
    if (event.source !== "interactive") return undefined;
    const attachment = runtime.getAttachment();
    if (!attachment?.agentId) return undefined;
    const text = (event.text ?? "").trim();
    const hasImages = Array.isArray(event.images) && event.images.length > 0;
    if (text.startsWith("/") || (text.length === 0 && !hasImages)) return undefined;
    if (!isInteractiveTuiMainSession(ctx)) {
      if (hasImages) {
        ctx.ui?.notify?.(
          "Image uploads to an attached Cosmos session require an interactive TUI main session.",
          "warning",
        );
        return { handled: true };
      }
      return undefined;
    }
    const images = hasImages ? event.images : undefined;
    if (turnLock.isInFlight()) {
      return handleBusyInteractivePrompt(turnLock, attachment.agentId, text, ctx, images);
    }

    // Start asynchronously so OMP's input-handler timeout never fires during approval, upload, or polling.
    void dispatchAttachedMessage(attachment, text, ctx, images);
    return { handled: true };
  };
}

export interface OpenAsSubagentOptions {
  deps: CosmosUiFlowDeps;
  ctx: CosmosCommandContextLike;
  opSignal: AbortSignal;
  expertName?: string;
  transport?: CosmosTransport;
  settings?: CosmosSettings;
}

export type OpenAsSubagentResult =
  StartCosmosSubagentResult | { supported: true; reused: true; id: string };

/**
 * Opens a Cosmos session as an OMP subagent, reusing an active tracked subagent when present.
 * Requires `isInteractiveTuiMainSession(opts.ctx)`.
 */
export async function runOpenAsSubagent(
  agent: CosmosAgent,
  opts: OpenAsSubagentOptions,
): Promise<OpenAsSubagentResult> {
  if (!isInteractiveTuiMainSession(opts.ctx)) {
    const reason =
      "Opening a Cosmos session as an OMP subagent requires an interactive TUI main session.";
    opts.ctx.ui?.notify?.(reason, "warning");
    return { supported: false, reason };
  }
  const validAgentId = validateRequiredId(agent.agentId, "agentId");
  const sessionLink = `cosmos:session/${cleanOneLine(validAgentId)}`;
  const displayName = cleanOneLine(agent.agentName || validAgentId, validAgentId, 60);

  const existing = opts.deps.runtime.subagentTracker?.getByAgentId(validAgentId);
  if (existing) {
    const existingUri = `agent://${cleanOneLine(existing.info.id)}`;
    if (typeof opts.ctx.ui?.select !== "function") {
      postCosmosNotice(
        opts.deps.pi,
        opts.ctx,
        `Cosmos session ${displayName} (${sessionLink}) is already active as OMP subagent ${existingUri}.`,
      );
      return { supported: true, reused: true, id: existing.info.id };
    }
    const reopenLabel = "Open new subagent handle";
    const choice = await opts.ctx.ui.select(
      `Cosmos session ${displayName} is already tracked as ${existingUri} — reopen?`,
      [
        { label: "Keep existing", description: `Keep ${existingUri}` },
        { label: reopenLabel, description: "Close the old handle and open a fresh subagent" },
      ],
      { signal: opts.opSignal },
    );
    if (opts.opSignal.aborted) return { supported: false, reason: "Operation cancelled." };
    if (choice !== reopenLabel) {
      postCosmosNotice(
        opts.deps.pi,
        opts.ctx,
        `Cosmos session ${displayName} (${sessionLink}) is already active as OMP subagent ${existingUri}.`,
      );
      return { supported: true, reused: true, id: existing.info.id };
    }
    opts.deps.runtime.subagentTracker?.remove(existing.info.id);
    await existing.started.close().catch(() => {});
  }

  const settings = opts.settings ?? opts.deps.loadSettings(opts.ctx);
  const transport = opts.transport ?? (await opts.deps.getTransport(opts.ctx, settings));
  if (opts.opSignal.aborted) return { supported: false, reason: "Operation cancelled." };

  const result = await startCosmosSubagent({
    mode: "attach",
    agent,
    expertName: opts.expertName,
    transport,
    settings,
    getOwnerContext: opts.deps.runtime.getOwnerContext,
    getSessionEpoch: opts.deps.runtime.getSessionEpoch,
    getLifecycleSignal: () => opts.deps.runtime.getLifecycleSignal(),
    tracker: opts.deps.runtime.subagentTracker,
  });

  if (!result.supported) {
    opts.ctx.ui?.notify?.(
      `Could not open ${sessionLink} as an OMP subagent: ${result.reason}`,
      "warning",
    );
    if (result.sessionChanged) return result;
    if (typeof opts.ctx.ui?.select === "function" && !opts.opSignal.aborted) {
      const choice = await showDetailCard(opts.ctx, {
        title: `Subagent unavailable: ${displayName}`,
        lines: [
          `Link: ${sessionLink}`,
          `Reason: ${result.reason}`,
          "You can attach directly to this OMP branch instead.",
        ],
        acceptLabel: "Attach to this OMP branch",
        backLabel: "Cancel",
        signal: opts.opSignal,
      });
      if (choice === "accept" && !opts.opSignal.aborted) {
        await opts.deps.attachSession(opts.ctx, validAgentId, opts.opSignal);
      }
    }
    return result;
  }

  postCosmosNotice(
    opts.deps.pi,
    opts.ctx,
    `Opened Cosmos session ${displayName} (${sessionLink}) as OMP subagent agent://${cleanOneLine(result.info.id)}.`,
  );
  return result;
}

/**
 * Read-only link inspector for a Cosmos session.
 * Renders metadata and up to 5 recent messages (capped at 400 chars/block) inside untrusted framing.
 */
export async function inspectCosmosSession(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  rawAgentId: string,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos session", async (transport) => {
    const agentId = validateRequiredId(rawAgentId, "agentId");
    const settings = deps.loadSettings(ctx);
    const agent = await getAgent(transport, agentId, opSignal);
    if (opSignal.aborted) return undefined;
    const messagesRes = await getMessages(transport, {
      agentId: agent.agentId,
      limit: Math.min(20, settings.defaultListLimit),
      signal: opSignal,
    }).catch(() => undefined);
    if (opSignal.aborted) return undefined;

    const metadataLines = [
      `Link: cosmos:session/${cleanOneLine(agent.agentId)}`,
      `ID: ${cleanOneLine(agent.agentId)}`,
      `Status: ${cleanOneLine(agent.status, "UNKNOWN", 24)}`,
      ...(agent.expertId
        ? [
            `Expert: ${cleanOneLine(agent.expertId)} (cosmos:expert/${cleanOneLine(agent.expertId)})`,
          ]
        : []),
      ...(agent.model ? [`Model: ${cleanOneLine(agent.model, "", 48)}`] : []),
      ...(agent.spaceId ? [`Space: ${cleanOneLine(agent.spaceId)}`] : []),
      ...(agent.archived ? ["Archived: yes"] : []),
      ...(agent.updatedAt ? [`Updated: ${cleanOneLine(agent.updatedAt, "", 40)}`] : []),
    ];
    const recent = messagesRes?.messages ?? [];
    const transcriptLines =
      recent.length > 0
        ? [
            "",
            "Recent messages:",
            ...formatSessionTranscript(recent, {
              maxMessages: 5,
              maxCharsPerBlock: Math.min(400, settings.transcriptMaxCharsPerBlock),
            }).formatted.split("\n"),
          ]
        : [];
    return {
      title: `Session: ${cleanOneLine(agent.agentName || agent.agentId, agent.agentId, 50)}`,
      lines: [
        ...formatUntrustedCardLines(UNTRUSTED_TRANSCRIPT_HEADER, metadataLines),
        ...transcriptLines,
      ],
    };
  });
}

/** Best-effort loader returning pinned session IDs, or an empty set when unavailable or on error. */
export async function loadPinnedSessionIds(
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<Set<string>> {
  try {
    const res = await getPinnedSessions(transport, signal);
    if (res.unavailable) return new Set<string>();
    return new Set(res.pinned.map((item) => item.sessionId));
  } catch {
    return new Set<string>();
  }
}

/** Displays worker sessions spawned by `parentAgentId` (bounded to the first 20 pages). */
export async function runViewWorkerSessions(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  parentAgentId: string,
  opSignal: AbortSignal,
  parentLabel?: string,
): Promise<void> {
  const validParentId = validateRequiredId(parentAgentId, "parentAgentId");
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);

  const res = await listWorkerSessions(transport, validParentId, { signal: opSignal });
  if (opSignal.aborted) return;

  const shortParent = cleanOneLine(parentLabel || validParentId, validParentId, 40);
  if (res.workers.length === 0) {
    const suffix = res.truncated ? ` ${TRUNCATED_WORKERS_NOTE}` : "";
    ctx.ui?.notify?.(`No worker sessions found for ${shortParent}.${suffix}`, "info");
    return;
  }
  if (res.truncated) {
    ctx.ui?.notify?.(`Worker sessions for ${shortParent} ${TRUNCATED_WORKERS_NOTE}.`, "warning");
  }

  const title = res.truncated
    ? `Workers: ${shortParent} ${TRUNCATED_WORKERS_NOTE}`
    : `Workers: ${shortParent}`;
  const items: CosmosListItem<CosmosAgent>[] = res.workers.map((worker) => {
    const descParts: string[] = [];
    if (worker.model) descParts.push(`model:${cleanOneLine(worker.model, "", 48)}`);
    if (worker.archived) descParts.push("archived");
    if (worker.updatedAt) descParts.push(`updated:${cleanOneLine(worker.updatedAt, "", 32)}`);
    descParts.push(`id:${cleanOneLine(worker.agentId)}`);
    return {
      label: `${cleanOneLine(worker.agentName || worker.agentId, worker.agentId, 50)} [${cleanOneLine(worker.status, "UNKNOWN", 24)}]`,
      description: descParts.join(" · "),
      searchText: `${worker.agentId} ${worker.agentName} ${worker.model ?? ""}`,
      value: worker,
    };
  });

  const picked = await pickFromList(ctx, title, items, {
    noun: "worker sessions",
    signal: opSignal,
  });
  if (!picked || opSignal.aborted) return;

  const canSubagent = isInteractiveTuiMainSession(ctx);
  const actions: Array<CosmosListItem<"transcript" | "attach" | "subagent">> = [
    { label: "View transcript", value: "transcript" },
    { label: "Attach to this OMP branch", value: "attach" },
    ...(canSubagent
      ? [{ label: "Open as OMP subagent (agent://)", value: "subagent" as const }]
      : []),
  ];
  const action = await pickFromList(
    ctx,
    `Worker: ${cleanOneLine(picked.agentName || picked.agentId, picked.agentId, 40)}`,
    actions,
    { noun: "actions", signal: opSignal },
  );
  if (!action || opSignal.aborted) return;
  if (action === "transcript") {
    await deps.viewTranscript(ctx, picked.agentId, opSignal);
    return;
  }
  if (action === "subagent") {
    await runOpenAsSubagent(picked, { deps, ctx, opSignal, transport, settings });
    return;
  }
  await deps.attachSession(ctx, picked.agentId, opSignal);
}

/**
 * Renames a Cosmos session. Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runRenameSession(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  agentId: string,
  explicitNewName: string | undefined,
  opSignal: AbortSignal,
  currentName?: string,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Renaming a Cosmos session requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const validAgentId = validateRequiredId(agentId, "agentId");
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);

  const validNewName =
    explicitNewName === undefined
      ? await promptSingleLineInput(
          ctx,
          `Rename session ${cleanOneLine(currentName || validAgentId, validAgentId, 50)}`,
          {
            placeholder: currentName
              ? cleanOneLine(currentName, "", MAX_AGENT_NAME_CHARS)
              : "New session name…",
            signal: opSignal,
            treatBlankAsCancel: true,
            required: true,
            maxLength: MAX_AGENT_NAME_CHARS,
            displayName: true,
            fieldName: "newName",
          },
        )
      : validateSingleLineInput(explicitNewName, "newName", {
          required: true,
          maxLength: MAX_AGENT_NAME_CHARS,
          displayName: true,
        });
  if (!validNewName || opSignal.aborted) return;

  const renameRes = await runDirectUiAction({
    actionLabel: "Rename Cosmos session",
    ambiguousNote:
      "the remote rename may already have taken effect; check /cosmos sessions before retrying",
    ctx,
    opSignal,
    run: () => renameAgent(transport, validAgentId, validNewName, opSignal),
  });
  if (!renameRes.ok || opSignal.aborted) return;
  const renamed = renameRes.value;

  const resolvedName = renamed.agentName || validNewName;
  if (deps.runtime.getAttachment()?.agentId === validAgentId) {
    const syncedEntry: CosmosAttachmentEntry = {
      version: 1,
      action: "sync",
      agentId: validAgentId,
      agentName: resolvedName,
      updatedAt: new Date().toISOString(),
    };
    const syncRes = trySaveAttachment(deps.pi, syncedEntry, deps.runtime.onAttachment);
    if (syncRes.error) {
      if (!syncRes.saved) deps.runtime.onAttachment(syncedEntry);
      ctx.ui?.notify?.(
        `Warning: failed to persist session rename sync: ${syncRes.error}`,
        "warning",
      );
    }
    const latestAttachment = deps.runtime.getAttachment() ?? syncedEntry;
    deps.setFooter(ctx, settings, latestAttachment);
    syncOmpSessionName(deps.pi, latestAttachment);
  }
  ctx.ui?.notify?.(
    `Renamed Cosmos session ${cleanOneLine(validAgentId)} to "${cleanOneLine(resolvedName, validNewName, MAX_LABEL_CHARS)}".`,
    "info",
  );
}

/**
 * Archives or unarchives a Cosmos session. Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runArchiveSession(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  agentId: string,
  archive: boolean,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      `${archive ? "Archiving" : "Unarchiving"} a Cosmos session requires an interactive TUI main session.`,
      "warning",
    );
    return;
  }
  const validAgentId = validateRequiredId(agentId, "agentId");
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  const archiveVerb = archive ? "Archive" : "Unarchive";
  const archiveRes = await runDirectUiAction({
    actionLabel: `${archiveVerb} Cosmos session`,
    ambiguousNote: `the remote ${archiveVerb.toLowerCase()} may already have taken effect; check /cosmos sessions before retrying`,
    ctx,
    opSignal,
    run: () => (archive ? archiveAgent : unarchiveAgent)(transport, validAgentId, opSignal),
  });
  if (!archiveRes.ok || opSignal.aborted) return;
  ctx.ui?.notify?.(
    `${archive ? "Archived" : "Unarchived"} Cosmos session ${cleanOneLine(validAgentId)}.`,
    "info",
  );
}

/**
 * Pins or unpins a Cosmos session. Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runPinSession(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  agentId: string,
  pin: boolean,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      `${pin ? "Pinning" : "Unpinning"} a Cosmos session requires an interactive TUI main session.`,
      "warning",
    );
    return;
  }
  const validAgentId = validateRequiredId(agentId, "agentId");
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  const pinVerb = pin ? "Pin" : "Unpin";
  const pinRes = await runDirectUiAction({
    actionLabel: `${pinVerb} Cosmos session`,
    ambiguousNote: `the remote ${pinVerb.toLowerCase()} may already have taken effect; check /cosmos sessions before retrying`,
    ctx,
    opSignal,
    run: () => (pin ? pinSession : unpinSession)(transport, validAgentId, opSignal),
  });
  if (!pinRes.ok || opSignal.aborted) return;
  ctx.ui?.notify?.(
    `${pin ? "Pinned" : "Unpinned"} Cosmos session ${cleanOneLine(validAgentId)}.`,
    "info",
  );
}

/**
 * Deletes a Cosmos session via `deleteSessionMutationSpec`.
 * Always requires one-shot `ctx.ui.approve` (no confirm fallback), auto-detaches if deleting
 * the attached session, and requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runDeleteSession(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  agentId: string,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Deleting a Cosmos session requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const validAgentId = validateRequiredId(agentId, "agentId");
  await runUiMutation({
    spec: deleteSessionMutationSpec,
    input: { agentId: validAgentId },
    deps,
    ctx,
    opSignal,
    presentResult: ({ settings }) => {
      const wasAttached = deps.runtime.getAttachment()?.agentId === validAgentId;
      if (wasAttached) {
        deps.detachSession(ctx);
        deps.setFooter(ctx, settings, null);
      }
      ctx.ui?.notify?.(
        `Deleted Cosmos session ${cleanOneLine(validAgentId)}${wasAttached ? " and detached from this OMP branch" : ""}.`,
        "info",
      );
    },
  });
}

async function pickOptionalLaunchModel(
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
): Promise<{ cancelled: true } | { cancelled: false; model?: string }> {
  let modelsRes: CosmosListModelsResult;
  try {
    modelsRes = await getModels(transport, opSignal);
  } catch {
    modelsRes = { defaultModel: "", models: [] };
  }
  if (opSignal.aborted) return { cancelled: true };
  if (modelsRes.models.length === 0) return { cancelled: false };
  const modelOptions: CosmosListItem<string>[] = [
    {
      label: "Default model",
      description: modelsRes.defaultModel
        ? cleanOneLine(modelsRes.defaultModel)
        : "Use tenant default",
      value: "",
    },
    ...modelsRes.models.map((m) => ({
      label: cleanOneLine(m.displayName || m.id, m.id, MAX_LABEL_CHARS),
      description: m.id,
      searchText: `${m.id} ${m.displayName} ${m.shortName ?? ""}`,
      value: m.id,
    })),
  ];
  const pickedModel = await pickFromList(ctx, "Model for standalone session", modelOptions, {
    noun: "models",
    signal: opSignal,
  });
  if (pickedModel === undefined || opSignal.aborted) return { cancelled: true };
  return pickedModel.length > 0 ? { cancelled: false, model: pickedModel } : { cancelled: false };
}

function attachAndStartStandalonePoll(opts: {
  readonly deps: CosmosUiFlowDeps;
  readonly ctx: CosmosCommandContextLike;
  readonly transport: CosmosTransport;
  readonly settings: CosmosSettings;
  readonly created: CosmosAgent;
  readonly agentName: string;
  readonly chosenModel?: string;
  readonly initialMessage?: string;
  readonly opSignal: AbortSignal;
}): void {
  const {
    deps,
    ctx,
    transport,
    settings,
    created,
    agentName,
    chosenModel,
    initialMessage,
    opSignal,
  } = opts;
  const resolvedName = created.agentName || agentName;
  const resolvedModel = created.model || chosenModel;
  const attachEntry: CosmosAttachmentEntry = {
    version: 1,
    action: "attach",
    agentId: created.agentId,
    agentName: resolvedName,
    model: resolvedModel,
    lastStatus: created.status || "STARTING",
    updatedAt: new Date().toISOString(),
  };
  const attachRes = trySaveAttachment(deps.pi, attachEntry, deps.runtime.onAttachment);
  if (attachRes.error && !attachRes.saved) {
    deps.runtime.onAttachment?.(attachEntry);
  }
  if (attachRes.error) {
    ctx.ui?.notify?.(
      `Created standalone Cosmos session ${cleanOneLine(created.agentId)} (Attach warning: ${attachRes.error}).`,
      "warning",
    );
  }
  const latestAttachment = deps.runtime.getAttachment() ?? attachEntry;
  deps.setFooter(ctx, settings, latestAttachment);
  syncOmpSessionName(deps.pi, latestAttachment);

  postCosmosNotice(
    deps.pi,
    ctx,
    `Launched standalone Cosmos session ${cleanOneLine(resolvedName, created.agentId, 60)} (${cleanOneLine(created.agentId)}) [${cleanOneLine(created.status || "STARTING", "STARTING", 24)}] · cosmos:session/${cleanOneLine(created.agentId)}. ${DEFAULT_ENV_DISCLOSURE} ${ATTACHED_HINT}`,
  );
  if (initialMessage) {
    echoCosmosUserMessage(deps.pi, initialMessage);
  }
  if (
    !initialMessage ||
    !settings.defaultWaitForCompletion ||
    opSignal.aborted ||
    !deps.startBackgroundPoll
  ) {
    return;
  }

  const lease = deps.runtime.turnLock.tryAcquire(created.agentId, opSignal);
  if (!lease) {
    ctx.ui?.notify?.(
      `Created standalone Cosmos session ${cleanOneLine(created.agentId)}, but background polling was skipped because another turn holds the attached lock.`,
      "warning",
    );
    return;
  }
  deps.startBackgroundPoll({
    ctx,
    transport,
    agentId: created.agentId,
    pollLabel: resolvedName,
    footerAdvisor: "Cloud",
    settings,
    lease,
    syncAttachmentBase: attachRes.saved ? attachEntry : undefined,
    refreshMetadataOnSettle: true,
    model: resolvedModel,
  });
}

/**
 * Launches a standalone Cosmos session on the default environment.
 * Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runStandaloneLaunch(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Launching a standalone Cosmos session requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  const agentName = await promptSingleLineInput(
    ctx,
    `Launch standalone session (${DEFAULT_ENV_DISCLOSURE}) — Session name`,
    {
      placeholder: "Session name…",
      signal: opSignal,
      treatBlankAsCancel: true,
      required: true,
      maxLength: MAX_AGENT_NAME_CHARS,
      displayName: true,
      fieldName: "agentName",
    },
  );
  if (!agentName || opSignal.aborted) return;

  const modelPick = await pickOptionalLaunchModel(ctx, transport, opSignal);
  if (modelPick.cancelled || opSignal.aborted) return;
  const chosenModel = modelPick.model;

  const rawInitial = await promptTextContent(
    ctx,
    `Initial message for ${cleanOneLine(agentName, "session", 50)} (optional — leave blank to skip)`,
    "",
    opSignal,
    { inputPlaceholder: "Optional initial message — leave blank to skip" },
  );
  if (rawInitial === undefined || opSignal.aborted) return;
  const initialMessage = rawInitial.trim().length > 0 ? rawInitial : undefined;

  postCosmosNotice(
    deps.pi,
    ctx,
    `Creating standalone Cosmos session "${cleanOneLine(agentName, "session", 60)}". ${DEFAULT_ENV_DISCLOSURE}`,
  );

  const createRes = await runDirectUiAction({
    actionLabel: "Cosmos standalone session creation",
    ambiguousNote:
      "the remote session may still have been created; check /cosmos sessions before retrying",
    ctx,
    opSignal,
    run: () =>
      createStandaloneAgent(transport, {
        agentName,
        ...(chosenModel ? { model: chosenModel } : {}),
        ...(initialMessage ? { initialMessage } : {}),
        signal: opSignal,
      }),
  });
  if (!createRes.ok) return;
  const created = createRes.value;

  if (opSignal.aborted) {
    ctx.ui?.notify?.(
      `Created standalone Cosmos session ${cleanOneLine(created.agentId)}, but it was NOT attached because the session transitioned or detached.`,
      "warning",
    );
    return;
  }

  attachAndStartStandalonePoll({
    deps,
    ctx,
    transport,
    settings,
    created,
    agentName,
    chosenModel,
    initialMessage,
    opSignal,
  });
}

async function uploadAndSendSingleFile(opts: {
  readonly ctx: CosmosCommandContextLike;
  readonly deps: CosmosUiFlowDeps;
  readonly transport: CosmosTransport;
  readonly settings: CosmosSettings;
  readonly file: PreparedUploadPayload;
  readonly attached: CosmosAttachmentState | null;
  readonly lease: AttachedTurnLease | undefined;
  readonly turnSignal: AbortSignal;
  readonly footerAdvisor: string;
}): Promise<boolean> {
  const { ctx, deps, transport, settings, file, attached, lease, turnSignal, footerAdvisor } = opts;
  const isTargetCurrent = () => !turnSignal.aborted && (!lease || lease.isCurrent());
  const uploadedArtifactIds: string[] = [];
  let sendAttempted = false;
  try {
    const artifact = await uploadHostedBytes({
      transport,
      bytes: file.bytes,
      mediaType: file.mediaType,
      filename: file.filename,
      sha256Hex: file.sha256Hex,
      signal: turnSignal,
      timeoutMs: deps.runtime.uploadTransportOptions?.timeoutMs,
      lookupImpl: deps.runtime.uploadTransportOptions?.lookupImpl,
      requestImpl: deps.runtime.uploadTransportOptions?.requestImpl,
    });
    uploadedArtifactIds.push(artifact.hostedArtifactId);

    const isImageMime = ALLOWED_IMAGE_MIME_TYPES.has(file.mediaType);
    const markdownLink = formatMarkdownArtifactLink(
      file.filename,
      artifact.canonicalUrl,
      isImageMime,
    );
    if (!attached?.agentId || !lease) {
      ctx.ui?.notify?.(`Uploaded: ${markdownLink}`, "info");
      return false;
    }
    if (!isTargetCurrent()) {
      await cleanupUploadedArtifactsAndNotify({
        ctx,
        transport,
        uploadedArtifactIds,
        signal: turnSignal,
        cancelLabel: "Cosmos file upload cancelled",
        driftPhase: "during upload",
      });
      return false;
    }
    let previousMessageIds = new Set<string>();
    if (settings.defaultWaitForCompletion) {
      const baseline = await getMessages(transport, {
        agentId: attached.agentId,
        limit: settings.defaultListLimit,
        signal: turnSignal,
      });
      previousMessageIds = new Set(baseline.messages.map((msg) => msg.id));
    }
    if (!isTargetCurrent()) {
      await cleanupUploadedArtifactsAndNotify({
        ctx,
        transport,
        uploadedArtifactIds,
        signal: turnSignal,
        cancelLabel: "Cosmos file upload cancelled",
        driftPhase: "before send",
      });
      return false;
    }
    ctx.ui?.notify?.(`Uploaded: ${markdownLink}`, "info");
    sendAttempted = true;
    await sendMessage(transport, {
      agentId: attached.agentId,
      message: markdownLink,
      signal: turnSignal,
    });
    if (isTargetCurrent()) {
      postCosmosNotice(deps.pi, ctx, isImageMime ? "1 image link(s) sent" : "1 file link sent");
      echoCosmosUserMessage(deps.pi, markdownLink);
    }
    if (settings.defaultWaitForCompletion && isTargetCurrent() && deps.startBackgroundPoll) {
      deps.startBackgroundPoll({
        ctx,
        transport,
        agentId: attached.agentId,
        pollLabel: attached.agentName || attached.expertName || attached.agentId,
        footerAdvisor,
        previousMessageIds,
        settings,
        lease,
        syncAttachmentBase: attached,
        model: attached.model,
      });
      return true;
    }
    return false;
  } catch (err) {
    await handleUploadFailure({
      err,
      sendAttempted,
      driftCancelled: false,
      ctx,
      transport,
      uploadedArtifactIds,
      signal: turnSignal,
      cancelLabel: "Cosmos file upload cancelled",
      failLabel: "Cosmos file upload failed",
      postUploadSendFailLabel:
        "Upload succeeded, but sending the link failed; the uploaded link may still be live",
    });
    return false;
  }
}

/**
 * Uploads a local file with one-shot approval; if attached, coordinates with `runtime.turnLock`
 * and sends the uploaded artifact's markdown link to the session. Cleans up uploaded artifacts
 * on abort or session drift before send. Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runUploadFile(
  filePath: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Uploading files to Cosmos requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const trimmedPath = filePath.trim();
  if (trimmedPath.length === 0) {
    ctx.ui?.notify?.("Upload requires a non-empty file path.", "warning");
    return;
  }

  const attached = deps.runtime.getAttachment();
  const turnLock = deps.runtime.turnLock;
  let lease: AttachedTurnLease | undefined;
  let handedOffLease = false;
  let statusShown = false;
  let settings: CosmosSettings | undefined;

  if (attached?.agentId) {
    if (opSignal.aborted) return;
    const acquired = turnLock.tryAcquire(attached.agentId, opSignal);
    if (!acquired) {
      if (turnLock.isInFlight()) ctx.ui?.notify?.(BUSY_TURN_MESSAGE, "info");
      return;
    }
    lease = acquired;
  }
  const turnSignal = lease ? lease.signal : opSignal;

  try {
    const resolvedPath = ctx.cwd ? resolve(ctx.cwd, trimmedPath) : trimmedPath;
    let file: PreparedUploadPayload;
    try {
      file = await readLocalFileForUpload(resolvedPath);
    } catch (err) {
      ctx.ui?.notify?.(`Could not read upload file: ${sanitizeCosmosErrorMessage(err)}`, "error");
      return;
    }
    if (turnSignal.aborted) return;

    settings = deps.loadSettings(ctx);
    const transport = await approveUploadAndGetTransport({
      ctx,
      settings,
      targetAgentId: attached?.agentId ?? "standalone upload (not attached)",
      agentName: attached?.agentName,
      items: [{ filename: file.filename, mediaType: file.mediaType, sizeBytes: file.sizeBytes }],
      signal: turnSignal,
      lease,
      interactiveError: "Uploading files to Cosmos requires an interactive TUI main session.",
      getTransport: deps.getTransport,
    });
    if (!transport) return;

    const footerAdvisor = attached?.agentId ? resolveCosmosAdvisorLabel(attached) : "Upload";
    if (settings.showStatusBar) {
      statusShown = true;
      ctx.ui?.setStatus?.(
        "cosmos",
        formatCosmosPollingStatus(footerAdvisor, "UPLOADING", undefined, attached?.model),
      );
    }
    handedOffLease = await uploadAndSendSingleFile({
      ctx,
      deps,
      transport,
      settings,
      file,
      attached,
      lease,
      turnSignal,
      footerAdvisor,
    });
  } finally {
    try {
      if (
        statusShown &&
        settings &&
        !handedOffLease &&
        !turnSignal.aborted &&
        (!lease || lease.isCurrent())
      ) {
        deps.setFooter(ctx, settings, deps.runtime.getAttachment());
      }
    } finally {
      if (lease && !handedOffLease) lease.release();
    }
  }
}

export interface SessionFlowsDeps {
  pi: CosmosCommandApiLike;
  runtime: CosmosUiRuntime;
  loadSettings: (ctx?: CosmosCommandContextLike) => CosmosSettings;
  getTransport: (
    ctx: CosmosCommandContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>;
  runPoll: (opts: PollRunOptions) => Promise<void>;
  startBackgroundPoll: NonNullable<CosmosUiFlowDeps["startBackgroundPoll"]>;
  loadAllExperts: (
    transport: CosmosTransport,
    spaceId: string | undefined,
    signal: AbortSignal | undefined,
  ) => Promise<{ readonly experts: CosmosExpert[]; readonly truncated: boolean }>;
  formatExpertListItem: (expert: CosmosExpert) => CosmosListItem<CosmosExpert>;
}

function buildAttachTranscriptItems(
  replayedMessages: readonly CosmosMessage[],
  maxPerBlock: number,
): Array<{ role: "user" | "assistant"; text: string }> {
  const items: Array<{ role: "user" | "assistant"; text: string }> = [];
  for (const msg of replayedMessages) {
    if (msg.role.toLowerCase() === "user") {
      const userText = sanitizeForDisplay(msg.text).trim();
      if (userText.length > 0) items.push({ role: "user", text: userText });
      continue;
    }
    const formatted = formatMessageBlocks(msg, maxPerBlock);
    if (formatted.text.length > 0) items.push({ role: "assistant", text: formatted.text });
  }
  return items;
}

async function pickCosmosModel(
  ctx: CosmosCommandContextLike,
  modelsRes: CosmosListModelsResult,
  currentModel: string | undefined,
  opSignal: AbortSignal,
): Promise<string | undefined> {
  if (modelsRes.models.length === 0) {
    ctx.ui?.notify?.("No Cosmos models available.", "info");
    return undefined;
  }
  const items: CosmosListItem<string>[] = modelsRes.models.map((m) => {
    const descParts = [m.id];
    if (currentModel === m.id) descParts.push("(current)");
    if (m.effortLevels && m.effortLevels.length > 0)
      descParts.push(`effort: ${m.effortLevels.join("/")}`);
    return {
      label: cleanOneLine(m.displayName || m.id, m.id, MAX_LABEL_CHARS),
      description: descParts.join(" · "),
      searchText: `${m.id} ${m.displayName} ${m.shortName ?? ""}`,
      value: m.id,
    };
  });
  return pickFromList(ctx, "Change Cosmos Model", items, { noun: "models", signal: opSignal });
}

async function promptTagMutationInput(
  ctx: CosmosCommandContextLike,
  validAgentId: string,
  existingTags: readonly string[],
  opSignal: AbortSignal,
): Promise<
  { mode: "set"; key: string; value: string } | { mode: "delete"; key: string } | undefined
> {
  const tagHint =
    existingTags.length > 0
      ? `Current tags: ${existingTags.map((t) => cleanOneLine(t, "", 60)).join(", ")}`
      : "No tags currently set";
  const mode = await pickFromList(
    ctx,
    `Session Tags · ${cleanOneLine(validAgentId, validAgentId, 40)}`,
    [
      { label: "Set tag (key=value)", description: tagHint, value: "set" as const },
      { label: "Delete tag", description: tagHint, value: "delete" as const },
    ],
    { noun: "actions", signal: opSignal },
  );
  if (!mode || opSignal.aborted) return undefined;
  if (mode === "set") {
    const rawPair = await promptSingleLineInput(ctx, "Set Session Tag (key=value)", {
      placeholder: "env=staging",
      signal: opSignal,
      treatBlankAsCancel: true,
    });
    if (rawPair === undefined || opSignal.aborted) return undefined;
    const eqIdx = rawPair.indexOf("=");
    if (eqIdx <= 0) {
      ctx.ui?.notify?.("Tag must be formatted as key=value.", "warning");
      return undefined;
    }
    return {
      mode: "set",
      key: validateRequiredId(rawPair.slice(0, eqIdx).trim(), "tag key"),
      value: validateRequiredId(rawPair.slice(eqIdx + 1).trim(), "tag value"),
    };
  }
  const rawKey = await promptSingleLineInput(ctx, "Delete Session Tag (key)", {
    placeholder: existingTags[0] ?? "tag-key",
    signal: opSignal,
    treatBlankAsCancel: true,
  });
  if (rawKey === undefined || opSignal.aborted) return undefined;
  return { mode: "delete", key: validateRequiredId(rawKey, "tag key") };
}

async function promptRefreshGitTarget(
  ctx: CosmosCommandContextLike,
  attachedId: string | undefined,
  opSignal: AbortSignal,
): Promise<{ agentId?: string; daemonVmId?: string } | undefined> {
  const targetKind = await pickFromList(
    ctx,
    "Refresh Git Credentials Target (host: github.com)",
    [
      {
        label: attachedId ? `Session: ${cleanOneLine(attachedId)}` : "Session (agentId)",
        description: "Refresh GitHub credentials inside a cloud session",
        value: "agent" as const,
      },
      {
        label: "Daemon VM (daemonVmId)",
        description: "Refresh GitHub credentials on a daemon VM",
        value: "daemon" as const,
      },
    ],
    { noun: "targets", signal: opSignal },
  );
  if (!targetKind || opSignal.aborted) return undefined;
  if (targetKind === "agent") {
    if (attachedId) return { agentId: validateRequiredId(attachedId, "agentId") };
    const raw = await promptSingleLineInput(ctx, "Target Session ID (agentId)", {
      placeholder: "Enter agentId…",
      signal: opSignal,
      treatBlankAsCancel: true,
    });
    if (raw === undefined || opSignal.aborted) return undefined;
    return { agentId: validateRequiredId(raw, "agentId") };
  }
  const raw = await promptSingleLineInput(ctx, "Target Daemon VM ID (daemonVmId)", {
    placeholder: "Enter daemonVmId…",
    signal: opSignal,
    treatBlankAsCancel: true,
  });
  if (raw === undefined || opSignal.aborted) return undefined;
  return { daemonVmId: validateRequiredId(raw, "daemonVmId") };
}

async function pickSessionFromFallbackList(
  ctx: CosmosCommandContextLike,
  title: string,
  opSignal: AbortSignal,
  fetchPage: (
    query: string | undefined,
    cursor: string | undefined,
    signal: AbortSignal,
  ) => Promise<{
    items: CosmosListItem<CosmosAgent>[];
    next?: string;
  }>,
): Promise<CosmosAgent | undefined> {
  type FallbackChoice = { kind: "agent"; agent: CosmosAgent } | { kind: "more" };
  const accumulated: CosmosListItem<FallbackChoice>[] = [];
  const seenTokens = new Set<string>();
  let cursor: string | undefined;
  for (;;) {
    const page = await fetchPage(undefined, cursor, opSignal);
    if (opSignal.aborted) return undefined;
    for (const item of page.items) {
      accumulated.push({ ...item, value: { kind: "agent", agent: item.value } });
    }
    const canLoadMore = Boolean(page.next && !seenTokens.has(page.next));
    const options = canLoadMore
      ? [...accumulated, { label: "Load more sessions…", value: { kind: "more" as const } }]
      : accumulated;
    if (options.length === 0) {
      ctx.ui?.notify?.("No sessions found.", "info");
      return undefined;
    }
    const choice = await pickFromList(ctx, title, options, {
      noun: "sessions",
      filterThreshold: NO_FILTER_VALUE,
      signal: opSignal,
    });
    if (!choice || opSignal.aborted) return undefined;
    if (choice.kind === "agent") return choice.agent;
    if (!page.next || seenTokens.has(page.next)) return undefined;
    seenTokens.add(page.next);
    cursor = page.next;
  }
}

async function runSendFollowUpImpl(
  deps: SessionFlowsDeps,
  flowDeps: CosmosUiFlowDeps,
  turnLock: AttachedTurnLock,
  ctx: CosmosCommandContextLike,
  agentId: string,
  opSignal: AbortSignal,
  initialLabel?: string,
): Promise<void> {
  const { pi, runtime, loadSettings, runPoll, startBackgroundPoll } = deps;
  if (runtime.getAttachment()?.agentId === agentId && turnLock.isInFlight()) {
    ctx.ui?.notify?.(BUSY_TURN_MESSAGE, "info");
    return;
  }
  const message = await promptMessage(
    ctx,
    `Message for ${cleanOneLine(initialLabel || agentId, agentId, 60)}`,
    opSignal,
  );
  if (!message || opSignal.aborted) return;

  let lease: AttachedTurnLease | undefined;
  let handedOffLease = false;
  if (runtime.getAttachment()?.agentId === agentId) {
    const acquired = turnLock.tryAcquire(agentId, opSignal);
    if (!acquired) {
      if (turnLock.isInFlight()) ctx.ui?.notify?.(BUSY_TURN_MESSAGE, "info");
      return;
    }
    lease = acquired;
  }
  let turnSignal = lease ? lease.signal : opSignal;

  const ensureAttachedTurnLease = () => {
    if (!lease && runtime.getAttachment()?.agentId === agentId) {
      const acquired = runtime.turnLock.tryAcquire(agentId, opSignal);
      if (!acquired) return { ok: false as const, reason: BUSY_TURN_MESSAGE };
      lease = acquired;
      turnSignal = acquired.signal;
      return { ok: true as const, signal: acquired.signal };
    }
    if (lease && !lease.isCurrent()) {
      return { ok: false as const, reason: "Attached session changed before dispatch." };
    }
    return { ok: true as const, signal: turnSignal };
  };

  try {
    await runUiMutation({
      spec: sendMessageMutationSpec,
      input: {
        agentId,
        message,
        pollTimeoutSeconds: loadSettings(ctx).pollTimeoutSeconds,
        beforeSend: ensureAttachedTurnLease,
      },
      deps: flowDeps,
      ctx,
      opSignal: turnSignal,
      acquireDispatch: ensureAttachedTurnLease,
      presentResult: async ({ result, settings, transport }) => {
        if (turnSignal.aborted || (lease && !lease.isCurrent())) return;
        if (lease) echoCosmosUserMessage(pi, message);
        ctx.ui?.notify?.(
          `Message sent to Cosmos session ${cleanOneLine(result.agent.agentId)}.`,
          "info",
        );
        if (!result.shouldWait) return;
        const attached = runtime.getAttachment();
        const advisor = lease
          ? attached?.expertName || result.expertName || result.agent.expertId || "Cloud"
          : result.expertName || result.agent.expertId || "Cloud";
        if (lease) {
          handedOffLease = true;
          startBackgroundPoll({
            ctx,
            transport,
            agentId: result.agent.agentId,
            pollLabel: result.agent.agentName || result.agent.agentId,
            footerAdvisor: advisor,
            previousMessageIds: result.previousMessageIds,
            settings,
            lease,
            syncAttachmentBase: attached ?? undefined,
            model: result.agent.model || attached?.model || undefined,
          });
          return;
        }
        await runPoll({
          ctx,
          transport,
          agentId: result.agent.agentId,
          pollLabel: result.agent.agentName || result.agent.agentId,
          footerAdvisor: advisor,
          previousMessageIds: result.previousMessageIds,
          settings,
          signal: turnSignal,
          model: result.agent.model || undefined,
        });
      },
    });
  } finally {
    if (lease && !handedOffLease) lease.release();
  }
}

async function attachSessionImpl(
  deps: SessionFlowsDeps,
  ctx: CosmosCommandContextLike,
  rawAgentId: string,
  opSignal: AbortSignal,
): Promise<void> {
  const { pi, runtime, loadSettings, getTransport } = deps;
  const agentId = validateRequiredId(rawAgentId, "agentId");
  const settings = loadSettings(ctx);
  const transport = await getTransport(ctx, settings);
  const agent = await getAgent(transport, agentId, opSignal);
  if (opSignal.aborted) return;

  const expertPromise =
    agent.expertId && agent.expertId.trim().length > 0
      ? getExpert(transport, agent.expertId, opSignal).catch(() => undefined)
      : Promise.resolve(undefined);
  const [expertRes, msgOutcome] = await Promise.all([
    expertPromise,
    getMessages(transport, {
      agentId: agent.agentId,
      limit: settings.defaultListLimit,
      signal: opSignal,
    }).then(
      (res) => ({ ok: true as const, res }),
      (err: unknown) => ({ ok: false as const, err }),
    ),
  ]);
  if (opSignal.aborted) return;

  const entry: CosmosAttachmentEntry = {
    version: 1,
    action: "attach",
    agentId: agent.agentId,
    agentName: agent.agentName || undefined,
    expertId: agent.expertId,
    expertName: expertRes?.config?.name || expertRes?.slug || undefined,
    spaceId: agent.spaceId,
    model: agent.model || undefined,
    lastStatus: agent.status,
    updatedAt: new Date().toISOString(),
  };
  const saveRes = trySaveAttachment(pi, entry, runtime.onAttachment);
  if (saveRes.error) {
    ctx.ui?.notify?.(
      `Failed to attach to ${cleanOneLine(agent.agentId)}: ${saveRes.error}`,
      "warning",
    );
    return;
  }

  const replayedMessages = msgOutcome.ok ? msgOutcome.res.messages : [];
  const fetchWarning = msgOutcome.ok ? undefined : sanitizeCosmosErrorMessage(msgOutcome.err);
  const sessionId = cleanOneLine(agent.agentId);
  const cleanModel = agent.model ? cleanOneLine(agent.model, "", MAX_FOOTER_MODEL_CHARS) : "";
  const countLabel =
    replayedMessages.length === 0
      ? "no messages yet"
      : `${replayedMessages.length} ${replayedMessages.length === 1 ? "message" : "messages"} loaded`;
  const header = `Attached to Cosmos · ${cleanOneLine(agent.agentName || agent.agentId, agent.agentId, 60)} (${sessionId})${cleanModel ? ` · ${cleanModel}` : ""} [${agent.status}] · cosmos:session/${sessionId} — ${countLabel}. Plain prompts route here; /cosmos detach to exit.`;

  const transcriptItems = buildAttachTranscriptItems(
    replayedMessages,
    Math.max(1, settings.transcriptMaxCharsPerBlock),
  );
  if (transcriptItems.length === 0 || typeof pi.sendMessage !== "function") {
    postCosmosNotice(pi, ctx, header);
  } else {
    pi.sendMessage(
      {
        customType: "cosmos-transcript",
        content: header,
        display: true,
        excludeFromContext: true,
        details: { header, messages: transcriptItems },
      },
      { triggerTurn: false },
    );
  }
  if (fetchWarning) {
    ctx.ui?.notify?.(
      `Warning: attached to ${sessionId}, but failed to load recent messages: ${fetchWarning}`,
      "warning",
    );
  }
}

async function runChangeModelImpl(
  deps: SessionFlowsDeps,
  ctx: CosmosCommandContextLike,
  agentId: string,
  explicitModelId: string | undefined,
  opSignal: AbortSignal,
  sessionLabel?: string,
): Promise<void> {
  const { pi, runtime, loadSettings, getTransport } = deps;
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Changing a Cosmos session model requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const settings = loadSettings(ctx);
  const transport = await getTransport(ctx, settings);
  const agent = await getAgent(transport, agentId, opSignal);
  if (opSignal.aborted) return;

  let modelsRes: CosmosListModelsResult = { defaultModel: "", models: [] };
  try {
    modelsRes = await getModels(transport, opSignal);
  } catch (err) {
    if (opSignal.aborted) return;
    if (!explicitModelId) throw err;
  }
  if (opSignal.aborted) return;

  const chosenModelId =
    explicitModelId ?? (await pickCosmosModel(ctx, modelsRes, agent.model, opSignal));
  if (!chosenModelId || opSignal.aborted) return;

  const validModelId = validateRequiredId(chosenModelId, "modelId");
  const modelRes = await runDirectUiAction({
    actionLabel: "Change Cosmos session model",
    ambiguousNote:
      "the remote model change may already have taken effect; check /cosmos status or session details before retrying",
    ctx,
    opSignal,
    run: () =>
      updateSessionConfig(transport, {
        agentId: agent.agentId,
        model: validModelId,
        signal: opSignal,
      }),
  });
  if (!modelRes.ok || opSignal.aborted) return;

  const attached = runtime.getAttachment();
  if (attached?.agentId === agent.agentId) {
    const syncRes = trySaveAttachment(
      pi,
      { ...attached, action: "sync", model: validModelId, updatedAt: new Date().toISOString() },
      runtime.onAttachment,
    );
    if (syncRes.error)
      ctx.ui?.notify?.(`Warning: failed to persist model sync: ${syncRes.error}`, "warning");
    setFooter(ctx, settings, runtime.getAttachment());
  }
  const matched = modelsRes.models.find((m) => m.id === validModelId);
  const displayName = cleanOneLine(
    matched?.displayName || validModelId,
    validModelId,
    MAX_LABEL_CHARS,
  );
  const label = cleanOneLine(sessionLabel || agent.agentName || agent.agentId, agent.agentId, 60);
  postCosmosNotice(
    pi,
    ctx,
    `Cosmos model for ${label} set to ${displayName} (${cleanOneLine(validModelId)}).`,
  );
}

async function refreshAttachedSessionImpl(
  deps: SessionFlowsDeps,
  ctx: CosmosCommandContextLike,
  attached: CosmosAttachmentState,
  opSignal: AbortSignal,
): Promise<void> {
  const { pi, runtime, loadSettings, getTransport } = deps;
  if (!attached.agentId) return;
  const settings = loadSettings(ctx);
  const transport = await getTransport(ctx, settings);
  const agent = await getAgent(transport, attached.agentId, opSignal);
  if (opSignal.aborted) return;

  let expertName = attached.expertName;
  if (!expertName && agent.expertId && agent.expertId.trim().length > 0) {
    const expertRes = await getExpert(transport, agent.expertId, opSignal).catch(() => undefined);
    if (opSignal.aborted) return;
    expertName = expertRes?.config?.name || expertRes?.slug || undefined;
  }
  const syncEntry: CosmosAttachmentEntry = {
    version: 1,
    action: "sync",
    agentId: agent.agentId,
    agentName: agent.agentName || undefined,
    expertId: agent.expertId,
    expertName,
    spaceId: agent.spaceId,
    model: agent.model || undefined,
    lastStatus: agent.status,
    updatedAt: new Date().toISOString(),
  };
  const saveRes = trySaveAttachment(pi, syncEntry, runtime.onAttachment);
  if (saveRes.error) {
    ctx.ui?.notify?.(
      `Refreshed Cosmos session ${cleanOneLine(agent.agentId)} [${agent.status}] (warning: ${saveRes.error}).`,
      "warning",
    );
    return;
  }
  ctx.ui?.notify?.(
    `Refreshed Cosmos session ${cleanOneLine(agent.agentName || agent.agentId, agent.agentId, 60)} (${cleanOneLine(agent.agentId)}) [${agent.status}].`,
    "info",
  );
}

function detachSessionImpl(
  deps: SessionFlowsDeps,
  turnLock: AttachedTurnLock,
  ctx: CosmosCommandContextLike,
): void {
  turnLock.abortCurrent("detach");
  turnLock.clearQueuedPrompt();
  deps.runtime.abortAndRotateLifecycle("detach");
  const detachEntry: CosmosAttachmentEntry = {
    version: 1,
    action: "detach",
    agentId: null,
    updatedAt: new Date().toISOString(),
  };
  const saveRes = trySaveAttachment(deps.pi, detachEntry, deps.runtime.onAttachment);
  if (saveRes.error && !saveRes.saved) deps.runtime.onAttachment(detachEntry);
  if (saveRes.error) {
    ctx.ui?.notify?.(`Detached from Cosmos session (warning: ${saveRes.error}).`, "warning");
    return;
  }
  ctx.ui?.notify?.("Detached from Cosmos session.", "info");
}

async function viewTranscriptImpl(
  deps: SessionFlowsDeps,
  ctx: CosmosCommandContextLike,
  agentId: string,
  opSignal: AbortSignal,
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  const res = await getMessages(transport, {
    agentId,
    limit: Math.min(MAX_DETAIL_TRANSCRIPT_MESSAGES, settings.defaultListLimit),
    signal: opSignal,
  });
  if (opSignal.aborted) return;
  if (res.messages.length === 0) {
    ctx.ui?.notify?.(`No messages in Cosmos session ${cleanOneLine(agentId)}.`, "info");
    return;
  }
  ctx.ui?.notify?.(summarizeTranscriptForUi(res.messages, settings), "info");
}

async function runSessionTagsImpl(
  flowDeps: CosmosUiFlowDeps,
  args: string | undefined,
  ctx: CosmosCommandContextLike,
  signal?: AbortSignal,
): Promise<void> {
  const opSignal = signal ?? flowDeps.runtime.getLifecycleSignal();
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Managing session tags requires an interactive TUI main session.", "warning");
    return;
  }
  const rawAgentId = args?.trim() || flowDeps.runtime.getAttachment()?.agentId || "";
  if (!rawAgentId) {
    ctx.ui?.notify?.(
      "No Cosmos session specified or attached. Usage: /cosmos tags [agentId]",
      "warning",
    );
    return;
  }
  const validAgentId = validateRequiredId(rawAgentId, "agentId");
  const settings = flowDeps.loadSettings(ctx);
  const transport = await flowDeps.getTransport(ctx, settings);
  const currentAgent = await getAgent(transport, validAgentId, opSignal).catch(() => undefined);
  if (opSignal.aborted) return;
  const tagInput = await promptTagMutationInput(
    ctx,
    validAgentId,
    currentAgent?.tags ?? [],
    opSignal,
  );
  if (!tagInput || opSignal.aborted) return;

  await runUiMutation({
    spec: sessionOpsMutationSpec,
    input:
      tagInput.mode === "delete"
        ? { action: "delete_tag", agentId: validAgentId, key: tagInput.key }
        : { action: "set_tag", agentId: validAgentId, key: tagInput.key, value: tagInput.value },
    deps: flowDeps,
    ctx,
    opSignal,
    transport,
    settings,
    notifyMessage: () =>
      tagInput.mode === "delete"
        ? `Deleted tag "${cleanOneLine(tagInput.key)}" on Cosmos session ${cleanOneLine(validAgentId)}.`
        : `Set tag "${cleanOneLine(tagInput.key)}=${cleanOneLine(tagInput.value, "", 80)}" on Cosmos session ${cleanOneLine(validAgentId)}.`,
  });
}

async function runRequestMcpImpl(
  flowDeps: CosmosUiFlowDeps,
  args: RequestMcpArgs | undefined,
  ctx: CosmosCommandContextLike,
  signal?: AbortSignal,
): Promise<void> {
  const opSignal = signal ?? flowDeps.runtime.getLifecycleSignal();
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Requesting an MCP server requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const rawAgentId = args?.agentId?.trim() || flowDeps.runtime.getAttachment()?.agentId || "";
  if (!rawAgentId) {
    ctx.ui?.notify?.(
      "No Cosmos session specified or attached. Usage: /cosmos mcp-request [agentId] [mcpConfigId]",
      "warning",
    );
    return;
  }
  const validAgentId = validateRequiredId(rawAgentId, "agentId");
  const rawMcpConfigId =
    args?.mcpConfigId?.trim() ||
    (await promptSingleLineInput(ctx, "MCP Config ID", {
      placeholder: "Enter mcpConfigId…",
      signal: opSignal,
      treatBlankAsCancel: true,
    }));
  if (!rawMcpConfigId || opSignal.aborted) return;
  const validMcpConfigId = validateRequiredId(rawMcpConfigId, "mcpConfigId");

  await runUiMutation({
    spec: sessionOpsMutationSpec,
    input: { action: "request_mcp_server", agentId: validAgentId, mcpConfigId: validMcpConfigId },
    deps: flowDeps,
    ctx,
    opSignal,
    notifyMessage: (res) =>
      res.action === "request_mcp_server"
        ? `Requested MCP server ${cleanOneLine(validMcpConfigId)} for session ${cleanOneLine(validAgentId)} (status=${cleanOneLine(res.response.status, "unknown")}).`
        : undefined,
  });
}

async function runRefreshGitImpl(
  flowDeps: CosmosUiFlowDeps,
  args: string | undefined,
  ctx: CosmosCommandContextLike,
  signal?: AbortSignal,
): Promise<void> {
  const opSignal = signal ?? flowDeps.runtime.getLifecycleSignal();
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Refreshing git credentials requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const target = args?.trim()
    ? { agentId: validateRequiredId(args.trim(), "agentId") }
    : await promptRefreshGitTarget(
        ctx,
        flowDeps.runtime.getAttachment()?.agentId ?? undefined,
        opSignal,
      );
  if (!target || opSignal.aborted) return;
  if (Boolean(target.agentId) === Boolean(target.daemonVmId)) {
    ctx.ui?.notify?.("Must specify exactly one target: agentId or daemonVmId.", "warning");
    return;
  }
  let owner: string | undefined;
  if (typeof ctx.ui?.input === "function") {
    const rawOwner = await promptSingleLineInput(ctx, "GitHub owner (optional, blank for all)", {
      placeholder: "octocat",
      signal: opSignal,
    });
    if (rawOwner === undefined || opSignal.aborted) return;
    owner = rawOwner.length > 0 ? validateSingleLineInput(rawOwner, "GitHub owner") : undefined;
  }
  const skipCache = await pickFromList(
    ctx,
    "Git Credential Refresh Cache Option",
    [
      { label: "Use cache (default)", value: false },
      { label: "Skip cache (force refresh)", value: true },
    ],
    { noun: "options", signal: opSignal },
  );
  if (skipCache === undefined || opSignal.aborted) return;
  const targetLabel = target.agentId
    ? `agentId=${cleanOneLine(target.agentId)}`
    : `daemonVmId=${cleanOneLine(target.daemonVmId)}`;
  await runUiMutation({
    spec: sessionOpsMutationSpec,
    input: {
      action: "refresh_git_credentials",
      ...(target.agentId ? { agentId: target.agentId } : { daemonVmId: target.daemonVmId }),
      ...(owner ? { owner } : {}),
      skipCache,
    },
    deps: flowDeps,
    ctx,
    opSignal,
    notifyMessage: () => `Refreshed github.com credentials for ${targetLabel}.`,
  });
}

async function showSessionActionsImpl(
  deps: SessionFlowsDeps,
  flowDeps: CosmosUiFlowDeps,
  turnLock: AttachedTurnLock,
  ctx: CosmosCommandContextLike,
  agentOrId: string | CosmosAgent | Pick<CosmosAgent, "agentId" | "agentName" | "archived">,
  opSignal: AbortSignal,
  isPinned = false,
): Promise<void> {
  const agent =
    typeof agentOrId === "string"
      ? { agentId: agentOrId, agentName: "", archived: undefined }
      : agentOrId;
  const agentId = agent.agentId;
  const initialLabel = agent.agentName || agentId;
  const canMutate = isInteractiveTuiMainSession(ctx);
  const options: Array<
    CosmosListItem<
      | "transcript"
      | "workers"
      | "attach"
      | "subagent"
      | "send"
      | "model"
      | "rename"
      | "tags"
      | "mcp_request"
      | "refresh_git"
      | "archive_toggle"
      | "pin_toggle"
      | "delete"
    >
  > = [
    { label: "View transcript", value: "transcript" },
    { label: "View worker sessions", value: "workers" },
    { label: "Attach to this OMP branch", value: "attach" },
    ...(canMutate
      ? [
          { label: "Open as OMP subagent (agent://)", value: "subagent" as const },
          { label: "Send follow-up message", value: "send" as const },
          { label: "Change model", value: "model" as const },
          { label: "Rename session", value: "rename" as const },
          { label: "Manage tags", value: "tags" as const },
          { label: "Request MCP server", value: "mcp_request" as const },
          { label: "Refresh git credentials", value: "refresh_git" as const },
          {
            label: agent.archived ? "Unarchive session" : "Archive session",
            value: "archive_toggle" as const,
          },
          { label: isPinned ? "Unpin session" : "Pin session", value: "pin_toggle" as const },
          {
            label: "Delete session",
            description: "DESTRUCTIVE — requires one-shot approval",
            value: "delete" as const,
          },
        ]
      : []),
  ];
  const action = await pickFromList(
    ctx,
    `Cosmos Session ${cleanOneLine(agentId, agentId, 40)}`,
    options,
    { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!action || opSignal.aborted) return;
  if (action === "transcript") return viewTranscriptImpl(deps, ctx, agentId, opSignal);
  if (action === "workers")
    return runViewWorkerSessions(flowDeps, ctx, agentId, opSignal, initialLabel);
  if (action === "attach") return attachSessionImpl(deps, ctx, agentId, opSignal);
  if (action === "subagent") {
    const settings = deps.loadSettings(ctx);
    const transport = await deps.getTransport(ctx, settings);
    const fullAgent =
      typeof agentOrId !== "string" && "status" in agentOrId
        ? agentOrId
        : await getAgent(transport, agentId, opSignal);
    if (opSignal.aborted) return;
    await runOpenAsSubagent(fullAgent, { deps: flowDeps, ctx, opSignal, transport, settings });
    return;
  }
  if (action === "model")
    return runChangeModelImpl(deps, ctx, agentId, undefined, opSignal, initialLabel);
  if (action === "rename")
    return runRenameSession(
      flowDeps,
      ctx,
      agentId,
      undefined,
      opSignal,
      agent.agentName || undefined,
    );
  if (action === "tags") return runSessionTagsImpl(flowDeps, agentId, ctx, opSignal);
  if (action === "mcp_request") return runRequestMcpImpl(flowDeps, { agentId }, ctx, opSignal);
  if (action === "refresh_git") return runRefreshGitImpl(flowDeps, agentId, ctx, opSignal);
  if (action === "archive_toggle")
    return runArchiveSession(flowDeps, ctx, agentId, !agent.archived, opSignal);
  if (action === "pin_toggle") return runPinSession(flowDeps, ctx, agentId, !isPinned, opSignal);
  if (action === "delete") return runDeleteSession(flowDeps, ctx, agentId, opSignal);
  return runSendFollowUpImpl(deps, flowDeps, turnLock, ctx, agentId, opSignal, initialLabel);
}

async function browseSessionsImpl(
  deps: SessionFlowsDeps,
  flowDeps: CosmosUiFlowDeps,
  turnLock: AttachedTurnLock,
  ctx: CosmosCommandContextLike,
  filter: string | undefined,
  opSignal: AbortSignal,
  opts: BrowseSessionsOptions = {},
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const spaceId = resolveUiSpaceId(settings, deps.runtime);
  const transport = await deps.getTransport(ctx, settings);
  const includeArchived = opts.includeArchived === true;
  let expertId = opts.expertId;
  let searchFilter = filter?.trim() || undefined;
  const pinnedIds = await loadPinnedSessionIds(transport, opSignal);
  if (opSignal.aborted) return;

  if (!expertId && searchFilter) {
    try {
      const matched = await getExpert(transport, searchFilter, opSignal);
      if (opSignal.aborted) return;
      expertId = matched.expertId;
      searchFilter = undefined;
    } catch {
      // Fall back to searchQuery when direct Expert ID lookup fails.
    }
  }

  const fetchPage = async (
    query: string | undefined,
    cursor: string | undefined,
    signal: AbortSignal,
  ) => {
    const res = await listAgents(transport, {
      spaceId,
      expertId,
      includeArchived,
      limit: settings.defaultListLimit,
      searchQuery: (query && query.length > 0 ? query : searchFilter) || undefined,
      pageToken: cursor,
      signal,
    });
    let counts: Record<string, number> = {};
    if (res.agents.length > 0) {
      try {
        counts = await batchGetMessageCounts(
          transport,
          res.agents.map((agent) => agent.agentId),
          signal,
        );
      } catch {
        counts = {};
      }
    }
    const ordered = [...res.agents].sort(
      (a, b) => (pinnedIds.has(a.agentId) ? 0 : 1) - (pinnedIds.has(b.agentId) ? 0 : 1),
    );
    const next = res.hasMore && res.nextPageToken ? res.nextPageToken : undefined;
    return {
      items: ordered.map((agent) =>
        formatSessionListItem(agent, counts[agent.agentId], pinnedIds.has(agent.agentId)),
      ),
      ...(next ? { next } : {}),
    };
  };

  const title = [
    "Cosmos Sessions",
    ...(expertId ? [`expert:${cleanOneLine(expertId, expertId, 24)}`] : []),
    ...(includeArchived ? ["incl. archived"] : []),
  ].join(" · ");

  const picked =
    typeof ctx.ui?.searchSelect === "function"
      ? await ctx.ui.searchSelect<CosmosAgent>(
          cleanOneLine(title, "Cosmos Sessions", MAX_LABEL_CHARS),
          {
            noun: "sessions",
            placeholder: "Search sessions…",
            minQueryLength: 0,
            search: async (query, cursor, signal) => {
              const page = await fetchPage(query.trim(), cursor, signal);
              return {
                items: page.items.map(toPickerItem),
                ...(page.next ? { next: page.next } : {}),
              };
            },
          },
          { signal: opSignal },
        )
      : await pickSessionFromFallbackList(ctx, title, opSignal, fetchPage);
  if (!picked || opSignal.aborted) return;
  await showSessionActionsImpl(
    deps,
    flowDeps,
    turnLock,
    ctx,
    picked,
    opSignal,
    pinnedIds.has(picked.agentId),
  );
}

async function promptSessionFiltersImpl(
  deps: SessionFlowsDeps,
  flowDeps: CosmosUiFlowDeps,
  turnLock: AttachedTurnLock,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  const mode = await pickFromList(
    ctx,
    "Filter Cloud Sessions",
    [
      {
        label: "Include archived sessions",
        description: "Browse active and archived sessions",
        value: "archived" as const,
      },
      {
        label: "Filter by Expert",
        description: "Pick an Expert to filter its sessions",
        value: "expert" as const,
      },
      {
        label: "Filter by Expert (include archived)",
        description: "Pick an Expert including archived sessions",
        value: "expert_archived" as const,
      },
    ],
    { noun: "filters", signal: opSignal },
  );
  if (!mode || opSignal.aborted) return;
  if (mode === "archived") {
    await browseSessionsImpl(deps, flowDeps, turnLock, ctx, undefined, opSignal, {
      includeArchived: true,
    });
    return;
  }
  const settings = deps.loadSettings(ctx);
  const spaceId = resolveUiSpaceId(settings, deps.runtime);
  const transport = await deps.getTransport(ctx, settings);
  const loaded = await deps.loadAllExperts(transport, spaceId, opSignal);
  if (opSignal.aborted) return;
  if (loaded.truncated) {
    ctx.ui?.notify?.("Expert list truncated to first 20 pages.", "warning");
  }
  const pickedExpert = await pickFromList(
    ctx,
    "Filter Sessions by Expert",
    loaded.experts.map(deps.formatExpertListItem),
    {
      noun: "experts",
      signal: opSignal,
    },
  );
  if (!pickedExpert || opSignal.aborted) return;
  await browseSessionsImpl(deps, flowDeps, turnLock, ctx, undefined, opSignal, {
    includeArchived: mode === "expert_archived",
    expertId: pickedExpert.expertId,
  });
}

/**
 * Creates the full set of session UI flows (`flowDeps`, attach/detach, transcript, actions,
 * browse, filters, tags, MCP request, git refresh) sharing `deps.runtime.turnLock`.
 */
export function createSessionFlows(deps: SessionFlowsDeps) {
  const turnLock = deps.runtime.turnLock;
  const attachSession = (
    ctx: CosmosCommandContextLike,
    rawAgentId: string,
    opSignal: AbortSignal,
  ) => attachSessionImpl(deps, ctx, rawAgentId, opSignal);
  const viewTranscript = (ctx: CosmosCommandContextLike, agentId: string, opSignal: AbortSignal) =>
    viewTranscriptImpl(deps, ctx, agentId, opSignal);
  const detachSession = (ctx: CosmosCommandContextLike) => detachSessionImpl(deps, turnLock, ctx);
  const flowDeps: CosmosUiFlowDeps = {
    pi: deps.pi,
    runtime: deps.runtime,
    loadSettings: deps.loadSettings,
    getTransport: deps.getTransport,
    setFooter,
    attachSession,
    viewTranscript,
    detachSession,
    startBackgroundPoll: deps.startBackgroundPoll,
  };
  return {
    flowDeps,
    runSendFollowUp: (
      ctx: CosmosCommandContextLike,
      agentId: string,
      opSignal: AbortSignal,
      initialLabel?: string,
    ) => runSendFollowUpImpl(deps, flowDeps, turnLock, ctx, agentId, opSignal, initialLabel),
    attachSession,
    runChangeModel: (
      ctx: CosmosCommandContextLike,
      agentId: string,
      explicitModelId: string | undefined,
      opSignal: AbortSignal,
      sessionLabel?: string,
    ) => runChangeModelImpl(deps, ctx, agentId, explicitModelId, opSignal, sessionLabel),
    refreshAttachedSession: (
      ctx: CosmosCommandContextLike,
      attached: CosmosAttachmentState,
      opSignal: AbortSignal,
    ) => refreshAttachedSessionImpl(deps, ctx, attached, opSignal),
    detachSession,
    viewTranscript,
    showSessionActions: (
      ctx: CosmosCommandContextLike,
      agentOrId: string | CosmosAgent | Pick<CosmosAgent, "agentId" | "agentName" | "archived">,
      opSignal: AbortSignal,
      isPinned = false,
    ) => showSessionActionsImpl(deps, flowDeps, turnLock, ctx, agentOrId, opSignal, isPinned),
    browseSessions: (
      ctx: CosmosCommandContextLike,
      filter: string | undefined,
      opSignal: AbortSignal,
      opts: BrowseSessionsOptions = {},
    ) => browseSessionsImpl(deps, flowDeps, turnLock, ctx, filter, opSignal, opts),
    promptSessionFilters: (ctx: CosmosCommandContextLike, opSignal: AbortSignal) =>
      promptSessionFiltersImpl(deps, flowDeps, turnLock, ctx, opSignal),
    runSessionTagsCommand: (
      args: string | undefined,
      ctx: CosmosCommandContextLike,
      signal?: AbortSignal,
    ) => runSessionTagsImpl(flowDeps, args, ctx, signal),
    runRequestMcpCommand: (
      args: RequestMcpArgs | undefined,
      ctx: CosmosCommandContextLike,
      signal?: AbortSignal,
    ) => runRequestMcpImpl(flowDeps, args, ctx, signal),
    runRefreshGitCommand: (
      args: string | undefined,
      ctx: CosmosCommandContextLike,
      signal?: AbortSignal,
    ) => runRefreshGitImpl(flowDeps, args, ctx, signal),
  };
}
