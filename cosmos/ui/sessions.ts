// UI domain module: attached chat input/dispatch, session browsing/lifecycle/worker actions, upload, and standalone launch.

import { resolve } from "node:path";
import { sanitizeCosmosErrorMessage, sanitizeForDisplay } from "../client-core.ts";
import {
  buildActionApprovalPrompt,
  cleanOneLine,
  clipTextToBudget,
  formatApprovalPrompt,
  formatSessionTranscript,
  type ApprovalPromptField,
} from "../format.ts";
import {
  checkCosmosToolCall,
  isInteractiveTuiMainSession,
  requestOneShotApproval,
  runGuardedTuiOnlyMutation,
} from "../guards.ts";
import { pollAgentUntilSettled } from "../poller.ts";
import type { CosmosSettings } from "../settings.ts";
import {
  startCosmosSubagent,
  type StartCosmosSubagentResult,
} from "../subagent.ts";
import {
  MAX_AGENT_NAME_CHARS,
  resolveRuntimeHelpers,
  trySaveAttachment,
  validateRequiredId,
  validateSingleLineInput,
  type CosmosClientLike,
  type CosmosDefaultClientFactory,
} from "../tools-shared.ts";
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
  formatCosmosFooterStatus,
  formatCosmosPollingStatus,
  pickFromList,
  postCosmosNotice,
  resolveCosmosAdvisorLabel,
  resolveUiSpaceId,
  showDetailCard,
  syncOmpSessionName,
  toPickerItem,
  type BrowseSessionsOptions,
  type CosmosAttachmentState,
  type CosmosCommandApiLike,
  type CosmosCommandContextLike,
  type CosmosInputEventLike,
  type CosmosInputResultLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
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
  type CosmosArtifactClientLike,
  type PreparedUploadPayload,
} from "../uploads.ts";
import type {
  CosmosUiFlowDeps,
} from "./env-net.ts";

export const ATTACHED_HINT = "Plain prompts now route to this attached Cosmos session (use /cosmos detach to return to the local model).";
export const MAX_DETAIL_TRANSCRIPT_MESSAGES = 20;
const TRUNCATED_WORKERS_NOTE = "(showing first 20 pages — results truncated)";
const DEFAULT_ENV_DISCLOSURE = "Runs on the default Cosmos environment.";
const STANDALONE_ATTACHED_HINT =
  "Plain prompts now route to this attached Cosmos session (use /cosmos detach to return to the local model).";

export function formatSessionListItem(
  agent: CosmosAgent,
  messageCount?: number,
  isPinned = false,
): CosmosListItem<CosmosAgent> {
  const descParts: string[] = [];
  if (isPinned) descParts.push("pinned");
  if (agent.updatedAt) descParts.push(`updated:${cleanOneLine(agent.updatedAt, "", 32)}`);
  if (messageCount !== undefined) descParts.push(`${messageCount} ${messageCount === 1 ? "msg" : "msgs"}`);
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

export async function promptMessage(
  ctx: CosmosCommandContextLike,
  title: string,
  signal: AbortSignal | undefined,
): Promise<string | undefined> {
  const ui = ctx.ui;
  const dialogOpts = signal ? { signal } : undefined;
  const raw = typeof ui?.editor === "function"
    ? await ui.editor(title, "", dialogOpts, { promptStyle: true })
    : typeof ui?.input === "function"
      ? await ui.input(title, "Enter message…", dialogOpts)
      : undefined;
  if (signal?.aborted || raw === undefined) return undefined;
  if (raw.trim().length === 0) {
    ui?.notify?.("Cancelled (empty message).", "info");
    return undefined;
  }
  return raw;
}


export function summarizeTranscriptForUi(
  messages: readonly CosmosMessage[],
  settings: CosmosSettings,
): string {
  const formatted = formatSessionTranscript(messages, {
    maxMessages: Math.min(MAX_DETAIL_TRANSCRIPT_MESSAGES, settings.defaultListLimit),
    maxCharsPerBlock: settings.transcriptMaxCharsPerBlock,
  });
  return formatted.formatted;
}

export function formatMessageBlocks(msg: CosmosMessage, maxPerBlock: number): { text: string; hasText: boolean } {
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
      lines.push(`[event: ${cleanOneLine(block.source, "source", 40)}/${cleanOneLine(block.eventType, "event", 40)}]${body}`);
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

// Formats a Cosmos reply for display-only chat messages (excludeFromContext: true), so no LLM warning banner is needed.
export function formatCosmosReplyForChat(
  label: string,
  agentId: string,
  status: CosmosAgentStatus,
  messages: readonly CosmosMessage[],
  settings: CosmosSettings,
): string {
  const cleanLabel = cleanOneLine(label || agentId, agentId, MAX_LABEL_CHARS);
  const cleanId = cleanOneLine(agentId, "unknown", MAX_LABEL_CHARS);
  const cleanStatus = cleanOneLine(status, "UNKNOWN", 24);
  const header = `Cosmos · ${cleanLabel} (${cleanId}) [${cleanStatus}]`;
  return `${header}\n\n${formatCosmosReplyBody(messages, settings)}`;
}

export function setFooter(
  ctx: CosmosCommandContextLike,
  settings: CosmosSettings,
  attachment: CosmosAttachmentState | null,
): void {
  const text = settings.showStatusBar ? formatCosmosFooterStatus(attachment) : undefined;
  ctx.ui?.setStatus?.("cosmos", text);
}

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

export function postCosmosPollOutcome(
  pi: CosmosCommandApiLike,
  ctx: CosmosCommandContextLike,
  agentId: string,
  label: string,
  pollResult: CosmosPollResult,
  settings: CosmosSettings,
): void {
  if (pollResult.newMessages.length > 0 && typeof pi.sendMessage === "function") {
    pi.sendMessage(
      {
        customType: "cosmos-reply",
        content: formatCosmosReplyBody(pollResult.newMessages, settings),
        display: true,
        excludeFromContext: true,
        details: { label: cleanOneLine(label || agentId, agentId, MAX_LABEL_CHARS), agentId, status: pollResult.status },
      },
      { triggerTurn: false },
    );
    if (pollResult.timedOut) {
      ctx.ui?.notify?.(
        `Timed out waiting for ${cleanOneLine(agentId)} (last status: ${pollResult.status}). Partial reply posted above.`,
        "warning",
      );
    }
    return;
  }
  const statusNote = pollResult.timedOut
    ? `Timed out waiting for ${cleanOneLine(agentId)} (last status: ${pollResult.status}).`
    : `Cosmos session ${cleanOneLine(agentId)} reached ${pollResult.status}.`;
  const summary = pollResult.newMessages.length > 0
    ? `\n${summarizeTranscriptForUi(pollResult.newMessages, settings)}`
    : "\nNo new reply observed.";
  ctx.ui?.notify?.(`${statusNote}${summary}`, pollResult.timedOut ? "warning" : "info");
}

interface AttachedTurnLock {
  inFlight: boolean;
  signal: AbortSignal | undefined;
}

const ATTACHED_TURN_LOCKS = new WeakMap<CosmosUiRuntime, AttachedTurnLock>();

export function getAttachedTurnLock(runtime: CosmosUiRuntime): AttachedTurnLock {
  const existing = ATTACHED_TURN_LOCKS.get(runtime);
  if (existing) return existing;
  const created: AttachedTurnLock = { inFlight: false, signal: undefined };
  ATTACHED_TURN_LOCKS.set(runtime, created);
  return created;
}


export function createAttachedMessageDispatcher(
  pi: CosmosCommandApiLike,
  runtime: CosmosUiRuntime,
  defaultClientFactory: CosmosDefaultClientFactory,
): (
  attachment: CosmosAttachmentState,
  message: string,
  ctx: CosmosCommandContextLike,
  images?: readonly unknown[],
) => Promise<void> | undefined {
  const { loadSettings, getClient } = resolveRuntimeHelpers(
    {
      sessionId: runtime.sessionId,
      loadSettings: runtime.loadSettings,
      clientFactory: runtime.clientFactory,
    },
    defaultClientFactory,
  );
  const lock = getAttachedTurnLock(runtime);

  return (attachment, message, ctx, images) => {
    const agentId = attachment.agentId;
    if (!agentId) return undefined;
    const rawImages = Array.isArray(images) && images.length > 0 ? images : undefined;
    const hasImages = rawImages !== undefined;
    if (hasImages && !isInteractiveTuiMainSession(ctx)) {
      ctx.ui?.notify?.(
        "Image uploads to an attached Cosmos session require an interactive TUI main session.",
        "warning",
      );
      return undefined;
    }
    if (lock.inFlight && !lock.signal?.aborted) {
      ctx.ui?.notify?.("Waiting for current Cosmos reply… (run /cosmos detach to cancel)", "info");
      return undefined;
    }

    // Validate and decode all images locally before prompting for approval or calling the network.
    let decodedImages: PreparedUploadPayload[] = [];
    if (rawImages) {
      if (rawImages.length > MAX_IMAGES_PER_TURN) {
        ctx.ui?.notify?.(
          `Too many image attachments (${rawImages.length}). Maximum is ${MAX_IMAGES_PER_TURN} per turn.`,
          "error",
        );
        return undefined;
      }
      try {
        decodedImages = rawImages.map((raw, index) => {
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

    const opSignal = runtime.getLifecycleSignal();
    const rawLabel = attachment.agentName || attachment.expertName || agentId;
    const footerAdvisor = resolveCosmosAdvisorLabel(attachment);
    const settings = loadSettings(ctx);

    lock.inFlight = true;
    lock.signal = opSignal;
    const onAbort = (): void => {
      if (lock.signal === opSignal) {
        lock.inFlight = false;
        lock.signal = undefined;
      }
    };
    if (opSignal.aborted) {
      onAbort();
      return undefined;
    }
    opSignal.addEventListener("abort", onAbort, { once: true });

    const run = async (): Promise<void> => {
      try {
        let client: CosmosClientLike | undefined;
        let previousMessageIds = new Set<string>();

        if (hasImages) {
          const prompt = formatApprovalPrompt({
            action: "upload_artifacts",
            agentId,
            ...(attachment.agentName ? { agentName: attachment.agentName } : {}),
            uploadItems: decodedImages.map(({ filename, mediaType, sizeBytes }) => ({
              filename,
              mediaType,
              sizeBytes,
            })),
          });
          const approval = await requestOneShotApproval(ctx, prompt, opSignal);
          if (!approval.approved) {
            ctx.ui?.notify?.(approval.reason, "info");
            return;
          }
          if (!isInteractiveTuiMainSession(ctx)) {
            ctx.ui?.notify?.(
              "Image uploads to an attached Cosmos session require an interactive TUI main session.",
              "warning",
            );
            return;
          }
          if (opSignal.aborted || runtime.getAttachment()?.agentId !== agentId) {
            if (!opSignal.aborted) {
              ctx.ui?.notify?.("Attached Cosmos session changed before upload; cancelled.", "warning");
            }
            return;
          }

          client = await getClient(ctx, settings);
          if (opSignal.aborted || runtime.getAttachment()?.agentId !== agentId) return;
          const artifactClient = resolveArtifactClient(client);
          if (!artifactClient) {
            ctx.ui?.notify?.("Cosmos client does not support hosted artifact uploads.", "error");
            return;
          }

          setPollingFooter(ctx, settings, footerAdvisor, "UPLOADING", undefined, attachment.model);
          const uploadedArtifactIds: string[] = [];
          let sendAttempted = false;
          let driftCancelled = false;
          const cleanupAndWarnDrift = async (phase: string): Promise<void> => {
            const failedIds = await cleanupUploadedArtifacts(artifactClient, uploadedArtifactIds);
            if (failedIds.length > 0) {
              const reason = opSignal.aborted
                ? `Cosmos upload cancelled for ${cleanOneLine(agentId)}`
                : `Attached Cosmos session changed ${phase}`;
              ctx.ui?.notify?.(
                `${reason}; cleanup of uploaded artifact(s) failed; link(s) may still be live.`,
                "warning",
              );
              return;
            }
            if (!opSignal.aborted) {
              ctx.ui?.notify?.(
                `Attached Cosmos session changed ${phase}; uploaded artifacts were cleaned up.`,
                "warning",
              );
            }
          };
          try {
            const uploaded = await uploadAttachedImages({
              client: artifactClient,
              prepared: decodedImages,
              signal: opSignal,
              timeoutMs: runtime.uploadTransportOptions?.timeoutMs,
              lookupImpl: runtime.uploadTransportOptions?.lookupImpl,
              requestImpl: runtime.uploadTransportOptions?.requestImpl,
              beforeItem: () => {
                if (opSignal.aborted || runtime.getAttachment()?.agentId !== agentId) {
                  driftCancelled = true;
                  throw new Error("Attached Cosmos session changed during upload.");
                }
              },
            });
            for (const item of uploaded) {
              uploadedArtifactIds.push(item.artifact.hostedArtifactId);
            }

            if (opSignal.aborted || runtime.getAttachment()?.agentId !== agentId) {
              await cleanupAndWarnDrift("before send");
              return;
            }

            if (settings.defaultWaitForCompletion) {
              const baseline = await client.getMessages({
                agentId,
                limit: settings.defaultListLimit,
                signal: opSignal,
              });
              previousMessageIds = new Set(baseline.messages.map((msg) => msg.id));
            }

            if (opSignal.aborted || runtime.getAttachment()?.agentId !== agentId) {
              await cleanupAndWarnDrift("before send");
              return;
            }

            const markdownLinks = uploaded.map((item) =>
              formatMarkdownArtifactLink(item.filename, item.artifact.canonicalUrl, true),
            );
            const trimmedText = message.trim();
            const messageToSend = trimmedText.length > 0
              ? `${trimmedText}\n\n${markdownLinks.join("\n")}`
              : markdownLinks.join("\n");

            setPollingFooter(ctx, settings, footerAdvisor, "SENDING", undefined, attachment.model);
            sendAttempted = true;
            await client.sendMessage({ agentId, message: messageToSend, signal: opSignal });

            postCosmosNotice(pi, ctx, `${decodedImages.length} image link(s) sent`);
            if (typeof pi.sendMessage === "function") {
              pi.sendMessage(
                {
                  customType: "cosmos-user",
                  content: sanitizeForDisplay(messageToSend),
                  display: true,
                  excludeFromContext: true,
                },
                { triggerTurn: false },
              );
            }
          } catch (err) {
            if (!sendAttempted) {
              const failedIds = await cleanupUploadedArtifacts(artifactClient, uploadedArtifactIds);
              const errFailed = Boolean(
                err &&
                typeof err === "object" &&
                "cleanupFailedIds" in err &&
                Array.isArray(err.cleanupFailedIds) &&
                err.cleanupFailedIds.length > 0,
              );
              const cleanupFailed = failedIds.length > 0 || errFailed;
              if (driftCancelled && !opSignal.aborted) {
                ctx.ui?.notify?.(
                  cleanupFailed
                    ? "Attached Cosmos session changed during upload; cleanup of uploaded artifact(s) failed; link(s) may still be live."
                    : "Attached Cosmos session changed during upload; uploaded artifacts were cleaned up.",
                  "warning",
                );
                return;
              }
              if (opSignal.aborted) {
                ctx.ui?.notify?.(
                  cleanupFailed
                    ? `Cosmos upload cancelled for ${cleanOneLine(agentId)}; cleanup of uploaded artifact(s) failed; link(s) may still be live.`
                    : `Cosmos upload cancelled for ${cleanOneLine(agentId)}.`,
                  cleanupFailed ? "warning" : "info",
                );
                return;
              }
              const cleanupNote = failedIds.length > 0 && !errFailed
                ? " Cleanup of uploaded artifact(s) failed; link(s) may still be live."
                : "";
              ctx.ui?.notify?.(`Cosmos image upload failed: ${sanitizeCosmosErrorMessage(err)}${cleanupNote}`, "error");
              return;
            }
            ctx.ui?.notify?.(
              `Images uploaded, but Cosmos send-message failed; the uploaded link(s) may still be live: ${sanitizeCosmosErrorMessage(err)}`,
              "error",
            );
            return;
          }
        }

        if (!hasImages) {
          if (typeof pi.sendMessage === "function") {
            pi.sendMessage(
              {
                customType: "cosmos-user",
                content: sanitizeForDisplay(message),
                display: true,
                excludeFromContext: true,
              },
              { triggerTurn: false },
            );
          }
          setPollingFooter(ctx, settings, footerAdvisor, "SENDING", undefined, attachment.model);

          client = await getClient(ctx, settings);
          if (opSignal.aborted) return;

          if (settings.defaultWaitForCompletion) {
            const baseline = await client.getMessages({
              agentId,
              limit: settings.defaultListLimit,
              signal: opSignal,
            });
            previousMessageIds = new Set(baseline.messages.map((msg) => msg.id));
          }
          if (opSignal.aborted) return;

          try {
            await client.sendMessage({ agentId, message, signal: opSignal });
          } catch (err) {
            if (opSignal.aborted) return;
            ctx.ui?.notify?.(
              `Cosmos send-message did not return a confirmed response (check session before retrying): ${sanitizeCosmosErrorMessage(err)}`,
              "error",
            );
            return;
          }
        }

        if (!client) return;
        if (!settings.defaultWaitForCompletion || opSignal.aborted) {
          if (!opSignal.aborted) {
            ctx.ui?.notify?.(`Message sent to Cosmos session ${cleanOneLine(agentId)}.`, "info");
          }
          return;
        }

        const startedAt = Date.now();
        const pollResult = await pollAgentUntilSettled({
          client,
          agentId,
          previousMessageIds,
          pollIntervalMs: settings.pollIntervalSeconds * 1000,
          timeoutMs: settings.pollTimeoutSeconds * 1000,
          signal: opSignal,
          messageLimit: settings.defaultListLimit,
          onProgress: (event) => {
            if (opSignal.aborted) return;
            const elapsedSeconds = (Date.now() - startedAt) / 1000;
            setPollingFooter(ctx, settings, footerAdvisor, event.status, elapsedSeconds, attachment.model);
          },
        });
        if (opSignal.aborted || pollResult.aborted) {
          ctx.ui?.notify?.(`Polling cancelled for Cosmos session ${cleanOneLine(agentId)}.`, "info");
          return;
        }

        const lastMessageId = pollResult.messages.at(-1)?.id;
        const syncedEntry: CosmosAttachmentEntry = {
          version: 1,
          action: "sync",
          agentId,
          lastStatus: pollResult.status,
          ...(lastMessageId ? { lastMessageId } : {}),
          updatedAt: new Date().toISOString(),
        };
        const syncRes = trySaveAttachment(pi, syncedEntry, runtime.onAttachment);
        if (syncRes.error) {
          ctx.ui?.notify?.(`Warning: failed to persist session sync: ${syncRes.error}`, "warning");
        }
        postCosmosPollOutcome(pi, ctx, agentId, rawLabel, pollResult, settings);
      } catch (err) {
        if (opSignal.aborted) {
          ctx.ui?.notify?.(`Cosmos turn cancelled for ${cleanOneLine(agentId)}.`, "info");
          return;
        }
        ctx.ui?.notify?.(`Cosmos error: ${sanitizeCosmosErrorMessage(err)}`, "error");
      } finally {
        opSignal.removeEventListener("abort", onAbort);
        if (lock.signal === opSignal) {
          lock.inFlight = false;
          lock.signal = undefined;
        }
        if (!opSignal.aborted) {
          setFooter(ctx, settings, runtime.getAttachment());
        }
      }
    };

    return run();
  };
}

// Intercepts plain interactive main-TUI prompts while attached to a Cosmos session and forwards them without blocking input.

export function createCosmosInputHandlerCore(
  pi: CosmosCommandApiLike,
  runtime: CosmosUiRuntime,
  defaultClientFactory: CosmosDefaultClientFactory,
): (event: CosmosInputEventLike, ctx: CosmosCommandContextLike) => CosmosInputResultLike {
  const dispatchAttachedMessage = createAttachedMessageDispatcher(pi, runtime, defaultClientFactory);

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

    // Start asynchronously so OMP's input-handler timeout never fires during approval, upload, or polling.
    void dispatchAttachedMessage(attachment, text, ctx, hasImages ? event.images : undefined);
    return { handled: true };
  };
}


export interface OpenAsSubagentOptions {
  deps: CosmosUiFlowDeps;
  ctx: CosmosCommandContextLike;
  opSignal: AbortSignal;
  expertName?: string;
  initialMessages?: readonly CosmosMessage[];
  client?: CosmosClientLike;
  settings?: CosmosSettings;
}

export type OpenAsSubagentResult =
  | StartCosmosSubagentResult
  | { supported: true; reused: true; id: string };

export async function runOpenAsSubagent(
  agent: CosmosAgent,
  opts: OpenAsSubagentOptions,
): Promise<OpenAsSubagentResult> {
  if (!isInteractiveTuiMainSession(opts.ctx)) {
    const reason = "Opening a Cosmos session as an OMP subagent requires an interactive TUI main session.";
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
    if (opts.opSignal.aborted) {
      return { supported: false, reason: "Operation cancelled." };
    }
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
  const client = opts.client ?? await opts.deps.getClient(opts.ctx, settings);
  if (opts.opSignal.aborted) {
    return { supported: false, reason: "Operation cancelled." };
  }

  const result = await startCosmosSubagent({
    mode: "attach",
    agent,
    expertName: opts.expertName,
    client,
    settings,
    initialMessages: opts.initialMessages,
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


export async function inspectCosmosSession(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  rawAgentId: string,
  opSignal: AbortSignal,
): Promise<void> {
  try {
    const agentId = validateRequiredId(rawAgentId, "agentId");
    const settings = deps.loadSettings(ctx);
    const client = await deps.getClient(ctx, settings);
    const agent = await client.getAgent(agentId, opSignal);
    if (opSignal.aborted) return;
    const messagesRes = await client.getMessages({
      agentId: agent.agentId,
      limit: Math.min(20, settings.defaultListLimit),
      signal: opSignal,
    }).catch(() => undefined);
    if (opSignal.aborted) return;

    const lines = [
      `Link: cosmos:session/${cleanOneLine(agent.agentId)}`,
      `ID: ${cleanOneLine(agent.agentId)}`,
      `Status: ${cleanOneLine(agent.status, "UNKNOWN", 24)}`,
      ...(agent.expertId ? [`Expert: ${cleanOneLine(agent.expertId)} (cosmos:expert/${cleanOneLine(agent.expertId)})`] : []),
      ...(agent.model ? [`Model: ${cleanOneLine(agent.model, "", 48)}`] : []),
      ...(agent.spaceId ? [`Space: ${cleanOneLine(agent.spaceId)}`] : []),
      ...(agent.archived ? ["Archived: yes"] : []),
      ...(agent.updatedAt ? [`Updated: ${cleanOneLine(agent.updatedAt, "", 40)}`] : []),
    ];
    const recent = messagesRes?.messages ?? [];
    if (recent.length > 0) {
      lines.push(
        "",
        "Recent messages:",
        formatSessionTranscript(recent, {
          maxMessages: 5,
          maxCharsPerBlock: Math.min(400, settings.transcriptMaxCharsPerBlock),
        }).formatted,
      );
    }
    await showDetailCard(ctx, {
      title: `Session: ${cleanOneLine(agent.agentName || agent.agentId, agent.agentId, 50)}`,
      lines,
      backLabel: "Close",
      signal: opSignal,
    });
  } catch (err) {
    if (opSignal.aborted) return;
    ctx.ui?.notify?.(
      `Could not inspect Cosmos session ${cleanOneLine(rawAgentId, "unknown", 60)}: ${sanitizeCosmosErrorMessage(err)}`,
      "error",
    );
  }
}

// Strictly read-only: displays Expert configuration without any launch or mutation actions.

export async function loadPinnedSessionIds(
  client: CosmosClientLike,
  signal: AbortSignal,
): Promise<Set<string>> {
  if (typeof client.getPinnedSessions !== "function") return new Set<string>();
  try {
    const res = await client.getPinnedSessions(signal);
    if (res.unavailable) return new Set<string>();
    return new Set(res.pinned.map((item) => item.sessionId));
  } catch {
    return new Set<string>();
  }
}

export async function runViewWorkerSessions(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  parentAgentId: string,
  opSignal: AbortSignal,
  parentLabel?: string,
): Promise<void> {
  const validParentId = validateRequiredId(parentAgentId, "parentAgentId");
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.listWorkerSessions !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support listing worker sessions.", "error");
    return;
  }

  const res = await client.listWorkerSessions(validParentId, { signal: opSignal });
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

  const picked = await pickFromList(ctx, title, items, { noun: "worker sessions", signal: opSignal });
  if (!picked || opSignal.aborted) return;

  const canSubagent = isInteractiveTuiMainSession(ctx);
  const actions: Array<CosmosListItem<"transcript" | "attach" | "subagent">> = [
    { label: "View transcript", value: "transcript" },
    { label: "Attach to this OMP branch", value: "attach" },
    ...(canSubagent ? [{ label: "Open as OMP subagent (agent://)", value: "subagent" as const }] : []),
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
    await runOpenAsSubagent(picked, { deps, ctx, opSignal, client, settings });
    return;
  }
  await deps.attachSession(ctx, picked.agentId, opSignal);
}

export async function runRenameSession(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  agentId: string,
  explicitNewName: string | undefined,
  opSignal: AbortSignal,
  currentName?: string,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Renaming a Cosmos session requires an interactive TUI main session.", "warning");
    return;
  }
  const validAgentId = validateRequiredId(agentId, "agentId");
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.renameAgent !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support renaming sessions.", "error");
    return;
  }

  let rawName = explicitNewName;
  if (rawName === undefined) {
    if (typeof ctx.ui?.input !== "function") {
      ctx.ui?.notify?.("Renaming a session interactively requires input support. Use /cosmos rename <newName>.", "warning");
      return;
    }
    rawName = await ctx.ui.input(
      `Rename session ${cleanOneLine(currentName || validAgentId, validAgentId, 50)}`,
      currentName ? cleanOneLine(currentName, "", MAX_AGENT_NAME_CHARS) : "New session name…",
      { signal: opSignal },
    );
    if (rawName === undefined || opSignal.aborted) return;
  }

  const validNewName = validateSingleLineInput(rawName, "newName", {
    required: true,
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
  if (!validNewName) return;

  const renamed = await client.renameAgent(validAgentId, validNewName, opSignal);
  if (opSignal.aborted) return;

  const resolvedName = renamed.agentName || validNewName;
  const attached = deps.runtime.getAttachment();
  if (attached?.agentId === validAgentId) {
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
      ctx.ui?.notify?.(`Warning: failed to persist session rename sync: ${syncRes.error}`, "warning");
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

export async function runArchiveSession(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  agentId: string,
  archive: boolean,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    const verb = archive ? "Archiving" : "Unarchiving";
    ctx.ui?.notify?.(`${verb} a Cosmos session requires an interactive TUI main session.`, "warning");
    return;
  }
  const validAgentId = validateRequiredId(agentId, "agentId");
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  const op = archive ? client.archiveAgent : client.unarchiveAgent;
  if (typeof op !== "function") {
    ctx.ui?.notify?.(`Cosmos client does not support ${archive ? "archiving" : "unarchiving"} sessions.`, "error");
    return;
  }

  await op.call(client, validAgentId, opSignal);
  if (opSignal.aborted) return;
  ctx.ui?.notify?.(`${archive ? "Archived" : "Unarchived"} Cosmos session ${cleanOneLine(validAgentId)}.`, "info");
}

export async function runPinSession(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  agentId: string,
  pin: boolean,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    const verb = pin ? "Pinning" : "Unpinning";
    ctx.ui?.notify?.(`${verb} a Cosmos session requires an interactive TUI main session.`, "warning");
    return;
  }
  const validAgentId = validateRequiredId(agentId, "agentId");
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  const op = pin ? client.pinSession : client.unpinSession;
  if (typeof op !== "function") {
    ctx.ui?.notify?.(`Cosmos client does not support ${pin ? "pinning" : "unpinning"} sessions.`, "error");
    return;
  }

  await op.call(client, validAgentId, opSignal);
  if (opSignal.aborted) return;
  ctx.ui?.notify?.(`${pin ? "Pinned" : "Unpinned"} Cosmos session ${cleanOneLine(validAgentId)}.`, "info");
}

// Always requires one-shot ctx.ui.approve (no confirm fallback) and auto-detaches if deleting the attached session.
export async function runDeleteSession(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  agentId: string,
  opSignal: AbortSignal,
  agent?: Pick<CosmosAgent, "agentId" | "agentName">,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Deleting a Cosmos session requires an interactive TUI main session.", "warning");
    return;
  }
  const validAgentId = validateRequiredId(agentId, "agentId");
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  const deleteAgent = client.deleteAgent;
  if (typeof deleteAgent !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support deleting sessions.", "error");
    return;
  }

  const outcome = await runGuardedTuiOnlyMutation({
    action: "delete_session",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    prepare: async () => {
      let resolvedName = agent?.agentName;
      if (!resolvedName) {
        try {
          const fetched = await client.getAgent(validAgentId, opSignal);
          resolvedName = fetched.agentName || undefined;
        } catch {
          resolvedName = undefined;
        }
      }
      return resolvedName;
    },
    buildPrompt: (resolvedName) => formatApprovalPrompt({
      action: "delete_session",
      agentId: validAgentId,
      ...(resolvedName ? { agentName: resolvedName } : {}),
    }),
    execute: async () => {
      try {
        await deleteAgent.call(client, validAgentId, opSignal);
      } catch (err) {
        if (opSignal.aborted) {
          ctx.ui?.notify?.(
            `Cosmos delete-session was interrupted for ${cleanOneLine(validAgentId)}; the remote session may already have been deleted (check /cosmos sessions).`,
            "warning",
          );
          return;
        }
        ctx.ui?.notify?.(
          `Cosmos delete-session did not return a confirmed response; the remote session may already have been deleted (check /cosmos sessions): ${sanitizeCosmosErrorMessage(err)}`,
          "error",
        );
        return;
      }

      const attached = deps.runtime.getAttachment();
      const wasAttached = attached?.agentId === validAgentId;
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
  if (!outcome.ok) {
    ctx.ui?.notify?.(outcome.reason, "info");
  }
}


export async function runStandaloneLaunch(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Launching a standalone Cosmos session requires an interactive TUI main session.", "warning");
    return;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.createStandaloneAgent !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support creating standalone sessions.", "error");
    return;
  }
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("Standalone session launch requires interactive input support.", "warning");
    return;
  }

  const rawName = await ctx.ui.input(
    `Launch standalone session (${DEFAULT_ENV_DISCLOSURE}) — Session name`,
    "Session name…",
    { signal: opSignal },
  );
  if (rawName === undefined || opSignal.aborted) return;
  const agentName = validateSingleLineInput(rawName, "agentName", {
    required: true,
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
  if (!agentName) return;

  let chosenModel: string | undefined;
  if (typeof client.getModels === "function") {
    let modelsRes: CosmosListModelsResult = { defaultModel: "", models: [] };
    try {
      modelsRes = await client.getModels(opSignal);
    } catch {
      modelsRes = { defaultModel: "", models: [] };
    }
    if (opSignal.aborted) return;
    if (modelsRes.models.length > 0) {
      const modelOptions: CosmosListItem<string>[] = [
        {
          label: "Default model",
          description: modelsRes.defaultModel ? cleanOneLine(modelsRes.defaultModel) : "Use tenant default",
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
      if (pickedModel === undefined || opSignal.aborted) return;
      if (pickedModel.length > 0) {
        chosenModel = pickedModel;
      }
    }
  }

  const dialogOpts = { signal: opSignal };
  const rawInitial = typeof ctx.ui.editor === "function"
    ? await ctx.ui.editor(
      `Initial message for ${cleanOneLine(agentName, "session", 50)} (optional — leave blank to skip)`,
      "",
      dialogOpts,
      { promptStyle: true },
    )
    : await ctx.ui.input("Initial message (optional — leave blank to skip)", "", dialogOpts);
  if (rawInitial === undefined || opSignal.aborted) return;
  const initialMessage = rawInitial.trim().length > 0 ? rawInitial : undefined;

  postCosmosNotice(
    deps.pi,
    ctx,
    `Creating standalone Cosmos session "${cleanOneLine(agentName, "session", 60)}". ${DEFAULT_ENV_DISCLOSURE}`,
  );

  let created: CosmosAgent;
  try {
    created = await client.createStandaloneAgent({
      agentName,
      ...(chosenModel ? { model: chosenModel } : {}),
      ...(initialMessage ? { initialMessage } : {}),
      signal: opSignal,
    });
  } catch (err) {
    if (opSignal.aborted) {
      ctx.ui?.notify?.(
        "Cosmos standalone session creation was interrupted; the remote session may still have been created (check /cosmos sessions).",
        "warning",
      );
      return;
    }
    ctx.ui?.notify?.(
      `Cosmos standalone session creation failed (check /cosmos sessions before retrying): ${sanitizeCosmosErrorMessage(err)}`,
      "error",
    );
    return;
  }

  if (opSignal.aborted) {
    ctx.ui?.notify?.(
      `Created standalone Cosmos session ${cleanOneLine(created.agentId)}, but it was NOT attached because the session transitioned or detached.`,
      "warning",
    );
    return;
  }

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
    `Launched standalone Cosmos session ${cleanOneLine(resolvedName, created.agentId, 60)} (${cleanOneLine(created.agentId)}) [${cleanOneLine(created.status || "STARTING", "STARTING", 24)}] · cosmos:session/${cleanOneLine(created.agentId)}. ${DEFAULT_ENV_DISCLOSURE} ${STANDALONE_ATTACHED_HINT}`,
  );
  if (initialMessage && typeof deps.pi.sendMessage === "function") {
    deps.pi.sendMessage(
      {
        customType: "cosmos-user",
        content: sanitizeForDisplay(initialMessage),
        display: true,
        excludeFromContext: true,
      },
      { triggerTurn: false },
    );
  }

  if (initialMessage && settings.defaultWaitForCompletion && !opSignal.aborted) {
    deps.startBackgroundPoll?.({
      ctx,
      client,
      agentId: created.agentId,
      pollLabel: resolvedName,
      footerAdvisor: "Cloud",
      settings,
      signal: opSignal,
      syncAttachmentBase: attachRes.saved ? attachEntry : undefined,
      refreshMetadataOnSettle: true,
      model: resolvedModel,
    });
  }
}

export function resolveArtifactClient(
  client: CosmosClientLike,
): CosmosArtifactClientLike | undefined {
  const { createArtifactUpload, finalizeHostedArtifact, deleteHostedArtifact } = client;
  if (typeof createArtifactUpload !== "function" || typeof finalizeHostedArtifact !== "function") {
    return undefined;
  }
  return {
    createArtifactUpload: (params) => createArtifactUpload.call(client, params),
    finalizeHostedArtifact: (params) => finalizeHostedArtifact.call(client, params),
    ...(typeof deleteHostedArtifact === "function"
      ? { deleteHostedArtifact: (id, signal) => deleteHostedArtifact.call(client, id, signal) }
      : {}),
  };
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

// Uploads a local file with one-shot approval; if attached, sends its markdown link to the session.
export async function runUploadFile(
  filePath: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Uploading files to Cosmos requires an interactive TUI main session.", "warning");
    return;
  }
  const trimmedPath = filePath.trim();
  if (trimmedPath.length === 0) {
    ctx.ui?.notify?.("Upload requires a non-empty file path.", "warning");
    return;
  }

  const attached = deps.runtime.getAttachment();
  let lockAcquired = false;
  let backgroundPollStarted = false;
  let statusShown = false;
  let settings: CosmosSettings | undefined;
  const onLockAbort = (): void => {
    if (lockAcquired) {
      deps.releaseAttachedTurnLock?.(opSignal);
      lockAcquired = false;
    }
  };
  if (attached?.agentId && deps.acquireAttachedTurnLock) {
    if (opSignal.aborted) return;
    if (!deps.acquireAttachedTurnLock(opSignal)) {
      ctx.ui?.notify?.("Waiting for current Cosmos reply… (run /cosmos detach to cancel)", "info");
      return;
    }
    lockAcquired = true;
    opSignal.addEventListener("abort", onLockAbort, { once: true });
  }

  try {
    const resolvedPath = ctx.cwd ? resolve(ctx.cwd, trimmedPath) : trimmedPath;
    let file: PreparedUploadPayload;
    try {
      file = await readLocalFileForUpload(resolvedPath);
    } catch (err) {
      ctx.ui?.notify?.(`Could not read upload file: ${sanitizeCosmosErrorMessage(err)}`, "error");
      return;
    }
    if (opSignal.aborted) return;

    settings = deps.loadSettings(ctx);
    const targetAgentId = attached?.agentId ?? "standalone upload (not attached)";
    const prompt = formatApprovalPrompt({
      action: "upload_artifacts",
      agentId: targetAgentId,
      ...(attached?.agentName ? { agentName: attached.agentName } : {}),
      uploadItems: [
        {
          filename: file.filename,
          mediaType: file.mediaType,
          sizeBytes: file.sizeBytes,
        },
      ],
    });
    const approval = await requestOneShotApproval(ctx, prompt, opSignal);
    if (!approval.approved) {
      ctx.ui?.notify?.(approval.reason, "info");
      return;
    }
    if (!isInteractiveTuiMainSession(ctx)) {
      ctx.ui?.notify?.("Uploading files to Cosmos requires an interactive TUI main session.", "warning");
      return;
    }
    if (opSignal.aborted) return;
    if (attached?.agentId && deps.runtime.getAttachment()?.agentId !== attached.agentId) {
      ctx.ui?.notify?.("Attached Cosmos session changed before upload; cancelled.", "warning");
      return;
    }

    const client = await deps.getClient(ctx, settings);
    if (opSignal.aborted) return;
    if (attached?.agentId && deps.runtime.getAttachment()?.agentId !== attached.agentId) {
      ctx.ui?.notify?.("Attached Cosmos session changed before upload; cancelled.", "warning");
      return;
    }
    const artifactClient = resolveArtifactClient(client);
    if (!artifactClient) {
      ctx.ui?.notify?.("Cosmos client does not support hosted artifact uploads.", "error");
      return;
    }

    const footerAdvisor = attached?.agentId ? resolveCosmosAdvisorLabel(attached) : "Upload";
    if (settings.showStatusBar) {
      statusShown = true;
      ctx.ui?.setStatus?.(
        "cosmos",
        formatCosmosPollingStatus(footerAdvisor, "UPLOADING", undefined, attached?.model),
      );
    }

    const uploadedArtifactIds: string[] = [];
    let sendAttempted = false;
    try {
      const artifact = await uploadHostedBytes({
        client: artifactClient,
        bytes: file.bytes,
        mediaType: file.mediaType,
        filename: file.filename,
        sha256Hex: file.sha256Hex,
        signal: opSignal,
        timeoutMs: deps.runtime.uploadTransportOptions?.timeoutMs,
        lookupImpl: deps.runtime.uploadTransportOptions?.lookupImpl,
        requestImpl: deps.runtime.uploadTransportOptions?.requestImpl,
      });
      uploadedArtifactIds.push(artifact.hostedArtifactId);

      const isImageMime = ALLOWED_IMAGE_MIME_TYPES.has(file.mediaType);
      const markdownLink = formatMarkdownArtifactLink(file.filename, artifact.canonicalUrl, isImageMime);

      if (!attached?.agentId) {
        ctx.ui?.notify?.(`Uploaded: ${markdownLink}`, "info");
        return;
      }

      const cleanupAndWarn = async (phase: string): Promise<void> => {
        const failedIds = await cleanupUploadedArtifacts(artifactClient, uploadedArtifactIds);
        if (failedIds.length > 0) {
          const reason = opSignal.aborted
            ? "Cosmos file upload cancelled"
            : `Attached Cosmos session changed ${phase}`;
          ctx.ui?.notify?.(
            `${reason}; cleanup of uploaded artifact(s) failed; link(s) may still be live.`,
            "warning",
          );
          return;
        }
        if (!opSignal.aborted) {
          ctx.ui?.notify?.(
            `Attached Cosmos session changed ${phase}; uploaded artifact was cleaned up.`,
            "warning",
          );
        }
      };

      if (opSignal.aborted || deps.runtime.getAttachment()?.agentId !== attached.agentId) {
        await cleanupAndWarn("during upload");
        return;
      }

      let previousMessageIds = new Set<string>();
      if (settings.defaultWaitForCompletion) {
        const baseline = await client.getMessages({
          agentId: attached.agentId,
          limit: settings.defaultListLimit,
          signal: opSignal,
        });
        previousMessageIds = new Set(baseline.messages.map((msg) => msg.id));
      }

      if (opSignal.aborted || deps.runtime.getAttachment()?.agentId !== attached.agentId) {
        await cleanupAndWarn("before send");
        return;
      }

      ctx.ui?.notify?.(`Uploaded: ${markdownLink}`, "info");

      sendAttempted = true;
      await client.sendMessage({
        agentId: attached.agentId,
        message: markdownLink,
        signal: opSignal,
      });

      postCosmosNotice(deps.pi, ctx, isImageMime ? "1 image link(s) sent" : "1 file link sent");
      if (typeof deps.pi.sendMessage === "function") {
        deps.pi.sendMessage(
          {
            customType: "cosmos-user",
            content: sanitizeForDisplay(markdownLink),
            display: true,
            excludeFromContext: true,
          },
          { triggerTurn: false },
        );
      }

      if (settings.defaultWaitForCompletion && !opSignal.aborted && deps.startBackgroundPoll) {
        const rawLabel = attached.agentName || attached.expertName || attached.agentId;
        backgroundPollStarted = true;
        deps.startBackgroundPoll({
          ctx,
          client,
          agentId: attached.agentId,
          pollLabel: rawLabel,
          footerAdvisor,
          previousMessageIds,
          settings,
          signal: opSignal,
          syncAttachmentBase: attached,
          model: attached.model,
        });
      }
    } catch (err) {
      if (!sendAttempted) {
        const failedIds = await cleanupUploadedArtifacts(artifactClient, uploadedArtifactIds);
        const errFailed = hasCleanupFailedIds(err);
        const cleanupFailed = failedIds.length > 0 || errFailed;
        if (opSignal.aborted) {
          ctx.ui?.notify?.(
            cleanupFailed
              ? "Cosmos file upload cancelled; cleanup of uploaded artifact(s) failed; link(s) may still be live."
              : "Cosmos file upload cancelled.",
            cleanupFailed ? "warning" : "info",
          );
          return;
        }
        const cleanupNote = failedIds.length > 0 && !errFailed
          ? " Cleanup of uploaded artifact(s) failed; link(s) may still be live."
          : "";
        ctx.ui?.notify?.(`Cosmos file upload failed: ${sanitizeCosmosErrorMessage(err)}${cleanupNote}`, "error");
        return;
      }
      ctx.ui?.notify?.(
        `Upload succeeded, but sending the link failed; the uploaded link may still be live: ${sanitizeCosmosErrorMessage(err)}`,
        "error",
      );
    }
  } finally {
    opSignal.removeEventListener("abort", onLockAbort);
    if (lockAcquired && !backgroundPollStarted) {
      deps.releaseAttachedTurnLock?.(opSignal);
    }
    if (statusShown && settings && !backgroundPollStarted && !opSignal.aborted) {
      deps.setFooter(ctx, settings, deps.runtime.getAttachment());
    }
  }
}


export interface SessionFlowsDeps {
  pi: CosmosCommandApiLike;
  runtime: CosmosUiRuntime;
  loadSettings: (ctx?: CosmosCommandContextLike) => CosmosSettings;
  getClient: (ctx: CosmosCommandContextLike, settings: CosmosSettings) => Promise<CosmosClientLike>;
  approveMutation: (
    ctx: CosmosCommandContextLike,
    toolName: string,
    prompt: CosmosApprovalPrompt,
    signal: AbortSignal,
  ) => Promise<CosmosSettings | undefined>;
  runPoll: (opts: {
    ctx: CosmosCommandContextLike;
    client: CosmosClientLike;
    agentId: string;
    pollLabel: string;
    footerAdvisor?: string;
    previousMessageIds: ReadonlySet<string>;
    settings: CosmosSettings;
    signal: AbortSignal;
    syncAttachmentBase?: CosmosAttachmentEntry;
    refreshMetadataOnSettle?: boolean;
    model?: string;
  }) => Promise<void>;
  startBackgroundPoll: NonNullable<CosmosUiFlowDeps["startBackgroundPoll"]>;
  acquireAttachedTurnLock: (signal: AbortSignal) => boolean;
  releaseAttachedTurnLock: (signal: AbortSignal) => void;
  loadAllExperts: (
    client: CosmosClientLike,
    spaceId: string | undefined,
    signal: AbortSignal | undefined,
  ) => Promise<CosmosExpert[]>;
  formatExpertListItem: (expert: CosmosExpert) => CosmosListItem<CosmosExpert>;
}

export function createSessionFlows(deps: SessionFlowsDeps) {
  const {
    pi,
    runtime,
    loadSettings,
    getClient,
    approveMutation,
    runPoll,
    startBackgroundPoll,
    acquireAttachedTurnLock,
    releaseAttachedTurnLock,
    loadAllExperts,
    formatExpertListItem,
  } = deps;

  const runSendFollowUp = async (
    ctx: CosmosCommandContextLike,
    agentId: string,
    opSignal: AbortSignal,
    initialLabel?: string,
  ): Promise<void> => {
    const initialSettings = loadSettings(ctx);
    const earlyBlock = checkCosmosToolCall("cosmos_send_message", ctx, initialSettings);
    if (earlyBlock) {
      ctx.ui?.notify?.(earlyBlock.reason, "warning");
      return;
    }

    const sessionLabel = cleanOneLine(initialLabel || agentId, agentId, 60);
    const message = await promptMessage(ctx, `Message for ${sessionLabel}`, opSignal);
    if (!message || opSignal.aborted) return;

    const client = await getClient(ctx, initialSettings);
    const agent = await client.getAgent(agentId, opSignal);
    const expert = agent.expertId && agent.expertId.trim().length > 0
      ? await client.getExpert(agent.expertId, opSignal)
      : undefined;
    if (opSignal.aborted) return;

    const prompt = formatApprovalPrompt({ action: "send_message", agent, expert, message });
    const freshSettings = await approveMutation(ctx, "cosmos_send_message", prompt, opSignal);
    if (!freshSettings) return;

    let previousMessageIds = new Set<string>();
    if (freshSettings.defaultWaitForCompletion) {
      const baseline = await client.getMessages({
        agentId: agent.agentId,
        limit: freshSettings.defaultListLimit,
        signal: opSignal,
      });
      previousMessageIds = new Set(baseline.messages.map((msg) => msg.id));
    }
    if (opSignal.aborted) return;

    try {
      await client.sendMessage({ agentId: agent.agentId, message, signal: opSignal });
    } catch (err) {
      ctx.ui?.notify?.(
        `Cosmos send-message did not return a confirmed response (check session before retrying): ${sanitizeCosmosErrorMessage(err)}`,
        "error",
      );
      return;
    }

    ctx.ui?.notify?.(`Message sent to Cosmos session ${cleanOneLine(agent.agentId)}.`, "info");
    if (!freshSettings.defaultWaitForCompletion || opSignal.aborted) return;

    const attached = runtime.getAttachment();
    const syncBase = attached && attached.agentId === agent.agentId ? attached : undefined;
    const followUpAdvisor = expert?.config?.name || expert?.slug || syncBase?.expertName || agent.expertId || "Cloud";
    await runPoll({
      ctx,
      client,
      agentId: agent.agentId,
      pollLabel: agent.agentName || agent.agentId,
      footerAdvisor: followUpAdvisor,
      previousMessageIds,
      settings: freshSettings,
      signal: opSignal,
      syncAttachmentBase: syncBase,
      model: agent.model || syncBase?.model || undefined,
    });
  };


  const attachSession = async (
    ctx: CosmosCommandContextLike,
    rawAgentId: string,
    opSignal: AbortSignal,
  ): Promise<void> => {
    const agentId = validateRequiredId(rawAgentId, "agentId");
    const settings = loadSettings(ctx);
    const client = await getClient(ctx, settings);
    const agent = await client.getAgent(agentId, opSignal);
    if (opSignal.aborted) return;

    const expertPromise = agent.expertId && agent.expertId.trim().length > 0
      ? client.getExpert(agent.expertId, opSignal).catch(() => undefined)
      : Promise.resolve(undefined);
    const messagesPromise = client.getMessages({
      agentId: agent.agentId,
      limit: settings.defaultListLimit,
      signal: opSignal,
    });

    const [expertRes, msgOutcome] = await Promise.all([
      expertPromise,
      messagesPromise.then(
        (res) => ({ ok: true as const, res }),
        (err: unknown) => ({ ok: false as const, err }),
      ),
    ]);
    if (opSignal.aborted) return;

    const expertName = expertRes?.config?.name || expertRes?.slug || undefined;
    const entry: CosmosAttachmentEntry = {
      version: 1,
      action: "attach",
      agentId: agent.agentId,
      agentName: agent.agentName || undefined,
      expertId: agent.expertId,
      expertName,
      spaceId: agent.spaceId,
      model: agent.model || undefined,
      lastStatus: agent.status,
      updatedAt: new Date().toISOString(),
    };
    const saveRes = trySaveAttachment(pi, entry, runtime.onAttachment);
    if (saveRes.error) {
      ctx.ui?.notify?.(`Failed to attach to ${cleanOneLine(agent.agentId)}: ${saveRes.error}`, "warning");
      return;
    }

    let replayedMessages: CosmosMessage[] = [];
    let fetchWarning: string | undefined;
    if (msgOutcome.ok) {
      replayedMessages = msgOutcome.res.messages;
    }
    if (!msgOutcome.ok) {
      fetchWarning = sanitizeCosmosErrorMessage(msgOutcome.err);
    }

    const sessionName = cleanOneLine(agent.agentName || agent.agentId, agent.agentId, 60);
    const sessionId = cleanOneLine(agent.agentId);
    const cleanModel = agent.model ? cleanOneLine(agent.model, "", MAX_FOOTER_MODEL_CHARS) : "";
    const modelPart = cleanModel.length > 0 ? ` · ${cleanModel}` : "";
    const countLabel = replayedMessages.length === 0
      ? "no messages yet"
      : `${replayedMessages.length} ${replayedMessages.length === 1 ? "message" : "messages"} loaded`;
    const header = `Attached to Cosmos · ${sessionName} (${sessionId})${modelPart} [${agent.status}] · cosmos:session/${sessionId} — ${countLabel}. Plain prompts route here; /cosmos detach to exit.`;

    const maxPerBlock = Math.max(1, settings.transcriptMaxCharsPerBlock);
    const transcriptItems: Array<{ role: "user" | "assistant"; text: string }> = [];
    for (const msg of replayedMessages) {
      if (msg.role.toLowerCase() === "user") {
        const userText = sanitizeForDisplay(msg.text).trim();
        if (userText.length === 0) continue;
        transcriptItems.push({ role: "user", text: userText });
        continue;
      }
      const formatted = formatMessageBlocks(msg, maxPerBlock);
      if (formatted.text.length === 0) continue;
      transcriptItems.push({ role: "assistant", text: formatted.text });
    }

    if (transcriptItems.length === 0 || typeof pi.sendMessage !== "function") {
      postCosmosNotice(pi, ctx, header);
      if (fetchWarning) {
        ctx.ui?.notify?.(
          `Warning: attached to ${sessionId}, but failed to load recent messages: ${fetchWarning}`,
          "warning",
        );
      }
      return;
    }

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
    if (fetchWarning) {
      ctx.ui?.notify?.(
        `Warning: attached to ${sessionId}, but failed to load recent messages: ${fetchWarning}`,
        "warning",
      );
    }
  };

  const runChangeModel = async (
    ctx: CosmosCommandContextLike,
    agentId: string,
    explicitModelId: string | undefined,
    opSignal: AbortSignal,
    sessionLabel?: string,
  ): Promise<void> => {
    if (!isInteractiveTuiMainSession(ctx)) {
      ctx.ui?.notify?.("Changing a Cosmos session model requires an interactive TUI main session.", "warning");
      return;
    }
    const settings = loadSettings(ctx);
    const client = await getClient(ctx, settings);
    if (typeof client.updateSessionConfig !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support changing session models.", "error");
      return;
    }
    const agent = await client.getAgent(agentId, opSignal);
    if (opSignal.aborted) return;

    let modelsRes: CosmosListModelsResult = { defaultModel: "", models: [] };
    if (typeof client.getModels === "function") {
      try {
        modelsRes = await client.getModels(opSignal);
      } catch (err) {
        if (opSignal.aborted) return;
        if (!explicitModelId) throw err;
      }
    }
    if (opSignal.aborted) return;

    let chosenModelId: string | undefined = explicitModelId;
    if (chosenModelId === undefined) {
      if (modelsRes.models.length === 0) {
        ctx.ui?.notify?.("No Cosmos models available.", "info");
        return;
      }
      const items: CosmosListItem<string>[] = modelsRes.models.map((m) => {
        const descParts = [m.id];
        if (agent.model === m.id) descParts.push("(current)");
        if (m.effortLevels && m.effortLevels.length > 0) {
          descParts.push(`effort: ${m.effortLevels.join("/")}`);
        }
        return {
          label: cleanOneLine(m.displayName || m.id, m.id, MAX_LABEL_CHARS),
          description: descParts.join(" · "),
          searchText: `${m.id} ${m.displayName} ${m.shortName ?? ""}`,
          value: m.id,
        };
      });
      chosenModelId = await pickFromList(ctx, "Change Cosmos Model", items, {
        noun: "models",
        signal: opSignal,
      });
      if (!chosenModelId || opSignal.aborted) return;
    }

    const validModelId = validateRequiredId(chosenModelId, "modelId");
    await client.updateSessionConfig({
      agentId: agent.agentId,
      model: validModelId,
      signal: opSignal,
    });
    if (opSignal.aborted) return;

    const attached = runtime.getAttachment();
    if (attached?.agentId === agent.agentId) {
      const syncRes = trySaveAttachment(
        pi,
        { ...attached, action: "sync", model: validModelId, updatedAt: new Date().toISOString() },
        runtime.onAttachment,
      );
      if (syncRes.error) {
        ctx.ui?.notify?.(`Warning: failed to persist model sync: ${syncRes.error}`, "warning");
      }
      setFooter(ctx, settings, runtime.getAttachment());
    }

    const matched = modelsRes.models.find((m) => m.id === validModelId);
    const displayName = cleanOneLine(matched?.displayName || validModelId, validModelId, MAX_LABEL_CHARS);
    const label = cleanOneLine(sessionLabel || agent.agentName || agent.agentId, agent.agentId, 60);
    postCosmosNotice(pi, ctx, `Cosmos model for ${label} set to ${displayName} (${cleanOneLine(validModelId)}).`);
  };

  const refreshAttachedSession = async (
    ctx: CosmosCommandContextLike,
    attached: CosmosAttachmentState,
    opSignal: AbortSignal,
  ): Promise<void> => {
    if (!attached.agentId) return;
    const settings = loadSettings(ctx);
    const client = await getClient(ctx, settings);
    const agent = await client.getAgent(attached.agentId, opSignal);
    if (opSignal.aborted) return;

    let expertName = attached.expertName;
    if (!expertName && agent.expertId && agent.expertId.trim().length > 0) {
      const expertRes = await client.getExpert(agent.expertId, opSignal).catch(() => undefined);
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
  };

  const detachSession = (ctx: CosmosCommandContextLike): void => {
    runtime.abortAndRotateLifecycle("detach");
    const detachEntry: CosmosAttachmentEntry = {
      version: 1,
      action: "detach",
      agentId: null,
      updatedAt: new Date().toISOString(),
    };
    const saveRes = trySaveAttachment(pi, detachEntry, runtime.onAttachment);
    if (saveRes.error && !saveRes.saved) {
      runtime.onAttachment(detachEntry);
    }
    if (saveRes.error) {
      ctx.ui?.notify?.(`Detached from Cosmos session (warning: ${saveRes.error}).`, "warning");
      return;
    }
    ctx.ui?.notify?.("Detached from Cosmos session.", "info");
  };


  const viewTranscript = async (
    ctx: CosmosCommandContextLike,
    agentId: string,
    opSignal: AbortSignal,
  ): Promise<void> => {
    const settings = loadSettings(ctx);
    const client = await getClient(ctx, settings);
    const res = await client.getMessages({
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
  };

  const flowDeps: CosmosUiFlowDeps = {
    pi,
    runtime,
    loadSettings,
    getClient,
    setFooter,
    attachSession,
    viewTranscript,
    detachSession,
    startBackgroundPoll,
    acquireAttachedTurnLock,
    releaseAttachedTurnLock,
  };


  const runSessionTagsCommand = async (
    args: string | undefined,
    ctx: CosmosCommandContextLike,
    signal?: AbortSignal,
  ): Promise<void> => {
    const opSignal = signal ?? runtime.getLifecycleSignal();
    if (!isInteractiveTuiMainSession(ctx)) {
      ctx.ui?.notify?.("Managing session tags requires an interactive TUI main session.", "warning");
      return;
    }
    const rawAgentId = args?.trim() || runtime.getAttachment()?.agentId || "";
    if (!rawAgentId) {
      ctx.ui?.notify?.("No Cosmos session specified or attached. Usage: /cosmos tags [agentId]", "warning");
      return;
    }
    const validAgentId = validateRequiredId(rawAgentId, "agentId");
    const settings = loadSettings(ctx);
    const client = await getClient(ctx, settings);
    if (typeof client.updateSessionTag !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support updating session tags.", "error");
      return;
    }
    const currentAgent = await client.getAgent(validAgentId, opSignal).catch(() => undefined);
    if (opSignal.aborted) return;
    const existingTags = currentAgent?.tags ?? [];
    const tagHint = existingTags.length > 0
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
    if (!mode || opSignal.aborted) return;

    let key: string;
    let value: string | undefined;
    if (mode === "set") {
      if (typeof ctx.ui?.input !== "function") {
        ctx.ui?.notify?.("Interactive text input is unavailable.", "warning");
        return;
      }
      const rawPair = await ctx.ui.input("Set Session Tag (key=value)", "env=staging", { signal: opSignal });
      if (rawPair === undefined || opSignal.aborted) return;
      const eqIdx = rawPair.indexOf("=");
      if (eqIdx <= 0) {
        ctx.ui?.notify?.("Tag must be formatted as key=value.", "warning");
        return;
      }
      key = validateRequiredId(rawPair.slice(0, eqIdx).trim(), "tag key");
      value = validateRequiredId(rawPair.slice(eqIdx + 1).trim(), "tag value");
    } else {
      if (typeof ctx.ui?.input !== "function") {
        ctx.ui?.notify?.("Interactive text input is unavailable.", "warning");
        return;
      }
      const rawKey = await ctx.ui.input("Delete Session Tag (key)", existingTags[0] ?? "tag-key", { signal: opSignal });
      if (rawKey === undefined || opSignal.aborted) return;
      key = validateRequiredId(rawKey.trim(), "tag key");
    }

    const isDelete = mode === "delete";
    const outcome = await runGuardedTuiOnlyMutation({
      action: isDelete ? "delete_session_tag" : "set_session_tag",
      ctx,
      getOwnerContext: runtime.getOwnerContext,
      getSessionEpoch: runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => {
        const fields: ApprovalPromptField[] = [
          { label: "Session ID", value: validAgentId, exact: true },
          { label: "Key", value: key, exact: true },
          ...(isDelete
            ? [{ label: "Action", value: "delete" }]
            : [{ label: "Value", value: value ?? "", exact: true }]),
        ];
        return buildActionApprovalPrompt(
          isDelete ? "Delete Cosmos Session Tag" : "Set Cosmos Session Tag",
          fields,
        );
      },
      execute: async () => client.updateSessionTag?.({
        agentId: validAgentId,
        key,
        ...(isDelete ? { delete: true } : { value, delete: false }),
        signal: opSignal,
      }),
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    ctx.ui?.notify?.(
      isDelete
        ? `Deleted tag "${cleanOneLine(key)}" on Cosmos session ${cleanOneLine(validAgentId)}.`
        : `Set tag "${cleanOneLine(key)}=${cleanOneLine(value, "", 80)}" on Cosmos session ${cleanOneLine(validAgentId)}.`,
      "info",
    );
  };

  const runRequestMcpCommand = async (
    args: string | undefined,
    ctx: CosmosCommandContextLike,
    signal?: AbortSignal,
  ): Promise<void> => {
    const opSignal = signal ?? runtime.getLifecycleSignal();
    if (!isInteractiveTuiMainSession(ctx)) {
      ctx.ui?.notify?.("Requesting an MCP server requires an interactive TUI main session.", "warning");
      return;
    }
    const tokens = (args?.trim() ?? "").split(/\s+/).filter((t) => t.length > 0);
    if (tokens.length > 2) {
      ctx.ui?.notify?.("Usage: /cosmos mcp-request [agentId] [mcpConfigId]", "warning");
      return;
    }
    const rawAgentId = tokens[0] ?? runtime.getAttachment()?.agentId ?? "";
    if (!rawAgentId) {
      ctx.ui?.notify?.("No Cosmos session specified or attached. Usage: /cosmos mcp-request [agentId] [mcpConfigId]", "warning");
      return;
    }
    const validAgentId = validateRequiredId(rawAgentId, "agentId");
    let rawMcpConfigId: string | undefined = tokens[1];
    if (!rawMcpConfigId) {
      if (typeof ctx.ui?.input !== "function") {
        ctx.ui?.notify?.("Interactive text input is unavailable.", "warning");
        return;
      }
      rawMcpConfigId = await ctx.ui.input("MCP Config ID", "Enter mcpConfigId…", { signal: opSignal });
      if (rawMcpConfigId === undefined || opSignal.aborted) return;
    }
    const validMcpConfigId = validateRequiredId(rawMcpConfigId.trim(), "mcpConfigId");

    const settings = loadSettings(ctx);
    const client = await getClient(ctx, settings);
    if (typeof client.requestSessionMcpServer !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support requesting session MCP servers.", "error");
      return;
    }

    const outcome = await runGuardedTuiOnlyMutation({
      action: "request_session_mcp_server",
      ctx,
      getOwnerContext: runtime.getOwnerContext,
      getSessionEpoch: runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => buildActionApprovalPrompt("Request Cosmos Session MCP Server", [
        { label: "Session ID", value: validAgentId, exact: true },
        { label: "MCP Config ID", value: validMcpConfigId, exact: true },
      ]),
      execute: async () => client.requestSessionMcpServer?.({
        agentId: validAgentId,
        mcpConfigId: validMcpConfigId,
        signal: opSignal,
      }),
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    const res = outcome.value;
    ctx.ui?.notify?.(
      `Requested MCP server ${cleanOneLine(validMcpConfigId)} for session ${cleanOneLine(validAgentId)} (status=${cleanOneLine(res?.status, "unknown")}).`,
      "info",
    );
  };

  const runRefreshGitCommand = async (
    args: string | undefined,
    ctx: CosmosCommandContextLike,
    signal?: AbortSignal,
  ): Promise<void> => {
    const opSignal = signal ?? runtime.getLifecycleSignal();
    if (!isInteractiveTuiMainSession(ctx)) {
      ctx.ui?.notify?.("Refreshing git credentials requires an interactive TUI main session.", "warning");
      return;
    }
    const settings = loadSettings(ctx);
    const client = await getClient(ctx, settings);
    if (typeof client.refreshGitCredentials !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support refreshing git credentials.", "error");
      return;
    }

    let agentId: string | undefined = args?.trim() ? validateRequiredId(args.trim(), "agentId") : undefined;
    let daemonVmId: string | undefined;
    if (!agentId) {
      const attachedId = runtime.getAttachment()?.agentId ?? undefined;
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
      if (!targetKind || opSignal.aborted) return;
      if (targetKind === "agent") {
        if (attachedId) {
          agentId = validateRequiredId(attachedId, "agentId");
        } else {
          if (typeof ctx.ui?.input !== "function") {
            ctx.ui?.notify?.("Interactive text input is unavailable.", "warning");
            return;
          }
          const raw = await ctx.ui.input("Target Session ID (agentId)", "Enter agentId…", { signal: opSignal });
          if (raw === undefined || opSignal.aborted) return;
          agentId = validateRequiredId(raw.trim(), "agentId");
        }
      } else {
        if (typeof ctx.ui?.input !== "function") {
          ctx.ui?.notify?.("Interactive text input is unavailable.", "warning");
          return;
        }
        const raw = await ctx.ui.input("Target Daemon VM ID (daemonVmId)", "Enter daemonVmId…", { signal: opSignal });
        if (raw === undefined || opSignal.aborted) return;
        daemonVmId = validateRequiredId(raw.trim(), "daemonVmId");
      }
    }

    if (Boolean(agentId) === Boolean(daemonVmId)) {
      ctx.ui?.notify?.("Must specify exactly one target: agentId or daemonVmId.", "warning");
      return;
    }

    let owner: string | undefined;
    if (typeof ctx.ui?.input === "function") {
      const rawOwner = await ctx.ui.input("GitHub owner (optional, blank for all)", "octocat", { signal: opSignal });
      if (rawOwner === undefined || opSignal.aborted) return;
      const trimmedOwner = rawOwner.trim();
      owner = trimmedOwner.length > 0 ? validateSingleLineInput(trimmedOwner, "GitHub owner") : undefined;
    }

    const skipCachePick = await pickFromList(
      ctx,
      "Git Credential Refresh Cache Option",
      [
        { label: "Use cache (default)", value: false },
        { label: "Skip cache (force refresh)", value: true },
      ],
      { noun: "options", signal: opSignal },
    );
    if (skipCachePick === undefined || opSignal.aborted) return;
    const skipCache = skipCachePick;

    const targetLabel = agentId ? `agentId=${cleanOneLine(agentId)}` : `daemonVmId=${cleanOneLine(daemonVmId)}`;
    const outcome = await runGuardedTuiOnlyMutation({
      action: "refresh_git_credentials",
      ctx,
      getOwnerContext: runtime.getOwnerContext,
      getSessionEpoch: runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => {
        const fields: ApprovalPromptField[] = [
          { label: "Host", value: "github.com" },
          agentId
            ? { label: "Session ID", value: agentId, exact: true }
            : { label: "Daemon VM ID", value: daemonVmId ?? "", exact: true },
          ...(owner ? [{ label: "Owner", value: owner, exact: true }] : []),
          { label: "Skip Cache", value: skipCache ? "yes" : "no" },
        ];
        return buildActionApprovalPrompt("Refresh Cosmos Git Credentials", fields);
      },
      execute: async () => client.refreshGitCredentials?.({
        ...(agentId ? { agentId } : { daemonVmId }),
        ...(owner ? { owner } : {}),
        skipCache,
        signal: opSignal,
      }),
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    ctx.ui?.notify?.(`Refreshed github.com credentials for ${targetLabel}.`, "info");
  };

  const showSessionActions = async (
    ctx: CosmosCommandContextLike,
    agentOrId: string | CosmosAgent | Pick<CosmosAgent, "agentId" | "agentName" | "archived">,
    opSignal: AbortSignal,
    isPinned = false,
  ): Promise<void> => {
    const agent = typeof agentOrId === "string"
      ? { agentId: agentOrId, agentName: "", archived: undefined }
      : agentOrId;
    const agentId = agent.agentId;
    const initialLabel = agent.agentName || agentId;
    const canMutate = isInteractiveTuiMainSession(ctx);
    const options: Array<CosmosListItem<"transcript" | "workers" | "attach" | "subagent" | "send" | "model" | "rename" | "tags" | "mcp_request" | "refresh_git" | "archive_toggle" | "pin_toggle" | "delete">> = [
      { label: "View transcript", value: "transcript" },
      { label: "View worker sessions", value: "workers" },
      { label: "Attach to this OMP branch", value: "attach" },
      ...(canMutate ? [
        { label: "Open as OMP subagent (agent://)", value: "subagent" as const },
        { label: "Send follow-up message", value: "send" as const },
        { label: "Change model", value: "model" as const },
        { label: "Rename session", value: "rename" as const },
        { label: "Manage tags", value: "tags" as const },
        { label: "Request MCP server", value: "mcp_request" as const },
        { label: "Refresh git credentials", value: "refresh_git" as const },
        { label: agent.archived ? "Unarchive session" : "Archive session", value: "archive_toggle" as const },
        { label: isPinned ? "Unpin session" : "Pin session", value: "pin_toggle" as const },
        { label: "Delete session", description: "DESTRUCTIVE — requires one-shot approval", value: "delete" as const },
      ] : []),
    ];
    const action = await pickFromList(
      ctx,
      `Cosmos Session ${cleanOneLine(agentId, agentId, 40)}`,
      options,
      { noun: "actions", signal: opSignal, filterThreshold: Number.POSITIVE_INFINITY },
    );
    if (!action || opSignal.aborted) return;
    if (action === "transcript") {
      await viewTranscript(ctx, agentId, opSignal);
      return;
    }
    if (action === "workers") {
      await runViewWorkerSessions(flowDeps, ctx, agentId, opSignal, initialLabel);
      return;
    }
    if (action === "attach") {
      await attachSession(ctx, agentId, opSignal);
      return;
    }
    if (action === "subagent") {
      const settings = loadSettings(ctx);
      const client = await getClient(ctx, settings);
      const fullAgent = typeof agentOrId !== "string" && "status" in agentOrId
        ? agentOrId
        : await client.getAgent(agentId, opSignal);
      if (opSignal.aborted) return;
      await runOpenAsSubagent(fullAgent, { deps: flowDeps, ctx, opSignal, client, settings });
      return;
    }
    if (action === "model") {
      await runChangeModel(ctx, agentId, undefined, opSignal, initialLabel);
      return;
    }
    if (action === "rename") {
      await runRenameSession(flowDeps, ctx, agentId, undefined, opSignal, agent.agentName || undefined);
      return;
    }
    if (action === "tags") {
      await runSessionTagsCommand(agentId, ctx, opSignal);
      return;
    }
    if (action === "mcp_request") {
      await runRequestMcpCommand(agentId, ctx, opSignal);
      return;
    }
    if (action === "refresh_git") {
      await runRefreshGitCommand(agentId, ctx, opSignal);
      return;
    }
    if (action === "archive_toggle") {
      await runArchiveSession(flowDeps, ctx, agentId, !agent.archived, opSignal);
      return;
    }
    if (action === "pin_toggle") {
      await runPinSession(flowDeps, ctx, agentId, !isPinned, opSignal);
      return;
    }
    if (action === "delete") {
      await runDeleteSession(flowDeps, ctx, agentId, opSignal, agent);
      return;
    }
    await runSendFollowUp(ctx, agentId, opSignal, initialLabel);
  };

  const browseSessions = async (
    ctx: CosmosCommandContextLike,
    filter: string | undefined,
    opSignal: AbortSignal,
    opts: BrowseSessionsOptions = {},
  ): Promise<void> => {
    const settings = loadSettings(ctx);
    const spaceId = resolveUiSpaceId(settings, runtime);
    const client = await getClient(ctx, settings);
    const includeArchived = opts.includeArchived === true;
    let expertId = opts.expertId;
    let searchFilter = filter?.trim() || undefined;
    const pinnedIds = await loadPinnedSessionIds(client, opSignal);
    if (opSignal.aborted) return;

    if (!expertId && searchFilter) {
      try {
        const experts = await loadAllExperts(client, spaceId, opSignal);
        if (opSignal.aborted) return;
        const matched = experts.find((expert) => expert.slug === searchFilter || expert.expertId === searchFilter);
        if (matched) {
          expertId = matched.expertId;
          searchFilter = undefined;
        }
      } catch {
        // Fall back to searchQuery when Expert lookup fails.
      }
    }

    const fetchSessionsPage = async (
      query: string | undefined,
      cursor: string | undefined,
      signal: AbortSignal,
    ): Promise<{ items: CosmosListItem<CosmosAgent>[]; next?: string }> => {
      const res = await client.listAgents({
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
          counts = await client.batchGetMessageCounts(res.agents.map((agent) => agent.agentId), signal);
        } catch {
          counts = {};
        }
      }
      const orderedAgents = [...res.agents].sort((a, b) => {
        const aPinned = pinnedIds.has(a.agentId) ? 0 : 1;
        const bPinned = pinnedIds.has(b.agentId) ? 0 : 1;
        return aPinned - bPinned;
      });
      const next = res.hasMore && res.nextPageToken ? res.nextPageToken : undefined;
      return {
        items: orderedAgents.map((agent) =>
          formatSessionListItem(agent, counts[agent.agentId], pinnedIds.has(agent.agentId)),
        ),
        ...(next ? { next } : {}),
      };
    };

    const titleParts = ["Cosmos Sessions"];
    if (expertId) titleParts.push(`expert:${cleanOneLine(expertId, expertId, 24)}`);
    if (includeArchived) titleParts.push("incl. archived");
    const title = titleParts.join(" · ");

    let picked: CosmosAgent | undefined;
    if (typeof ctx.ui?.searchSelect === "function") {
      picked = await ctx.ui.searchSelect<CosmosAgent>(
        cleanOneLine(title, "Cosmos Sessions", MAX_LABEL_CHARS),
        {
          noun: "sessions",
          placeholder: "Search sessions…",
          minQueryLength: 0,
          search: async (query, cursor, signal) => {
            const page = await fetchSessionsPage(query.trim(), cursor, signal);
            return {
              items: page.items.map(toPickerItem),
              ...(page.next ? { next: page.next } : {}),
            };
          },
        },
        { signal: opSignal },
      );
    }

    if (typeof ctx.ui?.searchSelect !== "function") {
      type FallbackChoice = { kind: "agent"; agent: CosmosAgent } | { kind: "more" };
      const accumulated: CosmosListItem<FallbackChoice>[] = [];
      const seenTokens = new Set<string>();
      let cursor: string | undefined;
      for (;;) {
        const page = await fetchSessionsPage(undefined, cursor, opSignal);
        if (opSignal.aborted) return;
        for (const item of page.items) {
          accumulated.push({ ...item, value: { kind: "agent", agent: item.value } });
        }
        const canLoadMore = Boolean(page.next && !seenTokens.has(page.next));
        const options = canLoadMore
          ? [...accumulated, { label: "Load more sessions…", value: { kind: "more" as const } }]
          : accumulated;
        if (options.length === 0) {
          ctx.ui?.notify?.("No sessions found.", "info");
          return;
        }
        const choice = await pickFromList(ctx, title, options, {
          noun: "sessions",
          filterThreshold: Number.POSITIVE_INFINITY,
          signal: opSignal,
        });
        if (!choice || opSignal.aborted) return;
        if (choice.kind === "agent") {
          picked = choice.agent;
          break;
        }
        if (!page.next || seenTokens.has(page.next)) break;
        seenTokens.add(page.next);
        cursor = page.next;
      }
    }

    if (!picked || opSignal.aborted) return;
    await showSessionActions(ctx, picked, opSignal, pinnedIds.has(picked.agentId));
  };

  const promptSessionFilters = async (
    ctx: CosmosCommandContextLike,
    opSignal: AbortSignal,
  ): Promise<void> => {
    const mode = await pickFromList(
      ctx,
      "Filter Cloud Sessions",
      [
        { label: "Include archived sessions", description: "Browse active and archived sessions", value: "archived" as const },
        { label: "Filter by Expert", description: "Pick an Expert to filter its sessions", value: "expert" as const },
        { label: "Filter by Expert (include archived)", description: "Pick an Expert including archived sessions", value: "expert_archived" as const },
      ],
      { noun: "filters", signal: opSignal },
    );
    if (!mode || opSignal.aborted) return;
    const includeArchived = mode === "archived" || mode === "expert_archived";
    if (mode === "archived") {
      await browseSessions(ctx, undefined, opSignal, { includeArchived: true });
      return;
    }
    const settings = loadSettings(ctx);
    const spaceId = resolveUiSpaceId(settings, runtime);
    const client = await getClient(ctx, settings);
    const experts = await loadAllExperts(client, spaceId, opSignal);
    if (opSignal.aborted) return;
    const pickedExpert = await pickFromList(
      ctx,
      "Filter Sessions by Expert",
      experts.map(formatExpertListItem),
      { noun: "experts", signal: opSignal },
    );
    if (!pickedExpert || opSignal.aborted) return;
    await browseSessions(ctx, undefined, opSignal, { includeArchived, expertId: pickedExpert.expertId });
  };


  return {
    flowDeps,
    runSendFollowUp,
    attachSession,
    runChangeModel,
    refreshAttachedSession,
    detachSession,
    viewTranscript,
    showSessionActions,
    browseSessions,
    promptSessionFilters,
    runSessionTagsCommand,
    runRequestMcpCommand,
    runRefreshGitCommand,
  };
}
