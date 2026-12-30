/**
 * @module cosmos/subagent
 * Native OMP `agent://<id>` subagent lifecycle bridge.
 * Uses only type-only `@oh-my-pi/*` imports (zero runtime facade or `@oh-my-pi/*` runtime imports).
 */

import { createHash } from "node:crypto";
import type {
  AssistantMessage,
  TextContent,
  ThinkingContent,
  ToolCall,
  ToolResultMessage,
} from "@oh-my-pi/pi-ai";
import type {
  ExtensionAgentIncomingMessage,
  ExtensionAgentMessage,
  ExtensionAgentRunContext,
  ExtensionAgentSpec,
  ExtensionAgentStarted,
  ExtensionContext,
} from "@oh-my-pi/pi-coding-agent";
import {
  CosmosApiError,
  MAX_AGENT_NAME_CHARS,
  sanitizeErrorSnippet,
  scrubSecretStrings,
  type CosmosTransport,
} from "./client-core.ts";
import { getMessages, listWorkerSessions, sendMessage } from "./client/agents.ts";
import { getExpert } from "./client/experts.ts";
import {
  DEFAULT_TRANSCRIPT_MAX_CHARS_PER_BLOCK,
  buildActionApprovalPrompt,
  cleanOneLine,
  clipBlock,
  clipTextToBudget,
  formatSessionTranscript,
  neutralizeUntrustedMarkers,
  sanitizeBlock,
  type ApprovalPromptField,
} from "./format.ts";
import {
  isInteractiveTuiMainSession,
  requestOneShotApproval,
  type CosmosExtensionContextLike,
} from "./guards.ts";
import { buildExpertLaunchDisclosureFields } from "./mutations/types.ts";
import { pollAgentUntilSettled } from "./poller.ts";
import type { CosmosSettings } from "./settings.ts";
import { combineSignals, formatErrorMessage, neutralizeText } from "./tools-shared.ts";
import {
  isRecord,
  type CosmosAgent,
  type CosmosAgentStatus,
  type CosmosContentBlock,
  type CosmosExpert,
  type CosmosMessage,
  type CosmosPollResult,
  type CosmosRoutingTarget,
  type CosmosSubagentHandleInfo,
} from "./types.ts";

/** Fixed message poll window size, independent of `settings.defaultListLimit` (which may be as low as 5). */
export const SUBAGENT_POLL_MESSAGE_LIMIT = 100;
const SUBAGENT_OMISSION_NOTICE = `[messages omitted to fit ${SUBAGENT_POLL_MESSAGE_LIMIT}-message poll window]`;
const SUBAGENT_MAX_RETRYABLE_ERRORS = 5;
const MID_TURN_IDLE_POLLS = 3;
const PEER_MESSAGE_ACTION_LABEL = "Cosmos Subagent Peer Message";
const MAX_SUBAGENT_NAME_CHARS = 32;
const SUBAGENT_SUMMARY_MAX_MESSAGES = 50;
const MAX_WORKER_FOOTER_LINKS = 20;
const MAX_TOOL_ARG_DEPTH = 16;
const MAX_TOOL_ID_CHARS = 120;
const TOOL_ID_HASH_SUFFIX_LEN = 8;
const TRUNCATED_ARRAY_MARKER = "... [truncated]";
const TRUNCATED_FIELD_RESERVE = ',"_truncated":true'.length;
const WORKER_ID_RE = /^[A-Za-z0-9._:@-]{1,128}$/;
const SETTLED_STATUS_MAP: Readonly<Partial<Record<CosmosAgentStatus, true>>> = {
  IDLE: true,
  COMPLETED: true,
  WAITING_FOR_INPUT: true,
  TERMINATED: true,
};

export type CosmosExtensionAgentIncomingMessage = ExtensionAgentIncomingMessage;

export type CosmosExtensionAssistantBlock = TextContent | ThinkingContent | ToolCall;

export type CosmosExtensionAssistantMessage = AssistantMessage;

export type CosmosExtensionToolResultMessage = ToolResultMessage;

export type CosmosExtensionAgentMessage = ExtensionAgentMessage;

export type CosmosExtensionAgentRunContext = ExtensionAgentRunContext;

export type CosmosExtensionAgentSpec = ExtensionAgentSpec;

export type CosmosExtensionAgentStarted = ExtensionAgentStarted;

export interface CosmosStartAgentContextLike
  extends CosmosExtensionContextLike, Partial<Pick<ExtensionContext, "startAgent">> {}

export interface ConvertCosmosMessagesOptions {
  seenIds: Set<string>;
  status: CosmosAgentStatus;
  model?: string;
  toolNameByCallId: Map<string, string>;
  transcriptMaxCharsPerBlock?: number;
}

const ZERO_USAGE: CosmosExtensionAssistantMessage["usage"] = Object.freeze({
  input: 0,
  output: 0,
  cacheRead: 0,
  cacheWrite: 0,
  totalTokens: 0,
  cost: Object.freeze({ input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 }),
});

function messageDedupKey(msg: CosmosMessage): string {
  if (msg.id.length > 0) return msg.id;
  const payload = msg.blocks.length > 0 ? JSON.stringify(msg.blocks) : msg.text;
  const hash = createHash("sha256").update(payload).digest("hex");
  return `${msg.role}:${msg.createdAt ?? ""}:${hash}`;
}

function parseTimestamp(createdAt: string | undefined): number {
  if (!createdAt) return 0;
  const parsed = Date.parse(createdAt);
  return Number.isFinite(parsed) ? parsed : 0;
}

function sanitizeAndClipText(text: string, maxChars: number): string {
  return clipTextToBudget(neutralizeText(text), maxChars).text;
}

interface JsonBudget {
  remaining: number;
  truncated: boolean;
}

function shortIdHash(raw: string): string {
  return createHash("sha256").update(raw).digest("hex").slice(0, TOOL_ID_HASH_SUFFIX_LEN);
}

// Append a deterministic hash whenever cleaning or clipping altered the ID so long shared-prefix IDs stay distinct.
function cleanToolId(rawId: string): string {
  const cleaned = neutralizeText(cleanOneLine(rawId, "", MAX_TOOL_ID_CHARS));
  if (cleaned === rawId) return cleaned;
  const maxPrefix = Math.max(0, MAX_TOOL_ID_CHARS - TOOL_ID_HASH_SUFFIX_LEN - 1);
  return `${cleaned.slice(0, maxPrefix)}-${shortIdHash(rawId)}`;
}

function clipJsonStringToBudget(text: string, budget: JsonBudget): string | undefined {
  const safe = neutralizeText(text);
  const fullLen = JSON.stringify(safe).length;
  if (fullLen <= budget.remaining) {
    budget.remaining -= fullLen;
    return safe;
  }
  budget.truncated = true;
  if (budget.remaining < 2) return undefined;
  let candidate = clipTextToBudget(safe, budget.remaining - 2).text;
  while (candidate.length > 0 && JSON.stringify(candidate).length > budget.remaining) {
    candidate = candidate.slice(0, Math.floor(candidate.length * 0.75));
  }
  budget.remaining = Math.max(0, budget.remaining - JSON.stringify(candidate).length);
  return candidate;
}

function uniqueObjectKey(out: Record<string, unknown>, baseKey: string, rawKey: string): string {
  if (!Object.prototype.hasOwnProperty.call(out, baseKey)) return baseKey;
  const hash = shortIdHash(rawKey);
  let candidate = `${baseKey}#${hash}`;
  let n = 2;
  while (Object.prototype.hasOwnProperty.call(out, candidate)) {
    candidate = `${baseKey}#${hash}-${n++}`;
  }
  return candidate;
}

function sanitizeAndClipJsonValue(value: unknown, budget: JsonBudget, depth = 0): unknown {
  if (typeof value === "string") {
    return clipJsonStringToBudget(value, budget);
  }
  if (value === null || typeof value !== "object") {
    const encodedLen = (JSON.stringify(value) ?? "null").length;
    if (encodedLen > budget.remaining) {
      budget.truncated = true;
      return undefined;
    }
    budget.remaining -= encodedLen;
    return value;
  }
  if (depth >= MAX_TOOL_ARG_DEPTH) {
    budget.truncated = true;
    const markerLen = JSON.stringify("[truncated]").length;
    if (markerLen <= budget.remaining) {
      budget.remaining -= markerLen;
      return "[truncated]";
    }
    return undefined;
  }
  if (Array.isArray(value)) {
    if (budget.remaining < 2) {
      budget.truncated = true;
      return undefined;
    }
    budget.remaining -= 2; // "[]"
    const arr: unknown[] = [];
    for (let i = 0; i < value.length; i++) {
      const sepCost = arr.length > 0 ? 1 : 0;
      if (budget.remaining <= sepCost) {
        budget.truncated = true;
        break;
      }
      budget.remaining -= sepCost;
      const before = budget.remaining;
      const item = sanitizeAndClipJsonValue(value[i], budget, depth + 1);
      if (item === undefined) {
        budget.remaining = before + sepCost;
        budget.truncated = true;
        break;
      }
      arr.push(item);
      if (budget.truncated) break;
    }
    if (budget.truncated) {
      const markerCost = JSON.stringify(TRUNCATED_ARRAY_MARKER).length + (arr.length > 0 ? 1 : 0);
      if (budget.remaining >= markerCost) {
        budget.remaining -= markerCost;
        arr.push(TRUNCATED_ARRAY_MARKER);
      }
    }
    return arr;
  }
  if (isRecord(value)) {
    if (budget.remaining < 2) {
      budget.truncated = true;
      return undefined;
    }
    budget.remaining -= 2; // "{}"
    const out: Record<string, unknown> = {};
    let count = 0;
    for (const [rawKey, entry] of Object.entries(value)) {
      const sepCost = count > 0 ? 1 : 0;
      // Need room for separator + ":" + minimal key '""' (2) + minimal value (1).
      if (budget.remaining < sepCost + 4) {
        budget.truncated = true;
        break;
      }
      const cleanKey = neutralizeText(rawKey);
      const maxKeyEncoded = budget.remaining - sepCost - 2; // leave room for ":" and at least 1 value char
      let safeKey = cleanKey;
      if (JSON.stringify(safeKey).length > maxKeyEncoded) {
        budget.truncated = true;
        safeKey = clipTextToBudget(cleanKey, Math.max(0, maxKeyEncoded - 2)).text;
        while (safeKey.length > 0 && JSON.stringify(safeKey).length > maxKeyEncoded) {
          safeKey = safeKey.slice(0, Math.floor(safeKey.length * 0.75));
        }
      }
      safeKey = uniqueObjectKey(out, safeKey, rawKey);
      const entryOverhead = sepCost + JSON.stringify(safeKey).length + 1;
      if (entryOverhead >= budget.remaining) {
        budget.truncated = true;
        break;
      }
      const before = budget.remaining;
      budget.remaining -= entryOverhead;
      const sanitizedEntry = sanitizeAndClipJsonValue(entry, budget, depth + 1);
      if (sanitizedEntry === undefined) {
        budget.remaining = before;
        budget.truncated = true;
        break;
      }
      Object.defineProperty(out, safeKey, {
        value: sanitizedEntry,
        enumerable: true,
        writable: true,
        configurable: true,
      });
      count++;
      if (budget.truncated) break;
    }
    return out;
  }
  return value;
}

const RAW_WRAPPER_OVERHEAD = '{"_raw":}'.length;

function pickTruncatedMarkerKey(parsed: Record<string, unknown>): string {
  const occupied = new Set<string>();
  for (const rawKey of Object.keys(parsed)) {
    const base = neutralizeText(rawKey);
    if (!occupied.has(base)) {
      occupied.add(base);
    } else {
      const hash = shortIdHash(rawKey);
      let candidate = `${base}#${hash}`;
      let n = 2;
      while (occupied.has(candidate)) {
        candidate = `${base}#${hash}-${n++}`;
      }
      occupied.add(candidate);
    }
  }
  if (!occupied.has("_truncated")) return "_truncated";
  const markerHash = shortIdHash("_truncated\0marker");
  let candidate = `_truncated#${markerHash}`;
  let n = 2;
  while (occupied.has(candidate)) {
    candidate = `_truncated#${markerHash}-${n++}`;
  }
  return candidate;
}

function buildRawToolArgs(inputJson: string, maxChars: number): Record<string, unknown> {
  const safe = neutralizeText(inputJson);
  if (JSON.stringify(safe).length <= Math.max(0, maxChars - RAW_WRAPPER_OVERHEAD)) {
    return { _raw: safe };
  }
  const truncRemaining = maxChars - RAW_WRAPPER_OVERHEAD - TRUNCATED_FIELD_RESERVE;
  if (truncRemaining >= 2) {
    const budget: JsonBudget = { remaining: truncRemaining, truncated: true };
    const raw = clipJsonStringToBudget(safe, budget);
    if (raw !== undefined) return { _raw: raw, _truncated: true };
  }
  return maxChars >= TRUNCATED_FIELD_RESERVE + 1 ? { _truncated: true } : {};
}

// Parse raw JSON before clipping so valid payloads keep structure and \u001b escapes are sanitized after decode.
function parseToolCallArguments(inputJson: string, maxChars: number): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(inputJson);
  } catch {
    return buildRawToolArgs(inputJson, maxChars);
  }
  if (!isRecord(parsed)) return buildRawToolArgs(inputJson, maxChars);

  const truncKey = pickTruncatedMarkerKey(parsed);
  const truncEntryLen = `,${JSON.stringify(truncKey)}:true`.length;
  const reserve = maxChars >= truncEntryLen + 4 ? truncEntryLen : 0;
  const budget: JsonBudget = { remaining: Math.max(0, maxChars - reserve), truncated: false };
  const result = sanitizeAndClipJsonValue(parsed, budget);
  if (!isRecord(result)) {
    return maxChars >= TRUNCATED_FIELD_RESERVE + 1 ? { _truncated: true } : {};
  }
  if (budget.truncated) {
    const finalKey = Object.prototype.hasOwnProperty.call(result, truncKey)
      ? uniqueObjectKey(result, "_truncated", "_truncated\0marker")
      : truncKey;
    const finalEntryLen = `,${JSON.stringify(finalKey)}:true`.length;
    if (JSON.stringify(result).length + finalEntryLen <= maxChars) {
      Object.defineProperty(result, finalKey, {
        value: true,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return result;
}

function sanitizeAndClipBlock(
  block: CosmosContentBlock,
  maxChars: number,
): CosmosContentBlock | null {
  const sanitized = sanitizeBlock(block, true, true);
  if (!sanitized) return null;
  return clipBlock(sanitized, maxChars)?.block ?? null;
}

function formatExternalEvent(
  block: Extract<CosmosContentBlock, { kind: "external_event" }>,
): string {
  return `[external_event] ${block.source}/${block.eventType}: ${block.summary}`;
}

function toToolResultMessage(
  block: Extract<CosmosContentBlock, { kind: "tool_result" }>,
  rawToolUseId: string,
  toolNameByCallId: ReadonlyMap<string, string>,
  timestamp: number,
): CosmosExtensionToolResultMessage {
  const toolCallId = rawToolUseId.length > 0 ? cleanToolId(rawToolUseId) : "";
  return {
    role: "toolResult",
    toolCallId,
    toolName: toolNameByCallId.get(toolCallId) ?? "cosmos_tool",
    content: [{ type: "text", text: block.content }],
    isError: block.isError,
    timestamp,
  };
}

function convertUserMessage(
  msg: CosmosMessage,
  maxCharsPerBlock: number,
  toolNameByCallId: ReadonlyMap<string, string>,
  timestamp: number,
): CosmosExtensionAgentMessage[] {
  const parts: string[] = [];
  const toolResults: CosmosExtensionToolResultMessage[] = [];
  for (const block of msg.blocks) {
    const clean = sanitizeAndClipBlock(block, maxCharsPerBlock);
    if (!clean) continue;
    if (clean.kind === "text") {
      if (clean.text.length > 0) parts.push(clean.text);
      continue;
    }
    if (clean.kind === "external_event") {
      parts.push(formatExternalEvent(clean));
      continue;
    }
    if (clean.kind === "tool_result" && block.kind === "tool_result") {
      toolResults.push(toToolResultMessage(clean, block.toolUseId, toolNameByCallId, timestamp));
    }
  }
  const out: CosmosExtensionAgentMessage[] = [...toolResults];
  const content =
    msg.blocks.length > 0 ? parts.join("\n\n") : sanitizeAndClipText(msg.text, maxCharsPerBlock);
  if (content.length > 0) {
    out.push({ role: "user", content, timestamp });
  }
  return out;
}

function convertAssistantMessage(
  msg: CosmosMessage,
  model: string,
  maxCharsPerBlock: number,
  toolNameByCallId: Map<string, string>,
  timestamp: number,
): CosmosExtensionAgentMessage[] {
  const content: CosmosExtensionAssistantBlock[] = [];
  const toolResults: CosmosExtensionToolResultMessage[] = [];
  let hasToolCalls = false;

  for (const block of msg.blocks) {
    if (block.kind === "tool_use") {
      const sanitizedMeta = sanitizeBlock({ ...block, inputJson: "" }, true, true);
      if (!sanitizedMeta || sanitizedMeta.kind !== "tool_use") continue;
      const toolName = sanitizedMeta.toolName || "cosmos_tool";
      const toolUseId = block.toolUseId.length > 0 ? cleanToolId(block.toolUseId) : "";
      if (toolUseId.length > 0) toolNameByCallId.set(toolUseId, toolName);
      content.push({
        type: "toolCall",
        id: toolUseId,
        name: toolName,
        arguments: parseToolCallArguments(block.inputJson, maxCharsPerBlock),
      });
      hasToolCalls = true;
      continue;
    }
    const clean = sanitizeAndClipBlock(block, maxCharsPerBlock);
    if (!clean) continue;
    if (clean.kind === "text") content.push({ type: "text", text: clean.text });
    else if (clean.kind === "thinking") content.push({ type: "thinking", thinking: clean.content });
    else if (clean.kind === "tool_result" && block.kind === "tool_result") {
      toolResults.push(toToolResultMessage(clean, block.toolUseId, toolNameByCallId, timestamp));
    } else if (clean.kind === "external_event") {
      content.push({ type: "text", text: formatExternalEvent(clean) });
    }
  }

  if (content.length === 0 && msg.text.length > 0) {
    const fallbackText = sanitizeAndClipText(msg.text, maxCharsPerBlock);
    if (fallbackText.length > 0) content.push({ type: "text", text: fallbackText });
  }
  const out: CosmosExtensionAgentMessage[] = [];
  if (content.length > 0) {
    out.push({
      role: "assistant",
      content,
      api: "augment-chat",
      provider: "augment",
      model,
      usage: ZERO_USAGE,
      stopReason: hasToolCalls ? "toolUse" : "stop",
      timestamp,
    });
  }
  out.push(...toolResults);
  return out;
}

function convertToolMessage(
  msg: CosmosMessage,
  maxCharsPerBlock: number,
  toolNameByCallId: ReadonlyMap<string, string>,
  timestamp: number,
): CosmosExtensionToolResultMessage[] {
  const out: CosmosExtensionToolResultMessage[] = [];
  for (const block of msg.blocks) {
    if (block.kind !== "tool_result") continue;
    const clean = sanitizeAndClipBlock(block, maxCharsPerBlock);
    if (!clean || clean.kind !== "tool_result") continue;
    out.push(toToolResultMessage(clean, block.toolUseId, toolNameByCallId, timestamp));
  }
  return out;
}

/**
 * Converts Cosmos messages into OMP `ExtensionAgentMessage` entries, deduplicating by ID/hash
 * via `opts.seenIds` and holding back the newest assistant message while `PROCESSING` so partial
 * replies are not emitted twice.
 */
export function convertCosmosMessagesToExtensionMessages(
  messages: readonly CosmosMessage[],
  opts: ConvertCosmosMessagesOptions,
): CosmosExtensionAgentMessage[] {
  const rawMax = opts.transcriptMaxCharsPerBlock;
  const maxCharsPerBlock =
    rawMax !== undefined && Number.isFinite(rawMax)
      ? Math.max(1, Math.floor(rawMax))
      : DEFAULT_TRANSCRIPT_MAX_CHARS_PER_BLOCK;
  const lastMessage = messages[messages.length - 1];
  const holdBackIndex =
    opts.status === "PROCESSING" &&
    lastMessage !== undefined &&
    lastMessage.role.toLowerCase() === "assistant"
      ? messages.length - 1
      : -1;
  const out: CosmosExtensionAgentMessage[] = [];
  const model = opts.model || "cosmos";

  for (let i = 0; i < messages.length; i++) {
    if (i === holdBackIndex) continue;
    const msg = messages[i];
    if (!msg) continue;
    const key = messageDedupKey(msg);
    if (opts.seenIds.has(key)) continue;
    opts.seenIds.add(key);

    const role = msg.role.toLowerCase();
    const timestamp = parseTimestamp(msg.createdAt);
    if (role === "user")
      out.push(...convertUserMessage(msg, maxCharsPerBlock, opts.toolNameByCallId, timestamp));
    else if (role === "assistant")
      out.push(
        ...convertAssistantMessage(msg, model, maxCharsPerBlock, opts.toolNameByCallId, timestamp),
      );
    else if (role === "tool")
      out.push(...convertToolMessage(msg, maxCharsPerBlock, opts.toolNameByCallId, timestamp));
  }

  return out;
}

/** Active subagent metadata paired with its OMP {@link CosmosExtensionAgentStarted} handle. */
export interface CosmosSubagentTrackerEntry {
  info: CosmosSubagentHandleInfo;
  started: CosmosExtensionAgentStarted;
}

/** Tracks active Cosmos subagent handles for lookup, status updates, and idempotent teardown. */
export class CosmosSubagentTracker {
  readonly #entries = new Map<string, CosmosSubagentTrackerEntry>();

  register(info: CosmosSubagentHandleInfo, started: CosmosExtensionAgentStarted): void {
    this.#entries.set(started.id, { info, started });
  }

  remove(id: string): void {
    this.#entries.delete(id);
  }

  list(): CosmosSubagentTrackerEntry[] {
    return [...this.#entries.values()];
  }

  getByAgentId(agentId: string): CosmosSubagentTrackerEntry | undefined {
    for (const entry of this.#entries.values()) {
      if (entry.info.agentId === agentId) return entry;
    }
    return undefined;
  }

  updateStatus(id: string, status: CosmosAgentStatus): void {
    const entry = this.#entries.get(id);
    if (entry) {
      entry.info = { ...entry.info, status };
    }
  }

  async closeAll(): Promise<void> {
    const entries = [...this.#entries.values()];
    this.#entries.clear();
    await Promise.all(
      entries.map(async (entry) => {
        try {
          await entry.started.close();
        } catch {
          // Idempotent teardown: individual close errors must not abort remaining handles.
        }
      }),
    );
  }
}

/** Configuration for launching or attaching a native OMP subagent via {@link startCosmosSubagent}. */
export interface StartCosmosSubagentOptions {
  mode: "launch" | "attach";
  agent: CosmosAgent;
  expertName?: string;
  transport: CosmosTransport;
  settings: CosmosSettings;
  hasInitialMessage?: boolean;
  getOwnerContext: () => CosmosStartAgentContextLike | undefined;
  getSessionEpoch: () => number;
  getLifecycleSignal?: () => AbortSignal | undefined;
  tracker?: CosmosSubagentTracker;
  onAgentUpdate?: (agent: CosmosAgent) => void;
}

/** Outcome of {@link startCosmosSubagent}; `sessionChanged: true` indicates the owning session epoch changed during startup. */
export type StartCosmosSubagentResult =
  | { supported: true; started: CosmosExtensionAgentStarted; info: CosmosSubagentHandleInfo }
  | { supported: false; reason: string; sessionChanged?: true };

function deriveSubagentName(agent: CosmosAgent, expertName?: string): string {
  const raw = agent.agentName || expertName || agent.agentId;
  const slug = raw
    .trim()
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^[-._]+|[-._]+$/g, "")
    .slice(0, MAX_SUBAGENT_NAME_CHARS)
    .replace(/[-._]+$/g, "");
  return slug.length > 0 ? slug : "cosmos-agent";
}

interface PendingMidTurnSend {
  text: string;
  priorSameTextCount: number;
}

function getUserMessageText(msg: CosmosMessage): string {
  if (msg.blocks.length === 0) return msg.text.trim();
  const parts: string[] = [];
  for (const block of msg.blocks) {
    if (block.kind === "text" && block.text.length > 0) parts.push(block.text);
  }
  return parts.join("\n\n").trim();
}

function countMatchingUserText(messages: readonly CosmosMessage[], target: string): number {
  let count = 0;
  for (const msg of messages) {
    if (msg.role.toLowerCase() === "user" && getUserMessageText(msg) === target) {
      count += 1;
    }
  }
  return count;
}

function hasReplyToPendingSteer(
  messages: readonly CosmosMessage[],
  pending: PendingMidTurnSend,
): boolean {
  const target = pending.text.trim();
  if (target.length === 0) return false;
  let seenMatches = 0;
  let echoIdx = -1;
  for (let i = 0; i < messages.length; i++) {
    const msg = messages[i];
    if (!msg || msg.role.toLowerCase() !== "user") continue;
    if (getUserMessageText(msg) !== target) continue;
    seenMatches += 1;
    if (seenMatches === pending.priorSameTextCount + 1) {
      echoIdx = i;
      break;
    }
  }
  if (echoIdx === -1) return false;
  for (let i = echoIdx + 1; i < messages.length; i++) {
    if (messages[i]?.role.toLowerCase() === "assistant") return true;
  }
  return false;
}

function formatSubagentActivity(status: CosmosAgentStatus): string {
  return `Cosmos: ${status}`;
}

function wrapSubagentError(err: unknown): unknown {
  return err instanceof CosmosApiError ? new Error(formatErrorMessage(err)) : err;
}

interface SubagentState {
  readonly opts: StartCosmosSubagentOptions;
  readonly originEpoch: number;
  readonly isAttachedTerminated: boolean;
  readonly pollIntervalMs: number;
  readonly seenIds: Set<string>;
  readonly toolNameByCallId: Map<string, string>;
  readonly allKnownMessageIds: Set<string>;
  readonly observedUserMessageKeys: Set<string>;
  readonly midTurnInFlight: Set<Promise<void>>;
  readonly expectedEchoCounts: Map<string, number>;
  currentAgent: CosmosAgent;
  latestMessages: CosmosMessage[];
  started: CosmosExtensionAgentStarted | undefined;
  permanentlyClosed: boolean;
  closeScheduled: boolean;
  turnActive: boolean;
  activeTurnId: number;
  activeTurnSignal: AbortSignal | undefined;
  pendingMidTurnSend: PendingMidTurnSend | null;
  messagesTruncated: boolean;
}

function decrementExpectedEcho(
  expectedEchoCounts: Map<string, number>,
  normalizedText: string,
): void {
  const pending = expectedEchoCounts.get(normalizedText);
  if (pending === undefined) return;
  if (pending <= 1) expectedEchoCounts.delete(normalizedText);
  else expectedEchoCounts.set(normalizedText, pending - 1);
}

function isSessionStale(state: SubagentState): boolean {
  return state.opts.getSessionEpoch() !== state.originEpoch;
}

function recordObservedMessages(state: SubagentState, messages: readonly CosmosMessage[]): void {
  for (const msg of messages) {
    if (msg.role.toLowerCase() === "user") {
      const key = messageDedupKey(msg);
      if (!state.observedUserMessageKeys.has(key)) {
        state.observedUserMessageKeys.add(key);
        decrementExpectedEcho(state.expectedEchoCounts, getUserMessageText(msg));
      }
    }
    if (msg.id.length > 0) state.allKnownMessageIds.add(msg.id);
  }
  if (messages.length > 0) state.latestMessages = [...messages];
}

function markPermanentlyClosed(state: SubagentState, turnId?: string): void {
  state.permanentlyClosed = true;
  const id = state.started?.id ?? turnId;
  if (id) state.opts.tracker?.remove(id);
}

// Invariant: markPermanentlyClosed runs synchronously so admission rejects immediately,
// while handle.close() is deferred via setImmediate so <id>.md persists before close cancels the turn.
function scheduleClose(state: SubagentState, turnId?: string): void {
  markPermanentlyClosed(state, turnId);
  if (state.closeScheduled) return;
  state.closeScheduled = true;
  setImmediate(() => {
    const handle = state.started;
    if (!handle) return;
    state.opts.tracker?.remove(handle.id);
    void handle.close().catch(() => {});
  });
}

function appendConverted(
  state: SubagentState,
  turn: CosmosExtensionAgentRunContext,
  messages: readonly CosmosMessage[],
  status: CosmosAgentStatus,
): void {
  const converted = convertCosmosMessagesToExtensionMessages(messages, {
    seenIds: state.seenIds,
    status,
    model: state.currentAgent.model,
    toolNameByCallId: state.toolNameByCallId,
    transcriptMaxCharsPerBlock: state.opts.settings.transcriptMaxCharsPerBlock,
  });
  if (converted.length > 0) turn.append(converted);
}

function setSubagentStatus(state: SubagentState, status: CosmosAgentStatus): void {
  if (status === state.currentAgent.status) return;
  state.currentAgent = { ...state.currentAgent, status };
  state.opts.onAgentUpdate?.(state.currentAgent);
  if (state.started) state.opts.tracker?.updateStatus(state.started.id, status);
}

async function drainMidTurn(state: SubagentState): Promise<void> {
  while (state.midTurnInFlight.size > 0) {
    await Promise.allSettled([...state.midTurnInFlight]);
  }
}

function formatUnknownStateCutoffError(
  pollResult: CosmosPollResult,
  messagesTruncated: boolean,
): Error {
  const details: string[] = [];
  if (pollResult.vmStatus) {
    const cleaned = neutralizeUntrustedMarkers(
      cleanOneLine(scrubSecretStrings(pollResult.vmStatus), "", 120),
    );
    if (cleaned) details.push(`vmStatus=${cleaned}`);
  }
  if (pollResult.vmErrorMessage) {
    const cleaned = neutralizeUntrustedMarkers(
      cleanOneLine(scrubSecretStrings(pollResult.vmErrorMessage), "", 500),
    );
    if (cleaned) details.push(cleaned);
  }
  const suffix = details.length > 0 ? `: ${details.join(" — ")}` : ".";
  const omission = messagesTruncated ? `\n\n${SUBAGENT_OMISSION_NOTICE}` : "";
  return new Error(
    `Cosmos subagent stopped after repeated UNKNOWN status responses${suffix}${omission}`,
  );
}

function buildPeerMessageApprovalPrompt(
  agent: CosmosAgent,
  expert: CosmosExpert | undefined,
  incoming: CosmosExtensionAgentIncomingMessage,
) {
  const hasBoundExpertId = Boolean(agent.expertId && agent.expertId.trim().length > 0);
  if (hasBoundExpertId && !expert) {
    throw new Error(
      `Cannot format peer message approval prompt: session is bound to Expert ${agent.expertId} but Expert details were not provided.`,
    );
  }
  const routingTarget: CosmosRoutingTarget | undefined = agent.daemonPoolId
    ? { poolId: agent.daemonPoolId }
    : agent.daemonId
      ? { daemonVmId: agent.daemonId }
      : undefined;
  const fields: ApprovalPromptField[] = [
    { label: "Sender", value: incoming.from || "unknown", kind: "exact" },
  ];
  if (!expert) {
    fields.push({ label: "Bound Expert", value: "none (standalone cloud session)" });
  }
  fields.push({ label: "Target Session ID", value: agent.agentId, kind: "exact" });
  if (agent.agentName) {
    fields.push({
      label: "Session Name",
      value: cleanOneLine(agent.agentName, "(unnamed)", MAX_AGENT_NAME_CHARS),
    });
  }
  if (expert) {
    fields.push(
      ...buildExpertLaunchDisclosureFields(expert, {
        expertId: expert.expertId,
        spaceId: agent.spaceId,
        routingTarget,
      }),
    );
  } else {
    fields.push({
      label: "Effective Space",
      value: agent.spaceId ? cleanOneLine(agent.spaceId) : "default (unpinned)",
    });
    const target = [
      `env=${agent.executionEnvironment ? cleanOneLine(agent.executionEnvironment) : "unknown"}`,
      `pool=${cleanOneLine(agent.daemonPoolId, "unknown")}`,
      `daemon=${cleanOneLine(agent.daemonId, "unknown")}`,
      `environmentId=${cleanOneLine(agent.environmentId, "unknown")}`,
    ].join(", ");
    fields.push({ label: "Effective Target", value: target });
  }
  fields.push({ label: "Message", value: incoming.text, kind: "payload" });
  return buildActionApprovalPrompt(PEER_MESSAGE_ACTION_LABEL, fields);
}

async function formatSubagentSummary(
  messages: readonly CosmosMessage[],
  settings: CosmosSettings,
  transport: CosmosTransport,
  agentId: string,
  signal: AbortSignal | undefined,
  messagesTruncated: boolean,
): Promise<string> {
  const base = formatSessionTranscript(messages, {
    maxMessages: SUBAGENT_SUMMARY_MAX_MESSAGES,
    maxCharsPerBlock: settings.transcriptMaxCharsPerBlock,
    includeThinking: false,
    includeToolBlocks: true,
  }).formatted;
  const omissionNotice = messagesTruncated ? `\n\n${SUBAGENT_OMISSION_NOTICE}` : "";
  const summaryBase = `${base}${omissionNotice}`;

  try {
    const workersRes = await listWorkerSessions(transport, agentId, { signal });
    const links = workersRes.workers
      .map((worker) => worker.agentId.trim())
      .filter((id) => WORKER_ID_RE.test(id))
      .slice(0, MAX_WORKER_FOOTER_LINKS)
      .map((id) => `- cosmos:session/${id}`);
    if (links.length === 0) return summaryBase;
    const omittedCount = Math.max(0, workersRes.workers.length - links.length);
    const tail =
      workersRes.truncated || omittedCount > 0 ? "\n- (additional worker sessions omitted)" : "";
    return `${summaryBase}\n\nChild worker sessions:\n${links.join("\n")}${tail}`;
  } catch {
    return summaryBase;
  }
}

async function authorizePeerMessage(
  state: SubagentState,
  incoming: CosmosExtensionAgentIncomingMessage,
  liveCtx: CosmosStartAgentContextLike,
  sendSignal: AbortSignal | undefined,
  isStaleMidTurn: () => boolean,
): Promise<void> {
  let expert: CosmosExpert | undefined;
  const expertId = state.currentAgent.expertId?.trim();
  if (expertId) {
    try {
      expert = await getExpert(state.opts.transport, expertId, sendSignal);
    } catch (err) {
      if (isSessionStale(state) || isStaleMidTurn()) {
        throw new Error("turn ended; retry", { cause: err });
      }
      throw err;
    }
  }
  if (isSessionStale(state) || isStaleMidTurn()) {
    throw new Error("turn ended; retry");
  }
  const prompt = buildPeerMessageApprovalPrompt(state.currentAgent, expert, incoming);
  const approval = await requestOneShotApproval(liveCtx, prompt, sendSignal);
  // Check epoch/turn state before denial so mid-approval settles or switches surface a retryable error.
  if (isSessionStale(state) || isStaleMidTurn()) {
    throw new Error("turn ended; retry");
  }
  if (!approval.approved) {
    throw new Error("Cosmos subagent message denied.");
  }
  const postCtx = state.opts.getOwnerContext();
  if (!isInteractiveTuiMainSession(postCtx) || isSessionStale(state)) {
    throw new Error(
      "Blocked Cosmos subagent message: interactive TUI main session is no longer active.",
    );
  }
}

async function sendAuthorizedMessage(
  state: SubagentState,
  incoming: CosmosExtensionAgentIncomingMessage,
  phase: "onMessage" | "onFollowUp",
  turnSignal?: AbortSignal,
  messageTurnId?: number,
): Promise<void> {
  if (incoming.broadcast === true) return;
  if (state.permanentlyClosed) {
    throw new Error("Cosmos subagent is closed; message rejected.");
  }
  const isStaleMidTurn = (): boolean =>
    phase === "onMessage" && (!state.turnActive || messageTurnId !== state.activeTurnId);

  if (isSessionStale(state)) {
    throw new Error(
      phase === "onMessage"
        ? "turn ended; retry"
        : "Cosmos subagent session changed; message rejected.",
    );
  }
  const liveCtx = state.opts.getOwnerContext();
  if (!liveCtx || !isInteractiveTuiMainSession(liveCtx)) {
    throw new Error(
      "Blocked Cosmos subagent message: requires an active interactive TUI main session.",
    );
  }
  if (isStaleMidTurn()) {
    throw new Error("turn ended; retry");
  }

  const sendSignal = combineSignals(
    state.opts.getLifecycleSignal?.(),
    turnSignal ?? state.activeTurnSignal,
  );
  if (!incoming.operator) {
    await authorizePeerMessage(state, incoming, liveCtx, sendSignal, isStaleMidTurn);
  }
  if (state.permanentlyClosed) {
    throw new Error("Cosmos subagent is closed; message rejected.");
  }
  if (isStaleMidTurn()) {
    throw new Error("turn ended; retry");
  }

  const previousPending = state.pendingMidTurnSend;
  const trimmedText = incoming.text.trim();
  const knownSameText = countMatchingUserText(state.latestMessages, trimmedText);
  const pendingEchoCount = state.expectedEchoCounts.get(trimmedText) ?? 0;
  const priorSameTextCount = knownSameText + pendingEchoCount;
  state.expectedEchoCounts.set(trimmedText, pendingEchoCount + 1);
  const preSendSnapshot: PendingMidTurnSend | null =
    phase === "onMessage" ? { text: incoming.text, priorSameTextCount } : null;
  if (preSendSnapshot) state.pendingMidTurnSend = preSendSnapshot;

  let sendTask: Promise<void> | undefined;
  try {
    sendTask = sendMessage(state.opts.transport, {
      agentId: state.currentAgent.agentId,
      message: incoming.text,
      signal: sendSignal,
    });
    if (phase === "onMessage") state.midTurnInFlight.add(sendTask);
    await sendTask;
  } catch (err) {
    decrementExpectedEcho(state.expectedEchoCounts, trimmedText);
    if (preSendSnapshot && state.pendingMidTurnSend === preSendSnapshot) {
      state.pendingMidTurnSend = previousPending;
    }
    throw err;
  } finally {
    if (phase === "onMessage" && sendTask) state.midTurnInFlight.delete(sendTask);
  }
}

function checkTurnInterrupted(
  state: SubagentState,
  turn: CosmosExtensionAgentRunContext,
): string | undefined {
  if (turn.isShutdown()) {
    markPermanentlyClosed(state, turn.id);
    return "";
  }
  if (turn.signal.aborted || isSessionStale(state)) {
    markPermanentlyClosed(state, turn.id);
    return "Cosmos subagent poll canceled (remote session remains active).";
  }
  return undefined;
}

async function runSubagentPoll(
  state: SubagentState,
  turn: CosmosExtensionAgentRunContext,
  turnController: AbortController,
  baseline: ReadonlySet<string>,
  maxIdleWithoutProgressPolls?: number,
): Promise<{ earlyExit?: string; shouldClose?: true }> {
  const pollSignal = AbortSignal.any([turn.signal, turnController.signal]);
  // Omit timeoutMs so poller runs in unbounded-deadline mode guarded by unknownStateCutoff, epoch & turn signals.
  const pollResult = await pollAgentUntilSettled({
    transport: state.opts.transport,
    agentId: state.currentAgent.agentId,
    previousMessageIds: baseline,
    pollIntervalMs: state.pollIntervalMs,
    maxConsecutiveRetryableErrors: SUBAGENT_MAX_RETRYABLE_ERRORS,
    maxIdleWithoutProgressPolls,
    messageLimit: SUBAGENT_POLL_MESSAGE_LIMIT,
    signal: pollSignal,
    onProgress: (event) => {
      if (isSessionStale(state)) {
        turnController.abort("session switched");
        return;
      }
      recordObservedMessages(state, event.messages);
      setSubagentStatus(state, event.status);
      appendConverted(state, turn, event.messages, event.status);
      turn.setActivity(formatSubagentActivity(event.status));
    },
  });

  if (!isSessionStale(state)) {
    if (pollResult.messagesTruncated) state.messagesTruncated = true;
    recordObservedMessages(state, pollResult.messages);
    setSubagentStatus(state, pollResult.status);
    appendConverted(state, turn, pollResult.messages, pollResult.status);
    turn.setActivity(formatSubagentActivity(pollResult.status));
  }

  if (turn.isShutdown()) {
    markPermanentlyClosed(state, turn.id);
    return { earlyExit: "" };
  }
  if (pollResult.aborted || turn.signal.aborted || isSessionStale(state)) {
    markPermanentlyClosed(state, turn.id);
    return { earlyExit: "Cosmos subagent poll canceled (remote session remains active)." };
  }
  if (pollResult.unknownStateCutoff) {
    throw formatUnknownStateCutoffError(pollResult, state.messagesTruncated);
  }
  if (pollResult.timedOut) {
    throw new Error("Cosmos subagent poll timed out.");
  }
  if (pollResult.status === "TERMINATED") {
    state.turnActive = false;
    const summary = await formatSubagentSummary(
      state.latestMessages,
      state.opts.settings,
      state.opts.transport,
      state.currentAgent.agentId,
      turn.signal,
      state.messagesTruncated,
    );
    return { earlyExit: summary, shouldClose: true };
  }
  return {};
}

async function executeSubagentTurn(
  state: SubagentState,
  turn: CosmosExtensionAgentRunContext,
  baseline: ReadonlySet<string>,
  initialMaxIdlePolls?: number,
): Promise<string> {
  const turnId = ++state.activeTurnId;
  const turnAbort = new AbortController();
  state.turnActive = true;
  state.activeTurnSignal = combineSignals(turn.signal, turnAbort.signal);
  let shouldClose = false;
  try {
    const initial = await runSubagentPoll(state, turn, turnAbort, baseline, initialMaxIdlePolls);
    if (initial.earlyExit !== undefined) {
      shouldClose = initial.shouldClose === true;
      return initial.earlyExit;
    }

    await drainMidTurn(state);
    const interrupted = checkTurnInterrupted(state, turn);
    if (interrupted !== undefined) return interrupted;

    while (state.pendingMidTurnSend !== null) {
      const pending = state.pendingMidTurnSend;
      state.pendingMidTurnSend = null;
      if (hasReplyToPendingSteer(state.latestMessages, pending)) {
        await drainMidTurn(state);
        continue;
      }
      const repoll = await runSubagentPoll(
        state,
        turn,
        turnAbort,
        new Set(state.allKnownMessageIds),
        MID_TURN_IDLE_POLLS,
      );
      if (repoll.earlyExit !== undefined) {
        shouldClose = repoll.shouldClose === true;
        return repoll.earlyExit;
      }
      await drainMidTurn(state);
      const repollInterrupted = checkTurnInterrupted(state, turn);
      if (repollInterrupted !== undefined) return repollInterrupted;
    }

    state.turnActive = false;
    if (!turnAbort.signal.aborted) turnAbort.abort(new Error("turn ended; retry"));
    return await formatSubagentSummary(
      state.latestMessages,
      state.opts.settings,
      state.opts.transport,
      state.currentAgent.agentId,
      turn.signal,
      state.messagesTruncated,
    );
  } finally {
    // Close admission, clear residual echoes, and drain sends before returning or scheduling close.
    state.turnActive = false;
    state.activeTurnSignal = undefined;
    state.pendingMidTurnSend = null;
    state.expectedEchoCounts.clear();
    if (!turnAbort.signal.aborted) turnAbort.abort(new Error("turn ended; retry"));
    if (turnId === state.activeTurnId) await drainMidTurn(state);
    if (shouldClose) scheduleClose(state, turn.id);
  }
}

async function bootstrapAttachMode(
  state: SubagentState,
  turn: CosmosExtensionAgentRunContext,
): Promise<string | undefined> {
  try {
    const res = await getMessages(state.opts.transport, {
      agentId: state.currentAgent.agentId,
      limit: SUBAGENT_POLL_MESSAGE_LIMIT,
      signal: turn.signal,
    });
    const postFetchInterrupted = checkTurnInterrupted(state, turn);
    if (postFetchInterrupted !== undefined) return postFetchInterrupted;
    if (res.hasNext || res.hasNewer) state.messagesTruncated = true;
    recordObservedMessages(state, res.messages);
    if (res.agentStatus && res.agentStatus !== "UNKNOWN") {
      setSubagentStatus(state, res.agentStatus);
    }
  } catch (err) {
    const interrupted = checkTurnInterrupted(state, turn);
    if (interrupted !== undefined) return interrupted;
    throw err;
  }
  appendConverted(state, turn, state.latestMessages, state.currentAgent.status);
  turn.setActivity(formatSubagentActivity(state.currentAgent.status));
  if (!SETTLED_STATUS_MAP[state.currentAgent.status]) return undefined;

  const isTerminated = state.currentAgent.status === "TERMINATED";
  const summary = await formatSubagentSummary(
    state.latestMessages,
    state.opts.settings,
    state.opts.transport,
    state.currentAgent.agentId,
    turn.signal,
    state.messagesTruncated,
  );
  const postSummaryInterrupted = checkTurnInterrupted(state, turn);
  if (postSummaryInterrupted !== undefined) return postSummaryInterrupted;
  if (isTerminated) {
    markPermanentlyClosed(state, turn.id);
    if (!state.isAttachedTerminated) scheduleClose(state, turn.id);
  }
  return summary;
}

async function bootstrapSubagentRun(
  state: SubagentState,
  turn: CosmosExtensionAgentRunContext,
): Promise<string> {
  if (state.opts.mode === "attach") {
    const earlySummary = await bootstrapAttachMode(state, turn);
    if (earlySummary !== undefined) return earlySummary;
  }

  const shouldCapFirstTurnIdle =
    (state.opts.mode === "launch" && state.opts.hasInitialMessage === false) ||
    (state.opts.mode === "attach" && state.latestMessages.length === 0);
  return await executeSubagentTurn(
    state,
    turn,
    new Set(),
    shouldCapFirstTurnIdle ? MID_TURN_IDLE_POLLS : undefined,
  );
}

function createSubagentState(opts: StartCosmosSubagentOptions): SubagentState {
  return {
    opts,
    originEpoch: opts.getSessionEpoch(),
    isAttachedTerminated: opts.mode === "attach" && opts.agent.status === "TERMINATED",
    pollIntervalMs: Math.max(1_000, opts.settings.pollIntervalSeconds * 1_000),
    seenIds: new Set<string>(),
    toolNameByCallId: new Map<string, string>(),
    allKnownMessageIds: new Set<string>(),
    observedUserMessageKeys: new Set<string>(),
    midTurnInFlight: new Set<Promise<void>>(),
    expectedEchoCounts: new Map<string, number>(),
    currentAgent: opts.agent,
    latestMessages: [],
    started: undefined,
    permanentlyClosed: false,
    closeScheduled: false,
    turnActive: false,
    activeTurnId: 0,
    activeTurnSignal: undefined,
    pendingMidTurnSend: null,
    messagesTruncated: false,
  };
}

function createSubagentHandlers(state: SubagentState): {
  onMessage: (incoming: CosmosExtensionAgentIncomingMessage) => Promise<void>;
  onFollowUp: (
    incoming: CosmosExtensionAgentIncomingMessage,
    turn: CosmosExtensionAgentRunContext,
  ) => Promise<string>;
  run: (turn: CosmosExtensionAgentRunContext) => Promise<string>;
} {
  const onMessage = async (incoming: CosmosExtensionAgentIncomingMessage): Promise<void> => {
    if (incoming.broadcast === true) return;
    try {
      await sendAuthorizedMessage(state, incoming, "onMessage", undefined, state.activeTurnId);
    } catch (err) {
      throw wrapSubagentError(err);
    }
  };

  const onFollowUp = async (
    incoming: CosmosExtensionAgentIncomingMessage,
    turn: CosmosExtensionAgentRunContext,
  ): Promise<string> => {
    try {
      if (incoming.broadcast === true) return "";
      const baseline = new Set(state.allKnownMessageIds);
      await sendAuthorizedMessage(state, incoming, "onFollowUp", turn.signal);
      state.messagesTruncated = false;
      return await executeSubagentTurn(state, turn, baseline);
    } catch (err) {
      throw wrapSubagentError(err);
    } finally {
      if (turn.signal.aborted) markPermanentlyClosed(state, turn.id);
    }
  };

  const run = async (turn: CosmosExtensionAgentRunContext): Promise<string> => {
    try {
      return await bootstrapSubagentRun(state, turn);
    } catch (err) {
      throw wrapSubagentError(err);
    } finally {
      if (turn.signal.aborted) markPermanentlyClosed(state, turn.id);
    }
  };

  return { onMessage, onFollowUp, run };
}

/**
 * Starts or attaches a native OMP `agent://<id>` subagent handle backed by a Cosmos cloud session.
 * Returns `{ supported: false, reason }` when outside an interactive TUI main session or when
 * `ctx.startAgent` is unavailable.
 */
export async function startCosmosSubagent(
  opts: StartCosmosSubagentOptions,
): Promise<StartCosmosSubagentResult> {
  const ownerCtx = opts.getOwnerContext();
  if (!isInteractiveTuiMainSession(ownerCtx)) {
    return {
      supported: false,
      reason: "Cosmos subagent bridge requires an interactive TUI main session.",
    };
  }
  const startAgent = ownerCtx?.startAgent;
  if (typeof startAgent !== "function") {
    return {
      supported: false,
      reason: "OMP ctx.startAgent is unavailable in this runtime.",
    };
  }

  const subagentName = deriveSubagentName(opts.agent, opts.expertName);
  const description = cleanOneLine(
    opts.expertName
      ? `Cosmos ${opts.expertName}: ${opts.agent.agentName}`
      : `Cosmos session ${opts.agent.agentName || opts.agent.agentId}`,
    "Cosmos cloud session",
    120,
  );
  const state = createSubagentState(opts);
  const { onMessage, onFollowUp, run } = createSubagentHandlers(state);

  // Omit spec.task so Cosmos message echoes remain the sole source of user turns.
  const spec: CosmosExtensionAgentSpec = {
    name: subagentName,
    agent: "cosmos",
    description,
    model: opts.agent.model,
    recordOperatorMessages: false,
    ...(state.isAttachedTerminated ? {} : { onMessage, onFollowUp }),
  };

  let started: CosmosExtensionAgentStarted;
  try {
    started = await startAgent(spec, run);
  } catch (err) {
    return {
      supported: false,
      reason:
        sanitizeErrorSnippet(err instanceof Error ? err.message : String(err)) ||
        "Failed to start subagent.",
    };
  }

  if (isSessionStale(state)) {
    state.permanentlyClosed = true;
    void started.close().catch(() => {});
    return {
      supported: false,
      reason: "Session changed while starting subagent.",
      sessionChanged: true,
    };
  }

  state.started = started;
  const info: CosmosSubagentHandleInfo = {
    id: started.id,
    jobId: started.jobId,
    agentId: state.currentAgent.agentId,
    name: subagentName,
    ...(state.currentAgent.expertId ? { expertId: state.currentAgent.expertId } : {}),
    status: state.currentAgent.status,
    startedAt: new Date().toISOString(),
  };
  if (!state.permanentlyClosed && !state.isAttachedTerminated) {
    opts.tracker?.register(info, started);
  }

  return { supported: true, started, info };
}
