// Native OMP agent://<id> subagent lifecycle bridge (zero runtime facade or @oh-my-pi/* imports).

import { createHash } from "node:crypto";
import { CosmosApiError, sanitizeErrorSnippet } from "./client-core.ts";
import {
  DEFAULT_TRANSCRIPT_MAX_CHARS_PER_BLOCK,
  cleanOneLine,
  clipBlock,
  clipTextToBudget,
  formatApprovalPrompt,
  formatSessionTranscript,
  sanitizeBlock,
} from "./format.ts";
import {
  isInteractiveTuiMainSession,
  requestOneShotApproval,
  type CosmosExtensionContextLike,
} from "./guards.ts";
import { pollAgentUntilSettled } from "./poller.ts";
import type { CosmosSettings } from "./settings.ts";
import { combineSignals, formatErrorMessage, neutralizeText, type CosmosClientLike } from "./tools-shared.ts";
import {
  isRecord,
  type CosmosAgent,
  type CosmosAgentStatus,
  type CosmosContentBlock,
  type CosmosExpert,
  type CosmosMessage,
  type CosmosSubagentHandleInfo,
} from "./types.ts";

const SUBAGENT_POLL_TIMEOUT_MS = 2_147_483_647;
const SUBAGENT_MAX_RETRYABLE_ERRORS = 5;
const MID_TURN_IDLE_POLLS = 3;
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

export interface CosmosExtensionAgentIncomingMessage {
  from: string;
  text: string;
  operator?: true;
  broadcast?: true;
}

export interface CosmosExtensionUserMessage {
  role: "user";
  content: string;
  timestamp: number;
}

export type CosmosExtensionAssistantBlock =
  | { type: "text"; text: string }
  | { type: "thinking"; thinking: string }
  | { type: "toolCall"; id: string; name: string; arguments: Record<string, unknown> };

export interface CosmosExtensionAssistantMessage {
  role: "assistant";
  content: CosmosExtensionAssistantBlock[];
  api: "augment-chat";
  provider: "augment";
  model: string;
  usage: {
    input: 0;
    output: 0;
    cacheRead: 0;
    cacheWrite: 0;
    totalTokens: 0;
    cost: { input: 0; output: 0; cacheRead: 0; cacheWrite: 0; total: 0 };
  };
  stopReason: "stop" | "toolUse";
  timestamp: number;
}

export interface CosmosExtensionToolResultMessage {
  role: "toolResult";
  toolCallId: string;
  toolName: string;
  content: Array<{ type: "text"; text: string }>;
  isError: boolean;
  timestamp: number;
}

export type CosmosExtensionAgentMessage =
  | CosmosExtensionUserMessage
  | CosmosExtensionAssistantMessage
  | CosmosExtensionToolResultMessage;

export interface CosmosExtensionAgentRunContext {
  id: string;
  jobId: string;
  signal: AbortSignal;
  isShutdown(): boolean;
  append(messages: CosmosExtensionAgentMessage | readonly CosmosExtensionAgentMessage[]): void;
  setActivity(text: string): void;
}

export interface CosmosExtensionAgentSpec {
  name?: string;
  agent?: string;
  description?: string;
  task?: string;
  model?: string;
  onMessage?(message: CosmosExtensionAgentIncomingMessage): void | Promise<void>;
  onFollowUp?(
    message: CosmosExtensionAgentIncomingMessage,
    turn: CosmosExtensionAgentRunContext,
  ): Promise<string>;
  recordOperatorMessages?: boolean;
}

export interface CosmosExtensionAgentStarted {
  id: string;
  jobId: string;
  close(): Promise<void>;
}

export interface CosmosStartAgentContextLike extends CosmosExtensionContextLike {
  startAgent?: (
    spec: CosmosExtensionAgentSpec,
    run: (turn: CosmosExtensionAgentRunContext) => Promise<string>,
  ) => Promise<CosmosExtensionAgentStarted> | CosmosExtensionAgentStarted;
}

export interface ConvertCosmosMessagesOptions {
  seenIds: Set<string>;
  status: CosmosAgentStatus;
  model?: string;
  toolNameByCallId: Map<string, string>;
  transcriptMaxCharsPerBlock?: number;
}

function makeZeroUsage(): CosmosExtensionAssistantMessage["usage"] {
  return {
    input: 0,
    output: 0,
    cacheRead: 0,
    cacheWrite: 0,
    totalTokens: 0,
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
  };
}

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
  try {
    const parsed: unknown = JSON.parse(inputJson);
    if (isRecord(parsed)) {
      const truncKey = pickTruncatedMarkerKey(parsed);
      const truncEntryLen = `,${JSON.stringify(truncKey)}:true`.length;
      const reserve = maxChars >= truncEntryLen + 4 ? truncEntryLen : 0;
      const budget: JsonBudget = { remaining: Math.max(0, maxChars - reserve), truncated: false };
      const result = sanitizeAndClipJsonValue(parsed, budget);
      if (isRecord(result)) {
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
      return maxChars >= TRUNCATED_FIELD_RESERVE + 1 ? { _truncated: true } : {};
    }
    return buildRawToolArgs(inputJson, maxChars);
  } catch {
    return buildRawToolArgs(inputJson, maxChars);
  }
}

function sanitizeAndClipBlock(block: CosmosContentBlock, maxChars: number): CosmosContentBlock | null {
  const sanitized = sanitizeBlock(block, true, true);
  if (!sanitized) return null;
  return clipBlock(sanitized, maxChars)?.block ?? null;
}

function formatExternalEvent(block: Extract<CosmosContentBlock, { kind: "external_event" }>): string {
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

// Converts Cosmos messages into OMP ExtensionAgentMessage entries, deduplicating by ID/hash and
// holding back the newest assistant message while PROCESSING so partial replies never emit twice.
export function convertCosmosMessagesToExtensionMessages(
  messages: readonly CosmosMessage[],
  opts: ConvertCosmosMessagesOptions,
): CosmosExtensionAgentMessage[] {
  const rawMax = opts.transcriptMaxCharsPerBlock;
  const maxCharsPerBlock = rawMax !== undefined && Number.isFinite(rawMax)
    ? Math.max(1, Math.floor(rawMax))
    : DEFAULT_TRANSCRIPT_MAX_CHARS_PER_BLOCK;
  const holdBackIndex =
    opts.status === "PROCESSING" &&
    messages.length > 0 &&
    messages[messages.length - 1].role.toLowerCase() === "assistant"
      ? messages.length - 1
      : -1;
  const out: CosmosExtensionAgentMessage[] = [];
  const model = opts.model || "cosmos";

  for (let i = 0; i < messages.length; i++) {
    if (i === holdBackIndex) continue;
    const msg = messages[i];
    const key = messageDedupKey(msg);
    if (opts.seenIds.has(key)) continue;
    opts.seenIds.add(key);

    const role = msg.role.toLowerCase();
    const timestamp = parseTimestamp(msg.createdAt);

    if (role === "user") {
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
          toolResults.push(toToolResultMessage(clean, block.toolUseId, opts.toolNameByCallId, timestamp));
        }
      }
      out.push(...toolResults);
      const content = msg.blocks.length > 0
        ? parts.join("\n\n")
        : sanitizeAndClipText(msg.text, maxCharsPerBlock);
      if (content.length > 0) {
        out.push({ role: "user", content, timestamp });
      }
      continue;
    }

    if (role === "assistant") {
      const content: CosmosExtensionAssistantBlock[] = [];
      const toolResults: CosmosExtensionToolResultMessage[] = [];
      let hasToolCalls = false;

      for (const block of msg.blocks) {
        if (block.kind === "tool_use") {
          const sanitizedMeta = sanitizeBlock({ ...block, inputJson: "" }, true, true);
          if (!sanitizedMeta || sanitizedMeta.kind !== "tool_use") continue;
          const toolName = sanitizedMeta.toolName || "cosmos_tool";
          const toolUseId = block.toolUseId.length > 0 ? cleanToolId(block.toolUseId) : "";
          if (toolUseId.length > 0) {
            opts.toolNameByCallId.set(toolUseId, toolName);
          }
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
        if (clean.kind === "text") {
          content.push({ type: "text", text: clean.text });
          continue;
        }
        if (clean.kind === "thinking") {
          content.push({ type: "thinking", thinking: clean.content });
          continue;
        }
        if (clean.kind === "tool_result" && block.kind === "tool_result") {
          toolResults.push(toToolResultMessage(clean, block.toolUseId, opts.toolNameByCallId, timestamp));
          continue;
        }
        if (clean.kind === "external_event") {
          content.push({ type: "text", text: formatExternalEvent(clean) });
        }
      }

      if (content.length === 0 && msg.text.length > 0) {
        const fallbackText = sanitizeAndClipText(msg.text, maxCharsPerBlock);
        if (fallbackText.length > 0) {
          content.push({ type: "text", text: fallbackText });
        }
      }
      if (content.length > 0) {
        out.push({
          role: "assistant",
          content,
          api: "augment-chat",
          provider: "augment",
          model,
          usage: makeZeroUsage(),
          stopReason: hasToolCalls ? "toolUse" : "stop",
          timestamp,
        });
      }
      out.push(...toolResults);
      continue;
    }

    if (role === "tool") {
      for (const block of msg.blocks) {
        if (block.kind !== "tool_result") continue;
        const clean = sanitizeAndClipBlock(block, maxCharsPerBlock);
        if (!clean || clean.kind !== "tool_result") continue;
        out.push(toToolResultMessage(clean, block.toolUseId, opts.toolNameByCallId, timestamp));
      }
    }
  }

  return out;
}

export interface CosmosSubagentTrackerEntry {
  info: CosmosSubagentHandleInfo;
  started: CosmosExtensionAgentStarted;
}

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

export interface StartCosmosSubagentOptions {
  mode: "launch" | "attach";
  agent: CosmosAgent;
  expertName?: string;
  client: CosmosClientLike;
  settings: CosmosSettings;
  initialMessages?: readonly CosmosMessage[];
  previousMessageIds?: ReadonlySet<string>;
  hasInitialMessage?: boolean;
  getOwnerContext: () => CosmosStartAgentContextLike | undefined;
  getSessionEpoch: () => number;
  getLifecycleSignal?: () => AbortSignal | undefined;
  tracker?: CosmosSubagentTracker;
  onAgentUpdate?: (agent: CosmosAgent) => void;
}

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
    if (msg.role.toLowerCase() !== "user") continue;
    if (getUserMessageText(msg) !== target) continue;
    seenMatches += 1;
    if (seenMatches === pending.priorSameTextCount + 1) {
      echoIdx = i;
      break;
    }
  }
  if (echoIdx === -1) return false;
  for (let i = echoIdx + 1; i < messages.length; i++) {
    if (messages[i].role.toLowerCase() === "assistant") return true;
  }
  return false;
}

function formatSubagentActivity(status: CosmosAgentStatus): string {
  return `Cosmos: ${status}`;
}

function wrapSubagentError(err: unknown): unknown {
  return err instanceof CosmosApiError ? new Error(formatErrorMessage(err)) : err;
}

async function formatSubagentSummary(
  messages: readonly CosmosMessage[],
  settings: CosmosSettings,
  client: CosmosClientLike,
  agentId: string,
  signal: AbortSignal | undefined,
): Promise<string> {
  const base = formatSessionTranscript(messages, {
    maxMessages: SUBAGENT_SUMMARY_MAX_MESSAGES,
    maxCharsPerBlock: settings.transcriptMaxCharsPerBlock,
    includeThinking: false,
    includeToolBlocks: true,
  }).formatted;

  if (typeof client.listWorkerSessions !== "function") {
    return base;
  }
  try {
    const workersRes = await client.listWorkerSessions(agentId, { signal });
    const links = workersRes.workers
      .map((worker) => worker.agentId.trim())
      .filter((id) => WORKER_ID_RE.test(id))
      .slice(0, MAX_WORKER_FOOTER_LINKS)
      .map((id) => `- cosmos:session/${id}`);
    if (links.length === 0) return base;
    const omittedCount = Math.max(0, workersRes.workers.length - links.length);
    const tail = workersRes.truncated || omittedCount > 0 ? "\n- (additional worker sessions omitted)" : "";
    return `${base}\n\nChild worker sessions:\n${links.join("\n")}${tail}`;
  } catch {
    return base;
  }
}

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

  const originEpoch = opts.getSessionEpoch();
  const subagentName = deriveSubagentName(opts.agent, opts.expertName);
  const description = cleanOneLine(
    opts.expertName
      ? `Cosmos ${opts.expertName}: ${opts.agent.agentName}`
      : `Cosmos session ${opts.agent.agentName || opts.agent.agentId}`,
    "Cosmos cloud session",
    120,
  );
  const isAttachedTerminated = opts.mode === "attach" && opts.agent.status === "TERMINATED";
  const pollIntervalMs = Math.max(1_000, opts.settings.pollIntervalSeconds * 1_000);

  let currentAgent: CosmosAgent = opts.agent;
  const seenIds = new Set<string>();
  const toolNameByCallId = new Map<string, string>();
  const allKnownMessageIds = new Set<string>(opts.previousMessageIds ?? []);
  let latestMessages: CosmosMessage[] = opts.initialMessages ? [...opts.initialMessages] : [];
  let startedRef: CosmosExtensionAgentStarted | undefined;
  let permanentlyClosed = false;
  let closeScheduled = false;
  let turnActive = false;
  let activeTurnId = 0;
  let activeTurnSignal: AbortSignal | undefined;
  const midTurnInFlight = new Set<Promise<void>>();
  const expectedEchoCounts = new Map<string, number>();
  let pendingMidTurnSend: PendingMidTurnSend | null = null;

  const recordKnownMessages = (messages: readonly CosmosMessage[]): void => {
    if (messages.length > 0) {
      latestMessages = [...messages];
    }
    for (const msg of messages) {
      if (msg.id.length > 0) allKnownMessageIds.add(msg.id);
    }
  };

  const markPermanentlyClosed = (turnId?: string): void => {
    permanentlyClosed = true;
    const id = startedRef?.id ?? turnId;
    if (id) opts.tracker?.remove(id);
  };

  const appendConverted = (
    turn: CosmosExtensionAgentRunContext,
    messages: readonly CosmosMessage[],
    status: CosmosAgentStatus,
  ): void => {
    const converted = convertCosmosMessagesToExtensionMessages(messages, {
      seenIds,
      status,
      model: currentAgent.model,
      toolNameByCallId,
      transcriptMaxCharsPerBlock: opts.settings.transcriptMaxCharsPerBlock,
    });
    if (converted.length > 0) {
      turn.append(converted);
    }
  };

  const setStatus = (status: CosmosAgentStatus): void => {
    if (status === currentAgent.status) return;
    currentAgent = { ...currentAgent, status };
    opts.onAgentUpdate?.(currentAgent);
    if (startedRef) {
      opts.tracker?.updateStatus(startedRef.id, status);
    }
  };

  // Deferred via setImmediate so started.close() never cancels the active turn before <id>.md persists.
  const scheduleClose = (turnId?: string): void => {
    markPermanentlyClosed(turnId);
    if (closeScheduled) return;
    closeScheduled = true;
    setImmediate(() => {
      const handle = startedRef;
      if (!handle) return;
      opts.tracker?.remove(handle.id);
      void handle.close().catch(() => {});
    });
  };

  const drainMidTurn = async (): Promise<void> => {
    while (midTurnInFlight.size > 0) {
      await Promise.allSettled([...midTurnInFlight]);
    }
  };

  const sendAuthorizedMessage = async (
    incoming: CosmosExtensionAgentIncomingMessage,
    phase: "onMessage" | "onFollowUp",
    turnSignal?: AbortSignal,
    messageTurnId?: number,
  ): Promise<void> => {
    if (incoming.broadcast === true) return;
    const isStaleMidTurn = (): boolean =>
      phase === "onMessage" && (!turnActive || messageTurnId !== activeTurnId);

    if (opts.getSessionEpoch() !== originEpoch) {
      throw new Error(phase === "onMessage" ? "turn ended; retry" : "Cosmos subagent session changed; message rejected.");
    }
    const liveCtx = opts.getOwnerContext();
    if (!isInteractiveTuiMainSession(liveCtx)) {
      throw new Error("Blocked Cosmos subagent message: requires an active interactive TUI main session.");
    }
    if (isStaleMidTurn()) {
      throw new Error("turn ended; retry");
    }

    const sendSignal = combineSignals(opts.getLifecycleSignal?.(), turnSignal ?? activeTurnSignal);

    if (!incoming.operator) {
      let expert: CosmosExpert | undefined;
      if (currentAgent.expertId && currentAgent.expertId.trim().length > 0) {
        try {
          expert = await opts.client.getExpert(currentAgent.expertId, sendSignal);
        } catch (err) {
          if (opts.getSessionEpoch() !== originEpoch || isStaleMidTurn()) {
            throw new Error("turn ended; retry");
          }
          throw err;
        }
      }
      if (opts.getSessionEpoch() !== originEpoch || isStaleMidTurn()) {
        throw new Error("turn ended; retry");
      }
      const prompt = formatApprovalPrompt({
        action: "send_message",
        agent: currentAgent,
        expert,
        message: incoming.text,
      });
      const approval = await requestOneShotApproval(liveCtx, prompt, sendSignal);
      // Check epoch/turn state before denial so mid-approval settles or switches surface a retryable error.
      if (opts.getSessionEpoch() !== originEpoch || isStaleMidTurn()) {
        throw new Error("turn ended; retry");
      }
      if (!approval.approved) {
        throw new Error("Cosmos subagent message denied.");
      }
      const postCtx = opts.getOwnerContext();
      if (!isInteractiveTuiMainSession(postCtx) || opts.getSessionEpoch() !== originEpoch) {
        throw new Error("Blocked Cosmos subagent message: interactive TUI main session is no longer active.");
      }
    }

    if (isStaleMidTurn()) {
      throw new Error("turn ended; retry");
    }

    const previousPending = pendingMidTurnSend;
    const trimmedText = incoming.text.trim();
    const knownSameText = countMatchingUserText(latestMessages, trimmedText);
    const previousExpected = expectedEchoCounts.get(trimmedText);
    const priorSameTextCount = Math.max(knownSameText, previousExpected ?? 0);
    expectedEchoCounts.set(trimmedText, priorSameTextCount + 1);
    const preSendSnapshot: PendingMidTurnSend | null = phase === "onMessage"
      ? { text: incoming.text, priorSameTextCount }
      : null;
    if (preSendSnapshot) {
      pendingMidTurnSend = preSendSnapshot;
    }

    let sendTask: Promise<void> | undefined;
    try {
      sendTask = opts.client.sendMessage({
        agentId: currentAgent.agentId,
        message: incoming.text,
        signal: sendSignal,
      });
      if (phase === "onMessage") {
        midTurnInFlight.add(sendTask);
      }
      await sendTask;
    } catch (err) {
      if (expectedEchoCounts.get(trimmedText) === priorSameTextCount + 1) {
        if (previousExpected === undefined) {
          expectedEchoCounts.delete(trimmedText);
        }
        if (previousExpected !== undefined) {
          expectedEchoCounts.set(trimmedText, previousExpected);
        }
      }
      if (preSendSnapshot && pendingMidTurnSend === preSendSnapshot) {
        pendingMidTurnSend = previousPending;
      }
      throw err;
    } finally {
      if (phase === "onMessage" && sendTask) {
        midTurnInFlight.delete(sendTask);
      }
    }
  };

  const runPoll = async (
    turn: CosmosExtensionAgentRunContext,
    baseline: ReadonlySet<string>,
    maxIdleWithoutProgressPolls?: number,
  ): Promise<{ earlyExit?: string; shouldClose?: true }> => {
    const pollResult = await pollAgentUntilSettled({
      client: opts.client,
      agentId: currentAgent.agentId,
      previousMessageIds: baseline,
      pollIntervalMs,
      timeoutMs: SUBAGENT_POLL_TIMEOUT_MS,
      maxConsecutiveRetryableErrors: SUBAGENT_MAX_RETRYABLE_ERRORS,
      maxIdleWithoutProgressPolls,
      signal: turn.signal,
      onProgress: (event) => {
        recordKnownMessages(event.messages);
        setStatus(event.status);
        appendConverted(turn, event.messages, event.status);
        turn.setActivity(formatSubagentActivity(event.status));
      },
    });

    recordKnownMessages(pollResult.messages);
    setStatus(pollResult.status);
    appendConverted(turn, pollResult.messages, pollResult.status);
    turn.setActivity(formatSubagentActivity(pollResult.status));

    if (turn.isShutdown()) {
      markPermanentlyClosed(turn.id);
      return { earlyExit: "" };
    }
    if (pollResult.aborted || (turn.signal.aborted && !turn.isShutdown())) {
      markPermanentlyClosed(turn.id);
      return { earlyExit: "Cosmos subagent poll canceled (remote session remains active)." };
    }
    if (pollResult.timedOut) {
      throw new Error("Cosmos subagent poll timed out.");
    }
    if (pollResult.status === "TERMINATED") {
      turnActive = false;
      const summary = await formatSubagentSummary(
        latestMessages,
        opts.settings,
        opts.client,
        currentAgent.agentId,
        turn.signal,
      );
      return { earlyExit: summary, shouldClose: true };
    }
    return {};
  };

  const executeTurn = async (
    turn: CosmosExtensionAgentRunContext,
    baseline: ReadonlySet<string>,
    initialMaxIdlePolls?: number,
  ): Promise<string> => {
    const turnId = ++activeTurnId;
    const turnAbort = new AbortController();
    turnActive = true;
    activeTurnSignal = combineSignals(turn.signal, turnAbort.signal);
    let shouldClose = false;
    try {
      const initial = await runPoll(turn, baseline, initialMaxIdlePolls);
      if (initial.earlyExit !== undefined) {
        shouldClose = initial.shouldClose === true;
        return initial.earlyExit;
      }

      await drainMidTurn();
      if (turn.isShutdown()) {
        markPermanentlyClosed(turn.id);
        return "";
      }
      if (turn.signal.aborted) {
        markPermanentlyClosed(turn.id);
        return "Cosmos subagent poll canceled (remote session remains active).";
      }

      while (pendingMidTurnSend !== null) {
        const pending = pendingMidTurnSend;
        pendingMidTurnSend = null;
        if (hasReplyToPendingSteer(latestMessages, pending)) {
          await drainMidTurn();
          continue;
        }
        const repollBaseline = new Set(allKnownMessageIds);
        const repoll = await runPoll(turn, repollBaseline, MID_TURN_IDLE_POLLS);
        if (repoll.earlyExit !== undefined) {
          shouldClose = repoll.shouldClose === true;
          return repoll.earlyExit;
        }
        await drainMidTurn();
        if (turn.isShutdown()) {
          markPermanentlyClosed(turn.id);
          return "";
        }
        if (turn.signal.aborted) {
          markPermanentlyClosed(turn.id);
          return "Cosmos subagent poll canceled (remote session remains active).";
        }
      }

      turnActive = false;
      if (!turnAbort.signal.aborted) {
        turnAbort.abort(new Error("turn ended; retry"));
      }
      return await formatSubagentSummary(
        latestMessages,
        opts.settings,
        opts.client,
        currentAgent.agentId,
        turn.signal,
      );
    } finally {
      // Close admission first and drain outstanding sends before returning or scheduling close.
      turnActive = false;
      activeTurnSignal = undefined;
      pendingMidTurnSend = null;
      if (!turnAbort.signal.aborted) {
        turnAbort.abort(new Error("turn ended; retry"));
      }
      if (turnId === activeTurnId) {
        await drainMidTurn();
      }
      if (shouldClose) {
        scheduleClose(turn.id);
      }
    }
  };

  const onMessage = async (incoming: CosmosExtensionAgentIncomingMessage): Promise<void> => {
    if (incoming.broadcast === true) return;
    try {
      await sendAuthorizedMessage(incoming, "onMessage", undefined, activeTurnId);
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
      const baseline = new Set(allKnownMessageIds);
      await sendAuthorizedMessage(incoming, "onFollowUp", turn.signal);
      return await executeTurn(turn, baseline);
    } catch (err) {
      throw wrapSubagentError(err);
    } finally {
      if (turn.signal.aborted) {
        markPermanentlyClosed(turn.id);
      }
    }
  };

  // Omit spec.task so Cosmos message echoes remain the sole source of user turns.
  const spec: CosmosExtensionAgentSpec = {
    name: subagentName,
    agent: "cosmos",
    description,
    model: opts.agent.model,
    recordOperatorMessages: false,
    ...(isAttachedTerminated ? {} : { onMessage, onFollowUp }),
  };

  const run = async (turn: CosmosExtensionAgentRunContext): Promise<string> => {
    try {
      if (opts.mode === "attach") {
        if (opts.initialMessages !== undefined) {
          recordKnownMessages(opts.initialMessages);
        }
        if (opts.initialMessages === undefined) {
          try {
            const res = await opts.client.getMessages({
              agentId: currentAgent.agentId,
              signal: turn.signal,
            });
            recordKnownMessages(res.messages);
            if (res.agentStatus && res.agentStatus !== "UNKNOWN") {
              setStatus(res.agentStatus);
            }
          } catch (err) {
            if (turn.isShutdown()) {
              markPermanentlyClosed(turn.id);
              return "";
            }
            if (turn.signal.aborted) {
              markPermanentlyClosed(turn.id);
              return "Cosmos subagent poll canceled (remote session remains active).";
            }
            throw err;
          }
        }
        appendConverted(turn, latestMessages, currentAgent.status);
        turn.setActivity(formatSubagentActivity(currentAgent.status));
        if (SETTLED_STATUS_MAP[currentAgent.status]) {
          const isTerminated = currentAgent.status === "TERMINATED";
          const summary = await formatSubagentSummary(
            latestMessages,
            opts.settings,
            opts.client,
            currentAgent.agentId,
            turn.signal,
          );
          if (isTerminated) {
            markPermanentlyClosed(turn.id);
            if (!isAttachedTerminated) {
              scheduleClose(turn.id);
            }
          }
          return summary;
        }
      }

      if (opts.mode === "launch" && opts.initialMessages && opts.initialMessages.length > 0) {
        recordKnownMessages(opts.initialMessages);
        appendConverted(turn, latestMessages, currentAgent.status);
      }

      const shouldCapFirstTurnIdle =
        (opts.mode === "launch" && opts.hasInitialMessage === false) ||
        (opts.mode === "attach" && latestMessages.length === 0);
      return await executeTurn(
        turn,
        new Set(opts.previousMessageIds ?? []),
        shouldCapFirstTurnIdle ? MID_TURN_IDLE_POLLS : undefined,
      );
    } catch (err) {
      throw wrapSubagentError(err);
    } finally {
      if (turn.signal.aborted) {
        markPermanentlyClosed(turn.id);
      }
    }
  };

  let started: CosmosExtensionAgentStarted;
  try {
    started = await startAgent(spec, run);
  } catch (err) {
    return {
      supported: false,
      reason: sanitizeErrorSnippet(err instanceof Error ? err.message : String(err)) || "Failed to start subagent.",
    };
  }

  if (opts.getSessionEpoch() !== originEpoch) {
    permanentlyClosed = true;
    void started.close().catch(() => {});
    return {
      supported: false,
      reason: "Session changed while starting subagent.",
      sessionChanged: true,
    };
  }

  startedRef = started;
  const info: CosmosSubagentHandleInfo = {
    id: started.id,
    jobId: started.jobId,
    agentId: currentAgent.agentId,
    name: subagentName,
    ...(currentAgent.expertId ? { expertId: currentAgent.expertId } : {}),
    status: currentAgent.status,
    startedAt: new Date().toISOString(),
  };
  if (!permanentlyClosed && !isAttachedTerminated) {
    opts.tracker?.register(info, started);
  }

  return { supported: true, started, info };
}
