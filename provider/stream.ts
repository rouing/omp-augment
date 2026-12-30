/**
 * @module provider/stream
 * Strict NDJSON client for Augment `POST <tenantURL>/chat-stream`, enforcing idle and total timeouts,
 * bounded retry classification, abort propagation, and OMP assistant message event emission.
 */

import { randomUUID } from "node:crypto";
import { AUGMENT_USER_AGENT, validateTenantUrl, type AugmentCredentials } from "../shared/auth.ts";
import {
  MAX_RETRY_AFTER_MS,
  emptyUsage,
  isPlainObject,
  nonEmptyString,
  parseRetryAfterMs,
  type TokenUsage,
} from "../shared/utils.ts";
import {
  OMP_ERROR_FLAG,
  SKIP_THOUGHT_SIGNATURE,
  createErrorId,
  packThinkingSignature,
  type BuiltChatStreamPayload,
} from "./history.ts";

/** Default per-read idle timeout in milliseconds before aborting a stalled stream. */
export const IDLE_TIMEOUT_MS = 120_000;
/** Default total wall-clock timeout in milliseconds for a single `/chat-stream` turn. */
export const TOTAL_TIMEOUT_MS = 1_200_000;
/** Default delay in milliseconds before retrying an empty transient response. */
export const EMPTY_RETRY_DELAY_MS = 500;

const MAX_ERROR_BODY_CHARS = 500;
const AUGMENT_CONTEXT_TOO_LARGE_CODE = 7;
const NON_RETRIABLE_AUGMENT_CODES = new Set([12, 13, 14]);
const REQUEST_TOO_LARGE_RE = /request_too_large/i;
const CONTEXT_WINDOW_OVERFLOW_RE =
  /\b(?:context window|context length|context too large|too many tokens|token limit)\b/i;
const REAUTH_HINT = "Run `omp login augment` to re-authenticate.";
const RETRIABLE_ERROR_MASK =
  OMP_ERROR_FLAG.Transient | OMP_ERROR_FLAG.UsageLimit | OMP_ERROR_FLAG.Timeout;

const RESULT_NODE = {
  RAW_RESPONSE: 0,
  MAIN_TEXT_FINISHED: 2,
  WORKSPACE_FILE_CHUNKS: 3,
  TOOL_USE: 5,
  TOOL_USE_START: 7,
  THINKING: 8,
  BILLING_METADATA: 9,
  TOKEN_USAGE: 10,
} as const;

export interface AugmentErrorDetails {
  code?: number;
  message?: string;
  detail?: string;
}

export interface AugmentResultNode {
  id?: number;
  type: number;
  content?: string | null;
  tool_use?: {
    tool_use_id: string;
    tool_name: string;
    input_json?: string | null;
    is_partial?: boolean;
  } | null;
  thinking?: {
    content?: string | null;
    summary?: string | null;
    encrypted_content?: string | null;
    openai_responses_api_item_id?: string | null;
  } | null;
  metadata?: {
    provider?: string | null;
    google_ts?: string | null;
    openai_id?: string | null;
    phase?: string | null;
  } | null;
  token_usage?: {
    input_tokens?: number;
    output_tokens?: number;
    cache_read_input_tokens?: number;
    cache_creation_input_tokens?: number;
  } | null;
  billing_metadata?: {
    cost_usd?: string;
    credits_consumed?: number;
    effective_model_name?: string;
  } | null;
}

export interface AugmentStreamChunk {
  text?: string | null;
  nodes?: AugmentResultNode[] | null;
  stop_reason?: number | string | null;
  summarize_and_retry?: boolean | null;
  effective_model_name?: string | null;
  error?:
    | string
    | { display_error_message?: string; is_retriable?: boolean; should_backoff?: boolean }
    | null;
  error_details?: AugmentErrorDetails | null;
}

export interface AugmentStreamResult {
  stopReason: "stop" | "length" | "toolUse" | "error" | "aborted";
  upstreamModel?: string;
  requestId: string;
  errorMessage?: string;
  errorStatus?: number;
  errorId?: number;
  duration: number;
  ttft?: number;
}

export interface StreamSink {
  push(event: Record<string, unknown>): void;
  end(): void;
}

export interface StreamAugmentChatParams {
  creds: AugmentCredentials;
  modelId: string;
  payload: BuiltChatStreamPayload;
  sink: StreamSink;
  requestSessionId: string;
  userAgent?: string;
  signal?: AbortSignal;
  fetchImpl?: typeof globalThis.fetch;
  idleTimeoutMs?: number;
  totalTimeoutMs?: number;
  emptyRetryDelayMs?: number;
  sleepImpl?: (ms: number, signal?: AbortSignal) => Promise<void>;
  requestIdGenerator?: () => string;
  now?: () => number;
}

interface TextContentBlock {
  type: "text";
  text: string;
}

interface ThinkingContentBlock {
  type: "thinking";
  thinking: string;
  thinkingSignature?: string;
}

interface ToolCallContentBlock {
  type: "toolCall";
  id: string;
  name: string;
  arguments: Record<string, unknown>;
  thoughtSignature?: string;
}

type OutputContentBlock = TextContentBlock | ThinkingContentBlock | ToolCallContentBlock;

interface OutputMessage {
  role: "assistant";
  content: OutputContentBlock[];
  api: "augment-chat-stream";
  provider: "augment";
  model: string;
  upstreamModel?: string;
  requestId: string;
  usage: TokenUsage;
  stopReason: "stop" | "length" | "toolUse" | "error" | "aborted";
  errorMessage?: string;
  errorStatus?: number;
  errorId?: number;
  timestamp: number;
  duration?: number;
  ttft?: number;
}

interface MappedStopReason {
  terminal: boolean;
  stopReason?: "stop" | "length" | "toolUse" | "error";
  errorId?: number;
  errorMessage?: string;
}

interface HttpFailureClassification {
  message: string;
  errorId: number;
  errorStatus: number;
  retryable: boolean;
  retryAfterMs?: number;
}

class StreamError extends Error {
  errorId: number;
  errorStatus?: number;
  retryable: boolean;
  kind: "abort" | "timeout" | "stream";

  constructor(
    message: string,
    errorId: number,
    opts?: { errorStatus?: number; retryable?: boolean; kind?: "abort" | "timeout" | "stream" },
  ) {
    super(message);
    this.name = "StreamError";
    this.errorId = errorId;
    this.errorStatus = opts?.errorStatus;
    this.retryable = opts?.retryable ?? false;
    this.kind = opts?.kind ?? "stream";
  }
}

function formatErrorDetailsMessage(
  details: Record<string, unknown> | undefined,
): string | undefined {
  if (!details) {
    return undefined;
  }
  const msg = nonEmptyString(details.message);
  const detail = nonEmptyString(details.detail);
  if (msg && detail && msg !== detail) {
    return `${msg}: ${detail}`;
  }
  return msg ?? detail;
}

function defaultCodeMessage(code: number): string | undefined {
  if (code === 12) {
    return "Augment denied prompt customization (code 12)";
  }
  if (code === 13) {
    return "Augment billing or usage limit reached (code 13)";
  }
  if (code === 14) {
    return "Augment model is unavailable for this organization (code 14)";
  }
  return undefined;
}

function appendCodeIfMissing(message: string, code: number | undefined): string {
  if (code === undefined) {
    return message;
  }
  return message.includes(String(code)) ? message : `${message} (code ${code})`;
}

// Parses a non-empty JSON line into an AugmentStreamChunk, throwing a Transient StreamError on malformed input.
function parseNdjsonLine(line: string): AugmentStreamChunk {
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    throw new StreamError(
      "Augment stream emitted malformed NDJSON",
      createErrorId(OMP_ERROR_FLAG.Transient),
    );
  }
  if (!isPlainObject(parsed)) {
    throw new StreamError(
      "Augment stream emitted a non-object NDJSON chunk",
      createErrorId(OMP_ERROR_FLAG.Transient),
    );
  }
  return parsed;
}

// Reads one chunk from a stream reader while enforcing abort signal and per-read idle timeout.
async function readChunkWithGuards(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  idleTimeoutMs: number,
  signal?: AbortSignal,
): Promise<ReadableStreamReadResult<Uint8Array>> {
  if (signal?.aborted) {
    throw new StreamError("Augment stream aborted", createErrorId(OMP_ERROR_FLAG.Abort), {
      kind: "abort",
    });
  }

  const readPromise = reader.read();
  // Prevent unhandled rejections if timeout or abort wins the race before readPromise settles.
  readPromise.catch(() => {});

  const { promise: guardPromise, reject } = Promise.withResolvers<never>();
  const timer = setTimeout(() => {
    reject(
      new StreamError(
        `Augment stream timed out after ${idleTimeoutMs}ms without data`,
        createErrorId(OMP_ERROR_FLAG.Timeout, OMP_ERROR_FLAG.Transient),
        { retryable: true, kind: "timeout" },
      ),
    );
  }, idleTimeoutMs);
  timer.unref?.();

  const onAbort = () => {
    reject(
      new StreamError("Augment stream aborted", createErrorId(OMP_ERROR_FLAG.Abort), {
        kind: "abort",
      }),
    );
  };
  signal?.addEventListener("abort", onAbort, { once: true });

  try {
    return await Promise.race([readPromise, guardPromise]);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
  }
}

/**
 * Incrementally decodes and yields parsed objects from an Augment NDJSON byte stream.
 * Cancels the underlying reader on abort, timeout, or error; throws a `Transient` `StreamError` on malformed JSON.
 */
export async function* parseNdjsonStream(
  body: ReadableStream<Uint8Array>,
  opts?: { signal?: AbortSignal; idleTimeoutMs?: number; onFirstByte?: () => void },
): AsyncGenerator<AugmentStreamChunk> {
  const idleTimeoutMs = opts?.idleTimeoutMs ?? IDLE_TIMEOUT_MS;
  const signal = opts?.signal;
  const reader = body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  let sawFirstByte = false;
  let completed = false;

  try {
    while (true) {
      const { value, done } = await readChunkWithGuards(reader, idleTimeoutMs, signal);
      if (value && value.byteLength > 0) {
        if (!sawFirstByte) {
          sawFirstByte = true;
          opts?.onFirstByte?.();
        }
        buffer += decoder.decode(value, { stream: true });
      }
      if (done) {
        buffer += decoder.decode();
      }

      let newlineIndex = buffer.indexOf("\n");
      while (newlineIndex !== -1) {
        const rawLine = buffer.slice(0, newlineIndex);
        buffer = buffer.slice(newlineIndex + 1);
        const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
        if (line.trim().length > 0) {
          yield parseNdjsonLine(line);
        }
        newlineIndex = buffer.indexOf("\n");
      }

      if (done) {
        const trailing = buffer.endsWith("\r") ? buffer.slice(0, -1) : buffer;
        if (trailing.trim().length > 0) {
          yield parseNdjsonLine(trailing);
        }
        completed = true;
        return;
      }
    }
  } finally {
    if (!completed) {
      reader.cancel().catch(() => {});
    }
    try {
      reader.releaseLock();
    } catch {
      // Ignore release errors when the underlying stream is already cancelled or errored.
    }
  }
}

/** Maps numeric and string Augment `stop_reason` values into terminal stream outcomes and OMP error flags. */
export function mapStopReason(raw: number | string | null | undefined): MappedStopReason {
  const normalized = typeof raw === "string" ? raw.trim() : raw;
  if (
    normalized === null ||
    normalized === undefined ||
    normalized === 0 ||
    normalized === "REASON_UNSPECIFIED" ||
    normalized === "CHAT_STOP_REASON_UNSPECIFIED"
  ) {
    return { terminal: false };
  }
  if (normalized === 1 || normalized === "END_TURN") {
    return { terminal: true, stopReason: "stop" };
  }
  if (normalized === 2 || normalized === "MAX_TOKENS") {
    return { terminal: true, stopReason: "length" };
  }
  if (normalized === 3 || normalized === "TOOL_USE_REQUESTED") {
    return { terminal: true, stopReason: "toolUse" };
  }
  if (normalized === 4 || normalized === "SAFETY") {
    return {
      terminal: true,
      stopReason: "error",
      errorId: createErrorId(OMP_ERROR_FLAG.ContentBlocked),
      errorMessage: "Augment blocked the response (SAFETY).",
    };
  }
  if (normalized === 5 || normalized === "RECITATION") {
    return {
      terminal: true,
      stopReason: "error",
      errorId: createErrorId(OMP_ERROR_FLAG.ContentBlocked),
      errorMessage: "Augment blocked the response (RECITATION).",
    };
  }
  if (normalized === 6 || normalized === "MALFORMED_FUNCTION_CALL") {
    return {
      terminal: true,
      stopReason: "error",
      errorId: createErrorId(OMP_ERROR_FLAG.MalformedFunctionCall),
      errorMessage: "Augment reported a malformed function call.",
    };
  }
  if (normalized === 7 || normalized === "STOP_REASON_ERROR") {
    return {
      terminal: true,
      stopReason: "error",
      errorId: createErrorId(OMP_ERROR_FLAG.ProviderFinishError),
      errorMessage: "Augment stopped with a provider error.",
    };
  }
  return {
    terminal: true,
    stopReason: "error",
    errorId: createErrorId(OMP_ERROR_FLAG.ProviderFinishError),
    errorMessage: `Augment stopped with unrecognized stop_reason: ${String(raw)}`,
  };
}

/** Classifies a non-2xx Augment HTTP response into a sanitized message, OMP `errorId`, retryability, and optional `Retry-After` delay in ms. */
export function classifyHttpFailure(
  status: number,
  bodyText: string,
  retryAfterHeader?: string | null,
): HttpFailureClassification {
  let parsed: Record<string, unknown> | undefined;
  const trimmedBody = typeof bodyText === "string" ? bodyText.trim() : "";
  if (trimmedBody.length > 0) {
    try {
      const value: unknown = JSON.parse(trimmedBody);
      if (isPlainObject(value)) {
        parsed = value;
      }
    } catch {
      // Non-JSON error body falls back to trimmed text below.
    }
  }

  const errorDetails =
    parsed && isPlainObject(parsed.error_details) ? parsed.error_details : undefined;
  const errorCode =
    errorDetails && typeof errorDetails.code === "number" ? errorDetails.code : undefined;
  const errorReason = nonEmptyString(parsed?.error_reason) ?? nonEmptyString(parsed?.errorReason);
  const errorObj = parsed && isPlainObject(parsed.error) ? parsed.error : undefined;

  const rawMessage =
    formatErrorDetailsMessage(errorDetails) ??
    nonEmptyString(parsed?.error) ??
    nonEmptyString(errorObj?.display_error_message) ??
    nonEmptyString(parsed?.message) ??
    errorReason ??
    (errorCode !== undefined ? defaultCodeMessage(errorCode) : undefined) ??
    (trimmedBody.length > 0 ? trimmedBody.slice(0, MAX_ERROR_BODY_CHARS) : undefined) ??
    `HTTP ${status}`;
  const message = appendCodeIfMissing(rawMessage, errorCode);
  const retryAfterMs = parseRetryAfterMs(retryAfterHeader, Date.now());
  const retryAfterProp = retryAfterMs !== undefined ? { retryAfterMs } : {};

  if (status === 401) {
    const authMessage = message.includes(REAUTH_HINT) ? message : `${message} ${REAUTH_HINT}`;
    return {
      message: authMessage,
      errorId: createErrorId(OMP_ERROR_FLAG.AuthFailed),
      errorStatus: status,
      retryable: false,
      ...retryAfterProp,
    };
  }
  // Augment returns HTTP 413 with error_details.code=7 for model token context-window overflow (verified 2026-12-22);
  // emit ContextOverflow without PayloadRejected so OMP compacts in place instead of falling back.
  if (
    errorCode === AUGMENT_CONTEXT_TOO_LARGE_CODE ||
    (status === 413 && CONTEXT_WINDOW_OVERFLOW_RE.test(message))
  ) {
    return {
      message,
      errorId: createErrorId(OMP_ERROR_FLAG.ContextOverflow),
      errorStatus: status,
      retryable: false,
      ...retryAfterProp,
    };
  }
  if (status === 413 || REQUEST_TOO_LARGE_RE.test(trimmedBody)) {
    return {
      message,
      errorId: createErrorId(OMP_ERROR_FLAG.PayloadRejected, OMP_ERROR_FLAG.ContextOverflow),
      errorStatus: status,
      retryable: false,
      ...retryAfterProp,
    };
  }
  if (
    (errorCode !== undefined && NON_RETRIABLE_AUGMENT_CODES.has(errorCode)) ||
    status === 402 ||
    status === 403
  ) {
    return {
      message,
      errorId: createErrorId(),
      errorStatus: status,
      retryable: false,
      ...retryAfterProp,
    };
  }
  if (status === 429) {
    return {
      message,
      errorId: createErrorId(OMP_ERROR_FLAG.UsageLimit),
      errorStatus: status,
      retryable: true,
      ...retryAfterProp,
    };
  }
  if (status === 499 || (status >= 500 && status <= 599 && status !== 501)) {
    return {
      message,
      errorId: createErrorId(OMP_ERROR_FLAG.Transient),
      errorStatus: status,
      retryable: true,
      ...retryAfterProp,
    };
  }
  return {
    message,
    errorId: createErrorId(),
    errorStatus: status,
    retryable: false,
    ...retryAfterProp,
  };
}

// Sleeps for ms unless aborted by signal, clearing timers and listeners on both settlement paths.
function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  if (signal?.aborted) {
    return Promise.reject(
      new StreamError("Augment request aborted", createErrorId(OMP_ERROR_FLAG.Abort), {
        kind: "abort",
      }),
    );
  }
  const { promise, resolve, reject } = Promise.withResolvers<void>();
  const onAbort = () => {
    clearTimeout(timer);
    reject(
      new StreamError("Augment request aborted", createErrorId(OMP_ERROR_FLAG.Abort), {
        kind: "abort",
      }),
    );
  };
  const timer = setTimeout(() => {
    signal?.removeEventListener("abort", onAbort);
    resolve();
  }, ms);
  timer.unref?.();
  signal?.addEventListener("abort", onAbort, { once: true });
  return promise;
}

function parseToolArguments(
  inputJson: string | null | undefined,
  toolName: string,
): Record<string, unknown> {
  if (inputJson === undefined || inputJson === null || inputJson.trim().length === 0) {
    return {};
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(inputJson);
  } catch {
    throw new StreamError(
      `Augment tool call "${toolName}" returned malformed input_json`,
      createErrorId(OMP_ERROR_FLAG.MalformedFunctionCall),
    );
  }
  if (!isPlainObject(parsed)) {
    throw new StreamError(
      `Augment tool call "${toolName}" input_json must be a JSON object`,
      createErrorId(OMP_ERROR_FLAG.MalformedFunctionCall),
    );
  }
  return parsed;
}

function applyTokenUsage(
  usage: TokenUsage,
  raw: NonNullable<AugmentResultNode["token_usage"]>,
): void {
  if (typeof raw.input_tokens === "number" && Number.isFinite(raw.input_tokens)) {
    usage.input = raw.input_tokens;
  }
  if (typeof raw.output_tokens === "number" && Number.isFinite(raw.output_tokens)) {
    usage.output = raw.output_tokens;
  }
  if (
    typeof raw.cache_read_input_tokens === "number" &&
    Number.isFinite(raw.cache_read_input_tokens)
  ) {
    usage.cacheRead = raw.cache_read_input_tokens;
  }
  if (
    typeof raw.cache_creation_input_tokens === "number" &&
    Number.isFinite(raw.cache_creation_input_tokens)
  ) {
    usage.cacheWrite = raw.cache_creation_input_tokens;
  }
  usage.totalTokens = usage.input + usage.output + usage.cacheRead + usage.cacheWrite;
}

function applyBillingMetadata(
  output: OutputMessage,
  raw: NonNullable<AugmentResultNode["billing_metadata"]>,
): void {
  const effectiveModel = nonEmptyString(raw.effective_model_name);
  if (effectiveModel) {
    output.upstreamModel = effectiveModel;
  }
  const costUsd = nonEmptyString(raw.cost_usd);
  if (costUsd) {
    const parsed = Number(costUsd);
    if (Number.isFinite(parsed) && parsed >= 0) {
      output.usage.cost.total = parsed;
    }
  }
}

function describeChunkError(chunk: AugmentStreamChunk): {
  message: string;
  retryable: boolean;
  contextOverflow: boolean;
} {
  const details = isPlainObject(chunk.error_details) ? chunk.error_details : undefined;
  const code = details && typeof details.code === "number" ? details.code : undefined;
  const contextOverflow = code === AUGMENT_CONTEXT_TOO_LARGE_CODE;

  if (typeof chunk.error === "string") {
    const base =
      nonEmptyString(chunk.error) ??
      formatErrorDetailsMessage(details) ??
      (code !== undefined ? defaultCodeMessage(code) : undefined) ??
      "Augment stream returned an error.";
    return { message: appendCodeIfMissing(base, code), retryable: false, contextOverflow };
  }

  const errorObj = isPlainObject(chunk.error) ? chunk.error : undefined;
  const base =
    nonEmptyString(errorObj?.display_error_message) ??
    formatErrorDetailsMessage(details) ??
    (code !== undefined ? defaultCodeMessage(code) : undefined) ??
    "Augment stream returned an error.";
  const retryable =
    !contextOverflow && (errorObj?.is_retriable === true || errorObj?.should_backoff === true);
  return { message: appendCodeIfMissing(base, code), retryable, contextOverflow };
}

// Reads a non-2xx response body while honoring signal so stalled error bodies fall back to empty string.
async function readErrorBodyWithSignal(response: Response, signal: AbortSignal): Promise<string> {
  if (signal.aborted) {
    return "";
  }
  const textPromise = response.text();
  textPromise.catch(() => {});
  const { promise: abortPromise, resolve } = Promise.withResolvers<string>();
  const onAbort = () => resolve("");
  signal.addEventListener("abort", onAbort, { once: true });
  try {
    return await Promise.race([textPromise, abortPromise]);
  } catch {
    return "";
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}

interface StreamRunContext {
  endpoint: string;
  fetchImpl: typeof globalThis.fetch;
  userAgent: string;
  idleTimeoutMs: number;
  emptyRetryDelayMs: number;
  sleepImpl: (ms: number, signal?: AbortSignal) => Promise<void>;
  now: () => number;
  startTime: number;
  params: StreamAugmentChatParams;
  output: OutputMessage;
  totalController: AbortController;
  preFirstByteRetryUsed: boolean;
  emptyRetryUsed: boolean;
  callerAborted: boolean;
  totalTimedOut: boolean;
  finishDone: (reason: "stop" | "length" | "toolUse") => AugmentStreamResult;
  finishError: (
    stopReason: "error" | "aborted",
    errorMessage: string,
    errorId: number,
    errorStatus?: number,
  ) => AugmentStreamResult;
  finishFromInterrupt: () => AugmentStreamResult | undefined;
}

interface AttemptState {
  firstByte: boolean;
  emittedContent: boolean;
  streamedText: boolean;
  rawResponseFallback: string;
  mainTextFinished?: string;
  openTextIndex?: number;
  openThinkingIndex?: number;
  toolCallsEmitted: Set<string>;
  terminalStop?: MappedStopReason;
}

type AttemptOutcome =
  | { kind: "ok"; body: ReadableStream<Uint8Array> }
  | { kind: "retry" }
  | { kind: "done"; result: AugmentStreamResult };

function createAttemptState(ctx: StreamRunContext): AttemptState {
  ctx.output.content = [];
  ctx.output.usage = emptyUsage();
  ctx.output.upstreamModel = undefined;
  ctx.output.ttft = undefined;
  return {
    firstByte: false,
    emittedContent: false,
    streamedText: false,
    rawResponseFallback: "",
    toolCallsEmitted: new Set<string>(),
  };
}

function closeOpenText(ctx: StreamRunContext, state: AttemptState): void {
  if (state.openTextIndex === undefined) {
    return;
  }
  const block = ctx.output.content[state.openTextIndex] as TextContentBlock;
  ctx.params.sink.push({
    type: "text_end",
    contentIndex: state.openTextIndex,
    content: block.text,
    partial: ctx.output,
  });
  state.openTextIndex = undefined;
}

function closeOpenThinking(ctx: StreamRunContext, state: AttemptState): void {
  if (state.openThinkingIndex === undefined) {
    return;
  }
  const block = ctx.output.content[state.openThinkingIndex] as ThinkingContentBlock;
  ctx.params.sink.push({
    type: "thinking_end",
    contentIndex: state.openThinkingIndex,
    content: block.thinking,
    partial: ctx.output,
  });
  state.openThinkingIndex = undefined;
}

function closeOpenBlocks(ctx: StreamRunContext, state: AttemptState): void {
  closeOpenThinking(ctx, state);
  closeOpenText(ctx, state);
}

function appendTextDelta(ctx: StreamRunContext, state: AttemptState, delta: string): void {
  if (delta.length === 0) {
    return;
  }
  closeOpenThinking(ctx, state);
  if (state.openTextIndex === undefined) {
    const block: TextContentBlock = { type: "text", text: "" };
    state.openTextIndex = ctx.output.content.push(block) - 1;
    state.emittedContent = true;
    ctx.params.sink.push({
      type: "text_start",
      contentIndex: state.openTextIndex,
      partial: ctx.output,
    });
  }
  const block = ctx.output.content[state.openTextIndex] as TextContentBlock;
  block.text += delta;
  ctx.params.sink.push({
    type: "text_delta",
    contentIndex: state.openTextIndex,
    delta,
    partial: ctx.output,
  });
}

function finalizeErrorId(
  ctx: StreamRunContext,
  state: AttemptState,
  errorId: number,
  opts?: { retryAfterExceeded?: boolean },
): number {
  if (
    !ctx.preFirstByteRetryUsed ||
    state.emittedContent ||
    opts?.retryAfterExceeded ||
    (errorId & RETRIABLE_ERROR_MASK) === 0
  ) {
    return errorId;
  }
  return errorId | OMP_ERROR_FLAG.RetriesExhausted;
}

async function tryRetryPreFirstByte(
  ctx: StreamRunContext,
  state: AttemptState,
  delayMs: number,
): Promise<boolean> {
  if (ctx.preFirstByteRetryUsed || state.emittedContent || ctx.callerAborted || ctx.totalTimedOut) {
    return false;
  }
  ctx.preFirstByteRetryUsed = true;
  try {
    await ctx.sleepImpl(delayMs, ctx.totalController.signal);
  } catch {
    // Swallow sleep abort so the next loop iteration reports it via finishFromInterrupt().
  }
  return true;
}

// Executes one POST /chat-stream fetch with idle header timeout, HTTP error classification, and pre-first-byte retry.
async function executeChatRequest(
  ctx: StreamRunContext,
  state: AttemptState,
): Promise<AttemptOutcome> {
  const idleController = new AbortController();
  let idleTimedOut = false;
  const idleTimer = setTimeout(() => {
    idleTimedOut = true;
    idleController.abort();
  }, ctx.idleTimeoutMs);
  idleTimer.unref?.();
  const fetchSignal = AbortSignal.any([ctx.totalController.signal, idleController.signal]);

  let response: Response;
  try {
    response = await ctx.fetchImpl(ctx.endpoint, {
      method: "POST",
      redirect: "error",
      headers: {
        Authorization: `Bearer ${ctx.params.creds.accessToken}`,
        "Content-Type": "application/json",
        "User-Agent": ctx.userAgent,
        "x-request-id": ctx.output.requestId,
        "x-request-session-id": ctx.params.requestSessionId,
      },
      body: ctx.params.payload.bodyJson,
      signal: fetchSignal,
    });
  } catch (err) {
    clearTimeout(idleTimer);
    const interrupted = ctx.finishFromInterrupt();
    if (interrupted) {
      return { kind: "done", result: interrupted };
    }
    if (await tryRetryPreFirstByte(ctx, state, EMPTY_RETRY_DELAY_MS)) {
      return { kind: "retry" };
    }
    const errMessage = idleTimedOut
      ? `Augment request timed out after ${ctx.idleTimeoutMs}ms waiting for response headers.`
      : err instanceof Error
        ? err.message
        : "Augment network request failed.";
    const baseErrorId = idleTimedOut
      ? createErrorId(OMP_ERROR_FLAG.Timeout, OMP_ERROR_FLAG.Transient)
      : createErrorId(OMP_ERROR_FLAG.Transient);
    return {
      kind: "done",
      result: ctx.finishError("error", errMessage, finalizeErrorId(ctx, state, baseErrorId)),
    };
  }

  if (!response.ok) {
    let bodyText: string;
    try {
      bodyText = await readErrorBodyWithSignal(response, fetchSignal);
    } finally {
      clearTimeout(idleTimer);
    }
    const interrupted = ctx.finishFromInterrupt();
    if (interrupted) {
      return { kind: "done", result: interrupted };
    }
    const failure = classifyHttpFailure(
      response.status,
      bodyText,
      response.headers?.get("retry-after"),
    );
    const withinRetryAfterCap =
      failure.retryAfterMs === undefined || failure.retryAfterMs <= MAX_RETRY_AFTER_MS;
    if (
      failure.retryable &&
      withinRetryAfterCap &&
      (await tryRetryPreFirstByte(ctx, state, failure.retryAfterMs ?? EMPTY_RETRY_DELAY_MS))
    ) {
      return { kind: "retry" };
    }
    const finalMessage =
      failure.retryable && failure.retryAfterMs !== undefined
        ? `${failure.message} retry-after-ms=${failure.retryAfterMs}`
        : failure.message;
    const finalErrorId = failure.retryable
      ? finalizeErrorId(ctx, state, failure.errorId, { retryAfterExceeded: !withinRetryAfterCap })
      : failure.errorId;
    return {
      kind: "done",
      result: ctx.finishError("error", finalMessage, finalErrorId, failure.errorStatus),
    };
  }

  clearTimeout(idleTimer);

  if (!response.body) {
    if (await tryRetryPreFirstByte(ctx, state, EMPTY_RETRY_DELAY_MS)) {
      return { kind: "retry" };
    }
    const baseErrorId = createErrorId(OMP_ERROR_FLAG.Transient);
    return {
      kind: "done",
      result: ctx.finishError(
        "error",
        "Augment /chat-stream returned an empty response body.",
        finalizeErrorId(ctx, state, baseErrorId),
        response.status,
      ),
    };
  }

  return { kind: "ok", body: response.body };
}

function handleThinkingNode(
  ctx: StreamRunContext,
  state: AttemptState,
  node: AugmentResultNode,
): void {
  const thinking = node.thinking;
  if (!thinking) {
    return;
  }
  const text = thinking.content || thinking.summary || "";
  const encrypted = thinking.encrypted_content || undefined;
  const provider = node.metadata?.provider || undefined;
  if (!text && !encrypted) {
    return;
  }
  closeOpenText(ctx, state);
  if (state.openThinkingIndex === undefined) {
    const block: ThinkingContentBlock = { type: "thinking", thinking: "" };
    state.openThinkingIndex = ctx.output.content.push(block) - 1;
    state.emittedContent = true;
    ctx.params.sink.push({
      type: "thinking_start",
      contentIndex: state.openThinkingIndex,
      partial: ctx.output,
    });
  }
  const block = ctx.output.content[state.openThinkingIndex] as ThinkingContentBlock;
  if (text) {
    block.thinking += text;
    ctx.params.sink.push({
      type: "thinking_delta",
      contentIndex: state.openThinkingIndex,
      delta: text,
      partial: ctx.output,
    });
  }
  if (encrypted) {
    block.thinkingSignature = packThinkingSignature(provider, encrypted);
    closeOpenThinking(ctx, state);
  }
}

function handleToolUseNode(
  ctx: StreamRunContext,
  state: AttemptState,
  node: AugmentResultNode,
  flushPendingChunkText: () => void,
): AugmentStreamResult | undefined {
  const toolUse = node.tool_use;
  if (!toolUse || toolUse.is_partial === true) {
    return undefined;
  }
  flushPendingChunkText();
  if (ctx.params.payload.forbidToolCalls) {
    closeOpenBlocks(ctx, state);
    return ctx.finishError(
      "error",
      "Augment returned a tool call when toolChoice was set to none.",
      createErrorId(OMP_ERROR_FLAG.ProviderFinishError),
    );
  }
  const toolUseId = nonEmptyString(toolUse.tool_use_id);
  const toolName = nonEmptyString(toolUse.tool_name);
  if (!toolUseId || !toolName) {
    closeOpenBlocks(ctx, state);
    return ctx.finishError(
      "error",
      "Augment returned a tool call with a missing tool_use_id or tool_name.",
      createErrorId(OMP_ERROR_FLAG.MalformedFunctionCall),
    );
  }
  if (state.toolCallsEmitted.has(toolUseId)) {
    return undefined;
  }
  const args = parseToolArguments(toolUse.input_json, toolName);
  closeOpenBlocks(ctx, state);
  state.toolCallsEmitted.add(toolUseId);
  const rawGoogleTs = node.metadata?.google_ts;
  const thoughtSignature =
    typeof rawGoogleTs === "string" &&
    rawGoogleTs.length > 0 &&
    rawGoogleTs !== SKIP_THOUGHT_SIGNATURE
      ? rawGoogleTs
      : undefined;
  const toolCall: ToolCallContentBlock = {
    type: "toolCall",
    id: toolUseId,
    name: toolName,
    arguments: args,
    ...(thoughtSignature ? { thoughtSignature } : {}),
  };
  const contentIndex = ctx.output.content.push(toolCall) - 1;
  state.emittedContent = true;
  ctx.params.sink.push({ type: "toolcall_start", contentIndex, partial: ctx.output });
  ctx.params.sink.push({ type: "toolcall_end", contentIndex, toolCall, partial: ctx.output });
  return undefined;
}

function dispatchResultNode(
  ctx: StreamRunContext,
  state: AttemptState,
  node: AugmentResultNode,
  flushPendingChunkText: () => void,
): AugmentStreamResult | undefined {
  if (!node || typeof node.type !== "number") {
    return undefined;
  }
  switch (node.type) {
    case RESULT_NODE.WORKSPACE_FILE_CHUNKS:
    case RESULT_NODE.TOOL_USE_START:
      return undefined;
    case RESULT_NODE.RAW_RESPONSE:
      if (typeof node.content === "string" && node.content.length > 0) {
        state.rawResponseFallback += node.content;
      }
      return undefined;
    case RESULT_NODE.MAIN_TEXT_FINISHED:
      if (typeof node.content === "string") {
        state.mainTextFinished = node.content;
      }
      return undefined;
    case RESULT_NODE.TOKEN_USAGE:
      if (node.token_usage) {
        applyTokenUsage(ctx.output.usage, node.token_usage);
      }
      return undefined;
    case RESULT_NODE.BILLING_METADATA:
      if (node.billing_metadata) {
        applyBillingMetadata(ctx.output, node.billing_metadata);
      }
      return undefined;
    case RESULT_NODE.THINKING:
      handleThinkingNode(ctx, state, node);
      return undefined;
    case RESULT_NODE.TOOL_USE:
      return handleToolUseNode(ctx, state, node, flushPendingChunkText);
    default:
      return undefined;
  }
}

async function processNdjsonChunk(
  ctx: StreamRunContext,
  state: AttemptState,
  chunk: AugmentStreamChunk,
): Promise<
  { kind: "continue" } | { kind: "retry" } | { kind: "done"; result: AugmentStreamResult }
> {
  const effectiveModel = nonEmptyString(chunk.effective_model_name);
  if (effectiveModel) {
    ctx.output.upstreamModel = effectiveModel;
  }

  if (chunk.summarize_and_retry === true) {
    closeOpenBlocks(ctx, state);
    return {
      kind: "done",
      result: ctx.finishError(
        "error",
        "Augment requested context summarization before retrying.",
        createErrorId(OMP_ERROR_FLAG.ContextOverflow),
      ),
    };
  }

  if (chunk.error !== null && chunk.error !== undefined) {
    const chunkError = describeChunkError(chunk);
    if (chunkError.contextOverflow) {
      closeOpenBlocks(ctx, state);
      return {
        kind: "done",
        result: ctx.finishError(
          "error",
          chunkError.message,
          createErrorId(OMP_ERROR_FLAG.ContextOverflow),
        ),
      };
    }
    if (chunkError.retryable) {
      if (await tryRetryPreFirstByte(ctx, state, EMPTY_RETRY_DELAY_MS)) {
        return { kind: "retry" };
      }
      closeOpenBlocks(ctx, state);
      return {
        kind: "done",
        result: ctx.finishError(
          "error",
          chunkError.message,
          finalizeErrorId(ctx, state, createErrorId(OMP_ERROR_FLAG.Transient)),
        ),
      };
    }
    closeOpenBlocks(ctx, state);
    return { kind: "done", result: ctx.finishError("error", chunkError.message, createErrorId()) };
  }

  let pendingChunkText =
    typeof chunk.text === "string" && chunk.text.length > 0 ? chunk.text : undefined;
  const flushPendingChunkText = () => {
    if (pendingChunkText === undefined) {
      return;
    }
    state.streamedText = true;
    appendTextDelta(ctx, state, pendingChunkText);
    pendingChunkText = undefined;
  };

  if (Array.isArray(chunk.nodes)) {
    for (const node of chunk.nodes) {
      const terminal = dispatchResultNode(ctx, state, node, flushPendingChunkText);
      if (terminal) {
        return { kind: "done", result: terminal };
      }
    }
  }

  flushPendingChunkText();

  if (chunk.stop_reason !== undefined) {
    const mapped = mapStopReason(chunk.stop_reason);
    if (
      mapped.terminal &&
      (!state.terminalStop ||
        (state.terminalStop.stopReason !== "error" && mapped.stopReason !== "stop"))
    ) {
      state.terminalStop = mapped;
    }
  }

  return { kind: "continue" };
}

async function consumeAttemptStream(
  ctx: StreamRunContext,
  state: AttemptState,
  body: ReadableStream<Uint8Array>,
): Promise<{ kind: "eof" } | { kind: "retry" } | { kind: "done"; result: AugmentStreamResult }> {
  try {
    for await (const chunk of parseNdjsonStream(body, {
      signal: ctx.totalController.signal,
      idleTimeoutMs: ctx.idleTimeoutMs,
      onFirstByte: () => {
        state.firstByte = true;
        if (ctx.output.ttft === undefined) {
          ctx.output.ttft = Math.max(0, ctx.now() - ctx.startTime);
        }
      },
    })) {
      const step = await processNdjsonChunk(ctx, state, chunk);
      if (step.kind === "done" || step.kind === "retry") {
        return step;
      }
    }
  } catch (err) {
    const interrupted = ctx.finishFromInterrupt();
    if (interrupted) {
      return { kind: "done", result: interrupted };
    }
    const isStreamError = err instanceof StreamError;
    const baseErrorId = isStreamError ? err.errorId : createErrorId(OMP_ERROR_FLAG.Transient);
    const errMessage = isStreamError
      ? err.message
      : err instanceof Error
        ? err.message
        : "Augment stream read failed.";
    const errStatus = isStreamError ? err.errorStatus : undefined;

    if (!state.firstByte && (await tryRetryPreFirstByte(ctx, state, EMPTY_RETRY_DELAY_MS))) {
      return { kind: "retry" };
    }
    closeOpenBlocks(ctx, state);
    return {
      kind: "done",
      result: ctx.finishError(
        "error",
        errMessage,
        finalizeErrorId(ctx, state, baseErrorId),
        errStatus,
      ),
    };
  }
  return { kind: "eof" };
}

async function finalizeAttempt(
  ctx: StreamRunContext,
  state: AttemptState,
): Promise<{ kind: "retry" } | { kind: "done"; result: AugmentStreamResult }> {
  const interrupted = ctx.finishFromInterrupt();
  if (interrupted) {
    return { kind: "done", result: interrupted };
  }

  if (!state.streamedText) {
    const fallback =
      state.mainTextFinished !== undefined && nonEmptyString(state.mainTextFinished) !== undefined
        ? state.mainTextFinished
        : state.rawResponseFallback;
    if (fallback.length > 0) {
      appendTextDelta(ctx, state, fallback);
    }
  }

  closeOpenBlocks(ctx, state);

  if (!state.terminalStop) {
    return {
      kind: "done",
      result: ctx.finishError(
        "error",
        "Augment stream ended without a terminal stop_reason.",
        finalizeErrorId(ctx, state, createErrorId(OMP_ERROR_FLAG.Transient)),
      ),
    };
  }

  if (state.terminalStop.stopReason === "error") {
    return {
      kind: "done",
      result: ctx.finishError(
        "error",
        state.terminalStop.errorMessage ?? "Augment stopped with a provider error.",
        state.terminalStop.errorId ?? createErrorId(OMP_ERROR_FLAG.ProviderFinishError),
      ),
    };
  }

  if (state.terminalStop.stopReason === "toolUse" && state.toolCallsEmitted.size === 0) {
    return {
      kind: "done",
      result: ctx.finishError(
        "error",
        "Augment ended with toolUse stop_reason but emitted no tool calls.",
        createErrorId(OMP_ERROR_FLAG.MalformedFunctionCall),
      ),
    };
  }

  if (state.terminalStop.stopReason === "stop" && ctx.output.content.length === 0) {
    if (!ctx.emptyRetryUsed && !ctx.callerAborted && !ctx.totalTimedOut) {
      ctx.emptyRetryUsed = true;
      try {
        await ctx.sleepImpl(ctx.emptyRetryDelayMs, ctx.totalController.signal);
      } catch {
        // Swallow sleep abort so the next loop iteration reports it via finishFromInterrupt().
      }
      return { kind: "retry" };
    }
    return {
      kind: "done",
      result: ctx.finishError(
        "error",
        "Augment returned an empty completion.",
        createErrorId(OMP_ERROR_FLAG.EmptyResponse),
      ),
    };
  }

  return { kind: "done", result: ctx.finishDone(state.terminalStop.stopReason ?? "stop") };
}

/**
 * Streams `POST <tenantURL>/chat-stream` over strict NDJSON with idle/total timeouts, bounded retries,
 * and OMP event sink emission. Resolves and ends `params.sink` for handled terminal outcomes; may reject
 * without touching the sink on preflight validation errors (such as invalid `creds.tenantURL`) or unexpected setup failures.
 */
export async function streamAugmentChat(
  params: StreamAugmentChatParams,
): Promise<AugmentStreamResult> {
  const origin = validateTenantUrl(params.creds.tenantURL);
  const endpoint = new URL("chat-stream", origin).toString();
  const now = params.now ?? Date.now;
  const startTime = now();
  const requestIdGenerator = params.requestIdGenerator ?? randomUUID;
  const totalTimeoutMs = params.totalTimeoutMs ?? TOTAL_TIMEOUT_MS;
  const totalController = new AbortController();

  const output: OutputMessage = {
    role: "assistant",
    content: [],
    api: "augment-chat-stream",
    provider: "augment",
    model: params.modelId,
    requestId: requestIdGenerator(),
    usage: emptyUsage(),
    stopReason: "stop",
    timestamp: startTime,
  };

  const ctx: StreamRunContext = {
    endpoint,
    fetchImpl: params.fetchImpl ?? globalThis.fetch,
    userAgent: params.userAgent ?? AUGMENT_USER_AGENT,
    idleTimeoutMs: params.idleTimeoutMs ?? IDLE_TIMEOUT_MS,
    emptyRetryDelayMs: params.emptyRetryDelayMs ?? EMPTY_RETRY_DELAY_MS,
    sleepImpl: params.sleepImpl ?? defaultSleep,
    now,
    startTime,
    params,
    output,
    totalController,
    preFirstByteRetryUsed: false,
    emptyRetryUsed: false,
    callerAborted: false,
    totalTimedOut: false,
    finishDone: (reason) => {
      const duration = Math.max(0, now() - startTime);
      output.stopReason = reason;
      output.duration = duration;
      params.sink.push({ type: "done", reason, message: output });
      params.sink.end();
      return {
        stopReason: reason,
        ...(output.upstreamModel ? { upstreamModel: output.upstreamModel } : {}),
        requestId: output.requestId,
        duration,
        ...(output.ttft !== undefined ? { ttft: output.ttft } : {}),
      };
    },
    finishError: (stopReason, errorMessage, errorId, errorStatus) => {
      const duration = Math.max(0, now() - startTime);
      output.stopReason = stopReason;
      output.errorMessage = errorMessage;
      output.errorId = errorId;
      if (errorStatus !== undefined) {
        output.errorStatus = errorStatus;
      }
      output.duration = duration;
      params.sink.push({ type: "error", reason: stopReason, error: output });
      params.sink.end();
      return {
        stopReason,
        ...(output.upstreamModel ? { upstreamModel: output.upstreamModel } : {}),
        requestId: output.requestId,
        errorMessage,
        ...(errorStatus !== undefined ? { errorStatus } : {}),
        errorId,
        duration,
        ...(output.ttft !== undefined ? { ttft: output.ttft } : {}),
      };
    },
    finishFromInterrupt: () => {
      if (ctx.callerAborted) {
        return ctx.finishError("aborted", "Request aborted.", createErrorId(OMP_ERROR_FLAG.Abort));
      }
      if (ctx.totalTimedOut) {
        return ctx.finishError(
          "error",
          `Augment request exceeded total timeout (${totalTimeoutMs}ms).`,
          createErrorId(OMP_ERROR_FLAG.Timeout, OMP_ERROR_FLAG.Transient),
        );
      }
      return undefined;
    },
  };

  const onCallerAbort = () => {
    ctx.callerAborted = true;
    totalController.abort();
  };
  if (params.signal?.aborted) {
    ctx.callerAborted = true;
    totalController.abort();
  }
  if (params.signal && !ctx.callerAborted) {
    params.signal.addEventListener("abort", onCallerAbort, { once: true });
  }
  const totalTimer = setTimeout(() => {
    ctx.totalTimedOut = true;
    totalController.abort();
  }, totalTimeoutMs);
  totalTimer.unref?.();

  params.sink.push({ type: "start", partial: output });

  try {
    for (let attempt = 0; ; attempt += 1) {
      const interrupted = ctx.finishFromInterrupt();
      if (interrupted) {
        return interrupted;
      }
      if (attempt !== 0) {
        output.requestId = requestIdGenerator();
      }
      const state = createAttemptState(ctx);
      const requestOutcome = await executeChatRequest(ctx, state);
      if (requestOutcome.kind === "done") {
        return requestOutcome.result;
      }
      if (requestOutcome.kind === "retry") {
        continue;
      }
      const streamOutcome = await consumeAttemptStream(ctx, state, requestOutcome.body);
      if (streamOutcome.kind === "done") {
        return streamOutcome.result;
      }
      if (streamOutcome.kind === "retry") {
        continue;
      }
      const finalOutcome = await finalizeAttempt(ctx, state);
      if (finalOutcome.kind === "done") {
        return finalOutcome.result;
      }
    }
  } finally {
    clearTimeout(totalTimer);
    if (params.signal) {
      params.signal.removeEventListener("abort", onCallerAbort);
    }
  }
}
