import { randomUUID } from "node:crypto";
import { AUGMENT_USER_AGENT, validateTenantUrl, type AugmentCredentials } from "../shared/auth.ts";
import {
  OMP_ERROR_FLAG,
  SKIP_THOUGHT_SIGNATURE,
  createErrorId,
  packThinkingSignature,
  type BuiltChatStreamPayload,
} from "./history.ts";

export const IDLE_TIMEOUT_MS = 120_000;
export const TOTAL_TIMEOUT_MS = 1_200_000;
export const EMPTY_RETRY_DELAY_MS = 500;
export const MAX_RETRY_AFTER_MS = 10_000;

const MAX_ERROR_BODY_CHARS = 500;
const AUGMENT_CONTEXT_TOO_LARGE_CODE = 7;
const NON_RETRIABLE_AUGMENT_CODES = new Set([12, 13, 14]);
const INTEGER_SECONDS_RE = /^\d+$/;
const REQUEST_TOO_LARGE_RE = /request_too_large/i;
const CONTEXT_WINDOW_OVERFLOW_RE = /\b(?:context window|context length|context too large|too many tokens|token limit)\b/i;
const REAUTH_HINT = "Run `omp login augment` to re-authenticate.";
const RETRIABLE_ERROR_MASK = OMP_ERROR_FLAG.Transient | OMP_ERROR_FLAG.UsageLimit | OMP_ERROR_FLAG.Timeout;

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
    content_delta?: string | null;
    summary_delta?: string | null;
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

interface OutputUsage {
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
  totalTokens: number;
  cost: { input: number; output: number; cacheRead: number; cacheWrite: number; total: number };
}

interface OutputMessage {
  role: "assistant";
  content: OutputContentBlock[];
  api: "augment-chat-stream";
  provider: "augment";
  model: string;
  upstreamModel?: string;
  requestId: string;
  usage: OutputUsage;
  stopReason: "stop" | "length" | "toolUse" | "error" | "aborted";
  errorMessage?: string;
  errorStatus?: number;
  errorId?: number;
  timestamp: number;
  duration?: number;
  ttft?: number;
}

type MappedStopReason = {
  terminal: boolean;
  stopReason?: "stop" | "length" | "toolUse" | "error";
  errorId?: number;
  errorMessage?: string;
};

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

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function nonEmptyString(value: unknown): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function emptyUsage(): OutputUsage {
  return {
    input: 0,
    output: 0,
    cacheRead: 0,
    cacheWrite: 0,
    totalTokens: 0,
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
  };
}

function parseRetryAfterMs(header: string | null | undefined, nowMs: number): number | undefined {
  const trimmed = nonEmptyString(header);
  if (!trimmed) {
    return undefined;
  }
  if (INTEGER_SECONDS_RE.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isFinite(seconds) ? Math.max(0, seconds * 1000) : undefined;
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return Math.max(0, dateMs - nowMs);
  }
  return undefined;
}

function formatErrorDetailsMessage(details: Record<string, unknown> | undefined): string | undefined {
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
  return parsed as AugmentStreamChunk;
}

// Reads one chunk from a stream reader while enforcing abort signal and per-read idle timeout.
async function readChunkWithGuards(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  idleTimeoutMs: number,
  signal?: AbortSignal,
): Promise<ReadableStreamReadResult<Uint8Array>> {
  if (signal?.aborted) {
    throw new StreamError(
      "Augment stream aborted",
      createErrorId(OMP_ERROR_FLAG.Abort),
      { kind: "abort" },
    );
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
      new StreamError(
        "Augment stream aborted",
        createErrorId(OMP_ERROR_FLAG.Abort),
        { kind: "abort" },
      ),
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

// Incrementally decodes and parses an Augment NDJSON stream with idle timeout and abort handling.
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

// Normalizes numeric and string Augment stop_reason values into terminal stream outcomes and error flags.
export function mapStopReason(raw: number | string | null | undefined): MappedStopReason {
  const normalized = typeof raw === "string" ? raw.trim() : raw;
  if (
    normalized === null
    || normalized === undefined
    || normalized === 0
    || normalized === "REASON_UNSPECIFIED"
    || normalized === "CHAT_STOP_REASON_UNSPECIFIED"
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

// Classifies a non-2xx Augment HTTP response into message, OMP errorId, retryability, and Retry-After delay.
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

  const errorDetails = parsed && isPlainObject(parsed.error_details) ? parsed.error_details : undefined;
  const errorCode = errorDetails && typeof errorDetails.code === "number" ? errorDetails.code : undefined;
  const errorReason = nonEmptyString(parsed?.error_reason) ?? nonEmptyString(parsed?.errorReason);
  const errorObj = parsed && isPlainObject(parsed.error) ? parsed.error : undefined;

  const rawMessage = formatErrorDetailsMessage(errorDetails)
    ?? nonEmptyString(parsed?.error)
    ?? nonEmptyString(errorObj?.display_error_message)
    ?? nonEmptyString(parsed?.message)
    ?? errorReason
    ?? (errorCode !== undefined ? defaultCodeMessage(errorCode) : undefined)
    ?? (trimmedBody.length > 0 ? trimmedBody.slice(0, MAX_ERROR_BODY_CHARS) : undefined)
    ?? `HTTP ${status}`;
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
  if (errorCode === AUGMENT_CONTEXT_TOO_LARGE_CODE || (status === 413 && CONTEXT_WINDOW_OVERFLOW_RE.test(message))) {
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
  if ((errorCode !== undefined && NON_RETRIABLE_AUGMENT_CODES.has(errorCode)) || status === 402 || status === 403) {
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
      new StreamError("Augment request aborted", createErrorId(OMP_ERROR_FLAG.Abort), { kind: "abort" }),
    );
  }
  const { promise, resolve, reject } = Promise.withResolvers<void>();
  const onAbort = () => {
    clearTimeout(timer);
    reject(
      new StreamError("Augment request aborted", createErrorId(OMP_ERROR_FLAG.Abort), { kind: "abort" }),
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

function parseToolArguments(inputJson: string | null | undefined, toolName: string): Record<string, unknown> {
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

function applyTokenUsage(usage: OutputUsage, raw: NonNullable<AugmentResultNode["token_usage"]>): void {
  if (typeof raw.input_tokens === "number" && Number.isFinite(raw.input_tokens)) {
    usage.input = raw.input_tokens;
  }
  if (typeof raw.output_tokens === "number" && Number.isFinite(raw.output_tokens)) {
    usage.output = raw.output_tokens;
  }
  if (typeof raw.cache_read_input_tokens === "number" && Number.isFinite(raw.cache_read_input_tokens)) {
    usage.cacheRead = raw.cache_read_input_tokens;
  }
  if (typeof raw.cache_creation_input_tokens === "number" && Number.isFinite(raw.cache_creation_input_tokens)) {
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

function describeChunkError(
  chunk: AugmentStreamChunk,
): { message: string; retryable: boolean; contextOverflow: boolean } {
  const details = isPlainObject(chunk.error_details) ? chunk.error_details : undefined;
  const code = details && typeof details.code === "number" ? details.code : undefined;
  const contextOverflow = code === AUGMENT_CONTEXT_TOO_LARGE_CODE;

  if (typeof chunk.error === "string") {
    const base = nonEmptyString(chunk.error)
      ?? formatErrorDetailsMessage(details)
      ?? (code !== undefined ? defaultCodeMessage(code) : undefined)
      ?? "Augment stream returned an error.";
    return { message: appendCodeIfMissing(base, code), retryable: false, contextOverflow };
  }

  const errorObj = isPlainObject(chunk.error) ? chunk.error : undefined;
  const base = nonEmptyString(errorObj?.display_error_message)
    ?? formatErrorDetailsMessage(details)
    ?? (code !== undefined ? defaultCodeMessage(code) : undefined)
    ?? "Augment stream returned an error.";
  const retryable = !contextOverflow && (errorObj?.is_retriable === true || errorObj?.should_backoff === true);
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

// Streams POST <tenantURL>/chat-stream over strict NDJSON with timeouts, bounded retries, and OMP event emission.
export async function streamAugmentChat(params: StreamAugmentChatParams): Promise<AugmentStreamResult> {
  const origin = validateTenantUrl(params.creds.tenantURL);
  const endpoint = new URL("chat-stream", origin).toString();
  const fetchImpl = params.fetchImpl ?? globalThis.fetch;
  const userAgent = params.userAgent ?? AUGMENT_USER_AGENT;
  const idleTimeoutMs = params.idleTimeoutMs ?? IDLE_TIMEOUT_MS;
  const totalTimeoutMs = params.totalTimeoutMs ?? TOTAL_TIMEOUT_MS;
  const emptyRetryDelayMs = params.emptyRetryDelayMs ?? EMPTY_RETRY_DELAY_MS;
  const sleepImpl = params.sleepImpl ?? defaultSleep;
  const requestIdGenerator = params.requestIdGenerator ?? randomUUID;
  const now = params.now ?? Date.now;

  const startTime = now();
  let currentRequestId = requestIdGenerator();
  const output: OutputMessage = {
    role: "assistant",
    content: [],
    api: "augment-chat-stream",
    provider: "augment",
    model: params.modelId,
    requestId: currentRequestId,
    usage: emptyUsage(),
    stopReason: "stop",
    timestamp: startTime,
  };

  let callerAborted = false;
  let totalTimedOut = false;
  const totalController = new AbortController();
  const onCallerAbort = () => {
    callerAborted = true;
    totalController.abort();
  };
  if (params.signal?.aborted) {
    callerAborted = true;
    totalController.abort();
  }
  if (params.signal && !callerAborted) {
    params.signal.addEventListener("abort", onCallerAbort, { once: true });
  }
  const totalTimer = setTimeout(() => {
    totalTimedOut = true;
    totalController.abort();
  }, totalTimeoutMs);
  totalTimer.unref?.();

  const finishDone = (reason: "stop" | "length" | "toolUse"): AugmentStreamResult => {
    const duration = Math.max(0, now() - startTime);
    output.stopReason = reason;
    output.duration = duration;
    params.sink.push({ type: "done", reason, message: output });
    params.sink.end();
    return {
      stopReason: reason,
      ...(output.upstreamModel ? { upstreamModel: output.upstreamModel } : {}),
      requestId: currentRequestId,
      duration,
      ...(output.ttft !== undefined ? { ttft: output.ttft } : {}),
    };
  };

  const finishError = (
    stopReason: "error" | "aborted",
    errorMessage: string,
    errorId: number,
    errorStatus?: number,
  ): AugmentStreamResult => {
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
      requestId: currentRequestId,
      errorMessage,
      ...(errorStatus !== undefined ? { errorStatus } : {}),
      errorId,
      duration,
      ...(output.ttft !== undefined ? { ttft: output.ttft } : {}),
    };
  };

  const finishFromInterrupt = (): AugmentStreamResult | undefined => {
    if (callerAborted) {
      return finishError("aborted", "Request aborted.", createErrorId(OMP_ERROR_FLAG.Abort));
    }
    if (totalTimedOut) {
      return finishError(
        "error",
        `Augment request exceeded total timeout (${totalTimeoutMs}ms).`,
        createErrorId(OMP_ERROR_FLAG.Timeout, OMP_ERROR_FLAG.Transient),
      );
    }
    return undefined;
  };

  params.sink.push({ type: "start", partial: output });

  let preFirstByteRetryUsed = false;
  let emptyRetryUsed = false;

  try {
    while (true) {
      const interruptedBeforeFetch = finishFromInterrupt();
      if (interruptedBeforeFetch) {
        return interruptedBeforeFetch;
      }

      output.content = [];
      output.usage = emptyUsage();
      output.upstreamModel = undefined;
      output.ttft = undefined;
      output.requestId = currentRequestId;

      let attemptFirstByte = false;
      let attemptEmittedContent = false;
      let streamedText = false;
      let rawResponseFallback = "";
      let mainTextFinished: string | undefined;
      let openTextIndex: number | undefined;
      let openThinkingIndex: number | undefined;
      const toolCallsEmitted = new Set<string>();
      let terminalStop: MappedStopReason | undefined;

      const closeText = () => {
        if (openTextIndex === undefined) {
          return;
        }
        const block = output.content[openTextIndex] as TextContentBlock;
        params.sink.push({ type: "text_end", contentIndex: openTextIndex, content: block.text, partial: output });
        openTextIndex = undefined;
      };

      const closeThinking = () => {
        if (openThinkingIndex === undefined) {
          return;
        }
        const block = output.content[openThinkingIndex] as ThinkingContentBlock;
        params.sink.push({
          type: "thinking_end",
          contentIndex: openThinkingIndex,
          content: block.thinking,
          partial: output,
        });
        openThinkingIndex = undefined;
      };

      const appendText = (delta: string) => {
        if (delta.length === 0) {
          return;
        }
        closeThinking();
        if (openTextIndex === undefined) {
          const block: TextContentBlock = { type: "text", text: "" };
          openTextIndex = output.content.push(block) - 1;
          attemptEmittedContent = true;
          params.sink.push({ type: "text_start", contentIndex: openTextIndex, partial: output });
        }
        const block = output.content[openTextIndex] as TextContentBlock;
        block.text += delta;
        params.sink.push({ type: "text_delta", contentIndex: openTextIndex, delta, partial: output });
      };

      const finalizeErrorId = (errorId: number, opts?: { retryAfterExceeded?: boolean }): number => {
        if (
          !preFirstByteRetryUsed
          || attemptEmittedContent
          || opts?.retryAfterExceeded
          || (errorId & RETRIABLE_ERROR_MASK) === 0
        ) {
          return errorId;
        }
        return errorId | OMP_ERROR_FLAG.RetriesExhausted;
      };

      const tryRetryPreFirstByte = async (delayMs: number): Promise<boolean> => {
        if (preFirstByteRetryUsed || attemptEmittedContent || callerAborted || totalTimedOut) {
          return false;
        }
        preFirstByteRetryUsed = true;
        try {
          await sleepImpl(delayMs, totalController.signal);
        } catch {
          // Swallow sleep abort so the next loop iteration reports it via finishFromInterrupt().
        }
        return true;
      };

      const idleController = new AbortController();
      let idleTimedOut = false;
      const idleTimer = setTimeout(() => {
        idleTimedOut = true;
        idleController.abort();
      }, idleTimeoutMs);
      idleTimer.unref?.();
      const fetchSignal = AbortSignal.any([totalController.signal, idleController.signal]);

      let response: Response;
      try {
        response = await fetchImpl(endpoint, {
          method: "POST",
          redirect: "error",
          headers: {
            Authorization: `Bearer ${params.creds.accessToken}`,
            "Content-Type": "application/json",
            "User-Agent": userAgent,
            "x-request-id": currentRequestId,
            "x-request-session-id": params.requestSessionId,
          },
          body: params.payload.bodyJson,
          signal: fetchSignal,
        });
      } catch (err) {
        clearTimeout(idleTimer);
        const interrupted = finishFromInterrupt();
        if (interrupted) {
          return interrupted;
        }
        if (await tryRetryPreFirstByte(EMPTY_RETRY_DELAY_MS)) {
          continue;
        }
        const errMessage = idleTimedOut
          ? `Augment request timed out after ${idleTimeoutMs}ms waiting for response headers.`
          : (err instanceof Error ? err.message : "Augment network request failed.");
        const baseErrorId = idleTimedOut
          ? createErrorId(OMP_ERROR_FLAG.Timeout, OMP_ERROR_FLAG.Transient)
          : createErrorId(OMP_ERROR_FLAG.Transient);
        return finishError("error", errMessage, finalizeErrorId(baseErrorId));
      }

      if (!response.ok) {
        let bodyText = "";
        try {
          bodyText = await readErrorBodyWithSignal(response, fetchSignal);
        } finally {
          clearTimeout(idleTimer);
        }
        const interrupted = finishFromInterrupt();
        if (interrupted) {
          return interrupted;
        }
        const failure = classifyHttpFailure(
          response.status,
          bodyText,
          response.headers?.get("retry-after"),
        );
        const withinRetryAfterCap = failure.retryAfterMs === undefined || failure.retryAfterMs <= MAX_RETRY_AFTER_MS;
        if (
          failure.retryable
          && withinRetryAfterCap
          && (await tryRetryPreFirstByte(failure.retryAfterMs ?? EMPTY_RETRY_DELAY_MS))
        ) {
          continue;
        }
        const finalMessage = failure.retryable && failure.retryAfterMs !== undefined
          ? `${failure.message} retry-after-ms=${failure.retryAfterMs}`
          : failure.message;
        const finalErrorId = failure.retryable
          ? finalizeErrorId(failure.errorId, { retryAfterExceeded: !withinRetryAfterCap })
          : failure.errorId;
        return finishError("error", finalMessage, finalErrorId, failure.errorStatus);
      }

      clearTimeout(idleTimer);

      if (!response.body) {
        if (await tryRetryPreFirstByte(EMPTY_RETRY_DELAY_MS)) {
          continue;
        }
        const baseErrorId = createErrorId(OMP_ERROR_FLAG.Transient);
        return finishError(
          "error",
          "Augment /chat-stream returned an empty response body.",
          finalizeErrorId(baseErrorId),
          response.status,
        );
      }

      let shouldRetryAttempt = false;
      try {
        for await (const chunk of parseNdjsonStream(response.body, {
          signal: totalController.signal,
          idleTimeoutMs,
          onFirstByte: () => {
            attemptFirstByte = true;
            if (output.ttft === undefined) {
              output.ttft = Math.max(0, now() - startTime);
            }
          },
        })) {
          const effectiveModel = nonEmptyString(chunk.effective_model_name);
          if (effectiveModel) {
            output.upstreamModel = effectiveModel;
          }

          if (chunk.summarize_and_retry === true) {
            closeThinking();
            closeText();
            return finishError(
              "error",
              "Augment requested context summarization before retrying.",
              createErrorId(OMP_ERROR_FLAG.ContextOverflow),
            );
          }

          if (chunk.error !== null && chunk.error !== undefined) {
            const chunkError = describeChunkError(chunk);
            if (chunkError.contextOverflow) {
              closeThinking();
              closeText();
              return finishError("error", chunkError.message, createErrorId(OMP_ERROR_FLAG.ContextOverflow));
            }
            if (chunkError.retryable) {
              if (await tryRetryPreFirstByte(EMPTY_RETRY_DELAY_MS)) {
                shouldRetryAttempt = true;
                break;
              }
              closeThinking();
              closeText();
              return finishError(
                "error",
                chunkError.message,
                finalizeErrorId(createErrorId(OMP_ERROR_FLAG.Transient)),
              );
            }
            closeThinking();
            closeText();
            return finishError("error", chunkError.message, createErrorId());
          }

          let pendingChunkText = typeof chunk.text === "string" && chunk.text.length > 0 ? chunk.text : undefined;
          const flushPendingChunkText = () => {
            if (pendingChunkText === undefined) {
              return;
            }
            streamedText = true;
            appendText(pendingChunkText);
            pendingChunkText = undefined;
          };

          if (Array.isArray(chunk.nodes)) {
            for (const node of chunk.nodes) {
              if (!node || typeof node.type !== "number") {
                continue;
              }
              if (
                node.type === RESULT_NODE.WORKSPACE_FILE_CHUNKS
                || node.type === RESULT_NODE.TOOL_USE_START
              ) {
                continue;
              }
              if (node.type === RESULT_NODE.RAW_RESPONSE) {
                if (typeof node.content === "string" && node.content.length > 0) {
                  rawResponseFallback += node.content;
                }
                continue;
              }
              if (node.type === RESULT_NODE.MAIN_TEXT_FINISHED) {
                if (typeof node.content === "string") {
                  mainTextFinished = node.content;
                }
                continue;
              }
              if (node.type === RESULT_NODE.TOKEN_USAGE) {
                if (node.token_usage) {
                  applyTokenUsage(output.usage, node.token_usage);
                }
                continue;
              }
              if (node.type === RESULT_NODE.BILLING_METADATA) {
                if (node.billing_metadata) {
                  applyBillingMetadata(output, node.billing_metadata);
                }
                continue;
              }
              if (node.type === RESULT_NODE.THINKING) {
                const thinking = node.thinking;
                if (!thinking) {
                  continue;
                }
                const text = thinking.content || thinking.summary || "";
                const encrypted = thinking.encrypted_content || undefined;
                const provider = node.metadata?.provider || undefined;
                if (!text && !encrypted) {
                  continue;
                }
                closeText();
                if (openThinkingIndex === undefined) {
                  const block: ThinkingContentBlock = { type: "thinking", thinking: "" };
                  openThinkingIndex = output.content.push(block) - 1;
                  attemptEmittedContent = true;
                  params.sink.push({ type: "thinking_start", contentIndex: openThinkingIndex, partial: output });
                }
                const block = output.content[openThinkingIndex] as ThinkingContentBlock;
                if (text) {
                  block.thinking += text;
                  params.sink.push({
                    type: "thinking_delta",
                    contentIndex: openThinkingIndex,
                    delta: text,
                    partial: output,
                  });
                }
                if (encrypted) {
                  block.thinkingSignature = packThinkingSignature(provider, encrypted);
                  closeThinking();
                }
                continue;
              }
              if (node.type === RESULT_NODE.TOOL_USE) {
                const toolUse = node.tool_use;
                if (!toolUse || toolUse.is_partial === true) {
                  continue;
                }
                flushPendingChunkText();
                if (params.payload.forbidToolCalls) {
                  closeThinking();
                  closeText();
                  return finishError(
                    "error",
                    "Augment returned a tool call when toolChoice was set to none.",
                    createErrorId(OMP_ERROR_FLAG.ProviderFinishError),
                  );
                }
                const toolUseId = nonEmptyString(toolUse.tool_use_id);
                const toolName = nonEmptyString(toolUse.tool_name);
                if (!toolUseId || !toolName) {
                  closeThinking();
                  closeText();
                  return finishError(
                    "error",
                    "Augment returned a tool call with a missing tool_use_id or tool_name.",
                    createErrorId(OMP_ERROR_FLAG.MalformedFunctionCall),
                  );
                }
                if (toolCallsEmitted.has(toolUseId)) {
                  continue;
                }
                const args = parseToolArguments(toolUse.input_json, toolName);
                closeThinking();
                closeText();
                toolCallsEmitted.add(toolUseId);
                const rawGoogleTs = node.metadata?.google_ts;
                const thoughtSignature = typeof rawGoogleTs === "string"
                  && rawGoogleTs.length > 0
                  && rawGoogleTs !== SKIP_THOUGHT_SIGNATURE
                  ? rawGoogleTs
                  : undefined;
                const toolCall: ToolCallContentBlock = {
                  type: "toolCall",
                  id: toolUseId,
                  name: toolName,
                  arguments: args,
                  ...(thoughtSignature ? { thoughtSignature } : {}),
                };
                const contentIndex = output.content.push(toolCall) - 1;
                attemptEmittedContent = true;
                params.sink.push({ type: "toolcall_start", contentIndex, partial: output });
                params.sink.push({ type: "toolcall_end", contentIndex, toolCall, partial: output });
              }
            }
          }

          flushPendingChunkText();

          if (chunk.stop_reason !== undefined) {
            const mapped = mapStopReason(chunk.stop_reason);
            if (mapped.terminal && (!terminalStop || (terminalStop.stopReason !== "error" && mapped.stopReason !== "stop"))) {
              terminalStop = mapped;
            }
          }
        }
      } catch (err) {
        const interrupted = finishFromInterrupt();
        if (interrupted) {
          return interrupted;
        }
        const isStreamError = err instanceof StreamError;
        const baseErrorId = isStreamError ? err.errorId : createErrorId(OMP_ERROR_FLAG.Transient);
        const errMessage = isStreamError
          ? err.message
          : (err instanceof Error ? err.message : "Augment stream read failed.");
        const errStatus = isStreamError ? err.errorStatus : undefined;

        if (!attemptFirstByte && (await tryRetryPreFirstByte(EMPTY_RETRY_DELAY_MS))) {
          continue;
        }
        closeThinking();
        closeText();
        return finishError("error", errMessage, finalizeErrorId(baseErrorId), errStatus);
      }

      if (shouldRetryAttempt) {
        continue;
      }

      const interruptedAfterStream = finishFromInterrupt();
      if (interruptedAfterStream) {
        return interruptedAfterStream;
      }

      if (!streamedText) {
        const fallback = nonEmptyString(mainTextFinished) !== undefined
          ? mainTextFinished!
          : rawResponseFallback;
        if (fallback.length > 0) {
          appendText(fallback);
        }
      }

      closeThinking();
      closeText();

      if (!terminalStop) {
        return finishError(
          "error",
          "Augment stream ended without a terminal stop_reason.",
          finalizeErrorId(createErrorId(OMP_ERROR_FLAG.Transient)),
        );
      }

      if (terminalStop.stopReason === "error") {
        return finishError(
          "error",
          terminalStop.errorMessage ?? "Augment stopped with a provider error.",
          terminalStop.errorId ?? createErrorId(OMP_ERROR_FLAG.ProviderFinishError),
        );
      }

      if (terminalStop.stopReason === "toolUse" && toolCallsEmitted.size === 0) {
        return finishError(
          "error",
          "Augment ended with toolUse stop_reason but emitted no tool calls.",
          createErrorId(OMP_ERROR_FLAG.MalformedFunctionCall),
        );
      }

      if (terminalStop.stopReason === "stop" && output.content.length === 0) {
        if (!emptyRetryUsed && !callerAborted && !totalTimedOut) {
          emptyRetryUsed = true;
          try {
            await sleepImpl(emptyRetryDelayMs, totalController.signal);
          } catch {
            // Swallow sleep abort so the next loop iteration reports it via finishFromInterrupt().
            continue;
          }
          currentRequestId = requestIdGenerator();
          continue;
        }
        return finishError(
          "error",
          "Augment returned an empty completion.",
          createErrorId(OMP_ERROR_FLAG.EmptyResponse),
        );
      }

      return finishDone(terminalStop.stopReason ?? "stop");
    }
  } finally {
    clearTimeout(totalTimer);
    if (params.signal) {
      params.signal.removeEventListener("abort", onCallerAbort);
    }
  }
}
