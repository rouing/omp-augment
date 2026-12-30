/**
 * @module provider/history
 * Pure request builder for Augment `/chat-stream`: converts OMP conversation history, tool calls,
 * thinking signatures, and images into sanitized, size-checked wire payloads.
 * Invariant: performs zero network I/O and rejects oversized or malformed requests via {@link AugmentRequestError}.
 */

import { createHash, randomUUID } from "node:crypto";
import { isPlainObject } from "../shared/utils.ts";

/** Maximum serialized UTF-8 request body size in bytes accepted by `/chat-stream` (14 MiB). */
export const MAX_REQUEST_BYTES = 14_680_064;
/** Maximum decoded image payload size in bytes (4.5 MiB). */
export const MAX_IMAGE_BYTES = 4_718_592;
/** Maximum allowed image width or height in pixels. */
export const MAX_IMAGE_DIM = 2000;
/** Maximum entries retained in the process-local image validation LRU cache. */
export const IMAGE_VALIDATION_CACHE_LIMIT = 64;
/** Sentinel `google_ts` marker instructing Gemini replay to skip thought-signature validation. */
export const SKIP_THOUGHT_SIGNATURE = "skip_thought_signature_validator";

/** Local mirror of `@oh-my-pi/pi-ai/error` `Flag` bitmasks; asserted for exact parity on extension load. */
export const OMP_ERROR_FLAG = {
  Class: 0x0000_1000,
  RetriesExhausted: 0x0000_0400,
  EmptyResponse: 0x0000_2000,
  ContentBlocked: 0x0000_8000,
  Transient: 0x0002_0000,
  Timeout: 0x0004_0000,
  UsageLimit: 0x0008_0000,
  MalformedFunctionCall: 0x0020_0000,
  ProviderFinishError: 0x0040_0000,
  ContextOverflow: 0x0080_0000,
  AuthFailed: 0x0100_0000,
  Abort: 0x0800_0000,
  PayloadRejected: 0x8000_0000,
} as const;

const AUGMENT_UUID_NAMESPACE = Buffer.from("d4e5f6a71b2c4d3e9f0a2b3c4d5e6f70", "hex");
const CANONICAL_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TOOL_CALL_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const MAX_TOOL_CALL_ID_LEN = 64;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;
const SYNTHETIC_TOOL_RESULT_TEXT = "[Tool execution was interrupted or unavailable]";
const TOOL_CHOICE_NONE_INSTRUCTION =
  "Do not call any tools in this response; answer with plain text only.";
const TOOL_CHOICE_REQUIRED_INSTRUCTION = "You must invoke at least one tool in this response.";

const OPENAI_RESPONSES_APIS: Record<string, true> = {
  "openai-responses": true,
  "openai-codex-responses": true,
  "azure-openai-responses": true,
};

const IMAGE_FORMAT_BY_MIME: Record<string, 1 | 2 | 3 | 4> = {
  "image/png": 1,
  "image/jpeg": 2,
  "image/jpg": 2,
  "image/gif": 3,
  "image/webp": 4,
};

export interface AugmentImage {
  image_data: string;
  format: 1 | 2 | 3 | 4;
}

export type AugmentToolResultContent =
  { type: 1; text_content: string } | { type: 2; image_content: AugmentImage };

export type AugmentRequestNode =
  | { id: number; type: 0; text_node: { content: string } }
  | {
      id: number;
      type: 1;
      tool_result_node: {
        tool_use_id: string;
        content: string;
        is_error: boolean;
        content_nodes?: AugmentToolResultContent[];
      };
    }
  | { id: number; type: 2; image_node: AugmentImage };

export type AugmentReplayNode =
  | { id: number; type: 0; content: string }
  | {
      id: number;
      type: 5;
      content: "";
      tool_use: { tool_use_id: string; tool_name: string; input_json: string };
      metadata: { google_ts: string };
    }
  | {
      id: number;
      type: 8;
      content: "";
      thinking: { content: string; summary?: string; encrypted_content?: string };
      metadata?: { provider: string };
    };

export interface AugmentChatExchange {
  request_message: string;
  request_id: string;
  request_nodes: AugmentRequestNode[];
  response_text: string;
  response_nodes: AugmentReplayNode[];
}

export interface AugmentToolDefinition {
  name: string;
  description: string;
  input_schema_json: string;
  tool_safety: 0;
}

export interface AugmentChatStreamRequest {
  message: string;
  chat_history: AugmentChatExchange[];
  nodes: AugmentRequestNode[];
  tool_definitions: AugmentToolDefinition[];
  blobs: { checkpoint_id?: string; added_blobs: string[]; deleted_blobs: string[] };
  user_guided_blobs: string[];
  external_source_ids: string[];
  rules: never[];
  skills: never[];
  model: string;
  mode: "CLI_AGENT";
  enable_parallel_tool_use: true;
  feature_detection_flags: { support_parallel_tool_use: true };
  conversation_id?: string;
  reasoning_effort?: string;
  user_guidelines?: string;
}

export interface BuiltChatStreamPayload {
  bodyJson: string;
  byteLength: number;
  forbidToolCalls: boolean;
  request: AugmentChatStreamRequest;
}

export interface ToolLike {
  name: string;
  description?: string;
  parameters?: unknown;
}

export interface TextBlockLike {
  type: "text";
  text: string;
}

export interface ImageBlockLike {
  type: "image";
  data: string;
  mimeType: string;
}

export interface ThinkingBlockLike {
  type: "thinking";
  thinking: string;
  thinkingSignature?: string;
}

export interface RedactedThinkingBlockLike {
  type: "redactedThinking";
  data?: string;
}

export interface ToolCallBlockLike {
  type: "toolCall";
  id: string;
  name: string;
  arguments?: unknown;
  thoughtSignature?: string;
}

export type UserContentBlockLike = TextBlockLike | ImageBlockLike | { type: string };
export type AssistantContentBlockLike =
  | TextBlockLike
  | ThinkingBlockLike
  | RedactedThinkingBlockLike
  | ToolCallBlockLike
  | { type: string };

export interface UserMessageLike {
  role: "user" | "developer";
  content: string | readonly UserContentBlockLike[];
}

export interface AssistantMessageLike {
  role: "assistant";
  content: readonly AssistantContentBlockLike[];
  provider?: string;
  api?: string;
  stopReason?: string;
}

export interface ToolResultMessageLike {
  role: "toolResult";
  toolCallId: string;
  toolName?: string;
  content: string | readonly UserContentBlockLike[];
  isError?: boolean;
}

export type MessageLike = UserMessageLike | AssistantMessageLike | ToolResultMessageLike;

export interface ModelLike {
  id: string;
  thinking?: {
    efforts?: readonly string[];
    defaultLevel?: string;
  };
}

export interface ContextLike<TTool extends ToolLike = ToolLike> {
  systemPrompt?: readonly string[] | string;
  messages: readonly MessageLike[];
  tools?: readonly TTool[];
}

export interface BuildRequestOptions {
  sessionId?: string;
  reasoning?: string;
  disableReasoning?: boolean;
  toolChoice?: unknown;
}

export interface BuildRequestConfig<TTool extends ToolLike = ToolLike> {
  toolSchemaConverter: (tool: TTool) => unknown;
  idGenerator?: () => string;
}

export interface ToolCallIdNormalizer {
  registerToolCall(rawId: string, api?: string): string;
  resolveToolResult(rawId: string): string | null;
  beginAssistantTurn(): void;
}

/** Bitwise-ORs OMP error flags while always setting {@link OMP_ERROR_FLAG.Class}. */
export function createErrorId(...flags: number[]): number {
  let id = OMP_ERROR_FLAG.Class;
  for (const flag of flags) {
    id |= flag;
  }
  return id;
}

/** Thrown before network I/O when a request violates Augment or OMP payload constraints. */
export class AugmentRequestError extends Error {
  errorId: number;
  errorStatus?: number;

  constructor(message: string, errorId: number, errorStatus?: number) {
    super(message);
    this.name = "AugmentRequestError";
    this.errorId = errorId;
    this.errorStatus = errorStatus;
  }
}

// Returns a shallow copy with well-formed keys when any own key contains a lone UTF-16 surrogate.
function sanitizePlainObjectKeys(record: Record<string, unknown>): Record<string, unknown> {
  let hasMalformedKey = false;
  for (const k in record) {
    if (Object.hasOwn(record, k) && !k.isWellFormed()) {
      hasMalformedKey = true;
      break;
    }
  }
  if (!hasMalformedKey) {
    return record;
  }
  const copy: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const k in record) {
    if (Object.hasOwn(record, k)) {
      copy[k.toWellFormed()] = record[k];
    }
  }
  return copy;
}

// Serializes JSON while replacing unpaired UTF-16 surrogates in string values and plain-object keys.
function stringifySanitized(value: unknown): string {
  return JSON.stringify(value, (_key, item: unknown) => {
    if (typeof item === "string") {
      return item.toWellFormed();
    }
    if (!isPlainObject(item)) {
      return item;
    }
    const proto: unknown = Object.getPrototypeOf(item);
    if (proto === Object.prototype || proto === null) {
      return sanitizePlainObjectKeys(item);
    }
    return item;
  });
}

/** Replaces unpaired UTF-16 high/low surrogates with U+FFFD while preserving valid surrogate pairs. */
export function sanitizeSurrogates(text: string): string {
  return text.toWellFormed();
}

/** Passes canonical UUIDs through lowercased; otherwise derives a deterministic RFC 4122 UUIDv5 in the Augment namespace. */
export function toUuidV5(input: string): string {
  if (CANONICAL_UUID_RE.test(input)) {
    return input.toLowerCase();
  }
  const digest = createHash("sha1").update(AUGMENT_UUID_NAMESPACE).update(input, "utf8").digest();
  const bytes = Buffer.from(digest.subarray(0, 16));
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x50;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/** Packs an Augment thinking `encrypted_content` blob with its optional provider tag in a v1 JSON envelope. */
export function packThinkingSignature(
  provider: string | undefined,
  encryptedContent: string,
): string {
  return JSON.stringify({ v: 1, p: provider ?? "", s: encryptedContent });
}

/** Unpacks a v1 Augment thinking signature envelope; returns `null` for foreign, empty, or malformed values. */
export function unpackThinkingSignature(
  raw: string | undefined,
): { provider?: string; encryptedContent: string } | null {
  if (typeof raw !== "string" || raw.length === 0) {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!isPlainObject(parsed)) {
    return null;
  }
  const record = parsed;
  if (
    record.v !== 1 ||
    typeof record.p !== "string" ||
    typeof record.s !== "string" ||
    record.s.length === 0
  ) {
    return null;
  }
  return record.p.length > 0
    ? { provider: record.p, encryptedContent: record.s }
    : { encryptedContent: record.s };
}

// Reads an ASCII string of length len starting at offset.
function readAscii(bytes: Uint8Array, offset: number, len: number): string {
  let text = "";
  for (let i = 0; i < len; i += 1) {
    const byte = bytes[offset + i];
    if (byte !== undefined) {
      text += String.fromCharCode(byte);
    }
  }
  return text;
}

// Parses PNG dimensions from the IHDR chunk header.
function inspectPngDimensions(
  bytes: Uint8Array,
  view: DataView,
): { width: number; height: number } | null {
  if (bytes.length < 24) {
    return null;
  }
  for (let i = 0; i < PNG_SIGNATURE.length; i += 1) {
    if (bytes[i] !== PNG_SIGNATURE[i]) {
      return null;
    }
  }
  if (view.getUint32(8, false) < 13 || readAscii(bytes, 12, 4) !== "IHDR") {
    return null;
  }
  const width = view.getUint32(16, false);
  const height = view.getUint32(20, false);
  return width > 0 && height > 0 ? { width, height } : null;
}

// Parses GIF87a/GIF89a logical screen dimensions.
function inspectGifDimensions(
  bytes: Uint8Array,
  view: DataView,
): { width: number; height: number } | null {
  if (bytes.length < 10) {
    return null;
  }
  const header = readAscii(bytes, 0, 6);
  if (header !== "GIF87a" && header !== "GIF89a") {
    return null;
  }
  const width = view.getUint16(6, true);
  const height = view.getUint16(8, true);
  return width > 0 && height > 0 ? { width, height } : null;
}

// Scans JPEG markers for SOF0..SOF15 while skipping standalone RST/TEM markers and stopping at 0x00/EOI/SOS.
function inspectJpegDimensions(
  bytes: Uint8Array,
  view: DataView,
): { width: number; height: number } | null {
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    return null;
  }
  let offset = 2;
  while (offset < bytes.length) {
    if (bytes[offset] !== 0xff) {
      return null;
    }
    while (offset < bytes.length && bytes[offset] === 0xff) {
      offset += 1;
    }
    const marker = bytes[offset];
    if (marker === undefined) {
      return null;
    }
    offset += 1;
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      continue;
    }
    if (marker === 0x00 || marker === 0xd9 || marker === 0xda) {
      return null;
    }
    if (offset + 2 > bytes.length) {
      return null;
    }
    const segmentLength = view.getUint16(offset, false);
    if (segmentLength < 2 || offset + segmentLength > bytes.length) {
      return null;
    }
    const isSof =
      marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
    if (isSof) {
      if (segmentLength < 7 || offset + 7 > bytes.length) {
        return null;
      }
      const height = view.getUint16(offset + 3, false);
      const width = view.getUint16(offset + 5, false);
      return width > 0 && height > 0 ? { width, height } : null;
    }
    offset += segmentLength;
  }
  return null;
}

// Parses WebP container dimensions from VP8X, VP8L, or lossy VP8 chunks.
function inspectWebpDimensions(
  bytes: Uint8Array,
  view: DataView,
): { width: number; height: number } | null {
  if (bytes.length < 12 || readAscii(bytes, 0, 4) !== "RIFF" || readAscii(bytes, 8, 4) !== "WEBP") {
    return null;
  }
  let offset = 12;
  while (offset + 8 <= bytes.length) {
    const fourcc = readAscii(bytes, offset, 4);
    const chunkSize = view.getUint32(offset + 4, true);
    const start = offset + 8;
    if (start + chunkSize > bytes.length) {
      return null;
    }
    if (fourcc === "VP8X") {
      if (chunkSize < 10) {
        return null;
      }
      const width =
        1 +
        (view.getUint8(start + 4) |
          (view.getUint8(start + 5) << 8) |
          (view.getUint8(start + 6) << 16));
      const height =
        1 +
        (view.getUint8(start + 7) |
          (view.getUint8(start + 8) << 8) |
          (view.getUint8(start + 9) << 16));
      return { width, height };
    }
    if (fourcc === "VP8L") {
      if (chunkSize < 5 || bytes[start] !== 0x2f) {
        return null;
      }
      const bits = view.getUint32(start + 1, true);
      const width = 1 + (bits & 0x3fff);
      const height = 1 + ((bits >>> 14) & 0x3fff);
      return { width, height };
    }
    if (fourcc === "VP8 ") {
      if (chunkSize < 10) {
        return null;
      }
      if (
        (view.getUint8(start) & 1) !== 0 ||
        bytes[start + 3] !== 0x9d ||
        bytes[start + 4] !== 0x01 ||
        bytes[start + 5] !== 0x2a
      ) {
        return null;
      }
      const width = view.getUint16(start + 6, true) & 0x3fff;
      const height = view.getUint16(start + 8, true) & 0x3fff;
      return width > 0 && height > 0 ? { width, height } : null;
    }
    offset = start + chunkSize + (chunkSize & 1);
  }
  return null;
}

/** Parses pixel dimensions from PNG, JPEG, GIF, or WebP headers without external dependencies; returns `null` if unsupported or corrupt. */
export function inspectImageDimensions(
  bytes: Uint8Array,
  mimeType: string,
): { width: number; height: number } | null {
  const mime = mimeType.toLowerCase().split(";")[0]?.trim() ?? "";
  const format = Object.hasOwn(IMAGE_FORMAT_BY_MIME, mime) ? IMAGE_FORMAT_BY_MIME[mime] : undefined;
  if (!format) {
    return null;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (format === 1) {
    return inspectPngDimensions(bytes, view);
  }
  if (format === 2) {
    return inspectJpegDimensions(bytes, view);
  }
  if (format === 3) {
    return inspectGifDimensions(bytes, view);
  }
  return inspectWebpDimensions(bytes, view);
}

// Returns the prefix before '|' for OpenAI Responses composite IDs, or the full ID otherwise.
function responsesPrefix(rawId: string): string {
  const pipe = rawId.indexOf("|");
  return pipe > 0 ? rawId.slice(0, pipe) : rawId;
}

// Builds a sanitized tool-call ID capped at 64 chars with a deterministic SHA-256 suffix.
function buildHashedToolCallId(key: string, attempt: number): string {
  const sanitized = key.replace(/[^a-zA-Z0-9_-]/g, "_").replace(/^_+|_+$/g, "") || "call";
  const hashInput = attempt === 0 ? key : `${key}\0${attempt}`;
  const suffix = createHash("sha256").update(hashInput, "utf8").digest("hex").slice(0, 10);
  const maxPrefix = MAX_TOOL_CALL_ID_LEN - suffix.length - 1;
  return `${sanitized.slice(0, maxPrefix)}_${suffix}`;
}

/** Normalizes a tool-call ID to `^[a-zA-Z0-9_-]{1,64}$`, hashing with SHA-256 and resolving collisions when `usedIds` is supplied. */
export function normalizeToolCallId(rawId: string, usedIds?: Set<string>): string {
  if (TOOL_CALL_ID_RE.test(rawId) && (!usedIds || !usedIds.has(rawId))) {
    usedIds?.add(rawId);
    return rawId;
  }
  let attempt = 0;
  while (true) {
    const candidate = buildHashedToolCallId(rawId, attempt);
    if (!usedIds || !usedIds.has(candidate)) {
      usedIds?.add(candidate);
      return candidate;
    }
    attempt += 1;
  }
}

/** Creates isolated per-request state for normalizing and pairing assistant tool calls with subsequent tool results. */
export function createToolCallIdNormalizer(): ToolCallIdNormalizer {
  const usedIds = new Set<string>();
  const activeExact = new Map<string, string>();
  const activeResponses = new Map<string, string>();

  return {
    beginAssistantTurn(): void {
      activeExact.clear();
      activeResponses.clear();
    },
    registerToolCall(rawId: string, api?: string): string {
      const isResponses = Boolean(api && Object.hasOwn(OPENAI_RESPONSES_APIS, api));
      const key = isResponses ? responsesPrefix(rawId) : rawId;
      const normalized = normalizeToolCallId(key, usedIds);
      activeExact.set(rawId, normalized);
      if (isResponses) {
        activeResponses.set(key, normalized);
      }
      return normalized;
    },
    resolveToolResult(rawId: string): string | null {
      const exact = activeExact.get(rawId);
      if (exact !== undefined) {
        return exact;
      }
      if (rawId.includes("|")) {
        return activeResponses.get(responsesPrefix(rawId)) ?? null;
      }
      return null;
    },
  };
}

// Preserves readonly element typing where lib Array.isArray widens to any[].
function isReadonlyArray<T>(value: unknown): value is readonly T[] {
  return Array.isArray(value);
}

// Joins systemPrompt strings with blank lines without escaping braces.
function joinSystemPrompt(systemPrompt: readonly string[] | string | undefined): string {
  if (Array.isArray(systemPrompt)) {
    return systemPrompt.filter((part): part is string => typeof part === "string").join("\n\n");
  }
  return typeof systemPrompt === "string" ? systemPrompt : "";
}

// Appends a toolChoice directive to user_guidelines.
function appendInstruction(guidelines: string | undefined, instruction: string): string {
  return guidelines && guidelines.length > 0 ? `${guidelines}\n\n${instruction}` : instruction;
}

export type ImageValidationOutcome =
  | { readonly ok: true; readonly format: 1 | 2 | 3 | 4 }
  | { readonly ok: false; readonly reason: string };

// Bounded LRU cache storing only validation outcomes keyed by `${mime}\0${sha256(data)}` (never raw base64).
const imageValidationCache = new Map<string, ImageValidationOutcome>();

function getCachedImageValidation(key: string): ImageValidationOutcome | undefined {
  const hit = imageValidationCache.get(key);
  if (hit === undefined) {
    return undefined;
  }
  imageValidationCache.delete(key);
  imageValidationCache.set(key, hit);
  return hit;
}

function setCachedImageValidation(key: string, outcome: ImageValidationOutcome): void {
  if (imageValidationCache.size >= IMAGE_VALIDATION_CACHE_LIMIT) {
    const oldestKey = imageValidationCache.keys().next().value;
    if (oldestKey !== undefined) {
      imageValidationCache.delete(oldestKey);
    }
  }
  imageValidationCache.set(key, outcome);
}

/** Clears the bounded image validation LRU cache (used by deterministic tests). */
export function clearImageValidationCache(): void {
  imageValidationCache.clear();
}

/** Returns a snapshot of cached image validation keys and outcomes in LRU-to-MRU order. */
export function getImageValidationCacheSnapshot(): {
  size: number;
  keys: string[];
  outcomes: ImageValidationOutcome[];
} {
  return {
    size: imageValidationCache.size,
    keys: [...imageValidationCache.keys()],
    outcomes: [...imageValidationCache.values()],
  };
}

function computeImageValidationOutcome(
  cleaned: string,
  mime: string,
  format: 1 | 2 | 3 | 4,
): ImageValidationOutcome {
  if (cleaned.length === 0 || cleaned.length % 4 === 1 || !BASE64_RE.test(cleaned)) {
    return { ok: false, reason: "invalid base64 image data" };
  }
  const bytes = Buffer.from(cleaned, "base64");
  if (bytes.byteLength === 0) {
    return { ok: false, reason: "empty image data" };
  }
  if (bytes.byteLength > MAX_IMAGE_BYTES) {
    return { ok: false, reason: `image size ${bytes.byteLength} bytes exceeds ${MAX_IMAGE_BYTES}` };
  }
  const dims = inspectImageDimensions(bytes, mime);
  if (!dims) {
    return { ok: false, reason: "corrupt or unsupported image header" };
  }
  if (dims.width > MAX_IMAGE_DIM || dims.height > MAX_IMAGE_DIM) {
    return {
      ok: false,
      reason: `image dimensions ${dims.width}x${dims.height} exceed ${MAX_IMAGE_DIM}x${MAX_IMAGE_DIM}`,
    };
  }
  return { ok: true, format };
}

/** Decodes and validates a base64 image block against allowed MIME types, {@link MAX_IMAGE_BYTES}, and {@link MAX_IMAGE_DIM}. */
export function validateImageBlock(
  block: ImageBlockLike,
): { ok: true; image: AugmentImage } | { readonly ok: false; readonly reason: string } {
  const mime =
    typeof block.mimeType === "string"
      ? (block.mimeType.toLowerCase().split(";")[0]?.trim() ?? "")
      : "";
  const format = Object.hasOwn(IMAGE_FORMAT_BY_MIME, mime) ? IMAGE_FORMAT_BY_MIME[mime] : undefined;
  if (!format) {
    return { ok: false, reason: `unsupported MIME type "${mime || "unknown"}"` };
  }
  if (typeof block.data !== "string") {
    return { ok: false, reason: "missing image data" };
  }
  const cacheKey = `${mime}\0${createHash("sha256").update(block.data, "utf8").digest("hex")}`;
  const cached = getCachedImageValidation(cacheKey);
  if (cached !== undefined) {
    if (!cached.ok) {
      return cached;
    }
    const cleaned = block.data.replace(/\s+/g, "");
    return { ok: true, image: { image_data: cleaned, format: cached.format } };
  }
  const cleaned = block.data.replace(/\s+/g, "");
  const outcome = computeImageValidationOutcome(cleaned, mime, format);
  setCachedImageValidation(cacheKey, outcome);
  if (!outcome.ok) {
    return outcome;
  }
  return { ok: true, image: { image_data: cleaned, format: outcome.format } };
}

// Computes the index of the last user-role message (hard failure on invalid images applies strictly there).
function findStrictImageMessageIndex(messages: readonly MessageLike[]): number {
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    if (messages[i]?.role === "user") {
      return i;
    }
  }
  return -1;
}

// Resolves reasoning_effort from model.thinking.efforts and stream options.
function resolveReasoningEffort(
  model: ModelLike,
  options: BuildRequestOptions,
): string | undefined {
  const efforts = model.thinking?.efforts ?? [];
  if (efforts.length === 0) {
    return undefined;
  }
  if (options.disableReasoning === true) {
    return efforts[0];
  }
  if (typeof options.reasoning === "string" && options.reasoning.length > 0) {
    if (efforts.includes(options.reasoning)) {
      return options.reasoning;
    }
    const defaultLevel = model.thinking?.defaultLevel;
    if (defaultLevel && efforts.includes(defaultLevel)) {
      return defaultLevel;
    }
  }
  return undefined;
}

// Extracts the tool name from forced single-tool toolChoice shapes.
function extractForcedToolName(toolChoice: unknown): string | null {
  if (typeof toolChoice !== "object" || toolChoice === null || Array.isArray(toolChoice)) {
    return null;
  }
  const choice = toolChoice as Record<string, unknown>;
  if (
    (choice.type === "function" || choice.type === "tool") &&
    typeof choice.name === "string" &&
    choice.name.length > 0
  ) {
    return choice.name;
  }
  if (
    choice.type === "function" &&
    typeof choice.function === "object" &&
    choice.function !== null &&
    !Array.isArray(choice.function)
  ) {
    const fn = choice.function as Record<string, unknown>;
    if (typeof fn.name === "string" && fn.name.length > 0) {
      return fn.name;
    }
  }
  return null;
}

// Returns a short readable label for unsupported toolChoice values.
function describeToolChoice(toolChoice: unknown): string {
  if (typeof toolChoice === "object" && toolChoice !== null && !Array.isArray(toolChoice)) {
    const type = (toolChoice as Record<string, unknown>).type;
    if (typeof type === "string" && type.length > 0) {
      return type;
    }
  }
  return typeof toolChoice;
}

// Applies options.toolChoice to tool_definitions and user_guidelines.
function applyToolChoice(
  toolChoice: unknown,
  allDefs: AugmentToolDefinition[],
  historicalToolNames: Set<string>,
  guidelines: string | undefined,
): {
  toolDefinitions: AugmentToolDefinition[];
  userGuidelines: string | undefined;
  forbidToolCalls: boolean;
} {
  if (toolChoice === undefined || toolChoice === "auto") {
    return { toolDefinitions: allDefs, userGuidelines: guidelines, forbidToolCalls: false };
  }
  if (toolChoice === "none") {
    return {
      toolDefinitions: allDefs,
      userGuidelines: appendInstruction(guidelines, TOOL_CHOICE_NONE_INSTRUCTION),
      forbidToolCalls: true,
    };
  }
  if (toolChoice === "any" || toolChoice === "required") {
    return {
      toolDefinitions: allDefs,
      userGuidelines: appendInstruction(guidelines, TOOL_CHOICE_REQUIRED_INSTRUCTION),
      forbidToolCalls: false,
    };
  }
  const forcedName = extractForcedToolName(toolChoice);
  if (!forcedName) {
    throw new AugmentRequestError(
      `Unsupported toolChoice: ${describeToolChoice(toolChoice)}`,
      createErrorId(),
    );
  }
  if (!allDefs.some((def) => def.name === forcedName)) {
    throw new AugmentRequestError(
      `Forced tool "${forcedName}" is not available in context.tools`,
      createErrorId(),
    );
  }
  const filtered = allDefs.filter(
    (def) => def.name === forcedName || historicalToolNames.has(def.name),
  );
  return {
    toolDefinitions: filtered,
    userGuidelines: appendInstruction(
      guidelines,
      `You must call the tool "${forcedName}" in this response.`,
    ),
    forbidToolCalls: false,
  };
}

// Appends user or developer text and validated images to pending turn buffers.
function appendUserLikeMessage(
  msg: UserMessageLike,
  strictImages: boolean,
  pendingTextParts: string[],
  pendingNodes: AugmentRequestNode[],
): void {
  if (typeof msg.content === "string") {
    if (msg.content.length > 0) {
      pendingTextParts.push(msg.content);
    }
    return;
  }
  if (!isReadonlyArray<UserContentBlockLike>(msg.content)) {
    return;
  }
  for (const block of msg.content) {
    if (!block || typeof block !== "object") {
      continue;
    }
    if (block.type === "text") {
      const text = (block as TextBlockLike).text;
      if (typeof text === "string" && text.length > 0) {
        pendingTextParts.push(text);
      }
      continue;
    }
    if (block.type === "image") {
      const result = validateImageBlock(block as ImageBlockLike);
      if (result.ok) {
        pendingNodes.push({ id: 0, type: 2, image_node: result.image });
        continue;
      }
      if (strictImages) {
        throw new AugmentRequestError(
          `Invalid image: ${result.reason}`,
          createErrorId(OMP_ERROR_FLAG.PayloadRejected),
        );
      }
      pendingNodes.push({
        id: 0,
        type: 0,
        text_node: { content: `[Image omitted: ${result.reason}]` },
      });
    }
  }
}

// Converts a toolResult message into a single TOOL_RESULT request node.
function buildToolResultNode(msg: ToolResultMessageLike, toolUseId: string): AugmentRequestNode {
  const textParts: string[] = [];
  const validImages: AugmentImage[] = [];
  if (typeof msg.content === "string") {
    textParts.push(msg.content);
  }
  if (isReadonlyArray<UserContentBlockLike>(msg.content)) {
    for (const block of msg.content) {
      if (!block || typeof block !== "object") {
        continue;
      }
      if (block.type === "text") {
        const text = (block as TextBlockLike).text;
        if (typeof text === "string") {
          textParts.push(text);
        }
        continue;
      }
      if (block.type === "image") {
        const result = validateImageBlock(block as ImageBlockLike);
        if (result.ok) {
          validImages.push(result.image);
          continue;
        }
        textParts.push(`[Image omitted: ${result.reason}]`);
      }
    }
  }
  const combinedText = textParts.join("\n");
  const node: {
    tool_use_id: string;
    content: string;
    is_error: boolean;
    content_nodes?: AugmentToolResultContent[];
  } = {
    tool_use_id: toolUseId,
    content: combinedText,
    is_error: msg.isError === true,
  };
  if (validImages.length > 0) {
    const contentNodes: AugmentToolResultContent[] = [];
    if (combinedText.length > 0) {
      contentNodes.push({ type: 1, text_content: combinedText });
    }
    for (const image of validImages) {
      contentNodes.push({ type: 2, image_content: image });
    }
    node.content_nodes = contentNodes;
  }
  return { id: 0, type: 1, tool_result_node: node };
}

// Converts an assistant message's blocks into replay nodes, response text, and tool-use names.
function buildAssistantReplay(
  msg: AssistantMessageLike,
  stripToolCalls: boolean,
  normalizer: ToolCallIdNormalizer,
  historicalToolNames: Set<string>,
): { responseText: string; responseNodes: AugmentReplayNode[] } {
  const isAugmentTurn = msg.provider === "augment" && msg.api === "augment-chat-stream";
  const responseNodes: AugmentReplayNode[] = [];
  let responseText = "";
  const blocks = isReadonlyArray<AssistantContentBlockLike>(msg.content) ? msg.content : [];

  for (const block of blocks) {
    if (!block || typeof block !== "object" || block.type === "redactedThinking") {
      continue;
    }
    if (block.type === "text") {
      const text = (block as TextBlockLike).text;
      if (typeof text === "string" && text.length > 0) {
        responseText += text;
        responseNodes.push({ id: 0, type: 0, content: text });
      }
      continue;
    }
    if (block.type === "thinking") {
      const thinkingBlock = block as ThinkingBlockLike;
      const text = typeof thinkingBlock.thinking === "string" ? thinkingBlock.thinking : "";
      const unpacked = isAugmentTurn
        ? unpackThinkingSignature(thinkingBlock.thinkingSignature)
        : null;
      if (text.length === 0 && !unpacked) {
        continue;
      }
      const thinking: { content: string; summary?: string; encrypted_content?: string } = {
        content: text,
      };
      if (text !== "") {
        thinking.summary = text;
      }
      if (unpacked) {
        thinking.encrypted_content = unpacked.encryptedContent;
      }
      responseNodes.push({
        id: 0,
        type: 8,
        content: "",
        thinking,
        ...(unpacked?.provider ? { metadata: { provider: unpacked.provider } } : {}),
      });
      continue;
    }
    if (block.type === "toolCall") {
      const toolCall = block as ToolCallBlockLike;
      if (stripToolCalls) {
        continue;
      }
      const normalizedId = normalizer.registerToolCall(toolCall.id, msg.api);
      const googleTs =
        isAugmentTurn &&
        typeof toolCall.thoughtSignature === "string" &&
        toolCall.thoughtSignature.length > 0
          ? toolCall.thoughtSignature
          : SKIP_THOUGHT_SIGNATURE;
      const inputJson = stringifySanitized(toolCall.arguments ?? {});
      historicalToolNames.add(toolCall.name);
      responseNodes.push({
        id: 0,
        type: 5,
        content: "",
        tool_use: { tool_use_id: normalizedId, tool_name: toolCall.name, input_json: inputJson },
        metadata: { google_ts: googleTs },
      });
    }
  }
  return { responseText, responseNodes };
}

// Removes orphaned or duplicate TOOL_RESULT nodes and injects synthetic errors for unclosed TOOL_USE IDs.
function reconcileToolPairing(
  nodes: AugmentRequestNode[],
  expectedToolUseIds: readonly string[],
): AugmentRequestNode[] {
  const expectedSet = new Set(expectedToolUseIds);
  const seen = new Set<string>();
  const kept: AugmentRequestNode[] = [];
  for (const node of nodes) {
    if (node.type !== 1) {
      kept.push(node);
      continue;
    }
    const id = node.tool_result_node.tool_use_id;
    if (!expectedSet.has(id) || seen.has(id)) {
      continue;
    }
    seen.add(id);
    kept.push(node);
  }
  for (const id of expectedToolUseIds) {
    if (seen.has(id)) {
      continue;
    }
    kept.push({
      id: 0,
      type: 1,
      tool_result_node: {
        tool_use_id: id,
        content: SYNTHETIC_TOOL_RESULT_TEXT,
        is_error: true,
      },
    });
  }
  return kept;
}

// Assigns sequential 0-based IDs across a node array.
function renumberNodes<T extends { id: number }>(nodes: T[]): void {
  for (const [i, node] of nodes.entries()) {
    node.id = i;
  }
}

/**
 * Builds a sanitized, UTF-8 byte-checked Augment `/chat-stream` payload from OMP context.
 * Throws {@link AugmentRequestError} if images fail strict validation or the serialized body exceeds {@link MAX_REQUEST_BYTES}.
 */
export function buildChatStreamRequest<TTool extends ToolLike = ToolLike>(
  model: ModelLike,
  context: ContextLike<TTool>,
  options: BuildRequestOptions = {},
  config: BuildRequestConfig<TTool>,
): BuiltChatStreamPayload {
  const idGenerator = config.idGenerator ?? randomUUID;
  const normalizer = createToolCallIdNormalizer();
  const historicalToolNames = new Set<string>();
  const strictImageIndex = findStrictImageMessageIndex(context.messages);

  const chatHistory: AugmentChatExchange[] = [];
  let pendingTextParts: string[] = [];
  let pendingNodes: AugmentRequestNode[] = [];

  for (let i = 0; i < context.messages.length; i += 1) {
    const msg = context.messages[i];
    if (!msg) {
      continue;
    }
    if (msg.role === "user" || msg.role === "developer") {
      appendUserLikeMessage(msg, i === strictImageIndex, pendingTextParts, pendingNodes);
      continue;
    }
    if (msg.role === "toolResult") {
      const resolvedId = normalizer.resolveToolResult(msg.toolCallId);
      if (resolvedId === null) {
        continue;
      }
      pendingNodes.push(buildToolResultNode(msg, resolvedId));
      continue;
    }
    if (msg.role === "assistant") {
      normalizer.beginAssistantTurn();
      if (msg.stopReason === "error") {
        continue;
      }
      const aborted = msg.stopReason === "aborted";
      const replay = buildAssistantReplay(msg, aborted, normalizer, historicalToolNames);
      if (aborted ? replay.responseText.length === 0 : replay.responseNodes.length === 0) {
        continue;
      }
      chatHistory.push({
        request_message: pendingTextParts.join("\n\n"),
        request_id: idGenerator(),
        request_nodes: pendingNodes,
        response_text: replay.responseText,
        response_nodes: replay.responseNodes,
      });
      pendingTextParts = [];
      pendingNodes = [];
    }
  }

  let topLevelNodes =
    chatHistory.length === 0 ? reconcileToolPairing(pendingNodes, []) : pendingNodes;
  const firstExchange = chatHistory[0];
  if (firstExchange) {
    firstExchange.request_nodes = reconcileToolPairing(firstExchange.request_nodes, []);
    for (let i = 0; i < chatHistory.length; i += 1) {
      const exchange = chatHistory[i];
      if (!exchange) {
        continue;
      }
      const toolUseIds: string[] = [];
      for (const node of exchange.response_nodes) {
        if (node.type === 5) {
          toolUseIds.push(node.tool_use.tool_use_id);
        }
      }
      const nextExchange = chatHistory[i + 1];
      if (nextExchange) {
        nextExchange.request_nodes = reconcileToolPairing(nextExchange.request_nodes, toolUseIds);
        continue;
      }
      topLevelNodes = reconcileToolPairing(topLevelNodes, toolUseIds);
    }
  }

  for (const exchange of chatHistory) {
    renumberNodes(exchange.request_nodes);
    renumberNodes(exchange.response_nodes);
  }
  renumberNodes(topLevelNodes);

  const allToolDefinitions: AugmentToolDefinition[] = [];
  for (const tool of context.tools ?? []) {
    const schema = config.toolSchemaConverter(tool);
    allToolDefinitions.push({
      name: tool.name,
      description: tool.description ?? "",
      input_schema_json: stringifySanitized(schema),
      tool_safety: 0,
    });
  }

  const rawGuidelines = joinSystemPrompt(context.systemPrompt);
  const initialGuidelines = rawGuidelines.length > 0 ? rawGuidelines : undefined;
  const { toolDefinitions, userGuidelines, forbidToolCalls } = applyToolChoice(
    options.toolChoice,
    allToolDefinitions,
    historicalToolNames,
    initialGuidelines,
  );

  const sessionId = typeof options.sessionId === "string" ? options.sessionId.trim() : "";
  const reasoningEffort = resolveReasoningEffort(model, options);

  const request: AugmentChatStreamRequest = {
    message: pendingTextParts.join("\n\n"),
    chat_history: chatHistory,
    nodes: topLevelNodes,
    tool_definitions: toolDefinitions,
    blobs: { added_blobs: [], deleted_blobs: [] },
    user_guided_blobs: [],
    external_source_ids: [],
    rules: [],
    skills: [],
    model: model.id === "default" ? "" : model.id,
    mode: "CLI_AGENT",
    enable_parallel_tool_use: true,
    feature_detection_flags: { support_parallel_tool_use: true },
    ...(sessionId.length > 0 ? { conversation_id: toUuidV5(sessionId) } : {}),
    ...(reasoningEffort !== undefined ? { reasoning_effort: reasoningEffort } : {}),
    ...(userGuidelines !== undefined ? { user_guidelines: userGuidelines } : {}),
  };

  const bodyJson = stringifySanitized(request);
  const byteLength = Buffer.byteLength(bodyJson, "utf8");
  if (byteLength > MAX_REQUEST_BYTES) {
    throw new AugmentRequestError(
      `Augment request payload size ${byteLength} bytes exceeds ${MAX_REQUEST_BYTES} bytes`,
      createErrorId(OMP_ERROR_FLAG.ContextOverflow, OMP_ERROR_FLAG.PayloadRejected),
    );
  }

  return { bodyJson, byteLength, forbidToolCalls, request };
}
