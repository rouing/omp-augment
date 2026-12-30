/**
 * @module cosmos/tools-shared
 * Shared Cosmos tool layer: validators, output-budget helpers, attachment persistence,
 * and runtime resolution.
 * Depends on `client-core`, `client/experts`, `client/residents`, `format`, and `settings`
 * (never imports `client.ts` at runtime).
 */

import { randomUUID } from "node:crypto";
import type { ExtensionAPI, ToolDefinition } from "@oh-my-pi/pi-coding-agent";
import {
  canonicalizeSecurityKey,
  CosmosApiError,
  ENV_VAR_NAME_RE,
  hasDisallowedDisplayNameChars,
  isPlainObject,
  MAX_AGENT_NAME_CHARS,
  MAX_ENV_VAR_NAME_CHARS,
  PROTOTYPE_KEYS,
  REDACTED_VALUE,
  REDACTION_MARKER_RE,
  sanitizeErrorSnippet,
  sanitizeForDisplay,
  scrubSecretStrings,
  SINGLE_LINE_DISALLOWED_RE,
  stripControlChars,
  validateTagRecord,
  type CosmosTransport,
} from "./client-core.ts";
import type { CosmosMutationSpec } from "./mutations/types.ts";
import { listExperts } from "./client/experts.ts";
import { listResidents } from "./client/residents.ts";
import {
  cleanOneLine,
  clipTextToBudget,
  formatExpertTarget,
  formatUntrustedTriggerConfig,
  MAX_TRANSCRIPT_TOTAL_CHARS,
  neutralizeUntrustedMarkers,
  UNTRUSTED_ENVIRONMENT_LABEL,
  UNTRUSTED_ERROR_LABEL,
  UNTRUSTED_EXPERT_LABEL,
  UNTRUSTED_RESIDENT_LABEL,
  UNTRUSTED_SPACE_LABEL,
} from "./format.ts";
import type { CosmosExtensionApiLike, CosmosExtensionContextLike } from "./guards.ts";
import { loadCosmosSettings, type CosmosSettings } from "./settings.ts";
import type { CosmosStartAgentContextLike, CosmosSubagentTracker } from "./subagent.ts";
import type { AttachedTurnLock } from "./turn-lock.ts";
import {
  isRecord,
  type CosmosAgent,
  type CosmosAttachmentEntry,
  type CosmosCloneRepo,
  type CosmosCloudEnvironment,
  type CosmosEventSource,
  type CosmosExpert,
  type CosmosPoolDaemon,
  type CosmosResident,
  type CosmosResidentOverrides,
  type CosmosResidentPresence,
  type CosmosResidentSession,
  type CosmosRoutingTarget,
  type CosmosSkill,
  type CosmosSpace,
} from "./types.ts";

export { MAX_AGENT_NAME_CHARS };
/** Maximum tag count permitted on a tool request. */
export const MAX_TAGS = 20;
/** Maximum character length per tag. */
export const MAX_TAG_CHARS = 64;
/** Default character cap for sanitized metadata fields in tool output. */
export const MAX_METADATA_FIELD_CHARS = 500;

/** Default item cap and worker concurrency for secondary enrichment fetches. */
export const ENRICHMENT_LIMITS = { maxItems: 20, concurrency: 4 } as const;
/** Minimum allowed poll timeout in seconds. */
export const MIN_POLL_TIMEOUT_SECONDS = 15;
/** Maximum allowed poll timeout in seconds (30 minutes). */
export const MAX_POLL_TIMEOUT_SECONDS = 1800;
/** Maximum page size allowed on list tool calls. */
export const MAX_LIST_LIMIT = 100;
export const SINGLE_LINE_SCHEMA_PATTERN = "^[^\\r\\n\\t\\x00-\\x1f\\x7f\\u2028\\u2029]+$";
export const MAX_RESOURCE_ID_CHARS = 2_048;
export const MAX_OUTPUT_URL_CHARS = 4_096;
export const OVERSIZED_URL_MARKER = "[URL_OMITTED: exceeds output limit]";
export const VFS_PATH_ALTERED_NOTE =
  "One or more paths were sanitized for display (pathAltered: true); use fileId when addressing those files.";

export const REDACTED_VALUE_LOWER = REDACTED_VALUE.toLowerCase();

const FORBIDDEN_ENV_SECRET_KEYS: Readonly<Record<string, true>> = {
  envvarupserts: true,
  environmentvariables: true,
  envvars: true,
};

const ENV_SECRET_POLICY_MESSAGE =
  "Environment variable values cannot be supplied via LLM tools; configure them in the interactive TUI (/cosmos experts or /cosmos envs).";

declare const BUDGETED_READ_PAYLOAD_BRAND: unique symbol;

export type BudgetedReadPayload<T extends Record<string, unknown> = Record<string, unknown>> = T & {
  readonly untrusted: true;
  readonly [BUDGETED_READ_PAYLOAD_BRAND]: true;
};

export interface CosmosReadToolHandlerArgs {
  readonly params: Record<string, unknown>;
  readonly signal: AbortSignal | undefined;
  readonly ctx: CosmosExtensionContextLike;
  readonly settings: CosmosSettings;
  readonly transport: CosmosTransport;
}

export interface CosmosReadToolSpec<TObject = unknown> {
  readonly name: string;
  readonly label: string;
  readonly description: string;
  readonly parameters: TObject;
  readonly handler: (args: CosmosReadToolHandlerArgs) => Promise<BudgetedReadPayload>;
}

export type CosmosReadToolRegistrar<TObject = unknown> = (
  spec: CosmosReadToolSpec<TObject>,
) => void;

export interface CosmosMutatingToolPrepareArgs {
  readonly params: Record<string, unknown>;
  readonly signal: AbortSignal;
  readonly onUpdate: ((partial: CosmosToolUpdatePayload) => void) | undefined;
  readonly ctx: CosmosExtensionContextLike;
  readonly settings: CosmosSettings;
  readonly transport: CosmosTransport;
  readonly ensureAttachedTurnLock: (
    agentId: string,
  ) =>
    | { readonly ok: true; readonly signal: AbortSignal }
    | { readonly ok: false; readonly reason: string };
}

export interface CosmosMutatingToolPresentArgs<TInput, TResult> {
  readonly input: TInput;
  readonly result: TResult;
  readonly ctx: CosmosExtensionContextLike;
  readonly settings: CosmosSettings;
  readonly transport: CosmosTransport;
  readonly signal: AbortSignal;
  readonly onUpdate: ((partial: CosmosToolUpdatePayload) => void) | undefined;
}

export interface CosmosMutatingToolSpec<TObject, TInput, TResult, TApplied = TResult> {
  readonly name: string;
  readonly label: string;
  readonly description: string;
  readonly parameters: TObject;
  readonly spec: CosmosMutationSpec<TInput, TResult, TApplied>;
  readonly parseInput: (args: CosmosMutatingToolPrepareArgs) => TInput | Promise<TInput>;
  readonly attachedTurnTarget?: (input: TInput) => string | undefined;
  readonly presentResult: (
    args: CosmosMutatingToolPresentArgs<TInput, TResult>,
  ) => CosmosToolResult | Promise<CosmosToolResult>;
}

export type CosmosMutatingToolRegistrar<TObject = unknown> = <TInput, TResult, TApplied = TResult>(
  tool: CosmosMutatingToolSpec<TObject, TInput, TResult, TApplied>,
) => void;

export function singleLineIdSchema<TSchema, TObject extends TSchema>(
  Type: CosmosTypeBoxBuilderLike<TSchema, TObject>,
  description: string,
): TSchema {
  return Type.String({
    minLength: 1,
    maxLength: MAX_RESOURCE_ID_CHARS,
    pattern: SINGLE_LINE_SCHEMA_PATTERN,
    description,
  });
}

export function tagMapSchema<TSchema, TObject extends TSchema>(
  Type: CosmosTypeBoxBuilderLike<TSchema, TObject>,
  description: string,
): TObject {
  return Type.Object(
    {},
    {
      additionalProperties: Type.String({
        maxLength: MAX_METADATA_FIELD_CHARS,
        pattern: "^[^\\r\\n\\t\\x00-\\x1f\\x7f\\u2028\\u2029]*$",
        description: "Single-line tag value.",
      }),
      description,
    },
  );
}

type HostTypeBoxBuilder = ExtensionAPI["typebox"]["Type"];
type HostToolExecute = ToolDefinition["execute"];

export interface CosmosTypeBoxBuilderLike<TSchema = unknown, TObject extends TSchema = TSchema> {
  Object: (
    props: Record<string, TSchema>,
    opts?: Omit<
      NonNullable<Parameters<HostTypeBoxBuilder["Object"]>[1]>,
      "additionalProperties"
    > & { additionalProperties?: boolean | TSchema },
  ) => TObject;
  String: (opts?: Parameters<HostTypeBoxBuilder["String"]>[0]) => TSchema;
  Number: (opts?: Parameters<HostTypeBoxBuilder["Number"]>[0]) => TSchema;
  Boolean: (opts?: Parameters<HostTypeBoxBuilder["Boolean"]>[0]) => TSchema;
  Array: (schema: TSchema, opts?: Parameters<HostTypeBoxBuilder["Array"]>[1]) => TSchema;
  Optional: (schema: TSchema) => TSchema;
  Nullable: (schema: TSchema, opts?: Parameters<HostTypeBoxBuilder["Nullable"]>[1]) => TSchema;
  Union: (schemas: TSchema[], opts?: Parameters<HostTypeBoxBuilder["Union"]>[1]) => TSchema;
  Literal: (value: Parameters<HostTypeBoxBuilder["Literal"]>[0]) => TSchema;
}

export interface CosmosToolUpdatePayload {
  content: Array<{ type: "text"; text: string }>;
  details: unknown;
}

export interface CosmosToolResult {
  content: Array<{ type: "text"; text: string }>;
  details: unknown;
  isError?: boolean;
}

export interface CosmosToolDefinitionLike<TSchema = unknown> extends Pick<
  ToolDefinition,
  "name" | "label" | "description"
> {
  approval: "read" | "exec";
  defaultInactive: true;
  loadMode: NonNullable<ToolDefinition["loadMode"]>;
  parameters: TSchema;
  execute: (
    toolCallId: Parameters<HostToolExecute>[0],
    params: unknown,
    signal: Parameters<HostToolExecute>[2],
    onUpdate: ((partial: CosmosToolUpdatePayload) => void) | undefined,
    ctx: Parameters<HostToolExecute>[4],
  ) => Promise<CosmosToolResult>;
}

export interface CosmosToolsApiLike<TSchema = unknown, TObject extends TSchema = TSchema>
  extends CosmosExtensionApiLike, Partial<Pick<ExtensionAPI, "appendEntry">> {
  typebox: { Type: CosmosTypeBoxBuilderLike<TSchema, TObject> };
  registerTool: (tool: CosmosToolDefinitionLike<TObject>) => void;
}

export interface CosmosSpaceFilterState {
  getSelectedSpaceId?: () => string | undefined;
  setSelectedSpaceId?: (spaceId: string | undefined) => void;
}

/**
 * Clears the active space filter to explicit `"all"` if it currently matches `spaceId`,
 * preventing callers from falling back to `defaultSpaceId` when `undefined` is passed.
 */
export function resetSpaceFilterIfActive(
  state: CosmosSpaceFilterState,
  settings: Pick<CosmosSettings, "defaultSpaceId">,
  spaceId: string,
): boolean {
  if (!state.setSelectedSpaceId) return false;
  if ((state.getSelectedSpaceId?.() ?? settings.defaultSpaceId) !== spaceId) return false;
  state.setSelectedSpaceId("all");
  return true;
}

export interface CosmosToolsRuntime extends CosmosSpaceFilterState {
  sessionId?: string;
  loadSettings?: (ctx?: CosmosExtensionContextLike) => { settings: CosmosSettings };
  transportFactory?: (
    ctx: CosmosExtensionContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>;
  getAttachment?: () => { agentId: string | null; agentName?: string } | null;
  onAttachment?: (entry: CosmosAttachmentEntry) => void;
  getLifecycleSignal: () => AbortSignal;
  abortAndRotateLifecycle?: (reason?: string) => void;
  getOwnerContext?: () => CosmosStartAgentContextLike | undefined;
  getSessionEpoch?: () => number;
  subagentTracker?: CosmosSubagentTracker;
  turnLock: AttachedTurnLock;
}

export type CosmosDefaultTransportFactory = (
  ctx: CosmosExtensionContextLike,
  settings: CosmosSettings,
  sessionId: string,
) => Promise<CosmosTransport>;

export interface SingleLineValidationOptions {
  maxLength?: number;
  required?: boolean;
  readonly displayName?: boolean;
}

/**
 * Validates printable single-line text, rejecting control/format/newline characters and
 * enforcing an optional `maxLength` cap. Throws on invalid input or missing required values.
 */
export function validateSingleLineInput(
  raw: unknown,
  fieldName: string,
  opts: SingleLineValidationOptions & { required: true },
): string;
export function validateSingleLineInput(
  raw: unknown,
  fieldName: string,
  opts?: SingleLineValidationOptions,
): string | undefined;
export function validateSingleLineInput(
  raw: unknown,
  fieldName: string,
  opts: SingleLineValidationOptions = {},
): string | undefined {
  if (raw === undefined) {
    if (opts.required) {
      throw new Error(`Invalid ${fieldName}: value is required.`);
    }
    return undefined;
  }
  if (typeof raw !== "string") {
    throw new Error(`Invalid ${fieldName}: expected a string.`);
  }
  const trimmed = raw.trim();
  const disallowed = opts.displayName
    ? hasDisallowedDisplayNameChars(raw)
    : SINGLE_LINE_DISALLOWED_RE.test(raw);
  if (disallowed) {
    throw new Error(
      `Invalid ${fieldName}: must be printable single-line text without control or invisible characters.`,
    );
  }
  if (trimmed.length === 0) {
    throw new Error(`Invalid ${fieldName}: value must not be empty.`);
  }
  if (opts.maxLength !== undefined && trimmed.length > opts.maxLength) {
    throw new Error(
      `Invalid ${fieldName}: exceeds maximum length of ${opts.maxLength} characters.`,
    );
  }
  return trimmed;
}

export function validateRequiredId(raw: unknown, fieldName: string): string {
  return validateSingleLineInput(raw, fieldName, {
    required: true,
    maxLength: MAX_RESOURCE_ID_CHARS,
  });
}

export function validateOptionalId(raw: unknown, fieldName: string): string | undefined {
  return validateSingleLineInput(raw, fieldName, { maxLength: MAX_RESOURCE_ID_CHARS });
}

export function validateAgentName(raw: unknown): string | undefined {
  return validateSingleLineInput(raw, "agentName", {
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
}

export function assertAllowedKeys(
  record: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  context: string,
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) {
      throw new Error(`Invalid ${context}: unexpected field "${cleanOneLine(key, key, 80)}".`);
    }
  }
}

export function validateTags(raw: unknown): string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new Error("Invalid tags: expected an array of strings.");
  }
  if (raw.length > MAX_TAGS) {
    throw new Error(`Invalid tags: exceeds maximum of ${MAX_TAGS} tags.`);
  }
  return raw.map((item, idx) =>
    validateSingleLineInput(item, `tags[${idx}]`, { required: true, maxLength: MAX_TAG_CHARS }),
  );
}

/**
 * Recursively rejects redaction markers (`[REDACTED]` / `REDACTION_MARKER_RE`) and, when
 * `opts.forbidEnvSecrets` is set, forbidden env-secret keys in tool arguments.
 */
export function assertNoRedactionOrSecretPlaceholders(
  value: unknown,
  fieldName: string,
  opts?: { readonly forbidEnvSecrets?: boolean },
  seen = new WeakSet<object>(),
): void {
  if (typeof value === "string") {
    const sanitized = sanitizeForDisplay(value);
    if (
      sanitized.toLowerCase().includes(REDACTED_VALUE_LOWER) ||
      REDACTION_MARKER_RE.test(sanitized)
    ) {
      throw new Error(`Disallowed redaction placeholder at ${fieldName}.`);
    }
    return;
  }
  if (typeof value !== "object" || value === null) return;
  if (seen.has(value)) {
    throw new Error(`Invalid ${fieldName}: circular reference is not allowed.`);
  }
  seen.add(value);
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoRedactionOrSecretPlaceholders(value[i], `${fieldName}[${i}]`, opts, seen);
    }
    return;
  }
  if (!isPlainObject(value)) {
    throw new Error(`Invalid ${fieldName}: nested values must be plain objects.`);
  }
  for (const [key, entry] of Object.entries(value)) {
    if (PROTOTYPE_KEYS.has(key)) {
      throw new Error(`Invalid ${fieldName}: forbidden key "${key}".`);
    }
    const sanitizedKey = sanitizeForDisplay(key);
    if (
      sanitizedKey.toLowerCase().includes(REDACTED_VALUE_LOWER) ||
      REDACTION_MARKER_RE.test(sanitizedKey)
    ) {
      throw new Error(
        `Disallowed redaction placeholder in key "${cleanOneLine(key, key, 80)}" at ${fieldName}.`,
      );
    }
    if (
      opts?.forbidEnvSecrets &&
      Object.hasOwn(FORBIDDEN_ENV_SECRET_KEYS, canonicalizeSecurityKey(key))
    ) {
      throw new Error(ENV_SECRET_POLICY_MESSAGE);
    }
    assertNoRedactionOrSecretPlaceholders(entry, `${fieldName}.${key}`, opts, seen);
  }
}

/**
 * Validates an optional plain-object tag map: rejects prototype keys, >{@link MAX_TAGS} entries,
 * invalid single-line keys/values via {@link validateTagRecord}, and entries exceeding {@link MAX_METADATA_FIELD_CHARS}.
 */
export function parseTagMap(raw: unknown, fieldName = "tags"): Record<string, string> | undefined {
  if (raw === undefined) return undefined;
  if (!isPlainObject(raw)) {
    throw new Error(
      `Invalid ${fieldName}: expected a plain object mapping string keys to string values.`,
    );
  }
  const keys = Object.keys(raw);
  if (keys.length > MAX_TAGS) {
    throw new Error(`Invalid ${fieldName}: exceeds maximum of ${MAX_TAGS} entries.`);
  }
  for (const key of keys) {
    if (PROTOTYPE_KEYS.has(key)) {
      throw new Error(`Invalid ${fieldName}: forbidden key "${key}".`);
    }
  }
  const tags = validateTagRecord(raw, fieldName, "tool");
  for (const [key, value] of Object.entries(tags)) {
    if (key.length > MAX_METADATA_FIELD_CHARS) {
      throw new Error(
        `Invalid ${fieldName}: tag key exceeds maximum length of ${MAX_METADATA_FIELD_CHARS} characters.`,
      );
    }
    if (value.length > MAX_METADATA_FIELD_CHARS) {
      throw new Error(
        `Invalid ${fieldName}: tag value exceeds maximum length of ${MAX_METADATA_FIELD_CHARS} characters.`,
      );
    }
  }
  return tags;
}

/** Validates and deduplicates an optional list of env var names to delete; rejects `[REDACTED]` and invalid POSIX identifiers. */
export function parseEnvVarDeletes(
  raw: unknown,
  fieldName = "envVarDeletes",
): string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new Error(`Invalid ${fieldName}: expected an array of environment variable names.`);
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < raw.length; i++) {
    const entry: unknown = raw[i];
    if (
      typeof entry !== "string" ||
      entry === REDACTED_VALUE ||
      entry.length === 0 ||
      entry.length > MAX_ENV_VAR_NAME_CHARS ||
      !ENV_VAR_NAME_RE.test(entry)
    ) {
      throw new Error(
        `Invalid ${fieldName}[${i}]: expected env var name matching /^[A-Za-z_][A-Za-z0-9_]*$/ (1..${MAX_ENV_VAR_NAME_CHARS} chars).`,
      );
    }
    if (!seen.has(entry)) {
      seen.add(entry);
      out.push(entry);
    }
  }
  return out;
}

/** Validates an optional routing target requiring strictly one of `poolId` or `daemonVmId`. */
export function validateRoutingTarget(raw: unknown): CosmosRoutingTarget | undefined {
  if (raw === undefined) return undefined;
  if (!isRecord(raw)) {
    throw new Error("Invalid routingTarget: expected an object with either poolId or daemonVmId.");
  }
  const hasPool = raw.poolId !== undefined;
  const hasDaemon = raw.daemonVmId !== undefined;
  if (hasPool === hasDaemon) {
    throw new Error("Invalid routingTarget: specify exactly one of poolId or daemonVmId.");
  }
  if (hasPool) {
    return { poolId: validateRequiredId(raw.poolId, "routingTarget.poolId") };
  }
  return { daemonVmId: validateRequiredId(raw.daemonVmId, "routingTarget.daemonVmId") };
}

/** Requires a string with non-whitespace content; preserves leading/trailing whitespace if valid. */
export function validateRequiredMessage(raw: unknown): string {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new Error("Invalid message: must be a non-empty string.");
  }
  return raw;
}

/** Returns `undefined` when absent or empty string `""`; throws if `raw` is not a string. */
export function validateOptionalMessage(raw: unknown): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") {
    throw new Error("Invalid initialMessage: expected a string.");
  }
  return raw.length > 0 ? raw : undefined;
}

export function readOptionalBoolean(
  params: Record<string, unknown>,
  key: string,
): boolean | undefined {
  const val = params[key];
  if (val === undefined) return undefined;
  if (typeof val !== "boolean") {
    throw new Error(`Invalid ${key}: expected a boolean.`);
  }
  return val;
}

export function readOptionalString(
  params: Record<string, unknown>,
  key: string,
): string | undefined {
  const val = params[key];
  if (val === undefined) return undefined;
  if (typeof val !== "string") {
    throw new Error(`Invalid ${key}: expected a string.`);
  }
  return val;
}

/** Floors a finite number and clamps it into `[min, max]`; returns `fallback` when `raw === undefined`. */
export function clampInteger(
  raw: unknown,
  fallback: number,
  min: number,
  max: number,
  fieldName: string,
): number {
  if (raw === undefined) return fallback;
  if (typeof raw !== "number" || !Number.isFinite(raw)) {
    throw new Error(`Invalid ${fieldName}: expected a finite number.`);
  }
  return Math.min(max, Math.max(min, Math.floor(raw)));
}

/** Validates an optional integer limit in `1..max`; throws if out of range or non-integer. */
export function parseOptionalLimit(
  raw: unknown,
  fieldName: string,
  max: number,
): number | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 1 || raw > max) {
    throw new Error(`Invalid ${fieldName}: expected an integer between 1 and ${max}.`);
  }
  return raw;
}

/** Processes up to `opts.maxItems` elements with at most `opts.concurrency` concurrent workers, preserving input order. */
export async function runBoundedConcurrency<T, R>(
  items: readonly T[],
  opts: { readonly maxItems: number; readonly concurrency: number },
  fn: (item: T, index: number) => Promise<R>,
): Promise<{ readonly results: R[]; readonly truncated: boolean; readonly omittedCount: number }> {
  const maxItems = Math.max(0, Math.floor(opts.maxItems));
  const concurrency = Math.max(1, Math.floor(opts.concurrency));
  const count = Math.min(items.length, maxItems);
  const omittedCount = items.length - count;
  const results = new Array<R>(count);
  const iter = items.slice(0, count).entries();
  const worker = async (): Promise<void> => {
    for (const [index, item] of iter) {
      results[index] = await fn(item, index);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, count) }, () => worker()));
  return { results, truncated: omittedCount > 0, omittedCount };
}

export function makeJsonResult(payload: unknown): CosmosToolResult {
  return {
    content: [{ type: "text", text: JSON.stringify(payload) }],
    details: payload,
  };
}

export function neutralizeText(text: string): string {
  return neutralizeUntrustedMarkers(stripControlChars(text));
}

export function clipNeutralized(text: string, maxChars = MAX_METADATA_FIELD_CHARS): string {
  return clipTextToBudget(neutralizeText(text), maxChars).text;
}

export function cleanMetadata(
  value: string | undefined,
  maxChars = MAX_METADATA_FIELD_CHARS,
): string | undefined {
  if (value === undefined) return undefined;
  return neutralizeText(cleanOneLine(value, "", maxChars));
}

export function collectWithinBudget<T, R>(
  items: readonly T[],
  maxTotalChars: number,
  render: (item: T, remainingChars: number) => R,
): { items: R[]; truncated: boolean; omittedCount: number } {
  const out: R[] = [];
  let used = 2; // "[]"
  for (const [i, item] of items.entries()) {
    const remaining = maxTotalChars - used;
    if (remaining <= 0) {
      return { items: out, truncated: true, omittedCount: items.length - i };
    }
    const rendered = render(item, remaining);
    const size = (JSON.stringify(rendered) ?? "null").length + (out.length > 0 ? 1 : 0);
    if (used + size > maxTotalChars) {
      return { items: out, truncated: true, omittedCount: items.length - i };
    }
    out.push(rendered);
    used += size;
  }
  return { items: out, truncated: false, omittedCount: 0 };
}

export function renderWithinBudget<T>(
  initialBudget: number,
  remaining: number,
  render: (budget: number) => T,
): T {
  let budget = Math.max(0, Math.min(initialBudget, remaining));
  let rendered = render(budget);
  while (budget > 0 && (JSON.stringify(rendered) ?? "null").length > remaining) {
    budget = Math.floor(budget / 2);
    rendered = render(budget);
  }
  return rendered;
}

const OVERSIZED_ENVELOPE_ERROR =
  "Cosmos response cannot fit the output limit because an identifier or pagination token is too large.";

function normalizeEnvelopePageToken(envelope: Record<string, unknown>): Record<string, unknown> {
  const rawPageCursor: unknown = Object.getOwnPropertyDescriptor(envelope, "nextPageToken")?.value;
  if (typeof rawPageCursor !== "string") return envelope;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(envelope)) {
    if (k !== "nextPageToken") out[k] = v;
  }
  return { ...out, ...cleanNextPageTokenField(rawPageCursor) };
}

export function budgetedListPayload<
  TEnvelope extends Record<string, unknown>,
  TKey extends string,
  TItem,
  TOut,
>(
  envelope: TEnvelope,
  key: TKey,
  items: readonly TItem[],
  render: (item: TItem, remainingChars: number) => TOut,
  maxTotalChars = MAX_TRANSCRIPT_TOTAL_CHARS,
): BudgetedReadPayload<
  Omit<TEnvelope, "nextPageToken"> & {
    nextPageToken?: string;
    nextPageTokenOmitted?: true;
  } & Record<TKey, TOut[]> & { truncated?: true; omittedCount?: number }
> {
  const framedEnvelope = { ...normalizeEnvelopePageToken(envelope), untrusted: true as const };
  const probe = {
    ...framedEnvelope,
    [key]: [],
    ...(items.length > 0 ? { truncated: true as const, omittedCount: items.length } : {}),
  };
  const overhead = JSON.stringify(probe).length;
  if (overhead > maxTotalChars) {
    throw new Error(OVERSIZED_ENVELOPE_ERROR);
  }
  const arrayBudget = maxTotalChars - overhead + 2;
  const collected = collectWithinBudget(items, arrayBudget, render);
  return {
    ...framedEnvelope,
    [key]: collected.items,
    ...(collected.omittedCount > 0
      ? { truncated: true as const, omittedCount: collected.omittedCount }
      : {}),
  } as BudgetedReadPayload<
    Omit<TEnvelope, "nextPageToken"> & {
      nextPageToken?: string;
      nextPageTokenOmitted?: true;
    } & Record<TKey, TOut[]> & { truncated?: true; omittedCount?: number }
  >;
}

export function budgetedItemPayload<
  TEnvelope extends Record<string, unknown>,
  TKey extends string,
  TOut,
  TStub extends Record<string, unknown>,
>(
  envelope: TEnvelope,
  key: TKey,
  stub: TStub,
  render: (remainingChars: number) => TOut,
  maxTotalChars = MAX_TRANSCRIPT_TOTAL_CHARS,
): BudgetedReadPayload<TEnvelope & Record<TKey, TOut | TStub> & { truncated?: true }> {
  const framedEnvelope = { ...envelope, untrusted: true as const };
  const envelopeOverhead = JSON.stringify({ ...framedEnvelope, [key]: null }).length - 4;
  const itemBudget = maxTotalChars - envelopeOverhead;
  if (itemBudget > 0) {
    const rendered = render(itemBudget);
    const candidate = { ...framedEnvelope, [key]: rendered };
    if (JSON.stringify(candidate).length <= maxTotalChars) {
      return candidate as BudgetedReadPayload<
        TEnvelope & Record<TKey, TOut | TStub> & { truncated?: true }
      >;
    }
  }
  const stubPayload = { ...framedEnvelope, [key]: stub, truncated: true as const };
  if (JSON.stringify(stubPayload).length <= maxTotalChars) {
    return stubPayload as BudgetedReadPayload<
      TEnvelope & Record<TKey, TOut | TStub> & { truncated?: true }
    >;
  }
  throw new Error(OVERSIZED_ENVELOPE_ERROR);
}

export function budgetedFramedPayload<TOut extends Record<string, unknown>>(
  render: (budget: number) => TOut,
  maxTotalChars = MAX_TRANSCRIPT_TOTAL_CHARS,
): BudgetedReadPayload<TOut> {
  const out = renderWithinBudget(maxTotalChars, maxTotalChars, (budget) => ({
    ...render(budget),
    untrusted: true as const,
  }));
  if (JSON.stringify(out).length > maxTotalChars) {
    throw new Error(OVERSIZED_ENVELOPE_ERROR);
  }
  return out as BudgetedReadPayload<TOut>;
}

export function cleanNextPageTokenField(
  pageCursor: string | undefined,
): { nextPageToken: string } | { nextPageTokenOmitted: true } | Record<string, never> {
  if (!pageCursor) return {};
  const cleaned = cleanId(pageCursor);
  if (cleaned !== pageCursor) return { nextPageTokenOmitted: true };
  return { nextPageToken: cleaned };
}

export function cleanAckField(
  key: string,
  value: string | undefined,
): Record<string, string | true> {
  if (value === undefined) return {};
  const cleaned = cleanId(value) ?? "";
  if (JSON.stringify(cleaned).length > MAX_METADATA_FIELD_CHARS + 2) {
    return { [`${key}Omitted`]: true };
  }
  return { [key]: cleaned };
}

export function cleanVfsPathField(rawPath: string): { path: string; pathAltered?: true } {
  const cleaned = cleanId(rawPath) ?? "";
  return cleaned !== rawPath ? { path: cleaned, pathAltered: true } : { path: cleaned };
}

export function cleanId(value: string): string;
export function cleanId(value: string | undefined): string | undefined;
export function cleanId(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  return neutralizeText(cleanOneLine(value, ""));
}

/** Sanitizes a URL for tool output, replacing it with {@link OVERSIZED_URL_MARKER} if its JSON-encoded length exceeds {@link MAX_OUTPUT_URL_CHARS}. */
export function boundedUrl(url: string | undefined): string {
  if (!url) return "";
  const cleaned = cleanId(url) ?? "";
  return JSON.stringify(cleaned).length > MAX_OUTPUT_URL_CHARS + 2 ? OVERSIZED_URL_MARKER : cleaned;
}

const MAX_BUDGETED_ID_LISTS_CHARS = MAX_TRANSCRIPT_TOTAL_CHARS - 1_000;

export function budgetedIdLists(
  envelope: Record<string, unknown>,
  lists: Readonly<Record<string, readonly string[]>>,
): Record<string, unknown> {
  const entries = Object.entries(lists).map(([key, items]) => ({
    key,
    cleaned: items.map((id) => cleanId(id) ?? ""),
    kept: [] as string[],
    cursor: 0,
  }));
  const full: Record<string, unknown> = { ...envelope };
  for (const entry of entries) full[entry.key] = entry.cleaned;
  if (JSON.stringify(full).length <= MAX_BUDGETED_ID_LISTS_CHARS) {
    return full;
  }

  const probe: Record<string, unknown> = { ...envelope };
  let active = entries.filter((entry) => entry.cleaned.length > 0);
  for (const entry of entries) {
    probe[entry.key] = [];
    if (entry.cleaned.length > 0) probe[`${entry.key}OmittedCount`] = entry.cleaned.length;
  }
  if (active.length > 0) probe.truncated = true;

  let remaining = MAX_BUDGETED_ID_LISTS_CHARS - JSON.stringify(probe).length;
  while (active.length > 0 && remaining >= 2) {
    const nextActive: typeof entries = [];
    for (const entry of active) {
      const id = entry.cleaned[entry.cursor];
      if (id === undefined) continue;
      const cost = JSON.stringify(id).length + (entry.kept.length > 0 ? 1 : 0);
      if (cost <= remaining) {
        entry.kept.push(id);
        remaining -= cost;
        entry.cursor += 1;
        if (entry.cursor < entry.cleaned.length) nextActive.push(entry);
      }
    }
    active = nextActive;
  }

  const result: Record<string, unknown> = { ...envelope };
  let anyOmitted = false;
  for (const entry of entries) {
    result[entry.key] = entry.kept;
    const omitted = entry.cleaned.length - entry.kept.length;
    if (omitted > 0) {
      result[`${entry.key}OmittedCount`] = omitted;
      anyOmitted = true;
    }
  }
  if (anyOmitted) result.truncated = true;
  return result;
}

/** Sanitizes and clips a name to `1..min(MAX_METADATA_FIELD_CHARS, maxChars)` chars, reporting whether truncation occurred. */
export function clipName(value: string, maxChars: number): { text: string; truncated: boolean } {
  const full = cleanId(value) ?? "";
  const text =
    cleanMetadata(value, Math.min(MAX_METADATA_FIELD_CHARS, Math.max(1, maxChars))) ?? "";
  return { text, truncated: text !== full };
}

export function capArrayByBudget<T>(
  items: readonly T[],
  maxChars: number,
): { items: T[]; omittedCount: number } {
  if (items.length === 0) return { items: [], omittedCount: 0 };
  if (JSON.stringify(items).length <= maxChars) return { items: [...items], omittedCount: 0 };
  const collected = collectWithinBudget(items, Math.max(2, maxChars), (item) => item);
  return { items: collected.items, omittedCount: collected.omittedCount };
}

export function capRecordForOutput(
  record: Readonly<Record<string, string>> | undefined,
  maxEntries = MAX_TAGS,
  maxValueChars = MAX_METADATA_FIELD_CHARS,
): { record: Record<string, string>; omittedCount: number; valuesClipped: boolean } {
  if (!record) return { record: {}, omittedCount: 0, valuesClipped: false };
  const limit = Math.max(0, maxEntries);
  const entries: Array<[string, string]> = [];
  let omittedCount = 0;
  let valuesClipped = false;
  for (const [k, v] of Object.entries(record)) {
    if (entries.length >= limit || cleanMetadata(k, MAX_TAG_CHARS) !== k) {
      omittedCount++;
      continue;
    }
    const cleanedValue = clipNeutralized(v, maxValueChars);
    if (cleanedValue !== v) valuesClipped = true;
    entries.push([k, cleanedValue]);
  }
  return {
    record: Object.fromEntries(entries),
    omittedCount,
    valuesClipped,
  };
}

function capRecordByBudget(
  record: Readonly<Record<string, string>> | undefined,
  maxEntries: number,
  maxValueChars: number,
  maxJsonChars: number,
): { record: Record<string, string>; omittedCount: number; valuesClipped: boolean } {
  const capped = capRecordForOutput(record, maxEntries, maxValueChars);
  if (JSON.stringify(capped.record).length <= maxJsonChars) return capped;
  const entries = Object.entries(capped.record);
  const kept = collectWithinBudget(entries, Math.max(2, maxJsonChars), (entry) => ({
    [entry[0]]: entry[1],
  }));
  const keptEntries = entries.slice(0, kept.items.length);
  const valuesClipped =
    record !== undefined &&
    keptEntries.some(([k, v]) => Object.getOwnPropertyDescriptor(record, k)?.value !== v);
  return {
    record: Object.fromEntries(keptEntries),
    omittedCount: capped.omittedCount + kept.omittedCount,
    valuesClipped,
  };
}

export function capStringArrayForOutput(
  items: readonly string[] | undefined,
  maxItems = 50,
): { items: string[]; omittedCount: number } {
  if (!items) return { items: [], omittedCount: 0 };
  const limit = Math.max(0, maxItems);
  const kept = items.slice(0, limit).map((item) => cleanId(item) ?? "");
  return {
    items: kept,
    omittedCount: Math.max(0, items.length - kept.length),
  };
}

export function reconcileDeletion(
  id: string,
  deletedIds: readonly string[],
  failedIds: readonly string[],
): "confirmed" | "failed" | "unconfirmed" {
  if (failedIds.includes(id)) return "failed";
  if (deletedIds.includes(id)) return "confirmed";
  return "unconfirmed";
}

const MAX_DELETED_LOOKUP_PAGES = 20;

export async function findDeletedExpert(
  transport: CosmosTransport,
  expertId: string,
  signal?: AbortSignal,
): Promise<{ expert?: CosmosExpert; active?: boolean }> {
  let pageToken: string | undefined;
  const seenTokens = new Set<string>();
  for (let page = 0; page < MAX_DELETED_LOOKUP_PAGES; page++) {
    const res = await listExperts(transport, { includeDeleted: true, pageToken, signal });
    const match = res.experts.find((item) => item.expertId === expertId);
    if (match) return { expert: match, active: !match.deletedAt };
    const next = res.nextPageToken;
    if (!next || seenTokens.has(next)) break;
    seenTokens.add(next);
    pageToken = next;
  }
  return {};
}

export async function findDeletedResident(
  transport: CosmosTransport,
  residentId: string,
  signal?: AbortSignal,
): Promise<{ resident?: CosmosResident; active?: boolean }> {
  const res = await listResidents(transport, { includeDeleted: true, signal });
  const match = res.residents.find((item) => item.residentId === residentId);
  if (!match) return {};
  return { resident: match, active: !match.deletedAt };
}

export function makeErrorResult(message: string): CosmosToolResult {
  return {
    content: [{ type: "text", text: message }],
    details: { error: message },
    isError: true,
  };
}

export function formatErrorMessage(err: unknown): string {
  const message = err instanceof Error ? err.message : String(err);
  if (err instanceof CosmosApiError && err.remoteDetail) {
    const safeLocal = neutralizeText(err.message.slice(0, -(err.remoteDetail.length + 3)));
    const safeDetail = neutralizeText(sanitizeErrorSnippet(err.remoteDetail));
    return `${safeLocal} — ${UNTRUSTED_ERROR_LABEL} ${safeDetail}`;
  }
  return neutralizeText(message);
}

export function asParamsRecord(params: unknown): Record<string, unknown> {
  return isRecord(params) ? params : {};
}

/** Returns the validated explicit `spaceId`, falling back to `settings.defaultSpaceId` when omitted. */
export function resolveSpaceFilter(
  rawSpaceId: unknown,
  settings: CosmosSettings,
): string | undefined {
  const requested = validateOptionalId(rawSpaceId, "spaceId");
  const configured = validateOptionalId(settings.defaultSpaceId || undefined, "defaultSpaceId");
  return requested ?? configured;
}

/** Combines up to two optional `AbortSignal`s with `AbortSignal.any`, returning `undefined` when both are absent. */
export function combineSignals(
  first: AbortSignal | undefined,
  second: AbortSignal | undefined,
): AbortSignal | undefined {
  if (first && second) return AbortSignal.any([first, second]);
  return first ?? second;
}

export function summarizeSpace(space: CosmosSpace, maxChars = MAX_TRANSCRIPT_TOTAL_CHARS) {
  const pinnedCapped = capStringArrayForOutput(space.pinnedExpertIds);
  return renderWithinBudget(maxChars, maxChars, (budget) => {
    const pinned = capArrayByBudget(pinnedCapped.items, budget);
    const omitted = pinnedCapped.omittedCount + pinned.omittedCount;
    return {
      untrusted: true as const,
      untrustedContentLabel: UNTRUSTED_SPACE_LABEL,
      spaceId: cleanId(space.spaceId) ?? "",
      displayName: clipName(
        space.displayName,
        Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, budget)),
      ).text,
      slug: cleanId(space.slug) ?? "",
      pinnedExpertIds: pinned.items,
      ...(omitted > 0 ? { pinnedExpertIdsOmittedCount: omitted } : {}),
    };
  });
}

export function summarizeSkillForAutomation(skill: CosmosSkill, budget: number) {
  const description = clipTextToBudget(
    neutralizeText(skill.description),
    Math.min(MAX_METADATA_FIELD_CHARS, budget),
  );
  const spaceIds = capArrayByBudget(
    skill.spaceIds.map((id) => cleanId(id) ?? ""),
    budget,
  );
  const skillId = cleanId(skill.skillId) ?? "";
  return {
    skillId,
    uri: `cosmos:skill/${skillId}`,
    slug: cleanMetadata(skill.slug) ?? "",
    description: description.text,
    ...(description.truncated ? { descriptionTruncated: true } : {}),
    visibility: skill.visibility,
    source: skill.source,
    ...(skill.publishedVersion !== undefined ? { publishedVersion: skill.publishedVersion } : {}),
    ...(skill.latestVersion !== undefined ? { latestVersion: skill.latestVersion } : {}),
    pendingReviewCount: skill.pendingReviewCount,
    canEdit: skill.canEdit,
    spaceIds: spaceIds.items,
    ...(spaceIds.omittedCount > 0 ? { spaceIdsOmittedCount: spaceIds.omittedCount } : {}),
    manualOnly: skill.manualOnly,
    ...(skill.resourceVersion !== undefined ? { resourceVersion: skill.resourceVersion } : {}),
  };
}

export function summarizeEventSource(src: CosmosEventSource, budget: number) {
  const name = clipName(src.name, MAX_METADATA_FIELD_CHARS);
  const slug = cleanId(src.slug);
  const eventSourceId = cleanId(src.eventSourceId) ?? "";
  return {
    eventSourceId,
    uri: `cosmos:trigger/${eventSourceId}`,
    name: name.text,
    ...(name.truncated ? { nameTruncated: true } : {}),
    eventSourceType: src.eventSourceType,
    active: src.active ?? "unknown",
    ...(src.resourceVersion !== undefined ? { resourceVersion: src.resourceVersion } : {}),
    ...(slug !== undefined ? { slug } : {}),
    config: formatUntrustedTriggerConfig(src.config, budget),
  };
}

export function summarizePoolDaemon(daemon: CosmosPoolDaemon): CosmosPoolDaemon {
  return {
    vmId: cleanId(daemon.vmId) ?? "",
    ...(daemon.name !== undefined ? { name: cleanMetadata(daemon.name) } : {}),
    ...(daemon.slotsTotal !== undefined ? { slotsTotal: daemon.slotsTotal } : {}),
    ...(daemon.slotsInUse !== undefined ? { slotsInUse: daemon.slotsInUse } : {}),
    ...(daemon.workspacePath !== undefined
      ? { workspacePath: cleanMetadata(daemon.workspacePath) }
      : {}),
    ...(daemon.connectedAt !== undefined ? { connectedAt: cleanMetadata(daemon.connectedAt) } : {}),
    ...(daemon.lastHeartbeat !== undefined
      ? { lastHeartbeat: cleanMetadata(daemon.lastHeartbeat) }
      : {}),
    ...(daemon.poolId !== undefined ? { poolId: cleanId(daemon.poolId) } : {}),
    ...(daemon.cliVersion !== undefined ? { cliVersion: cleanMetadata(daemon.cliVersion) } : {}),
  };
}

export function sanitizeResidentOverridesForOutput(
  overrides: CosmosResidentOverrides | undefined,
): CosmosResidentOverrides | undefined {
  if (!overrides) return undefined;
  const out: CosmosResidentOverrides = {};
  if (overrides.model !== undefined) out.model = cleanMetadata(overrides.model);
  if (overrides.reasoningEffort !== undefined) {
    out.reasoningEffort = cleanMetadata(overrides.reasoningEffort);
  }
  if (overrides.environment !== undefined) {
    const env = overrides.environment;
    if (env.type === "base_image") {
      out.environment = {
        type: "base_image",
        ...(env.baseImageId !== undefined ? { baseImageId: cleanId(env.baseImageId) } : {}),
        ...(env.cpuCores !== undefined ? { cpuCores: env.cpuCores } : {}),
        ...(env.memoryMib !== undefined ? { memoryMib: env.memoryMib } : {}),
      };
    } else if (env.type === "daemon") {
      out.environment = { type: "daemon", daemonVmId: cleanId(env.daemonVmId) ?? "" };
    } else {
      out.environment = { type: "pool", daemonPoolId: cleanId(env.daemonPoolId) ?? "" };
    }
  }
  return out;
}

export function sanitizeResidentPresenceForOutput(
  presence: CosmosResidentPresence | undefined,
): CosmosResidentPresence | undefined {
  if (!presence) return undefined;
  const out: CosmosResidentPresence = {};
  if (presence.slack) {
    out.slack = {
      mentionable: presence.slack.mentionable,
      ...(presence.slack.usergroupHandle !== undefined
        ? { usergroupHandle: cleanMetadata(presence.slack.usergroupHandle) }
        : {}),
      ...(presence.slack.homeChannelId !== undefined
        ? { homeChannelId: cleanId(presence.slack.homeChannelId) }
        : {}),
      ...(presence.slack.directMessagesEnabled !== undefined
        ? { directMessagesEnabled: presence.slack.directMessagesEnabled }
        : {}),
    };
  }
  return out;
}

export interface SummarizeExpertExtra {
  usageSection?: "recentlyUsed" | "popular" | "other";
  lastUsedAt?: string;
  weeklyActiveUsers?: number;
}

export interface SummarizeResidentExtra {
  sessions?: readonly CosmosResidentSession[];
  sessionsUnavailable?: true;
}

function buildExpertSummaryFields(
  expert: CosmosExpert,
  budget: number,
  extra?: SummarizeExpertExtra,
) {
  const cfg = expert.config;
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, budget));
  const envCapped = capStringArrayForOutput(cfg?.vmConfig?.envVarNames);
  const envBudgeted = capArrayByBudget(envCapped.items, budget);
  const envOmittedCount = envCapped.omittedCount + envBudgeted.omittedCount;
  const nameClipped =
    cfg?.name !== undefined ? clipName(cfg.name, textCap) : { text: "", truncated: false };
  const descriptionClipped =
    cfg?.description !== undefined
      ? clipTextToBudget(neutralizeText(cfg.description), textCap)
      : undefined;
  const spaceId = cleanId(expert.spaceSummary?.spaceId);
  const spaceDisplayName = cleanMetadata(expert.spaceSummary?.displayName);
  const slug = cleanId(expert.slug);
  const executionTarget = cleanId(formatExpertTarget(expert)) ?? "default";
  const createdAt = cleanMetadata(expert.createdAt);
  const updatedAt = cleanMetadata(expert.updatedAt);
  const deletedAt = cleanMetadata(expert.deletedAt);
  const lastUsedAt = extra?.lastUsedAt !== undefined ? cleanMetadata(extra.lastUsedAt) : undefined;
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_EXPERT_LABEL,
    expertId: cleanId(expert.expertId) ?? "",
    name: nameClipped.text,
    ...(nameClipped.truncated ? { nameTruncated: true } : {}),
    ...(slug !== undefined ? { slug } : {}),
    scope: expert.scope,
    ...(descriptionClipped !== undefined
      ? {
          description: descriptionClipped.text,
          ...(descriptionClipped.truncated ? { descriptionTruncated: true } : {}),
        }
      : {}),
    ...(spaceId !== undefined ? { spaceId } : {}),
    ...(spaceDisplayName !== undefined ? { spaceDisplayName } : {}),
    hidden: cfg?.hidden ?? false,
    executionTarget,
    ...(cfg?.vmConfig?.installGitCredentials !== undefined
      ? { installGitCredentials: cfg.vmConfig.installGitCredentials }
      : {}),
    ...(cfg?.vmConfig?.installUserSecrets !== undefined
      ? { installUserSecrets: cfg.vmConfig.installUserSecrets }
      : {}),
    useAllBuiltinCapabilities: cfg?.useAllBuiltinCapabilities ?? false,
    useAllExpertsAsWorkers: cfg?.useAllExpertsAsWorkers ?? false,
    workerExpertIdsCount: cfg?.workerExpertIds.length ?? 0,
    mcpConfigIdsCount: cfg?.mcpConfigIdsCount ?? 0,
    envVarNames: envBudgeted.items,
    ...(envOmittedCount > 0 ? { envVarNamesOmittedCount: envOmittedCount } : {}),
    ...(expert.resourceVersion !== undefined ? { resourceVersion: expert.resourceVersion } : {}),
    ...(createdAt !== undefined ? { createdAt } : {}),
    ...(updatedAt !== undefined ? { updatedAt } : {}),
    ...(deletedAt !== undefined ? { deletedAt } : {}),
    ...(extra?.usageSection !== undefined ? { usageSection: extra.usageSection } : {}),
    ...(lastUsedAt !== undefined ? { lastUsedAt } : {}),
    ...(extra?.weeklyActiveUsers !== undefined
      ? { weeklyActiveUsers: extra.weeklyActiveUsers }
      : {}),
  };
}

export function summarizeExpert(
  expert: CosmosExpert,
  maxChars = MAX_TRANSCRIPT_TOTAL_CHARS,
  extra?: SummarizeExpertExtra,
) {
  return renderWithinBudget(maxChars, maxChars, (budget) =>
    buildExpertSummaryFields(expert, budget, extra),
  );
}

function capCloneReposForOutput(
  repos: readonly CosmosCloneRepo[] | undefined,
  maxItems = 50,
): { items: CosmosCloneRepo[]; omittedCount: number } {
  if (!repos) return { items: [], omittedCount: 0 };
  const limit = Math.max(0, maxItems);
  const kept = repos.slice(0, limit).map((repo) => ({
    owner: cleanId(repo.owner) ?? "",
    name: cleanId(repo.name) ?? "",
    ...(repo.branch !== undefined ? { branch: cleanId(repo.branch) ?? "" } : {}),
  }));
  return { items: kept, omittedCount: Math.max(0, repos.length - kept.length) };
}

export function detailExpert(
  expert: CosmosExpert,
  includePrompt: boolean,
  maxCharsPerBlock: number,
  maxChars = MAX_TRANSCRIPT_TOTAL_CHARS,
) {
  const cfg = expert.config;
  const builtinCapped = capStringArrayForOutput(cfg?.builtinCapabilities);
  const capNamesCapped =
    cfg?.capabilityNames !== undefined ? capStringArrayForOutput(cfg.capabilityNames) : undefined;
  const workerCapped = capStringArrayForOutput(cfg?.workerExpertIds);
  const mcpCapped =
    cfg?.mcpConfigIds !== undefined ? capStringArrayForOutput(cfg.mcpConfigIds) : undefined;
  const skillIdsCapped =
    cfg?.skillPins !== undefined ? capStringArrayForOutput(cfg.skillPins.skillIds) : undefined;
  const cloneReposCapped =
    cfg?.vmConfig?.cloneRepos !== undefined
      ? capCloneReposForOutput(cfg.vmConfig.cloneRepos)
      : undefined;
  const hasTags = cfg?.tags !== undefined && Object.keys(cfg.tags).length > 0;
  return renderWithinBudget(maxChars, maxChars, (budget) => {
    const builtinBudgeted = capArrayByBudget(builtinCapped.items, budget);
    const builtinOmittedCount = builtinCapped.omittedCount + builtinBudgeted.omittedCount;
    const capNamesBudgeted = capNamesCapped
      ? capArrayByBudget(capNamesCapped.items, budget)
      : undefined;
    const capNamesOmittedCount =
      capNamesCapped && capNamesBudgeted
        ? capNamesCapped.omittedCount + capNamesBudgeted.omittedCount
        : 0;
    const workerBudgeted = capArrayByBudget(workerCapped.items, budget);
    const workerOmittedCount = workerCapped.omittedCount + workerBudgeted.omittedCount;
    const mcpBudgeted = mcpCapped ? capArrayByBudget(mcpCapped.items, budget) : undefined;
    const mcpOmittedCount =
      mcpCapped && mcpBudgeted ? mcpCapped.omittedCount + mcpBudgeted.omittedCount : 0;
    const cappedTags = hasTags
      ? capRecordByBudget(cfg?.tags, MAX_TAGS, MAX_METADATA_FIELD_CHARS, budget)
      : undefined;
    const skillPins =
      cfg?.skillPins !== undefined && skillIdsCapped
        ? (() => {
            const budgeted = capArrayByBudget(skillIdsCapped.items, budget);
            const omittedCount = skillIdsCapped.omittedCount + budgeted.omittedCount;
            return {
              skillIds: budgeted.items,
              onlyPinned: cfg.skillPins.onlyPinned,
              ...(omittedCount > 0 ? { skillIdsOmittedCount: omittedCount } : {}),
            };
          })()
        : undefined;
    const summaryFields = buildExpertSummaryFields(expert, budget);
    const vmConfig = cfg?.vmConfig
      ? (() => {
          const vm = cfg.vmConfig;
          const cloneBudgeted = cloneReposCapped
            ? capArrayByBudget(cloneReposCapped.items, budget)
            : undefined;
          const cloneOmittedCount =
            cloneReposCapped && cloneBudgeted
              ? cloneReposCapped.omittedCount + cloneBudgeted.omittedCount
              : 0;
          const baseImage = cleanMetadata(vm.baseImage);
          const baseImageId = cleanId(vm.baseImageId);
          const snapshotId = cleanId(vm.snapshotId);
          const imageSource = cleanMetadata(vm.imageSource);
          return {
            ...(baseImage !== undefined ? { baseImage } : {}),
            ...(baseImageId !== undefined ? { baseImageId } : {}),
            ...(snapshotId !== undefined ? { snapshotId } : {}),
            ...(imageSource !== undefined ? { imageSource } : {}),
            ...(vm.cpuCores !== undefined ? { cpuCores: vm.cpuCores } : {}),
            ...(vm.memoryMib !== undefined ? { memoryMib: vm.memoryMib } : {}),
            ...(vm.timeoutSeconds !== undefined ? { timeoutSeconds: vm.timeoutSeconds } : {}),
            ...(vm.idleTimeoutSeconds !== undefined
              ? { idleTimeoutSeconds: vm.idleTimeoutSeconds }
              : {}),
            installGitCredentials: vm.installGitCredentials,
            installUserSecrets: vm.installUserSecrets,
            ...(cloneBudgeted !== undefined ? { cloneRepos: cloneBudgeted.items } : {}),
            ...(cloneOmittedCount > 0 ? { cloneReposOmittedCount: cloneOmittedCount } : {}),
            envVarNames: summaryFields.envVarNames,
            ...(summaryFields.envVarNamesOmittedCount !== undefined
              ? { envVarNamesOmittedCount: summaryFields.envVarNamesOmittedCount }
              : {}),
          };
        })()
      : undefined;
    const base = {
      ...summaryFields,
      effectiveRole: cleanMetadata(expert.effectiveRole),
      model: cleanMetadata(cfg?.sessionConfig?.model),
      reasoningEffort: cleanMetadata(cfg?.sessionConfig?.reasoningEffort),
      visibility: cleanMetadata(cfg?.sessionConfig?.visibility),
      autoCleanupOnIdle: cfg?.sessionConfig?.autoCleanupOnIdle,
      builtinCapabilities: builtinBudgeted.items,
      ...(builtinOmittedCount > 0 ? { builtinCapabilitiesOmittedCount: builtinOmittedCount } : {}),
      ...(capNamesBudgeted !== undefined ? { capabilityNames: capNamesBudgeted.items } : {}),
      ...(capNamesOmittedCount > 0 ? { capabilityNamesOmittedCount: capNamesOmittedCount } : {}),
      capabilityInstanceIdsCount: cfg?.capabilityInstanceIds.length ?? 0,
      workerExpertIds: workerBudgeted.items,
      ...(workerOmittedCount > 0 ? { workerExpertIdsOmittedCount: workerOmittedCount } : {}),
      ...(mcpBudgeted !== undefined ? { mcpConfigIds: mcpBudgeted.items } : {}),
      ...(mcpOmittedCount > 0 ? { mcpConfigIdsOmittedCount: mcpOmittedCount } : {}),
      ...(skillPins !== undefined ? { skillPins } : {}),
      ...(cappedTags !== undefined ? { tags: cappedTags.record } : {}),
      ...(cappedTags && cappedTags.omittedCount > 0
        ? { tagsOmittedCount: cappedTags.omittedCount }
        : {}),
      ...(cappedTags && cappedTags.valuesClipped ? { tagsTruncated: true } : {}),
      poolId: cleanId(cfg?.poolId),
      daemonVmId: cleanId(cfg?.daemonVmId),
      vmConfig,
    };
    if (!includePrompt) return base;
    const promptCap = Math.min(maxCharsPerBlock, Math.max(0, budget));
    const rawSystemPrompt = cfg?.sessionConfig?.systemPrompt;
    const rawInstructions = cfg?.userInstructions;
    const systemPromptClipped =
      rawSystemPrompt !== undefined
        ? clipTextToBudget(neutralizeText(rawSystemPrompt), promptCap)
        : undefined;
    const instructionsClipped =
      rawInstructions !== undefined
        ? clipTextToBudget(neutralizeText(rawInstructions), promptCap)
        : undefined;
    return {
      ...base,
      ...(systemPromptClipped
        ? {
            systemPrompt: systemPromptClipped.text,
            systemPromptTruncated: systemPromptClipped.truncated,
          }
        : {}),
      ...(instructionsClipped
        ? {
            userInstructions: instructionsClipped.text,
            userInstructionsTruncated: instructionsClipped.truncated,
          }
        : {}),
    };
  });
}

export function summarizeSession(agent: CosmosAgent, messageCount?: number) {
  const vmErrorMessage =
    agent.vmErrorMessage !== undefined
      ? clipNeutralized(scrubSecretStrings(agent.vmErrorMessage))
      : undefined;
  return {
    untrusted: true as const,
    agentId: cleanId(agent.agentId) ?? "",
    agentName: cleanMetadata(agent.agentName) ?? "",
    status: agent.status,
    ...(agent.expertId !== undefined ? { expertId: cleanId(agent.expertId) } : {}),
    ...(agent.spaceId !== undefined ? { spaceId: cleanId(agent.spaceId) } : {}),
    ...(agent.model !== undefined ? { model: cleanMetadata(agent.model) } : {}),
    ...(agent.reasoningEffort !== undefined
      ? { reasoningEffort: cleanMetadata(agent.reasoningEffort) }
      : {}),
    ...(agent.executionEnvironment !== undefined
      ? { executionEnvironment: cleanMetadata(agent.executionEnvironment) }
      : {}),
    ...(agent.daemonPoolId !== undefined ? { daemonPoolId: cleanId(agent.daemonPoolId) } : {}),
    ...(agent.daemonId !== undefined ? { daemonId: cleanId(agent.daemonId) } : {}),
    ...(agent.environmentId !== undefined ? { environmentId: cleanId(agent.environmentId) } : {}),
    ...(agent.parentAgentId ? { parentAgentId: cleanId(agent.parentAgentId) } : {}),
    ...(agent.residentId !== undefined ? { residentId: cleanId(agent.residentId) } : {}),
    ...(agent.archived !== undefined ? { archived: agent.archived } : {}),
    ...(agent.createdAt !== undefined ? { createdAt: cleanMetadata(agent.createdAt) } : {}),
    ...(agent.updatedAt !== undefined ? { updatedAt: cleanMetadata(agent.updatedAt) } : {}),
    ...(agent.vmStatus !== undefined
      ? { vmStatus: cleanMetadata(scrubSecretStrings(agent.vmStatus)) }
      : {}),
    ...(vmErrorMessage !== undefined ? { vmErrorMessage } : {}),
    ...(messageCount !== undefined ? { messageCount } : {}),
  };
}

function sanitizeResidentSession(session: CosmosResidentSession) {
  const startedAt = cleanMetadata(session.startedAt);
  const endedAt = cleanMetadata(session.endedAt);
  return {
    agentId: cleanId(session.agentId) ?? "",
    status: cleanMetadata(session.status) ?? "",
    ...(startedAt !== undefined ? { startedAt } : {}),
    ...(endedAt !== undefined ? { endedAt } : {}),
  };
}

export function summarizeResident(
  resident: CosmosResident,
  maxChars = MAX_TRANSCRIPT_TOTAL_CHARS,
  extra?: SummarizeResidentExtra,
) {
  const cfg = resident.config;
  const hasTags = cfg !== undefined && Object.keys(cfg.tags).length > 0;
  const rawSessions = extra?.sessions?.map(sanitizeResidentSession);
  return renderWithinBudget(maxChars, maxChars, (budget) => {
    const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, budget));
    const nameClipped = cfg?.name !== undefined ? clipName(cfg.name, textCap) : undefined;
    const descriptionClipped =
      cfg?.description !== undefined
        ? clipTextToBudget(neutralizeText(cfg.description), textCap)
        : undefined;
    const initialMessageClipped =
      cfg?.initialMessage !== undefined
        ? clipTextToBudget(neutralizeText(cfg.initialMessage), textCap)
        : undefined;
    const presenceErrorClipped =
      resident.presenceError !== undefined
        ? clipTextToBudget(neutralizeText(resident.presenceError), textCap)
        : undefined;
    const expertId = cleanId(cfg?.expertId);
    const currentAgentId = cleanId(resident.currentAgentId);
    const startedAt = cleanMetadata(resident.startedAt);
    const spaceId = cleanId(resident.spaceSummary?.spaceId);
    const spaceDisplayName = cleanMetadata(resident.spaceSummary?.displayName);
    const runAsUserId = cleanId(cfg?.runAsUserId);
    const overrides = sanitizeResidentOverridesForOutput(cfg?.overrides);
    const presence = sanitizeResidentPresenceForOutput(cfg?.presence);
    const icon = cleanMetadata(cfg?.icon);
    const cappedTags = hasTags
      ? capRecordByBudget(cfg?.tags, MAX_TAGS, MAX_METADATA_FIELD_CHARS, budget)
      : undefined;
    const createdAt = cleanMetadata(resident.createdAt);
    const updatedAt = cleanMetadata(resident.updatedAt);
    const deletedAt = cleanMetadata(resident.deletedAt);
    const cappedSessions =
      rawSessions !== undefined ? capArrayByBudget(rawSessions, budget) : undefined;
    return {
      untrusted: true as const,
      untrustedContentLabel: UNTRUSTED_RESIDENT_LABEL,
      residentId: cleanId(resident.residentId) ?? "",
      scope: resident.scope,
      ...(nameClipped !== undefined ? { name: nameClipped.text } : {}),
      ...(nameClipped?.truncated ? { nameTruncated: true } : {}),
      ...(descriptionClipped !== undefined
        ? {
            description: descriptionClipped.text,
            ...(descriptionClipped.truncated ? { descriptionTruncated: true } : {}),
          }
        : {}),
      ...(initialMessageClipped !== undefined
        ? {
            initialMessage: initialMessageClipped.text,
            ...(initialMessageClipped.truncated ? { initialMessageTruncated: true } : {}),
          }
        : {}),
      ...(expertId !== undefined ? { expertId } : {}),
      ...(currentAgentId !== undefined ? { currentAgentId } : {}),
      ...(startedAt !== undefined ? { startedAt } : {}),
      ...(spaceId !== undefined ? { spaceId } : {}),
      ...(spaceDisplayName !== undefined ? { spaceDisplayName } : {}),
      ...(runAsUserId !== undefined ? { runAsUserId } : {}),
      ...(overrides !== undefined ? { overrides } : {}),
      ...(presence !== undefined ? { presence } : {}),
      ...(icon !== undefined ? { icon } : {}),
      ...(cappedTags !== undefined ? { tags: cappedTags.record } : {}),
      ...(cappedTags && cappedTags.omittedCount > 0
        ? { tagsOmittedCount: cappedTags.omittedCount }
        : {}),
      ...(cappedTags && cappedTags.valuesClipped ? { tagsTruncated: true } : {}),
      ...(presenceErrorClipped !== undefined
        ? {
            presenceError: presenceErrorClipped.text,
            ...(presenceErrorClipped.truncated ? { presenceErrorTruncated: true } : {}),
          }
        : {}),
      ...(resident.resourceVersion !== undefined
        ? { resourceVersion: resident.resourceVersion }
        : {}),
      ...(createdAt !== undefined ? { createdAt } : {}),
      ...(updatedAt !== undefined ? { updatedAt } : {}),
      ...(deletedAt !== undefined ? { deletedAt } : {}),
      ...(cappedSessions !== undefined ? { sessions: cappedSessions.items } : {}),
      ...(cappedSessions && cappedSessions.omittedCount > 0
        ? { sessionsOmittedCount: cappedSessions.omittedCount }
        : {}),
      ...(extra?.sessionsUnavailable ? { sessionsUnavailable: true as const } : {}),
    };
  });
}

export interface SummarizedEnvironment extends CosmosCloudEnvironment {
  untrusted: true;
  untrustedContentLabel: string;
  displayNameTruncated?: boolean;
  descriptionTruncated?: boolean;
}

export function summarizeEnvironment(
  env: CosmosCloudEnvironment,
  maxChars = MAX_TRANSCRIPT_TOTAL_CHARS,
): SummarizedEnvironment {
  return renderWithinBudget(maxChars, maxChars, (budget) => {
    const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, budget));
    const displayName = clipName(env.displayName, textCap);
    const description =
      env.description !== undefined
        ? clipTextToBudget(neutralizeText(env.description), textCap)
        : undefined;
    const currentVersion =
      env.currentVersion !== undefined
        ? typeof env.currentVersion === "string"
          ? cleanMetadata(env.currentVersion)
          : env.currentVersion
        : undefined;
    return {
      untrusted: true as const,
      untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
      id: cleanId(env.id) ?? "",
      kind: env.kind,
      displayName: displayName.text,
      ...(displayName.truncated ? { displayNameTruncated: true } : {}),
      ...(description !== undefined
        ? {
            description: description.text,
            ...(description.truncated ? { descriptionTruncated: true } : {}),
          }
        : {}),
      ...(env.visibility !== undefined ? { visibility: cleanMetadata(env.visibility) } : {}),
      ...(env.sandboxProviderId !== undefined
        ? { sandboxProviderId: cleanId(env.sandboxProviderId) }
        : {}),
      ...(currentVersion !== undefined ? { currentVersion } : {}),
      ...(env.status !== undefined ? { status: cleanMetadata(env.status) } : {}),
      ...(env.poolStatus !== undefined
        ? {
            poolStatus: {
              ...(env.poolStatus.daemonsOnline !== undefined
                ? { daemonsOnline: env.poolStatus.daemonsOnline }
                : {}),
              ...(env.poolStatus.slotsTotal !== undefined
                ? { slotsTotal: env.poolStatus.slotsTotal }
                : {}),
              ...(env.poolStatus.slotsInUse !== undefined
                ? { slotsInUse: env.poolStatus.slotsInUse }
                : {}),
            },
          }
        : {}),
      ...(env.unpooled !== undefined
        ? {
            unpooled: {
              ...(env.unpooled.vmId !== undefined ? { vmId: cleanId(env.unpooled.vmId) } : {}),
              ...(env.unpooled.workspacePath !== undefined
                ? { workspacePath: cleanMetadata(env.unpooled.workspacePath) }
                : {}),
              ...(env.unpooled.maxAgents !== undefined
                ? { maxAgents: env.unpooled.maxAgents }
                : {}),
              ...(env.unpooled.currentAgentCount !== undefined
                ? { currentAgentCount: env.unpooled.currentAgentCount }
                : {}),
            },
          }
        : {}),
    };
  });
}

/**
 * Persists a Cosmos session attachment via `pi.appendEntry("cosmos-attachment", entry)` and notifies `onAttachment`.
 * Never throws: catches persistence or callback errors and returns `{ saved, error }`, where `saved: true`
 * means `appendEntry` completed even if `onAttachment` subsequently threw.
 */
export function trySaveAttachment(
  pi: { appendEntry?: (customType: string, data?: unknown) => void },
  entry: CosmosAttachmentEntry,
  onAttachment?: (entry: CosmosAttachmentEntry) => void,
): { saved: boolean; error?: string } {
  let saved = false;
  try {
    if (typeof pi.appendEntry === "function") {
      pi.appendEntry("cosmos-attachment", entry);
      saved = true;
    }
    onAttachment?.(entry);
    return { saved };
  } catch (err) {
    return {
      saved,
      error: sanitizeErrorSnippet(formatErrorMessage(err)) || "Unknown persistence error.",
    };
  }
}

/**
 * Calls {@link trySaveAttachment} and, when `appendEntry` failed before reaching `onAttachment`
 * (`res.error && !res.saved`), retries `onAttachment(entry)` in memory while suppressing callback
 * errors so the original persistence error is preserved.
 */
export function syncAttachmentWithFallback(
  pi: { appendEntry?: (customType: string, data?: unknown) => void },
  entry: CosmosAttachmentEntry,
  onAttachment?: (entry: CosmosAttachmentEntry) => void,
): { saved: boolean; error?: string } {
  const res = trySaveAttachment(pi, entry, onAttachment);
  if (res.error && !res.saved && onAttachment) {
    try {
      onAttachment(entry);
    } catch {
      // Keep the original persistence error returned by trySaveAttachment.
    }
  }
  return res;
}

/**
 * Resolves `loadSettings` and `getTransport` helpers from runtime overrides.
 * Requires `defaultTransportFactory` from facades (`tools.ts` / `ui.ts`) so this module never imports `client.ts` at runtime.
 */
export function resolveRuntimeHelpers(
  runtime: Pick<CosmosToolsRuntime, "sessionId" | "loadSettings" | "transportFactory">,
  defaultTransportFactory: CosmosDefaultTransportFactory,
) {
  const sessionId = runtime.sessionId ?? randomUUID();
  const loadSettings = (ctx?: CosmosExtensionContextLike): CosmosSettings =>
    (runtime.loadSettings ? runtime.loadSettings(ctx) : loadCosmosSettings({ cwd: ctx?.cwd }))
      .settings;
  const getTransport = async (
    ctx: CosmosExtensionContextLike,
    settings: CosmosSettings,
  ): Promise<CosmosTransport> => {
    if (runtime.transportFactory) {
      return runtime.transportFactory(ctx, settings);
    }
    return defaultTransportFactory(ctx, settings, sessionId);
  };
  return { loadSettings, getTransport };
}
