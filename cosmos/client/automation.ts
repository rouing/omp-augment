/**
 * @module cosmos/client/automation
 * Transport-backed Workflows, Webhooks, and Integrations operations for Augment Cosmos.
 * Depends on `../client-core.ts`, `../format.ts`, and `../types.ts`.
 * Enforces fail-closed whole-field secret scrubbing on webhook setup responses and strict HTTPS validation on integration URLs.
 */

import {
  CosmosApiError,
  MAX_READ_RETRIES,
  MAX_REDACT_DEPTH,
  PROTOTYPE_KEYS,
  REDACTED_VALUE,
  SINGLE_LINE_DISALLOWED_RE,
  asRawString,
  asString,
  asStringArray,
  canonicalizeKey,
  cloneJsonValue,
  isOptionalUnavailable,
  isPlainObject,
  isRedactedOutputKey,
  makeInvalidResponseError,
  makeNotFoundError,
  makeValidationError,
  parsePostWriteResponse,
  parseVersionField,
  redactCosmosSecretObject,
  requireNonNegativeSafeInt,
  requirePositiveSafeInt,
  requireResponseId,
  requireSingleLineText,
  sanitizeErrorSnippet,
  sanitizeForDisplay,
  stripControlChars,
  validateHttpsUrl,
  validateSingleLineName,
  validateSingleLineText,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import { MAX_TRANSCRIPT_TOTAL_CHARS, cleanOneLine, neutralizeUntrustedMarkers } from "../format.ts";
import {
  CREATABLE_COSMOS_WEBHOOK_TYPES,
  COSMOS_WEBHOOK_TYPE_FROM_NUMERIC,
  COSMOS_WEBHOOK_TYPE_FROM_PROTO,
  COSMOS_WEBHOOK_TYPE_TO_PROTO,
  isRecord,
  type CosmosIntegration,
  type CosmosIntegrationAction,
  type CosmosIntegrationDetail,
  type CosmosSlackChannel,
  type CosmosWebhook,
  type CosmosWebhookSecretSource,
  type CosmosWebhookSetupField,
  type CosmosWebhookSetupFieldValueKind,
  type CosmosWebhookSetupInstructions,
  type CosmosWebhookSetupStep,
  type CosmosWebhookType,
  type CosmosWorkflow,
  type CreateWebhookParams,
  type CreateWebhookResult,
  type CreateWorkflowParams,
  type DeleteWebhooksParams,
  type DeleteWebhooksResult,
  type DeleteWorkflowsParams,
  type DeleteWorkflowsResult,
  type GetWebhookSetupInstructionsParams,
  type InvokeIntegrationActionParams,
  type InvokeIntegrationActionResult,
  type ListIntegrationsResult,
  type ListSlackChannelsParams,
  type ListSlackChannelsResult,
  type ListWebhooksResult,
  type ListWorkflowsParams,
  type ListWorkflowsResult,
  type SetWebhookSecretParams,
  type UpdateWebhookParams,
  type UpdateWorkflowParams,
} from "../types.ts";

/** Maximum length in UTF-16 code units for a single captured webhook header name. */
export const MAX_WEBHOOK_HEADER_NAME_CHARS = 256;
/** Maximum number of captured header names permitted on a `"bearer"` webhook. */
export const MAX_WEBHOOK_CAPTURED_HEADERS = 128;
const MAX_WEBHOOK_ID_CHARS = 1_024;
const SETUP_SECRET_PLACEHOLDER = "<your webhook secret — shown once at creation>";
const SETUP_URL_PLACEHOLDER = "<your webhook URL>";
const MAX_SETUP_ITEMS = 128;
const MAX_KNOWN_SECRETS = 32;
const MAX_SCRUBBED_RESPONSE_CHARS = 256 * 1024;
const WEBHOOK_GET_ENDPOINT = "/cloud-webhooks/webhooks/get";
const WEBHOOK_SETUP_ENDPOINT = "/cloud-webhooks/webhooks/setup-instructions";
const INVOKE_INTEGRATION_ENDPOINT = "/cloud-integrations/invoke-action";
const UTF8_ENCODER = new TextEncoder();
const CREATABLE_WEBHOOK_TYPE_SET: ReadonlySet<string> = new Set(CREATABLE_COSMOS_WEBHOOK_TYPES);
/** Canonicalized workflow keys reserved for top-level schema/prototype protection and excluded from `eventFilter`. */
export const RESERVED_WORKFLOW_KEYS: ReadonlySet<string> = new Set([
  "workflowid",
  "eventsourceid",
  "name",
  "description",
  "enabled",
  "expertid",
  "overrideautocleanuponidle",
  "initialinstructions",
  "actoruserid",
  "perminutecreateagentlimit",
  "resourceversion",
  "slug",
  "desiredslug",
  "createdat",
  "updatedat",
  "tenantid",
  "userid",
  "proto",
  "constructor",
  "prototype",
]);
const SECRET_DETAIL_WORD_RE = /(?:^|[^a-z0-9])(?:auth|certs?)(?:$|[^a-z0-9])|certificate/;

function isSecretDetailKeyOrLabel(raw: string): boolean {
  if (isRedactedOutputKey(raw)) return true;
  const words = sanitizeForDisplay(raw)
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase();
  return SECRET_DETAIL_WORD_RE.test(words);
}

function parseJsonString(raw: unknown, field: string, endpoint: string): unknown {
  if (typeof raw !== "string") {
    throw makeInvalidResponseError(
      `Cosmos response ${field} was not a JSON string (${endpoint}).`,
      502,
      endpoint,
    );
  }
  try {
    return JSON.parse(raw);
  } catch {
    throw makeInvalidResponseError(
      `Cosmos response ${field} contained invalid JSON (${endpoint}).`,
      502,
      endpoint,
    );
  }
}

function assertNoPrototypeKeys(value: unknown, field: string, endpoint: string): void {
  if (Array.isArray(value)) {
    for (const item of value) assertNoPrototypeKeys(item, field, endpoint);
    return;
  }
  if (!isRecord(value)) return;
  if (!isPlainObject(value)) {
    throw makeValidationError(`Invalid ${field}: nested values must be plain objects.`, endpoint);
  }
  for (const key of Object.keys(value)) {
    if (PROTOTYPE_KEYS.has(key)) {
      throw makeValidationError(`Invalid ${field}: forbidden key "${key}".`, endpoint);
    }
    assertNoPrototypeKeys(value[key], field, endpoint);
  }
}

function requireWebhookProto(type: unknown, endpoint: string, mode: "creatable" | "any"): string {
  if (
    typeof type !== "string" ||
    type === "unknown" ||
    !Object.hasOwn(COSMOS_WEBHOOK_TYPE_TO_PROTO, type)
  ) {
    throw makeValidationError("Invalid webhook type.", endpoint);
  }
  if (mode === "creatable" && !CREATABLE_WEBHOOK_TYPE_SET.has(type)) {
    throw makeValidationError(`Webhook type "${type}" cannot be created via the API.`, endpoint);
  }
  return COSMOS_WEBHOOK_TYPE_TO_PROTO[type as Exclude<CosmosWebhookType, "unknown">];
}

function validateCapturedHeaders(headers: unknown, endpoint: string): string[] {
  if (!Array.isArray(headers)) {
    throw makeValidationError(
      "Invalid capturedHeaders: expected an array of header names.",
      endpoint,
    );
  }
  if (headers.length > MAX_WEBHOOK_CAPTURED_HEADERS) {
    throw makeValidationError(
      `Invalid capturedHeaders: at most ${MAX_WEBHOOK_CAPTURED_HEADERS} header names are allowed.`,
      endpoint,
    );
  }
  return headers.map((header, idx) =>
    requireSingleLineText(
      header,
      `capturedHeaders[${idx}]`,
      endpoint,
      MAX_WEBHOOK_HEADER_NAME_CHARS,
    ),
  );
}

function exceedsCapturedHeadersLimit(raw: unknown): boolean {
  if (!isRecord(raw) || Array.isArray(raw)) return false;
  const headers = raw.capturedHeaders ?? raw.captured_headers;
  return Array.isArray(headers) && headers.length > MAX_WEBHOOK_CAPTURED_HEADERS;
}

/** Throws a validation error if `headers` is non-empty for any webhook type other than `"bearer"`. */
export function assertCapturedHeadersAllowed(
  type: CosmosWebhookType,
  headers: readonly string[] | undefined,
  endpoint = "/cloud-webhooks/webhooks/create",
): void {
  if (headers && headers.length > 0 && type !== "bearer") {
    throw makeValidationError(
      `capturedHeaders are only supported for "bearer" webhooks, not "${type}".`,
      endpoint,
    );
  }
}

function hexVal(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x37;
  if (code >= 0x61 && code <= 0x66) return code - 0x57;
  return -1;
}

function buildLps(bytes: Uint8Array): Int32Array {
  const lps = new Int32Array(bytes.length);
  let len = 0;
  for (let i = 1; i < bytes.length; i++) {
    const val = bytes[i];
    while (len > 0 && val !== bytes[len]) len = lps[len - 1] ?? 0;
    if (val === bytes[len]) {
      len++;
      lps[i] = len;
    }
  }
  return lps;
}

interface SecretPattern {
  readonly literal: string;
  readonly bytes: Uint8Array;
  readonly lps: Int32Array;
  readonly hasSpace: boolean;
  readonly isPlaceholderSubstring: boolean;
  readonly suffix1?: { readonly bytes: Uint8Array; readonly lps: Int32Array };
  readonly suffix2?: { readonly bytes: Uint8Array; readonly lps: Int32Array };
}

type PreparedSecretScrubber = readonly (readonly (SecretPattern | undefined)[])[];

const EMPTY_SCRUBBER: PreparedSecretScrubber = [];

const stripForOutput = (t: string): string => neutralizeUntrustedMarkers(stripControlChars(t));
const oneLineForOutput = (t: string): string => stripForOutput(cleanOneLine(t, ""));
const displayForOutput = (t: string): string => sanitizeForDisplay(neutralizeUntrustedMarkers(t));
const OUTPUT_FORMS = [
  (t: string): string => t,
  stripForOutput,
  oneLineForOutput,
  displayForOutput,
  (t: string): string => oneLineForOutput(displayForOutput(t)),
] as const;

type DecodedByteEncoding = "percent" | "form";

// Zero-allocation UTF-8 / %XX / + byte traversal (lone surrogates emit U+FFFD to match TextEncoder).
function walkDecodedBytes(
  text: string,
  encoding: DecodedByteEncoding,
  onByte: (byte: number, start: number) => boolean,
): void {
  const plusAsSpace = encoding === "form";
  for (let i = 0; i < text.length;) {
    const code = text.charCodeAt(i);
    if (code === 0x25 && i + 2 < text.length) {
      const hi = hexVal(text.charCodeAt(i + 1));
      const lo = hexVal(text.charCodeAt(i + 2));
      if (hi >= 0 && lo >= 0) {
        if (onByte((hi << 4) | lo, i)) return;
        i += 3;
        continue;
      }
    }
    if (code < 0x80) {
      if (onByte(plusAsSpace && code === 0x2b ? 0x20 : code, i)) return;
      i += 1;
      continue;
    }
    if (code < 0x800) {
      if (onByte(0xc0 | (code >> 6), i)) return;
      if (onByte(0x80 | (code & 0x3f), i)) return;
      i += 1;
      continue;
    }
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const low = text.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        const cp = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
        if (onByte(0xf0 | (cp >> 18), i)) return;
        if (onByte(0x80 | ((cp >> 12) & 0x3f), i)) return;
        if (onByte(0x80 | ((cp >> 6) & 0x3f), i)) return;
        if (onByte(0x80 | (cp & 0x3f), i)) return;
        i += 2;
        continue;
      }
    }
    if (code >= 0xd800 && code <= 0xdfff) {
      if (onByte(0xef, i)) return;
      if (onByte(0xbf, i)) return;
      if (onByte(0xbd, i)) return;
      i += 1;
      continue;
    }
    if (onByte(0xe0 | (code >> 12), i)) return;
    if (onByte(0x80 | ((code >> 6) & 0x3f), i)) return;
    if (onByte(0x80 | (code & 0x3f), i)) return;
    i += 1;
  }
}

// Zero-allocation streaming KMP scan over percent- or form-decoded UTF-8 bytes; stops at the first match.
function matchesBytesStreaming(
  text: string,
  needle: Uint8Array,
  lps: Int32Array,
  encoding: DecodedByteEncoding,
): boolean {
  const m = needle.length;
  let j = 0;
  let found = false;

  walkDecodedBytes(text, encoding, (byte) => {
    while (j > 0 && byte !== needle[j]) j = lps[j - 1] ?? 0;
    if (byte === needle[j]) j++;
    if (j === m) {
      found = true;
      return true;
    }
    return false;
  });
  return found;
}

// Verifies whether a decoded suffix match starts immediately after a preceding %<hex><P[0]> (skip=1) or %<P[0]><P[1]> (skip=2)
// token whose greedy %XX decode would otherwise swallow the secret's leading ASCII hex digit(s) (e.g. "100%AB%2FSYNTH").
function matchesSuffixAfterPercent(
  text: string,
  fullBytes: Uint8Array,
  skip: 1 | 2,
  suffix: { readonly bytes: Uint8Array; readonly lps: Int32Array },
  encoding: DecodedByteEncoding,
): boolean {
  if (!matchesBytesStreaming(text, suffix.bytes, suffix.lps, encoding)) return false;
  const { bytes: needle, lps } = suffix;
  const m = needle.length;
  const ring = new Int32Array(m);
  let bi = 0;
  let j = 0;
  let found = false;

  walkDecodedBytes(text, encoding, (byte, start) => {
    ring[bi % m] = start;
    while (j > 0 && byte !== needle[j]) j = lps[j - 1] ?? 0;
    if (byte === needle[j]) j++;
    if (j === m) {
      const matchStart = ring[(bi - m + 1) % m];
      if (
        matchStart !== undefined &&
        matchStart >= 3 &&
        text.charCodeAt(matchStart - 3) === 0x25 &&
        (skip === 2
          ? text.charCodeAt(matchStart - 2) === fullBytes[0] &&
            text.charCodeAt(matchStart - 1) === fullBytes[1]
          : hexVal(text.charCodeAt(matchStart - 2)) >= 0 &&
            text.charCodeAt(matchStart - 1) === fullBytes[0])
      ) {
        found = true;
        return true;
      }
      j = lps[j - 1] ?? 0;
    }
    bi++;
    return false;
  });
  return found;
}

function matchesPercentSuffixes(
  text: string,
  pattern: SecretPattern,
  encoding: DecodedByteEncoding,
): boolean {
  if (
    pattern.suffix2 &&
    matchesSuffixAfterPercent(text, pattern.bytes, 2, pattern.suffix2, encoding)
  ) {
    return true;
  }
  return Boolean(
    pattern.suffix1 && matchesSuffixAfterPercent(text, pattern.bytes, 1, pattern.suffix1, encoding),
  );
}

function matchesDecodedStreaming(
  text: string,
  pattern: SecretPattern,
  encoding: DecodedByteEncoding,
  scanPercentSuffixes: "check-suffixes" | "bytes-only",
): boolean {
  if (matchesBytesStreaming(text, pattern.bytes, pattern.lps, encoding)) return true;
  return (
    scanPercentSuffixes === "check-suffixes" && matchesPercentSuffixes(text, pattern, encoding)
  );
}

// Compiles secret entries (already deduplicated by callers) and their 5 normalized forms once per response.
function prepareSecretScrubber(secrets: readonly string[]): PreparedSecretScrubber {
  if (secrets.length === 0) return EMPTY_SCRUBBER;
  const patterns = new Map<string, SecretPattern>();
  const getPattern = (literal: string): SecretPattern => {
    let pattern = patterns.get(literal);
    if (!pattern) {
      const bytes = UTF8_ENCODER.encode(literal);
      const firstByte = bytes[0];
      const firstHex = firstByte !== undefined && bytes.length >= 2 && hexVal(firstByte) >= 0;
      const suffix1Bytes = firstHex ? bytes.subarray(1) : undefined;
      const secondByte = bytes[1];
      const suffix2Bytes =
        firstHex && secondByte !== undefined && bytes.length >= 3 && hexVal(secondByte) >= 0
          ? bytes.subarray(2)
          : undefined;
      pattern = {
        literal,
        bytes,
        lps: buildLps(bytes),
        hasSpace: bytes.includes(0x20),
        isPlaceholderSubstring: REDACTED_VALUE.includes(literal),
        ...(suffix1Bytes ? { suffix1: { bytes: suffix1Bytes, lps: buildLps(suffix1Bytes) } } : {}),
        ...(suffix2Bytes ? { suffix2: { bytes: suffix2Bytes, lps: buildLps(suffix2Bytes) } } : {}),
      };
      patterns.set(literal, pattern);
    }
    return pattern;
  };

  const entries: Array<readonly (SecretPattern | undefined)[]> = [];
  for (const secret of secrets) {
    if (!secret) continue;
    const forms: Array<SecretPattern | undefined> = [getPattern(secret)];
    for (let formIdx = 1; formIdx < OUTPUT_FORMS.length; formIdx++) {
      const form = OUTPUT_FORMS[formIdx];
      const literal = form ? form(secret) : undefined;
      forms.push(literal ? getPattern(literal) : undefined);
    }
    entries.push(forms);
  }
  return entries;
}

function matchesPatternStreaming(text: string, pattern: SecretPattern): boolean {
  if (!text) return false;
  if (text.includes(pattern.literal)) return true;
  const pctMode = text.includes("%") ? "check-suffixes" : "bytes-only";
  if (
    pctMode === "check-suffixes" &&
    matchesDecodedStreaming(text, pattern, "percent", "check-suffixes")
  )
    return true;
  if (
    pattern.hasSpace &&
    text.includes("+") &&
    matchesDecodedStreaming(text, pattern, "form", pctMode)
  ) {
    return true;
  }
  return false;
}

function matchesPatternOnNormalized(
  norm: string,
  pattern: SecretPattern,
  getPieces: () => readonly string[],
): boolean {
  if (!pattern.isPlaceholderSubstring) return matchesPatternStreaming(norm, pattern);
  for (const piece of getPieces()) {
    if (piece && matchesPatternStreaming(piece, pattern)) return true;
  }
  return false;
}

// Whole-field fail-closed scrubber: returns [REDACTED] on any match across raw text or the 5 output forms
// (literal, %XX, or form-+ decoded), preserving clean fields untouched without partial string splicing.
function scrubPrepared(text: string, scrubber: PreparedSecretScrubber): string {
  if (!text || scrubber.length === 0) return text;

  const checkedByNorm = new Map<string, Set<string>>();
  for (let formIdx = 0; formIdx < OUTPUT_FORMS.length; formIdx++) {
    const form = OUTPUT_FORMS[formIdx];
    if (!form) continue;
    const norm = form(text);
    if (!norm) continue;
    let seen = checkedByNorm.get(norm);
    if (!seen) {
      seen = new Set<string>();
      checkedByNorm.set(norm, seen);
    }
    let pieces: string[] | undefined;
    const getPieces = (): readonly string[] => (pieces ??= norm.split(REDACTED_VALUE));
    for (const forms of scrubber) {
      const pattern = forms[formIdx];
      if (!pattern || seen.has(pattern.literal)) continue;
      seen.add(pattern.literal);
      if (matchesPatternOnNormalized(norm, pattern, getPieces)) return REDACTED_VALUE;
    }
  }
  return text;
}

/**
 * Fail-closed whole-field scrubber: returns `REDACTED_VALUE` if `secret` appears in `text`
 * or any of its normalized output forms (literal, `%XX`-decoded, or form-`+`-decoded).
 */
export function scrubKnownSecret(text: string, secret: string): string {
  return !text || !secret ? text : scrubPrepared(text, prepareSecretScrubber([secret]));
}

function makeSetupLimitsError(endpoint: string): CosmosApiError {
  return makeInvalidResponseError(
    `Cosmos webhook setup instructions exceeded supported limits (${endpoint}).`,
    502,
    endpoint,
  );
}

// Returns undefined when item or distinct secret caps are exceeded; callers must fail closed without truncating.
function collectKnownSecrets(
  issuedSecret: string,
  rawSetup: unknown,
): PreparedSecretScrubber | undefined {
  const seen = new Set<string>();
  if (issuedSecret) seen.add(issuedSecret);
  const collectCandidate = (candidate: string | undefined): void => {
    if (!candidate || candidate.length < 4) return;
    if (
      candidate === "{{secret}}" ||
      candidate === "{{webhook_url}}" ||
      candidate === REDACTED_VALUE
    )
      return;
    seen.add(candidate);
  };
  if (isRecord(rawSetup) && !Array.isArray(rawSetup)) {
    const rawSteps = Array.isArray(rawSetup.steps) ? rawSetup.steps : [];
    const rawFields = Array.isArray(rawSetup.fields) ? rawSetup.fields : [];
    if (rawSteps.length + rawFields.length > MAX_SETUP_ITEMS) return undefined;
    for (const item of rawFields) {
      if (!isRecord(item)) continue;
      const valueKind = normalizeSetupFieldValueKind(item.valueKind ?? item.value_kind);
      if (item.secret === true || valueKind === "secret") {
        collectCandidate(asRawString(item.value));
        collectCandidate(asRawString(item.literalValue ?? item.literal_value));
        if (seen.size > MAX_KNOWN_SECRETS) return undefined;
      }
    }
  }
  if (seen.size > MAX_KNOWN_SECRETS) return undefined;
  return prepareSecretScrubber([...seen]);
}

/** Allows `""` or a strict `https:` URL with no userinfo, whitespace, or control characters. */
export function validateIntegrationHttpsUrl(raw: unknown, field: string, endpoint: string): string {
  return validateHttpsUrl(raw, { field, endpoint, allowEmpty: true, onError: "invalid_response" });
}

function parseWorkflow(raw: unknown, endpoint: string): CosmosWorkflow {
  if (!isRecord(raw) || Array.isArray(raw)) {
    throw makeInvalidResponseError(
      `Cosmos workflow entry was not an object (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const rawVersion = raw.resource_version ?? raw.resourceVersion;
  const resourceVersion =
    rawVersion !== undefined && rawVersion !== null
      ? parseVersionField(rawVersion, endpoint)
      : undefined;
  const slug = asString(raw.slug);
  const description = asRawString(raw.description);
  const overrideAutoCleanup = raw.override_auto_cleanup_on_idle ?? raw.overrideAutoCleanupOnIdle;
  const initialInstructions = raw.initial_instructions ?? raw.initialInstructions;
  const actorUserId = raw.actor_user_id ?? raw.actorUserId;
  const rawLimit = raw.per_minute_create_agent_limit ?? raw.perMinuteCreateAgentLimit;
  const derivedFilter: JsonRecord = {};
  for (const [key, value] of Object.entries(raw)) {
    if (value === null || value === undefined) continue;
    if (PROTOTYPE_KEYS.has(key) || RESERVED_WORKFLOW_KEYS.has(canonicalizeKey(key))) continue;
    derivedFilter[key] = value;
  }
  const eventFilter =
    Object.keys(derivedFilter).length > 0
      ? (redactCosmosSecretObject(
          derivedFilter,
          MAX_REDACT_DEPTH,
          isRedactedOutputKey,
        ) as JsonRecord)
      : undefined;
  const createdAt = asString(raw.created_at ?? raw.createdAt);
  const updatedAt = asString(raw.updated_at ?? raw.updatedAt);

  return {
    workflowId: asRawString(raw.workflow_id ?? raw.workflowId) ?? "",
    ...(slug ? { slug } : {}),
    eventSourceId: asRawString(raw.event_source_id ?? raw.eventSourceId) ?? "",
    name: asRawString(raw.name) ?? "",
    ...(description !== undefined ? { description } : {}),
    enabled: typeof raw.enabled === "boolean" ? raw.enabled : true,
    ...(typeof overrideAutoCleanup === "boolean"
      ? { overrideAutoCleanupOnIdle: overrideAutoCleanup }
      : {}),
    ...(typeof initialInstructions === "string" ? { initialInstructions } : {}),
    ...(typeof actorUserId === "string" ? { actorUserId } : {}),
    ...(typeof rawLimit === "number" && Number.isFinite(rawLimit)
      ? { perMinuteCreateAgentLimit: rawLimit }
      : {}),
    expertId: asRawString(raw.expert_id ?? raw.expertId) ?? "",
    ...(eventFilter !== undefined ? { eventFilter } : {}),
    ...(resourceVersion !== undefined ? { resourceVersion } : {}),
    ...(createdAt ? { createdAt } : {}),
    ...(updatedAt ? { updatedAt } : {}),
  };
}

function parseWorkflowObjectResponse(
  rawJson: unknown,
  endpoint: string,
  expectedId?: string,
): CosmosWorkflow {
  if (rawJson === undefined || rawJson === null || rawJson === "") {
    if (expectedId !== undefined) throw makeNotFoundError("workflow", expectedId, endpoint);
    throw makeInvalidResponseError(
      `Cosmos response omitted workflow_json (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const parsed = parseJsonString(rawJson, "workflow_json", endpoint);
  if (parsed === null) {
    if (expectedId !== undefined) throw makeNotFoundError("workflow", expectedId, endpoint);
    throw makeInvalidResponseError(
      `Cosmos response workflow_json was null (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const workflow = parseWorkflow(parsed, endpoint);
  requireResponseId(workflow.workflowId, expectedId, "workflow", endpoint);
  return workflow;
}

/** Lists workflows from `workflows_json`; returns `{ workflows: [], unavailable: true }` when unsupported. */
export async function listWorkflows(
  transport: CosmosTransport,
  params: ListWorkflowsParams = {},
): Promise<ListWorkflowsResult> {
  const endpoint = "/cloud-triggers/workflows/list";
  const body: JsonRecord = {};
  if (params.eventSourceId !== undefined) {
    body.event_source_id = requireSingleLineText(params.eventSourceId, "eventSourceId", endpoint);
  }
  if (params.expertId !== undefined) {
    body.expert_id = requireSingleLineText(params.expertId, "expertId", endpoint);
  }
  try {
    const data = await transport.postJson(endpoint, body, {
      maxRetries: MAX_READ_RETRIES,
      signal: params.signal,
    });
    const rawJson = data.workflows_json;
    const parsed =
      rawJson === undefined || rawJson === null || rawJson === ""
        ? []
        : parseJsonString(rawJson, "workflows_json", endpoint);
    if (!Array.isArray(parsed)) {
      throw makeInvalidResponseError(
        `Cosmos workflows_json was not an array (${endpoint}).`,
        502,
        endpoint,
      );
    }
    return { workflows: parsed.map((item) => parseWorkflow(item, endpoint)) };
  } catch (err) {
    if (isOptionalUnavailable(err)) return { workflows: [], unavailable: true };
    throw err;
  }
}

/** Fetches a workflow from `workflow_json`, verifying returned `workflowId` matches `workflowId`. */
export async function getWorkflow(
  transport: CosmosTransport,
  workflowId: string,
  signal?: AbortSignal,
): Promise<CosmosWorkflow> {
  const endpoint = "/cloud-triggers/workflows/get";
  const validId = requireSingleLineText(workflowId, "workflowId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { workflow_id: validId },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  return parseWorkflowObjectResponse(data.workflow_json, endpoint, validId);
}

/** Creates a workflow after rejecting reserved and prototype keys in `eventFilter`; zero automatic retries. */
export async function createWorkflow(
  transport: CosmosTransport,
  params: CreateWorkflowParams,
): Promise<CosmosWorkflow> {
  const endpoint = "/cloud-triggers/workflows/create";
  const name = validateSingleLineName(params.name, "name", endpoint);
  const eventSourceId = requireSingleLineText(params.eventSourceId, "eventSourceId", endpoint);
  const expertId = requireSingleLineText(params.expertId, "expertId", endpoint);
  const desiredSlug =
    params.desiredSlug !== undefined
      ? requireSingleLineText(params.desiredSlug, "desiredSlug", endpoint)
      : undefined;
  const perMinuteLimit =
    params.perMinuteCreateAgentLimit !== undefined
      ? requireNonNegativeSafeInt(
          params.perMinuteCreateAgentLimit,
          "perMinuteCreateAgentLimit",
          endpoint,
        )
      : undefined;
  const actorUserId =
    params.actorUserId !== undefined
      ? requireSingleLineText(params.actorUserId, "actorUserId", endpoint)
      : undefined;
  if (params.description !== undefined && typeof params.description !== "string") {
    throw makeValidationError("Invalid description: expected a string.", endpoint);
  }
  if (params.initialInstructions !== undefined && typeof params.initialInstructions !== "string") {
    throw makeValidationError("Invalid initialInstructions: expected a string.", endpoint);
  }
  if (
    params.overrideAutoCleanupOnIdle !== undefined &&
    typeof params.overrideAutoCleanupOnIdle !== "boolean"
  ) {
    throw makeValidationError("Invalid overrideAutoCleanupOnIdle: expected a boolean.", endpoint);
  }
  if (params.enabled !== undefined && typeof params.enabled !== "boolean") {
    throw makeValidationError("Invalid enabled: expected a boolean.", endpoint);
  }

  let clonedFilter: JsonRecord = {};
  if (params.eventFilter !== undefined) {
    if (!isPlainObject(params.eventFilter)) {
      throw makeValidationError("Invalid eventFilter: expected a plain object.", endpoint);
    }
    for (const key of Object.keys(params.eventFilter)) {
      if (PROTOTYPE_KEYS.has(key) || RESERVED_WORKFLOW_KEYS.has(canonicalizeKey(key))) {
        throw makeValidationError(
          `Invalid eventFilter: forbidden top-level key "${key}".`,
          endpoint,
        );
      }
      assertNoPrototypeKeys(params.eventFilter[key], `eventFilter.${key}`, endpoint);
    }
    clonedFilter = cloneJsonValue(params.eventFilter) as JsonRecord;
  }

  const workflowPayload: JsonRecord = {
    ...clonedFilter,
    event_source_id: eventSourceId,
    name,
    ...(params.description !== undefined ? { description: params.description } : {}),
    enabled: params.enabled ?? true,
    expert_id: expertId,
    ...(params.overrideAutoCleanupOnIdle !== undefined
      ? { override_auto_cleanup_on_idle: params.overrideAutoCleanupOnIdle }
      : {}),
    ...(params.initialInstructions !== undefined
      ? { initial_instructions: params.initialInstructions }
      : {}),
    ...(actorUserId !== undefined ? { actor_user_id: actorUserId } : {}),
    ...(perMinuteLimit !== undefined ? { per_minute_create_agent_limit: perMinuteLimit } : {}),
  };

  const body: JsonRecord = {
    ...(desiredSlug !== undefined ? { desired_slug: desiredSlug } : {}),
    workflow_json: JSON.stringify(workflowPayload),
  };
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return parsePostWriteResponse(() => parseWorkflowObjectResponse(data.workflow_json, endpoint));
}

/** Updates a workflow with `expectedResourceVersion` optimistic lock (at least one field required); zero retries. */
export async function updateWorkflow(
  transport: CosmosTransport,
  params: UpdateWorkflowParams,
): Promise<CosmosWorkflow> {
  const endpoint = "/cloud-triggers/workflows/update";
  const workflowId = requireSingleLineText(params.workflowId, "workflowId", endpoint);
  const expectedVersion = requireNonNegativeSafeInt(
    params.expectedResourceVersion,
    "expectedResourceVersion",
    endpoint,
  );
  const body: JsonRecord = {
    workflow_id: workflowId,
    expected_resource_version: expectedVersion,
  };
  let hasUpdate = false;
  if (params.name !== undefined) {
    body.name = validateSingleLineName(params.name, "name", endpoint);
    hasUpdate = true;
  }
  if (params.enabled !== undefined) {
    if (typeof params.enabled !== "boolean") {
      throw makeValidationError("Invalid enabled: expected a boolean.", endpoint);
    }
    body.enabled = params.enabled;
    hasUpdate = true;
  }
  if (params.overrideAutoCleanupOnIdle !== undefined) {
    if (typeof params.overrideAutoCleanupOnIdle !== "boolean") {
      throw makeValidationError("Invalid overrideAutoCleanupOnIdle: expected a boolean.", endpoint);
    }
    body.override_auto_cleanup_on_idle = params.overrideAutoCleanupOnIdle;
    hasUpdate = true;
  }
  if (params.initialInstructions !== undefined) {
    if (typeof params.initialInstructions !== "string") {
      throw makeValidationError("Invalid initialInstructions: expected a string.", endpoint);
    }
    body.initial_instructions = params.initialInstructions;
    hasUpdate = true;
  }
  if (params.actorUserId !== undefined) {
    body.actor_user_id = requireSingleLineText(params.actorUserId, "actorUserId", endpoint);
    hasUpdate = true;
  }
  if (params.perMinuteCreateAgentLimit !== undefined) {
    body.per_minute_create_agent_limit = requireNonNegativeSafeInt(
      params.perMinuteCreateAgentLimit,
      "perMinuteCreateAgentLimit",
      endpoint,
    );
    hasUpdate = true;
  }
  if (!hasUpdate) {
    throw makeValidationError("Invalid updateWorkflow request: no fields to update.", endpoint);
  }
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return parsePostWriteResponse(() => {
    const workflow = parseWorkflowObjectResponse(data.workflow_json, endpoint);
    requireResponseId(workflow.workflowId, workflowId, "workflow", endpoint);
    return workflow;
  });
}

/** Deletes workflows with per-entry `expectedResourceVersion` optimistic locks; zero automatic retries. */
export async function deleteWorkflows(
  transport: CosmosTransport,
  params: DeleteWorkflowsParams,
): Promise<DeleteWorkflowsResult> {
  const endpoint = "/cloud-triggers/workflows/delete";
  if (!Array.isArray(params.workflows) || params.workflows.length === 0) {
    throw makeValidationError("Invalid workflows: must be a non-empty array.", endpoint);
  }
  const seen = new Map<string, number>();
  for (const [i, rawEntry] of params.workflows.entries()) {
    const entry: unknown = rawEntry;
    if (!isRecord(entry)) {
      throw makeValidationError(`Invalid workflows[${i}]: expected an object.`, endpoint);
    }
    const workflowId = requireSingleLineText(
      entry.workflowId,
      `workflows[${i}].workflowId`,
      endpoint,
    );
    const version = requireNonNegativeSafeInt(
      entry.expectedResourceVersion,
      `workflows[${i}].expectedResourceVersion`,
      endpoint,
    );
    const prev = seen.get(workflowId);
    if (prev !== undefined && prev !== version) {
      throw makeValidationError(
        `Conflicting expectedResourceVersion values for workflow "${workflowId}".`,
        endpoint,
      );
    }
    seen.set(workflowId, version);
  }
  const workflowIds = [...seen.keys()];
  const expectedResourceVersions = [...seen.entries()].map(
    ([workflow_id, expected_resource_version]) => ({
      workflow_id,
      expected_resource_version,
    }),
  );
  const data = await transport.postJson(
    endpoint,
    { workflow_ids: workflowIds, expected_resource_versions: expectedResourceVersions },
    { maxRetries: 0, signal: params.signal },
  );
  const deletedWorkflowIds = asStringArray(data.deleted_workflow_ids ?? data.deletedWorkflowIds);
  const failedWorkflowIds = asStringArray(data.failed_workflow_ids ?? data.failedWorkflowIds);
  const notFoundWorkflowIds = asStringArray(
    data.not_found_workflow_ids ?? data.notFoundWorkflowIds,
  );
  return { deletedWorkflowIds, failedWorkflowIds, notFoundWorkflowIds };
}

function normalizeWebhookType(raw: unknown): CosmosWebhookType {
  if (typeof raw === "number") return COSMOS_WEBHOOK_TYPE_FROM_NUMERIC[raw] ?? "unknown";
  if (typeof raw === "string") {
    if (Object.hasOwn(COSMOS_WEBHOOK_TYPE_FROM_PROTO, raw)) {
      const mapped = COSMOS_WEBHOOK_TYPE_FROM_PROTO[raw];
      if (mapped !== undefined) return mapped;
    }
    const upper = raw.toUpperCase();
    if (Object.hasOwn(COSMOS_WEBHOOK_TYPE_FROM_PROTO, upper)) {
      const mapped = COSMOS_WEBHOOK_TYPE_FROM_PROTO[upper];
      if (mapped !== undefined) return mapped;
    }
    if (Object.hasOwn(COSMOS_WEBHOOK_TYPE_TO_PROTO, raw)) {
      return raw as CosmosWebhookType;
    }
  }
  return "unknown";
}

// Strict allowlisted parser matching auggie-v2.mjs Nue — never runs redactCosmosSecretObject (preserves webhookId).
function parseWebhook(
  raw: unknown,
  endpoint: string,
  scrubber: PreparedSecretScrubber = EMPTY_SCRUBBER,
): CosmosWebhook {
  if (!isRecord(raw) || Array.isArray(raw)) {
    throw makeInvalidResponseError(
      `Cosmos webhook entry was not an object (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const scrub = (val: string): string => scrubPrepared(val, scrubber);
  const description = asRawString(raw.description);
  const rawUrl = asRawString(raw.url);
  const userId = asRawString(raw.userId ?? raw.user_id);
  const tenantId = asRawString(raw.tenantId ?? raw.tenant_id);
  const createdAt = asString(raw.createdAt ?? raw.created_at);

  return {
    // Keep webhookId raw so createWebhook can detect secret contamination and setWebhookSecret can verify identity.
    webhookId: asRawString(raw.webhookId ?? raw.webhook_id) ?? "",
    ...(description !== undefined ? { description: scrub(description) } : {}),
    ...(rawUrl !== undefined ? { url: scrub(rawUrl) } : {}),
    type: normalizeWebhookType(raw.type),
    active: raw.active === true,
    ...(userId !== undefined ? { userId: scrub(userId) } : {}),
    ...(tenantId !== undefined ? { tenantId: scrub(tenantId) } : {}),
    ...(createdAt ? { createdAt: scrub(createdAt) } : {}),
    capturedHeaders: asStringArray(raw.capturedHeaders ?? raw.captured_headers).map(scrub),
  };
}

function normalizeSecretSource(raw: unknown): CosmosWebhookSecretSource {
  if (raw === 1 || raw === "1") return "augment_generated";
  if (raw === 2 || raw === "2") return "service_provided";
  if (typeof raw === "string") {
    const upper = raw.toUpperCase();
    if (upper === "SECRET_SOURCE_AUGMENT_GENERATED" || upper === "AUGMENT_GENERATED")
      return "augment_generated";
    if (upper === "SECRET_SOURCE_SERVICE_PROVIDED" || upper === "SERVICE_PROVIDED")
      return "service_provided";
  }
  return "unknown";
}

function normalizeSetupFieldValueKind(raw: unknown): CosmosWebhookSetupFieldValueKind {
  if (raw === 1 || raw === "1") return "webhook_url";
  if (raw === 2 || raw === "2") return "secret";
  if (raw === 3 || raw === "3") return "literal";
  if (typeof raw === "string") {
    const upper = raw.toUpperCase();
    if (upper === "SETUP_FIELD_VALUE_KIND_WEBHOOK_URL" || upper === "WEBHOOK_URL")
      return "webhook_url";
    if (upper === "SETUP_FIELD_VALUE_KIND_SECRET" || upper === "SECRET") return "secret";
    if (upper === "SETUP_FIELD_VALUE_KIND_LITERAL" || upper === "LITERAL") return "literal";
  }
  return "unknown";
}

function parseSetupSteps(
  rawSteps: unknown,
  resolveTemplate: (text: string) => string,
): CosmosWebhookSetupStep[] {
  if (!Array.isArray(rawSteps)) return [];
  const steps: CosmosWebhookSetupStep[] = [];
  for (const item of rawSteps) {
    if (!isRecord(item)) continue;
    steps.push({
      title: resolveTemplate(asRawString(item.title) ?? ""),
      bodyMarkdown: resolveTemplate(asRawString(item.bodyMarkdown ?? item.body_markdown) ?? ""),
    });
  }
  return steps;
}

function parseSetupFields(
  rawFields: unknown,
  scrub: (text: string) => string,
  resolvedWebhookUrl: string,
  consumeExpansionUrl: (rawText: string, emptyFallback: string) => string,
): CosmosWebhookSetupField[] {
  if (!Array.isArray(rawFields)) return [];
  const fields: CosmosWebhookSetupField[] = [];
  for (const item of rawFields) {
    if (!isRecord(item)) continue;
    const valueKind = normalizeSetupFieldValueKind(item.valueKind ?? item.value_kind);
    const label = scrub(asRawString(item.label) ?? "");
    if (item.secret === true || valueKind === "secret") {
      fields.push({
        label,
        value: REDACTED_VALUE,
        valueKind,
        literalValue: REDACTED_VALUE,
        secret: true,
      });
      continue;
    }
    const scrubbedValue = scrub(asRawString(item.value) ?? "");
    const scrubbedLiteral = scrub(asRawString(item.literalValue ?? item.literal_value) ?? "");
    const value =
      valueKind === "webhook_url"
        ? resolvedWebhookUrl === REDACTED_VALUE
          ? REDACTED_VALUE
          : scrub(consumeExpansionUrl(resolvedWebhookUrl, ""))
        : valueKind === "literal"
          ? scrubbedLiteral || scrubbedValue
          : scrubbedValue || scrubbedLiteral;
    fields.push({ label, value, valueKind, literalValue: scrubbedLiteral, secret: false });
  }
  return fields;
}

function parseSetupInstructions(
  raw: unknown,
  endpoint: string,
  scrubber: PreparedSecretScrubber = EMPTY_SCRUBBER,
  preferredWebhookUrl?: string,
): CosmosWebhookSetupInstructions {
  if (!isRecord(raw) || Array.isArray(raw)) {
    throw makeInvalidResponseError(
      `Cosmos webhook setup instructions were not an object (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const scrub = (text: string): string => scrubPrepared(text, scrubber);
  const rawSetupUrl = asRawString(raw.webhookUrl ?? raw.webhook_url) ?? "";
  const preferredWasRedacted = preferredWebhookUrl === REDACTED_VALUE;
  // Prefer raw setup.webhook_url when caller only has a redacted URL; otherwise fail closed on {{webhook_url}} expansion.
  const rawWebhookUrlInput = preferredWasRedacted
    ? rawSetupUrl
    : preferredWebhookUrl || rawSetupUrl;
  const resolvedWebhookUrl =
    preferredWasRedacted && rawSetupUrl.length === 0 ? REDACTED_VALUE : scrub(rawWebhookUrlInput);
  const urlBudgetCost = Math.max(rawWebhookUrlInput.length, resolvedWebhookUrl.length);
  let expansionBudget = MAX_TRANSCRIPT_TOTAL_CHARS;
  const consumeExpansionUrl = (rawText: string, emptyFallback: string): string => {
    if (resolvedWebhookUrl.length === 0) return emptyFallback;
    if (urlBudgetCost > expansionBudget) return SETUP_URL_PLACEHOLDER;
    expansionBudget -= urlBudgetCost;
    return rawText;
  };
  const resolveTemplate = (text: string): string => {
    const preScrubbed = scrub(text);
    if (preScrubbed === REDACTED_VALUE) return REDACTED_VALUE;
    const hasSecretPlaceholder = text.includes("{{secret}}");
    const hasUrlPlaceholder = text.includes("{{webhook_url}}");
    if (!hasSecretPlaceholder && !hasUrlPlaceholder) return preScrubbed;
    if (hasUrlPlaceholder && resolvedWebhookUrl === REDACTED_VALUE) return REDACTED_VALUE;
    // Fail closed to [REDACTED] if URL expansion hits budget while secrets are known.
    let urlBudgetExhausted = false;
    const expanded = text
      .replaceAll("{{secret}}", () => SETUP_SECRET_PLACEHOLDER)
      .replaceAll("{{webhook_url}}", () => {
        if (resolvedWebhookUrl.length === 0) return SETUP_URL_PLACEHOLDER;
        if (urlBudgetCost > expansionBudget) {
          urlBudgetExhausted = true;
          return SETUP_URL_PLACEHOLDER;
        }
        expansionBudget -= urlBudgetCost;
        return rawWebhookUrlInput;
      });
    if (urlBudgetExhausted && scrubber.length > 0) return REDACTED_VALUE;
    return scrub(expanded);
  };
  return {
    steps: parseSetupSteps(raw.steps, resolveTemplate),
    fields: parseSetupFields(raw.fields, scrub, resolvedWebhookUrl, consumeExpansionUrl),
    webhookUrl: resolvedWebhookUrl,
    secretSource: normalizeSecretSource(raw.secretSource ?? raw.secret_source),
  };
}

function isUsableCreatedWebhookId(
  id: string,
  scrubber: PreparedSecretScrubber = EMPTY_SCRUBBER,
): boolean {
  if (id.length === 0 || id.length > MAX_WEBHOOK_ID_CHARS) return false;
  if (id.trim().length === 0 || SINGLE_LINE_DISALLOWED_RE.test(id)) return false;
  if (scrubPrepared(id, scrubber) !== id) return false;
  return true;
}

function extractWebhookJson(data: JsonRecord, field: "webhook" | "webhooks"): unknown {
  return field === "webhook"
    ? (data.webhookJson ?? data.webhook_json)
    : (data.webhooksJson ?? data.webhooks_json);
}

function extractSetupJson(data: JsonRecord): string {
  const raw = data.setupInstructionsJson ?? data.setup_instructions_json;
  return typeof raw === "string" ? raw : "";
}

async function fetchRawWebhookJson(
  transport: CosmosTransport,
  validId: string,
  signal?: AbortSignal,
): Promise<string> {
  const data = await transport.postJson(
    WEBHOOK_GET_ENDPOINT,
    { webhook_id: validId },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  const rawJson = extractWebhookJson(data, "webhook");
  if (rawJson === undefined || rawJson === null || rawJson === "") {
    throw makeNotFoundError("webhook", validId, WEBHOOK_GET_ENDPOINT);
  }
  if (typeof rawJson !== "string") {
    throw makeInvalidResponseError(
      `Cosmos response webhook_json was not a JSON string (${WEBHOOK_GET_ENDPOINT}).`,
      502,
      WEBHOOK_GET_ENDPOINT,
    );
  }
  if (rawJson.trim() === "null") {
    throw makeNotFoundError("webhook", validId, WEBHOOK_GET_ENDPOINT);
  }
  return rawJson;
}

async function fetchRawSetupInstructionsJson(
  transport: CosmosTransport,
  body: JsonRecord,
  signal?: AbortSignal,
): Promise<string> {
  const data = await transport.postJson(WEBHOOK_SETUP_ENDPOINT, body, {
    maxRetries: MAX_READ_RETRIES,
    signal,
  });
  return extractSetupJson(data);
}

/** Lists webhooks from `webhooks_json`; returns `{ webhooks: [], unavailable: true }` when unsupported. */
export async function listWebhooks(
  transport: CosmosTransport,
  signal?: AbortSignal,
): Promise<ListWebhooksResult> {
  const endpoint = "/cloud-webhooks/webhooks/list";
  try {
    const data = await transport.postJson(endpoint, {}, { maxRetries: MAX_READ_RETRIES, signal });
    const rawJson = extractWebhookJson(data, "webhooks");
    if (rawJson === undefined || rawJson === null || rawJson === "") return { webhooks: [] };
    const parsed = parseJsonString(rawJson, "webhooks_json", endpoint);
    if (!Array.isArray(parsed)) {
      throw makeInvalidResponseError(
        `Cosmos webhooks_json was not an array (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const webhooks: CosmosWebhook[] = [];
    for (const item of parsed) {
      if (!isRecord(item)) {
        throw makeInvalidResponseError(
          `Cosmos webhook entry was not an object (${endpoint}).`,
          502,
          endpoint,
        );
      }
      if (asString(item.webhookId ?? item.webhook_id)) {
        webhooks.push(parseWebhook(item, endpoint));
      }
    }
    return { webhooks };
  } catch (err) {
    if (isOptionalUnavailable(err)) return { webhooks: [], unavailable: true };
    throw err;
  }
}

/** Fetches a webhook by ID with strict allowlisted fields (no `raw` or `secret`). */
export async function getWebhook(
  transport: CosmosTransport,
  webhookId: string,
  signal?: AbortSignal,
): Promise<CosmosWebhook> {
  const validId = requireSingleLineText(webhookId, "webhookId", WEBHOOK_GET_ENDPOINT);
  const rawJson = await fetchRawWebhookJson(transport, validId, signal);
  const webhook = parseWebhook(
    parseJsonString(rawJson, "webhook_json", WEBHOOK_GET_ENDPOINT),
    WEBHOOK_GET_ENDPOINT,
  );
  requireResponseId(webhook.webhookId, validId, "webhook", WEBHOOK_GET_ENDPOINT);
  return webhook;
}

/** Fetches a webhook and its setup instructions in parallel, failing closed if combined payload or secret caps are exceeded. */
export async function getWebhookWithSetup(
  transport: CosmosTransport,
  webhookId: string,
  signal?: AbortSignal,
): Promise<{ webhook: CosmosWebhook; setupInstructions: CosmosWebhookSetupInstructions }> {
  const validId = requireSingleLineText(webhookId, "webhookId", WEBHOOK_GET_ENDPOINT);
  const [rawWebhookJson, rawSetupJson] = await Promise.all([
    fetchRawWebhookJson(transport, validId, signal),
    fetchRawSetupInstructionsJson(transport, { webhook_id: validId }, signal),
  ]);
  if (rawWebhookJson.length + rawSetupJson.length > MAX_SCRUBBED_RESPONSE_CHARS) {
    throw makeSetupLimitsError(WEBHOOK_SETUP_ENDPOINT);
  }
  let rawSetup: unknown = {};
  const trimmedSetup = rawSetupJson.trim();
  if (trimmedSetup.length > 0 && trimmedSetup !== "null") {
    const parsed = parseJsonString(rawSetupJson, "setup_instructions_json", WEBHOOK_SETUP_ENDPOINT);
    if (parsed !== null) rawSetup = parsed;
  }
  const scrubber = collectKnownSecrets("", rawSetup);
  if (scrubber === undefined) {
    throw makeSetupLimitsError(WEBHOOK_SETUP_ENDPOINT);
  }
  const rawWebhook = parseJsonString(rawWebhookJson, "webhook_json", WEBHOOK_GET_ENDPOINT);
  if (exceedsCapturedHeadersLimit(rawWebhook)) {
    throw makeSetupLimitsError(WEBHOOK_GET_ENDPOINT);
  }
  const rawWebhookUrl =
    isRecord(rawWebhook) && !Array.isArray(rawWebhook) ? asRawString(rawWebhook.url) : undefined;
  const webhook = parseWebhook(rawWebhook, WEBHOOK_GET_ENDPOINT, scrubber);
  requireResponseId(webhook.webhookId, validId, "webhook", WEBHOOK_GET_ENDPOINT);
  const setupInstructions = parseSetupInstructions(
    rawSetup,
    WEBHOOK_SETUP_ENDPOINT,
    scrubber,
    rawWebhookUrl || undefined,
  );
  return { webhook, setupInstructions };
}

interface ParsedCreatedWebhook {
  readonly webhook?: CosmosWebhook;
  readonly rawWebhookUrl?: string;
  readonly limitExceeded?: boolean;
}

function parseCreatedWebhookWithSecret(
  rawWebhookJson: unknown,
  endpoint: string,
  scrubber: PreparedSecretScrubber,
): ParsedCreatedWebhook {
  if (typeof rawWebhookJson !== "string" || rawWebhookJson.length === 0) return {};
  let rawWebhook: unknown;
  try {
    rawWebhook = parseJsonString(rawWebhookJson, "webhook_json", endpoint);
  } catch {
    return {};
  }
  if (exceedsCapturedHeadersLimit(rawWebhook)) return { limitExceeded: true };
  try {
    const parsed = parseWebhook(rawWebhook, endpoint, scrubber);
    if (!isUsableCreatedWebhookId(parsed.webhookId, scrubber)) return {};
    const rawWebhookUrl =
      isRecord(rawWebhook) && !Array.isArray(rawWebhook) ? asRawString(rawWebhook.url) : undefined;
    return { webhook: parsed, rawWebhookUrl };
  } catch {
    return {};
  }
}

function parseCreatedWebhookStrict(
  rawWebhookJson: unknown,
  endpoint: string,
  scrubber: PreparedSecretScrubber,
): ParsedCreatedWebhook {
  if (rawWebhookJson === undefined || rawWebhookJson === null || rawWebhookJson === "") {
    throw makeInvalidResponseError(
      `Cosmos create webhook response omitted webhook_json (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const rawWebhook = parseJsonString(rawWebhookJson, "webhook_json", endpoint);
  if (exceedsCapturedHeadersLimit(rawWebhook)) {
    throw makeSetupLimitsError(endpoint);
  }
  const parsed = parseWebhook(rawWebhook, endpoint, scrubber);
  requireResponseId(parsed.webhookId, undefined, "webhook", endpoint);
  if (!isUsableCreatedWebhookId(parsed.webhookId, scrubber)) {
    throw makeInvalidResponseError(
      `Cosmos create webhook response returned an unusable webhook ID (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const rawWebhookUrl =
    isRecord(rawWebhook) && !Array.isArray(rawWebhook) ? asRawString(rawWebhook.url) : undefined;
  return { webhook: parsed, rawWebhookUrl };
}

/** Creates a webhook (zero retries); once a secret is issued, parse/limit failures degrade metadata rather than discarding the secret. */
export async function createWebhook(
  transport: CosmosTransport,
  params: CreateWebhookParams,
): Promise<CreateWebhookResult> {
  const endpoint = "/cloud-webhooks/webhooks/create";
  const protoType = requireWebhookProto(params.type, endpoint, "creatable");
  if (params.description !== undefined && typeof params.description !== "string") {
    throw makeValidationError("Invalid description: expected a string.", endpoint);
  }
  const capturedHeaders =
    params.capturedHeaders !== undefined
      ? validateCapturedHeaders(params.capturedHeaders, endpoint)
      : [];
  assertCapturedHeadersAllowed(params.type, capturedHeaders, endpoint);
  const data = await transport.postJson(
    endpoint,
    { description: params.description ?? "", type: protoType, captured_headers: capturedHeaders },
    { maxRetries: 0, signal: params.signal },
  );
  return parsePostWriteResponse(() => {
    const secret = typeof data.secret === "string" ? data.secret : "";
    const rawSetupJson = extractSetupJson(data);
    const rawWebhookJson = extractWebhookJson(data, "webhook");
    const rawWebhookLen = typeof rawWebhookJson === "string" ? rawWebhookJson.length : 0;
    const rawUrl = asRawString(data.url) ?? "";
    if (rawSetupJson.length + rawWebhookLen + rawUrl.length > MAX_SCRUBBED_RESPONSE_CHARS) {
      if (secret.length > 0) return { url: "", secret };
      throw makeSetupLimitsError(endpoint);
    }
    let rawSetup: unknown;
    const trimmedSetup = rawSetupJson.trim();
    if (trimmedSetup.length > 0 && trimmedSetup !== "null") {
      try {
        const parsedRaw = parseJsonString(rawSetupJson, "setup_instructions_json", endpoint);
        if (parsedRaw !== null) rawSetup = parsedRaw;
      } catch (err) {
        if (secret.length === 0) throw err;
        rawSetup = undefined;
      }
    }
    const scrubber = collectKnownSecrets(secret, rawSetup);
    if (scrubber === undefined) {
      if (secret.length > 0) return { url: "", secret };
      throw makeSetupLimitsError(endpoint);
    }
    const parsedResult =
      secret.length > 0
        ? parseCreatedWebhookWithSecret(rawWebhookJson, endpoint, scrubber)
        : parseCreatedWebhookStrict(rawWebhookJson, endpoint, scrubber);
    if (parsedResult.limitExceeded) return { url: "", secret };
    const rawEffectiveUrl = rawUrl || parsedResult.rawWebhookUrl || "";
    const url = scrubPrepared(rawEffectiveUrl, scrubber);
    let setupInstructions: CosmosWebhookSetupInstructions | undefined;
    if (rawSetup !== undefined) {
      try {
        setupInstructions = parseSetupInstructions(
          rawSetup,
          endpoint,
          scrubber,
          rawEffectiveUrl || undefined,
        );
      } catch (err) {
        if (secret.length === 0) throw err;
        setupInstructions = undefined;
      }
    }
    return {
      ...(parsedResult.webhook !== undefined ? { webhook: parsedResult.webhook } : {}),
      url,
      secret,
      ...(setupInstructions !== undefined ? { setupInstructions } : {}),
    };
  });
}

/** Updates a webhook's description and/or captured headers (`bearer` only when non-empty); zero automatic retries. */
export async function updateWebhook(
  transport: CosmosTransport,
  params: UpdateWebhookParams,
): Promise<{ webhook: CosmosWebhook }> {
  const endpoint = "/cloud-webhooks/webhooks/update";
  const webhookId = requireSingleLineText(params.webhookId, "webhookId", endpoint);
  const body: JsonRecord = { webhook_id: webhookId };
  let hasUpdate = false;
  if (params.description !== undefined) {
    if (typeof params.description !== "string") {
      throw makeValidationError("Invalid description: expected a string.", endpoint);
    }
    body.description = params.description;
    hasUpdate = true;
  }
  if (params.capturedHeaders !== undefined) {
    const capturedHeaders = validateCapturedHeaders(params.capturedHeaders, endpoint);
    if (capturedHeaders.length > 0) {
      const current = await getWebhook(transport, webhookId, params.signal);
      assertCapturedHeadersAllowed(current.type, capturedHeaders, endpoint);
    }
    body.captured_headers = capturedHeaders;
    body.update_captured_headers = true;
    hasUpdate = true;
  }
  if (!hasUpdate) {
    throw makeValidationError("Invalid updateWebhook request: no fields to update.", endpoint);
  }
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return parsePostWriteResponse(() => {
    const rawJson = extractWebhookJson(data, "webhook");
    if (rawJson === undefined || rawJson === null || rawJson === "") {
      throw makeInvalidResponseError(
        `Cosmos update webhook response omitted webhook_json (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const webhook = parseWebhook(parseJsonString(rawJson, "webhook_json", endpoint), endpoint);
    requireResponseId(webhook.webhookId, webhookId, "webhook", endpoint);
    return { webhook };
  });
}

/** Deletes one or more deduplicated webhook IDs; zero automatic retries. */
export async function deleteWebhooks(
  transport: CosmosTransport,
  params: DeleteWebhooksParams,
): Promise<DeleteWebhooksResult> {
  const endpoint = "/cloud-webhooks/webhooks/delete";
  if (!Array.isArray(params.webhookIds) || params.webhookIds.length === 0) {
    throw makeValidationError("Invalid webhookIds: must be a non-empty array.", endpoint);
  }
  const deduped = [
    ...new Set(
      params.webhookIds.map((id, i) => requireSingleLineText(id, `webhookIds[${i}]`, endpoint)),
    ),
  ];
  const data = await transport.postJson(
    endpoint,
    { webhook_ids: deduped },
    { maxRetries: 0, signal: params.signal },
  );
  const failedWebhookIds = asStringArray(data.failedWebhookIds ?? data.failed_webhook_ids);
  const deletedWebhookIds = asStringArray(data.deletedWebhookIds ?? data.deleted_webhook_ids);
  return { deletedWebhookIds, failedWebhookIds };
}

/** TUI-only secret rotation (rejects `REDACTED_VALUE`, never echoes secret in errors); zero automatic retries. */
export async function setWebhookSecret(
  transport: CosmosTransport,
  params: SetWebhookSecretParams,
): Promise<{ webhook: CosmosWebhook }> {
  const endpoint = "/cloud-webhooks/webhooks/set-secret";
  const webhookId = requireSingleLineText(params.webhookId, "webhookId", endpoint);
  if (typeof params.secret !== "string" || params.secret.trim().length === 0) {
    throw makeValidationError("Invalid secret: must be a non-empty string.", endpoint);
  }
  if (params.secret.trim() === REDACTED_VALUE) {
    throw makeValidationError("Invalid secret: redacted placeholder is not allowed.", endpoint);
  }
  const data = await transport.postJson(
    endpoint,
    { webhook_id: webhookId, secret: params.secret },
    { maxRetries: 0, signal: params.signal },
  );
  return parsePostWriteResponse(() => {
    const rawJson = extractWebhookJson(data, "webhook");
    if (rawJson === undefined || rawJson === null || rawJson === "") {
      throw makeInvalidResponseError(
        `Cosmos set webhook secret response omitted webhook_json (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const webhook = parseWebhook(
      parseJsonString(rawJson, "webhook_json", endpoint),
      endpoint,
      prepareSecretScrubber([params.secret]),
    );
    requireResponseId(webhook.webhookId, webhookId, "webhook", endpoint);
    return { webhook };
  });
}

/** Fetches and secret-scrubs webhook setup instructions; `creationContext` is used locally only and never serialized. */
export async function getWebhookSetupInstructions(
  transport: CosmosTransport,
  params: GetWebhookSetupInstructionsParams,
): Promise<CosmosWebhookSetupInstructions> {
  if (params.webhookId === undefined && params.type === undefined) {
    throw makeValidationError(
      "Invalid request: webhookId or type is required.",
      WEBHOOK_SETUP_ENDPOINT,
    );
  }
  const body: JsonRecord = {};
  if (params.webhookId !== undefined) {
    body.webhook_id = requireSingleLineText(params.webhookId, "webhookId", WEBHOOK_SETUP_ENDPOINT);
  }
  if (params.type !== undefined) {
    body.type = requireWebhookProto(params.type, WEBHOOK_SETUP_ENDPOINT, "any");
  }
  const rawSetupJson = await fetchRawSetupInstructionsJson(transport, body, params.signal);
  if (
    rawSetupJson.length + (params.creationContext?.webhookUrl.length ?? 0) >
    MAX_SCRUBBED_RESPONSE_CHARS
  ) {
    throw makeSetupLimitsError(WEBHOOK_SETUP_ENDPOINT);
  }
  let parsedRaw: unknown = {};
  const trimmedSetup = rawSetupJson.trim();
  if (trimmedSetup.length > 0 && trimmedSetup !== "null") {
    const parsed = parseJsonString(rawSetupJson, "setup_instructions_json", WEBHOOK_SETUP_ENDPOINT);
    if (parsed !== null) parsedRaw = parsed;
  }
  const scrubber = collectKnownSecrets(params.creationContext?.secret ?? "", parsedRaw);
  if (scrubber === undefined) {
    throw makeSetupLimitsError(WEBHOOK_SETUP_ENDPOINT);
  }
  return parseSetupInstructions(
    parsedRaw,
    WEBHOOK_SETUP_ENDPOINT,
    scrubber,
    params.creationContext?.webhookUrl,
  );
}

function parseIntegration(raw: unknown, endpoint: string): CosmosIntegration {
  if (!isRecord(raw) || Array.isArray(raw)) {
    throw makeInvalidResponseError(
      `Cosmos integration entry was not an object (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const details: CosmosIntegrationDetail[] = [];
  if (Array.isArray(raw.details)) {
    for (const item of raw.details) {
      if (!isRecord(item)) continue;
      const key = asRawString(item.key) ?? "";
      const label = asRawString(item.label) ?? "";
      const rawValue = asRawString(item.value) ?? "";
      details.push({
        key,
        label,
        value:
          isSecretDetailKeyOrLabel(key) || isSecretDetailKeyOrLabel(label)
            ? REDACTED_VALUE
            : sanitizeErrorSnippet(rawValue),
      });
    }
  }
  const actions: CosmosIntegrationAction[] = [];
  let rejectedActionCount = 0;
  if (Array.isArray(raw.actions)) {
    for (const item of raw.actions) {
      if (!isRecord(item)) continue;
      let url: string;
      try {
        url = validateIntegrationHttpsUrl(item.url, "actions[].url", endpoint);
      } catch {
        rejectedActionCount++;
        continue;
      }
      actions.push({
        kind: asRawString(item.kind) ?? "",
        label: asRawString(item.label) ?? "",
        url,
      });
    }
  }
  return {
    id: asRawString(raw.id) ?? "",
    label: asRawString(raw.label) ?? "",
    description: asRawString(raw.description) ?? "",
    connected: raw.connected === true,
    statusKind: asRawString(raw.status_kind ?? raw.statusKind) ?? "",
    statusLabel: asRawString(raw.status_label ?? raw.statusLabel) ?? "",
    details,
    actions,
    rejectedActionCount,
  };
}

/** Resolves an advertised action on `integrationId` or throws a validation error if the integration or action is absent. */
export function findAdvertisedIntegrationAction(
  integrations: readonly CosmosIntegration[],
  integrationId: string,
  kind: string,
): { integration: CosmosIntegration; action: CosmosIntegrationAction } {
  const integration = integrations.find((entry) => entry.id === integrationId);
  if (!integration) {
    throw makeValidationError(
      `Integration "${integrationId}" was not found.`,
      INVOKE_INTEGRATION_ENDPOINT,
    );
  }
  const action = integration.actions.find((entry) => entry.kind === kind);
  if (!action) {
    throw makeValidationError(
      `Integration "${integrationId}" does not advertise action "${kind}".`,
      INVOKE_INTEGRATION_ENDPOINT,
    );
  }
  return { integration, action };
}

/** Lists integrations (redacting secret detail keys and dropping invalid non-HTTPS action URLs); returns `unavailable: true` when unsupported. */
export async function listIntegrations(
  transport: CosmosTransport,
  signal?: AbortSignal,
): Promise<ListIntegrationsResult> {
  const endpoint = "/cloud-integrations/list";
  try {
    const data = await transport.postJson(endpoint, {}, { maxRetries: MAX_READ_RETRIES, signal });
    if (data.integrations !== undefined && !Array.isArray(data.integrations)) {
      throw makeInvalidResponseError(
        `Cosmos integrations response was not an array (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const items = Array.isArray(data.integrations) ? data.integrations : [];
    return { integrations: items.map((item) => parseIntegration(item, endpoint)) };
  } catch (err) {
    if (isOptionalUnavailable(err)) return { integrations: [], unavailable: true };
    throw err;
  }
}

/** Verifies an action is currently advertised, invokes it (zero retries), and validates `urlToOpen` as strict HTTPS. */
export async function invokeIntegrationAction(
  transport: CosmosTransport,
  params: InvokeIntegrationActionParams,
): Promise<InvokeIntegrationActionResult> {
  const endpoint = INVOKE_INTEGRATION_ENDPOINT;
  const integrationId = requireSingleLineText(params.integrationId, "integrationId", endpoint);
  const kind = requireSingleLineText(params.kind, "kind", endpoint);
  const listed = await listIntegrations(transport, params.signal);
  if (listed.unavailable) {
    throw new CosmosApiError({
      message: "Cosmos integrations are disabled or unavailable on this tenant.",
      status: 501,
      code: "UNAVAILABLE",
      retryable: false,
      endpoint,
      notDispatched: true,
    });
  }
  findAdvertisedIntegrationAction(listed.integrations, integrationId, kind);
  const data = await transport.postJson(
    endpoint,
    { integration_id: integrationId, kind },
    { maxRetries: 0, signal: params.signal },
  );
  return parsePostWriteResponse(() => {
    const urlToOpen = validateIntegrationHttpsUrl(
      data.url_to_open ?? data.urlToOpen,
      "url_to_open",
      endpoint,
    );
    const message = asRawString(data.message) ?? "";
    const integration =
      data.integration !== undefined && data.integration !== null
        ? parseIntegration(data.integration, endpoint)
        : undefined;
    return {
      urlToOpen,
      message,
      ...(integration !== undefined ? { integration } : {}),
    };
  });
}

/** Lists Slack channels with optional cursor pagination and read retries. */
export async function listSlackChannels(
  transport: CosmosTransport,
  params: ListSlackChannelsParams = {},
): Promise<ListSlackChannelsResult> {
  const endpoint = "/cloud-integrations/slack/list-channels";
  const body: JsonRecord = {};
  if (params.cursor !== undefined) {
    body.cursor = validateSingleLineText(params.cursor, "cursor", endpoint);
  }
  if (params.limit !== undefined) {
    body.limit = requirePositiveSafeInt(params.limit, "limit", endpoint);
  }
  const data = await transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    signal: params.signal,
  });
  if (data.channels !== undefined && !Array.isArray(data.channels)) {
    throw makeInvalidResponseError(
      `Cosmos Slack channels response was not an array (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const channels: CosmosSlackChannel[] = [];
  if (Array.isArray(data.channels)) {
    for (const item of data.channels) {
      if (!isRecord(item) || Array.isArray(item)) {
        throw makeInvalidResponseError(
          `Cosmos Slack channel entry was not an object (${endpoint}).`,
          502,
          endpoint,
        );
      }
      channels.push({
        id: asRawString(item.id) ?? "",
        name: asRawString(item.name) ?? "",
        isPrivate: (item.is_private ?? item.isPrivate) === true,
        isMember: (item.is_member ?? item.isMember) === true,
      });
    }
  }
  return {
    channels,
    nextCursor: asRawString(data.next_cursor ?? data.nextCursor) ?? "",
    error: asRawString(data.error) ?? "",
  };
}
