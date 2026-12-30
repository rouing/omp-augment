/**
 * @module cosmos/client/skills-triggers
 * Transport-backed cloud skills, event sources (triggers), and cloud events operations
 * for Augment Cosmos. Depends on `../client-core.ts` and `../types.ts`.
 * Rejects URL userinfo credentials on skill imports and redaction markers / prototype keys on event-source patches.
 */

import {
  CosmosApiError,
  MAX_READ_RETRIES,
  MAX_REDACT_DEPTH,
  PROTOTYPE_KEYS,
  REDACTION_MARKER_RE,
  asNumber,
  asRawString,
  asString,
  asStringArray,
  canonicalizeKey,
  cloneJsonValue,
  isOptionalUnavailable,
  isRedactedOutputKey,
  makeConflictError,
  makeInvalidResponseError,
  makeValidationError,
  parsePostWriteResponse,
  parseProtoInt64,
  redactCosmosSecretObject,
  requireEntityRecord,
  requireNonNegativeSafeInt,
  requirePositiveSafeInt,
  requireResponseId,
  requireSingleLineText,
  validateSingleLineName,
  validateSingleLineText,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import {
  COSMOS_EVENT_SOURCE_TYPE_CODE,
  isRecord,
  type CosmosCloudEvent,
  type CosmosEventSource,
  type CosmosEventSourcePatch,
  type CosmosEventSourceType,
  type CosmosListEventSourcesResult,
  type CosmosListEventsResult,
  type CosmosListSkillsResult,
  type CosmosSkill,
  type CosmosSkillCheck,
  type CosmosSkillDetail,
  type CosmosSkillFile,
  type CosmosSkillImportCandidate,
  type CosmosSkillImportPreview,
  type CosmosSkillImportResult,
  type CosmosSkillSource,
  type CosmosSkillVersion,
  type CosmosSkillVersionState,
  type CosmosSkillVisibility,
} from "../types.ts";

const SKILL_IMPORT_TIMEOUT_MS = 190_000;
const EVENT_SOURCE_TYPE_CONFIG_KEY_RE = /(_config|Config)$/;

const SERVER_OWNED_EVENT_SOURCE_KEYS: ReadonlySet<string> = new Set([
  "id",
  "eventsourceid",
  "slug",
  "desiredslug",
  "userid",
  "resourceversion",
  "createdat",
  "updatedat",
  "createdby",
  "updatedby",
  "tenantid",
  "spaceid",
  "type",
  "eventsourcetype",
  "name",
  "active",
]);

const RESERVED_EVENT_SOURCE_KEYS: ReadonlySet<string> = new Set([
  ...SERVER_OWNED_EVENT_SOURCE_KEYS,
  "proto",
  "constructor",
  "prototype",
]);

const SKILL_VISIBILITIES: readonly CosmosSkillVisibility[] = [
  "unknown",
  "private",
  "space",
  "org",
  "shared",
];

const SKILL_SOURCES: readonly CosmosSkillSource[] = ["unknown", "authored", "github", "skills_sh"];

const SKILL_VERSION_STATES: readonly CosmosSkillVersionState[] = [
  "unknown",
  "draft",
  "pending_review",
  "approved",
  "rejected",
  "superseded",
];

const SKILL_CHECK_STATUSES: readonly string[] = ["unknown", "pass", "warn", "fail"];

const EVENT_SOURCE_TYPE_BY_CODE: Readonly<
  Record<number, Exclude<CosmosEventSourceType, "unknown">>
> = Object.fromEntries(
  Object.entries(COSMOS_EVENT_SOURCE_TYPE_CODE).map(([name, code]) => [
    code,
    name as Exclude<CosmosEventSourceType, "unknown">,
  ]),
);

// Matches vendor kAs string enum plus camel-less azuredevops alias.
const EVENT_SOURCE_TYPE_BY_NAME: Readonly<
  Record<string, Exclude<CosmosEventSourceType, "unknown">>
> = {
  slack: "slack",
  github: "github",
  linear: "linear",
  webhook: "webhook",
  scheduled: "scheduled",
  pagerduty: "pagerduty",
  jira: "jira",
  confluence: "confluence",
  gitlab: "gitlab",
  teams: "teams",
  azure_devops: "azure_devops",
  azuredevops: "azure_devops",
  event_source_type_slack: "slack",
  event_source_type_github: "github",
  event_source_type_linear: "linear",
  event_source_type_webhook: "webhook",
  event_source_type_scheduled: "scheduled",
  event_source_type_pagerduty: "pagerduty",
  event_source_type_jira: "jira",
  event_source_type_confluence: "confluence",
  event_source_type_gitlab: "gitlab",
  event_source_type_teams: "teams",
  event_source_type_azure_devops: "azure_devops",
};

export interface ListSkillsParams {
  query?: string;
  spaceId?: string;
  signal?: AbortSignal;
}

export interface CreateSkillParams {
  files: CosmosSkillFile[];
  changeNote?: string;
  spaceIds?: string[];
  allSpaces?: boolean;
  signal?: AbortSignal;
}

export interface ImportSkillsParams {
  source: string;
  paths: string[];
  spaceIds?: string[];
  allSpaces?: boolean;
  signal?: AbortSignal;
}

export interface ProposeSkillVersionParams {
  skillId: string;
  files: CosmosSkillFile[];
  changeNote?: string;
  expectedResourceVersion?: number;
  signal?: AbortSignal;
}

function normalizeSkillEnum<T extends string>(table: readonly T[], raw: unknown): T {
  if (typeof raw === "number" && Number.isInteger(raw) && raw >= 0 && raw < table.length) {
    const entry = table[raw];
    if (entry !== undefined) return entry;
  }
  if (typeof raw === "string") {
    const normalized = raw.trim().toLowerCase();
    const match = table.find((entry) => entry === normalized);
    if (match) return match;
  }
  const fallback = table[0];
  if (fallback === undefined) {
    throw new Error("normalizeSkillEnum called with an empty table.");
  }
  return fallback;
}

function parseSkillCheck(raw: unknown): CosmosSkillCheck {
  const obj = isRecord(raw) ? raw : {};
  return {
    name: asRawString(obj.name) ?? "",
    status: normalizeSkillEnum(SKILL_CHECK_STATUSES, obj.status),
    message: asString(obj.message),
  };
}

function parseSkillFile(raw: unknown): CosmosSkillFile {
  const obj = isRecord(raw) ? raw : {};
  return {
    path: asRawString(obj.path) ?? "",
    content: asRawString(obj.content) ?? "",
  };
}

function parseSkillVersion(raw: unknown): CosmosSkillVersion {
  const obj = isRecord(raw) ? raw : {};
  return {
    number: asNumber(obj.number) ?? 0,
    state: normalizeSkillEnum(SKILL_VERSION_STATES, obj.state),
    changeNote: asString(obj.change_note),
    checks: Array.isArray(obj.checks) ? obj.checks.map(parseSkillCheck) : [],
    fileCount: asNumber(obj.file_count) ?? 0,
    files: Array.isArray(obj.files) ? obj.files.map(parseSkillFile) : [],
  };
}

function parseSkill(raw: unknown): CosmosSkill {
  const obj = isRecord(raw) ? raw : {};
  const upstreamObj = isRecord(obj.upstream) ? obj.upstream : undefined;
  return {
    skillId: asRawString(obj.skill_id) ?? "",
    slug: asRawString(obj.slug) ?? "",
    description: asRawString(obj.description) ?? "",
    ownerUserId: asString(obj.owner_user_id),
    visibility: normalizeSkillEnum(SKILL_VISIBILITIES, obj.visibility),
    source: normalizeSkillEnum(SKILL_SOURCES, obj.source),
    upstream: upstreamObj ? asString(upstreamObj.url) : asString(obj.upstream),
    publishedVersion: asNumber(obj.published_version),
    latestVersion: asNumber(obj.latest_version),
    pendingReviewCount: asNumber(obj.pending_review_count) ?? 0,
    canEdit: obj.can_edit === true,
    effectiveRole: asString(obj.effective_role),
    spaceIds: asStringArray(obj.space_ids),
    manualOnly: obj.manual_only === true,
    runtimePath: asString(obj.runtime_path),
    resourceVersion: parseProtoInt64(obj.resource_version),
    updatedAt: asString(obj.updated_at),
  };
}

function parseSkillMutationResult(
  data: JsonRecord,
  action: string,
  endpoint: string,
  expectedSkillId?: string,
): { skill: CosmosSkill; version?: CosmosSkillVersion } {
  if (!isRecord(data.skill)) {
    throw makeInvalidResponseError(
      `Cosmos ${action} response omitted skill (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const skill = parseSkill(data.skill);
  requireResponseId(skill.skillId, expectedSkillId, "skill", endpoint);
  return {
    skill,
    ...(isRecord(data.version) ? { version: parseSkillVersion(data.version) } : {}),
  };
}

function validateSkillFiles(
  files: readonly CosmosSkillFile[],
  endpoint: string,
): Array<{ path: string; content: string }> {
  if (!Array.isArray(files) || files.length === 0) {
    throw makeValidationError(
      "Invalid files: must be a non-empty array of { path, content }.",
      endpoint,
    );
  }
  return files.map((file, idx) => {
    if (
      !isRecord(file) ||
      typeof file.path !== "string" ||
      file.path.trim().length === 0 ||
      typeof file.content !== "string"
    ) {
      throw makeValidationError(
        `Invalid files[${idx}]: requires non-empty path and string content.`,
        endpoint,
      );
    }
    return { path: file.path, content: file.content };
  });
}

function validateSkillSpaceScope(
  spaceIds: readonly string[] | undefined,
  allSpaces: boolean | undefined,
  endpoint: string,
): { space_ids: string[]; all_spaces: boolean } {
  const wantsAll = allSpaces === true;
  const hasArray = Array.isArray(spaceIds);
  const trimmedIds = hasArray
    ? spaceIds.map((id, idx) => requireSingleLineText(id, `spaceIds[${idx}]`, endpoint))
    : [];
  const hasSpaces = trimmedIds.length > 0;
  if (wantsAll === hasSpaces) {
    throw makeValidationError(
      "Specify exactly one of allSpaces: true or a non-empty spaceIds list.",
      endpoint,
    );
  }
  return { space_ids: wantsAll ? [] : trimmedIds, all_spaces: wantsAll };
}

/** Lists skills; returns `{ skills: [], unavailable: true }` when the endpoint is unsupported. */
export async function listSkills(
  transport: CosmosTransport,
  params?: ListSkillsParams,
): Promise<CosmosListSkillsResult> {
  const endpoint = "/cloud-agents/skills/list";
  const query =
    params?.query !== undefined ? validateSingleLineText(params.query, "query", endpoint) : "";
  const spaceId =
    params?.spaceId !== undefined
      ? validateSingleLineText(params.spaceId, "spaceId", endpoint)
      : "";
  try {
    const data = await transport.postJson(
      endpoint,
      { query, space_id: spaceId },
      { maxRetries: MAX_READ_RETRIES, signal: params?.signal },
    );
    return { skills: Array.isArray(data.skills) ? data.skills.map(parseSkill) : [] };
  } catch (err) {
    if (isOptionalUnavailable(err)) return { skills: [], unavailable: true };
    throw err;
  }
}

/** Fetches a skill with optional current version and version history, verifying returned `skill_id`. */
export async function getSkill(
  transport: CosmosTransport,
  skillId: string,
  signal?: AbortSignal,
): Promise<CosmosSkillDetail> {
  const endpoint = "/cloud-agents/skills/get";
  const validSkillId = requireSingleLineText(skillId, "skillId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { skill_id: validSkillId },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  const rawSkill = requireEntityRecord(data.skill, "skill_id", validSkillId, "skill", endpoint);
  return {
    skill: parseSkill(rawSkill),
    ...(isRecord(data.current) ? { current: parseSkillVersion(data.current) } : {}),
    versions: Array.isArray(data.versions) ? data.versions.map(parseSkillVersion) : [],
  };
}

/** Creates a skill scoped to either `allSpaces: true` or a non-empty `spaceIds` list; zero automatic retries. */
export async function createSkill(
  transport: CosmosTransport,
  params: CreateSkillParams,
): Promise<{ skill: CosmosSkill; version?: CosmosSkillVersion }> {
  const endpoint = "/cloud-agents/skills/create";
  const files = validateSkillFiles(params.files, endpoint);
  const scope = validateSkillSpaceScope(params.spaceIds, params.allSpaces, endpoint);
  const data = await transport.postJson(
    endpoint,
    { files, change_note: params.changeNote ?? "", ...scope },
    { maxRetries: 0, signal: params.signal },
  );
  return parsePostWriteResponse(() => parseSkillMutationResult(data, "create skill", endpoint));
}

function hasDisallowedSourceUserinfo(source: string): boolean {
  const match = /(?<![A-Za-z0-9+.-])([A-Za-z0-9+.-]+):([/\\]+)/.exec(source);
  const rawScheme = match?.[1];
  const slashes = match?.[2];
  const delimIdx = source.search(/[/?#\\]/);
  if (
    match !== null &&
    rawScheme !== undefined &&
    slashes !== undefined &&
    (delimIdx === -1 || match.index < delimIdx)
  ) {
    const scheme = rawScheme.toLowerCase();
    const isHttp = scheme.endsWith("http") || scheme.endsWith("https");
    if (slashes.length >= 2 || isHttp) {
      const tail = source.slice(match.index + match[0].length);
      const authEnd = tail.search(/[/?#\\]/);
      const authority = authEnd === -1 ? tail : tail.slice(0, authEnd);
      if (isHttp) return authority.includes("@");
      const lastAt = authority.lastIndexOf("@");
      return lastAt !== -1 && authority.slice(0, lastAt).includes(":");
    }
  }
  const schemeRelative = /^[/\\]{2,}/.exec(source);
  if (schemeRelative !== null) {
    const tail = source.slice(schemeRelative[0].length);
    const authEnd = tail.search(/[/?#\\]/);
    const authority = authEnd === -1 ? tail : tail.slice(0, authEnd);
    return authority.includes("@");
  }
  const authority = delimIdx === -1 ? source : source.slice(0, delimIdx);
  const lastAt = authority.lastIndexOf("@");
  return lastAt !== -1 && authority.slice(0, lastAt).includes(":");
}

/** Previews a skill import (190 s timeout, zero retries); rejects URL userinfo credentials in `source`. */
export async function previewSkillImport(
  transport: CosmosTransport,
  source: string,
  signal?: AbortSignal,
): Promise<CosmosSkillImportPreview> {
  const endpoint = "/cloud-agents/skills/preview-import";
  const trimmedSource = requireSingleLineText(source, "source", endpoint);
  if (hasDisallowedSourceUserinfo(trimmedSource)) {
    throw makeValidationError(
      "Invalid source: URL userinfo credentials are not allowed.",
      endpoint,
    );
  }
  const data = await transport.postJson(
    endpoint,
    { source: trimmedSource },
    { maxRetries: 0, timeoutMs: SKILL_IMPORT_TIMEOUT_MS, signal },
  );
  const candidates: CosmosSkillImportCandidate[] = Array.isArray(data.candidates)
    ? data.candidates.map((item) => {
        const obj = isRecord(item) ? item : {};
        return {
          path: asRawString(obj.path) ?? "",
          name: asRawString(obj.name) ?? "",
          description: asRawString(obj.description) ?? "",
          fileCount: asNumber(obj.file_count) ?? 0,
          existingSkillId: asString(obj.existing_skill_id),
          audits: Array.isArray(obj.audits) ? obj.audits.map(parseSkillCheck) : [],
        };
      })
    : [];
  return {
    repo: asRawString(data.repo) ?? "",
    ref: asRawString(data.ref) ?? "",
    commitSha: asRawString(data.commit_sha) ?? "",
    candidates,
  };
}

/** Imports selected skill paths (190 s timeout, zero retries); rejects URL userinfo credentials in `source`. */
export async function importSkills(
  transport: CosmosTransport,
  params: ImportSkillsParams,
): Promise<CosmosSkillImportResult> {
  const endpoint = "/cloud-agents/skills/import";
  const trimmedSource = requireSingleLineText(params.source, "source", endpoint);
  if (hasDisallowedSourceUserinfo(trimmedSource)) {
    throw makeValidationError(
      "Invalid source: URL userinfo credentials are not allowed.",
      endpoint,
    );
  }
  if (!Array.isArray(params.paths) || params.paths.length === 0) {
    throw makeValidationError(
      "Invalid paths: must be a non-empty array of non-empty strings.",
      endpoint,
    );
  }
  const paths = params.paths.map((p, idx) => requireSingleLineText(p, `paths[${idx}]`, endpoint));
  const scope = validateSkillSpaceScope(params.spaceIds, params.allSpaces, endpoint);
  const data = await transport.postJson(
    endpoint,
    {
      source: trimmedSource,
      paths,
      keep_in_sync: false,
      ...scope,
    },
    { maxRetries: 0, timeoutMs: SKILL_IMPORT_TIMEOUT_MS, signal: params.signal },
  );
  return {
    skills: Array.isArray(data.skills) ? data.skills.map(parseSkill) : [],
    errors: asStringArray(data.errors),
  };
}

/** Proposes a new skill version with optional `expectedResourceVersion` guard; zero automatic retries. */
export async function proposeSkillVersion(
  transport: CosmosTransport,
  params: ProposeSkillVersionParams,
): Promise<{ skill: CosmosSkill; version?: CosmosSkillVersion }> {
  const endpoint = "/cloud-agents/skills/propose-version";
  const skillId = requireSingleLineText(params.skillId, "skillId", endpoint);
  const files = validateSkillFiles(params.files, endpoint);
  const expectedResourceVersion =
    params.expectedResourceVersion !== undefined
      ? requireNonNegativeSafeInt(
          params.expectedResourceVersion,
          "expectedResourceVersion",
          endpoint,
        )
      : undefined;
  const body: JsonRecord = {
    skill_id: skillId,
    files,
    change_note: params.changeNote ?? "",
    ...(expectedResourceVersion !== undefined
      ? { expected_resource_version: expectedResourceVersion }
      : {}),
  };
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return parsePostWriteResponse(() =>
    parseSkillMutationResult(data, "propose skill version", endpoint, skillId),
  );
}

export interface CreateEventSourceParams {
  name: string;
  eventSourceType: CosmosEventSourceType;
  desiredSlug?: string;
  config: Record<string, unknown>;
  signal?: AbortSignal;
}

function normalizeEventSourceType(raw: unknown): CosmosEventSourceType {
  if (typeof raw === "number") return EVENT_SOURCE_TYPE_BY_CODE[raw] ?? "unknown";
  if (typeof raw === "string") {
    return EVENT_SOURCE_TYPE_BY_NAME[raw.trim().toLowerCase()] ?? "unknown";
  }
  return "unknown";
}

function eventSourceTypeToCode(type: CosmosEventSourceType, endpoint: string): number {
  if (type === "unknown" || !Object.hasOwn(COSMOS_EVENT_SOURCE_TYPE_CODE, type)) {
    throw makeValidationError(`Invalid or unknown eventSourceType: ${String(type)}`, endpoint);
  }
  return COSMOS_EVENT_SOURCE_TYPE_CODE[type];
}

function assertNoReservedTopLevelKeys(config: JsonRecord, endpoint: string): void {
  for (const key of Object.keys(config)) {
    if (PROTOTYPE_KEYS.has(key) || RESERVED_EVENT_SOURCE_KEYS.has(canonicalizeKey(key))) {
      throw makeValidationError(`Disallowed reserved event source key: ${key}`, endpoint);
    }
  }
}

function assertSafeConfigPatch(value: unknown, endpoint: string, path = "configPatch"): void {
  if (typeof value === "string" && REDACTION_MARKER_RE.test(value)) {
    throw makeValidationError(
      `Refusing redaction marker placeholder at ${path} to protect hidden secrets.`,
      endpoint,
    );
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertSafeConfigPatch(value[i], endpoint, `${path}[${i}]`);
    }
    return;
  }
  if (!isRecord(value)) return;
  const seenCanonical = new Set<string>();
  for (const [key, val] of Object.entries(value)) {
    if (PROTOTYPE_KEYS.has(key)) {
      throw makeValidationError(`Disallowed prototype key "${key}" at ${path}.${key}`, endpoint);
    }
    const canon = canonicalizeKey(key);
    if (seenCanonical.has(canon)) {
      throw makeValidationError(`Conflicting alias key "${key}" at ${path}.${key}`, endpoint);
    }
    seenCanonical.add(canon);
    assertSafeConfigPatch(val, endpoint, `${path}.${key}`);
  }
}

function validateEventSourceConfigInput(
  config: unknown,
  field: string,
  endpoint: string,
): JsonRecord {
  if (!isRecord(config)) {
    throw makeValidationError(`Invalid ${field}: expected a plain object.`, endpoint);
  }
  assertNoReservedTopLevelKeys(config, endpoint);
  assertSafeConfigPatch(config, endpoint, field);
  for (const key of Object.keys(config)) {
    if (!EVENT_SOURCE_TYPE_CONFIG_KEY_RE.test(key)) {
      throw makeValidationError(
        `Unrecognized top-level event source config key: ${key} (expected key ending in _config or Config).`,
        endpoint,
      );
    }
  }
  return config;
}

function isEventSourceTypeConfigKey(key: string): boolean {
  return (
    EVENT_SOURCE_TYPE_CONFIG_KEY_RE.test(key) &&
    !PROTOTYPE_KEYS.has(key) &&
    !RESERVED_EVENT_SOURCE_KEYS.has(canonicalizeKey(key))
  );
}

function extractEventSourceTypeConfig(raw: JsonRecord): JsonRecord {
  return Object.fromEntries(
    Object.entries(raw)
      .filter(([key]) => isEventSourceTypeConfigKey(key))
      .map(([key, val]) => [key, cloneJsonValue(val)]),
  );
}

function deepMergeRecords(
  base: JsonRecord,
  patch: JsonRecord,
  endpoint: string,
  path = "configPatch",
): JsonRecord {
  const entries = new Map<string, unknown>(Object.entries(base));
  const canonicalToKeys = new Map<string, string[]>();
  for (const key of entries.keys()) {
    const canon = canonicalizeKey(key);
    const list = canonicalToKeys.get(canon);
    if (list) list.push(key);
    else canonicalToKeys.set(canon, [key]);
  }
  for (const [key, patchVal] of Object.entries(patch)) {
    const canon = canonicalizeKey(key);
    const matches = canonicalToKeys.get(canon);
    if (matches && matches.length > 1) {
      throw makeConflictError(
        `Existing event source config has conflicting alias keys (${matches.join(", ")}) for "${key}" at ${path}.`,
        endpoint,
        true,
      );
    }
    const targetKey = entries.has(key) ? key : (matches?.[0] ?? key);
    const baseVal = entries.get(targetKey);
    entries.set(
      targetKey,
      isRecord(baseVal) && isRecord(patchVal)
        ? deepMergeRecords(baseVal, patchVal, endpoint, `${path}.${key}`)
        : cloneJsonValue(patchVal),
    );
    canonicalToKeys.set(canon, [targetKey]);
  }
  return Object.fromEntries(entries);
}

function parseEventSourceJsonObject(rawJson: unknown, endpoint: string): JsonRecord {
  if (typeof rawJson !== "string" || rawJson.trim().length === 0) {
    throw makeInvalidResponseError(
      `Cosmos event source response omitted event_source_json (${endpoint}).`,
      502,
      endpoint,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw makeInvalidResponseError(
      `Cosmos event source response contained invalid JSON (${endpoint}).`,
      502,
      endpoint,
    );
  }
  if (!isRecord(parsed)) {
    throw makeInvalidResponseError(
      `Cosmos event source JSON was not an object (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return parsed;
}

function parseEventSource(raw: JsonRecord): CosmosEventSource {
  const eventSourceId = asRawString(raw.event_source_id ?? raw.eventSourceId) ?? "";
  const rawTypeConfig = extractEventSourceTypeConfig(raw);
  return {
    eventSourceId,
    name: asRawString(raw.name) ?? eventSourceId,
    eventSourceType: normalizeEventSourceType(raw.event_source_type ?? raw.eventSourceType),
    ...(typeof raw.active === "boolean" ? { active: raw.active } : {}),
    resourceVersion: parseProtoInt64(raw.resource_version ?? raw.resourceVersion),
    slug: asString(raw.slug),
    config: redactCosmosSecretObject(
      rawTypeConfig,
      MAX_REDACT_DEPTH,
      isRedactedOutputKey,
    ) as JsonRecord,
  };
}

/** Lists event sources; parses `event_sources_json` and returns `{ eventSources: [], unavailable: true }` when unsupported. */
export async function listEventSources(
  transport: CosmosTransport,
  signal?: AbortSignal,
): Promise<CosmosListEventSourcesResult> {
  const endpoint = "/cloud-triggers/event-sources/list";
  try {
    const data = await transport.postJson(endpoint, {}, { maxRetries: MAX_READ_RETRIES, signal });
    const rawField = data.event_sources_json;
    if (rawField !== undefined && rawField !== null && typeof rawField !== "string") {
      throw makeInvalidResponseError(
        `Cosmos event sources list event_sources_json was not a string (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const rawJson =
      rawField === undefined || rawField === null || rawField === "" ? "[]" : rawField;
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      throw makeInvalidResponseError(
        `Cosmos event sources list contained invalid JSON (${endpoint}).`,
        502,
        endpoint,
      );
    }
    if (!Array.isArray(parsed)) {
      throw makeInvalidResponseError(
        `Cosmos event sources list JSON was not an array (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const eventSources: CosmosEventSource[] = [];
    for (const item of parsed) {
      if (isRecord(item)) eventSources.push(parseEventSource(item));
    }
    return { eventSources };
  } catch (err) {
    if (isOptionalUnavailable(err)) return { eventSources: [], unavailable: true };
    throw err;
  }
}

/** Fetches an event source from `event_source_json`, verifying returned ID matches `eventSourceId`. */
export async function getEventSource(
  transport: CosmosTransport,
  eventSourceId: string,
  signal?: AbortSignal,
): Promise<CosmosEventSource> {
  const endpoint = "/cloud-triggers/event-sources/get";
  const validId = requireSingleLineText(eventSourceId, "eventSourceId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { event_source_id: validId },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  const rawSource = parseEventSourceJsonObject(data.event_source_json, endpoint);
  requireResponseId(
    rawSource.event_source_id ?? rawSource.eventSourceId,
    validId,
    "event source",
    endpoint,
  );
  return parseEventSource(rawSource);
}

/** Creates an event source after rejecting reserved, prototype, and redaction-marker keys; zero retries. */
export async function createEventSource(
  transport: CosmosTransport,
  params: CreateEventSourceParams,
): Promise<CosmosEventSource> {
  const endpoint = "/cloud-triggers/event-sources/create";
  const name = validateSingleLineName(params.name, "name", endpoint);
  const typeCode = eventSourceTypeToCode(params.eventSourceType, endpoint);
  const desiredSlug =
    params.desiredSlug !== undefined
      ? requireSingleLineText(params.desiredSlug, "desiredSlug", endpoint)
      : undefined;
  const validatedConfig = validateEventSourceConfigInput(params.config, "config", endpoint);
  const payload = {
    ...(cloneJsonValue(validatedConfig) as JsonRecord),
    name,
    event_source_type: typeCode,
  };
  const body: JsonRecord = {
    ...(desiredSlug !== undefined ? { desired_slug: desiredSlug } : {}),
    event_source_json: JSON.stringify(payload),
  };
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return parsePostWriteResponse(() => {
    const createdRaw = parseEventSourceJsonObject(data.event_source_json, endpoint);
    requireResponseId(
      createdRaw.event_source_id ?? createdRaw.eventSourceId,
      undefined,
      "event source",
      endpoint,
    );
    return parseEventSource(createdRaw);
  });
}

/** Patches an event source via optimistic-locked raw read-modify-write (`expectedResourceVersion`) preserving hidden secrets; zero retries on write. */
export async function patchEventSource(
  transport: CosmosTransport,
  params: CosmosEventSourcePatch,
): Promise<CosmosEventSource> {
  const getEndpoint = "/cloud-triggers/event-sources/get";
  const updateEndpoint = "/cloud-triggers/event-sources/update";
  const eventSourceId = requireSingleLineText(
    params.eventSourceId,
    "eventSourceId",
    updateEndpoint,
  );
  if (params.expectedResourceVersion !== undefined) {
    requireNonNegativeSafeInt(
      params.expectedResourceVersion,
      "expectedResourceVersion",
      updateEndpoint,
    );
  }
  const resolvedNameInput =
    params.name !== undefined
      ? validateSingleLineName(params.name, "name", updateEndpoint)
      : undefined;
  const validatedPatch =
    params.configPatch !== undefined
      ? validateEventSourceConfigInput(params.configPatch, "configPatch", updateEndpoint)
      : undefined;

  const getData = await transport.postJson(
    getEndpoint,
    { event_source_id: eventSourceId },
    { maxRetries: MAX_READ_RETRIES, signal: params.signal },
  );
  const rawSource = parseEventSourceJsonObject(getData.event_source_json, getEndpoint);
  requireResponseId(
    rawSource.event_source_id ?? rawSource.eventSourceId,
    eventSourceId,
    "event source",
    getEndpoint,
  );
  const currentVersion = parseProtoInt64(rawSource.resource_version ?? rawSource.resourceVersion);
  if (currentVersion === undefined || currentVersion !== params.expectedResourceVersion) {
    throw makeConflictError(
      `Event source ${eventSourceId} resource_version mismatch (expected ${params.expectedResourceVersion}, actual ${currentVersion ?? "missing"}).`,
      updateEndpoint,
      true,
    );
  }
  const sourceType = normalizeEventSourceType(
    rawSource.event_source_type ?? rawSource.eventSourceType,
  );
  const typeCode = eventSourceTypeToCode(sourceType, updateEndpoint);
  const resolvedName = resolvedNameInput ?? asRawString(rawSource.name) ?? eventSourceId;
  const rawActive = typeof rawSource.active === "boolean" ? rawSource.active : undefined;
  const resolvedActive = params.active !== undefined ? params.active : rawActive;
  if (resolvedActive === undefined) {
    throw new CosmosApiError({
      message: `Cosmos event source ${eventSourceId} response omitted boolean active state (${getEndpoint}).`,
      status: 502,
      code: "INVALID_RESPONSE",
      retryable: false,
      endpoint: getEndpoint,
      notDispatched: true,
    });
  }
  const rawTypeConfig = extractEventSourceTypeConfig(rawSource);
  const mergedTypeConfig = validatedPatch
    ? deepMergeRecords(rawTypeConfig, extractEventSourceTypeConfig(validatedPatch), updateEndpoint)
    : rawTypeConfig;

  // Clone raw server object minus canonicalized server-owned read-only metadata, then re-set canonical fields.
  const payload: JsonRecord = {};
  for (const [key, val] of Object.entries(rawSource)) {
    if (PROTOTYPE_KEYS.has(key)) continue;
    if (SERVER_OWNED_EVENT_SOURCE_KEYS.has(canonicalizeKey(key))) continue;
    if (isEventSourceTypeConfigKey(key)) continue;
    payload[key] = cloneJsonValue(val);
  }
  for (const [key, val] of Object.entries(mergedTypeConfig)) {
    payload[key] = val;
  }
  payload.event_source_id = eventSourceId;
  payload.name = resolvedName;
  payload.event_source_type = typeCode;
  payload.active = resolvedActive;

  const data = await transport.postJson(
    updateEndpoint,
    {
      expected_resource_version: params.expectedResourceVersion,
      event_source_json: JSON.stringify(payload),
    },
    { maxRetries: 0, signal: params.signal },
  );
  return parsePostWriteResponse(() => {
    const updatedRaw = parseEventSourceJsonObject(data.event_source_json, updateEndpoint);
    requireResponseId(
      updatedRaw.event_source_id ?? updatedRaw.eventSourceId,
      eventSourceId,
      "event source",
      updateEndpoint,
    );
    return parseEventSource(updatedRaw);
  });
}

/** Deletes one or more event sources; zero automatic retries. `success` is true only when `data.success !== false` and `failedIds` is empty. */
export async function deleteEventSources(
  transport: CosmosTransport,
  eventSourceIds: readonly string[],
  signal?: AbortSignal,
): Promise<{ success: boolean; deletedIds: string[]; failedIds: string[] }> {
  const endpoint = "/cloud-triggers/event-sources/delete";
  if (!Array.isArray(eventSourceIds) || eventSourceIds.length === 0) {
    throw makeValidationError(
      "Invalid eventSourceIds: must be a non-empty array of non-empty IDs.",
      endpoint,
    );
  }
  const validatedIds: string[] = [];
  for (const [idx, rawId] of eventSourceIds.entries()) {
    validatedIds.push(requireSingleLineText(rawId, `eventSourceIds[${idx}]`, endpoint));
  }
  const data = await transport.postJson(
    endpoint,
    { event_source_ids: validatedIds },
    { maxRetries: 0, signal },
  );
  const deletedIds = asStringArray(data.deleted_event_source_ids);
  const failedIds = asStringArray(data.failed_event_source_ids);
  return { success: data.success !== false && failedIds.length === 0, deletedIds, failedIds };
}

export interface ListEventsParams {
  limit?: number;
  pageToken?: string;
  source?: string;
  eventType?: string;
  since?: string;
  until?: string;
  filterPayload?: string;
  signal?: AbortSignal;
}

function redactPayloadJson(raw: string): string {
  if (raw.trim().length === 0) return raw;
  try {
    const parsed: unknown = JSON.parse(raw);
    return JSON.stringify(redactCosmosSecretObject(parsed, MAX_REDACT_DEPTH, isRedactedOutputKey));
  } catch {
    return "[REDACTED: malformed payload_json]";
  }
}

// Intentionally omits webhook_id and redacts secret keys in payload_json.
function parseCloudEvent(raw: unknown): CosmosCloudEvent {
  const obj = isRecord(raw) ? raw : {};
  return {
    eventId: asRawString(obj.event_id) ?? "",
    source: asRawString(obj.source) ?? "",
    eventType: asRawString(obj.event_type) ?? "",
    payloadJson: redactPayloadJson(asRawString(obj.payload_json) ?? ""),
    receivedAt: asString(obj.received_at),
    tenantId: asString(obj.tenant_id),
    userId: asString(obj.user_id),
  };
}

/** Lists cloud events with secret-redacted `payloadJson` (omits `webhook_id`); returns `unavailable: true` when unsupported. */
export async function listEvents(
  transport: CosmosTransport,
  params?: ListEventsParams,
): Promise<CosmosListEventsResult> {
  const endpoint = "/cloud-events/events/list";
  const body: JsonRecord = {};
  if (params?.limit !== undefined)
    body.limit = requirePositiveSafeInt(params.limit, "limit", endpoint);
  if (params?.pageToken)
    body.page_token = validateSingleLineText(params.pageToken, "pageToken", endpoint);
  if (params?.source) body.source = validateSingleLineText(params.source, "source", endpoint);
  if (params?.eventType)
    body.event_type = validateSingleLineText(params.eventType, "eventType", endpoint);
  if (params?.since) body.since = validateSingleLineText(params.since, "since", endpoint);
  if (params?.until) body.until = validateSingleLineText(params.until, "until", endpoint);
  if (params?.filterPayload) body.filter_payload = params.filterPayload;
  try {
    const data = await transport.postJson(endpoint, body, {
      maxRetries: MAX_READ_RETRIES,
      signal: params?.signal,
    });
    return {
      events: Array.isArray(data.events) ? data.events.map(parseCloudEvent) : [],
      nextPageToken: asString(data.next_page_token),
      totalCount: asNumber(data.total_count),
    };
  } catch (err) {
    if (isOptionalUnavailable(err)) return { events: [], unavailable: true };
    throw err;
  }
}
