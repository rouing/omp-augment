// Transport-backed cloud skills, event sources (triggers), and cloud events operations for Augment Cosmos.

import {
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
  makeInputError,
  makeInvalidResponseError,
  parseProtoInt64,
  redactCosmosSecretObject,
  requireEntityRecord,
  requireResponseId,
  validateSingleLineName,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import { nonEmptyString } from "../../shared/utils.ts";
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

const RESERVED_EVENT_SOURCE_KEYS: ReadonlySet<string> = new Set([
  "eventsourceid",
  "name",
  "eventsourcetype",
  "active",
  "resourceversion",
  "slug",
  "desiredslug",
  "tenantid",
  "userid",
  "createdat",
  "updatedat",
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

const SKILL_SOURCES: readonly CosmosSkillSource[] = [
  "unknown",
  "authored",
  "github",
  "skills_sh",
];

const SKILL_VERSION_STATES: readonly CosmosSkillVersionState[] = [
  "unknown",
  "draft",
  "pending_review",
  "approved",
  "rejected",
  "superseded",
];

const SKILL_CHECK_STATUSES: readonly string[] = ["unknown", "pass", "warn", "fail"];

const EVENT_SOURCE_TYPE_BY_CODE: Readonly<Record<number, Exclude<CosmosEventSourceType, "unknown">>> =
  Object.fromEntries(
    Object.entries(COSMOS_EVENT_SOURCE_TYPE_CODE).map(([name, code]) => [
      code,
      name as Exclude<CosmosEventSourceType, "unknown">,
    ]),
  );

// Matches vendor kAs string enum plus camel-less azuredevops alias.
const EVENT_SOURCE_TYPE_BY_NAME: Readonly<Record<string, Exclude<CosmosEventSourceType, "unknown">>> = {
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

// --- Cloud Skills ---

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
    resourceVersion: asNumber(obj.resource_version),
    updatedAt: asString(obj.updated_at),
  };
}

function parseSkillMutationResult(
  data: JsonRecord,
  action: string,
  endpoint: string,
): { skill: CosmosSkill; version?: CosmosSkillVersion } {
  if (!isRecord(data.skill)) {
    throw makeInvalidResponseError(
      `Cosmos ${action} response omitted skill (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return {
    skill: parseSkill(data.skill),
    ...(isRecord(data.version) ? { version: parseSkillVersion(data.version) } : {}),
  };
}

function validateSkillFiles(files: readonly CosmosSkillFile[], endpoint: string): Array<{ path: string; content: string }> {
  if (!Array.isArray(files) || files.length === 0) {
    throw makeInputError("Invalid files: must be a non-empty array of { path, content }.", endpoint);
  }
  return files.map((file, idx) => {
    if (!isRecord(file) || typeof file.path !== "string" || file.path.trim().length === 0 || typeof file.content !== "string") {
      throw makeInputError(`Invalid files[${idx}]: requires non-empty path and string content.`, endpoint);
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
  const trimmedIds = hasArray ? spaceIds.map((id) => (typeof id === "string" ? id.trim() : "")) : [];
  if (hasArray && trimmedIds.some((id) => id.length === 0)) {
    throw makeInputError("Invalid spaceIds: every entry must be a non-empty string.", endpoint);
  }
  const hasSpaces = trimmedIds.length > 0;
  if (wantsAll === hasSpaces) {
    throw makeInputError("Specify exactly one of allSpaces: true or a non-empty spaceIds list.", endpoint);
  }
  return { space_ids: wantsAll ? [] : trimmedIds, all_spaces: wantsAll };
}

export async function listSkills(
  transport: CosmosTransport,
  params?: ListSkillsParams,
): Promise<CosmosListSkillsResult> {
  try {
    const data = await transport.postJson(
      "/cloud-agents/skills/list",
      { query: params?.query ?? "", space_id: params?.spaceId ?? "" },
      { maxRetries: MAX_READ_RETRIES, signal: params?.signal },
    );
    return { skills: Array.isArray(data.skills) ? data.skills.map(parseSkill) : [] };
  } catch (err) {
    if (isOptionalUnavailable(err)) return { skills: [], unavailable: true };
    throw err;
  }
}

export async function getSkill(
  transport: CosmosTransport,
  skillId: string,
  signal?: AbortSignal,
): Promise<CosmosSkillDetail> {
  const endpoint = "/cloud-agents/skills/get";
  const data = await transport.postJson(
    endpoint,
    { skill_id: skillId },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  const rawSkill = requireEntityRecord(data.skill, "skill_id", skillId, "skill", endpoint);
  return {
    skill: parseSkill(rawSkill),
    ...(isRecord(data.current) ? { current: parseSkillVersion(data.current) } : {}),
    versions: Array.isArray(data.versions) ? data.versions.map(parseSkillVersion) : [],
  };
}

// Non-idempotent mutation: zero automatic retries.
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
  return parseSkillMutationResult(data, "create skill", endpoint);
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

// Non-idempotent mutation: zero automatic retries; vendor 190s timeout.
export async function previewSkillImport(
  transport: CosmosTransport,
  source: string,
  signal?: AbortSignal,
): Promise<CosmosSkillImportPreview> {
  const endpoint = "/cloud-agents/skills/preview-import";
  const trimmedSource = nonEmptyString(source);
  if (!trimmedSource) {
    throw makeInputError("Invalid source: must be a non-empty string.", endpoint);
  }
  if (hasDisallowedSourceUserinfo(trimmedSource)) {
    throw makeInputError("Invalid source: URL userinfo credentials are not allowed.", endpoint);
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

// Non-idempotent mutation: zero automatic retries; vendor 190s timeout.
export async function importSkills(
  transport: CosmosTransport,
  params: ImportSkillsParams,
): Promise<CosmosSkillImportResult> {
  const endpoint = "/cloud-agents/skills/import";
  const trimmedSource = nonEmptyString(params.source);
  if (!trimmedSource) {
    throw makeInputError("Invalid source: must be a non-empty string.", endpoint);
  }
  if (hasDisallowedSourceUserinfo(trimmedSource)) {
    throw makeInputError("Invalid source: URL userinfo credentials are not allowed.", endpoint);
  }
  if (!Array.isArray(params.paths) || params.paths.length === 0 || params.paths.some((p) => typeof p !== "string" || p.trim().length === 0)) {
    throw makeInputError("Invalid paths: must be a non-empty array of non-empty strings.", endpoint);
  }
  const scope = validateSkillSpaceScope(params.spaceIds, params.allSpaces, endpoint);
  const data = await transport.postJson(
    endpoint,
    {
      source: trimmedSource,
      paths: [...params.paths],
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

// Non-idempotent mutation: zero automatic retries.
export async function proposeSkillVersion(
  transport: CosmosTransport,
  params: ProposeSkillVersionParams,
): Promise<{ skill: CosmosSkill; version?: CosmosSkillVersion }> {
  const endpoint = "/cloud-agents/skills/propose-version";
  const files = validateSkillFiles(params.files, endpoint);
  const body: JsonRecord = {
    skill_id: params.skillId,
    files,
    change_note: params.changeNote ?? "",
    ...(params.expectedResourceVersion !== undefined
      ? { expected_resource_version: params.expectedResourceVersion }
      : {}),
  };
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  return parseSkillMutationResult(data, "propose skill version", endpoint);
}

// --- Cloud Triggers (Event Sources) ---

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
    throw makeInputError(`Invalid or unknown eventSourceType: ${String(type)}`, endpoint);
  }
  return COSMOS_EVENT_SOURCE_TYPE_CODE[type];
}

function assertNoReservedTopLevelKeys(config: JsonRecord, endpoint: string): void {
  for (const key of Object.keys(config)) {
    if (PROTOTYPE_KEYS.has(key) || RESERVED_EVENT_SOURCE_KEYS.has(canonicalizeKey(key))) {
      throw makeInputError(`Disallowed reserved event source key: ${key}`, endpoint);
    }
  }
}

function assertSafeConfigPatch(value: unknown, endpoint: string, path = "configPatch"): void {
  if (typeof value === "string" && REDACTION_MARKER_RE.test(value)) {
    throw makeInputError(`Refusing redaction marker placeholder at ${path} to protect hidden secrets.`, endpoint);
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertSafeConfigPatch(value[i], endpoint, `${path}[${i}]`);
    }
    return;
  }
  if (!isRecord(value)) return;
  for (const [key, val] of Object.entries(value)) {
    if (PROTOTYPE_KEYS.has(key)) {
      throw makeInputError(`Disallowed prototype key "${key}" at ${path}.${key}`, endpoint);
    }
    assertSafeConfigPatch(val, endpoint, `${path}.${key}`);
  }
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

function deepMergeRecords(base: JsonRecord, patch: JsonRecord): JsonRecord {
  const entries = new Map<string, unknown>(Object.entries(base));
  const canonicalToKey = new Map<string, string>();
  for (const key of entries.keys()) {
    canonicalToKey.set(canonicalizeKey(key), key);
  }
  for (const [key, patchVal] of Object.entries(patch)) {
    const canon = canonicalizeKey(key);
    const targetKey = entries.has(key) ? key : (canonicalToKey.get(canon) ?? key);
    const baseVal = entries.get(targetKey);
    entries.set(
      targetKey,
      isRecord(baseVal) && isRecord(patchVal) ? deepMergeRecords(baseVal, patchVal) : cloneJsonValue(patchVal),
    );
    canonicalToKey.set(canon, targetKey);
  }
  return Object.fromEntries(entries);
}

function parseEventSourceJsonObject(rawJson: unknown, endpoint: string): JsonRecord {
  if (typeof rawJson !== "string" || rawJson.trim().length === 0) {
    throw makeInvalidResponseError(`Cosmos event source response omitted event_source_json (${endpoint}).`, 502, endpoint);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw makeInvalidResponseError(`Cosmos event source response contained invalid JSON (${endpoint}).`, 502, endpoint);
  }
  if (!isRecord(parsed)) {
    throw makeInvalidResponseError(`Cosmos event source JSON was not an object (${endpoint}).`, 502, endpoint);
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
    active: typeof raw.active === "boolean" ? raw.active : true,
    resourceVersion: parseProtoInt64(raw.resource_version ?? raw.resourceVersion),
    slug: asString(raw.slug),
    config: redactCosmosSecretObject(rawTypeConfig, MAX_REDACT_DEPTH, isRedactedOutputKey) as JsonRecord,
  };
}

export async function listEventSources(
  transport: CosmosTransport,
  signal?: AbortSignal,
): Promise<CosmosListEventSourcesResult> {
  const endpoint = "/cloud-triggers/event-sources/list";
  try {
    const data = await transport.postJson(endpoint, {}, { maxRetries: MAX_READ_RETRIES, signal });
    const rawJson = typeof data.event_sources_json === "string" && data.event_sources_json.trim().length > 0
      ? data.event_sources_json
      : "[]";
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      throw makeInvalidResponseError(`Cosmos event sources list contained invalid JSON (${endpoint}).`, 502, endpoint);
    }
    if (!Array.isArray(parsed)) {
      throw makeInvalidResponseError(`Cosmos event sources list JSON was not an array (${endpoint}).`, 502, endpoint);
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

export async function getEventSource(
  transport: CosmosTransport,
  eventSourceId: string,
  signal?: AbortSignal,
): Promise<CosmosEventSource> {
  const endpoint = "/cloud-triggers/event-sources/get";
  const data = await transport.postJson(
    endpoint,
    { event_source_id: eventSourceId },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  const rawSource = parseEventSourceJsonObject(data.event_source_json, endpoint);
  requireResponseId(rawSource.event_source_id ?? rawSource.eventSourceId, eventSourceId, "event source", endpoint);
  return parseEventSource(rawSource);
}

// Non-idempotent mutation: zero automatic retries.
export async function createEventSource(
  transport: CosmosTransport,
  params: CreateEventSourceParams,
): Promise<CosmosEventSource> {
  const endpoint = "/cloud-triggers/event-sources/create";
  const name = validateSingleLineName(params.name, "name", endpoint);
  const typeCode = eventSourceTypeToCode(params.eventSourceType, endpoint);
  if (!isRecord(params.config)) {
    throw makeInputError("Invalid config: expected a plain object.", endpoint);
  }
  assertNoReservedTopLevelKeys(params.config, endpoint);
  const payload = {
    ...(cloneJsonValue(params.config) as JsonRecord),
    name,
    event_source_type: typeCode,
  };
  const body: JsonRecord = {
    ...(params.desiredSlug ? { desired_slug: params.desiredSlug } : {}),
    event_source_json: JSON.stringify(payload),
  };
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  const createdRaw = parseEventSourceJsonObject(data.event_source_json, endpoint);
  requireResponseId(createdRaw.event_source_id ?? createdRaw.eventSourceId, undefined, "event source", endpoint);
  return parseEventSource(createdRaw);
}

// Non-idempotent mutation: zero automatic retries; raw read-modify-write preserves hidden secrets.
export async function patchEventSource(
  transport: CosmosTransport,
  params: CosmosEventSourcePatch,
): Promise<CosmosEventSource> {
  const getEndpoint = "/cloud-triggers/event-sources/get";
  const updateEndpoint = "/cloud-triggers/event-sources/update";
  const resolvedNameInput = params.name !== undefined ? validateSingleLineName(params.name, "name", updateEndpoint) : undefined;
  if (params.configPatch !== undefined) {
    if (!isRecord(params.configPatch)) {
      throw makeInputError("Invalid configPatch: expected a plain object.", updateEndpoint);
    }
    assertNoReservedTopLevelKeys(params.configPatch, updateEndpoint);
    assertSafeConfigPatch(params.configPatch, updateEndpoint);
    for (const key of Object.keys(params.configPatch)) {
      if (!EVENT_SOURCE_TYPE_CONFIG_KEY_RE.test(key)) {
        throw makeInputError(
          `Unrecognized top-level event source config key: ${key} (expected key ending in _config or Config).`,
          updateEndpoint,
        );
      }
    }
  }

  const getData = await transport.postJson(
    getEndpoint,
    { event_source_id: params.eventSourceId },
    { maxRetries: MAX_READ_RETRIES, signal: params.signal },
  );
  const rawSource = parseEventSourceJsonObject(getData.event_source_json, getEndpoint);
  requireResponseId(rawSource.event_source_id ?? rawSource.eventSourceId, params.eventSourceId, "event source", getEndpoint);
  const currentVersion = parseProtoInt64(rawSource.resource_version ?? rawSource.resourceVersion);
  if (currentVersion === undefined || currentVersion !== params.expectedResourceVersion) {
    throw makeConflictError(
      `Event source ${params.eventSourceId} resource_version mismatch (expected ${params.expectedResourceVersion}, actual ${currentVersion ?? "missing"}).`,
      updateEndpoint,
      true,
    );
  }
  const sourceType = normalizeEventSourceType(rawSource.event_source_type ?? rawSource.eventSourceType);
  const typeCode = eventSourceTypeToCode(sourceType, updateEndpoint);
  const resolvedName = resolvedNameInput ?? asRawString(rawSource.name) ?? params.eventSourceId;
  const resolvedActive = params.active !== undefined
    ? params.active
    : typeof rawSource.active === "boolean"
      ? rawSource.active
      : true;
  const rawTypeConfig = extractEventSourceTypeConfig(rawSource);
  const mergedTypeConfig = params.configPatch
    ? deepMergeRecords(rawTypeConfig, extractEventSourceTypeConfig(params.configPatch))
    : rawTypeConfig;

  const payload: JsonRecord = {
    ...mergedTypeConfig,
    event_source_id: params.eventSourceId,
    name: resolvedName,
    event_source_type: typeCode,
    active: resolvedActive,
  };
  const data = await transport.postJson(
    updateEndpoint,
    {
      expected_resource_version: params.expectedResourceVersion,
      event_source_json: JSON.stringify(payload),
    },
    { maxRetries: 0, signal: params.signal },
  );
  const updatedRaw = parseEventSourceJsonObject(data.event_source_json, updateEndpoint);
  requireResponseId(updatedRaw.event_source_id ?? updatedRaw.eventSourceId, params.eventSourceId, "event source", updateEndpoint);
  return parseEventSource(updatedRaw);
}

// Non-idempotent mutation: zero automatic retries.
export async function deleteEventSources(
  transport: CosmosTransport,
  eventSourceIds: readonly string[],
  signal?: AbortSignal,
): Promise<{ success: boolean; deletedIds: string[]; failedIds: string[] }> {
  const endpoint = "/cloud-triggers/event-sources/delete";
  if (!Array.isArray(eventSourceIds) || eventSourceIds.length === 0 || eventSourceIds.some((id) => typeof id !== "string" || id.trim().length === 0)) {
    throw makeInputError("Invalid eventSourceIds: must be a non-empty array of non-empty IDs.", endpoint);
  }
  const data = await transport.postJson(
    endpoint,
    { event_source_ids: [...eventSourceIds] },
    { maxRetries: 0, signal },
  );
  const deletedIds = asStringArray(data.deleted_event_source_ids);
  const failedIds = asStringArray(data.failed_event_source_ids);
  return { success: data.success !== false && failedIds.length === 0, deletedIds, failedIds };
}

// --- Cloud Events ---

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

export async function listEvents(
  transport: CosmosTransport,
  params?: ListEventsParams,
): Promise<CosmosListEventsResult> {
  const body: JsonRecord = {};
  if (params?.limit !== undefined) body.limit = params.limit;
  if (params?.pageToken) body.page_token = params.pageToken;
  if (params?.source) body.source = params.source;
  if (params?.eventType) body.event_type = params.eventType;
  if (params?.since) body.since = params.since;
  if (params?.until) body.until = params.until;
  if (params?.filterPayload) body.filter_payload = params.filterPayload;
  try {
    const data = await transport.postJson(
      "/cloud-events/events/list",
      body,
      { maxRetries: MAX_READ_RETRIES, signal: params?.signal },
    );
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
