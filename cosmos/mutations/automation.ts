/**
 * @module cosmos/mutations/automation
 * Shared mutation specifications for Cosmos skills, triggers, workflows,
 * webhooks, and integration actions.
 *
 * Layer boundary: acyclic; never imports `cosmos/tools/*`, `cosmos/tools.ts`,
 * `cosmos/ui*.ts`, `cosmos/client.ts`, or `@oh-my-pi/*`.
 */

import {
  CosmosApiError,
  MAX_REDACT_DEPTH,
  canonicalizeKey,
  isPlainObject,
  isRedactedOutputKey,
  isSecretLikeKey,
  redactCosmosSecretObject,
  requireNonNegativeSafeInt,
  type CosmosTransport,
} from "../client-core.ts";
import {
  MAX_WEBHOOK_CAPTURED_HEADERS,
  MAX_WEBHOOK_HEADER_NAME_CHARS,
  RESERVED_WORKFLOW_KEYS,
  assertCapturedHeadersAllowed,
  createWebhook,
  createWorkflow,
  findAdvertisedIntegrationAction,
  getWebhook,
  getWorkflow,
  invokeIntegrationAction,
  listIntegrations,
  updateWebhook,
  updateWorkflow,
} from "../client/automation.ts";
import { getExpert } from "../client/experts.ts";
import {
  createEventSource,
  createSkill,
  getEventSource,
  getSkill,
  importSkills,
  patchEventSource,
  previewSkillImport,
  proposeSkillVersion,
} from "../client/skills-triggers.ts";
import { cleanOneLine, type ApprovalPromptField } from "../format.ts";
import {
  MAX_AGENT_NAME_CHARS,
  assertAllowedKeys,
  assertNoRedactionOrSecretPlaceholders,
  boundedUrl,
  readOptionalBoolean,
  readOptionalString,
  validateOptionalId,
  validateRequiredId,
  validateSingleLineInput,
} from "../tools-shared.ts";
import {
  COSMOS_EVENT_SOURCE_TYPE_CODE,
  COSMOS_WEBHOOK_TYPES,
  type CosmosEventSource,
  type CosmosEventSourceType,
  type CosmosSkill,
  type CosmosSkillFile,
  type CosmosSkillImportCandidate,
  type CosmosSkillImportPreview,
  type CosmosSkillImportResult,
  type CosmosSkillVersion,
  type CosmosWebhook,
  type CosmosWebhookType,
  type CosmosWorkflow,
  type CreatableCosmosWebhookType,
  type CreateWebhookResult,
  type InvokeIntegrationActionResult,
} from "../types.ts";
import {
  buildExpertLaunchDisclosureFields,
  cancelledMutation,
  preparedMutation,
  type CosmosMutationSpec,
  type MutationPrepareOutcome,
  type PreparedCosmosMutation,
  type TuiOnlyMutationSpec,
} from "./types.ts";

/** Raw parameter envelope validated inside `manageSkillsMutationSpec.prepare`. */
export interface ManageSkillsInput {
  readonly params: Record<string, unknown>;
}

export type ManageSkillsResult =
  | {
      readonly action: "create";
      readonly skill: CosmosSkill;
      readonly version?: CosmosSkillVersion;
    }
  | { readonly action: "preview_import"; readonly preview: CosmosSkillImportPreview }
  | { readonly action: "import"; readonly result: CosmosSkillImportResult }
  | {
      readonly action: "propose_version";
      readonly skill: CosmosSkill;
      readonly version?: CosmosSkillVersion;
    };

/** Raw parameter envelope validated inside `manageTriggersMutationSpec.prepare` (non-secret allowlist). */
export interface ManageTriggersInput {
  readonly params: Record<string, unknown>;
}

export type ManageTriggersResult =
  | { readonly action: "create_event_source"; readonly eventSource: CosmosEventSource }
  | { readonly action: "patch_event_source"; readonly eventSource: CosmosEventSource }
  | { readonly action: "create_workflow"; readonly workflow: CosmosWorkflow }
  | { readonly action: "update_workflow"; readonly workflow: CosmosWorkflow };

/** Input validated inside {@link createEventSourceTuiMutationSpec} for interactive TUI event source creation. */
export interface CreateEventSourceTuiInput {
  readonly name: string;
  readonly eventSourceType: CosmosEventSourceType;
  readonly desiredSlug?: string;
  readonly config: Record<string, unknown>;
}

/** Input validated inside {@link patchEventSourceTuiMutationSpec} for interactive TUI event source updates. */
export interface PatchEventSourceTuiInput {
  readonly eventSourceId: string;
  readonly expectedResourceVersion: number;
  readonly name?: string;
  readonly active?: boolean;
  readonly configPatch?: Record<string, unknown>;
}

/** Raw parameter envelope for `manageWebhookMutationSpec`; `canShowSecret` gates one-time secret display in interactive TUI flows. */
export interface ManageWebhookInput {
  readonly params: Record<string, unknown>;
  readonly canShowSecret?: () => boolean;
}

export type ManageWebhookResult =
  | { readonly action: "create"; readonly result: CreateWebhookResult }
  | { readonly action: "update"; readonly webhook: CosmosWebhook };

/** Raw parameter envelope validated inside `invokeIntegrationMutationSpec.prepare` (`disconnect` is blocked). */
export interface InvokeIntegrationInput {
  readonly params: Record<string, unknown>;
}

/** Result returned by `invokeIntegrationMutationSpec` for an advertised integration action. */
export interface InvokeIntegrationResult {
  readonly integrationId: string;
  readonly kind: string;
  readonly result: InvokeIntegrationActionResult;
}

/** Known non-`unknown` event source type names derived from {@link COSMOS_EVENT_SOURCE_TYPE_CODE}. */
export const KNOWN_EVENT_SOURCE_TYPES = Object.keys(COSMOS_EVENT_SOURCE_TYPE_CODE) as Array<
  Exclude<CosmosEventSourceType, "unknown">
>;
const KNOWN_EVENT_SOURCE_TYPE_SET: ReadonlySet<string> = new Set(KNOWN_EVENT_SOURCE_TYPES);

const STANDARD_EVENT_SOURCE_FIELDS: ReadonlySet<string> = new Set(["event_type", "filter_payload"]);
const EVENT_SOURCE_CONFIG_ALLOWLIST: Readonly<
  Record<
    Exclude<CosmosEventSourceType, "unknown">,
    { topKey: string; fields: ReadonlySet<string>; requiredField?: string }
  >
> = {
  slack: { topKey: "slack_config", fields: new Set(["event_type", "filter_payload", "filter"]) },
  github: { topKey: "github_config", fields: STANDARD_EVENT_SOURCE_FIELDS },
  linear: { topKey: "linear_config", fields: STANDARD_EVENT_SOURCE_FIELDS },
  webhook: {
    topKey: "webhook_config",
    fields: new Set(["webhook_id", "filter_payload", "header_filter"]),
    requiredField: "webhook_id",
  },
  scheduled: {
    topKey: "scheduled_config",
    fields: new Set(["cron_expression", "timezone"]),
    requiredField: "cron_expression",
  },
  pagerduty: { topKey: "pagerduty_config", fields: STANDARD_EVENT_SOURCE_FIELDS },
  jira: { topKey: "jira_config", fields: STANDARD_EVENT_SOURCE_FIELDS },
  confluence: { topKey: "confluence_config", fields: STANDARD_EVENT_SOURCE_FIELDS },
  gitlab: { topKey: "gitlab_config", fields: STANDARD_EVENT_SOURCE_FIELDS },
  teams: { topKey: "teams_config", fields: STANDARD_EVENT_SOURCE_FIELDS },
  azure_devops: { topKey: "azure_devops_config", fields: STANDARD_EVENT_SOURCE_FIELDS },
};

const SKILL_CREATE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "files",
  "changeNote",
  "spaceIds",
  "allSpaces",
]);
const SKILL_PREVIEW_IMPORT_ALLOWED_KEYS: ReadonlySet<string> = new Set(["action", "source"]);
const SKILL_IMPORT_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "source",
  "paths",
  "spaceIds",
  "allSpaces",
]);
const SKILL_PROPOSE_VERSION_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "skillId",
  "files",
  "changeNote",
  "expectedResourceVersion",
]);
const SKILL_FILE_ALLOWED_KEYS: ReadonlySet<string> = new Set(["path", "content"]);

const TRIGGER_CREATE_EVENT_SOURCE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "name",
  "eventSourceType",
  "desiredSlug",
  "config",
]);
const TRIGGER_PATCH_EVENT_SOURCE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "eventSourceId",
  "expectedResourceVersion",
  "name",
  "active",
  "configPatch",
]);
const TRIGGER_CREATE_WORKFLOW_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "eventSourceId",
  "name",
  "expertId",
  "enabled",
  "description",
  "desiredSlug",
  "eventFilter",
  "overrideAutoCleanupOnIdle",
  "initialInstructions",
  "actorUserId",
  "perMinuteCreateAgentLimit",
]);
const TRIGGER_UPDATE_WORKFLOW_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "workflowId",
  "expectedResourceVersion",
  "name",
  "enabled",
  "overrideAutoCleanupOnIdle",
  "initialInstructions",
  "actorUserId",
  "perMinuteCreateAgentLimit",
]);

const WEBHOOK_CREATE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "type",
  "description",
  "capturedHeaders",
]);
const WEBHOOK_UPDATE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "webhookId",
  "description",
  "capturedHeaders",
]);

function assertNoSecretLikeKeys(value: unknown, path: string): void {
  if (typeof value !== "object" || value === null) return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoSecretLikeKeys(value[i], `${path}[${i}]`);
    }
    return;
  }
  for (const [key, entry] of Object.entries(value)) {
    if (isSecretLikeKey(key)) {
      throw new Error(
        `Secret-like config field "${cleanOneLine(key, key, 80)}" is not allowed via LLM tools at ${path}; configure secrets in the interactive TUI.`,
      );
    }
    assertNoSecretLikeKeys(entry, `${path}.${key}`);
  }
}

const EVENT_SOURCE_TOP_KEY_RE = /^[a-zA-Z0-9_]+(?:_config|Config)$/;

function validateTuiEventSourceConfig(raw: unknown, fieldName: string): Record<string, unknown> {
  if (!isPlainObject(raw)) {
    throw new Error(`Invalid ${fieldName}: expected a plain object.`);
  }
  assertNoRedactionOrSecretPlaceholders(raw, fieldName);
  return raw;
}

function getInvalidTuiConfigWrapperMessage(
  config: Record<string, unknown>,
  eventSourceType: CosmosEventSourceType,
): string | undefined {
  const keys = Object.keys(config);
  if (keys.length === 0) return undefined;
  const expectedWrapper =
    eventSourceType !== "unknown"
      ? EVENT_SOURCE_CONFIG_ALLOWLIST[eventSourceType].topKey
      : "<type>_config";
  for (const key of keys) {
    if (!EVENT_SOURCE_TOP_KEY_RE.test(key)) {
      return `Invalid event source config: top-level keys must use the ${expectedWrapper} wrapper (ending in _config or Config).`;
    }
  }
  return undefined;
}

function assertCleanTriggerObject(raw: unknown, fieldName: string): Record<string, unknown> {
  const record = validateTuiEventSourceConfig(raw, fieldName);
  assertNoSecretLikeKeys(record, fieldName);
  return record;
}

function validateEventSourceConfig(
  raw: unknown,
  eventSourceType: CosmosEventSourceType,
  fieldName: string,
  mode: "create" | "patch",
): Record<string, unknown> {
  if (
    eventSourceType === "unknown" ||
    !Object.hasOwn(EVENT_SOURCE_CONFIG_ALLOWLIST, eventSourceType)
  ) {
    throw new Error(
      `Unsupported eventSourceType "${cleanOneLine(eventSourceType, "unknown", 40)}" for ${fieldName}.`,
    );
  }
  if (mode === "create" && eventSourceType === "pagerduty") {
    throw new Error(
      "PagerDuty event sources require a routing_key secret and must be created via /cosmos triggers in the interactive TUI.",
    );
  }
  const rule = EVENT_SOURCE_CONFIG_ALLOWLIST[eventSourceType];
  const record = assertCleanTriggerObject(raw, fieldName);
  const keys = Object.keys(record);
  if (keys.length === 0) {
    throw new Error(`Invalid ${fieldName}: must specify "${rule.topKey}".`);
  }
  for (const key of keys) {
    if (key !== rule.topKey) {
      throw new Error(
        `Invalid ${fieldName}: unexpected top-level key "${cleanOneLine(key, key, 80)}" for eventSourceType "${eventSourceType}" (expected only "${rule.topKey}").`,
      );
    }
  }
  const section = record[rule.topKey];
  if (!isPlainObject(section)) {
    throw new Error(`Invalid ${fieldName}.${rule.topKey}: expected a plain object.`);
  }
  validateEventSourceSection(section, rule, eventSourceType, fieldName, mode);
  return record;
}

function validateEventSourceSection(
  section: Record<string, unknown>,
  rule: { topKey: string; fields: ReadonlySet<string>; requiredField?: string },
  eventSourceType: CosmosEventSourceType,
  fieldName: string,
  mode: "create" | "patch",
): void {
  if (mode === "patch" && Object.keys(section).length === 0) {
    throw new Error(`Invalid ${fieldName}.${rule.topKey}: patch section must not be empty.`);
  }
  for (const [subKey, subVal] of Object.entries(section)) {
    if (!rule.fields.has(subKey)) {
      throw new Error(
        `Invalid ${fieldName}.${rule.topKey}: disallowed field "${cleanOneLine(subKey, subKey, 80)}" for eventSourceType "${eventSourceType}".`,
      );
    }
    if (typeof subVal !== "string") {
      throw new Error(`Invalid ${fieldName}.${rule.topKey}.${subKey}: expected a string.`);
    }
  }
  if (rule.requiredField === undefined) return;
  const hasRequired = Object.hasOwn(section, rule.requiredField);
  if (mode === "create" && !hasRequired) {
    throw new Error(
      `Invalid ${fieldName}.${rule.topKey}.${rule.requiredField}: required non-blank string.`,
    );
  }
  const reqVal = section[rule.requiredField];
  if (hasRequired && (typeof reqVal !== "string" || reqVal.trim().length === 0)) {
    throw new Error(
      `Invalid ${fieldName}.${rule.topKey}.${rule.requiredField}: must be a non-blank string.`,
    );
  }
}

function validateEventFilter(raw: unknown): Record<string, unknown> | undefined {
  if (raw === undefined) return undefined;
  const record = assertCleanTriggerObject(raw, "eventFilter");
  for (const key of Object.keys(record)) {
    if (RESERVED_WORKFLOW_KEYS.has(canonicalizeKey(key))) {
      throw new Error(
        `Invalid eventFilter: forbidden top-level key "${cleanOneLine(key, key, 80)}".`,
      );
    }
  }
  return record;
}

function validateSkillFiles(raw: unknown): CosmosSkillFile[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error("Invalid files: expected a non-empty array of { path, content } objects.");
  }
  return raw.map((entry, idx) => {
    if (!isPlainObject(entry)) {
      throw new Error(`Invalid files[${idx}]: expected a plain object.`);
    }
    assertAllowedKeys(entry, SKILL_FILE_ALLOWED_KEYS, `files[${idx}]`);
    const path = validateRequiredId(entry.path, `files[${idx}].path`);
    if (typeof entry.content !== "string") {
      throw new Error(`Invalid files[${idx}].content: expected a string.`);
    }
    return { path, content: entry.content };
  });
}

function validateSpaceScope(params: Record<string, unknown>): {
  spaceIds?: string[];
  allSpaces?: boolean;
} {
  const allSpaces = readOptionalBoolean(params, "allSpaces");
  let spaceIds: string[] | undefined;
  if (params.spaceIds !== undefined) {
    if (!Array.isArray(params.spaceIds)) {
      throw new Error("Invalid spaceIds: expected an array of strings.");
    }
    spaceIds = params.spaceIds.map((item, idx) => validateRequiredId(item, `spaceIds[${idx}]`));
  }
  const hasSpaces = spaceIds !== undefined && spaceIds.length > 0;
  const wantsAll = allSpaces === true;
  if (wantsAll === hasSpaces) {
    throw new Error("Specify exactly one of allSpaces: true or a non-empty spaceIds list.");
  }
  return wantsAll ? { allSpaces: true } : { spaceIds };
}

function validateStringArray(raw: unknown, fieldName: string, maxItemChars?: number): string[] {
  if (!Array.isArray(raw)) {
    throw new Error(`Invalid ${fieldName}: expected an array of strings.`);
  }
  return raw.map((item, idx) =>
    validateSingleLineInput(item, `${fieldName}[${idx}]`, {
      required: true,
      ...(maxItemChars !== undefined ? { maxLength: maxItemChars } : {}),
    }),
  );
}

function validateEventSourceType(raw: unknown): Exclude<CosmosEventSourceType, "unknown"> {
  if (typeof raw !== "string" || !KNOWN_EVENT_SOURCE_TYPE_SET.has(raw)) {
    throw new Error(
      `Invalid eventSourceType: expected one of ${KNOWN_EVENT_SOURCE_TYPES.join(", ")}.`,
    );
  }
  return raw as Exclude<CosmosEventSourceType, "unknown">;
}

/** Validates a webhook type name against {@link COSMOS_WEBHOOK_TYPES}, optionally requiring API creatability. */
export function validateWebhookType(raw: unknown, requireCreatable: boolean): CosmosWebhookType {
  if (typeof raw !== "string") {
    throw new Error("Invalid webhook type.");
  }
  const entry = COSMOS_WEBHOOK_TYPES.find((item) => item.name === raw);
  if (!entry) {
    throw new Error("Invalid webhook type.");
  }
  if (requireCreatable && !entry.creatable) {
    throw new Error(`Webhook type "${cleanOneLine(raw, raw, 40)}" cannot be created via the API.`);
  }
  return entry.name;
}

function buildSkillFileDisclosureFields(files: readonly CosmosSkillFile[]): ApprovalPromptField[] {
  return [
    { label: "File Paths", value: "", kind: "json", json: files.map((file) => file.path) },
    ...files.map((file): ApprovalPromptField => ({
      label: `File Content: ${cleanOneLine(file.path, "(unnamed)", 120)}`,
      value: file.content,
      kind: "payload",
    })),
  ];
}

function formatBooleanTransition(current: boolean | undefined, next: boolean): string {
  return `${current === undefined ? "unknown" : String(current)} → ${String(next)}`;
}

function buildScopeFields(scope: {
  spaceIds?: string[];
  allSpaces?: boolean;
}): ApprovalPromptField[] {
  return scope.allSpaces
    ? [{ label: "Scope", value: "ALL SPACES (org-wide visibility)" }]
    : [{ label: "Space IDs", value: "", kind: "json", json: scope.spaceIds }];
}

function prepareCreateSkill(
  params: Record<string, unknown>,
  transport: CosmosTransport,
): MutationPrepareOutcome<PreparedCosmosMutation<ManageSkillsResult>> {
  assertAllowedKeys(params, SKILL_CREATE_ALLOWED_KEYS, "params");
  const files = validateSkillFiles(params.files);
  const changeNote = readOptionalString(params, "changeNote");
  const scope = validateSpaceScope(params);
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "create", exact: true },
    ...buildScopeFields(scope),
    ...(changeNote !== undefined
      ? [{ label: "Change Note", value: changeNote, kind: "payload" as const }]
      : []),
    ...buildSkillFileDisclosureFields(files),
  ];
  return preparedMutation({
    prompt: { actionLabel: "Create Cosmos Skill", fields },
    ambiguousNote: "the skill may already have been created",
    dispatch: async (_freshSettings, opSignal) => {
      const res = await createSkill(transport, {
        files,
        changeNote,
        spaceIds: scope.spaceIds,
        allSpaces: scope.allSpaces,
        signal: opSignal,
      });
      return {
        action: "create",
        skill: res.skill,
        ...(res.version ? { version: res.version } : {}),
      };
    },
  });
}

function preparePreviewSkillImport(
  params: Record<string, unknown>,
  transport: CosmosTransport,
): MutationPrepareOutcome<PreparedCosmosMutation<ManageSkillsResult>> {
  assertAllowedKeys(params, SKILL_PREVIEW_IMPORT_ALLOWED_KEYS, "params");
  const source = validateRequiredId(params.source, "source");
  return preparedMutation({
    prompt: {
      actionLabel: "Preview Cosmos Skill Import",
      fields: [
        { label: "Action", value: "preview_import", exact: true },
        { label: "Source", value: source, exact: true },
      ],
    },
    ambiguousNote: "preview request did not complete",
    dispatch: async (_freshSettings, opSignal) => ({
      action: "preview_import",
      preview: await previewSkillImport(transport, source, opSignal),
    }),
  });
}

function summarizeImportCandidate(candidate: CosmosSkillImportCandidate) {
  return {
    path: candidate.path,
    name: candidate.name,
    fileCount: candidate.fileCount,
    ...(candidate.existingSkillId ? { existingSkillId: candidate.existingSkillId } : {}),
    audits: candidate.audits.map((audit) => ({
      name: audit.name,
      status: audit.status,
      ...(audit.message !== undefined ? { message: audit.message } : {}),
    })),
  };
}

async function prepareImportSkills(
  params: Record<string, unknown>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<ManageSkillsResult>>> {
  assertAllowedKeys(params, SKILL_IMPORT_ALLOWED_KEYS, "params");
  const source = validateRequiredId(params.source, "source");
  const paths = validateStringArray(params.paths, "paths");
  if (paths.length === 0) {
    throw new Error("Invalid paths: must be a non-empty array of strings.");
  }
  const scope = validateSpaceScope(params);
  const preview = await previewSkillImport(transport, source, signal);
  const byPath = new Map(preview.candidates.map((c) => [c.path, c]));
  const missing = paths.filter((p) => !byPath.has(p));
  if (missing.length > 0) {
    return cancelledMutation(
      `Requested skill path(s) not found in import preview for ${cleanOneLine(source)}: ${missing.map((p) => cleanOneLine(p)).join(", ")}. Run preview_import first to inspect available candidates.`,
    );
  }
  const selected = paths
    .map((p) => byPath.get(p))
    .filter((c): c is CosmosSkillImportCandidate => c !== undefined);
  const overwrites = selected
    .filter((c) => c.existingSkillId !== undefined && c.existingSkillId.length > 0)
    .map((c) => ({ path: c.path, existingSkillId: c.existingSkillId ?? "" }));
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "import", exact: true },
    { label: "Source", value: source, exact: true },
    ...(preview.repo ? [{ label: "Repo", value: preview.repo, exact: true }] : []),
    ...(preview.ref ? [{ label: "Ref", value: preview.ref, exact: true }] : []),
    { label: "Commit SHA", value: preview.commitSha || "(missing)", exact: true },
    { label: "Paths", value: "", kind: "json", json: paths },
    { label: "Candidates", value: "", kind: "json", json: selected.map(summarizeImportCandidate) },
    ...(overwrites.length > 0
      ? [{ label: "Existing Skill Overwrites", value: "", kind: "json" as const, json: overwrites }]
      : []),
    ...buildScopeFields(scope),
  ];
  return preparedMutation({
    prompt: {
      actionLabel: "Import Cosmos Skills",
      fields,
      ...(overwrites.length > 0
        ? {
            header:
              "OVERWRITE WARNING: One or more selected skill paths match existing Cosmos skills and may overwrite them.",
          }
        : {}),
    },
    ambiguousNote: "some skills may already have been imported",
    dispatch: async (_freshSettings, opSignal) => ({
      action: "import",
      result: await importSkills(transport, {
        source,
        paths,
        spaceIds: scope.spaceIds,
        allSpaces: scope.allSpaces,
        signal: opSignal,
      }),
    }),
  });
}

async function prepareProposeSkillVersion(
  params: Record<string, unknown>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<ManageSkillsResult>>> {
  assertAllowedKeys(params, SKILL_PROPOSE_VERSION_ALLOWED_KEYS, "params");
  const skillId = validateRequiredId(params.skillId, "skillId");
  const files = validateSkillFiles(params.files);
  const changeNote = readOptionalString(params, "changeNote");
  const expectedResourceVersion =
    params.expectedResourceVersion !== undefined
      ? requireNonNegativeSafeInt(
          params.expectedResourceVersion,
          "expectedResourceVersion",
          "cosmos_manage_skills",
        )
      : undefined;
  const detail = await getSkill(transport, skillId, signal);
  if (
    expectedResourceVersion !== undefined &&
    detail.skill.resourceVersion !== undefined &&
    detail.skill.resourceVersion !== expectedResourceVersion
  ) {
    return cancelledMutation(
      `Skill ${skillId} resource_version mismatch (expected ${expectedResourceVersion}, actual ${detail.skill.resourceVersion}).`,
    );
  }
  const lockedResourceVersion = expectedResourceVersion ?? detail.skill.resourceVersion;
  let latestVersion = detail.current;
  if (!latestVersion) {
    for (const v of detail.versions) {
      if (!latestVersion || v.number > latestVersion.number) latestVersion = v;
    }
  }
  const existingByPath = new Map(
    (latestVersion?.files ?? []).map((file) => [file.path, file.content]),
  );
  const changedPaths = files
    .filter((file) => existingByPath.get(file.path) !== file.content)
    .map((file) =>
      existingByPath.has(file.path) ? `[edited] ${file.path}` : `[added] ${file.path}`,
    );
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "propose_version", exact: true },
    { label: "Skill ID", value: detail.skill.skillId, exact: true },
    { label: "Slug", value: detail.skill.slug, exact: true },
    ...(lockedResourceVersion !== undefined
      ? [{ label: "Expected Resource Version", value: String(lockedResourceVersion) }]
      : []),
    ...(changeNote !== undefined
      ? [{ label: "Change Note", value: changeNote, kind: "payload" as const }]
      : []),
    ...(changedPaths.length > 0
      ? [{ label: "Changed Files", value: "", kind: "json" as const, json: changedPaths }]
      : []),
    ...buildSkillFileDisclosureFields(files),
  ];
  return preparedMutation({
    prompt: { actionLabel: "Propose Cosmos Skill Version", fields },
    ambiguousNote: "the version may already have been created",
    dispatch: async (_freshSettings, opSignal) => {
      const res = await proposeSkillVersion(transport, {
        skillId,
        files,
        changeNote,
        expectedResourceVersion: lockedResourceVersion,
        signal: opSignal,
      });
      return {
        action: "propose_version",
        skill: res.skill,
        ...(res.version ? { version: res.version } : {}),
      };
    },
  });
}

/** Shared mutation spec for skill creation, import preview, import, and version proposals. */
export const manageSkillsMutationSpec: CosmosMutationSpec<ManageSkillsInput, ManageSkillsResult> = {
  channel: "shared",
  actionLabel: "Cosmos skill mutation",
  prepare: async ({ input, transport, signal }) => {
    const { params } = input;
    const action = params.action;
    if (action === "create") return prepareCreateSkill(params, transport);
    if (action === "preview_import") return preparePreviewSkillImport(params, transport);
    if (action === "import") return prepareImportSkills(params, transport, signal);
    if (action === "propose_version") return prepareProposeSkillVersion(params, transport, signal);
    throw new Error(
      'Invalid action: expected "create", "preview_import", "import", or "propose_version".',
    );
  },
};

function prepareCreateEventSource(
  params: Record<string, unknown>,
  transport: CosmosTransport,
): MutationPrepareOutcome<PreparedCosmosMutation<ManageTriggersResult>> {
  assertAllowedKeys(params, TRIGGER_CREATE_EVENT_SOURCE_ALLOWED_KEYS, "params");
  const name = validateSingleLineInput(params.name, "name", {
    required: true,
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
  const eventSourceType = validateEventSourceType(params.eventSourceType);
  const desiredSlug = validateOptionalId(params.desiredSlug, "desiredSlug");
  const config = validateEventSourceConfig(params.config, eventSourceType, "config", "create");
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "create_event_source", exact: true },
    { label: "Name", value: name, exact: true },
    { label: "Event Source Type", value: eventSourceType, exact: true },
    ...(desiredSlug !== undefined
      ? [{ label: "Desired Slug", value: desiredSlug, exact: true }]
      : []),
    { label: "Config", value: "", kind: "json", json: config },
  ];
  return preparedMutation({
    prompt: { actionLabel: "Create Cosmos Event Source", fields },
    ambiguousNote: "the event source may already have been created",
    dispatch: async (_freshSettings, opSignal) => ({
      action: "create_event_source",
      eventSource: await createEventSource(transport, {
        name,
        eventSourceType,
        desiredSlug,
        config,
        signal: opSignal,
      }),
    }),
  });
}

function buildEventSourcePatchFields(
  current: CosmosEventSource,
  expectedResourceVersion: number,
  name: string | undefined,
  active: boolean | undefined,
  configPatch: Record<string, unknown> | undefined,
  redact: boolean,
): ApprovalPromptField[] {
  return [
    { label: "Action", value: "patch_event_source", exact: true },
    { label: "Event Source ID", value: current.eventSourceId, exact: true },
    { label: "Event Source Type", value: current.eventSourceType, exact: true },
    { label: "Current Name", value: current.name, exact: true },
    {
      label: "Current Active",
      value: current.active === undefined ? "unknown" : String(current.active),
    },
    { label: "Expected Resource Version", value: String(expectedResourceVersion) },
    ...(name !== undefined ? [{ label: "New Name", value: name, exact: true }] : []),
    ...(active !== undefined
      ? [{ label: "Active Change", value: formatBooleanTransition(current.active, active) }]
      : []),
    ...(configPatch !== undefined
      ? [
          {
            label: redact ? "Current Config (redacted)" : "Current Config",
            value: "",
            kind: "json" as const,
            json: redact
              ? redactCosmosSecretObject(current.config, MAX_REDACT_DEPTH, isRedactedOutputKey)
              : current.config,
          },
          {
            label: redact ? "Config Patch (redacted)" : "Config Patch",
            value: "",
            kind: "json" as const,
            json: redact
              ? redactCosmosSecretObject(configPatch, MAX_REDACT_DEPTH, isRedactedOutputKey)
              : configPatch,
          },
        ]
      : []),
  ];
}
async function preparePatchEventSource(
  params: Record<string, unknown>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<ManageTriggersResult>>> {
  assertAllowedKeys(params, TRIGGER_PATCH_EVENT_SOURCE_ALLOWED_KEYS, "params");
  const eventSourceId = validateRequiredId(params.eventSourceId, "eventSourceId");
  const expectedResourceVersion = requireNonNegativeSafeInt(
    params.expectedResourceVersion,
    "expectedResourceVersion",
    "cosmos_manage_triggers",
  );
  const name = validateSingleLineInput(params.name, "name", {
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
  const active = readOptionalBoolean(params, "active");
  const hasConfigPatch = params.configPatch !== undefined;
  if (name === undefined && active === undefined && !hasConfigPatch) {
    throw new Error(
      "Invalid patch_event_source: specify at least one of name, active, or configPatch.",
    );
  }
  const current = await getEventSource(transport, eventSourceId, signal);
  if (
    current.resourceVersion === undefined ||
    current.resourceVersion !== expectedResourceVersion
  ) {
    return cancelledMutation(
      `Event source ${eventSourceId} resource_version mismatch (expected ${expectedResourceVersion}, actual ${current.resourceVersion ?? "missing"}).`,
    );
  }
  if (active === undefined && current.active === undefined) {
    return cancelledMutation(
      `Event source ${eventSourceId} has unknown active state; specify active: true or active: false explicitly.`,
    );
  }
  const configPatch = hasConfigPatch
    ? validateEventSourceConfig(params.configPatch, current.eventSourceType, "configPatch", "patch")
    : undefined;
  const fields = buildEventSourcePatchFields(
    current,
    expectedResourceVersion,
    name,
    active,
    configPatch,
    false,
  );
  return preparedMutation({
    prompt: { actionLabel: "Patch Cosmos Event Source", fields },
    ambiguousNote: "the change may already have taken effect",
    dispatch: async (_freshSettings, opSignal) => ({
      action: "patch_event_source",
      eventSource: await patchEventSource(transport, {
        eventSourceId,
        expectedResourceVersion,
        name,
        active,
        configPatch,
        signal: opSignal,
      }),
    }),
  });
}

async function prepareCreateWorkflow(
  params: Record<string, unknown>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<ManageTriggersResult>>> {
  assertAllowedKeys(params, TRIGGER_CREATE_WORKFLOW_ALLOWED_KEYS, "params");
  const eventSourceId = validateRequiredId(params.eventSourceId, "eventSourceId");
  const name = validateSingleLineInput(params.name, "name", {
    required: true,
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
  const expertId = validateRequiredId(params.expertId, "expertId");
  const enabled = readOptionalBoolean(params, "enabled") ?? true;
  const description = readOptionalString(params, "description");
  const desiredSlug = validateOptionalId(params.desiredSlug, "desiredSlug");
  const eventFilter = validateEventFilter(params.eventFilter);
  const overrideAutoCleanupOnIdle = readOptionalBoolean(params, "overrideAutoCleanupOnIdle");
  const initialInstructions = readOptionalString(params, "initialInstructions");
  const actorUserId = validateOptionalId(params.actorUserId, "actorUserId");
  const perMinuteCreateAgentLimit =
    params.perMinuteCreateAgentLimit !== undefined
      ? requireNonNegativeSafeInt(
          params.perMinuteCreateAgentLimit,
          "perMinuteCreateAgentLimit",
          "cosmos_manage_triggers",
        )
      : undefined;
  const [expert, eventSource] = await Promise.all([
    getExpert(transport, expertId, signal),
    getEventSource(transport, eventSourceId, signal),
  ]);
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "create_workflow", exact: true },
    { label: "Name", value: name, exact: true },
    { label: "Event Source ID", value: eventSource.eventSourceId, exact: true },
    { label: "Event Source Name", value: eventSource.name, exact: true },
    { label: "Event Source Type", value: eventSource.eventSourceType, exact: true },
    {
      label: "Event Source Active",
      value: eventSource.active === undefined ? "unknown" : String(eventSource.active),
    },
    ...buildExpertLaunchDisclosureFields(expert, { expertId }),
    { label: "Enabled", value: String(enabled) },
    ...(desiredSlug !== undefined
      ? [{ label: "Desired Slug", value: desiredSlug, exact: true }]
      : []),
    ...(actorUserId !== undefined
      ? [{ label: "Actor User ID", value: actorUserId, exact: true }]
      : []),
    ...(overrideAutoCleanupOnIdle !== undefined
      ? [{ label: "Override Auto Cleanup On Idle", value: String(overrideAutoCleanupOnIdle) }]
      : []),
    ...(perMinuteCreateAgentLimit !== undefined
      ? [
          {
            label: "Per-Minute Create Agent Limit",
            value:
              perMinuteCreateAgentLimit === 0
                ? "0 (clears limit)"
                : String(perMinuteCreateAgentLimit),
          },
        ]
      : []),
    ...(eventFilter !== undefined
      ? [{ label: "Event Filter", value: "", kind: "json" as const, json: eventFilter }]
      : []),
    ...(description !== undefined
      ? [{ label: "Description", value: description, kind: "payload" as const }]
      : []),
    ...(initialInstructions !== undefined
      ? [{ label: "Initial Instructions", value: initialInstructions, kind: "payload" as const }]
      : []),
  ];
  return preparedMutation({
    prompt: { actionLabel: "Create Cosmos Workflow", fields },
    ambiguousNote: "the workflow may already have been created",
    dispatch: async (_freshSettings, opSignal) => ({
      action: "create_workflow",
      workflow: await createWorkflow(transport, {
        eventSourceId,
        name,
        expertId,
        enabled,
        description,
        desiredSlug,
        eventFilter,
        overrideAutoCleanupOnIdle,
        initialInstructions,
        actorUserId,
        perMinuteCreateAgentLimit,
        signal: opSignal,
      }),
    }),
  });
}

function buildUpdateWorkflowFields(
  current: CosmosWorkflow,
  expectedResourceVersion: number,
  patch: {
    name?: string;
    enabled?: boolean;
    overrideAutoCleanupOnIdle?: boolean;
    initialInstructions?: string;
    actorUserId?: string;
    perMinuteCreateAgentLimit?: number;
  },
): ApprovalPromptField[] {
  const {
    name,
    enabled,
    overrideAutoCleanupOnIdle,
    initialInstructions,
    actorUserId,
    perMinuteCreateAgentLimit,
  } = patch;
  return [
    { label: "Action", value: "update_workflow", exact: true },
    { label: "Workflow ID", value: current.workflowId, exact: true },
    { label: "Expected Resource Version", value: String(expectedResourceVersion) },
    { label: "Current Name", value: current.name, exact: true },
    ...(name !== undefined ? [{ label: "New Name", value: name, exact: true }] : []),
    ...(enabled !== undefined
      ? [{ label: "Enabled Change", value: formatBooleanTransition(current.enabled, enabled) }]
      : []),
    ...(overrideAutoCleanupOnIdle !== undefined
      ? [
          {
            label: "Override Auto Cleanup On Idle Change",
            value: `${String(current.overrideAutoCleanupOnIdle ?? "unset")} → ${String(overrideAutoCleanupOnIdle)}`,
          },
        ]
      : []),
    ...(actorUserId !== undefined
      ? [
          { label: "Current Actor User ID", value: current.actorUserId || "(none)", exact: true },
          { label: "New Actor User ID", value: actorUserId, exact: true },
        ]
      : []),
    ...(perMinuteCreateAgentLimit !== undefined
      ? [
          {
            label: "Per-Minute Create Agent Limit Change",
            value: `${String(current.perMinuteCreateAgentLimit ?? "unset")} → ${perMinuteCreateAgentLimit === 0 ? "0 (clears limit)" : String(perMinuteCreateAgentLimit)}`,
          },
        ]
      : []),
    ...(initialInstructions !== undefined
      ? [
          {
            label: "Current Initial Instructions",
            value: current.initialInstructions || "(none)",
            kind: "payload" as const,
            existingValue: true,
          },
          {
            label: "New Initial Instructions",
            value: initialInstructions,
            kind: "payload" as const,
          },
        ]
      : []),
  ];
}

async function prepareUpdateWorkflow(
  params: Record<string, unknown>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<ManageTriggersResult>>> {
  assertAllowedKeys(params, TRIGGER_UPDATE_WORKFLOW_ALLOWED_KEYS, "params");
  const workflowId = validateRequiredId(params.workflowId, "workflowId");
  const expectedResourceVersion = requireNonNegativeSafeInt(
    params.expectedResourceVersion,
    "expectedResourceVersion",
    "cosmos_manage_triggers",
  );
  const patch = {
    name: validateSingleLineInput(params.name, "name", {
      maxLength: MAX_AGENT_NAME_CHARS,
      displayName: true,
    }),
    enabled: readOptionalBoolean(params, "enabled"),
    overrideAutoCleanupOnIdle: readOptionalBoolean(params, "overrideAutoCleanupOnIdle"),
    initialInstructions: readOptionalString(params, "initialInstructions"),
    actorUserId: validateOptionalId(params.actorUserId, "actorUserId"),
    perMinuteCreateAgentLimit:
      params.perMinuteCreateAgentLimit !== undefined
        ? requireNonNegativeSafeInt(
            params.perMinuteCreateAgentLimit,
            "perMinuteCreateAgentLimit",
            "cosmos_manage_triggers",
          )
        : undefined,
  };
  if (Object.values(patch).every((value) => value === undefined)) {
    throw new Error("Invalid update_workflow: specify at least one field to update.");
  }
  const current = await getWorkflow(transport, workflowId, signal);
  if (
    current.resourceVersion === undefined ||
    current.resourceVersion !== expectedResourceVersion
  ) {
    return cancelledMutation(
      `Workflow ${workflowId} resource_version mismatch (expected ${expectedResourceVersion}, actual ${current.resourceVersion ?? "missing"}).`,
    );
  }
  return preparedMutation({
    prompt: {
      actionLabel: "Update Cosmos Workflow",
      fields: buildUpdateWorkflowFields(current, expectedResourceVersion, patch),
    },
    ambiguousNote: "the workflow may already have been updated",
    dispatch: async (_freshSettings, opSignal) => ({
      action: "update_workflow",
      workflow: await updateWorkflow(transport, {
        workflowId,
        expectedResourceVersion,
        ...patch,
        signal: opSignal,
      }),
    }),
  });
}

/**
 * Shared mutation spec for event sources and workflows.
 * Enforces strict per-type non-secret config allowlists; rejects secret-like keys and
 * PagerDuty creation (which requires a TUI-only `routing_key`).
 */
export const manageTriggersMutationSpec: CosmosMutationSpec<
  ManageTriggersInput,
  ManageTriggersResult
> = {
  channel: "shared",
  actionLabel: "Cosmos trigger mutation",
  prepare: async ({ input, transport, signal }) => {
    const { params } = input;
    const action = params.action;
    if (action === "create_event_source") return prepareCreateEventSource(params, transport);
    if (action === "patch_event_source") return preparePatchEventSource(params, transport, signal);
    if (action === "create_workflow") return prepareCreateWorkflow(params, transport, signal);
    if (action === "update_workflow") return prepareUpdateWorkflow(params, transport, signal);
    throw new Error(
      'Invalid action: expected "create_event_source", "patch_event_source", "create_workflow", or "update_workflow".',
    );
  },
};

/**
 * TUI-only mutation spec for creating any Cosmos event source (including PagerDuty,
 * blank `{}` configs, and secret-bearing fields). Never registered as an LLM tool.
 * Redacts secret values before rendering the approval prompt.
 */
export const createEventSourceTuiMutationSpec: TuiOnlyMutationSpec<
  CreateEventSourceTuiInput,
  CosmosEventSource
> = {
  channel: "tui-secret",
  actionLabel: "Create Cosmos Event Source",
  prepare: ({ input, transport }) => {
    try {
      const name = validateSingleLineInput(input.name, "name", {
        required: true,
        maxLength: MAX_AGENT_NAME_CHARS,
        displayName: true,
      });
      const eventSourceType = validateEventSourceType(input.eventSourceType);
      const desiredSlug = validateOptionalId(input.desiredSlug, "desiredSlug");
      const config = validateTuiEventSourceConfig(input.config, "config");
      const invalidWrapper = getInvalidTuiConfigWrapperMessage(config, eventSourceType);
      if (invalidWrapper !== undefined) {
        return Promise.resolve(cancelledMutation(invalidWrapper));
      }
      const fields: ApprovalPromptField[] = [
        { label: "Action", value: "create_event_source", exact: true },
        { label: "Name", value: name, exact: true },
        { label: "Event Source Type", value: eventSourceType, exact: true },
        ...(desiredSlug !== undefined
          ? [{ label: "Desired Slug", value: desiredSlug, exact: true }]
          : []),
        {
          label: "Config (redacted)",
          value: "",
          kind: "json",
          json: redactCosmosSecretObject(config, MAX_REDACT_DEPTH, isRedactedOutputKey),
        },
      ];
      return Promise.resolve(
        preparedMutation({
          prompt: { actionLabel: "Create Cosmos Event Source", fields },
          ambiguousNote: "the event source may already have been created",
          dispatch: async (_freshSettings, opSignal) =>
            createEventSource(transport, {
              name,
              eventSourceType,
              desiredSlug,
              config,
              signal: opSignal,
            }),
        }),
      );
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  },
};

/**
 * TUI-only mutation spec for patching a Cosmos event source (including secret-bearing
 * config fields). Never registered as an LLM tool.
 * Fetches the live source to enforce optimistic locking and fail-closed `active` checks,
 * and redacts current and patched config values in the approval prompt.
 */
export const patchEventSourceTuiMutationSpec: TuiOnlyMutationSpec<
  PatchEventSourceTuiInput,
  CosmosEventSource
> = {
  channel: "tui-secret",
  actionLabel: "Patch Cosmos Event Source",
  prepare: async ({ input, transport, signal }) => {
    const eventSourceId = validateRequiredId(input.eventSourceId, "eventSourceId");
    const expectedResourceVersion = requireNonNegativeSafeInt(
      input.expectedResourceVersion,
      "expectedResourceVersion",
      "patch_event_source",
    );
    const name = validateSingleLineInput(input.name, "name", {
      maxLength: MAX_AGENT_NAME_CHARS,
      displayName: true,
    });
    if (input.active !== undefined && typeof input.active !== "boolean") {
      throw new Error("Invalid active: expected a boolean.");
    }
    const active = input.active;
    const configPatch =
      input.configPatch !== undefined
        ? validateTuiEventSourceConfig(input.configPatch, "configPatch")
        : undefined;
    if (name === undefined && active === undefined && configPatch === undefined) {
      throw new Error(
        "Invalid patch_event_source: specify at least one of name, active, or configPatch.",
      );
    }
    const current = await getEventSource(transport, eventSourceId, signal);
    if (
      current.resourceVersion === undefined ||
      current.resourceVersion !== expectedResourceVersion
    ) {
      return cancelledMutation(
        `Event source ${eventSourceId} resource_version mismatch (expected ${expectedResourceVersion}, actual ${current.resourceVersion ?? "missing"}).`,
      );
    }
    if (active === undefined && current.active === undefined) {
      return cancelledMutation(
        `Event source ${eventSourceId} has unknown active state; specify active: true or active: false explicitly.`,
      );
    }
    if (configPatch !== undefined) {
      const invalidWrapper = getInvalidTuiConfigWrapperMessage(
        configPatch,
        current.eventSourceType,
      );
      if (invalidWrapper !== undefined) {
        return cancelledMutation(invalidWrapper);
      }
    }
    const fields = buildEventSourcePatchFields(
      current,
      expectedResourceVersion,
      name,
      active,
      configPatch,
      true,
    );
    return preparedMutation({
      prompt: { actionLabel: "Patch Cosmos Event Source", fields },
      ambiguousNote: "the change may already have taken effect",
      dispatch: async (_freshSettings, opSignal) =>
        patchEventSource(transport, {
          eventSourceId,
          expectedResourceVersion,
          name,
          active,
          configPatch,
          signal: opSignal,
        }),
    });
  },
};

function parseCapturedHeaders(raw: unknown): string[] | undefined {
  if (raw === undefined) return undefined;
  const headers = validateStringArray(raw, "capturedHeaders", MAX_WEBHOOK_HEADER_NAME_CHARS);
  if (headers.length > MAX_WEBHOOK_CAPTURED_HEADERS) {
    throw new Error(
      `Invalid capturedHeaders: at most ${MAX_WEBHOOK_CAPTURED_HEADERS} headers are allowed.`,
    );
  }
  return headers;
}

function prepareCreateWebhook(
  input: ManageWebhookInput,
  transport: CosmosTransport,
): MutationPrepareOutcome<PreparedCosmosMutation<ManageWebhookResult>> {
  const { params, canShowSecret } = input;
  assertAllowedKeys(params, WEBHOOK_CREATE_ALLOWED_KEYS, "params");
  const type = validateWebhookType(params.type, true) as CreatableCosmosWebhookType;
  const explicitDescription = readOptionalString(params, "description");
  const description = explicitDescription ?? "";
  const capturedHeaders = parseCapturedHeaders(params.capturedHeaders);
  assertCapturedHeadersAllowed(type, capturedHeaders);
  if (canShowSecret && !canShowSecret()) {
    return cancelledMutation(
      "Cannot create Cosmos webhook via LLM tool because ephemeral secret display (ctx.ui.custom) is unavailable; a one-time generated secret would be lost. Run /cosmos webhooks in an interactive TUI.",
    );
  }
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "create", exact: true },
    { label: "Webhook Type", value: type, exact: true },
    ...(explicitDescription !== undefined
      ? [{ label: "Description", value: explicitDescription, kind: "payload" as const }]
      : []),
    ...(capturedHeaders !== undefined
      ? [{ label: "Captured Headers", value: "", kind: "json" as const, json: capturedHeaders }]
      : []),
  ];
  return preparedMutation({
    prompt: { actionLabel: "Create Cosmos Webhook", fields },
    ambiguousNote: "the webhook may already have been created",
    dispatch: async (_freshSettings, opSignal) => {
      if (canShowSecret && !canShowSecret()) {
        throw new CosmosApiError({
          message:
            "Blocked webhook creation: ephemeral secret display is no longer available; nothing was created.",
          status: 0,
          code: "NOT_DISPATCHED",
          retryable: false,
          endpoint: "/cloud-webhooks/webhooks/create",
          notDispatched: true,
        });
      }
      return {
        action: "create",
        result: await createWebhook(transport, {
          type,
          description,
          capturedHeaders,
          signal: opSignal,
        }),
      };
    },
  });
}

async function prepareUpdateWebhook(
  params: Record<string, unknown>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<ManageWebhookResult>>> {
  assertAllowedKeys(params, WEBHOOK_UPDATE_ALLOWED_KEYS, "params");
  const webhookId = validateRequiredId(params.webhookId, "webhookId");
  const description = readOptionalString(params, "description");
  const capturedHeaders = parseCapturedHeaders(params.capturedHeaders);
  if (description === undefined && capturedHeaders === undefined) {
    throw new Error("Invalid update: specify at least one of description or capturedHeaders.");
  }
  const current = await getWebhook(transport, webhookId, signal);
  assertCapturedHeadersAllowed(current.type, capturedHeaders);
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "update", exact: true },
    { label: "Webhook ID", value: current.webhookId, exact: true },
    { label: "Type", value: current.type, exact: true },
    ...(description !== undefined
      ? [
          {
            label: "Current Description",
            value: current.description ?? "(none)",
            kind: "payload" as const,
            existingValue: true,
          },
          { label: "New Description", value: description, kind: "payload" as const },
        ]
      : []),
    ...(capturedHeaders !== undefined
      ? [
          {
            label: "Current Captured Headers",
            value: "",
            kind: "json" as const,
            json: current.capturedHeaders,
          },
          {
            label: "New Captured Headers",
            value: "",
            kind: "json" as const,
            json: capturedHeaders,
          },
        ]
      : []),
  ];
  return preparedMutation({
    prompt: { actionLabel: "Update Cosmos Webhook", fields },
    ambiguousNote: "the webhook may already have been updated",
    dispatch: async (_freshSettings, opSignal) => {
      const res = await updateWebhook(transport, {
        webhookId,
        description,
        capturedHeaders,
        signal: opSignal,
      });
      return { action: "update", webhook: res.webhook };
    },
  });
}

/**
 * Shared mutation spec for webhook creation and updates.
 * Blocks `set_secret` here because webhook secrets are TUI-only via `/cosmos webhooks set-secret`.
 */
export const manageWebhookMutationSpec: CosmosMutationSpec<
  ManageWebhookInput,
  ManageWebhookResult
> = {
  channel: "shared",
  actionLabel: "Cosmos webhook mutation",
  prepare: async ({ input, transport, signal }) => {
    const action = input.params.action;
    if (action === "set_secret") {
      throw new Error(
        "Webhook secrets cannot be set via LLM tools; run /cosmos webhooks set-secret <id> in the interactive TUI.",
      );
    }
    if (action === "create") return prepareCreateWebhook(input, transport);
    if (action === "update") return prepareUpdateWebhook(input.params, transport, signal);
    throw new Error('Invalid action: expected "create" or "update" ("set_secret" is TUI-only).');
  },
};

/**
 * Shared mutation spec for invoking an advertised integration action.
 * Blocks `disconnect`, which must go through `cosmos_delete_resource` (`integration_disconnect`).
 */
export const invokeIntegrationMutationSpec: CosmosMutationSpec<
  InvokeIntegrationInput,
  InvokeIntegrationResult
> = {
  channel: "shared",
  actionLabel: "Cosmos integration action",
  prepare: async ({ input, transport, signal }) => {
    const { params } = input;
    const integrationId = validateRequiredId(params.integrationId, "integrationId");
    const kind = validateRequiredId(params.kind, "kind");
    if (kind.trim().toLowerCase() === "disconnect") {
      throw new Error(
        "Use cosmos_delete_resource with resourceType: 'integration_disconnect' to disconnect an integration.",
      );
    }
    const list = await listIntegrations(transport, signal);
    const { integration, action: advertised } = findAdvertisedIntegrationAction(
      list.integrations,
      integrationId,
      kind,
    );
    const fields: ApprovalPromptField[] = [
      { label: "Integration ID", value: integration.id, exact: true },
      { label: "Integration Label", value: integration.label, exact: true },
      { label: "Action Kind", value: advertised.kind, exact: true },
      { label: "Action Label", value: advertised.label, exact: true },
      { label: "Action URL", value: boundedUrl(advertised.url) || "(none)", exact: true },
    ];
    return preparedMutation({
      prompt: { actionLabel: "Invoke Cosmos Integration Action", fields },
      ambiguousNote: "the action may already have run",
      dispatch: async (_freshSettings, opSignal) => ({
        integrationId,
        kind,
        result: await invokeIntegrationAction(transport, { integrationId, kind, signal: opSignal }),
      }),
    });
  },
};
