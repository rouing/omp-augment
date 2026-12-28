// Acyclic Cosmos tool registrations: workflows, webhooks, integrations, skills, and triggers.
// Imports only leaf modules (no runtime import of client.ts, tools.ts, or ui.ts).

import {
  PROTOTYPE_KEYS,
  REDACTION_MARKER_RE,
  REDACTED_VALUE,
  canonicalizeKey,
  isPlainObject,
  isSecretLikeKey,
  requireNonNegativeSafeInt,
  requirePositiveSafeInt,
} from "../client-core.ts";
import {
  MAX_WEBHOOK_CAPTURED_HEADERS,
  MAX_WEBHOOK_HEADER_NAME_CHARS,
  RESERVED_WORKFLOW_KEYS,
  assertCapturedHeadersAllowed,
  findAdvertisedIntegrationAction,
  scrubKnownSecret,
} from "../client/automation.ts";
import {
  MAX_TRANSCRIPT_TOTAL_CHARS,
  UNTRUSTED_INTEGRATION_LABEL,
  UNTRUSTED_SKILL_HEADER,
  UNTRUSTED_TRIGGER_HEADER,
  UNTRUSTED_WEBHOOK_LABEL,
  UNTRUSTED_WORKFLOW_LABEL,
  buildActionApprovalPrompt,
  canonicalizeForDisplay,
  cleanOneLine,
  clipTextToBudget,
  formatUntrustedTriggerConfig,
  type ApprovalPromptField,
} from "../format.ts";
import {
  MAX_AGENT_NAME_CHARS,
  MAX_METADATA_FIELD_CHARS,
  MAX_RESOURCE_ID_CHARS,
  SINGLE_LINE_SCHEMA_PATTERN,
  assertAllowedKeys,
  boundedUrl,
  budgetedItemPayload,
  budgetedListPayload,
  capArrayByBudget,
  cleanId,
  cleanMetadata,
  clipName,
  clipNeutralized,
  collectWithinBudget,
  formatErrorMessage,
  makeErrorResult,
  makeJsonResult,
  neutralizeText,
  readOptionalBoolean,
  readOptionalString,
  renderWithinBudget,
  validateOptionalId,
  validateRequiredId,
  validateSingleLineInput,
  type CosmosToolsApiLike,
} from "../tools-shared.ts";
import {
  COSMOS_EVENT_SOURCE_TYPE_CODE,
  COSMOS_WEBHOOK_TYPES,
  type CosmosEventSource,
  type CosmosEventSourceType,
  type CosmosIntegration,
  type CosmosSkill,
  type CosmosSkillCheck,
  type CosmosSkillFile,
  type CosmosSkillVersion,
  type CosmosSlackChannel,
  type CosmosWebhook,
  type CosmosWebhookSetupInstructions,
  type CosmosWebhookType,
  type CosmosWorkflow,
  type CreatableCosmosWebhookType,
} from "../types.ts";
import { hasEphemeralSecretDisplay, showEphemeralSecretOnce } from "../ui-core.ts";
import type { CosmosOpsToolsDeps } from "./ops.ts";

const REDACTED_VALUE_LOWER = REDACTED_VALUE.toLowerCase();
const MAX_SLACK_CHANNEL_LIMIT = 200;

const KNOWN_EVENT_SOURCE_TYPES = Object.keys(COSMOS_EVENT_SOURCE_TYPE_CODE) as Array<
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

function assertNoSecretsOrRedactions(value: unknown, path: string, seen = new WeakSet<object>()): void {
  if (typeof value === "string") {
    if (value.toLowerCase().includes(REDACTED_VALUE_LOWER) || REDACTION_MARKER_RE.test(value)) {
      throw new Error(`Disallowed redaction placeholder at ${path}.`);
    }
    return;
  }
  if (typeof value !== "object" || value === null) return;
  if (seen.has(value)) {
    throw new Error(`Invalid ${path}: circular reference is not allowed.`);
  }
  seen.add(value);
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoSecretsOrRedactions(value[i], `${path}[${i}]`, seen);
    }
    return;
  }
  if (!isPlainObject(value)) {
    throw new Error(`Invalid ${path}: nested values must be plain objects.`);
  }
  for (const [key, entry] of Object.entries(value)) {
    if (PROTOTYPE_KEYS.has(key)) {
      throw new Error(`Invalid ${path}: forbidden key "${key}".`);
    }
    if (key.toLowerCase().includes(REDACTED_VALUE_LOWER) || REDACTION_MARKER_RE.test(key)) {
      throw new Error(`Disallowed redaction placeholder in key "${cleanOneLine(key, key, 80)}" at ${path}.`);
    }
    if (isSecretLikeKey(key)) {
      throw new Error(
        `Secret-like config field "${cleanOneLine(key, key, 80)}" is not allowed via LLM tools at ${path}; configure secrets in the interactive TUI.`,
      );
    }
    assertNoSecretsOrRedactions(entry, `${path}.${key}`, seen);
  }
}

function validateEventSourceConfig(
  raw: unknown,
  eventSourceType: CosmosEventSourceType,
  fieldName: string,
  mode: "create" | "patch",
): Record<string, unknown> {
  if (eventSourceType === "unknown" || !Object.hasOwn(EVENT_SOURCE_CONFIG_ALLOWLIST, eventSourceType)) {
    throw new Error(`Unsupported eventSourceType "${cleanOneLine(eventSourceType, "unknown", 40)}" for ${fieldName}.`);
  }
  if (mode === "create" && eventSourceType === "pagerduty") {
    throw new Error(
      "PagerDuty event sources require a routing_key secret and must be created via /cosmos triggers in the interactive TUI.",
    );
  }
  const rule = EVENT_SOURCE_CONFIG_ALLOWLIST[eventSourceType];
  if (!isPlainObject(raw)) {
    throw new Error(`Invalid ${fieldName}: expected a plain object with "${rule.topKey}".`);
  }
  assertNoSecretsOrRedactions(raw, fieldName);
  const keys = Object.keys(raw);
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
  const section = raw[rule.topKey];
  if (!isPlainObject(section)) {
    throw new Error(`Invalid ${fieldName}.${rule.topKey}: expected a plain object.`);
  }
  const subKeys = Object.keys(section);
  if (mode === "patch" && subKeys.length === 0) {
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
  if (rule.requiredField !== undefined) {
    const hasRequired = Object.hasOwn(section, rule.requiredField);
    if (mode === "create" && !hasRequired) {
      throw new Error(
        `Invalid ${fieldName}.${rule.topKey}.${rule.requiredField}: required non-blank string.`,
      );
    }
    if (hasRequired && (section[rule.requiredField] as string).trim().length === 0) {
      throw new Error(
        `Invalid ${fieldName}.${rule.topKey}.${rule.requiredField}: must be a non-blank string.`,
      );
    }
  }
  return raw;
}

function validateEventFilter(raw: unknown): Record<string, unknown> | undefined {
  if (raw === undefined) return undefined;
  if (!isPlainObject(raw)) {
    throw new Error("Invalid eventFilter: expected a plain object.");
  }
  assertNoSecretsOrRedactions(raw, "eventFilter");
  for (const key of Object.keys(raw)) {
    if (RESERVED_WORKFLOW_KEYS.has(canonicalizeKey(key))) {
      throw new Error(`Invalid eventFilter: forbidden top-level key "${cleanOneLine(key, key, 80)}".`);
    }
  }
  return raw;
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

function validateSpaceScope(
  params: Record<string, unknown>,
): { spaceIds?: string[]; allSpaces?: boolean } {
  const allSpaces = readOptionalBoolean(params, "allSpaces");
  let spaceIds: string[] | undefined;
  if (params.spaceIds !== undefined) {
    if (!Array.isArray(params.spaceIds)) {
      throw new Error("Invalid spaceIds: expected an array of strings.");
    }
    spaceIds = params.spaceIds.map((item, idx) =>
      validateRequiredId(item, `spaceIds[${idx}]`),
    );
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
    }) as string,
  );
}

function validateEventSourceType(raw: unknown): Exclude<CosmosEventSourceType, "unknown"> {
  if (typeof raw !== "string" || !KNOWN_EVENT_SOURCE_TYPE_SET.has(raw)) {
    throw new Error(`Invalid eventSourceType: expected one of ${KNOWN_EVENT_SOURCE_TYPES.join(", ")}.`);
  }
  return raw as Exclude<CosmosEventSourceType, "unknown">;
}

function validateWebhookType(raw: unknown, requireCreatable: boolean): CosmosWebhookType {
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

// --- Budgeted untrusted summarizers ---

function summarizeWorkflow(wf: CosmosWorkflow, budget: number) {
  const name = clipName(wf.name, MAX_METADATA_FIELD_CHARS);
  const slug = cleanId(wf.slug);
  const actorUserId = cleanId(wf.actorUserId);
  const createdAt = cleanMetadata(wf.createdAt);
  const updatedAt = cleanMetadata(wf.updatedAt);
  const description = wf.description !== undefined
    ? clipTextToBudget(neutralizeText(wf.description), budget)
    : undefined;
  const initialInstructions = wf.initialInstructions !== undefined
    ? clipTextToBudget(neutralizeText(wf.initialInstructions), budget)
    : undefined;
  const rawFilter = wf.eventFilter !== undefined
    ? neutralizeText(JSON.stringify(canonicalizeForDisplay(wf.eventFilter)) ?? "{}")
    : undefined;
  const eventFilter = rawFilter !== undefined ? clipTextToBudget(rawFilter, budget) : undefined;
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_WORKFLOW_LABEL,
    workflowId: cleanId(wf.workflowId) ?? "",
    ...(slug !== undefined ? { slug } : {}),
    eventSourceId: cleanId(wf.eventSourceId) ?? "",
    name: name.text,
    ...(name.truncated ? { nameTruncated: true } : {}),
    enabled: wf.enabled,
    expertId: cleanId(wf.expertId) ?? "",
    ...(actorUserId !== undefined ? { actorUserId } : {}),
    ...(wf.overrideAutoCleanupOnIdle !== undefined
      ? { overrideAutoCleanupOnIdle: wf.overrideAutoCleanupOnIdle }
      : {}),
    ...(wf.perMinuteCreateAgentLimit !== undefined
      ? { perMinuteCreateAgentLimit: wf.perMinuteCreateAgentLimit }
      : {}),
    ...(wf.resourceVersion !== undefined ? { resourceVersion: wf.resourceVersion } : {}),
    ...(createdAt !== undefined ? { createdAt } : {}),
    ...(updatedAt !== undefined ? { updatedAt } : {}),
    ...(description !== undefined
      ? { description: description.text, ...(description.truncated ? { descriptionTruncated: true } : {}) }
      : {}),
    ...(initialInstructions !== undefined
      ? {
          initialInstructions: initialInstructions.text,
          ...(initialInstructions.truncated ? { initialInstructionsTruncated: true } : {}),
        }
      : {}),
    ...(eventFilter !== undefined
      ? { eventFilter: eventFilter.text, ...(eventFilter.truncated ? { eventFilterTruncated: true } : {}) }
      : {}),
  };
}

// Strict allowlisted webhook summary — never exposes secret or raw.
function summarizeWebhook(webhook: CosmosWebhook, budget: number) {
  const description = webhook.description !== undefined
    ? clipTextToBudget(neutralizeText(webhook.description), budget)
    : undefined;
  const url = webhook.url !== undefined ? boundedUrl(webhook.url) : undefined;
  const userId = cleanId(webhook.userId);
  const tenantId = cleanId(webhook.tenantId);
  const createdAt = cleanMetadata(webhook.createdAt);
  const headersClean = webhook.capturedHeaders.map((h) => cleanMetadata(h) ?? "");
  const headers = capArrayByBudget(headersClean, budget);
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL,
    webhookId: cleanId(webhook.webhookId) ?? "",
    type: webhook.type,
    active: webhook.active,
    ...(url !== undefined ? { url } : {}),
    ...(description !== undefined
      ? { description: description.text, ...(description.truncated ? { descriptionTruncated: true } : {}) }
      : {}),
    ...(userId !== undefined ? { userId } : {}),
    ...(tenantId !== undefined ? { tenantId } : {}),
    ...(createdAt !== undefined ? { createdAt } : {}),
    capturedHeaders: headers.items,
    ...(headers.omittedCount > 0 ? { capturedHeadersOmittedCount: headers.omittedCount } : {}),
  };
}

// Redacts secret-marked setup instruction fields defensively even though client pre-redacts them.
function summarizeSetupInstructions(instructions: CosmosWebhookSetupInstructions, budget: number) {
  const steps = collectWithinBudget(instructions.steps, Math.max(2, budget), (step, rem) => {
    const title = cleanMetadata(step.title) ?? "";
    const body = clipTextToBudget(neutralizeText(step.bodyMarkdown), Math.max(0, rem));
    return { title, bodyMarkdown: body.text, ...(body.truncated ? { bodyTruncated: true } : {}) };
  });
  const fields = collectWithinBudget(instructions.fields, Math.max(2, budget), (field, rem) => {
    const isSecret = field.secret || field.valueKind === "secret";
    const label = cleanMetadata(field.label) ?? "";
    if (isSecret) {
      return {
        label,
        value: REDACTED_VALUE,
        valueKind: field.valueKind,
        literalValue: REDACTED_VALUE,
        secret: true,
      };
    }
    const value = clipTextToBudget(neutralizeText(field.value), Math.max(0, rem));
    const literalValue = clipTextToBudget(neutralizeText(field.literalValue), Math.max(0, rem));
    return {
      label,
      value: value.text,
      valueKind: field.valueKind,
      literalValue: literalValue.text,
      secret: false,
      ...(value.truncated || literalValue.truncated ? { valueTruncated: true } : {}),
    };
  });
  return {
    secretSource: instructions.secretSource,
    webhookUrl: boundedUrl(instructions.webhookUrl),
    steps: steps.items,
    ...(steps.omittedCount > 0 ? { stepsOmittedCount: steps.omittedCount } : {}),
    fields: fields.items,
    ...(fields.omittedCount > 0 ? { fieldsOmittedCount: fields.omittedCount } : {}),
  };
}

function summarizeIntegration(integration: CosmosIntegration, budget: number) {
  const label = clipName(integration.label, MAX_METADATA_FIELD_CHARS);
  const description = clipTextToBudget(neutralizeText(integration.description), budget);
  const details = collectWithinBudget(integration.details, Math.max(2, budget), (detail, rem) => ({
    key: cleanMetadata(detail.key) ?? "",
    label: cleanMetadata(detail.label) ?? "",
    value: clipTextToBudget(neutralizeText(detail.value), Math.max(0, rem)).text,
  }));
  const actions = collectWithinBudget(integration.actions, Math.max(2, budget), (action) => ({
    kind: cleanMetadata(action.kind) ?? "",
    label: cleanMetadata(action.label) ?? "",
    url: boundedUrl(action.url),
  }));
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_INTEGRATION_LABEL,
    id: cleanId(integration.id) ?? "",
    label: label.text,
    ...(label.truncated ? { labelTruncated: true } : {}),
    description: description.text,
    ...(description.truncated ? { descriptionTruncated: true } : {}),
    connected: integration.connected,
    statusKind: cleanMetadata(integration.statusKind) ?? "",
    statusLabel: cleanMetadata(integration.statusLabel) ?? "",
    details: details.items,
    ...(details.omittedCount > 0 ? { detailsOmittedCount: details.omittedCount } : {}),
    actions: actions.items,
    ...(actions.omittedCount > 0 ? { actionsOmittedCount: actions.omittedCount } : {}),
    ...(integration.rejectedActionCount > 0
      ? { rejectedActionCount: integration.rejectedActionCount }
      : {}),
  };
}

function summarizeSlackChannel(channel: CosmosSlackChannel) {
  const name = clipName(channel.name, MAX_METADATA_FIELD_CHARS);
  return {
    id: cleanId(channel.id) ?? "",
    name: name.text,
    ...(name.truncated ? { nameTruncated: true } : {}),
    isPrivate: channel.isPrivate,
    isMember: channel.isMember,
  };
}

function summarizeSkillForAutomation(skill: CosmosSkill, budget: number) {
  const description = clipTextToBudget(neutralizeText(skill.description), budget);
  const spaceIds = capArrayByBudget(skill.spaceIds.map((id) => cleanId(id) ?? ""), budget);
  return {
    skillId: cleanId(skill.skillId) ?? "",
    uri: `cosmos:skill/${cleanId(skill.skillId) ?? ""}`,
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

function summarizeSkillCheck(check: CosmosSkillCheck, budget: number) {
  return {
    name: cleanMetadata(check.name) ?? "",
    status: cleanMetadata(check.status) ?? "",
    ...(check.message !== undefined
      ? { message: clipTextToBudget(neutralizeText(check.message), budget).text }
      : {}),
  };
}

function summarizeSkillVersion(version: CosmosSkillVersion | undefined, budget: number) {
  if (!version) return undefined;
  const checks = collectWithinBudget(version.checks, Math.max(2, budget), (c, rem) =>
    summarizeSkillCheck(c, rem),
  );
  const changeNote = version.changeNote !== undefined
    ? clipTextToBudget(neutralizeText(version.changeNote), budget)
    : undefined;
  return {
    number: version.number,
    state: version.state,
    ...(changeNote !== undefined
      ? { changeNote: changeNote.text, ...(changeNote.truncated ? { changeNoteTruncated: true } : {}) }
      : {}),
    fileCount: version.fileCount,
    checks: checks.items,
    ...(checks.omittedCount > 0 ? { checksOmittedCount: checks.omittedCount } : {}),
  };
}

function summarizeEventSource(src: CosmosEventSource, budget: number) {
  const name = clipName(src.name, MAX_METADATA_FIELD_CHARS);
  const slug = cleanId(src.slug);
  return {
    eventSourceId: cleanId(src.eventSourceId) ?? "",
    uri: `cosmos:trigger/${cleanId(src.eventSourceId) ?? ""}`,
    name: name.text,
    ...(name.truncated ? { nameTruncated: true } : {}),
    eventSourceType: src.eventSourceType,
    active: src.active,
    ...(src.resourceVersion !== undefined ? { resourceVersion: src.resourceVersion } : {}),
    ...(slug !== undefined ? { slug } : {}),
    config: formatUntrustedTriggerConfig(src.config, budget),
  };
}

function buildSkillFileDisclosureFields(files: readonly CosmosSkillFile[]): ApprovalPromptField[] {
  return [
    { label: "File Paths", value: "", kind: "json", json: files.map((file) => file.path) },
    ...files.map(
      (file): ApprovalPromptField => ({
        label: `File Content: ${cleanOneLine(file.path, "(unnamed)", 120)}`,
        value: file.content,
        kind: "payload",
      }),
    ),
  ];
}

function formatBooleanTransition(current: boolean, next: boolean): string {
  return `${String(current)} → ${String(next)}`;
}

export function registerCosmosAutomationTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
): void {
  const { Type } = pi.typebox;
  const singleLineIdSchema = (description: string) =>
    Type.String({ minLength: 1, pattern: SINGLE_LINE_SCHEMA_PATTERN, description });
  const singleLineNameSchema = (description: string) =>
    Type.String({
      minLength: 1,
      maxLength: MAX_AGENT_NAME_CHARS,
      pattern: SINGLE_LINE_SCHEMA_PATTERN,
      description,
    });
  const skillFileSchema = Type.Object(
    {
      path: singleLineIdSchema("Skill file relative path."),
      content: Type.String({ description: "Skill file content." }),
    },
    { additionalProperties: false },
  );

  // --- Read Tools ---

  deps.registerReadTool(
    "cosmos_list_workflows",
    "Cosmos: List Workflows",
    "List Augment Cosmos automation workflows or fetch a single workflow by workflowId. Returned fields are untrusted remote data.",
    Type.Object(
      {
        workflowId: Type.Optional(singleLineIdSchema("Fetch a single workflow by ID (cannot combine with filters).")),
        eventSourceId: Type.Optional(singleLineIdSchema("Filter workflows by event source ID.")),
        expertId: Type.Optional(singleLineIdSchema("Filter workflows by bound expert ID.")),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, client) => {
      const workflowId = validateOptionalId(params.workflowId, "workflowId");
      const eventSourceId = validateOptionalId(params.eventSourceId, "eventSourceId");
      const expertId = validateOptionalId(params.expertId, "expertId");
      if (workflowId !== undefined && (eventSourceId !== undefined || expertId !== undefined)) {
        throw new Error("Cannot combine workflowId with eventSourceId or expertId.");
      }
      if (workflowId !== undefined) {
        if (!client.getWorkflow) {
          throw new Error("Cosmos client does not support getWorkflow.");
        }
        const workflow = await client.getWorkflow(workflowId, signal);
        return budgetedItemPayload(
          { untrusted: true as const, untrustedContentLabel: UNTRUSTED_WORKFLOW_LABEL },
          "workflow",
          { workflowId: cleanId(workflow.workflowId) ?? "" },
          (remaining) =>
            renderWithinBudget(remaining, remaining, (budget) => summarizeWorkflow(workflow, budget)),
        );
      }
      if (!client.listWorkflows) {
        throw new Error("Cosmos client does not support listWorkflows.");
      }
      const res = await client.listWorkflows({ eventSourceId, expertId, signal });
      return budgetedListPayload(
        {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_WORKFLOW_LABEL,
          ...(res.unavailable ? { unavailable: true } : {}),
        },
        "workflows",
        res.workflows,
        (wf, remaining) =>
          renderWithinBudget(settings.transcriptMaxCharsPerBlock, remaining, (budget) =>
            summarizeWorkflow(wf, budget),
          ),
      );
    },
  );

  deps.registerReadTool(
    "cosmos_list_webhooks",
    "Cosmos: List Webhooks",
    "List Augment Cosmos webhooks, get a single webhook by webhookId, or fetch redacted setup instructions. Never exposes webhook secrets or raw payloads.",
    Type.Object(
      {
        webhookId: Type.Optional(singleLineIdSchema("Fetch a single webhook by ID.")),
        includeSetupInstructions: Type.Optional(
          Type.Boolean({ description: "Include redacted setup instructions (requires webhookId or setupInstructionsType)." }),
        ),
        setupInstructionsType: Type.Optional(
          singleLineIdSchema("Webhook type to fetch redacted setup instructions without an existing webhookId."),
        ),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, client) => {
      const webhookId = validateOptionalId(params.webhookId, "webhookId");
      const includeSetupInstructions = readOptionalBoolean(params, "includeSetupInstructions");
      const rawSetupType = validateOptionalId(params.setupInstructionsType, "setupInstructionsType");
      if (webhookId !== undefined && rawSetupType !== undefined) {
        throw new Error("Cannot combine webhookId with setupInstructionsType.");
      }
      if (rawSetupType !== undefined) {
        if (includeSetupInstructions === false) {
          throw new Error("Cannot set includeSetupInstructions: false with setupInstructionsType.");
        }
        if (!client.getWebhookSetupInstructions) {
          throw new Error("Cosmos client does not support getWebhookSetupInstructions.");
        }
        const type = validateWebhookType(rawSetupType, false);
        const setup = await client.getWebhookSetupInstructions({ type, signal });
        return budgetedItemPayload(
          { untrusted: true as const, untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL, type },
          "setupInstructions",
          { secretSource: setup.secretSource, webhookUrl: boundedUrl(setup.webhookUrl) },
          (remaining) =>
            renderWithinBudget(remaining, remaining, (budget) => summarizeSetupInstructions(setup, budget)),
        );
      }
      if (webhookId !== undefined) {
        if (includeSetupInstructions === true) {
          if (typeof client.getWebhookWithSetup !== "function") {
            throw new Error("Cosmos client does not support getWebhookWithSetup.");
          }
          const { webhook, setupInstructions } = await client.getWebhookWithSetup(webhookId, signal);
          return budgetedItemPayload(
            { untrusted: true as const, untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL },
            "webhook",
            { webhookId: cleanId(webhook.webhookId) ?? "" },
            (remaining) =>
              renderWithinBudget(remaining, remaining, (budget) => ({
                ...summarizeWebhook(webhook, Math.floor(budget / 2)),
                setupInstructions: summarizeSetupInstructions(setupInstructions, Math.floor(budget / 2)),
              })),
          );
        }
        if (!client.getWebhook) {
          throw new Error("Cosmos client does not support getWebhook.");
        }
        const webhook = await client.getWebhook(webhookId, signal);
        return budgetedItemPayload(
          { untrusted: true as const, untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL },
          "webhook",
          { webhookId: cleanId(webhook.webhookId) ?? "" },
          (remaining) =>
            renderWithinBudget(remaining, remaining, (budget) => summarizeWebhook(webhook, budget)),
        );
      }
      if (includeSetupInstructions === true) {
        throw new Error("Specify webhookId or setupInstructionsType when includeSetupInstructions is true.");
      }
      if (!client.listWebhooks) {
        throw new Error("Cosmos client does not support listWebhooks.");
      }
      const res = await client.listWebhooks(signal);
      return budgetedListPayload(
        {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL,
          ...(res.unavailable ? { unavailable: true } : {}),
        },
        "webhooks",
        res.webhooks,
        (webhook, remaining) =>
          renderWithinBudget(settings.transcriptMaxCharsPerBlock, remaining, (budget) =>
            summarizeWebhook(webhook, budget),
          ),
      );
    },
  );

  deps.registerReadTool(
    "cosmos_list_integrations",
    "Cosmos: List Integrations",
    "List Augment Cosmos integrations (redacted details, validated https action URLs) and optionally list Slack channels.",
    Type.Object(
      {
        includeSlackChannels: Type.Optional(Type.Boolean({ description: "Also fetch Slack channels (default false)." })),
        slackCursor: Type.Optional(singleLineIdSchema("Pagination cursor for Slack channels.")),
        slackLimit: Type.Optional(
          Type.Number({ minimum: 1, maximum: MAX_SLACK_CHANNEL_LIMIT, description: "Max Slack channels (1-200)." }),
        ),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, client) => {
      if (!client.listIntegrations) {
        throw new Error("Cosmos client does not support listIntegrations.");
      }
      const includeSlackChannels = readOptionalBoolean(params, "includeSlackChannels") ?? false;
      const slackCursor = validateOptionalId(params.slackCursor, "slackCursor");
      let slackLimit: number | undefined;
      if (params.slackLimit !== undefined) {
        slackLimit = requirePositiveSafeInt(params.slackLimit, "slackLimit", "cosmos_list_integrations");
        if (slackLimit > MAX_SLACK_CHANNEL_LIMIT) {
          throw new Error(`Invalid slackLimit: must be an integer between 1 and ${MAX_SLACK_CHANNEL_LIMIT}.`);
        }
      }
      if (!includeSlackChannels && (slackCursor !== undefined || slackLimit !== undefined)) {
        throw new Error("Cannot pass slackCursor or slackLimit unless includeSlackChannels is true.");
      }
      const res = await client.listIntegrations(signal);
      if (!includeSlackChannels) {
        return budgetedListPayload(
          {
            untrusted: true as const,
            untrustedContentLabel: UNTRUSTED_INTEGRATION_LABEL,
            ...(res.unavailable ? { unavailable: true } : {}),
          },
          "integrations",
          res.integrations,
          (integration, remaining) =>
            renderWithinBudget(settings.transcriptMaxCharsPerBlock, remaining, (budget) =>
              summarizeIntegration(integration, budget),
            ),
        );
      }
      if (!client.listSlackChannels) {
        throw new Error("Cosmos client does not support listSlackChannels.");
      }
      const slackRes = await client.listSlackChannels({ cursor: slackCursor, limit: slackLimit, signal });
      const nextCursor = cleanId(slackRes.nextCursor) ?? "";
      const slackError = clipNeutralized(slackRes.error, MAX_METADATA_FIELD_CHARS);
      const envelope = {
        untrusted: true as const,
        untrustedContentLabel: UNTRUSTED_INTEGRATION_LABEL,
        ...(res.unavailable ? { unavailable: true } : {}),
      };
      const probe = {
        ...envelope,
        integrations: [],
        ...(res.integrations.length > 0
          ? { truncated: true as const, omittedCount: res.integrations.length }
          : {}),
        slackChannels: {
          channels: [],
          nextCursor,
          error: slackError,
          ...(slackRes.channels.length > 0
            ? { truncated: true as const, omittedCount: slackRes.channels.length }
            : {}),
        },
      };
      const overhead = JSON.stringify(probe).length;
      if (overhead > MAX_TRANSCRIPT_TOTAL_CHARS) {
        throw new Error("Cosmos response cannot fit the output limit because an identifier or pagination token is too large.");
      }
      const sharedBudget = MAX_TRANSCRIPT_TOTAL_CHARS - overhead + 4; // two empty "[]"
      const integrationsBudget = Math.max(2, Math.floor(sharedBudget / 2));
      const integrationsCollected = collectWithinBudget(res.integrations, integrationsBudget, (integration, remaining) =>
        renderWithinBudget(settings.transcriptMaxCharsPerBlock, remaining, (budget) =>
          summarizeIntegration(integration, budget),
        ),
      );
      const usedByIntegrations = JSON.stringify(integrationsCollected.items).length;
      const slackBudget = Math.max(2, sharedBudget - usedByIntegrations);
      const slackCollected = collectWithinBudget(slackRes.channels, slackBudget, (channel) =>
        summarizeSlackChannel(channel),
      );
      return {
        ...envelope,
        integrations: integrationsCollected.items,
        ...(integrationsCollected.omittedCount > 0
          ? { truncated: true as const, omittedCount: integrationsCollected.omittedCount }
          : {}),
        slackChannels: {
          channels: slackCollected.items,
          nextCursor,
          error: slackError,
          ...(slackCollected.omittedCount > 0
            ? { truncated: true as const, omittedCount: slackCollected.omittedCount }
            : {}),
        },
      };
    },
  );

  // --- Mutating Tools ---

  deps.registerMutatingTool(
    "cosmos_manage_skills",
    "Cosmos: Manage Skills",
    "Create, preview_import, import, or propose_version for Augment Cosmos cloud skills. Requires interactive TUI one-shot approval.",
    Type.Object(
      {
        action: Type.Union(
          [
            Type.Literal("create"),
            Type.Literal("preview_import"),
            Type.Literal("import"),
            Type.Literal("propose_version"),
          ],
          { description: "Skill operation to perform." },
        ),
        skillId: Type.Optional(singleLineIdSchema("Target skill ID (propose_version only).")),
        files: Type.Optional(Type.Array(skillFileSchema, { minItems: 1, description: "Skill files (create, propose_version)." })),
        changeNote: Type.Optional(Type.String({ description: "Optional change note (create, propose_version)." })),
        spaceIds: Type.Optional(Type.Array(singleLineIdSchema("Space ID."), { description: "Target space IDs (mutually exclusive with allSpaces: true)." })),
        allSpaces: Type.Optional(Type.Boolean({ description: "Expose org-wide across ALL spaces (mutually exclusive with spaceIds)." })),
        source: Type.Optional(singleLineIdSchema("Repository URL or slug (preview_import, import).")),
        paths: Type.Optional(Type.Array(singleLineIdSchema("Skill path in source repo."), { minItems: 1, description: "Candidate paths to import (import only)." })),
        expectedResourceVersion: Type.Optional(
          Type.Number({ minimum: 0, description: "Optional optimistic-lock resourceVersion (propose_version only)." }),
        ),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      const action = params.action;
      if (action === "create") {
        assertAllowedKeys(params, SKILL_CREATE_ALLOWED_KEYS, "params");
        if (!client.createSkill) {
          throw new Error("Cosmos client does not support createSkill.");
        }
        const createSkill = client.createSkill.bind(client);
        const files = validateSkillFiles(params.files);
        const changeNote = readOptionalString(params, "changeNote");
        const scope = validateSpaceScope(params);
        const fields: ApprovalPromptField[] = [
          { label: "Action", value: "create", exact: true },
          ...(scope.allSpaces
            ? [{ label: "Scope", value: "ALL SPACES (org-wide visibility)" }]
            : [{ label: "Space IDs", value: "", kind: "json" as const, json: scope.spaceIds }]),
          ...(changeNote !== undefined ? [{ label: "Change Note", value: changeNote, kind: "payload" as const }] : []),
          ...buildSkillFileDisclosureFields(files),
        ];
        return {
          prompt: buildActionApprovalPrompt("Create Cosmos Skill", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const res = await createSkill({
                files,
                changeNote,
                spaceIds: scope.spaceIds,
                allSpaces: scope.allSpaces,
                signal: pollSignal,
              });
              return makeJsonResult(
                budgetedItemPayload(
                  { untrusted: true as const, untrustedContentLabel: UNTRUSTED_SKILL_HEADER },
                  "skill",
                  { skillId: cleanId(res.skill.skillId) ?? "" },
                  (remaining) =>
                    renderWithinBudget(remaining, remaining, (budget) => ({
                      ...summarizeSkillForAutomation(res.skill, Math.floor(budget / 2)),
                      ...(res.version
                        ? { version: summarizeSkillVersion(res.version, Math.floor(budget / 2)) }
                        : {}),
                    })),
                ),
              );
            } catch (err) {
              return makeErrorResult(
                `Cosmos create-skill did not return a confirmed response (the skill may already have been created). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      if (action === "preview_import") {
        assertAllowedKeys(params, SKILL_PREVIEW_IMPORT_ALLOWED_KEYS, "params");
        if (!client.previewSkillImport) {
          throw new Error("Cosmos client does not support previewSkillImport.");
        }
        const previewSkillImport = client.previewSkillImport.bind(client);
        const source = validateRequiredId(params.source, "source");
        const fields: ApprovalPromptField[] = [
          { label: "Action", value: "preview_import", exact: true },
          { label: "Source", value: source, exact: true },
        ];
        return {
          prompt: buildActionApprovalPrompt("Preview Cosmos Skill Import", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const preview = await previewSkillImport(source, pollSignal);
              return makeJsonResult(
                budgetedListPayload(
                  {
                    untrusted: true as const,
                    untrustedContentLabel: UNTRUSTED_SKILL_HEADER,
                    repo: cleanId(preview.repo) ?? "",
                    ref: cleanMetadata(preview.ref) ?? "",
                    commitSha: cleanId(preview.commitSha) ?? "",
                  },
                  "candidates",
                  preview.candidates,
                  (candidate, remaining) =>
                    renderWithinBudget(remaining, remaining, (budget) => {
                      const desc = clipTextToBudget(neutralizeText(candidate.description), budget);
                      const audits = collectWithinBudget(candidate.audits, Math.max(2, budget), (a, rem) =>
                        summarizeSkillCheck(a, rem),
                      );
                      return {
                        path: cleanId(candidate.path) ?? "",
                        name: clipName(candidate.name, MAX_METADATA_FIELD_CHARS).text,
                        description: desc.text,
                        ...(desc.truncated ? { descriptionTruncated: true } : {}),
                        fileCount: candidate.fileCount,
                        ...(candidate.existingSkillId !== undefined
                          ? { existingSkillId: cleanId(candidate.existingSkillId) ?? "" }
                          : {}),
                        audits: audits.items,
                        ...(audits.omittedCount > 0 ? { auditsOmittedCount: audits.omittedCount } : {}),
                      };
                    }),
                ),
              );
            } catch (err) {
              return makeErrorResult(`Cosmos preview-skill-import failed. Details: ${formatErrorMessage(err)}`);
            }
          },
        };
      }

      if (action === "import") {
        assertAllowedKeys(params, SKILL_IMPORT_ALLOWED_KEYS, "params");
        if (!client.importSkills) {
          throw new Error("Cosmos client does not support importSkills.");
        }
        const importSkills = client.importSkills.bind(client);
        const source = validateRequiredId(params.source, "source");
        const paths = validateStringArray(params.paths, "paths");
        if (paths.length === 0) {
          throw new Error("Invalid paths: must be a non-empty array of strings.");
        }
        const scope = validateSpaceScope(params);
        const fields: ApprovalPromptField[] = [
          { label: "Action", value: "import", exact: true },
          { label: "Source", value: source, exact: true },
          { label: "Paths", value: "", kind: "json", json: paths },
          ...(scope.allSpaces
            ? [{ label: "Scope", value: "ALL SPACES (org-wide visibility)" }]
            : [{ label: "Space IDs", value: "", kind: "json" as const, json: scope.spaceIds }]),
        ];
        return {
          prompt: buildActionApprovalPrompt("Import Cosmos Skills", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const res = await importSkills({
                source,
                paths,
                spaceIds: scope.spaceIds,
                allSpaces: scope.allSpaces,
                signal: pollSignal,
              });
              const cappedErrors = capArrayByBudget(
                res.errors.map((errText) => clipNeutralized(errText, MAX_METADATA_FIELD_CHARS)),
                Math.floor(MAX_TRANSCRIPT_TOTAL_CHARS / 4),
              );
              const envelope = {
                untrusted: true as const,
                untrustedContentLabel: UNTRUSTED_SKILL_HEADER,
                errors: cappedErrors.items,
                ...(cappedErrors.omittedCount > 0 ? { errorsOmittedCount: cappedErrors.omittedCount } : {}),
              };
              return makeJsonResult(
                budgetedListPayload(envelope, "skills", res.skills, (skill, remaining) =>
                  renderWithinBudget(remaining, remaining, (budget) => summarizeSkillForAutomation(skill, budget)),
                ),
              );
            } catch (err) {
              return makeErrorResult(
                `Cosmos import-skills did not return a confirmed response (some skills may already have been imported). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      if (action === "propose_version") {
        assertAllowedKeys(params, SKILL_PROPOSE_VERSION_ALLOWED_KEYS, "params");
        if (!client.getSkill || !client.proposeSkillVersion) {
          throw new Error("Cosmos client does not support getSkill/proposeSkillVersion.");
        }
        const proposeSkillVersion = client.proposeSkillVersion.bind(client);
        const skillId = validateRequiredId(params.skillId, "skillId");
        const files = validateSkillFiles(params.files);
        const changeNote = readOptionalString(params, "changeNote");
        const expectedResourceVersion = params.expectedResourceVersion !== undefined
          ? requireNonNegativeSafeInt(params.expectedResourceVersion, "expectedResourceVersion", "cosmos_manage_skills")
          : undefined;
        const detail = await client.getSkill(skillId, signal);
        if (
          expectedResourceVersion !== undefined &&
          detail.skill.resourceVersion !== undefined &&
          detail.skill.resourceVersion !== expectedResourceVersion
        ) {
          throw new Error(
            `Skill ${skillId} resource_version mismatch (expected ${expectedResourceVersion}, actual ${detail.skill.resourceVersion}).`,
          );
        }
        const lockedResourceVersion = expectedResourceVersion ?? detail.skill.resourceVersion;
        const fields: ApprovalPromptField[] = [
          { label: "Action", value: "propose_version", exact: true },
          { label: "Skill ID", value: detail.skill.skillId, exact: true },
          { label: "Slug", value: detail.skill.slug, exact: true },
          ...(lockedResourceVersion !== undefined
            ? [{ label: "Expected Resource Version", value: String(lockedResourceVersion) }]
            : []),
          ...(changeNote !== undefined ? [{ label: "Change Note", value: changeNote, kind: "payload" as const }] : []),
          ...buildSkillFileDisclosureFields(files),
        ];
        return {
          prompt: buildActionApprovalPrompt("Propose Cosmos Skill Version", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const res = await proposeSkillVersion({
                skillId,
                files,
                changeNote,
                expectedResourceVersion: lockedResourceVersion,
                signal: pollSignal,
              });
              return makeJsonResult(
                budgetedItemPayload(
                  { untrusted: true as const, untrustedContentLabel: UNTRUSTED_SKILL_HEADER },
                  "skill",
                  { skillId: cleanId(res.skill.skillId) ?? "" },
                  (remaining) =>
                    renderWithinBudget(remaining, remaining, (budget) => ({
                      ...summarizeSkillForAutomation(res.skill, Math.floor(budget / 2)),
                      ...(res.version
                        ? { version: summarizeSkillVersion(res.version, Math.floor(budget / 2)) }
                        : {}),
                    })),
                ),
              );
            } catch (err) {
              return makeErrorResult(
                `Cosmos propose-skill-version did not return a confirmed response (the version may already have been created). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      throw new Error('Invalid action: expected "create", "preview_import", "import", or "propose_version".');
    },
  );

  deps.registerMutatingTool(
    "cosmos_manage_triggers",
    "Cosmos: Manage Triggers",
    "Create or patch Augment Cosmos event sources (strict non-secret config allowlist) and create or update workflows. Requires interactive TUI one-shot approval.",
    Type.Object(
      {
        action: Type.Union(
          [
            Type.Literal("create_event_source"),
            Type.Literal("patch_event_source"),
            Type.Literal("create_workflow"),
            Type.Literal("update_workflow"),
          ],
          { description: "Trigger/workflow operation to perform." },
        ),
        eventSourceId: Type.Optional(singleLineIdSchema("Target event source ID (patch_event_source, create_workflow).")),
        workflowId: Type.Optional(singleLineIdSchema("Target workflow ID (update_workflow).")),
        expectedResourceVersion: Type.Optional(
          Type.Number({ minimum: 0, description: "Required optimistic-lock resourceVersion (patch_event_source, update_workflow)." }),
        ),
        name: Type.Optional(singleLineNameSchema("Resource display name.")),
        eventSourceType: Type.Optional(
          Type.Union(KNOWN_EVENT_SOURCE_TYPES.map((t) => Type.Literal(t)), {
            description: "Event source type (create_event_source only).",
          }),
        ),
        desiredSlug: Type.Optional(singleLineIdSchema("Optional desired slug (create_event_source, create_workflow).")),
        active: Type.Optional(Type.Boolean({ description: "Whether event source is active (patch_event_source)." })),
        config: Type.Optional(
          Type.Object({}, { additionalProperties: true, description: "Non-secret event source config object (create_event_source)." }),
        ),
        configPatch: Type.Optional(
          Type.Object({}, { additionalProperties: true, description: "Non-secret event source config patch (patch_event_source)." }),
        ),
        expertId: Type.Optional(singleLineIdSchema("Bound expert ID (create_workflow).")),
        enabled: Type.Optional(Type.Boolean({ description: "Whether workflow is enabled (default true on create_workflow)." })),
        description: Type.Optional(Type.String({ description: "Workflow description (create_workflow)." })),
        eventFilter: Type.Optional(
          Type.Object({}, { additionalProperties: true, description: "Workflow event filter object (create_workflow)." }),
        ),
        overrideAutoCleanupOnIdle: Type.Optional(Type.Boolean({ description: "Override auto-cleanup on idle." })),
        initialInstructions: Type.Optional(Type.String({ description: "Workflow initial instructions." })),
        actorUserId: Type.Optional(singleLineIdSchema("Actor user ID for workflow execution.")),
        perMinuteCreateAgentLimit: Type.Optional(
          Type.Number({ minimum: 0, description: "Non-negative integer rate limit per minute (0 clears limit)." }),
        ),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      const action = params.action;
      if (action === "create_event_source") {
        assertAllowedKeys(params, TRIGGER_CREATE_EVENT_SOURCE_ALLOWED_KEYS, "params");
        if (!client.createEventSource) {
          throw new Error("Cosmos client does not support createEventSource.");
        }
        const createEventSource = client.createEventSource.bind(client);
        const name = validateSingleLineInput(params.name, "name", {
          required: true,
          maxLength: MAX_AGENT_NAME_CHARS,
        }) as string;
        const eventSourceType = validateEventSourceType(params.eventSourceType);
        const desiredSlug = validateOptionalId(params.desiredSlug, "desiredSlug");
        const config = validateEventSourceConfig(params.config, eventSourceType, "config", "create");
        const fields: ApprovalPromptField[] = [
          { label: "Action", value: "create_event_source", exact: true },
          { label: "Name", value: name, exact: true },
          { label: "Event Source Type", value: eventSourceType, exact: true },
          ...(desiredSlug !== undefined ? [{ label: "Desired Slug", value: desiredSlug, exact: true }] : []),
          { label: "Config", value: "", kind: "json", json: config },
        ];
        return {
          prompt: buildActionApprovalPrompt("Create Cosmos Event Source", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const created = await createEventSource({
                name,
                eventSourceType,
                desiredSlug,
                config,
                signal: pollSignal,
              });
              return makeJsonResult(
                budgetedItemPayload(
                  { untrusted: true as const, untrustedContentLabel: UNTRUSTED_TRIGGER_HEADER },
                  "eventSource",
                  { eventSourceId: cleanId(created.eventSourceId) ?? "" },
                  (remaining) =>
                    renderWithinBudget(remaining, remaining, (budget) => summarizeEventSource(created, budget)),
                ),
              );
            } catch (err) {
              return makeErrorResult(
                `Cosmos create-event-source did not return a confirmed response (the event source may already have been created). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      if (action === "patch_event_source") {
        assertAllowedKeys(params, TRIGGER_PATCH_EVENT_SOURCE_ALLOWED_KEYS, "params");
        if (!client.getEventSource || !client.patchEventSource) {
          throw new Error("Cosmos client does not support getEventSource/patchEventSource.");
        }
        const patchEventSource = client.patchEventSource.bind(client);
        const eventSourceId = validateRequiredId(params.eventSourceId, "eventSourceId");
        const expectedResourceVersion = requireNonNegativeSafeInt(
          params.expectedResourceVersion,
          "expectedResourceVersion",
          "cosmos_manage_triggers",
        );
        const name = validateSingleLineInput(params.name, "name", { maxLength: MAX_AGENT_NAME_CHARS });
        const active = readOptionalBoolean(params, "active");
        const hasConfigPatch = params.configPatch !== undefined;
        if (name === undefined && active === undefined && !hasConfigPatch) {
          throw new Error("Invalid patch_event_source: specify at least one of name, active, or configPatch.");
        }
        const current = await client.getEventSource(eventSourceId, signal);
        if (current.resourceVersion === undefined || current.resourceVersion !== expectedResourceVersion) {
          throw new Error(
            `Event source ${eventSourceId} resource_version mismatch (expected ${expectedResourceVersion}, actual ${current.resourceVersion ?? "missing"}).`,
          );
        }
        const configPatch = hasConfigPatch
          ? validateEventSourceConfig(params.configPatch, current.eventSourceType, "configPatch", "patch")
          : undefined;
        const fields: ApprovalPromptField[] = [
          { label: "Action", value: "patch_event_source", exact: true },
          { label: "Event Source ID", value: current.eventSourceId, exact: true },
          { label: "Event Source Type", value: current.eventSourceType, exact: true },
          { label: "Current Name", value: current.name, exact: true },
          { label: "Current Active", value: String(current.active) },
          { label: "Expected Resource Version", value: String(expectedResourceVersion) },
          ...(name !== undefined ? [{ label: "New Name", value: name, exact: true }] : []),
          ...(active !== undefined
            ? [{ label: "Active Change", value: formatBooleanTransition(current.active, active) }]
            : []),
          ...(configPatch !== undefined
            ? [
                { label: "Current Config", value: "", kind: "json" as const, json: current.config },
                { label: "Config Patch", value: "", kind: "json" as const, json: configPatch },
              ]
            : []),
        ];
        return {
          prompt: buildActionApprovalPrompt("Patch Cosmos Event Source", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const updated = await patchEventSource({
                eventSourceId,
                expectedResourceVersion,
                name,
                active,
                configPatch,
                signal: pollSignal,
              });
              return makeJsonResult(
                budgetedItemPayload(
                  { untrusted: true as const, untrustedContentLabel: UNTRUSTED_TRIGGER_HEADER },
                  "eventSource",
                  { eventSourceId: cleanId(updated.eventSourceId) ?? "" },
                  (remaining) =>
                    renderWithinBudget(remaining, remaining, (budget) => summarizeEventSource(updated, budget)),
                ),
              );
            } catch (err) {
              return makeErrorResult(
                `Cosmos patch-event-source did not return a confirmed response (the change may already have taken effect). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      if (action === "create_workflow") {
        assertAllowedKeys(params, TRIGGER_CREATE_WORKFLOW_ALLOWED_KEYS, "params");
        if (!client.createWorkflow) {
          throw new Error("Cosmos client does not support createWorkflow.");
        }
        const createWorkflow = client.createWorkflow.bind(client);
        const eventSourceId = validateRequiredId(params.eventSourceId, "eventSourceId");
        const name = validateSingleLineInput(params.name, "name", {
          required: true,
          maxLength: MAX_AGENT_NAME_CHARS,
        }) as string;
        const expertId = validateRequiredId(params.expertId, "expertId");
        const enabled = readOptionalBoolean(params, "enabled") ?? true;
        const description = readOptionalString(params, "description");
        const desiredSlug = validateOptionalId(params.desiredSlug, "desiredSlug");
        const eventFilter = validateEventFilter(params.eventFilter);
        const overrideAutoCleanupOnIdle = readOptionalBoolean(params, "overrideAutoCleanupOnIdle");
        const initialInstructions = readOptionalString(params, "initialInstructions");
        const actorUserId = validateOptionalId(params.actorUserId, "actorUserId");
        const perMinuteCreateAgentLimit = params.perMinuteCreateAgentLimit !== undefined
          ? requireNonNegativeSafeInt(params.perMinuteCreateAgentLimit, "perMinuteCreateAgentLimit", "cosmos_manage_triggers")
          : undefined;
        const fields: ApprovalPromptField[] = [
          { label: "Action", value: "create_workflow", exact: true },
          { label: "Name", value: name, exact: true },
          { label: "Event Source ID", value: eventSourceId, exact: true },
          { label: "Expert ID", value: expertId, exact: true },
          { label: "Enabled", value: String(enabled) },
          ...(desiredSlug !== undefined ? [{ label: "Desired Slug", value: desiredSlug, exact: true }] : []),
          ...(actorUserId !== undefined ? [{ label: "Actor User ID", value: actorUserId, exact: true }] : []),
          ...(overrideAutoCleanupOnIdle !== undefined
            ? [{ label: "Override Auto Cleanup On Idle", value: String(overrideAutoCleanupOnIdle) }]
            : []),
          ...(perMinuteCreateAgentLimit !== undefined
            ? [{
                label: "Per-Minute Create Agent Limit",
                value: perMinuteCreateAgentLimit === 0 ? "0 (clears limit)" : String(perMinuteCreateAgentLimit),
              }]
            : []),
          ...(eventFilter !== undefined
            ? [{ label: "Event Filter", value: "", kind: "json" as const, json: eventFilter }]
            : []),
          ...(description !== undefined ? [{ label: "Description", value: description, kind: "payload" as const }] : []),
          ...(initialInstructions !== undefined
            ? [{ label: "Initial Instructions", value: initialInstructions, kind: "payload" as const }]
            : []),
        ];
        return {
          prompt: buildActionApprovalPrompt("Create Cosmos Workflow", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const created = await createWorkflow({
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
                signal: pollSignal,
              });
              return makeJsonResult(
                budgetedItemPayload(
                  { untrusted: true as const, untrustedContentLabel: UNTRUSTED_WORKFLOW_LABEL },
                  "workflow",
                  { workflowId: cleanId(created.workflowId) ?? "" },
                  (remaining) =>
                    renderWithinBudget(remaining, remaining, (budget) => summarizeWorkflow(created, budget)),
                ),
              );
            } catch (err) {
              return makeErrorResult(
                `Cosmos create-workflow did not return a confirmed response (the workflow may already have been created). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      if (action === "update_workflow") {
        assertAllowedKeys(params, TRIGGER_UPDATE_WORKFLOW_ALLOWED_KEYS, "params");
        if (!client.getWorkflow || !client.updateWorkflow) {
          throw new Error("Cosmos client does not support getWorkflow/updateWorkflow.");
        }
        const updateWorkflow = client.updateWorkflow.bind(client);
        const workflowId = validateRequiredId(params.workflowId, "workflowId");
        const expectedResourceVersion = requireNonNegativeSafeInt(
          params.expectedResourceVersion,
          "expectedResourceVersion",
          "cosmos_manage_triggers",
        );
        const name = validateSingleLineInput(params.name, "name", { maxLength: MAX_AGENT_NAME_CHARS });
        const enabled = readOptionalBoolean(params, "enabled");
        const overrideAutoCleanupOnIdle = readOptionalBoolean(params, "overrideAutoCleanupOnIdle");
        const initialInstructions = readOptionalString(params, "initialInstructions");
        const actorUserId = validateOptionalId(params.actorUserId, "actorUserId");
        const perMinuteCreateAgentLimit = params.perMinuteCreateAgentLimit !== undefined
          ? requireNonNegativeSafeInt(params.perMinuteCreateAgentLimit, "perMinuteCreateAgentLimit", "cosmos_manage_triggers")
          : undefined;
        if (
          name === undefined &&
          enabled === undefined &&
          overrideAutoCleanupOnIdle === undefined &&
          initialInstructions === undefined &&
          actorUserId === undefined &&
          perMinuteCreateAgentLimit === undefined
        ) {
          throw new Error("Invalid update_workflow: specify at least one field to update.");
        }
        const current = await client.getWorkflow(workflowId, signal);
        if (current.resourceVersion === undefined || current.resourceVersion !== expectedResourceVersion) {
          throw new Error(
            `Workflow ${workflowId} resource_version mismatch (expected ${expectedResourceVersion}, actual ${current.resourceVersion ?? "missing"}).`,
          );
        }
        const fields: ApprovalPromptField[] = [
          { label: "Action", value: "update_workflow", exact: true },
          { label: "Workflow ID", value: current.workflowId, exact: true },
          { label: "Expected Resource Version", value: String(expectedResourceVersion) },
          { label: "Current Name", value: current.name, exact: true },
          ...(name !== undefined ? [{ label: "New Name", value: name, exact: true }] : []),
          ...(enabled !== undefined
            ? [{ label: "Enabled Change", value: formatBooleanTransition(current.enabled, enabled) }]
            : []),
          ...(overrideAutoCleanupOnIdle !== undefined
            ? [{
                label: "Override Auto Cleanup On Idle Change",
                value: `${String(current.overrideAutoCleanupOnIdle ?? "unset")} → ${String(overrideAutoCleanupOnIdle)}`,
              }]
            : []),
          ...(actorUserId !== undefined
            ? [
                { label: "Current Actor User ID", value: current.actorUserId || "(none)", exact: true },
                { label: "New Actor User ID", value: actorUserId, exact: true },
              ]
            : []),
          ...(perMinuteCreateAgentLimit !== undefined
            ? [{
                label: "Per-Minute Create Agent Limit Change",
                value: `${String(current.perMinuteCreateAgentLimit ?? "unset")} → ${perMinuteCreateAgentLimit === 0 ? "0 (clears limit)" : String(perMinuteCreateAgentLimit)}`,
              }]
            : []),
          ...(initialInstructions !== undefined
            ? [
                { label: "Current Initial Instructions", value: current.initialInstructions || "(none)", kind: "payload" as const },
                { label: "New Initial Instructions", value: initialInstructions, kind: "payload" as const },
              ]
            : []),
        ];
        return {
          prompt: buildActionApprovalPrompt("Update Cosmos Workflow", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const updated = await updateWorkflow({
                workflowId,
                expectedResourceVersion,
                name,
                enabled,
                overrideAutoCleanupOnIdle,
                initialInstructions,
                actorUserId,
                perMinuteCreateAgentLimit,
                signal: pollSignal,
              });
              return makeJsonResult(
                budgetedItemPayload(
                  { untrusted: true as const, untrustedContentLabel: UNTRUSTED_WORKFLOW_LABEL },
                  "workflow",
                  { workflowId: cleanId(updated.workflowId) ?? "" },
                  (remaining) =>
                    renderWithinBudget(remaining, remaining, (budget) => summarizeWorkflow(updated, budget)),
                ),
              );
            } catch (err) {
              return makeErrorResult(
                `Cosmos update-workflow did not return a confirmed response (the workflow may already have been updated). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      throw new Error(
        'Invalid action: expected "create_event_source", "patch_event_source", "create_workflow", or "update_workflow".',
      );
    },
  );

  deps.registerMutatingTool(
    "cosmos_manage_webhook",
    "Cosmos: Manage Webhook",
    "Create or update an Augment Cosmos webhook (never sets webhook secrets; use /cosmos webhooks set-secret <id> in the interactive TUI). Create requires interactive ephemeral secret display.",
    Type.Object(
      {
        action: Type.Union([Type.Literal("create"), Type.Literal("update")], {
          description: 'Webhook action ("create" or "update"; "set_secret" is TUI-only).',
        }),
        webhookId: Type.Optional(singleLineIdSchema("Target webhook ID (update only).")),
        type: Type.Optional(
          singleLineIdSchema("Creatable webhook type (create only; vanta and pylon are not creatable)."),
        ),
        description: Type.Optional(Type.String({ description: "Webhook description." })),
        capturedHeaders: Type.Optional(
          Type.Array(singleLineIdSchema("Header name."), { description: "HTTP header names to capture." }),
        ),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, ctx, _settings, client) => {
      const action = params.action;
      if (action === "set_secret") {
        throw new Error(
          "Webhook secrets cannot be set via LLM tools; run /cosmos webhooks set-secret <id> in the interactive TUI.",
        );
      }

      if (action === "create") {
        assertAllowedKeys(params, WEBHOOK_CREATE_ALLOWED_KEYS, "params");
        if (!client.createWebhook) {
          throw new Error("Cosmos client does not support createWebhook.");
        }
        const createWebhook = client.createWebhook.bind(client);
        const type = validateWebhookType(params.type, true) as CreatableCosmosWebhookType;
        const explicitDescription = readOptionalString(params, "description");
        const description = explicitDescription ?? "";
        const capturedHeaders = params.capturedHeaders !== undefined
          ? validateStringArray(params.capturedHeaders, "capturedHeaders", MAX_WEBHOOK_HEADER_NAME_CHARS)
          : undefined;
        if (capturedHeaders !== undefined && capturedHeaders.length > MAX_WEBHOOK_CAPTURED_HEADERS) {
          throw new Error(`Invalid capturedHeaders: at most ${MAX_WEBHOOK_CAPTURED_HEADERS} headers are allowed.`);
        }
        assertCapturedHeadersAllowed(type, capturedHeaders);
        // Fail closed before approval and before HTTP so a one-time generated secret is never lost.
        if (!hasEphemeralSecretDisplay(ctx)) {
          throw new Error(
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
        return {
          prompt: buildActionApprovalPrompt("Create Cosmos Webhook", fields),
          commit: async (_freshSettings, pollSignal) => {
            if (!hasEphemeralSecretDisplay(ctx)) {
              return makeErrorResult(
                "Blocked webhook creation: ephemeral secret display is no longer available; nothing was created.",
              );
            }
            let res;
            try {
              res = await createWebhook({
                type,
                description,
                capturedHeaders,
                signal: pollSignal,
              });
            } catch (err) {
              return makeErrorResult(
                `Cosmos create-webhook did not return a confirmed response (the webhook may already have been created). Details: ${formatErrorMessage(err)}`,
              );
            }
            let modalFailed = false;
            if (res.secret.length > 0) {
              const displayOutcome = await showEphemeralSecretOnce(ctx, {
                title: "Cosmos Webhook Secret",
                label: `Webhook ${cleanOneLine(res.webhook?.webhookId, "new")}`,
                secret: res.secret,
                signal: pollSignal,
              });
              if (!displayOutcome.shown) {
                modalFailed = true;
              }
            }
            const scrubbedUrl = res.secret.length > 0 ? scrubKnownSecret(res.url, res.secret) : res.url;
            const payload = {
              untrusted: true as const,
              untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL,
              webhookId: res.webhook ? (cleanId(res.webhook.webhookId) ?? "") : "",
              secretReturned: res.secret.length > 0,
              secretSource: res.setupInstructions?.secretSource ?? "unknown",
              webhookUrl: boundedUrl(scrubbedUrl),
            };
            if (modalFailed) {
              const message =
                "Webhook was created, but the one-time secret could not be displayed; do NOT retry create; delete and recreate from /cosmos webhooks.";
              ctx.ui?.notify?.(message, "error");
              return {
                ...makeErrorResult(`${message} ${JSON.stringify(payload)}`),
                details: payload,
              };
            }
            if (!res.webhook) {
              const message =
                "Webhook creation returned a secret without a usable webhook ID; list webhooks before retrying.";
              return {
                ...makeErrorResult(`${message} ${JSON.stringify(payload)}`),
                details: payload,
              };
            }
            return makeJsonResult(payload);
          },
        };
      }

      if (action === "update") {
        assertAllowedKeys(params, WEBHOOK_UPDATE_ALLOWED_KEYS, "params");
        if (!client.getWebhook || !client.updateWebhook) {
          throw new Error("Cosmos client does not support getWebhook/updateWebhook.");
        }
        const updateWebhook = client.updateWebhook.bind(client);
        const webhookId = validateRequiredId(params.webhookId, "webhookId");
        const description = readOptionalString(params, "description");
        const capturedHeaders = params.capturedHeaders !== undefined
          ? validateStringArray(params.capturedHeaders, "capturedHeaders", MAX_WEBHOOK_HEADER_NAME_CHARS)
          : undefined;
        if (capturedHeaders !== undefined && capturedHeaders.length > MAX_WEBHOOK_CAPTURED_HEADERS) {
          throw new Error(`Invalid capturedHeaders: at most ${MAX_WEBHOOK_CAPTURED_HEADERS} headers are allowed.`);
        }
        if (description === undefined && capturedHeaders === undefined) {
          throw new Error("Invalid update: specify at least one of description or capturedHeaders.");
        }
        const current = await client.getWebhook(webhookId, signal);
        const fields: ApprovalPromptField[] = [
          { label: "Action", value: "update", exact: true },
          { label: "Webhook ID", value: current.webhookId, exact: true },
          { label: "Type", value: current.type, exact: true },
          ...(description !== undefined
            ? [
                { label: "Current Description", value: current.description ?? "(none)", kind: "payload" as const },
                { label: "New Description", value: description, kind: "payload" as const },
              ]
            : []),
          ...(capturedHeaders !== undefined
            ? [
                { label: "Current Captured Headers", value: "", kind: "json" as const, json: current.capturedHeaders },
                { label: "New Captured Headers", value: "", kind: "json" as const, json: capturedHeaders },
              ]
            : []),
        ];
        return {
          prompt: buildActionApprovalPrompt("Update Cosmos Webhook", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const res = await updateWebhook({
                webhookId,
                description,
                capturedHeaders,
                signal: pollSignal,
              });
              return makeJsonResult(
                budgetedItemPayload(
                  { untrusted: true as const, untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL },
                  "webhook",
                  { webhookId: cleanId(res.webhook.webhookId) ?? "" },
                  (remaining) =>
                    renderWithinBudget(remaining, remaining, (budget) => summarizeWebhook(res.webhook, budget)),
                ),
              );
            } catch (err) {
              return makeErrorResult(
                `Cosmos update-webhook did not return a confirmed response (the webhook may already have been updated). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      throw new Error('Invalid action: expected "create" or "update" ("set_secret" is TUI-only).');
    },
  );

  deps.registerMutatingTool(
    "cosmos_invoke_integration",
    "Cosmos: Invoke Integration Action",
    "Invoke an advertised non-disconnect action on an Augment Cosmos integration (never auto-opens a browser). To disconnect, use cosmos_delete_resource with resourceType: 'integration_disconnect'.",
    Type.Object(
      {
        integrationId: singleLineIdSchema("Target integration ID."),
        kind: singleLineIdSchema('Action kind currently advertised by the integration (except "disconnect").'),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      if (!client.listIntegrations || !client.invokeIntegrationAction) {
        throw new Error("Cosmos client does not support listIntegrations/invokeIntegrationAction.");
      }
      const invokeIntegrationAction = client.invokeIntegrationAction.bind(client);
      const integrationId = validateSingleLineInput(params.integrationId, "integrationId", {
        required: true,
        maxLength: MAX_RESOURCE_ID_CHARS,
      }) as string;
      const kind = validateSingleLineInput(params.kind, "kind", {
        required: true,
        maxLength: MAX_RESOURCE_ID_CHARS,
      }) as string;
      if (kind.trim().toLowerCase() === "disconnect") {
        throw new Error("Use cosmos_delete_resource with resourceType: 'integration_disconnect' to disconnect an integration.");
      }
      const list = await client.listIntegrations(signal);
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
      return {
        prompt: buildActionApprovalPrompt("Invoke Cosmos Integration Action", fields),
        commit: async (_freshSettings, pollSignal) => {
          try {
            const res = await invokeIntegrationAction({ integrationId, kind, signal: pollSignal });
            const base = {
              untrusted: true as const,
              untrustedContentLabel: UNTRUSTED_INTEGRATION_LABEL,
              integrationId: cleanId(integrationId) ?? "",
              kind: cleanMetadata(kind) ?? "",
              urlToOpen: boundedUrl(res.urlToOpen),
              message: clipNeutralized(res.message, MAX_METADATA_FIELD_CHARS),
            };
            if (!res.integration) {
              return makeJsonResult(base);
            }
            const returnedIntegration = res.integration;
            return makeJsonResult(
              budgetedItemPayload(
                base,
                "integration",
                { id: cleanId(returnedIntegration.id) ?? "" },
                (remaining) =>
                  renderWithinBudget(remaining, remaining, (budget) =>
                    summarizeIntegration(returnedIntegration, budget),
                  ),
              ),
            );
          } catch (err) {
            return makeErrorResult(
              `Cosmos invoke-integration did not return a confirmed response (the action may already have run). Details: ${formatErrorMessage(err)}`,
            );
          }
        },
      };
    },
  );
}
