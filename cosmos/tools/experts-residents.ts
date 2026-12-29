// Acyclic Cosmos tool registrations: resident version history, expert management, and resident management.
// Imports only leaf modules (no runtime import of client.ts, tools.ts, or ui.ts).

import {
  ENV_VAR_NAME_RE,
  MAX_ENV_VAR_NAME_CHARS,
  REDACTED_VALUE,
  SINGLE_LINE_DISALLOWED_RE,
  requireNonNegativeSafeInt,
  requirePositiveSafeInt,
  sanitizeForDisplay,
} from "../client-core.ts";
import { mergeResidentOverridesForDisplay } from "../client/residents.ts";
import {
  APPROVAL_PAYLOAD_CAP_NOTE,
  UNTRUSTED_RESIDENT_VERSION_LABEL,
  buildActionApprovalPrompt,
  buildExpertDisclosureFields,
  buildResidentDisclosureFields,
  clipTextToBudget,
  type ApprovalPromptField,
} from "../format.ts";
import {
  MAX_AGENT_NAME_CHARS,
  MAX_LIST_LIMIT,
  MAX_METADATA_FIELD_CHARS,
  MAX_TAGS,
  MAX_TAG_CHARS,
  SINGLE_LINE_SCHEMA_PATTERN,
  assertAllowedKeys,
  budgetedItemPayload,
  budgetedListPayload,
  capRecordForOutput,
  cleanId,
  cleanMetadata,
  clipName,
  findDeletedExpert,
  findDeletedResident,
  formatErrorMessage,
  makeErrorResult,
  makeJsonResult,
  neutralizeText,
  readOptionalBoolean,
  readOptionalString,
  renderWithinBudget,
  sanitizeResidentOverridesForOutput,
  sanitizeResidentPresenceForOutput,
  summarizeExpert,
  summarizeResident,
  validateOptionalId,
  validateRequiredId,
  validateRoutingTarget,
  validateSingleLineInput,
  type CosmosToolsApiLike,
} from "../tools-shared.ts";
import {
  isRecord,
  type CosmosCapabilitySource,
  type CosmosCloneRepo,
  type CosmosCreateExpertParams,
  type CosmosCreateResidentParams,
  type CosmosExpertPatch,
  type CosmosExpertVmConfigPatch,
  type CosmosResidentConfigInput,
  type CosmosResidentEnvironmentOverride,
  type CosmosResidentOverrides,
  type CosmosResidentOverridesPatch,
  type CosmosResidentPresence,
  type CosmosResidentPresencePatch,
  type CosmosResidentSlackPresencePatch,
  type CosmosResidentVersion,
  type CosmosSkillPins,
  type CosmosUpdateResidentParams,
} from "../types.ts";
import type { CosmosOpsToolsDeps } from "./ops.ts";

const ENV_SECRET_REJECTION_MESSAGE =
  "Environment variable values cannot be supplied via LLM tools; use /cosmos experts in the interactive TUI.";
const REDACTED_VALUE_LOWER = REDACTED_VALUE.toLowerCase();

const FORBIDDEN_SECRET_KEYS: ReadonlySet<string> = new Set([
  "envvarupserts",
  "environmentvariables",
  "envvars",
]);

const CAPABILITY_SOURCE_VALUES = ["unspecified", "builtin_capabilities", "names"] as const;
const EXPERT_OR_RESIDENT_SCOPES = ["TENANT", "USER"] as const;

const EXPERT_CREATE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "scope",
  "name",
  "description",
  "userInstructions",
  "model",
  "reasoningEffort",
  "desiredSlug",
  "spaceId",
  "capabilitySource",
  "builtinCapabilities",
  "capabilityNames",
  "mcpConfigIds",
  "cloneRepos",
  "skillPins",
  "tags",
  "vmConfig",
  "routingTarget",
  "hidden",
]);

const EXPERT_PATCH_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "expertId",
  "expectedResourceVersion",
  "name",
  "description",
  "userInstructions",
  "model",
  "reasoningEffort",
  "spaceId",
  "capabilitySource",
  "mcpConfigIds",
  "cloneRepos",
  "skillPins",
  "tags",
  "vmConfig",
  "envVarDeletes",
]);

const EXPERT_RESTORE_ALLOWED_KEYS: ReadonlySet<string> = new Set(["action", "expertId"]);

const RESIDENT_CREATE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "scope",
  "name",
  "expertId",
  "description",
  "initialMessage",
  "overrides",
  "runAsUserId",
  "presence",
  "icon",
  "tags",
]);

const RESIDENT_UPDATE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "action",
  "residentId",
  "expectedResourceVersion",
  "scope",
  "name",
  "expertId",
  "description",
  "initialMessage",
  "overrides",
  "runAsUserId",
  "presence",
  "icon",
  "tags",
]);

const RESIDENT_RESTORE_ALLOWED_KEYS: ReadonlySet<string> = new Set(["action", "residentId"]);

const VM_CONFIG_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "baseImage",
  "baseImageId",
  "snapshotId",
  "imageSource",
  "cpuCores",
  "memoryMib",
  "timeoutSeconds",
  "idleTimeoutSeconds",
  "installGitCredentials",
  "installUserSecrets",
  "cloneRepos",
]);

const CLONE_REPO_ALLOWED_KEYS: ReadonlySet<string> = new Set(["owner", "name", "branch"]);
const SKILL_PINS_ALLOWED_KEYS: ReadonlySet<string> = new Set(["skillIds", "onlyPinned"]);
const OVERRIDES_ALLOWED_KEYS: ReadonlySet<string> = new Set(["model", "reasoningEffort", "environment"]);
const PRESENCE_ALLOWED_KEYS: ReadonlySet<string> = new Set(["slack"]);
const SLACK_PRESENCE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "mentionable",
  "usergroupHandle",
  "homeChannelId",
  "directMessagesEnabled",
]);

// Recursively blocks env-var-value keys (normalized) and "[REDACTED]" placeholders in keys or values.
function assertNoForbiddenEnvSecrets(value: unknown, seen = new WeakSet<object>()): void {
  if (typeof value === "string") {
    if (value.toLowerCase().includes(REDACTED_VALUE_LOWER)) {
      throw new Error(ENV_SECRET_REJECTION_MESSAGE);
    }
    return;
  }
  if (typeof value !== "object" || value === null) return;
  if (seen.has(value)) return;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      assertNoForbiddenEnvSecrets(item, seen);
    }
    return;
  }
  for (const [key, entry] of Object.entries(value)) {
    const cleanKey = sanitizeForDisplay(key).toLowerCase();
    const normalized = cleanKey.replace(/[^a-z0-9]/g, "");
    if (cleanKey.includes(REDACTED_VALUE_LOWER) || FORBIDDEN_SECRET_KEYS.has(normalized)) {
      throw new Error(ENV_SECRET_REJECTION_MESSAGE);
    }
    assertNoForbiddenEnvSecrets(entry, seen);
  }
}

function parseScope(raw: unknown, required: true): "TENANT" | "USER";
function parseScope(raw: unknown, required: false): "TENANT" | "USER" | undefined;
function parseScope(raw: unknown, required: boolean): "TENANT" | "USER" | undefined {
  if (raw === undefined) {
    if (required) throw new Error('Invalid scope: expected "TENANT" or "USER".');
    return undefined;
  }
  if (raw === "TENANT" || raw === "USER") return raw;
  throw new Error('Invalid scope: expected "TENANT" or "USER".');
}

function parseCapabilitySource(raw: unknown): CosmosCapabilitySource | undefined {
  if (raw === undefined) return undefined;
  if (raw === "unspecified" || raw === "builtin_capabilities" || raw === "names") return raw;
  throw new Error('Invalid capabilitySource: expected "unspecified", "builtin_capabilities", or "names".');
}

function parseSingleLineStringArray(raw: unknown, fieldName: string): string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new Error(`Invalid ${fieldName}: expected an array of strings.`);
  }
  return raw.map((item, idx) =>
    validateSingleLineInput(item, `${fieldName}[${idx}]`, { required: true }) as string,
  );
}

function parseBuiltinCapabilities(raw: unknown): Array<number | string> | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new Error("Invalid builtinCapabilities: expected an array of numbers or strings.");
  }
  return raw.map((item, idx) => {
    if (typeof item === "number") {
      if (!Number.isSafeInteger(item) || item < 0) {
        throw new Error(`Invalid builtinCapabilities[${idx}]: expected a non-negative safe integer.`);
      }
      return item;
    }
    return validateSingleLineInput(item, `builtinCapabilities[${idx}]`, { required: true }) as string;
  });
}

function parseEnvVarDeletes(raw: unknown): string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new Error("Invalid envVarDeletes: expected an array of environment variable names.");
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < raw.length; i++) {
    const entry = raw[i];
    if (
      typeof entry !== "string" ||
      entry.length === 0 ||
      entry.length > MAX_ENV_VAR_NAME_CHARS ||
      !ENV_VAR_NAME_RE.test(entry)
    ) {
      throw new Error(
        `Invalid envVarDeletes[${i}]: expected env var name matching /^[A-Za-z_][A-Za-z0-9_]*$/ (<= ${MAX_ENV_VAR_NAME_CHARS} chars).`,
      );
    }
    if (!seen.has(entry)) {
      seen.add(entry);
      out.push(entry);
    }
  }
  return out;
}

function parseCloneRepos(raw: unknown, fieldName = "cloneRepos"): CosmosCloneRepo[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new Error(`Invalid ${fieldName}: expected an array.`);
  }
  return raw.map((entry, idx) => {
    if (!isRecord(entry)) {
      throw new Error(`Invalid ${fieldName}[${idx}]: expected an object.`);
    }
    assertAllowedKeys(entry, CLONE_REPO_ALLOWED_KEYS, `${fieldName}[${idx}]`);
    const owner = validateRequiredId(entry.owner, `${fieldName}[${idx}].owner`);
    const name = validateRequiredId(entry.name, `${fieldName}[${idx}].name`);
    const branch = validateOptionalId(entry.branch, `${fieldName}[${idx}].branch`);
    return branch !== undefined ? { owner, name, branch } : { owner, name };
  });
}

function parseSkillPins(raw: unknown): CosmosSkillPins | undefined {
  if (raw === undefined) return undefined;
  if (!isRecord(raw)) {
    throw new Error("Invalid skillPins: expected an object.");
  }
  assertAllowedKeys(raw, SKILL_PINS_ALLOWED_KEYS, "skillPins");
  const skillIds = parseSingleLineStringArray(raw.skillIds, "skillPins.skillIds");
  if (!skillIds) {
    throw new Error("Invalid skillPins.skillIds: expected an array of strings.");
  }
  if (typeof raw.onlyPinned !== "boolean") {
    throw new Error("Invalid skillPins.onlyPinned: expected a boolean.");
  }
  return { skillIds, onlyPinned: raw.onlyPinned };
}

function parseTagMap(raw: unknown): Record<string, string> | undefined {
  if (raw === undefined) return undefined;
  if (!isRecord(raw)) {
    throw new Error("Invalid tags: expected an object mapping string keys to string values.");
  }
  const entries = Object.entries(raw);
  if (entries.length > MAX_TAGS) {
    throw new Error(`Invalid tags: exceeds maximum of ${MAX_TAGS} tags.`);
  }
  const validated: Array<[string, string]> = [];
  for (const [key, value] of entries) {
    if (
      key.trim().length === 0 ||
      key !== key.trim() ||
      key.length > MAX_TAG_CHARS ||
      SINGLE_LINE_DISALLOWED_RE.test(key)
    ) {
      throw new Error(
        `Invalid tags key: must be 1..${MAX_TAG_CHARS} single-line characters without leading/trailing whitespace or control characters.`,
      );
    }
    if (typeof value !== "string" || SINGLE_LINE_DISALLOWED_RE.test(value)) {
      throw new Error(`Invalid tags[${key}]: expected single-line text without control characters.`);
    }
    validated.push([key, value]);
  }
  return Object.fromEntries(validated);
}

function parseVmConfigPatch(raw: unknown): CosmosExpertVmConfigPatch | undefined {
  if (raw === undefined) return undefined;
  if (!isRecord(raw)) {
    throw new Error("Invalid vmConfig: expected an object.");
  }
  assertAllowedKeys(raw, VM_CONFIG_ALLOWED_KEYS, "vmConfig");
  const out: CosmosExpertVmConfigPatch = {};
  const baseImage = validateOptionalId(raw.baseImage, "vmConfig.baseImage");
  if (baseImage !== undefined) out.baseImage = baseImage;
  const baseImageId = validateOptionalId(raw.baseImageId, "vmConfig.baseImageId");
  if (baseImageId !== undefined) out.baseImageId = baseImageId;
  const snapshotId = validateOptionalId(raw.snapshotId, "vmConfig.snapshotId");
  if (snapshotId !== undefined) out.snapshotId = snapshotId;
  const imageSource = validateOptionalId(raw.imageSource, "vmConfig.imageSource");
  if (imageSource !== undefined) out.imageSource = imageSource;
  if (raw.cpuCores !== undefined) {
    out.cpuCores = requirePositiveSafeInt(raw.cpuCores, "vmConfig.cpuCores", "cosmos_manage_expert");
  }
  if (raw.memoryMib !== undefined) {
    out.memoryMib = requirePositiveSafeInt(raw.memoryMib, "vmConfig.memoryMib", "cosmos_manage_expert");
  }
  if (raw.timeoutSeconds !== undefined) {
    out.timeoutSeconds = requirePositiveSafeInt(raw.timeoutSeconds, "vmConfig.timeoutSeconds", "cosmos_manage_expert");
  }
  if (raw.idleTimeoutSeconds !== undefined) {
    out.idleTimeoutSeconds = requirePositiveSafeInt(
      raw.idleTimeoutSeconds,
      "vmConfig.idleTimeoutSeconds",
      "cosmos_manage_expert",
    );
  }
  const installGitCredentials = readOptionalBoolean(raw, "installGitCredentials");
  if (installGitCredentials !== undefined) out.installGitCredentials = installGitCredentials;
  const installUserSecrets = readOptionalBoolean(raw, "installUserSecrets");
  if (installUserSecrets !== undefined) out.installUserSecrets = installUserSecrets;
  const cloneRepos = parseCloneRepos(raw.cloneRepos, "vmConfig.cloneRepos");
  if (cloneRepos !== undefined) out.cloneRepos = cloneRepos;
  return out;
}

function parseResidentEnvironmentOverride(raw: unknown): CosmosResidentEnvironmentOverride {
  if (!isRecord(raw)) {
    throw new Error("Invalid overrides.environment: expected an object.");
  }
  const envType = raw.type;
  if (envType === "base_image") {
    assertAllowedKeys(raw, new Set(["type", "baseImageId", "cpuCores", "memoryMib"]), "overrides.environment");
    const out: CosmosResidentEnvironmentOverride = { type: "base_image" };
    const baseImageId = validateOptionalId(raw.baseImageId, "overrides.environment.baseImageId");
    if (baseImageId !== undefined) out.baseImageId = baseImageId;
    if (raw.cpuCores !== undefined) {
      out.cpuCores = requirePositiveSafeInt(raw.cpuCores, "overrides.environment.cpuCores", "cosmos_manage_resident");
    }
    if (raw.memoryMib !== undefined) {
      out.memoryMib = requirePositiveSafeInt(
        raw.memoryMib,
        "overrides.environment.memoryMib",
        "cosmos_manage_resident",
      );
    }
    return out;
  }
  if (envType === "daemon") {
    assertAllowedKeys(raw, new Set(["type", "daemonVmId"]), "overrides.environment");
    return {
      type: "daemon",
      daemonVmId: validateRequiredId(raw.daemonVmId, "overrides.environment.daemonVmId"),
    };
  }
  if (envType === "pool") {
    assertAllowedKeys(raw, new Set(["type", "daemonPoolId"]), "overrides.environment");
    return {
      type: "pool",
      daemonPoolId: validateRequiredId(raw.daemonPoolId, "overrides.environment.daemonPoolId"),
    };
  }
  throw new Error('Invalid overrides.environment.type: expected "base_image", "daemon", or "pool".');
}

function parseResidentOverridesCreate(raw: unknown): CosmosResidentOverrides | undefined {
  if (raw === undefined) return undefined;
  if (!isRecord(raw)) {
    throw new Error("Invalid overrides: expected an object.");
  }
  assertAllowedKeys(raw, OVERRIDES_ALLOWED_KEYS, "overrides");
  const out: CosmosResidentOverrides = {};
  const model = validateOptionalId(raw.model, "overrides.model");
  if (model !== undefined) out.model = model;
  if (raw.reasoningEffort !== undefined) {
    if (typeof raw.reasoningEffort !== "string" || SINGLE_LINE_DISALLOWED_RE.test(raw.reasoningEffort)) {
      throw new Error("Invalid overrides.reasoningEffort: expected single-line text without control characters.");
    }
    out.reasoningEffort = raw.reasoningEffort.trim();
  }
  if (raw.environment !== undefined) {
    out.environment = parseResidentEnvironmentOverride(raw.environment);
  }
  return out;
}

function parseResidentOverridesPatch(raw: unknown): CosmosResidentOverridesPatch | null | undefined {
  if (raw === undefined) return undefined;
  if (raw === null) return null;
  if (!isRecord(raw)) {
    throw new Error("Invalid overrides: expected an object or null.");
  }
  assertAllowedKeys(raw, OVERRIDES_ALLOWED_KEYS, "overrides");
  const out: CosmosResidentOverridesPatch = {};
  if (raw.model === null) {
    out.model = null;
  } else if (raw.model !== undefined) {
    out.model = validateRequiredId(raw.model, "overrides.model");
  }
  if (raw.reasoningEffort === null) {
    out.reasoningEffort = null;
  } else if (raw.reasoningEffort !== undefined) {
    if (typeof raw.reasoningEffort !== "string" || SINGLE_LINE_DISALLOWED_RE.test(raw.reasoningEffort)) {
      throw new Error("Invalid overrides.reasoningEffort: expected single-line text without control characters.");
    }
    out.reasoningEffort = raw.reasoningEffort.trim();
  }
  if (raw.environment === null) {
    out.environment = null;
  } else if (raw.environment !== undefined) {
    out.environment = parseResidentEnvironmentOverride(raw.environment);
  }
  if (Object.keys(out).length === 0) {
    throw new Error("Invalid overrides: specify at least one field to update or clear.");
  }
  return out;
}

function parseResidentPresenceCreate(raw: unknown): CosmosResidentPresence | undefined {
  if (raw === undefined) return undefined;
  if (!isRecord(raw)) {
    throw new Error("Invalid presence: expected an object.");
  }
  assertAllowedKeys(raw, PRESENCE_ALLOWED_KEYS, "presence");
  const out: CosmosResidentPresence = {};
  if (raw.slack !== undefined) {
    if (!isRecord(raw.slack)) {
      throw new Error("Invalid presence.slack: expected an object.");
    }
    assertAllowedKeys(raw.slack, SLACK_PRESENCE_ALLOWED_KEYS, "presence.slack");
    if (typeof raw.slack.mentionable !== "boolean") {
      throw new Error("Invalid presence.slack.mentionable: expected a boolean.");
    }
    const slack: NonNullable<CosmosResidentPresence["slack"]> = {
      mentionable: raw.slack.mentionable,
    };
    const usergroupHandle = validateOptionalId(raw.slack.usergroupHandle, "presence.slack.usergroupHandle");
    if (usergroupHandle !== undefined) slack.usergroupHandle = usergroupHandle;
    const homeChannelId = validateOptionalId(raw.slack.homeChannelId, "presence.slack.homeChannelId");
    if (homeChannelId !== undefined) slack.homeChannelId = homeChannelId;
    const directMessagesEnabled = readOptionalBoolean(raw.slack, "directMessagesEnabled");
    if (directMessagesEnabled !== undefined) slack.directMessagesEnabled = directMessagesEnabled;
    out.slack = slack;
  }
  return out;
}

function parseResidentPresencePatch(raw: unknown): CosmosResidentPresencePatch | null | undefined {
  if (raw === undefined) return undefined;
  if (raw === null) return null;
  if (!isRecord(raw)) {
    throw new Error("Invalid presence: expected an object or null.");
  }
  assertAllowedKeys(raw, PRESENCE_ALLOWED_KEYS, "presence");
  const out: CosmosResidentPresencePatch = {};
  if (raw.slack === null) {
    out.slack = null;
  } else if (raw.slack !== undefined) {
    if (!isRecord(raw.slack)) {
      throw new Error("Invalid presence.slack: expected an object or null.");
    }
    assertAllowedKeys(raw.slack, SLACK_PRESENCE_ALLOWED_KEYS, "presence.slack");
    const slack: CosmosResidentSlackPresencePatch = {};
    const mentionable = readOptionalBoolean(raw.slack, "mentionable");
    if (mentionable !== undefined) slack.mentionable = mentionable;
    if (raw.slack.usergroupHandle === null) {
      slack.usergroupHandle = null;
    } else if (raw.slack.usergroupHandle !== undefined) {
      slack.usergroupHandle = validateRequiredId(raw.slack.usergroupHandle, "presence.slack.usergroupHandle");
    }
    if (raw.slack.homeChannelId === null) {
      slack.homeChannelId = null;
    } else if (raw.slack.homeChannelId !== undefined) {
      slack.homeChannelId = validateRequiredId(raw.slack.homeChannelId, "presence.slack.homeChannelId");
    }
    if (raw.slack.directMessagesEnabled === null) {
      slack.directMessagesEnabled = null;
    } else if (raw.slack.directMessagesEnabled !== undefined) {
      if (typeof raw.slack.directMessagesEnabled !== "boolean") {
        throw new Error("Invalid presence.slack.directMessagesEnabled: expected a boolean.");
      }
      slack.directMessagesEnabled = raw.slack.directMessagesEnabled;
    }
    if (Object.keys(slack).length === 0) {
      throw new Error("Invalid presence.slack: specify at least one field to update or clear.");
    }
    out.slack = slack;
  }
  if (Object.keys(out).length === 0) {
    throw new Error("Invalid presence: specify at least one field to update or clear.");
  }
  return out;
}

function summarizeResidentVersion(version: CosmosResidentVersion, maxTextChars: number) {
  const cfg = version.config;
  const name = cfg?.name !== undefined ? clipName(cfg.name, maxTextChars) : undefined;
  const description = cfg?.description !== undefined
    ? clipTextToBudget(neutralizeText(cfg.description), maxTextChars)
    : undefined;
  const initialMessage = cfg?.initialMessage !== undefined
    ? clipTextToBudget(neutralizeText(cfg.initialMessage), maxTextChars)
    : undefined;
  const cappedTags = cfg && Object.keys(cfg.tags).length > 0 ? capRecordForOutput(cfg.tags) : undefined;
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_RESIDENT_VERSION_LABEL,
    resourceVersion: version.resourceVersion,
    scope: version.scope,
    ...(version.modifiedBy !== undefined ? { modifiedBy: cleanMetadata(version.modifiedBy) } : {}),
    ...(version.modifiedAt !== undefined ? { modifiedAt: cleanMetadata(version.modifiedAt) } : {}),
    ...(version.changeType !== undefined ? { changeType: cleanMetadata(version.changeType) } : {}),
    ...(cfg
      ? {
          config: {
            ...(name !== undefined ? { name: name.text, ...(name.truncated ? { nameTruncated: true } : {}) } : {}),
            ...(cfg.expertId !== undefined ? { expertId: cleanId(cfg.expertId) ?? "" } : {}),
            ...(description !== undefined
              ? { description: description.text, ...(description.truncated ? { descriptionTruncated: true } : {}) }
              : {}),
            ...(initialMessage !== undefined
              ? {
                  initialMessage: initialMessage.text,
                  ...(initialMessage.truncated ? { initialMessageTruncated: true } : {}),
                }
              : {}),
            ...(cfg.overrides !== undefined
              ? { overrides: sanitizeResidentOverridesForOutput(cfg.overrides) }
              : {}),
            ...(cfg.presence !== undefined
              ? { presence: sanitizeResidentPresenceForOutput(cfg.presence) }
              : {}),
            ...(cappedTags !== undefined ? { tags: cappedTags.record } : {}),
            ...(cappedTags && cappedTags.omittedCount > 0 ? { tagsOmittedCount: cappedTags.omittedCount } : {}),
            ...(cappedTags && cappedTags.valuesClipped ? { tagsTruncated: true } : {}),
            ...(cfg.runAsUserId !== undefined ? { runAsUserId: cleanId(cfg.runAsUserId) ?? "" } : {}),
            ...(cfg.icon !== undefined ? { icon: cleanMetadata(cfg.icon) } : {}),
          },
        }
      : {}),
  };
}

export function registerCosmosExpertsResidentsTools<TSchema = unknown, TObject extends TSchema = TSchema>(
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
  const scopeSchema = (description: string) =>
    Type.Union(
      EXPERT_OR_RESIDENT_SCOPES.map((s) => Type.Literal(s)),
      { description },
    );
  const capabilitySourceSchema = Type.Union(
    CAPABILITY_SOURCE_VALUES.map((s) => Type.Literal(s)),
    { description: "Capability source mode." },
  );
  const cloneReposSchema = Type.Array(
    Type.Object(
      {
        owner: singleLineIdSchema("Repository owner or org."),
        name: singleLineIdSchema("Repository name."),
        branch: Type.Optional(singleLineIdSchema("Optional branch name.")),
      },
      { additionalProperties: false },
    ),
    { description: "Repositories to clone into the VM." },
  );
  const skillPinsSchema = Type.Object(
    {
      skillIds: Type.Array(singleLineIdSchema("Pinned skill ID."), { description: "Skill IDs to pin." }),
      onlyPinned: Type.Boolean({ description: "Restrict session to pinned skills only." }),
    },
    { additionalProperties: false },
  );
  const tagsMapSchema = Type.Object(
    {},
    {
      additionalProperties: Type.String({
        maxLength: MAX_METADATA_FIELD_CHARS,
        pattern: "^[^\\r\\n\\t\\x00-\\x1f\\x7f\\u2028\\u2029]*$",
        description: "Single-line tag value.",
      }),
      description: `Optional tag map (string keys to single-line string values; max ${MAX_TAGS} entries).`,
    },
  );
  const vmConfigSchema = Type.Object(
    {
      baseImage: Type.Optional(singleLineIdSchema("Base image name.")),
      baseImageId: Type.Optional(singleLineIdSchema("Base image ID.")),
      snapshotId: Type.Optional(singleLineIdSchema("Snapshot ID.")),
      imageSource: Type.Optional(singleLineIdSchema("Image source identifier.")),
      cpuCores: Type.Optional(Type.Number({ minimum: 1, description: "CPU cores (positive integer)." })),
      memoryMib: Type.Optional(Type.Number({ minimum: 1, description: "Memory in MiB (positive integer)." })),
      timeoutSeconds: Type.Optional(Type.Number({ minimum: 1, description: "Timeout seconds (positive integer)." })),
      idleTimeoutSeconds: Type.Optional(
        Type.Number({ minimum: 1, description: "Idle timeout seconds (positive integer)." }),
      ),
      installGitCredentials: Type.Optional(Type.Boolean({ description: "Install git credentials in VM." })),
      installUserSecrets: Type.Optional(Type.Boolean({ description: "Install user secrets in VM." })),
      cloneRepos: Type.Optional(cloneReposSchema),
    },
    { additionalProperties: false, description: "Non-secret VM config fields only (env var values forbidden)." },
  );
  const routingTargetSchema = Type.Union(
    [
      Type.Object({ poolId: singleLineIdSchema("Target daemon pool ID.") }, { additionalProperties: false }),
      Type.Object({ daemonVmId: singleLineIdSchema("Target daemon VM ID.") }, { additionalProperties: false }),
    ],
    { description: "Routing target (create only): exactly one of poolId or daemonVmId." },
  );
  const residentOverridesSchema = Type.Object(
    {
      model: Type.Optional(
        Type.Nullable(singleLineIdSchema("Override model ID."), {
          description: "Override model ID (update only: null clears; omit to keep).",
        }),
      ),
      reasoningEffort: Type.Optional(
        Type.Nullable(Type.String({ description: "Override reasoning effort." }), {
          description: "Override reasoning effort (update only: null clears; omit to keep).",
        }),
      ),
      environment: Type.Optional(
        Type.Nullable(
          Type.Union(
            [
              Type.Object(
                {
                  type: Type.Literal("base_image"),
                  baseImageId: Type.Optional(singleLineIdSchema("Base image ID.")),
                  cpuCores: Type.Optional(Type.Number({ minimum: 1, description: "CPU cores." })),
                  memoryMib: Type.Optional(Type.Number({ minimum: 1, description: "Memory MiB." })),
                },
                { additionalProperties: false },
              ),
              Type.Object(
                {
                  type: Type.Literal("daemon"),
                  daemonVmId: singleLineIdSchema("Target daemon VM ID."),
                },
                { additionalProperties: false },
              ),
              Type.Object(
                {
                  type: Type.Literal("pool"),
                  daemonPoolId: singleLineIdSchema("Target daemon pool ID."),
                },
                { additionalProperties: false },
              ),
            ],
            { description: "Mutually exclusive execution environment override." },
          ),
          { description: "Execution environment override (update only: null clears; omit to keep)." },
        ),
      ),
    },
    { additionalProperties: false },
  );
  const residentPresenceSchema = Type.Object(
    {
      slack: Type.Optional(
        Type.Nullable(
          Type.Object(
            {
              mentionable: Type.Optional(
                Type.Boolean({ description: "Whether the resident is mentionable in Slack (required on create)." }),
              ),
              usergroupHandle: Type.Optional(
                Type.Nullable(singleLineIdSchema("Slack usergroup handle."), {
                  description: "Slack usergroup handle (update only: null clears; omit to keep).",
                }),
              ),
              homeChannelId: Type.Optional(
                Type.Nullable(singleLineIdSchema("Slack home channel ID."), {
                  description: "Slack home channel ID (update only: null clears; omit to keep).",
                }),
              ),
              directMessagesEnabled: Type.Optional(
                Type.Nullable(Type.Boolean({ description: "Enable Slack direct messages." }), {
                  description: "Enable Slack direct messages (update only: null clears; omit to keep).",
                }),
              ),
            },
            { additionalProperties: false },
          ),
          { description: "Slack presence settings (update only: null clears; omit to keep)." },
        ),
      ),
    },
    { additionalProperties: false },
  );

  deps.registerReadTool(
    "cosmos_list_resident_versions",
    "Cosmos: List Resident Versions",
    "List version history for an Augment Cosmos cloud resident, or inspect a single version by resourceVersion.",
    Type.Object(
      {
        residentId: singleLineIdSchema("Resident ID to inspect version history for."),
        resourceVersion: Type.Optional(
          Type.Number({ minimum: 0, description: "Optional version number (>= 0) to inspect a single version." }),
        ),
        limit: Type.Optional(
          Type.Number({ minimum: 1, maximum: MAX_LIST_LIMIT, description: "Max versions to return (1-100)." }),
        ),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, _settings, client) => {
      const residentId = validateRequiredId(params.residentId, "residentId");
      const envelope = {
        untrustedContentLabel: UNTRUSTED_RESIDENT_VERSION_LABEL,
        residentId: neutralizeText(residentId),
      };
      if (params.resourceVersion !== undefined) {
        if (!client.getResidentVersion) {
          throw new Error("Cosmos client does not support getResidentVersion.");
        }
        const resourceVersion = requireNonNegativeSafeInt(
          params.resourceVersion,
          "resourceVersion",
          "cosmos_list_resident_versions",
        );
        const version = await client.getResidentVersion({ residentId, resourceVersion, signal });
        const stub = {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_RESIDENT_VERSION_LABEL,
          resourceVersion: version.resourceVersion,
          scope: version.scope,
          truncated: true as const,
        };
        return budgetedItemPayload(envelope, "version", stub, (remaining) =>
          renderWithinBudget(MAX_METADATA_FIELD_CHARS, remaining, (budget) =>
            summarizeResidentVersion(version, budget),
          ),
        );
      }
      if (!client.listResidentVersions) {
        throw new Error("Cosmos client does not support listResidentVersions.");
      }
      let limit: number | undefined;
      if (params.limit !== undefined) {
        if (
          typeof params.limit !== "number" ||
          !Number.isSafeInteger(params.limit) ||
          params.limit < 1 ||
          params.limit > MAX_LIST_LIMIT
        ) {
          throw new Error(`Invalid limit: expected an integer between 1 and ${MAX_LIST_LIMIT}.`);
        }
        limit = params.limit;
      }
      const res = await client.listResidentVersions({ residentId, limit, signal });
      return budgetedListPayload(envelope, "versions", res.versions, (version, remaining) =>
        renderWithinBudget(MAX_METADATA_FIELD_CHARS, remaining, (budget) =>
          summarizeResidentVersion(version, budget),
        ),
      );
    },
  );

  deps.registerMutatingTool(
    "cosmos_manage_expert",
    "Cosmos: Manage Expert",
    `Create, patch, or restore an Augment Cosmos expert (requires interactive TUI one-shot approval). Environment variable values are forbidden; use /cosmos experts in the interactive TUI for secrets. ${APPROVAL_PAYLOAD_CAP_NOTE}`,
    Type.Object(
      {
        action: Type.Union([Type.Literal("create"), Type.Literal("patch"), Type.Literal("restore")], {
          description: "Expert management action.",
        }),
        expertId: Type.Optional(singleLineIdSchema("Expert ID (required for patch/restore).")),
        expectedResourceVersion: Type.Optional(
          Type.Number({ minimum: 0, description: "Expected resource version (required for patch)." }),
        ),
        scope: Type.Optional(scopeSchema("Expert scope (required for create).")),
        name: Type.Optional(singleLineNameSchema("Expert display name (required for create).")),
        description: Type.Optional(Type.String({ description: "Expert description." })),
        userInstructions: Type.Optional(Type.String({ description: "Expert user instructions." })),
        model: Type.Optional(singleLineIdSchema("Model identifier.")),
        reasoningEffort: Type.Optional(Type.String({ description: "Reasoning effort level." })),
        desiredSlug: Type.Optional(singleLineIdSchema("Desired slug (create only).")),
        spaceId: Type.Optional(singleLineIdSchema("Target Space ID.")),
        capabilitySource: Type.Optional(capabilitySourceSchema),
        builtinCapabilities: Type.Optional(
          Type.Array(Type.Union([Type.Number({ minimum: 0 }), singleLineIdSchema("Capability name.")]), {
            description: "Builtin capabilities (create only).",
          }),
        ),
        capabilityNames: Type.Optional(
          Type.Array(singleLineIdSchema("Capability name."), { description: "Capability names (create only)." }),
        ),
        mcpConfigIds: Type.Optional(
          Type.Array(singleLineIdSchema("MCP config ID."), { description: "Bound MCP config IDs." }),
        ),
        cloneRepos: Type.Optional(cloneReposSchema),
        skillPins: Type.Optional(skillPinsSchema),
        tags: Type.Optional(tagsMapSchema),
        vmConfig: Type.Optional(vmConfigSchema),
        envVarDeletes: Type.Optional(
          Type.Array(
            Type.String({
              minLength: 1,
              maxLength: MAX_ENV_VAR_NAME_CHARS,
              pattern: "^[A-Za-z_][A-Za-z0-9_]*$",
              description: "Environment variable name to delete.",
            }),
            { description: "Environment variable names to delete (patch only; values are forbidden)." },
          ),
        ),
        routingTarget: Type.Optional(routingTargetSchema),
        hidden: Type.Optional(Type.Boolean({ description: "Whether to hide expert in picker (create only)." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      assertNoForbiddenEnvSecrets(params);
      const action = params.action;
      if (action !== "create" && action !== "patch" && action !== "restore") {
        throw new Error('Invalid action: expected "create", "patch", or "restore".');
      }

      if (action === "create") {
        assertAllowedKeys(params, EXPERT_CREATE_ALLOWED_KEYS, "params");
        if (!client.createExpert) {
          throw new Error("Cosmos client does not support createExpert.");
        }
        const createExpert = client.createExpert.bind(client);
        const scope = parseScope(params.scope, true);
        const name = validateSingleLineInput(params.name, "name", {
          required: true,
          maxLength: MAX_AGENT_NAME_CHARS,
          displayName: true,
        }) as string;
        const description = readOptionalString(params, "description");
        const userInstructions = readOptionalString(params, "userInstructions");
        const model = validateOptionalId(params.model, "model");
        const reasoningEffort = readOptionalString(params, "reasoningEffort");
        if (reasoningEffort !== undefined && SINGLE_LINE_DISALLOWED_RE.test(reasoningEffort)) {
          throw new Error("Invalid reasoningEffort: expected single-line text without control characters.");
        }
        const desiredSlug = validateOptionalId(params.desiredSlug, "desiredSlug");
        const spaceId = validateOptionalId(params.spaceId, "spaceId");
        const rawCapabilitySource = parseCapabilitySource(params.capabilitySource);
        const builtinCapabilities = parseBuiltinCapabilities(params.builtinCapabilities);
        const capabilityNames = parseSingleLineStringArray(params.capabilityNames, "capabilityNames");
        const capabilitySource = rawCapabilitySource ??
          (builtinCapabilities !== undefined || capabilityNames !== undefined ? "names" : undefined);
        const mcpConfigIds = parseSingleLineStringArray(params.mcpConfigIds, "mcpConfigIds");
        const cloneRepos = parseCloneRepos(params.cloneRepos);
        const skillPins = parseSkillPins(params.skillPins);
        const tags = parseTagMap(params.tags);
        const vmConfig = parseVmConfigPatch(params.vmConfig);
        if (cloneRepos !== undefined && vmConfig?.cloneRepos !== undefined) {
          throw new Error("Specify cloneRepos either at top level or inside vmConfig, not both.");
        }
        const routingTarget = validateRoutingTarget(params.routingTarget);
        const hidden = readOptionalBoolean(params, "hidden");

        const payload: CosmosCreateExpertParams = {
          scope,
          name,
          ...(description !== undefined ? { description } : {}),
          ...(userInstructions !== undefined ? { userInstructions } : {}),
          ...(model !== undefined ? { model } : {}),
          ...(reasoningEffort !== undefined ? { reasoningEffort } : {}),
          ...(desiredSlug !== undefined ? { desiredSlug } : {}),
          ...(spaceId !== undefined ? { spaceId } : {}),
          ...(capabilitySource !== undefined ? { capabilitySource } : {}),
          ...(builtinCapabilities !== undefined ? { builtinCapabilities } : {}),
          ...(capabilityNames !== undefined ? { capabilityNames } : {}),
          ...(mcpConfigIds !== undefined ? { mcpConfigIds } : {}),
          ...(cloneRepos !== undefined ? { cloneRepos } : {}),
          ...(skillPins !== undefined ? { skillPins } : {}),
          ...(tags !== undefined ? { tags } : {}),
          ...(vmConfig !== undefined ? { vmConfig } : {}),
          ...(routingTarget !== undefined ? { routingTarget } : {}),
          ...(hidden !== undefined ? { hidden } : {}),
        };

        const fields = buildExpertDisclosureFields({
          mode: "create",
          scope,
          name,
          desiredSlug,
          spaceId,
          capabilitySource,
          builtinCapabilities,
          capabilityNames,
          model,
          reasoningEffort,
          hidden,
          routingTarget,
          mcpConfigIds,
          cloneRepos,
          skillPins,
          tags,
          vmConfig,
          description,
          userInstructions,
        });
        return {
          prompt: buildActionApprovalPrompt("Create Cosmos Expert", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const created = await createExpert({ ...payload, signal: pollSignal });
              return makeJsonResult(summarizeExpert(created));
            } catch (err) {
              return makeErrorResult(
                `Cosmos create-expert did not return a confirmed response (the remote expert may already have been created). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      if (action === "patch") {
        assertAllowedKeys(params, EXPERT_PATCH_ALLOWED_KEYS, "params");
        if (!client.patchExpert) {
          throw new Error("Cosmos client does not support patchExpert.");
        }
        const patchExpert = client.patchExpert.bind(client);
        const expertId = validateRequiredId(params.expertId, "expertId");
        const expectedResourceVersion = requireNonNegativeSafeInt(
          params.expectedResourceVersion,
          "expectedResourceVersion",
          "cosmos_manage_expert",
        );
        const name = validateSingleLineInput(params.name, "name", { maxLength: MAX_AGENT_NAME_CHARS, displayName: true });
        const description = readOptionalString(params, "description");
        const userInstructions = readOptionalString(params, "userInstructions");
        const model = validateOptionalId(params.model, "model");
        const reasoningEffort = readOptionalString(params, "reasoningEffort");
        if (reasoningEffort !== undefined && SINGLE_LINE_DISALLOWED_RE.test(reasoningEffort)) {
          throw new Error("Invalid reasoningEffort: expected single-line text without control characters.");
        }
        const mcpConfigIds = parseSingleLineStringArray(params.mcpConfigIds, "mcpConfigIds");
        const cloneRepos = parseCloneRepos(params.cloneRepos);
        const skillPins = parseSkillPins(params.skillPins);
        const tags = parseTagMap(params.tags);
        const vmConfig = parseVmConfigPatch(params.vmConfig);
        if (cloneRepos !== undefined && vmConfig?.cloneRepos !== undefined) {
          throw new Error("Specify cloneRepos either at top level or inside vmConfig, not both.");
        }
        const envVarDeletes = parseEnvVarDeletes(params.envVarDeletes);
        const spaceId = validateOptionalId(params.spaceId, "spaceId");
        const capabilitySource = parseCapabilitySource(params.capabilitySource);

        const changedFields: string[] = [];
        const patch: CosmosExpertPatch = { expertId, expectedResourceVersion };
        if (name !== undefined) {
          patch.name = name;
          changedFields.push("name");
        }
        if (description !== undefined) {
          patch.description = description;
          changedFields.push("description");
        }
        if (userInstructions !== undefined) {
          patch.userInstructions = userInstructions;
          changedFields.push("userInstructions");
        }
        if (model !== undefined) {
          patch.model = model;
          changedFields.push("model");
        }
        if (reasoningEffort !== undefined) {
          patch.reasoningEffort = reasoningEffort;
          changedFields.push("reasoningEffort");
        }
        if (mcpConfigIds !== undefined) {
          patch.mcpConfigIds = mcpConfigIds;
          changedFields.push("mcpConfigIds");
        }
        if (cloneRepos !== undefined) {
          patch.cloneRepos = cloneRepos;
          changedFields.push("cloneRepos");
        }
        if (skillPins !== undefined) {
          patch.skillPins = skillPins;
          changedFields.push("skillPins");
        }
        if (tags !== undefined) {
          patch.tags = tags;
          changedFields.push("tags");
        }
        if (vmConfig !== undefined) {
          patch.vmConfig = vmConfig;
          changedFields.push("vmConfig");
        }
        if (envVarDeletes !== undefined) {
          patch.envVarDeletes = envVarDeletes;
          changedFields.push("envVarDeletes");
        }
        if (spaceId !== undefined) {
          patch.spaceId = spaceId;
          changedFields.push("spaceId");
        }
        if (capabilitySource !== undefined) {
          patch.capabilitySource = capabilitySource;
          changedFields.push("capabilitySource");
        }
        if (changedFields.length === 0) {
          throw new Error("Invalid patch: specify at least one field to update.");
        }

        const current = await client.getExpert(expertId, signal);
        if (current.resourceVersion !== undefined && current.resourceVersion !== expectedResourceVersion) {
          throw new Error(
            `Expert ${expertId} resource_version mismatch (expected ${expectedResourceVersion}, actual ${current.resourceVersion}).`,
          );
        }

        const fields = buildExpertDisclosureFields({
          mode: "patch",
          expertId: current.expertId,
          slug: current.slug,
          expectedResourceVersion,
          changedFields,
          scope: current.scope,
          currentScope: current.scope,
          name,
          currentName: current.config?.name,
          spaceId,
          currentSpaceId: current.spaceSummary?.spaceId,
          capabilitySource,
          model,
          currentModel: current.config?.sessionConfig?.model,
          reasoningEffort,
          currentReasoningEffort: current.config?.sessionConfig?.reasoningEffort,
          mcpConfigIds,
          cloneRepos,
          skillPins,
          tags,
          vmConfig,
          envVarDeletes,
          existingEnvVarNames: envVarDeletes !== undefined ? current.config?.vmConfig?.envVarNames : undefined,
          description,
          userInstructions,
        });
        return {
          prompt: buildActionApprovalPrompt("Patch Cosmos Expert", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const updated = await patchExpert({ ...patch, signal: pollSignal });
              return makeJsonResult(summarizeExpert(updated));
            } catch (err) {
              return makeErrorResult(
                `Cosmos patch-expert did not return a confirmed response (the remote expert may already have been updated). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      // action === "restore"
      assertAllowedKeys(params, EXPERT_RESTORE_ALLOWED_KEYS, "params");
      if (!client.restoreExpert) {
        throw new Error("Cosmos client does not support restoreExpert.");
      }
      const restoreExpert = client.restoreExpert.bind(client);
      const expertId = validateRequiredId(params.expertId, "expertId");
      const { expert, active } = await findDeletedExpert(client, expertId, signal);
      if (active === true) {
        throw new Error(`Expert ${expertId} is already active and not deleted.`);
      }
      const fields: ApprovalPromptField[] = expert
        ? [
            { label: "Expert ID", value: expert.expertId, exact: true },
            ...(expert.slug !== undefined ? [{ label: "Slug", value: expert.slug, exact: true }] : []),
            ...(expert.config?.name !== undefined ? [{ label: "Name", value: expert.config.name, exact: true }] : []),
            { label: "Scope", value: expert.scope, exact: true },
            ...(expert.deletedAt !== undefined ? [{ label: "Deleted At", value: expert.deletedAt, exact: true }] : []),
          ]
        : [
            { label: "Expert ID", value: expertId, exact: true },
            { label: "Metadata", value: "unavailable" },
          ];
      return {
        prompt: buildActionApprovalPrompt("Restore Cosmos Expert", fields),
        commit: async (_freshSettings, pollSignal) => {
          try {
            const restored = await restoreExpert(expertId, pollSignal);
            return makeJsonResult(summarizeExpert(restored));
          } catch (err) {
            return makeErrorResult(
              `Cosmos restore-expert did not return a confirmed response (the remote expert may already have been restored). Details: ${formatErrorMessage(err)}`,
            );
          }
        },
      };
    },
  );

  deps.registerMutatingTool(
    "cosmos_manage_resident",
    "Cosmos: Manage Resident",
    `Create, update, or restore an Augment Cosmos cloud resident (requires enableResidentLifecycleTools and interactive TUI one-shot approval). ${APPROVAL_PAYLOAD_CAP_NOTE}`,
    Type.Object(
      {
        action: Type.Union([Type.Literal("create"), Type.Literal("update"), Type.Literal("restore")], {
          description: "Resident management action.",
        }),
        residentId: Type.Optional(singleLineIdSchema("Resident ID (required for update/restore).")),
        expectedResourceVersion: Type.Optional(
          Type.Number({ minimum: 0, description: "Expected resource version (required for update)." }),
        ),
        scope: Type.Optional(scopeSchema("Resident scope (required for create).")),
        name: Type.Optional(singleLineNameSchema("Resident display name (required for create).")),
        expertId: Type.Optional(singleLineIdSchema("Bound expert ID (required for create).")),
        description: Type.Optional(Type.String({ description: "Resident description." })),
        initialMessage: Type.Optional(Type.String({ description: "Resident initial message." })),
        overrides: Type.Optional(
          Type.Nullable(residentOverridesSchema, {
            description: "Resident overrides (update only: null clears; omit to keep).",
          }),
        ),
        runAsUserId: Type.Optional(
          Type.Nullable(singleLineIdSchema("User ID to run resident as."), {
            description: "User ID to run resident as (update only: null clears; omit to keep).",
          }),
        ),
        presence: Type.Optional(
          Type.Nullable(residentPresenceSchema, {
            description: "Resident presence configuration (update only: null clears; omit to keep).",
          }),
        ),
        icon: Type.Optional(
          Type.Nullable(singleLineIdSchema("Resident icon identifier."), {
            description: "Resident icon identifier (update only: null clears; omit to keep).",
          }),
        ),
        tags: Type.Optional(tagsMapSchema),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      assertNoForbiddenEnvSecrets(params);
      const action = params.action;
      if (action !== "create" && action !== "update" && action !== "restore") {
        throw new Error('Invalid action: expected "create", "update", or "restore".');
      }

      if (action === "create") {
        assertAllowedKeys(params, RESIDENT_CREATE_ALLOWED_KEYS, "params");
        if (!client.createResident) {
          throw new Error("Cosmos client does not support createResident.");
        }
        const createResident = client.createResident.bind(client);
        const scope = parseScope(params.scope, true);
        const name = validateSingleLineInput(params.name, "name", {
          required: true,
          maxLength: MAX_AGENT_NAME_CHARS,
          displayName: true,
        }) as string;
        const expertId = validateRequiredId(params.expertId, "expertId");
        const description = readOptionalString(params, "description");
        const initialMessage = readOptionalString(params, "initialMessage");
        const overrides = parseResidentOverridesCreate(params.overrides);
        const runAsUserId = validateOptionalId(params.runAsUserId, "runAsUserId");
        const presence = parseResidentPresenceCreate(params.presence);
        const icon = validateOptionalId(params.icon, "icon");
        const tags = parseTagMap(params.tags);

        const config: CosmosResidentConfigInput = {
          name,
          expertId,
          ...(description !== undefined ? { description } : {}),
          ...(initialMessage !== undefined ? { initialMessage } : {}),
          ...(overrides !== undefined ? { overrides } : {}),
          ...(runAsUserId !== undefined ? { runAsUserId } : {}),
          ...(presence !== undefined ? { presence } : {}),
          ...(icon !== undefined ? { icon } : {}),
          ...(tags !== undefined ? { tags } : {}),
        };
        const payload: CosmosCreateResidentParams = { scope, config };

        const fields = buildResidentDisclosureFields({
          mode: "create",
          scope,
          name,
          expertId,
          runAsUserId,
          overrides,
          presence,
          icon,
          tags,
          description,
          initialMessage,
        });
        return {
          prompt: buildActionApprovalPrompt("Create Cosmos Resident", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const created = await createResident({ ...payload, signal: pollSignal });
              return makeJsonResult(summarizeResident(created));
            } catch (err) {
              return makeErrorResult(
                `Cosmos create-resident did not return a confirmed response (the remote resident may already have been created). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      if (action === "update") {
        assertAllowedKeys(params, RESIDENT_UPDATE_ALLOWED_KEYS, "params");
        if (!client.updateResident) {
          throw new Error("Cosmos client does not support updateResident.");
        }
        const updateResident = client.updateResident.bind(client);
        const residentId = validateRequiredId(params.residentId, "residentId");
        const expectedResourceVersion = requireNonNegativeSafeInt(
          params.expectedResourceVersion,
          "expectedResourceVersion",
          "cosmos_manage_resident",
        );
        const scope = parseScope(params.scope, false);
        const name = validateSingleLineInput(params.name, "name", { maxLength: MAX_AGENT_NAME_CHARS, displayName: true });
        const expertId = validateOptionalId(params.expertId, "expertId");
        const description = readOptionalString(params, "description");
        const initialMessage = readOptionalString(params, "initialMessage");
        const overrides = parseResidentOverridesPatch(params.overrides);
        const runAsUserId = params.runAsUserId === null
          ? null
          : validateOptionalId(params.runAsUserId, "runAsUserId");
        const presence = parseResidentPresencePatch(params.presence);
        const icon = params.icon === null ? null : validateOptionalId(params.icon, "icon");
        const tags = parseTagMap(params.tags);

        const changedFields: string[] = [];
        const update: CosmosUpdateResidentParams = { residentId, expectedResourceVersion };
        if (scope !== undefined) {
          update.scope = scope;
          changedFields.push("scope");
        }
        if (name !== undefined) {
          update.name = name;
          changedFields.push("name");
        }
        if (description !== undefined) {
          update.description = description;
          changedFields.push("description");
        }
        if (expertId !== undefined) {
          update.expertId = expertId;
          changedFields.push("expertId");
        }
        if (initialMessage !== undefined) {
          update.initialMessage = initialMessage;
          changedFields.push("initialMessage");
        }
        if (overrides === null) {
          update.overrides = null;
          changedFields.push("overrides(clear)");
        } else if (overrides !== undefined) {
          update.overrides = overrides;
          changedFields.push("overrides");
        }
        if (runAsUserId === null) {
          update.runAsUserId = null;
          changedFields.push("runAsUserId(clear)");
        } else if (runAsUserId !== undefined) {
          update.runAsUserId = runAsUserId;
          changedFields.push("runAsUserId");
        }
        if (presence === null) {
          update.presence = null;
          changedFields.push("presence(clear)");
        } else if (presence !== undefined) {
          update.presence = presence;
          changedFields.push("presence");
        }
        if (icon === null) {
          update.icon = null;
          changedFields.push("icon(clear)");
        } else if (icon !== undefined) {
          update.icon = icon;
          changedFields.push("icon");
        }
        if (tags !== undefined) {
          update.tags = tags;
          changedFields.push("tags");
        }
        if (changedFields.length === 0) {
          throw new Error("Invalid update: specify at least one field to update.");
        }

        const current = await client.getResident(residentId, signal);
        if (current.resourceVersion !== undefined && current.resourceVersion !== expectedResourceVersion) {
          throw new Error(
            `Resident ${residentId} resource_version mismatch (expected ${expectedResourceVersion}, actual ${current.resourceVersion}).`,
          );
        }

        const nextOverrides = mergeResidentOverridesForDisplay(current.config?.overrides, update.overrides);
        const fields = buildResidentDisclosureFields({
          mode: "update",
          residentId: current.residentId,
          expectedResourceVersion,
          changedFields,
          scope: scope ?? current.scope,
          currentScope: current.scope,
          name,
          currentName: current.config?.name,
          expertId: expertId ?? current.config?.expertId,
          currentExpertId: current.config?.expertId,
          runAsUserId: update.runAsUserId,
          currentRunAsUserId: current.config?.runAsUserId,
          overrides: nextOverrides,
          currentOverrides: current.config?.overrides,
          presence: update.presence,
          currentPresence: current.config?.presence,
          icon: update.icon,
          currentIcon: current.config?.icon,
          tags,
          description,
          initialMessage,
        });
        return {
          prompt: buildActionApprovalPrompt("Update Cosmos Resident", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const updated = await updateResident({ ...update, signal: pollSignal });
              return makeJsonResult(summarizeResident(updated));
            } catch (err) {
              return makeErrorResult(
                `Cosmos update-resident did not return a confirmed response (the remote resident may already have been updated). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      // action === "restore"
      assertAllowedKeys(params, RESIDENT_RESTORE_ALLOWED_KEYS, "params");
      if (!client.restoreResident) {
        throw new Error("Cosmos client does not support restoreResident.");
      }
      const restoreResident = client.restoreResident.bind(client);
      const residentId = validateRequiredId(params.residentId, "residentId");
      const { resident, active } = await findDeletedResident(client, residentId, signal);
      if (active === true) {
        throw new Error(`Resident ${residentId} is already active and not deleted.`);
      }
      const fields: ApprovalPromptField[] = resident
        ? [
            { label: "Resident ID", value: resident.residentId, exact: true },
            ...(resident.config?.name !== undefined ? [{ label: "Name", value: resident.config.name, exact: true }] : []),
            { label: "Scope", value: resident.scope, exact: true },
            ...(resident.config?.expertId !== undefined
              ? [{ label: "Bound Expert", value: resident.config.expertId, exact: true }]
              : []),
            ...(resident.deletedAt !== undefined
              ? [{ label: "Deleted At", value: resident.deletedAt, exact: true }]
              : []),
          ]
        : [
            { label: "Resident ID", value: residentId, exact: true },
            { label: "Metadata", value: "unavailable" },
          ];
      return {
        prompt: buildActionApprovalPrompt("Restore Cosmos Resident", fields),
        commit: async (_freshSettings, pollSignal) => {
          try {
            const restored = await restoreResident(residentId, pollSignal);
            return makeJsonResult(summarizeResident(restored));
          } catch (err) {
            return makeErrorResult(
              `Cosmos restore-resident did not return a confirmed response (the remote resident may already have been restored). Details: ${formatErrorMessage(err)}`,
            );
          }
        },
      };
    },
  );
}
