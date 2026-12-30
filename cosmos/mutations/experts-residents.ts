/**
 * @module cosmos/mutations/experts-residents
 * Shared mutation specs for Augment Cosmos Experts and cloud Residents.
 *
 * Layer boundary: acyclic over `client-core`, `client/*`, `format`,
 * `tools-shared`, `types`, and `./types` (no runtime import of `tools/*`,
 * `client.ts`, `tools.ts`, or `ui.ts`).
 */

import {
  SINGLE_LINE_DISALLOWED_RE,
  requireNonNegativeSafeInt,
  requirePositiveSafeInt,
  type CosmosTransport,
} from "../client-core.ts";
import { createExpert, getExpert, patchExpert, restoreExpert } from "../client/experts.ts";
import {
  createResident,
  getResident,
  mergeResidentOverridesForDisplay,
  restoreResident,
  updateResident,
} from "../client/residents.ts";
import {
  buildExpertDisclosureFields,
  buildResidentDisclosureFields,
  type ApprovalPromptField,
} from "../format.ts";
import {
  MAX_AGENT_NAME_CHARS,
  assertAllowedKeys,
  assertNoRedactionOrSecretPlaceholders,
  findDeletedExpert,
  findDeletedResident,
  parseEnvVarDeletes,
  parseTagMap,
  readOptionalBoolean,
  readOptionalString,
  validateOptionalId,
  validateRequiredId,
  validateRoutingTarget,
  validateSingleLineInput,
} from "../tools-shared.ts";
import {
  isRecord,
  type CosmosCapabilitySource,
  type CosmosCloneRepo,
  type CosmosCreateExpertParams,
  type CosmosCreateResidentParams,
  type CosmosExpert,
  type CosmosExpertPatch,
  type CosmosExpertVmConfigPatch,
  type CosmosResident,
  type CosmosResidentConfigInput,
  type CosmosResidentEnvironmentOverride,
  type CosmosResidentOverrides,
  type CosmosResidentOverridesPatch,
  type CosmosResidentPresence,
  type CosmosResidentPresencePatch,
  type CosmosResidentSlackPresencePatch,
  type CosmosSkillPins,
  type CosmosUpdateResidentParams,
} from "../types.ts";
import {
  formatEnvVarDeletesWarning,
  preparedMutation,
  type CosmosMutationSpec,
  type MutationPrepareOutcome,
  type PreparedCosmosMutation,
} from "./types.ts";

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
const OVERRIDES_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "model",
  "reasoningEffort",
  "environment",
]);
const PRESENCE_ALLOWED_KEYS: ReadonlySet<string> = new Set(["slack"]);
const SLACK_PRESENCE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "mentionable",
  "usergroupHandle",
  "homeChannelId",
  "directMessagesEnabled",
]);

const BASE_IMAGE_ENV_KEYS: ReadonlySet<string> = new Set([
  "type",
  "baseImageId",
  "cpuCores",
  "memoryMib",
]);
const DAEMON_ENV_KEYS: ReadonlySet<string> = new Set(["type", "daemonVmId"]);
const POOL_ENV_KEYS: ReadonlySet<string> = new Set(["type", "daemonPoolId"]);

/** Validated input union for `manageExpertMutationSpec`; `patch` carries optimistic-concurrency `expectedResourceVersion`. */
export type ExpertMutationInput =
  | { readonly action: "create"; readonly payload: CosmosCreateExpertParams }
  | {
      readonly action: "patch";
      readonly patch: CosmosExpertPatch;
      readonly changedFields: readonly string[];
      readonly expectedResourceVersion: number;
    }
  | { readonly action: "restore"; readonly expertId: string };

/** Validated input union for `manageResidentMutationSpec`; `update` carries optimistic-concurrency `expectedResourceVersion`. */
export type ResidentMutationInput =
  | { readonly action: "create"; readonly payload: CosmosCreateResidentParams }
  | {
      readonly action: "update";
      readonly update: CosmosUpdateResidentParams;
      readonly changedFields: readonly string[];
      readonly expectedResourceVersion: number;
    }
  | { readonly action: "restore"; readonly residentId: string };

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
  throw new Error(
    'Invalid capabilitySource: expected "unspecified", "builtin_capabilities", or "names".',
  );
}

function parseSingleLineStringArray(raw: unknown, fieldName: string): string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new Error(`Invalid ${fieldName}: expected an array of strings.`);
  }
  return raw.map((item, idx) =>
    validateSingleLineInput(item, `${fieldName}[${idx}]`, { required: true }),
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
        throw new Error(
          `Invalid builtinCapabilities[${idx}]: expected a non-negative safe integer.`,
        );
      }
      return item;
    }
    return validateSingleLineInput(item, `builtinCapabilities[${idx}]`, { required: true });
  });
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
    out.cpuCores = requirePositiveSafeInt(
      raw.cpuCores,
      "vmConfig.cpuCores",
      "cosmos_manage_expert",
    );
  }
  if (raw.memoryMib !== undefined) {
    out.memoryMib = requirePositiveSafeInt(
      raw.memoryMib,
      "vmConfig.memoryMib",
      "cosmos_manage_expert",
    );
  }
  if (raw.timeoutSeconds !== undefined) {
    out.timeoutSeconds = requirePositiveSafeInt(
      raw.timeoutSeconds,
      "vmConfig.timeoutSeconds",
      "cosmos_manage_expert",
    );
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

function parseExpertReasoningEffort(raw: unknown): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string" || SINGLE_LINE_DISALLOWED_RE.test(raw)) {
    throw new Error(
      "Invalid reasoningEffort: expected single-line text without control characters.",
    );
  }
  return raw;
}

function parseResidentEnvironmentOverride(raw: unknown): CosmosResidentEnvironmentOverride {
  if (!isRecord(raw)) {
    throw new Error("Invalid overrides.environment: expected an object.");
  }
  const envType = raw.type;
  if (envType === "base_image") {
    assertAllowedKeys(raw, BASE_IMAGE_ENV_KEYS, "overrides.environment");
    const out: CosmosResidentEnvironmentOverride = { type: "base_image" };
    const baseImageId = validateOptionalId(raw.baseImageId, "overrides.environment.baseImageId");
    if (baseImageId !== undefined) out.baseImageId = baseImageId;
    if (raw.cpuCores !== undefined) {
      out.cpuCores = requirePositiveSafeInt(
        raw.cpuCores,
        "overrides.environment.cpuCores",
        "cosmos_manage_resident",
      );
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
    assertAllowedKeys(raw, DAEMON_ENV_KEYS, "overrides.environment");
    return {
      type: "daemon",
      daemonVmId: validateRequiredId(raw.daemonVmId, "overrides.environment.daemonVmId"),
    };
  }
  if (envType === "pool") {
    assertAllowedKeys(raw, POOL_ENV_KEYS, "overrides.environment");
    return {
      type: "pool",
      daemonPoolId: validateRequiredId(raw.daemonPoolId, "overrides.environment.daemonPoolId"),
    };
  }
  throw new Error(
    'Invalid overrides.environment.type: expected "base_image", "daemon", or "pool".',
  );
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
    out.reasoningEffort = validateSingleLineInput(
      raw.reasoningEffort,
      "overrides.reasoningEffort",
      { required: true },
    );
  }
  if (raw.environment !== undefined) {
    out.environment = parseResidentEnvironmentOverride(raw.environment);
  }
  return out;
}

function parseResidentOverridesPatch(
  raw: unknown,
): CosmosResidentOverridesPatch | null | undefined {
  if (raw === undefined) return undefined;
  if (raw === null) return null;
  if (!isRecord(raw)) {
    throw new Error("Invalid overrides: expected an object or null.");
  }
  assertAllowedKeys(raw, OVERRIDES_ALLOWED_KEYS, "overrides");
  const out: CosmosResidentOverridesPatch = {};
  if (raw.model === null) out.model = null;
  else if (raw.model !== undefined) out.model = validateRequiredId(raw.model, "overrides.model");
  if (raw.reasoningEffort === null) out.reasoningEffort = null;
  else if (raw.reasoningEffort !== undefined) {
    out.reasoningEffort = validateSingleLineInput(
      raw.reasoningEffort,
      "overrides.reasoningEffort",
      { required: true },
    );
  }
  if (raw.environment === null) out.environment = null;
  else if (raw.environment !== undefined)
    out.environment = parseResidentEnvironmentOverride(raw.environment);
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
    if (!isRecord(raw.slack)) throw new Error("Invalid presence.slack: expected an object.");
    assertAllowedKeys(raw.slack, SLACK_PRESENCE_ALLOWED_KEYS, "presence.slack");
    if (typeof raw.slack.mentionable !== "boolean") {
      throw new Error("Invalid presence.slack.mentionable: expected a boolean.");
    }
    const slack: NonNullable<CosmosResidentPresence["slack"]> = {
      mentionable: raw.slack.mentionable,
    };
    const usergroupHandle = validateOptionalId(
      raw.slack.usergroupHandle,
      "presence.slack.usergroupHandle",
    );
    if (usergroupHandle !== undefined) slack.usergroupHandle = usergroupHandle;
    const homeChannelId = validateOptionalId(
      raw.slack.homeChannelId,
      "presence.slack.homeChannelId",
    );
    if (homeChannelId !== undefined) slack.homeChannelId = homeChannelId;
    const directMessagesEnabled = readOptionalBoolean(raw.slack, "directMessagesEnabled");
    if (directMessagesEnabled !== undefined) slack.directMessagesEnabled = directMessagesEnabled;
    out.slack = slack;
  }
  return out;
}

function parseSlackPresencePatch(raw: unknown): CosmosResidentSlackPresencePatch | null {
  if (raw === null) return null;
  if (!isRecord(raw)) throw new Error("Invalid presence.slack: expected an object or null.");
  assertAllowedKeys(raw, SLACK_PRESENCE_ALLOWED_KEYS, "presence.slack");
  const slack: CosmosResidentSlackPresencePatch = {};
  const mentionable = readOptionalBoolean(raw, "mentionable");
  if (mentionable !== undefined) slack.mentionable = mentionable;
  if (raw.usergroupHandle === null) slack.usergroupHandle = null;
  else if (raw.usergroupHandle !== undefined) {
    slack.usergroupHandle = validateRequiredId(
      raw.usergroupHandle,
      "presence.slack.usergroupHandle",
    );
  }
  if (raw.homeChannelId === null) slack.homeChannelId = null;
  else if (raw.homeChannelId !== undefined) {
    slack.homeChannelId = validateRequiredId(raw.homeChannelId, "presence.slack.homeChannelId");
  }
  if (raw.directMessagesEnabled === null) slack.directMessagesEnabled = null;
  else if (raw.directMessagesEnabled !== undefined) {
    if (typeof raw.directMessagesEnabled !== "boolean") {
      throw new Error("Invalid presence.slack.directMessagesEnabled: expected a boolean.");
    }
    slack.directMessagesEnabled = raw.directMessagesEnabled;
  }
  if (Object.keys(slack).length === 0) {
    throw new Error("Invalid presence.slack: specify at least one field to update or clear.");
  }
  return slack;
}

function parseResidentPresencePatch(raw: unknown): CosmosResidentPresencePatch | null | undefined {
  if (raw === undefined) return undefined;
  if (raw === null) return null;
  if (!isRecord(raw)) throw new Error("Invalid presence: expected an object or null.");
  assertAllowedKeys(raw, PRESENCE_ALLOWED_KEYS, "presence");
  const out: CosmosResidentPresencePatch = {};
  if (raw.slack !== undefined) {
    out.slack = parseSlackPresencePatch(raw.slack);
  }
  if (Object.keys(out).length === 0) {
    throw new Error("Invalid presence: specify at least one field to update or clear.");
  }
  return out;
}

function parseExpertCommonFields(params: Record<string, unknown>) {
  const description = readOptionalString(params, "description");
  const userInstructions = readOptionalString(params, "userInstructions");
  const model = validateOptionalId(params.model, "model");
  const reasoningEffort = parseExpertReasoningEffort(params.reasoningEffort);
  const spaceId = validateOptionalId(params.spaceId, "spaceId");
  const capabilitySource = parseCapabilitySource(params.capabilitySource);
  const mcpConfigIds = parseSingleLineStringArray(params.mcpConfigIds, "mcpConfigIds");
  const cloneRepos = parseCloneRepos(params.cloneRepos);
  const skillPins = parseSkillPins(params.skillPins);
  const tags = parseTagMap(params.tags);
  const vmConfig = parseVmConfigPatch(params.vmConfig);
  if (cloneRepos !== undefined && vmConfig?.cloneRepos !== undefined) {
    throw new Error("Specify cloneRepos either at top level or inside vmConfig, not both.");
  }
  return {
    description,
    userInstructions,
    model,
    reasoningEffort,
    spaceId,
    capabilitySource,
    mcpConfigIds,
    cloneRepos,
    skillPins,
    tags,
    vmConfig,
  };
}

function parseExpertCreateInput(params: Record<string, unknown>): ExpertMutationInput {
  assertAllowedKeys(params, EXPERT_CREATE_ALLOWED_KEYS, "params");
  const scope = parseScope(params.scope, true);
  const name = validateSingleLineInput(params.name, "name", {
    required: true,
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
  const common = parseExpertCommonFields(params);
  const desiredSlug = validateOptionalId(params.desiredSlug, "desiredSlug");
  const builtinCapabilities = parseBuiltinCapabilities(params.builtinCapabilities);
  const capabilityNames = parseSingleLineStringArray(params.capabilityNames, "capabilityNames");
  const capabilitySource =
    common.capabilitySource ??
    (builtinCapabilities !== undefined || capabilityNames !== undefined ? "names" : undefined);
  const routingTarget = validateRoutingTarget(params.routingTarget);
  const hidden = readOptionalBoolean(params, "hidden");
  const payload: CosmosCreateExpertParams = {
    scope,
    name,
    ...(common.description !== undefined ? { description: common.description } : {}),
    ...(common.userInstructions !== undefined ? { userInstructions: common.userInstructions } : {}),
    ...(common.model !== undefined ? { model: common.model } : {}),
    ...(common.reasoningEffort !== undefined ? { reasoningEffort: common.reasoningEffort } : {}),
    ...(desiredSlug !== undefined ? { desiredSlug } : {}),
    ...(common.spaceId !== undefined ? { spaceId: common.spaceId } : {}),
    ...(capabilitySource !== undefined ? { capabilitySource } : {}),
    ...(builtinCapabilities !== undefined ? { builtinCapabilities } : {}),
    ...(capabilityNames !== undefined ? { capabilityNames } : {}),
    ...(common.mcpConfigIds !== undefined ? { mcpConfigIds: common.mcpConfigIds } : {}),
    ...(common.cloneRepos !== undefined ? { cloneRepos: common.cloneRepos } : {}),
    ...(common.skillPins !== undefined ? { skillPins: common.skillPins } : {}),
    ...(common.tags !== undefined ? { tags: common.tags } : {}),
    ...(common.vmConfig !== undefined ? { vmConfig: common.vmConfig } : {}),
    ...(routingTarget !== undefined ? { routingTarget } : {}),
    ...(hidden !== undefined ? { hidden } : {}),
  };
  return { action: "create", payload };
}

function parseExpertPatchInput(params: Record<string, unknown>): ExpertMutationInput {
  assertAllowedKeys(params, EXPERT_PATCH_ALLOWED_KEYS, "params");
  const expertId = validateRequiredId(params.expertId, "expertId");
  const expectedResourceVersion = requireNonNegativeSafeInt(
    params.expectedResourceVersion,
    "expectedResourceVersion",
    "cosmos_manage_expert",
  );
  const name = validateSingleLineInput(params.name, "name", {
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
  const common = parseExpertCommonFields(params);
  const envVarDeletes = parseEnvVarDeletes(params.envVarDeletes);
  const changedFields: string[] = [];
  const patch: CosmosExpertPatch = { expertId, expectedResourceVersion };
  const recordField = <K extends keyof CosmosExpertPatch>(
    key: K,
    value: CosmosExpertPatch[K],
  ): void => {
    if (value !== undefined) {
      patch[key] = value;
      changedFields.push(String(key));
    }
  };
  recordField("name", name);
  recordField("description", common.description);
  recordField("userInstructions", common.userInstructions);
  recordField("model", common.model);
  recordField("reasoningEffort", common.reasoningEffort);
  recordField("mcpConfigIds", common.mcpConfigIds);
  recordField("cloneRepos", common.cloneRepos);
  recordField("skillPins", common.skillPins);
  recordField("tags", common.tags);
  recordField("vmConfig", common.vmConfig);
  recordField("envVarDeletes", envVarDeletes);
  recordField("spaceId", common.spaceId);
  recordField("capabilitySource", common.capabilitySource);
  if (changedFields.length === 0) {
    throw new Error("Invalid patch: specify at least one field to update.");
  }
  return { action: "patch", patch, changedFields, expectedResourceVersion };
}

/**
 * Validates raw `cosmos_manage_expert` parameters for `create`, `patch`, or `restore`.
 * Rejects redaction/secret placeholders (including env secrets) and unknown keys.
 */
export function parseExpertMutationInput(params: Record<string, unknown>): ExpertMutationInput {
  assertNoRedactionOrSecretPlaceholders(params, "params", { forbidEnvSecrets: true });
  if (params.action === "create") return parseExpertCreateInput(params);
  if (params.action === "patch") return parseExpertPatchInput(params);
  if (params.action === "restore") {
    assertAllowedKeys(params, EXPERT_RESTORE_ALLOWED_KEYS, "params");
    return { action: "restore", expertId: validateRequiredId(params.expertId, "expertId") };
  }
  throw new Error('Invalid action: expected "create", "patch", or "restore".');
}

function prepareExpertCreate(
  input: Extract<ExpertMutationInput, { action: "create" }>,
  transport: CosmosTransport,
): MutationPrepareOutcome<PreparedCosmosMutation<CosmosExpert>> {
  const { payload } = input;
  const fields = buildExpertDisclosureFields({
    mode: "create",
    scope: payload.scope,
    name: payload.name,
    desiredSlug: payload.desiredSlug,
    spaceId: payload.spaceId,
    capabilitySource: payload.capabilitySource,
    builtinCapabilities: payload.builtinCapabilities,
    capabilityNames: payload.capabilityNames,
    model: payload.model,
    reasoningEffort: payload.reasoningEffort,
    hidden: payload.hidden,
    routingTarget: payload.routingTarget,
    mcpConfigIds: payload.mcpConfigIds,
    cloneRepos: payload.cloneRepos,
    skillPins: payload.skillPins,
    tags: payload.tags,
    vmConfig: payload.vmConfig,
    description: payload.description,
    userInstructions: payload.userInstructions,
  });
  return preparedMutation({
    prompt: { actionLabel: "Create Cosmos Expert", fields },
    ambiguousNote: "the remote expert may already have been created",
    dispatch: (_freshSettings, opSignal) =>
      createExpert(transport, { ...payload, signal: opSignal }),
  });
}

async function prepareExpertPatch(
  input: Extract<ExpertMutationInput, { action: "patch" }>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<CosmosExpert>>> {
  const { patch, changedFields, expectedResourceVersion } = input;
  const current = await getExpert(transport, patch.expertId, signal);
  if (
    current.resourceVersion !== undefined &&
    current.resourceVersion !== expectedResourceVersion
  ) {
    throw new Error(
      `Expert ${patch.expertId} resource_version mismatch (expected ${expectedResourceVersion}, actual ${current.resourceVersion}).`,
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
    name: patch.name,
    currentName: current.config?.name,
    spaceId: patch.spaceId,
    currentSpaceId: current.spaceSummary?.spaceId,
    capabilitySource: patch.capabilitySource,
    model: patch.model,
    currentModel: current.config?.sessionConfig?.model,
    reasoningEffort: patch.reasoningEffort,
    currentReasoningEffort: current.config?.sessionConfig?.reasoningEffort,
    mcpConfigIds: patch.mcpConfigIds,
    cloneRepos: patch.cloneRepos,
    skillPins: patch.skillPins,
    tags: patch.tags,
    vmConfig: patch.vmConfig,
    envVarDeletes: patch.envVarDeletes,
    existingEnvVarNames:
      patch.envVarDeletes !== undefined ? current.config?.vmConfig?.envVarNames : undefined,
    description: patch.description,
    userInstructions: patch.userInstructions,
  });
  const header = patch.envVarDeletes ? formatEnvVarDeletesWarning(patch.envVarDeletes) : undefined;
  return preparedMutation({
    prompt: {
      actionLabel: "Patch Cosmos Expert",
      fields,
      ...(header !== undefined ? { header } : {}),
    },
    ambiguousNote: "the remote expert may already have been updated",
    dispatch: (_freshSettings, opSignal) => patchExpert(transport, { ...patch, signal: opSignal }),
  });
}

async function prepareExpertRestore(
  input: Extract<ExpertMutationInput, { action: "restore" }>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<CosmosExpert>>> {
  const { expert, active } = await findDeletedExpert(transport, input.expertId, signal);
  if (active === true) {
    throw new Error(`Expert ${input.expertId} is already active and not deleted.`);
  }
  const fields: ApprovalPromptField[] = expert
    ? [
        { label: "Expert ID", value: expert.expertId, exact: true },
        ...(expert.slug !== undefined ? [{ label: "Slug", value: expert.slug, exact: true }] : []),
        ...(expert.config?.name !== undefined
          ? [{ label: "Name", value: expert.config.name, exact: true }]
          : []),
        { label: "Scope", value: expert.scope, exact: true },
        ...(expert.deletedAt !== undefined
          ? [{ label: "Deleted At", value: expert.deletedAt, exact: true }]
          : []),
      ]
    : [
        { label: "Expert ID", value: input.expertId, exact: true },
        { label: "Metadata", value: "unavailable" },
      ];
  return preparedMutation({
    prompt: { actionLabel: "Restore Cosmos Expert", fields },
    ambiguousNote: "the remote expert may already have been restored",
    dispatch: (_freshSettings, opSignal) => restoreExpert(transport, input.expertId, opSignal),
  });
}

/** Shared mutation spec for creating, patching, or restoring a Cosmos Expert. */
export const manageExpertMutationSpec: CosmosMutationSpec<ExpertMutationInput, CosmosExpert> = {
  channel: "shared",
  actionLabel: "Manage Cosmos Expert",
  prepare({ input, transport, signal }) {
    if (input.action === "create") return Promise.resolve(prepareExpertCreate(input, transport));
    if (input.action === "patch") return prepareExpertPatch(input, transport, signal);
    return prepareExpertRestore(input, transport, signal);
  },
};

function parseResidentCreateInput(params: Record<string, unknown>): ResidentMutationInput {
  assertAllowedKeys(params, RESIDENT_CREATE_ALLOWED_KEYS, "params");
  const scope = parseScope(params.scope, true);
  const name = validateSingleLineInput(params.name, "name", {
    required: true,
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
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
  return { action: "create", payload: { scope, config } };
}

function parseResidentUpdateInput(params: Record<string, unknown>): ResidentMutationInput {
  assertAllowedKeys(params, RESIDENT_UPDATE_ALLOWED_KEYS, "params");
  const residentId = validateRequiredId(params.residentId, "residentId");
  const expectedResourceVersion = requireNonNegativeSafeInt(
    params.expectedResourceVersion,
    "expectedResourceVersion",
    "cosmos_manage_resident",
  );
  const scope = parseScope(params.scope, false);
  const name = validateSingleLineInput(params.name, "name", {
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
  const expertId = validateOptionalId(params.expertId, "expertId");
  const description = readOptionalString(params, "description");
  const initialMessage = readOptionalString(params, "initialMessage");
  const overrides = parseResidentOverridesPatch(params.overrides);
  const runAsUserId =
    params.runAsUserId === null ? null : validateOptionalId(params.runAsUserId, "runAsUserId");
  const presence = parseResidentPresencePatch(params.presence);
  const icon = params.icon === null ? null : validateOptionalId(params.icon, "icon");
  const tags = parseTagMap(params.tags);

  const changedFields: string[] = [];
  const update: CosmosUpdateResidentParams = { residentId, expectedResourceVersion };
  const recordField = <K extends keyof CosmosUpdateResidentParams>(
    key: K,
    value: CosmosUpdateResidentParams[K],
  ): void => {
    if (value === undefined) return;
    update[key] = value;
    changedFields.push(value === null ? `${String(key)}(clear)` : String(key));
  };
  recordField("scope", scope);
  recordField("name", name);
  recordField("description", description);
  recordField("expertId", expertId);
  recordField("initialMessage", initialMessage);
  recordField("overrides", overrides);
  recordField("runAsUserId", runAsUserId);
  recordField("presence", presence);
  recordField("icon", icon);
  recordField("tags", tags);
  if (changedFields.length === 0) {
    throw new Error("Invalid update: specify at least one field to update.");
  }
  return { action: "update", update, changedFields, expectedResourceVersion };
}

/**
 * Validates raw `cosmos_manage_resident` parameters for `create`, `update`, or `restore`.
 * Rejects redaction/secret placeholders (including env secrets) and unknown keys.
 */
export function parseResidentMutationInput(params: Record<string, unknown>): ResidentMutationInput {
  assertNoRedactionOrSecretPlaceholders(params, "params", { forbidEnvSecrets: true });
  if (params.action === "create") return parseResidentCreateInput(params);
  if (params.action === "update") return parseResidentUpdateInput(params);
  if (params.action === "restore") {
    assertAllowedKeys(params, RESIDENT_RESTORE_ALLOWED_KEYS, "params");
    return { action: "restore", residentId: validateRequiredId(params.residentId, "residentId") };
  }
  throw new Error('Invalid action: expected "create", "update", or "restore".');
}

function prepareResidentCreate(
  input: Extract<ResidentMutationInput, { action: "create" }>,
  transport: CosmosTransport,
): MutationPrepareOutcome<PreparedCosmosMutation<CosmosResident>> {
  const { payload } = input;
  const { config } = payload;
  const fields = buildResidentDisclosureFields({
    mode: "create",
    scope: payload.scope,
    name: config.name,
    expertId: config.expertId,
    runAsUserId: config.runAsUserId,
    overrides: config.overrides,
    presence: config.presence,
    icon: config.icon,
    tags: config.tags,
    description: config.description,
    initialMessage: config.initialMessage,
  });
  return preparedMutation({
    prompt: { actionLabel: "Create Cosmos Resident", fields },
    ambiguousNote: "the remote resident may already have been created",
    dispatch: (_freshSettings, opSignal) =>
      createResident(transport, { ...payload, signal: opSignal }),
  });
}

async function prepareResidentUpdate(
  input: Extract<ResidentMutationInput, { action: "update" }>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<CosmosResident>>> {
  const { update, changedFields, expectedResourceVersion } = input;
  const current = await getResident(transport, update.residentId, signal);
  if (
    current.resourceVersion !== undefined &&
    current.resourceVersion !== expectedResourceVersion
  ) {
    throw new Error(
      `Resident ${update.residentId} resource_version mismatch (expected ${expectedResourceVersion}, actual ${current.resourceVersion}).`,
    );
  }
  const nextOverrides = mergeResidentOverridesForDisplay(
    current.config?.overrides,
    update.overrides,
  );
  const fields = buildResidentDisclosureFields({
    mode: "update",
    residentId: current.residentId,
    expectedResourceVersion,
    changedFields,
    scope: update.scope ?? current.scope,
    currentScope: current.scope,
    name: update.name,
    currentName: current.config?.name,
    expertId: update.expertId ?? current.config?.expertId,
    currentExpertId: current.config?.expertId,
    runAsUserId: update.runAsUserId,
    currentRunAsUserId: current.config?.runAsUserId,
    overrides: nextOverrides,
    currentOverrides: current.config?.overrides,
    presence: update.presence,
    currentPresence: current.config?.presence,
    icon: update.icon,
    currentIcon: current.config?.icon,
    tags: update.tags,
    description: update.description,
    initialMessage: update.initialMessage,
  });
  return preparedMutation({
    prompt: { actionLabel: "Update Cosmos Resident", fields },
    ambiguousNote: "the remote resident may already have been updated",
    dispatch: (_freshSettings, opSignal) =>
      updateResident(transport, { ...update, signal: opSignal }),
  });
}

async function prepareResidentRestore(
  input: Extract<ResidentMutationInput, { action: "restore" }>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<CosmosResident>>> {
  const { resident, active } = await findDeletedResident(transport, input.residentId, signal);
  if (active === true) {
    throw new Error(`Resident ${input.residentId} is already active and not deleted.`);
  }
  const fields: ApprovalPromptField[] = resident
    ? [
        { label: "Resident ID", value: resident.residentId, exact: true },
        ...(resident.config?.name !== undefined
          ? [{ label: "Name", value: resident.config.name, exact: true }]
          : []),
        { label: "Scope", value: resident.scope, exact: true },
        ...(resident.config?.expertId !== undefined
          ? [{ label: "Bound Expert", value: resident.config.expertId, exact: true }]
          : []),
        ...(resident.deletedAt !== undefined
          ? [{ label: "Deleted At", value: resident.deletedAt, exact: true }]
          : []),
      ]
    : [
        { label: "Resident ID", value: input.residentId, exact: true },
        { label: "Metadata", value: "unavailable" },
      ];
  return preparedMutation({
    prompt: { actionLabel: "Restore Cosmos Resident", fields },
    ambiguousNote: "the remote resident may already have been restored",
    dispatch: (_freshSettings, opSignal) => restoreResident(transport, input.residentId, opSignal),
  });
}

/** Shared mutation spec for creating, updating, or restoring a Cosmos cloud Resident. */
export const manageResidentMutationSpec: CosmosMutationSpec<ResidentMutationInput, CosmosResident> =
  {
    channel: "shared",
    actionLabel: "Manage Cosmos Resident",
    prepare({ input, transport, signal }) {
      if (input.action === "create")
        return Promise.resolve(prepareResidentCreate(input, transport));
      if (input.action === "update") return prepareResidentUpdate(input, transport, signal);
      return prepareResidentRestore(input, transport, signal);
    },
  };
