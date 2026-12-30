/**
 * @module cosmos/ui/experts-residents
 * Interactive UI flows, version browsers, subagent launch helpers, and read-only link inspection
 * for Cosmos Experts and Residents.
 */

import { randomUUID } from "node:crypto";
import {
  sanitizeCosmosErrorMessage,
  sanitizeForDisplay,
  type CosmosTransport,
} from "../client-core.ts";
import { createAgentFromExpert } from "../client/agents.ts";
import {
  getExpert,
  getExpertVersion,
  listExpertVersions,
  listExperts,
  patchExpert,
} from "../client/experts.ts";
import {
  getResident,
  getResidentVersion,
  listResidentSessions,
  listResidentVersions,
  listResidents,
  mergeResidentOverridesForDisplay,
} from "../client/residents.ts";
import {
  UNTRUSTED_EXPERT_LABEL,
  cleanOneLine,
  formatExpertTarget,
  formatUntrustedCardLines,
  type ApprovalPromptField,
} from "../format.ts";
import { checkCosmosToolCall, isInteractiveTuiMainSession } from "../guards.ts";
import { startResidentMutationSpec, stopResidentMutationSpec } from "../mutations/core.ts";
import { deleteResourceMutationSpec } from "../mutations/destructive.ts";
import {
  manageExpertMutationSpec,
  manageResidentMutationSpec,
} from "../mutations/experts-residents.ts";
import {
  cancelledMutation,
  preparedMutation,
  type TuiOnlyMutationSpec,
} from "../mutations/types.ts";
import type { CosmosSettings } from "../settings.ts";
import { startCosmosSubagent } from "../subagent.ts";
import {
  MAX_AGENT_NAME_CHARS,
  trySaveAttachment,
  validateRequiredId,
  validateSingleLineInput,
} from "../tools-shared.ts";
import {
  isRecord,
  type CosmosAgent,
  type CosmosAttachmentEntry,
  type CosmosCloneRepo,
  type CosmosCreateExpertParams,
  type CosmosCreateResidentParams,
  type CosmosExpert,
  type CosmosExpertPatch,
  type CosmosExpertVersion,
  type CosmosExpertVmConfigPatch,
  type CosmosResident,
  type CosmosResidentEnvironmentOverride,
  type CosmosResidentOverrides,
  type CosmosResidentOverridesPatch,
  type CosmosResidentPresence,
  type CosmosResidentPresencePatch,
  type CosmosResidentSession,
  type CosmosResidentSlackPresencePatch,
  type CosmosResidentVersion,
  type CosmosRoutingTarget,
  type CosmosSkillPins,
  type CosmosUpdateResidentParams,
} from "../types.ts";
import {
  MASKED_SECRET_APPROVAL_PLACEHOLDER,
  MAX_LABEL_CHARS,
  NO_FILTER_VALUE,
  formatExpertDetailLines,
  formatResidentDetailLines,
  formatTagsSummary,
  parseTagsInput,
  pickFromList,
  postCosmosNotice,
  promptMaskedEnvVarUpsert,
  promptOptionalLineInput,
  promptRequiredLineInput,
  promptStructuredEditor,
  promptTextContent,
  resolveUiSpaceId,
  runDirectUiAction,
  runLinkInspection,
  runUiMutation,
  showDetailCard,
  type CosmosCommandApiLike,
  type CosmosCommandContextLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
  type CosmosUiFlowDeps,
  type CosmosUiRuntime,
} from "../ui-core.ts";
import { pickExecutionTarget } from "./env-net.ts";

/** Maximum number of Expert pages fetched by {@link loadAllExperts} before setting `truncated: true`. */
export const MAX_EXPERT_PAGES = 20;

function parseLineIdList(raw: string, fieldName: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((id) => validateRequiredId(id, fieldName));
}

function formatCloneReposSummary(repos: readonly CosmosCloneRepo[] | undefined): string {
  if (!repos || repos.length === 0) return "(none)";
  return JSON.stringify(repos);
}

function parseCloneReposJsonInput(raw: string): CosmosCloneRepo[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(
      "Invalid cloneRepos: expected a valid JSON array of { owner, name, branch? } objects.",
    );
  }
  if (!Array.isArray(parsed)) {
    throw new Error("Invalid cloneRepos: expected a JSON array.");
  }
  return parsed.map((entry, idx) => {
    if (!isRecord(entry)) {
      throw new Error(`Invalid cloneRepos[${idx}]: expected an object with owner and name.`);
    }
    for (const key of Object.keys(entry)) {
      if (key !== "owner" && key !== "name" && key !== "branch") {
        throw new Error(
          `Invalid cloneRepos[${idx}]: unexpected field "${cleanOneLine(key, "", 40)}".`,
        );
      }
    }
    const owner = validateRequiredId(entry.owner, `cloneRepos[${idx}].owner`);
    const name = validateRequiredId(entry.name, `cloneRepos[${idx}].name`);
    if (entry.branch !== undefined) {
      const branch = validateRequiredId(entry.branch, `cloneRepos[${idx}].branch`);
      return { owner, name, branch };
    }
    return { owner, name };
  });
}

function parsePositiveIntInput(raw: string, label: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid ${label}: expected a positive integer.`);
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`Invalid ${label}: expected a positive safe integer.`);
  }
  return value;
}

function formatEnvOverrideSummary(env: CosmosResidentEnvironmentOverride | undefined): string {
  if (!env) return "(inherit expert)";
  if (env.type === "pool") return `pool:${env.daemonPoolId}`;
  if (env.type === "daemon") return `daemon:${env.daemonVmId}`;
  const parts = [`base_image:${env.baseImageId ?? "(default)"}`];
  if (env.cpuCores !== undefined) parts.push(`${env.cpuCores}vCPU`);
  if (env.memoryMib !== undefined) parts.push(`${env.memoryMib}MiB`);
  return parts.join(" ");
}

async function promptBooleanChoice(
  ctx: CosmosCommandContextLike,
  title: string,
  current: boolean | undefined,
  opSignal: AbortSignal,
): Promise<boolean | undefined> {
  const label = (val: boolean) =>
    `${val ? "Enabled (yes)" : "Disabled (no)"}${current === val ? " [current]" : ""}`;
  return pickFromList<boolean>(
    ctx,
    title,
    [
      { label: label(true), value: true },
      { label: label(false), value: false },
    ],
    { noun: "choice", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
}

async function promptScopeChoice(
  ctx: CosmosCommandContextLike,
  title: string,
  opSignal: AbortSignal,
): Promise<"USER" | "TENANT" | undefined> {
  return pickFromList<"USER" | "TENANT">(
    ctx,
    title,
    [
      { label: "USER (private to your user)", value: "USER" },
      { label: "TENANT (shared across tenant)", value: "TENANT" },
    ],
    { noun: "scope", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
}

async function pickBoundExpertId(
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  spaceId: string | undefined,
  opSignal: AbortSignal,
  currentExpertId?: string,
): Promise<string | undefined> {
  let experts: CosmosExpert[];
  let truncated = false;
  try {
    const loaded = await loadAllExperts(transport, spaceId, opSignal);
    experts = loaded.experts.filter((e) => !e.deletedAt);
    truncated = loaded.truncated;
  } catch {
    experts = [];
  }
  if (opSignal.aborted) return undefined;
  if (truncated) {
    ctx.ui?.notify?.(
      `Expert list truncated after ${MAX_EXPERT_PAGES} pages; enter expert ID manually if missing.`,
      "warning",
    );
  }

  if (experts.length > 0) {
    const manualSentinel = "__manual__";
    const items: Array<CosmosListItem<string>> = [
      { label: "Enter expert ID manually", value: manualSentinel },
      ...experts.map((expert) => {
        const item = formatExpertListItem(expert);
        return {
          label: `${item.label}${expert.expertId === currentExpertId ? " [current]" : ""}`,
          description: item.description,
          searchText: item.searchText,
          value: expert.expertId,
        };
      }),
    ];
    const picked = await pickFromList<string>(
      ctx,
      truncated ? "Select Bound Expert (truncated)" : "Select Bound Expert",
      items,
      { noun: "experts", signal: opSignal },
    );
    if (!picked || opSignal.aborted) return undefined;
    if (picked !== manualSentinel) return picked;
  }

  if (typeof ctx.ui?.input !== "function") return undefined;
  return promptRequiredLineInput(ctx, "Bound Expert ID", {
    placeholder: currentExpertId ?? "expert-id",
    signal: opSignal,
    fieldName: "expertId",
    id: true,
  });
}

type VmConfigField =
  | "baseImageId"
  | "cpuCores"
  | "memoryMib"
  | "timeoutSeconds"
  | "idleTimeoutSeconds"
  | "installGitCredentials"
  | "installUserSecrets"
  | "__done__"
  | "__cancel__";

function buildVmConfigItems(
  draft: CosmosExpertVmConfigPatch,
  baseVm: NonNullable<CosmosExpert["config"]>["vmConfig"] | undefined,
): Array<CosmosListItem<VmConfigField>> {
  const numPreview = (val: number | undefined, fallback: number | undefined) =>
    val !== undefined ? `${val} *` : fallback !== undefined ? String(fallback) : "(unset)";
  const boolPreview = (val: boolean | undefined, fallback: boolean | undefined) => {
    const shown = val ?? fallback;
    const text = shown === undefined ? "(unset)" : shown ? "enabled" : "disabled";
    return val !== undefined ? `${text} *` : text;
  };
  const baseImg =
    draft.baseImageId !== undefined ? `${draft.baseImageId} *` : (baseVm?.baseImageId ?? "(unset)");
  return [
    { label: "Done (keep staged VM config)", value: "__done__" },
    { label: "Base Image ID", description: baseImg, value: "baseImageId" },
    {
      label: "CPU Cores",
      description: numPreview(draft.cpuCores, baseVm?.cpuCores),
      value: "cpuCores",
    },
    {
      label: "Memory (MiB)",
      description: numPreview(draft.memoryMib, baseVm?.memoryMib),
      value: "memoryMib",
    },
    {
      label: "Timeout (seconds)",
      description: numPreview(draft.timeoutSeconds, baseVm?.timeoutSeconds),
      value: "timeoutSeconds",
    },
    {
      label: "Idle Timeout (seconds)",
      description: numPreview(draft.idleTimeoutSeconds, baseVm?.idleTimeoutSeconds),
      value: "idleTimeoutSeconds",
    },
    {
      label: "Install Git Credentials",
      description: boolPreview(draft.installGitCredentials, baseVm?.installGitCredentials),
      value: "installGitCredentials",
    },
    {
      label: "Install User Secrets",
      description: boolPreview(draft.installUserSecrets, baseVm?.installUserSecrets),
      value: "installUserSecrets",
    },
    { label: "Cancel VM config edits", value: "__cancel__" },
  ];
}

async function editVmConfigSubmenu(
  ctx: CosmosCommandContextLike,
  current: CosmosExpertVmConfigPatch,
  base: CosmosExpert["config"],
  opSignal: AbortSignal,
): Promise<CosmosExpertVmConfigPatch | undefined> {
  const draft: CosmosExpertVmConfigPatch = { ...current };
  const baseVm = base?.vmConfig;
  const labelMap = {
    cpuCores: "CPU Cores",
    memoryMib: "Memory (MiB)",
    timeoutSeconds: "Timeout (seconds)",
    idleTimeoutSeconds: "Idle Timeout (seconds)",
  } as const;
  for (;;) {
    const picked = await pickFromList<VmConfigField>(
      ctx,
      "VM Config (non-secret)",
      buildVmConfigItems(draft, baseVm),
      { noun: "VM config fields", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!picked || picked === "__cancel__" || opSignal.aborted) return undefined;
    if (picked === "__done__") return draft;
    if (picked === "installGitCredentials" || picked === "installUserSecrets") {
      const next = await promptBooleanChoice(
        ctx,
        picked === "installGitCredentials" ? "Install Git Credentials" : "Install User Secrets",
        draft[picked] ?? baseVm?.[picked],
        opSignal,
      );
      if (next !== undefined) draft[picked] = next;
      continue;
    }
    if (typeof ctx.ui?.input !== "function") continue;
    const isBaseImg = picked === "baseImageId";
    const prompt = isBaseImg
      ? "Base Image ID (leave empty to keep unchanged)"
      : `${labelMap[picked]} (positive integer; empty keeps unchanged)`;
    const prefill = isBaseImg
      ? (draft.baseImageId ?? baseVm?.baseImageId ?? "")
      : String(draft[picked] ?? baseVm?.[picked] ?? "");
    const res = await promptOptionalLineInput(ctx, prompt, {
      placeholder: prefill,
      signal: opSignal,
      validate: false,
      blankAsEmpty: true,
    });
    if (res.cancelled) return undefined;
    if (!res.value) continue;
    try {
      if (isBaseImg) draft.baseImageId = validateRequiredId(res.value, "baseImageId");
      else draft[picked] = parsePositiveIntInput(res.value, labelMap[picked]);
    } catch (err) {
      ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    }
  }
}

async function promptResidentEnvironmentOverride(
  ctx: CosmosCommandContextLike,
  currentEnv: CosmosResidentEnvironmentOverride | undefined,
  opSignal: AbortSignal,
): Promise<CosmosResidentEnvironmentOverride | "clear" | undefined> {
  const mode = await pickFromList<"base_image" | "daemon" | "pool" | "clear">(
    ctx,
    "Resident Environment Override",
    [
      { label: "Cloud VM (base_image)", value: "base_image" },
      { label: "Local Daemon (daemon)", value: "daemon" },
      { label: "Daemon Pool (pool)", value: "pool" },
      { label: "Clear environment override (inherit expert)", value: "clear" },
    ],
    { noun: "environment", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!mode || opSignal.aborted) return undefined;
  if (mode === "clear") return "clear";
  if (typeof ctx.ui?.input !== "function") return undefined;

  if (mode === "pool") {
    const daemonPoolId = await promptRequiredLineInput(ctx, "Daemon Pool ID", {
      placeholder: "pool-id",
      signal: opSignal,
      fieldName: "daemonPoolId",
      id: true,
    });
    return daemonPoolId ? { type: "pool", daemonPoolId } : undefined;
  }
  if (mode === "daemon") {
    const daemonVmId = await promptRequiredLineInput(ctx, "Daemon VM ID", {
      placeholder: "daemon-vm-id",
      signal: opSignal,
      fieldName: "daemonVmId",
      id: true,
    });
    return daemonVmId ? { type: "daemon", daemonVmId } : undefined;
  }

  const keepCurrent = currentEnv?.type === "base_image";
  const baseLabel = keepCurrent
    ? 'Base Image ID (empty keeps current; use "Clear environment override" to reset)'
    : "Base Image ID (optional — empty for default)";
  const cpuLabel = keepCurrent
    ? 'CPU Cores (positive int — empty keeps current; use "Clear environment override" to reset)'
    : "CPU Cores (optional positive int)";
  const memLabel = keepCurrent
    ? 'Memory MiB (positive int — empty keeps current; use "Clear environment override" to reset)'
    : "Memory MiB (optional positive int)";
  const baseRes = await promptOptionalLineInput(ctx, baseLabel, {
    signal: opSignal,
    fieldName: "baseImageId",
    id: true,
  });
  if (baseRes.cancelled) return undefined;
  const cpuRes = await promptOptionalLineInput(ctx, cpuLabel, {
    signal: opSignal,
    validate: false,
    blankAsEmpty: true,
  });
  if (cpuRes.cancelled) return undefined;
  const memRes = await promptOptionalLineInput(ctx, memLabel, {
    signal: opSignal,
    validate: false,
    blankAsEmpty: true,
  });
  if (memRes.cancelled) return undefined;
  try {
    const baseImageId = baseRes.value;
    const cpuCores = cpuRes.value ? parsePositiveIntInput(cpuRes.value, "cpuCores") : undefined;
    const memoryMib = memRes.value ? parsePositiveIntInput(memRes.value, "memoryMib") : undefined;
    return {
      type: "base_image",
      ...(baseImageId !== undefined ? { baseImageId } : {}),
      ...(cpuCores !== undefined ? { cpuCores } : {}),
      ...(memoryMib !== undefined ? { memoryMib } : {}),
    };
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
}

function describeOverridesPreview(
  base: CosmosResidentOverrides | null | undefined,
  staged: CosmosResidentOverridesPatch | null | undefined,
): string {
  if (staged === null) return "(cleared)";
  const merged = mergeResidentOverridesForDisplay(base, staged);
  const parts: string[] = [];
  const env =
    merged?.environment !== undefined ? (merged.environment ?? undefined) : base?.environment;
  if (staged?.environment === null) {
    parts.push("env=(clear)");
  } else {
    parts.push(`${formatEnvOverrideSummary(env)}${staged?.environment !== undefined ? " *" : ""}`);
  }
  const model = staged?.model !== undefined ? staged.model : base?.model;
  if (model === null) parts.push("model=(clear)");
  else if (model) parts.push(`model=${model}${staged?.model !== undefined ? " *" : ""}`);
  const effort =
    staged?.reasoningEffort !== undefined ? staged.reasoningEffort : base?.reasoningEffort;
  if (effort === null) parts.push("effort=(clear)");
  else if (effort)
    parts.push(`effort=${effort}${staged?.reasoningEffort !== undefined ? " *" : ""}`);
  return parts.join(" · ");
}

function describePresencePreview(
  base: CosmosResidentPresence | null | undefined,
  staged: CosmosResidentPresencePatch | null | undefined,
): string {
  if (staged === null) return "(cleared)";
  if (staged?.slack === null) return "slack=(cleared)";
  const slackPatch = staged?.slack;
  const baseSlack = base?.slack;
  const parts: string[] = [];
  const mentionable = slackPatch?.mentionable ?? baseSlack?.mentionable;
  if (mentionable !== undefined) {
    parts.push(
      `mentionable=${mentionable ? "yes" : "no"}${slackPatch?.mentionable !== undefined ? " *" : ""}`,
    );
  }
  const handle =
    slackPatch?.usergroupHandle !== undefined
      ? slackPatch.usergroupHandle
      : baseSlack?.usergroupHandle;
  if (handle === null) parts.push("handle=(clear)");
  else if (handle)
    parts.push(`handle=${handle}${slackPatch?.usergroupHandle !== undefined ? " *" : ""}`);
  const channel =
    slackPatch?.homeChannelId !== undefined ? slackPatch.homeChannelId : baseSlack?.homeChannelId;
  if (channel === null) parts.push("channel=(clear)");
  else if (channel)
    parts.push(`channel=${channel}${slackPatch?.homeChannelId !== undefined ? " *" : ""}`);
  const dms =
    slackPatch?.directMessagesEnabled !== undefined
      ? slackPatch.directMessagesEnabled
      : baseSlack?.directMessagesEnabled;
  if (dms === null) parts.push("dms=(clear)");
  else if (dms !== undefined)
    parts.push(
      `dms=${dms ? "yes" : "no"}${slackPatch?.directMessagesEnabled !== undefined ? " *" : ""}`,
    );
  return parts.length > 0 ? parts.join(", ") : "(none)";
}

type ResidentOverrideAction =
  | "model"
  | "clear_model"
  | "reasoningEffort"
  | "clear_reasoning"
  | "environment"
  | "clear_environment"
  | "clear_all"
  | "__done__"
  | "__cancel__";

function buildResidentOverrideItems(
  base: CosmosResidentOverrides | null | undefined,
  patch: CosmosResidentOverridesPatch | null,
): Array<CosmosListItem<ResidentOverrideAction>> {
  const strDesc = (patchVal: string | null | undefined, baseVal: string | undefined) => {
    if (patch === null) return "(cleared)";
    if (patchVal === null) return "(will clear)";
    if (patchVal !== undefined) return `${patchVal} *`;
    return baseVal ?? "(inherit expert)";
  };
  const merged = patch === null ? undefined : mergeResidentOverridesForDisplay(base, patch);
  const effEnv =
    patch === null
      ? undefined
      : merged?.environment !== undefined
        ? (merged.environment ?? undefined)
        : base?.environment;
  const envDesc =
    patch === null
      ? "(cleared)"
      : patch.environment === null
        ? "(will clear)"
        : `${formatEnvOverrideSummary(effEnv)}${patch.environment !== undefined ? " *" : ""}`;
  return [
    { label: "Done (keep staged overrides)", value: "__done__" },
    { label: "Model Override", description: strDesc(patch?.model, base?.model), value: "model" },
    { label: "Clear model override", value: "clear_model" },
    {
      label: "Reasoning Effort Override",
      description: strDesc(patch?.reasoningEffort, base?.reasoningEffort),
      value: "reasoningEffort",
    },
    { label: "Clear reasoning override", value: "clear_reasoning" },
    { label: "Environment Override", description: envDesc, value: "environment" },
    { label: "Clear environment override", value: "clear_environment" },
    { label: "Clear all overrides", value: "clear_all" },
    { label: "Cancel override edits", value: "__cancel__" },
  ];
}

async function editResidentOverridesSubmenu(
  ctx: CosmosCommandContextLike,
  base: CosmosResidentOverrides | null | undefined,
  initialPatch: CosmosResidentOverridesPatch | null | undefined,
  opSignal: AbortSignal,
): Promise<{ value: CosmosResidentOverridesPatch | null } | undefined> {
  let patch: CosmosResidentOverridesPatch | null =
    initialPatch === null ? null : initialPatch !== undefined ? { ...initialPatch } : {};
  const ensurePatch = (): CosmosResidentOverridesPatch => {
    if (patch === null) patch = { model: null, reasoningEffort: null, environment: null };
    return patch;
  };
  for (;;) {
    const picked = await pickFromList<ResidentOverrideAction>(
      ctx,
      "Resident Overrides",
      buildResidentOverrideItems(base, patch),
      { noun: "override fields", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!picked || picked === "__cancel__" || opSignal.aborted) return undefined;
    if (picked === "__done__") {
      if (patch === null) return { value: null };
      return Object.keys(patch).length > 0 ? { value: patch } : undefined;
    }
    if (picked === "clear_all") {
      patch = null;
      continue;
    }
    if (picked === "clear_model") {
      ensurePatch().model = null;
      continue;
    }
    if (picked === "clear_reasoning") {
      ensurePatch().reasoningEffort = null;
      continue;
    }
    if (picked === "clear_environment") {
      ensurePatch().environment = null;
      continue;
    }
    if (picked === "environment") {
      const env = await promptResidentEnvironmentOverride(ctx, base?.environment, opSignal);
      if (env !== undefined) ensurePatch().environment = env === "clear" ? null : env;
      continue;
    }
    const label = picked === "model" ? "Model Override" : "Reasoning Effort Override";
    const effVal =
      patch === null
        ? undefined
        : patch[picked] !== undefined
          ? (patch[picked] ?? undefined)
          : base?.[picked];
    const editorRes = await promptStructuredEditor(
      ctx,
      `${label} (empty or unchanged leaves current)`,
      effVal ?? "",
      opSignal,
      { blankIsUnchanged: true },
    );
    if (opSignal.aborted) return undefined;
    if (editorRes.kind !== "value") continue;
    try {
      ensurePatch()[picked] = validateRequiredId(editorRes.value, picked);
    } catch (err) {
      ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    }
  }
}

type SlackPresenceAction =
  | "mentionable"
  | "usergroupHandle"
  | "clear_handle"
  | "homeChannelId"
  | "clear_channel"
  | "directMessagesEnabled"
  | "clear_dms"
  | "clear_slack"
  | "clear_all"
  | "__done__"
  | "__cancel__";

function resolveSlackEffectiveState(
  base: CosmosResidentPresence | null | undefined,
  patch: CosmosResidentPresencePatch | null,
) {
  const baseSlack = base?.slack;
  const slackCleared = patch === null || patch.slack === null;
  const slackPatch = patch !== null && patch.slack !== null ? patch.slack : undefined;
  return {
    baseSlack,
    slackCleared,
    slackPatch,
    effMentionable: slackCleared ? undefined : (slackPatch?.mentionable ?? baseSlack?.mentionable),
    effHandle: slackCleared
      ? undefined
      : slackPatch?.usergroupHandle !== undefined
        ? (slackPatch.usergroupHandle ?? undefined)
        : baseSlack?.usergroupHandle,
    effChannel: slackCleared
      ? undefined
      : slackPatch?.homeChannelId !== undefined
        ? (slackPatch.homeChannelId ?? undefined)
        : baseSlack?.homeChannelId,
    effDms: slackCleared
      ? undefined
      : slackPatch?.directMessagesEnabled !== undefined
        ? (slackPatch.directMessagesEnabled ?? undefined)
        : baseSlack?.directMessagesEnabled,
  };
}

function buildSlackPresenceItems(
  base: CosmosResidentPresence | null | undefined,
  patch: CosmosResidentPresencePatch | null,
): Array<CosmosListItem<SlackPresenceAction>> {
  const { baseSlack, slackCleared, slackPatch, effMentionable, effDms } =
    resolveSlackEffectiveState(base, patch);
  const strDesc = (patchVal: string | null | undefined, baseVal: string | undefined) => {
    if (slackCleared) return "(cleared)";
    if (patchVal === null) return "(will clear)";
    if (patchVal !== undefined) return `${patchVal} *`;
    return baseVal ?? "(unset)";
  };
  const dmsDesc = slackCleared
    ? "(cleared)"
    : slackPatch?.directMessagesEnabled === null
      ? "(will clear)"
      : effDms === undefined
        ? "(unset)"
        : `${effDms ? "yes" : "no"}${slackPatch?.directMessagesEnabled !== undefined ? " *" : ""}`;
  return [
    {
      label: "Done (keep staged Slack presence)",
      description: describePresencePreview(base, patch),
      value: "__done__",
    },
    {
      label: "Mentionable",
      description: slackCleared
        ? "(cleared)"
        : `${effMentionable ? "yes" : "no"}${slackPatch?.mentionable !== undefined ? " *" : ""}`,
      value: "mentionable",
    },
    {
      label: "Usergroup Handle",
      description: strDesc(slackPatch?.usergroupHandle, baseSlack?.usergroupHandle),
      value: "usergroupHandle",
    },
    { label: "Clear usergroup handle", value: "clear_handle" },
    {
      label: "Home Channel ID",
      description: strDesc(slackPatch?.homeChannelId, baseSlack?.homeChannelId),
      value: "homeChannelId",
    },
    { label: "Clear home channel", value: "clear_channel" },
    { label: "Direct Messages Enabled", description: dmsDesc, value: "directMessagesEnabled" },
    { label: "Clear direct messages setting", value: "clear_dms" },
    { label: "Clear Slack presence", value: "clear_slack" },
    { label: "Clear all presence", value: "clear_all" },
    { label: "Cancel presence edits", value: "__cancel__" },
  ];
}

async function editResidentSlackPresenceSubmenu(
  ctx: CosmosCommandContextLike,
  base: CosmosResidentPresence | null | undefined,
  initialPatch: CosmosResidentPresencePatch | null | undefined,
  opSignal: AbortSignal,
): Promise<{ value: CosmosResidentPresencePatch | null } | undefined> {
  let patch: CosmosResidentPresencePatch | null =
    initialPatch === null
      ? null
      : initialPatch?.slack === null
        ? { slack: null }
        : { slack: initialPatch?.slack ? { ...initialPatch.slack } : {} };
  const ensureSlackPatch = (): CosmosResidentSlackPresencePatch => {
    if (patch === null || patch.slack === null || patch.slack === undefined) {
      const slack: CosmosResidentSlackPresencePatch = {
        mentionable: false,
        usergroupHandle: null,
        homeChannelId: null,
        directMessagesEnabled: null,
      };
      patch = { slack };
      return slack;
    }
    return patch.slack;
  };
  for (;;) {
    const picked = await pickFromList<SlackPresenceAction>(
      ctx,
      "Resident Slack Presence",
      buildSlackPresenceItems(base, patch),
      { noun: "presence fields", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!picked || picked === "__cancel__" || opSignal.aborted) return undefined;
    if (picked === "__done__") {
      if (patch === null) return { value: null };
      if (patch.slack === null) return { value: { slack: null } };
      return patch.slack && Object.keys(patch.slack).length > 0 ? { value: patch } : undefined;
    }
    if (picked === "clear_all") {
      patch = null;
      continue;
    }
    if (picked === "clear_slack") {
      patch = { slack: null };
      continue;
    }
    if (picked === "clear_handle") {
      ensureSlackPatch().usergroupHandle = null;
      continue;
    }
    if (picked === "clear_channel") {
      ensureSlackPatch().homeChannelId = null;
      continue;
    }
    if (picked === "clear_dms") {
      ensureSlackPatch().directMessagesEnabled = null;
      continue;
    }
    const { effMentionable, effHandle, effChannel, effDms } = resolveSlackEffectiveState(
      base,
      patch,
    );
    if (picked === "mentionable" || picked === "directMessagesEnabled") {
      const title =
        picked === "mentionable" ? "Slack Mentionable" : "Slack Direct Messages Enabled";
      const next = await promptBooleanChoice(
        ctx,
        title,
        picked === "mentionable" ? effMentionable : effDms,
        opSignal,
      );
      if (next !== undefined) ensureSlackPatch()[picked] = next;
      continue;
    }
    const label = picked === "usergroupHandle" ? "Slack Usergroup Handle" : "Slack Home Channel ID";
    const currentVal = picked === "usergroupHandle" ? (effHandle ?? "") : (effChannel ?? "");
    const editorRes = await promptStructuredEditor(
      ctx,
      `${label} (empty or unchanged leaves current)`,
      currentVal,
      opSignal,
      { blankIsUnchanged: true },
    );
    if (opSignal.aborted) return undefined;
    if (editorRes.kind !== "value") continue;
    try {
      ensureSlackPatch()[picked] = validateRequiredId(editorRes.value, picked);
    } catch (err) {
      ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    }
  }
}

/**
 * Loads up to `MAX_EXPERT_PAGES` pages of Experts, guarding against cyclic `nextPageToken` values.
 * Returns `truncated: true` if pagination hits the page cap or repeats a token.
 */
export async function loadAllExperts(
  transport: CosmosTransport,
  spaceId: string | undefined,
  signal: AbortSignal | undefined,
  includeDeleted?: boolean,
): Promise<{ readonly experts: CosmosExpert[]; readonly truncated: boolean }> {
  const experts: CosmosExpert[] = [];
  const seenTokens = new Set<string>();
  let pageToken: string | undefined;
  for (let page = 0; page < MAX_EXPERT_PAGES; page += 1) {
    if (signal?.aborted) return { experts, truncated: false };
    const res = await listExperts(transport, {
      spaceId,
      ...(includeDeleted ? { includeDeleted: true } : {}),
      pageToken,
      signal,
    });
    if (signal?.aborted) return { experts, truncated: false };
    experts.push(...res.experts);
    const next = res.nextPageToken;
    if (!next) return { experts, truncated: false };
    if (seenTokens.has(next)) return { experts, truncated: true };
    seenTokens.add(next);
    pageToken = next;
  }
  return { experts, truncated: true };
}

/** Formats a `CosmosExpert` into a sanitized picker item with scope, credential, worker, and target badges. */
export function formatExpertListItem(expert: CosmosExpert): CosmosListItem<CosmosExpert> {
  const cfg = expert.config;
  const parts: string[] = [];
  if (expert.deletedAt) parts.push("DELETED");
  parts.push(expert.scope);
  if (cfg?.vmConfig?.installGitCredentials) parts.push("git");
  if (cfg?.vmConfig?.installUserSecrets) parts.push("secrets");
  if (cfg?.useAllExpertsAsWorkers) {
    parts.push("ALL workers");
  }
  if (!cfg?.useAllExpertsAsWorkers && cfg && cfg.workerExpertIds.length > 0) {
    parts.push(
      `${cfg.workerExpertIds.length} ${cfg.workerExpertIds.length === 1 ? "worker" : "workers"}`,
    );
  }
  parts.push(formatExpertTarget(expert));
  return {
    label: cleanOneLine(
      cfg?.name || expert.slug || expert.expertId,
      expert.expertId,
      MAX_LABEL_CHARS,
    ),
    description: parts.join(" · "),
    searchText: `${expert.expertId} ${expert.slug ?? ""} ${cfg?.description ?? ""}`,
    value: expert,
  };
}

export interface LaunchExpertAsSubagentOptions {
  deps: CosmosUiFlowDeps;
  ctx: CosmosCommandContextLike;
  opSignal: AbortSignal;
  routingTarget?: CosmosRoutingTarget;
  initialMessage?: string;
  agentName?: string;
}

export type LaunchExpertAsSubagentResult =
  | { cancelled: true }
  | { cancelled: false; agentId: string; subagentFallback: false; subagentId: string }
  | { cancelled: false; agentId: string; subagentFallback: true; reason: string };

async function collectSubagentLaunchInputs(
  promptLabel: string,
  opts: LaunchExpertAsSubagentOptions,
): Promise<{ readonly agentName?: string; readonly initialMessage?: string } | undefined> {
  let agentName: string | undefined;
  if (opts.agentName !== undefined) {
    agentName =
      opts.agentName.trim().length > 0
        ? validateSingleLineInput(opts.agentName, "agentName", {
            maxLength: MAX_AGENT_NAME_CHARS,
            displayName: true,
          })
        : undefined;
  } else if (typeof opts.ctx.ui?.input === "function") {
    const nameRes = await promptOptionalLineInput(
      opts.ctx,
      `Session name for ${promptLabel} (optional — leave blank for default)`,
      {
        placeholder: "Session name…",
        signal: opts.opSignal,
        fieldName: "agentName",
        maxLength: MAX_AGENT_NAME_CHARS,
        displayName: true,
      },
    );
    if (nameRes.cancelled) return undefined;
    agentName = nameRes.value;
  }
  let initialMessage: string | undefined;
  if (opts.initialMessage !== undefined) {
    initialMessage = opts.initialMessage.trim().length > 0 ? opts.initialMessage : undefined;
  } else if (
    typeof opts.ctx.ui?.editor === "function" ||
    typeof opts.ctx.ui?.input === "function"
  ) {
    const rawInitial = await promptTextContent(
      opts.ctx,
      `Initial message for ${promptLabel} (optional — leave blank to skip)`,
      "",
      opts.opSignal,
    );
    if (rawInitial === undefined || opts.opSignal.aborted) return undefined;
    if (rawInitial.trim().length > 0) initialMessage = rawInitial;
  }
  return { agentName, initialMessage };
}

/**
 * Launches a Cosmos Expert as a new session attached to a subagent.
 * Checks `checkCosmosToolCall("cosmos_run_expert", ...)` both before prompting and after transport
 * resolution to prevent stale-policy bypass.
 */
export async function runLaunchExpertAsSubagent(
  expert: CosmosExpert,
  opts: LaunchExpertAsSubagentOptions,
): Promise<LaunchExpertAsSubagentResult> {
  const initialSettings = opts.deps.loadSettings(opts.ctx);
  const earlyBlock = checkCosmosToolCall("cosmos_run_expert", opts.ctx, initialSettings);
  if (earlyBlock) {
    opts.ctx.ui?.notify?.(earlyBlock.reason, "warning");
    return { cancelled: true };
  }
  const expertDisplayName = expert.config?.name || expert.slug || expert.expertId;
  const promptLabel = cleanOneLine(expertDisplayName, expert.expertId, 60);
  const inputs = await collectSubagentLaunchInputs(promptLabel, opts);
  if (!inputs) return { cancelled: true };
  const transport = await opts.deps.getTransport(opts.ctx, initialSettings);
  if (opts.opSignal.aborted) return { cancelled: true };
  const freshSettings = opts.deps.loadSettings(opts.ctx);
  const recheckBlock = checkCosmosToolCall("cosmos_run_expert", opts.ctx, freshSettings);
  if (recheckBlock) {
    opts.ctx.ui?.notify?.(recheckBlock.reason, "warning");
    return { cancelled: true };
  }
  const effectiveSpaceId =
    expert.spaceSummary?.spaceId || resolveUiSpaceId(freshSettings, opts.deps.runtime);
  const createOutcome = await runDirectUiAction({
    actionLabel: "Launch Cosmos Expert",
    ambiguousNote:
      "a Cosmos session may already have been created; check /cosmos sessions before retrying",
    ctx: opts.ctx,
    opSignal: opts.opSignal,
    run: () =>
      createAgentFromExpert(transport, {
        expertId: expert.expertId,
        ...(inputs.agentName ? { agentName: inputs.agentName } : {}),
        ...(inputs.initialMessage ? { initialMessage: inputs.initialMessage } : {}),
        idempotencyKey: randomUUID(),
        spaceId: effectiveSpaceId,
        ...(opts.routingTarget ? { routingTarget: opts.routingTarget } : {}),
        signal: opts.opSignal,
      }),
  });
  if (!createOutcome.ok) return { cancelled: true };
  const created = createOutcome.value;
  const sessionLink = `cosmos:session/${cleanOneLine(created.agentId)}`;
  if (opts.opSignal.aborted) {
    opts.ctx.ui?.notify?.(
      `Launched Cosmos session ${cleanOneLine(created.agentId)} (${sessionLink}), but it was NOT opened as a subagent because the session transitioned or detached.`,
      "warning",
    );
    return { cancelled: true };
  }
  const subResult = await startCosmosSubagent({
    mode: "launch",
    agent: {
      agentId: created.agentId,
      agentName: created.agentName || inputs.agentName || "",
      status: "STARTING",
      expertId: expert.expertId,
      spaceId: effectiveSpaceId,
      model: expert.config?.sessionConfig?.model || undefined,
    },
    expertName: expertDisplayName,
    transport,
    settings: freshSettings,
    hasInitialMessage: Boolean(inputs.initialMessage),
    getOwnerContext: opts.deps.runtime.getOwnerContext,
    getSessionEpoch: opts.deps.runtime.getSessionEpoch,
    getLifecycleSignal: () => opts.deps.runtime.getLifecycleSignal(),
    tracker: opts.deps.runtime.subagentTracker,
  });
  if (!subResult.supported) {
    const msg = subResult.sessionChanged
      ? `Launched Cosmos session ${cleanOneLine(created.agentId)} (${sessionLink}), but it was NOT opened or attached because the session changed.`
      : `subagentFallback: started Cosmos session ${cleanOneLine(created.agentId)} (${sessionLink}), but could not open as an OMP subagent (${subResult.reason}). Attaching directly instead.`;
    opts.ctx.ui?.notify?.(msg, "warning");
    if (!subResult.sessionChanged)
      await opts.deps.attachSession(opts.ctx, created.agentId, opts.opSignal);
    return {
      cancelled: false,
      agentId: created.agentId,
      subagentFallback: true,
      reason: subResult.reason,
    };
  }
  postCosmosNotice(
    opts.deps.pi,
    opts.ctx,
    `Launched Expert ${promptLabel} (cosmos:expert/${cleanOneLine(expert.expertId)}) as OMP subagent agent://${cleanOneLine(subResult.info.id)} (${sessionLink}).`,
  );
  return {
    cancelled: false,
    agentId: created.agentId,
    subagentFallback: false,
    subagentId: subResult.info.id,
  };
}

/**
 * Read-only link inspector for a Cosmos Expert.
 * Renders `formatExpertDetailLines(expert)` inside untrusted card framing.
 */
export async function inspectCosmosExpert(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  rawExpertId: string,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos Expert", async (transport) => {
    const expertId = validateRequiredId(rawExpertId, "expertId");
    const expert = await getExpert(transport, expertId, opSignal);
    if (opSignal.aborted) return undefined;
    return {
      title: `Expert: ${cleanOneLine(expert.config?.name || expert.slug || expert.expertId, expert.expertId, 50)}`,
      lines: formatUntrustedCardLines(UNTRUSTED_EXPERT_LABEL, formatExpertDetailLines(expert)),
    };
  });
}

/**
 * Interactively creates a Cosmos Expert. Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runCreateExpertFlow(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosExpert | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Creating a Cosmos Expert requires an interactive TUI main session.",
      "warning",
    );
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);

  const scope = await promptScopeChoice(ctx, "Create Expert — Scope", opSignal);
  if (!scope || opSignal.aborted) return undefined;
  const name = await promptRequiredLineInput(ctx, "Expert name (required)", {
    placeholder: "My Expert",
    signal: opSignal,
    fieldName: "name",
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
  if (name === undefined) return undefined;

  const rawDesc = await promptTextContent(
    ctx,
    "Expert description (optional — empty to skip)",
    "",
    opSignal,
  );
  if (rawDesc === undefined || opSignal.aborted) return undefined;
  const description = rawDesc.trim().length > 0 ? rawDesc : undefined;

  const modelRes = await promptOptionalLineInput(ctx, "Model ID (optional — empty for default)", {
    signal: opSignal,
    fieldName: "model",
    id: true,
  });
  if (modelRes.cancelled) return undefined;
  const model = modelRes.value;

  const rawInstructions = await promptTextContent(
    ctx,
    "User instructions (optional — empty to skip)",
    "",
    opSignal,
  );
  if (rawInstructions === undefined || opSignal.aborted) return undefined;
  const userInstructions = rawInstructions.trim().length > 0 ? rawInstructions : undefined;

  const defaultSpaceId = resolveUiSpaceId(settings, deps.runtime);
  const spaceRes = await promptOptionalLineInput(
    ctx,
    `Space ID (optional — empty uses ${defaultSpaceId ?? "default"})`,
    { placeholder: defaultSpaceId ?? "", signal: opSignal, fieldName: "spaceId", id: true },
  );
  if (spaceRes.cancelled) return undefined;
  const spaceId = spaceRes.value ?? defaultSpaceId;

  const params: CosmosCreateExpertParams = {
    scope,
    name,
    ...(description !== undefined ? { description } : {}),
    ...(model !== undefined ? { model } : {}),
    ...(userInstructions !== undefined ? { userInstructions } : {}),
    ...(spaceId !== undefined ? { spaceId } : {}),
    signal: opSignal,
  };

  const outcome = await runUiMutation({
    spec: manageExpertMutationSpec,
    input: { action: "create", payload: params },
    deps,
    ctx,
    transport,
    settings,
    opSignal,
    notifyMessage: (created) =>
      `Created Expert ${cleanOneLine(created.config?.name || created.expertId, created.expertId, 50)} (id: ${cleanOneLine(created.expertId)}).`,
  });
  return outcome.executed ? outcome.result : undefined;
}

async function runUpsertExpertEnvVar(
  expert: CosmosExpert,
  expectedVersion: number,
  existingNames: readonly string[],
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<CosmosExpert | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Setting Expert env vars requires an interactive TUI main session.",
      "warning",
    );
    return undefined;
  }
  const secretBox: { value: string | undefined } = { value: undefined };
  const spec: TuiOnlyMutationSpec<
    void,
    { readonly expert: CosmosExpert; readonly varName: string }
  > = {
    channel: "tui-secret",
    actionLabel: "Set Cosmos Expert Environment Variable",
    prepare: async ({ signal }) => {
      const promptRes = await promptMaskedEnvVarUpsert(ctx, signal);
      if (!promptRes.ok) return cancelledMutation(promptRes.reason);
      const varName = promptRes.prepared.name;
      secretBox.value = promptRes.prepared.value;
      promptRes.prepared.value = "";
      const existingEnvField: ApprovalPromptField =
        existingNames.length > 0
          ? {
              label: `Existing Env Vars (${existingNames.length})`,
              value: "",
              kind: "json",
              json: existingNames,
            }
          : { label: "Existing Env Vars", value: "0 (none)" };
      return preparedMutation({
        prompt: {
          actionLabel: "Set Cosmos Expert Environment Variable",
          fields: [
            { label: "Expert ID", value: expert.expertId, exact: true },
            { label: "Expected Resource Version", value: String(expectedVersion), exact: true },
            existingEnvField,
            { label: "Env Var Name", value: varName, exact: true },
            { label: "Value", value: MASKED_SECRET_APPROVAL_PLACEHOLDER },
          ],
        },
        ambiguousNote: "the env var update may already have taken effect",
        dispatch: async (_freshSettings, signalForDispatch) => {
          const valueToSend = secretBox.value;
          secretBox.value = undefined;
          if (valueToSend === undefined) {
            throw new Error("Secret value was cleared before execution.");
          }
          const updated = await patchExpert(transport, {
            expertId: expert.expertId,
            expectedResourceVersion: expectedVersion,
            envVarUpserts: [{ name: varName, value: valueToSend }],
            signal: signalForDispatch,
          });
          return { expert: updated, varName };
        },
      });
    },
  };
  try {
    const outcome = await runUiMutation({
      spec,
      input: undefined,
      deps,
      ctx,
      transport,
      opSignal,
      notifyMessage: ({ expert: updated, varName }) =>
        `Updated env var ${cleanOneLine(varName)} on Expert ${cleanOneLine(expert.expertId)} (version ${updated.resourceVersion !== undefined ? String(updated.resourceVersion) : "unknown"}).`,
    });
    return outcome.executed ? outcome.result.expert : undefined;
  } finally {
    secretBox.value = undefined;
  }
}

async function runManageExpertEnvVars(
  expert: CosmosExpert,
  expectedVersion: number,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<CosmosExpert | undefined> {
  const existingNames = expert.config?.vmConfig?.envVarNames ?? [];
  const action = await pickFromList<"upsert" | "delete" | "cancel">(
    ctx,
    `Manage Env Vars (names only): ${cleanOneLine(expert.config?.name || expert.expertId, expert.expertId, 40)}`,
    [
      { label: "Add / update env var (masked secret)", value: "upsert" },
      {
        label: "Delete env var",
        description: `${existingNames.length} configured`,
        value: "delete",
      },
      { label: "Back", value: "cancel" },
    ],
    { noun: "env var actions", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!action || action === "cancel" || opSignal.aborted) return undefined;
  if (action === "upsert") {
    return runUpsertExpertEnvVar(
      expert,
      expectedVersion,
      existingNames,
      transport,
      ctx,
      deps,
      opSignal,
    );
  }
  if (existingNames.length === 0) {
    ctx.ui?.notify?.("This Expert has no configured environment variables.", "info");
    return undefined;
  }
  const varName = await pickFromList<string>(
    ctx,
    "Delete Env Var",
    existingNames.map((n) => ({ label: cleanOneLine(n), value: n })),
    { noun: "env vars", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!varName || opSignal.aborted) return undefined;
  const outcome = await runUiMutation({
    spec: manageExpertMutationSpec,
    input: {
      action: "patch",
      patch: {
        expertId: expert.expertId,
        expectedResourceVersion: expectedVersion,
        envVarDeletes: [varName],
      },
      changedFields: ["envVarDeletes"],
      expectedResourceVersion: expectedVersion,
    },
    deps,
    ctx,
    transport,
    opSignal,
    notifyMessage: (updated) =>
      `Deleted env var ${cleanOneLine(varName)} on Expert ${cleanOneLine(expert.expertId)} (version ${updated.resourceVersion !== undefined ? String(updated.resourceVersion) : "unknown"}).`,
  });
  return outcome.executed ? outcome.result : undefined;
}

type ExpertTextField = "name" | "description" | "userInstructions" | "model" | "reasoningEffort";
type ExpertEditChoice =
  | ExpertTextField
  | "mcpConfigIds"
  | "clear_mcpConfigIds"
  | "cloneRepos"
  | "clear_cloneRepos"
  | "skillPins"
  | "skillPins_onlyPinned"
  | "clear_skillPins"
  | "tags"
  | "clear_tags"
  | "vmConfig"
  | "envVars"
  | "__apply__"
  | "__cancel__";

const EXPERT_TEXT_FIELD_META: ReadonlyArray<{
  key: ExpertTextField;
  label: string;
  multiline?: true;
  singleLine?: true;
}> = [
  { key: "name", label: "Name", singleLine: true },
  { key: "description", label: "Description", multiline: true },
  { key: "userInstructions", label: "User Instructions", multiline: true },
  { key: "model", label: "Model", singleLine: true },
  { key: "reasoningEffort", label: "Reasoning Effort", singleLine: true },
];

interface ExpertEditState {
  currentExpert: CosmosExpert;
  expectedVersion: number;
  readonly stagedText: Partial<Record<ExpertTextField, string>>;
  stagedMcpConfigIds?: string[];
  stagedCloneRepos?: CosmosCloneRepo[];
  stagedSkillPins?: CosmosSkillPins;
  stagedTags?: Record<string, string>;
  stagedVmConfig?: CosmosExpertVmConfigPatch;
}

function readExpertText(expert: CosmosExpert): Record<ExpertTextField, string> {
  return {
    name: expert.config?.name ?? "",
    description: expert.config?.description ?? "",
    userInstructions: expert.config?.userInstructions ?? "",
    model: expert.config?.sessionConfig?.model ?? "",
    reasoningEffort: expert.config?.sessionConfig?.reasoningEffort ?? "",
  };
}

function collectExpertChangedFields(state: ExpertEditState): string[] {
  return [
    ...Object.keys(state.stagedText),
    ...(state.stagedMcpConfigIds !== undefined ? ["mcpConfigIds"] : []),
    ...(state.stagedCloneRepos !== undefined ? ["cloneRepos"] : []),
    ...(state.stagedSkillPins !== undefined ? ["skillPins"] : []),
    ...(state.stagedTags !== undefined ? ["tags"] : []),
    ...(state.stagedVmConfig !== undefined && Object.keys(state.stagedVmConfig).length > 0
      ? ["vmConfig"]
      : []),
  ];
}

function buildExpertEditItems(state: ExpertEditState): Array<CosmosListItem<ExpertEditChoice>> {
  const currentText = readExpertText(state.currentExpert);
  const changedFields = collectExpertChangedFields(state);
  const cfg = state.currentExpert.config;
  const ids = state.stagedMcpConfigIds ?? cfg?.mcpConfigIds ?? [];
  const pins = state.stagedSkillPins ?? cfg?.skillPins;
  const pinsDesc = pins
    ? `${pins.skillIds.length > 0 ? JSON.stringify(pins.skillIds) : "(none)"} (onlyPinned=${pins.onlyPinned ? "yes" : "no"})`
    : "(none)";
  const envNames = cfg?.vmConfig?.envVarNames ?? [];
  const hasVmEdits =
    state.stagedVmConfig !== undefined && Object.keys(state.stagedVmConfig).length > 0;
  return [
    ...(changedFields.length > 0
      ? [
          {
            label: `Apply changes (${changedFields.length})`,
            description: changedFields.join(", "),
            value: "__apply__" as const,
          },
        ]
      : []),
    ...EXPERT_TEXT_FIELD_META.map((field) => {
      const isChanged = state.stagedText[field.key] !== undefined;
      const preview = isChanged ? state.stagedText[field.key] : currentText[field.key];
      return {
        label: `${field.label}${isChanged ? " *" : ""}`,
        description: preview ? cleanOneLine(preview, "", 80) : "(empty)",
        value: field.key,
      };
    }),
    {
      label: `MCP config IDs${state.stagedMcpConfigIds !== undefined ? " *" : ""}`,
      description: ids.length > 0 ? JSON.stringify(ids) : "(none)",
      value: "mcpConfigIds",
    },
    { label: "Clear MCP config IDs", value: "clear_mcpConfigIds" },
    {
      label: `Clone repos${state.stagedCloneRepos !== undefined ? " *" : ""}`,
      description: formatCloneReposSummary(state.stagedCloneRepos ?? cfg?.vmConfig?.cloneRepos),
      value: "cloneRepos",
    },
    { label: "Clear clone repos", value: "clear_cloneRepos" },
    {
      label: `Skill pins${state.stagedSkillPins !== undefined ? " *" : ""}`,
      description: pinsDesc,
      value: "skillPins",
    },
    {
      label: "Skill pins: onlyPinned",
      description: pins?.onlyPinned ? "yes" : "no",
      value: "skillPins_onlyPinned",
    },
    { label: "Clear skill pins", value: "clear_skillPins" },
    {
      label: `Tags${state.stagedTags !== undefined ? " *" : ""}`,
      description: formatTagsSummary(state.stagedTags ?? cfg?.tags),
      value: "tags",
    },
    { label: "Clear tags", value: "clear_tags" },
    {
      label: `VM config (non-secret)${hasVmEdits ? " *" : ""}`,
      description:
        hasVmEdits && state.stagedVmConfig
          ? Object.keys(state.stagedVmConfig).join(", ")
          : formatExpertTarget(state.currentExpert),
      value: "vmConfig",
    },
    {
      label: "Manage env vars (TUI-only secret boundary)",
      description: envNames.length > 0 ? `names: ${envNames.join(", ")}` : "(none)",
      value: "envVars",
    },
    { label: "Cancel", value: "__cancel__" },
  ];
}

async function applyExpertStructuredChoice(
  ctx: CosmosCommandContextLike,
  state: ExpertEditState,
  choice: "mcpConfigIds" | "cloneRepos" | "skillPins" | "skillPins_onlyPinned" | "tags",
  opSignal: AbortSignal,
): Promise<boolean> {
  if (choice === "skillPins_onlyPinned") {
    const existing = state.stagedSkillPins ?? state.currentExpert.config?.skillPins;
    const onlyPinned = await promptBooleanChoice(
      ctx,
      "Restrict to pinned skills only (onlyPinned)?",
      existing?.onlyPinned ?? false,
      opSignal,
    );
    if (onlyPinned !== undefined && !opSignal.aborted) {
      state.stagedSkillPins = {
        skillIds: existing?.skillIds ? [...existing.skillIds] : [],
        onlyPinned,
      };
    }
    return true;
  }
  const titleMap = {
    mcpConfigIds: "MCP config IDs (one ID per line; empty/unchanged keeps current)",
    cloneRepos:
      "Clone repos (JSON array of { owner, name, branch? }; empty/unchanged keeps current)",
    skillPins: "Skill pin IDs (one ID per line; empty/unchanged keeps current)",
    tags: "Tags (JSON object of string values; empty/unchanged keeps current)",
  } as const;
  const prefill =
    choice === "mcpConfigIds"
      ? (state.stagedMcpConfigIds ?? state.currentExpert.config?.mcpConfigIds ?? []).join("\n")
      : choice === "cloneRepos"
        ? JSON.stringify(
            state.stagedCloneRepos ?? state.currentExpert.config?.vmConfig?.cloneRepos ?? [],
            null,
            2,
          )
        : choice === "skillPins"
          ? ((state.stagedSkillPins ?? state.currentExpert.config?.skillPins)?.skillIds ?? []).join(
              "\n",
            )
          : JSON.stringify(state.stagedTags ?? state.currentExpert.config?.tags ?? {}, null, 2);
  const editorRes = await promptStructuredEditor(ctx, titleMap[choice], prefill, opSignal, {
    blankIsUnchanged: true,
  });
  if (opSignal.aborted) return false;
  if (editorRes.kind !== "value") return true;
  try {
    if (choice === "mcpConfigIds")
      state.stagedMcpConfigIds = parseLineIdList(editorRes.value, "mcpConfigIds");
    else if (choice === "cloneRepos")
      state.stagedCloneRepos = parseCloneReposJsonInput(editorRes.value);
    else if (choice === "tags") state.stagedTags = parseTagsInput(editorRes.value);
    else {
      const skillIds = parseLineIdList(editorRes.value, "skillPins.skillIds");
      const existing = state.stagedSkillPins ?? state.currentExpert.config?.skillPins;
      const onlyPinned = await promptBooleanChoice(
        ctx,
        "Restrict to pinned skills only (onlyPinned)?",
        existing?.onlyPinned ?? false,
        opSignal,
      );
      if (onlyPinned !== undefined && !opSignal.aborted)
        state.stagedSkillPins = { skillIds, onlyPinned };
    }
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
  }
  return true;
}

async function applyExpertEditChoice(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  transport: CosmosTransport,
  state: ExpertEditState,
  choice: Exclude<ExpertEditChoice, "__apply__" | "__cancel__">,
  opSignal: AbortSignal,
): Promise<boolean> {
  if (choice === "envVars") {
    const updated = await runManageExpertEnvVars(
      state.currentExpert,
      state.expectedVersion,
      transport,
      ctx,
      deps,
      opSignal,
    );
    if (updated) {
      state.currentExpert = updated;
      if (updated.resourceVersion !== undefined) state.expectedVersion = updated.resourceVersion;
    }
    return true;
  }
  if (choice === "vmConfig") {
    const nextVm = await editVmConfigSubmenu(
      ctx,
      state.stagedVmConfig ?? {},
      state.currentExpert.config,
      opSignal,
    );
    if (nextVm) state.stagedVmConfig = Object.keys(nextVm).length > 0 ? nextVm : undefined;
    return true;
  }
  if (choice === "clear_mcpConfigIds") {
    state.stagedMcpConfigIds = [];
    return true;
  }
  if (choice === "clear_cloneRepos") {
    state.stagedCloneRepos = [];
    return true;
  }
  if (choice === "clear_skillPins") {
    state.stagedSkillPins = { skillIds: [], onlyPinned: false };
    return true;
  }
  if (choice === "clear_tags") {
    state.stagedTags = {};
    return true;
  }
  if (
    choice === "mcpConfigIds" ||
    choice === "cloneRepos" ||
    choice === "skillPins" ||
    choice === "skillPins_onlyPinned" ||
    choice === "tags"
  ) {
    return applyExpertStructuredChoice(ctx, state, choice, opSignal);
  }
  const meta = EXPERT_TEXT_FIELD_META.find((f) => f.key === choice);
  if (!meta) return true;
  const currentText = readExpertText(state.currentExpert);
  const prefill = state.stagedText[choice] ?? currentText[choice];
  let raw: string | undefined;
  if (meta.multiline) {
    const editorRes = await promptStructuredEditor(
      ctx,
      `Edit ${meta.label} (empty or unchanged leaves unchanged)`,
      prefill,
      opSignal,
      { blankIsUnchanged: true },
    );
    if (opSignal.aborted) return false;
    if (editorRes.kind !== "value") return true;
    raw = editorRes.value;
  } else {
    if (typeof ctx.ui?.input !== "function") return true;
    const res = await promptOptionalLineInput(
      ctx,
      `Edit ${meta.label} (leave empty to leave unchanged)`,
      { placeholder: prefill, signal: opSignal, validate: false, blankAsEmpty: true },
    );
    if (res.cancelled) return false;
    if (!res.value) return true;
    raw = res.value;
  }
  try {
    const nextValue = meta.singleLine
      ? validateSingleLineInput(raw, meta.label, {
          required: true,
          ...(choice === "name" ? { maxLength: MAX_AGENT_NAME_CHARS, displayName: true } : {}),
        })
      : raw;
    if (nextValue === currentText[choice]) delete state.stagedText[choice];
    else state.stagedText[choice] = nextValue;
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
  }
  return true;
}

/**
 * Interactively edits a Cosmos Expert with optimistic concurrency via `expert.resourceVersion`.
 * Requires `isInteractiveTuiMainSession(ctx)` and a defined `resourceVersion`.
 */
export async function runEditExpert(
  expert: CosmosExpert,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Editing a Cosmos Expert requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  if (expert.resourceVersion === undefined) {
    ctx.ui?.notify?.("Cannot edit this Expert because resourceVersion is missing.", "warning");
    return;
  }
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  const state: ExpertEditState = {
    currentExpert: expert,
    expectedVersion: expert.resourceVersion,
    stagedText: {},
  };
  for (;;) {
    const currentName =
      state.currentExpert.config?.name || state.currentExpert.slug || state.currentExpert.expertId;
    const choice = await pickFromList<ExpertEditChoice>(
      ctx,
      `Edit Expert: ${cleanOneLine(currentName, state.currentExpert.expertId, 40)}`,
      buildExpertEditItems(state),
      { noun: "fields", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!choice || choice === "__cancel__" || opSignal.aborted) return;
    if (choice === "__apply__") break;
    if (!(await applyExpertEditChoice(ctx, deps, transport, state, choice, opSignal))) return;
  }
  const changedFields = collectExpertChangedFields(state);
  if (changedFields.length === 0) {
    ctx.ui?.notify?.("No Expert changes to apply.", "info");
    return;
  }
  const patch: CosmosExpertPatch = {
    expertId: state.currentExpert.expertId,
    expectedResourceVersion: state.expectedVersion,
    ...(state.stagedText.name !== undefined ? { name: state.stagedText.name } : {}),
    ...(state.stagedText.description !== undefined
      ? { description: state.stagedText.description }
      : {}),
    ...(state.stagedText.userInstructions !== undefined
      ? { userInstructions: state.stagedText.userInstructions }
      : {}),
    ...(state.stagedText.model !== undefined ? { model: state.stagedText.model } : {}),
    ...(state.stagedText.reasoningEffort !== undefined
      ? { reasoningEffort: state.stagedText.reasoningEffort }
      : {}),
    ...(state.stagedMcpConfigIds !== undefined ? { mcpConfigIds: state.stagedMcpConfigIds } : {}),
    ...(state.stagedCloneRepos !== undefined ? { cloneRepos: state.stagedCloneRepos } : {}),
    ...(state.stagedSkillPins !== undefined ? { skillPins: state.stagedSkillPins } : {}),
    ...(state.stagedTags !== undefined ? { tags: state.stagedTags } : {}),
    ...(state.stagedVmConfig !== undefined && Object.keys(state.stagedVmConfig).length > 0
      ? { vmConfig: state.stagedVmConfig }
      : {}),
    signal: opSignal,
  };
  await runUiMutation({
    spec: manageExpertMutationSpec,
    input: {
      action: "patch",
      patch,
      changedFields,
      expectedResourceVersion: state.expectedVersion,
    },
    deps,
    ctx,
    transport,
    settings,
    opSignal,
    notifyMessage: (updated) =>
      `Updated Expert ${cleanOneLine(updated.config?.name || updated.expertId, updated.expertId, 50)} to version ${updated.resourceVersion !== undefined ? String(updated.resourceVersion) : "unknown"}.`,
  });
}

/**
 * Deletes a Cosmos Expert via `deleteResourceMutationSpec`.
 * Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runDeleteExpertFlow(
  expert: CosmosExpert,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Deleting a Cosmos Expert requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);

  await runUiMutation({
    spec: deleteResourceMutationSpec,
    input: { params: { resourceType: "expert", id: expert.expertId } },
    deps,
    ctx,
    transport,
    settings,
    opSignal,
    presentResult: ({ result }) => {
      const status = result.payload.outcome;
      if (status === "confirmed") {
        ctx.ui?.notify?.(`Deleted Expert ${cleanOneLine(expert.expertId)}.`, "info");
      } else if (status === "failed") {
        ctx.ui?.notify?.(`Deletion of Expert ${cleanOneLine(expert.expertId)} failed.`, "error");
      } else {
        ctx.ui?.notify?.(
          `Deletion of Expert ${cleanOneLine(expert.expertId)} was not confirmed by Cosmos (verify status before retrying).`,
          "warning",
        );
      }
    },
  });
}

/**
 * Restores a soft-deleted Cosmos Expert via `manageExpertMutationSpec`.
 * Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runRestoreExpertFlow(
  expert: CosmosExpert,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Restoring a Cosmos Expert requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);

  await runUiMutation({
    spec: manageExpertMutationSpec,
    input: { action: "restore", expertId: expert.expertId },
    deps,
    ctx,
    transport,
    settings,
    opSignal,
    notifyMessage: (restored) =>
      `Restored Expert ${cleanOneLine(restored.config?.name || restored.expertId, restored.expertId, 50)} (version ${restored.resourceVersion !== undefined ? String(restored.resourceVersion) : "unknown"}).`,
  });
}

async function promptOptionalResidentOverrides(
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<{ cancelled: true } | { cancelled: false; overrides?: CosmosResidentOverrides }> {
  const configureOverrides = await pickFromList<boolean>(
    ctx,
    "Configure Resident Overrides?",
    [
      { label: "Skip (inherit bound Expert defaults)", value: false },
      { label: "Configure environment / model / reasoning overrides", value: true },
    ],
    { noun: "choice", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (configureOverrides === undefined || opSignal.aborted) return { cancelled: true };
  if (!configureOverrides) return { cancelled: false };
  const edited = await editResidentOverridesSubmenu(ctx, undefined, undefined, opSignal);
  const p = edited?.value;
  if (!p) return { cancelled: false };
  const next: CosmosResidentOverrides = {
    ...(p.model ? { model: p.model } : {}),
    ...(p.reasoningEffort ? { reasoningEffort: p.reasoningEffort } : {}),
    ...(p.environment ? { environment: p.environment } : {}),
  };
  return { cancelled: false, ...(Object.keys(next).length > 0 ? { overrides: next } : {}) };
}

/**
 * Interactively creates a Cosmos Resident. Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runCreateResidentFlow(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosResident | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Creating a Cosmos Resident requires an interactive TUI main session.",
      "warning",
    );
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  const scope = await promptScopeChoice(ctx, "Create Resident — Scope", opSignal);
  if (!scope || opSignal.aborted) return undefined;
  const name = await promptRequiredLineInput(ctx, "Resident name (required)", {
    placeholder: "My Resident",
    signal: opSignal,
    fieldName: "name",
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
  if (name === undefined) return undefined;
  const expertId = await pickBoundExpertId(
    transport,
    ctx,
    resolveUiSpaceId(settings, deps.runtime),
    opSignal,
  );
  if (!expertId || opSignal.aborted) return undefined;
  const rawDesc = await promptTextContent(
    ctx,
    "Resident description (optional — empty to skip)",
    "",
    opSignal,
  );
  if (rawDesc === undefined || opSignal.aborted) return undefined;
  const rawInitial = await promptTextContent(
    ctx,
    "Initial message (optional — empty to skip)",
    "",
    opSignal,
  );
  if (rawInitial === undefined || opSignal.aborted) return undefined;
  const overridesRes = await promptOptionalResidentOverrides(ctx, opSignal);
  if (overridesRes.cancelled || opSignal.aborted) return undefined;
  const tagsRes = await promptOptionalLineInput(
    ctx,
    "Tags (optional JSON object — empty to skip)",
    {
      signal: opSignal,
      validate: false,
      blankAsEmpty: true,
    },
  );
  if (tagsRes.cancelled) return undefined;
  let tags: Record<string, string> | undefined;
  if (tagsRes.value) {
    try {
      tags = parseTagsInput(tagsRes.value);
    } catch (err) {
      ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
      return undefined;
    }
  }
  const params: CosmosCreateResidentParams = {
    scope,
    config: {
      name,
      expertId,
      ...(rawDesc.trim().length > 0 ? { description: rawDesc } : {}),
      ...(rawInitial.trim().length > 0 ? { initialMessage: rawInitial } : {}),
      ...(overridesRes.overrides !== undefined ? { overrides: overridesRes.overrides } : {}),
      ...(tags !== undefined ? { tags } : {}),
    },
    signal: opSignal,
  };
  const outcome = await runUiMutation({
    spec: manageResidentMutationSpec,
    input: { action: "create", payload: params },
    deps,
    ctx,
    transport,
    settings,
    opSignal,
    notifyMessage: (created) =>
      `Created Resident ${cleanOneLine(created.config?.name || created.residentId, created.residentId, 50)} (id: ${cleanOneLine(created.residentId)}).`,
  });
  return outcome.executed ? outcome.result : undefined;
}

type ResidentEditChoice =
  | "scope"
  | "name"
  | "description"
  | "expertId"
  | "initialMessage"
  | "overrides"
  | "presence"
  | "tags"
  | "clear_tags"
  | "__apply__"
  | "__cancel__";

interface ResidentEditDraft {
  scope?: "USER" | "TENANT";
  name?: string;
  description?: string;
  expertId?: string;
  initialMessage?: string;
  overrides?: CosmosResidentOverridesPatch | null;
  presence?: CosmosResidentPresencePatch | null;
  tags?: Record<string, string>;
}

function collectResidentChangedFields(draft: ResidentEditDraft): string[] {
  return Object.entries(draft)
    .filter(([, v]) => v !== undefined)
    .map(([k]) => k);
}

function buildResidentEditItems(
  fresh: CosmosResident,
  draft: ResidentEditDraft,
): Array<CosmosListItem<ResidentEditChoice>> {
  const cfg = fresh.config;
  const changed = collectResidentChangedFields(draft);
  return [
    ...(changed.length > 0
      ? [
          {
            label: `Apply changes (${changed.length})`,
            description: changed.join(", "),
            value: "__apply__" as const,
          },
        ]
      : []),
    {
      label: `Scope${draft.scope !== undefined ? " *" : ""}`,
      description: draft.scope ?? fresh.scope,
      value: "scope",
    },
    {
      label: `Name${draft.name !== undefined ? " *" : ""}`,
      description: draft.name ?? cfg?.name ?? "(empty)",
      value: "name",
    },
    {
      label: `Description${draft.description !== undefined ? " *" : ""}`,
      description: cleanOneLine(draft.description ?? cfg?.description, "(empty)", 80),
      value: "description",
    },
    {
      label: `Bound Expert ID${draft.expertId !== undefined ? " *" : ""}`,
      description: draft.expertId ?? cfg?.expertId ?? "(none)",
      value: "expertId",
    },
    {
      label: `Initial Message${draft.initialMessage !== undefined ? " *" : ""}`,
      description: cleanOneLine(draft.initialMessage ?? cfg?.initialMessage, "(empty)", 80),
      value: "initialMessage",
    },
    {
      label: `Overrides${draft.overrides !== undefined ? " *" : ""}`,
      description: describeOverridesPreview(cfg?.overrides, draft.overrides),
      value: "overrides",
    },
    {
      label: `Slack Presence${draft.presence !== undefined ? " *" : ""}`,
      description: describePresencePreview(cfg?.presence, draft.presence),
      value: "presence",
    },
    {
      label: `Tags${draft.tags !== undefined ? " *" : ""}`,
      description: formatTagsSummary(draft.tags ?? cfg?.tags),
      value: "tags",
    },
    { label: "Clear tags", value: "clear_tags" },
    { label: "Cancel", value: "__cancel__" },
  ];
}

async function applyResidentEditChoice(
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  fresh: CosmosResident,
  spaceId: string | undefined,
  draft: ResidentEditDraft,
  picked: Exclude<ResidentEditChoice, "__apply__" | "__cancel__">,
  opSignal: AbortSignal,
): Promise<boolean> {
  const cfg = fresh.config;
  if (picked === "scope") {
    const next = await promptScopeChoice(ctx, "Edit Resident — Scope", opSignal);
    if (next !== undefined) draft.scope = next === fresh.scope ? undefined : next;
    return true;
  }
  if (picked === "expertId") {
    const next = await pickBoundExpertId(
      transport,
      ctx,
      spaceId,
      opSignal,
      draft.expertId ?? cfg?.expertId,
    );
    if (next) draft.expertId = next === cfg?.expertId ? undefined : next;
    return true;
  }
  if (picked === "overrides") {
    const res = await editResidentOverridesSubmenu(ctx, cfg?.overrides, draft.overrides, opSignal);
    if (res) draft.overrides = res.value;
    return true;
  }
  if (picked === "presence") {
    const res = await editResidentSlackPresenceSubmenu(
      ctx,
      cfg?.presence,
      draft.presence,
      opSignal,
    );
    if (res) draft.presence = res.value;
    return true;
  }
  if (picked === "clear_tags") {
    draft.tags = {};
    return true;
  }
  if (picked === "tags") {
    const editorRes = await promptStructuredEditor(
      ctx,
      "Tags (JSON object of string values; empty/unchanged keeps current)",
      JSON.stringify(draft.tags ?? cfg?.tags ?? {}, null, 2),
      opSignal,
      { blankIsUnchanged: true },
    );
    if (opSignal.aborted) return false;
    if (editorRes.kind !== "value") return true;
    try {
      draft.tags = parseTagsInput(editorRes.value);
    } catch (err) {
      ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    }
    return true;
  }
  if (picked === "description" || picked === "initialMessage") {
    const baseVal = (picked === "description" ? cfg?.description : cfg?.initialMessage) ?? "";
    const curVal = (picked === "description" ? draft.description : draft.initialMessage) ?? baseVal;
    const editorRes = await promptStructuredEditor(
      ctx,
      `Edit ${picked === "description" ? "Description" : "Initial Message"} (empty or unchanged leaves unchanged)`,
      curVal,
      opSignal,
      { blankIsUnchanged: true },
    );
    if (opSignal.aborted) return false;
    if (editorRes.kind !== "value") return true;
    const next = editorRes.value === baseVal ? undefined : editorRes.value;
    if (picked === "description") draft.description = next;
    else draft.initialMessage = next;
    return true;
  }
  if (typeof ctx.ui?.input !== "function") return true;
  const nameRes = await promptOptionalLineInput(ctx, "Edit Name (empty leaves unchanged)", {
    placeholder: draft.name ?? cfg?.name ?? "",
    signal: opSignal,
    fieldName: "name",
    maxLength: MAX_AGENT_NAME_CHARS,
    displayName: true,
  });
  if (nameRes.cancelled) return false;
  if (nameRes.value !== undefined)
    draft.name = nameRes.value === cfg?.name ? undefined : nameRes.value;
  return true;
}

/**
 * Fetches fresh Resident state and runs the interactive edit flow.
 * Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runEditResidentFlow(
  residentId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Editing a Cosmos Resident requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  let fresh: CosmosResident;
  try {
    fresh = await getResident(transport, residentId, opSignal);
  } catch (err) {
    if (!opSignal.aborted)
      ctx.ui?.notify?.(`Could not load Resident: ${sanitizeCosmosErrorMessage(err)}`, "error");
    return;
  }
  if (opSignal.aborted) return;
  if (fresh.resourceVersion === undefined) {
    ctx.ui?.notify?.("Cannot edit this Resident because resourceVersion is missing.", "warning");
    return;
  }
  const expectedVersion = fresh.resourceVersion;
  const spaceId = fresh.spaceSummary?.spaceId ?? resolveUiSpaceId(settings, deps.runtime);
  const draft: ResidentEditDraft = {};
  for (;;) {
    const picked = await pickFromList<ResidentEditChoice>(
      ctx,
      `Edit Resident: ${cleanOneLine(draft.name ?? fresh.config?.name ?? fresh.residentId, fresh.residentId, 40)}`,
      buildResidentEditItems(fresh, draft),
      { noun: "fields", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!picked || picked === "__cancel__" || opSignal.aborted) return;
    if (picked === "__apply__") break;
    if (!(await applyResidentEditChoice(ctx, transport, fresh, spaceId, draft, picked, opSignal)))
      return;
  }
  const changedFields = collectResidentChangedFields(draft);
  if (changedFields.length === 0) {
    ctx.ui?.notify?.("No Resident changes to apply.", "info");
    return;
  }
  const params: CosmosUpdateResidentParams = {
    residentId: fresh.residentId,
    expectedResourceVersion: expectedVersion,
    ...draft,
    signal: opSignal,
  };
  await runUiMutation({
    spec: manageResidentMutationSpec,
    input: {
      action: "update",
      update: params,
      changedFields,
      expectedResourceVersion: expectedVersion,
    },
    deps,
    ctx,
    transport,
    settings,
    opSignal,
    notifyMessage: (updated) =>
      `Updated Resident ${cleanOneLine(updated.config?.name || updated.residentId, updated.residentId, 50)} to version ${updated.resourceVersion !== undefined ? String(updated.resourceVersion) : "unknown"}.`,
  });
}

/** Read-only browser for Resident version history snapshots. */
export async function runViewResidentVersionsFlow(
  resident: CosmosResident,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  const res = await listResidentVersions(transport, {
    residentId: resident.residentId,
    signal: opSignal,
  });
  if (opSignal.aborted) return;
  if (res.versions.length === 0) {
    ctx.ui?.notify?.("No version history found for this Resident.", "info");
    return;
  }
  const picked = await pickFromList<CosmosResidentVersion>(
    ctx,
    `Resident Version History: ${cleanOneLine(resident.config?.name || resident.residentId, resident.residentId, 40)}`,
    res.versions.map((v) => ({
      label: `v${v.resourceVersion} — ${cleanOneLine(v.changeType, "update", 30)}`,
      description: `${cleanOneLine(v.modifiedAt, "unknown", 36)} — ${cleanOneLine(v.modifiedBy, "unknown", 48)}`,
      searchText: `${v.resourceVersion} ${v.changeType ?? ""} ${v.modifiedAt ?? ""} ${v.modifiedBy ?? ""}`,
      value: v,
    })),
    { noun: "versions", signal: opSignal },
  );
  if (!picked || opSignal.aborted) return;

  const version = await getResidentVersion(transport, {
    residentId: resident.residentId,
    resourceVersion: picked.resourceVersion,
    signal: opSignal,
  });
  if (opSignal.aborted) return;

  const syntheticResident: CosmosResident = {
    ...resident,
    scope: version.scope,
    config: version.config,
    resourceVersion: version.resourceVersion,
  };
  const lines = [
    `Resource Version: v${version.resourceVersion}`,
    `Change Type: ${cleanOneLine(version.changeType, "unknown", 40)}`,
    `Modified At: ${cleanOneLine(version.modifiedAt, "unknown", 40)}`,
    `Modified By: ${cleanOneLine(version.modifiedBy, "unknown", 60)}`,
    "",
    ...formatResidentDetailLines(syntheticResident),
  ];
  await showDetailCard(ctx, {
    title: `Resident v${version.resourceVersion}: ${cleanOneLine(version.config?.name || resident.residentId, resident.residentId, 40)}`,
    lines,
    backLabel: "Close",
    signal: opSignal,
  });
}

/**
 * Soft- or hard-deletes a Cosmos Resident. Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runDeleteResidentFlow(
  resident: CosmosResident,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Deleting a Cosmos Resident requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);

  const mode = await pickFromList<"soft" | "hard">(
    ctx,
    `Delete Resident: ${cleanOneLine(resident.config?.name || resident.residentId, resident.residentId, 40)}`,
    [
      { label: "Soft delete (can be restored while retained)", value: "soft" },
      { label: "Permanent hard delete (hard_delete: true — cannot be restored)", value: "hard" },
    ],
    { noun: "delete mode", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!mode || opSignal.aborted) return;
  const hardDelete = mode === "hard";

  await runUiMutation({
    spec: deleteResourceMutationSpec,
    input: {
      params: {
        resourceType: "resident",
        id: resident.residentId,
        ...(hardDelete ? { hardDelete: true } : {}),
      },
    },
    deps,
    ctx,
    transport,
    settings,
    opSignal,
    presentResult: ({ result }) => {
      const status = result.payload.outcome;
      if (status === "confirmed") {
        ctx.ui?.notify?.(
          `${hardDelete ? "Permanently hard-deleted" : "Deleted"} Resident ${cleanOneLine(resident.residentId)}.`,
          "info",
        );
      } else if (status === "failed") {
        ctx.ui?.notify?.(
          `${hardDelete ? "Hard deletion" : "Deletion"} of Resident ${cleanOneLine(resident.residentId)} failed.`,
          "error",
        );
      } else {
        ctx.ui?.notify?.(
          `${hardDelete ? "Hard deletion" : "Deletion"} of Resident ${cleanOneLine(resident.residentId)} was not confirmed by Cosmos (verify status before retrying).`,
          "warning",
        );
      }
    },
  });
}

/**
 * Restores a soft-deleted Cosmos Resident via `manageResidentMutationSpec`.
 * Requires `isInteractiveTuiMainSession(ctx)`.
 */
export async function runRestoreResidentFlow(
  resident: CosmosResident,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.(
      "Restoring a Cosmos Resident requires an interactive TUI main session.",
      "warning",
    );
    return;
  }
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);

  await runUiMutation({
    spec: manageResidentMutationSpec,
    input: { action: "restore", residentId: resident.residentId },
    deps,
    ctx,
    transport,
    settings,
    opSignal,
    notifyMessage: (restored) =>
      `Restored Resident ${cleanOneLine(restored.config?.name || restored.residentId, restored.residentId, 50)} (version ${restored.resourceVersion !== undefined ? String(restored.resourceVersion) : "unknown"}).`,
  });
}

/**
 * Read-only browser for Expert version snapshots. Never displays secret env values.
 */
export async function runExpertVersionHistory(
  expert: CosmosExpert,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  const res = await listExpertVersions(transport, { expertId: expert.expertId, signal: opSignal });
  if (opSignal.aborted) return;
  if (res.versions.length === 0) {
    ctx.ui?.notify?.("No version history found for this Expert.", "info");
    return;
  }
  const picked = await pickFromList<CosmosExpertVersion>(
    ctx,
    `Version History: ${cleanOneLine(expert.config?.name || expert.slug || expert.expertId, expert.expertId, 40)}`,
    res.versions.map((v) => ({
      label: `v${v.resourceVersion} — ${cleanOneLine(v.changeType, "update", 30)}`,
      description: `${cleanOneLine(v.modifiedAt, "unknown", 36)} — ${cleanOneLine(v.modifiedBy, "unknown", 48)}`,
      searchText: `${v.resourceVersion} ${v.changeType ?? ""} ${v.modifiedAt ?? ""} ${v.modifiedBy ?? ""}`,
      value: v,
    })),
    { noun: "versions", signal: opSignal },
  );
  if (!picked || opSignal.aborted) return;

  const version = await getExpertVersion(transport, {
    expertId: expert.expertId,
    resourceVersion: picked.resourceVersion,
    signal: opSignal,
  });
  if (opSignal.aborted) return;

  const syntheticExpert: CosmosExpert = {
    ...expert,
    scope: version.scope,
    config: version.config,
    resourceVersion: version.resourceVersion,
  };
  const lines = [
    `Resource Version: v${version.resourceVersion}`,
    `Change Type: ${cleanOneLine(version.changeType, "unknown", 40)}`,
    `Modified At: ${cleanOneLine(version.modifiedAt, "unknown", 40)}`,
    `Modified By: ${cleanOneLine(version.modifiedBy, "unknown", 60)}`,
    "",
    ...formatExpertDetailLines(syntheticExpert),
  ];
  await showDetailCard(ctx, {
    title: `Expert v${version.resourceVersion}: ${cleanOneLine(version.config?.name || expert.slug || expert.expertId, expert.expertId, 40)}`,
    lines,
    backLabel: "Close",
    signal: opSignal,
  });
}

export interface ExpertsResidentsFlowsDeps {
  pi: CosmosCommandApiLike;
  runtime: CosmosUiRuntime;
  loadSettings: (ctx?: CosmosCommandContextLike) => CosmosSettings;
  getTransport: (
    ctx: CosmosCommandContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>;
  startBackgroundPoll: NonNullable<CosmosUiFlowDeps["startBackgroundPoll"]>;
  flowDeps: CosmosUiFlowDeps;
  attachedHint: string;
  promptMessage: (
    ctx: CosmosCommandContextLike,
    title: string,
    signal: AbortSignal,
  ) => Promise<string | undefined>;
  attachSession: (
    ctx: CosmosCommandContextLike,
    agentId: string,
    opSignal: AbortSignal,
  ) => Promise<void>;
  showSessionActions: (
    ctx: CosmosCommandContextLike,
    agentOrId: string | CosmosAgent | Pick<CosmosAgent, "agentId" | "agentName" | "archived">,
    opSignal: AbortSignal,
    isPinned?: boolean,
  ) => Promise<void>;
}

function attachAndPollLaunchedExpert(
  deps: ExpertsResidentsFlowsDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  expert: CosmosExpert,
  effectiveSpaceId: string | undefined,
  created: { readonly agentId: string; readonly agentName: string },
  message: string,
  freshSettings: CosmosSettings,
  opSignal: AbortSignal,
): void {
  const { pi, runtime, startBackgroundPoll, attachedHint } = deps;
  const expertModel = expert.config?.sessionConfig?.model || undefined;
  const expertDisplayName = expert.config?.name || expert.slug || expert.expertId;
  const attachEntry: CosmosAttachmentEntry = {
    version: 1,
    action: "attach",
    agentId: created.agentId,
    agentName: created.agentName || undefined,
    expertId: expert.expertId,
    expertName: expertDisplayName,
    spaceId: effectiveSpaceId,
    model: expertModel,
    lastStatus: "STARTING",
    updatedAt: new Date().toISOString(),
  };
  const attachRes = trySaveAttachment(pi, attachEntry, runtime.onAttachment);
  if (attachRes.error && !attachRes.saved) runtime.onAttachment?.(attachEntry);
  if (attachRes.error) {
    ctx.ui?.notify?.(
      `Launched Cosmos session ${cleanOneLine(created.agentId)} (Attach warning: ${attachRes.error}).`,
      "warning",
    );
  }
  postCosmosNotice(
    pi,
    ctx,
    `Launched Cosmos session ${cleanOneLine(created.agentId)} (cosmos:session/${cleanOneLine(created.agentId)}). ${attachedHint}`,
  );
  if (typeof pi.sendMessage === "function") {
    pi.sendMessage(
      {
        customType: "cosmos-user",
        content: sanitizeForDisplay(message),
        display: true,
        excludeFromContext: true,
      },
      { triggerTurn: false },
    );
  }
  if (!freshSettings.defaultWaitForCompletion || opSignal.aborted) return;
  const lease = runtime.turnLock.tryAcquire(created.agentId, opSignal);
  if (!lease) {
    ctx.ui?.notify?.(
      `Launched Cosmos session ${cleanOneLine(created.agentId)}, but skipped background polling because another attached turn is active.`,
      "info",
    );
    return;
  }
  startBackgroundPoll({
    ctx,
    transport,
    agentId: created.agentId,
    pollLabel: created.agentName || created.agentId,
    footerAdvisor: expertDisplayName,
    settings: freshSettings,
    lease,
    syncAttachmentBase: attachEntry,
    refreshMetadataOnSettle: true,
    model: expertModel,
  });
}

async function runLaunchExpertFlow(
  deps: ExpertsResidentsFlowsDeps,
  ctx: CosmosCommandContextLike,
  expertId: string,
  opSignal: AbortSignal,
  initialLabel?: string,
  routingTarget?: CosmosRoutingTarget,
): Promise<void> {
  const initialSettings = deps.loadSettings(ctx);
  const earlyBlock = checkCosmosToolCall("cosmos_run_expert", ctx, initialSettings);
  if (earlyBlock) {
    ctx.ui?.notify?.(earlyBlock.reason, "warning");
    return;
  }
  const promptLabel = cleanOneLine(initialLabel || expertId, expertId, 60);
  const message = await deps.promptMessage(ctx, `Prompt for ${promptLabel}`, opSignal);
  if (!message || opSignal.aborted) return;
  const transport = await deps.getTransport(ctx, initialSettings);
  const expert = await getExpert(transport, expertId, opSignal);
  if (opSignal.aborted) return;
  const freshSettings = deps.loadSettings(ctx);
  const recheckBlock = checkCosmosToolCall("cosmos_run_expert", ctx, freshSettings);
  if (recheckBlock) {
    ctx.ui?.notify?.(recheckBlock.reason, "warning");
    return;
  }
  const effectiveSpaceId =
    expert.spaceSummary?.spaceId || resolveUiSpaceId(freshSettings, deps.runtime);
  const createOutcome = await runDirectUiAction({
    actionLabel: "Launch Cosmos Expert",
    ambiguousNote:
      "a Cosmos session may already have been created; check /cosmos sessions before retrying",
    ctx,
    opSignal,
    run: () =>
      createAgentFromExpert(transport, {
        expertId: expert.expertId,
        initialMessage: message,
        idempotencyKey: randomUUID(),
        spaceId: effectiveSpaceId,
        ...(routingTarget ? { routingTarget } : {}),
        signal: opSignal,
      }),
  });
  if (!createOutcome.ok) return;
  const created = createOutcome.value;
  if (opSignal.aborted) {
    ctx.ui?.notify?.(
      `Launched Cosmos session ${cleanOneLine(created.agentId)}, but it was NOT attached because the session transitioned or detached.`,
      "warning",
    );
    return;
  }
  attachAndPollLaunchedExpert(
    deps,
    ctx,
    transport,
    expert,
    effectiveSpaceId,
    created,
    message,
    freshSettings,
    opSignal,
  );
}

async function runResidentMutationFlow(
  deps: ExpertsResidentsFlowsDeps,
  ctx: CosmosCommandContextLike,
  residentId: string,
  action: "start_resident" | "stop_resident",
  opSignal: AbortSignal,
): Promise<void> {
  const toolName = action === "start_resident" ? "cosmos_start_resident" : "cosmos_stop_resident";
  const initialSettings = deps.loadSettings(ctx);
  const earlyBlock = checkCosmosToolCall(toolName, ctx, initialSettings);
  if (earlyBlock) {
    ctx.ui?.notify?.(earlyBlock.reason, "warning");
    return;
  }
  if (action === "start_resident") {
    await runUiMutation({
      spec: startResidentMutationSpec,
      input: { residentId },
      deps: deps.flowDeps,
      ctx,
      settings: initialSettings,
      gateToolName: toolName,
      opSignal,
      notifyMessage: (started) => {
        const agentSuffix = started.agent?.agentId
          ? ` (session: ${cleanOneLine(started.agent.agentId)})`
          : "";
        return `Started Resident ${cleanOneLine(started.resident.residentId)}${agentSuffix}.`;
      },
    });
    return;
  }
  await runUiMutation({
    spec: stopResidentMutationSpec,
    input: { residentId },
    deps: deps.flowDeps,
    ctx,
    settings: initialSettings,
    gateToolName: toolName,
    opSignal,
    notifyMessage: (stopped) => `Stopped Resident ${cleanOneLine(stopped.resident.residentId)}.`,
  });
}

async function pickExpertForBrowse(
  deps: ExpertsResidentsFlowsDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  spaceId: string | undefined,
  initialQuery: string | undefined,
  opSignal: AbortSignal,
): Promise<CosmosExpert | undefined> {
  let includeDeleted = false;
  let query = initialQuery;
  for (;;) {
    const { experts, truncated } = await loadAllExperts(
      transport,
      spaceId,
      opSignal,
      includeDeleted,
    );
    if (opSignal.aborted) return undefined;
    if (truncated) {
      ctx.ui?.notify?.(
        `Expert list truncated after ${MAX_EXPERT_PAGES} pages; filter or enter ID directly if missing.`,
        "warning",
      );
    }
    const canMutate = isInteractiveTuiMainSession(ctx);
    const listItems: Array<CosmosListItem<CosmosExpert | "__create__" | "__toggle_deleted__">> = [
      ...experts.map(formatExpertListItem),
      ...(canMutate
        ? [
            {
              label: "Create new expert",
              description: "Create a new USER or TENANT Expert",
              value: "__create__" as const,
            },
          ]
        : []),
      {
        label: includeDeleted ? "Hide deleted experts" : "Include deleted experts",
        description: includeDeleted
          ? "Currently showing deleted experts"
          : "Show soft-deleted experts for restore",
        value: "__toggle_deleted__" as const,
      },
    ];
    const baseTitle = includeDeleted ? "Cosmos Experts (incl. deleted)" : "Cosmos Experts";
    const selection = await pickFromList<CosmosExpert | "__create__" | "__toggle_deleted__">(
      ctx,
      truncated ? `${baseTitle} (truncated)` : baseTitle,
      listItems,
      { noun: "experts", initialQuery: query, signal: opSignal },
    );
    if (!selection || opSignal.aborted) return undefined;
    if (selection === "__toggle_deleted__") {
      includeDeleted = !includeDeleted;
      query = undefined;
      continue;
    }
    if (selection === "__create__") {
      await runCreateExpertFlow(ctx, deps.flowDeps, opSignal);
      return undefined;
    }
    return selection;
  }
}

async function browseExpertsFlow(
  deps: ExpertsResidentsFlowsDeps,
  ctx: CosmosCommandContextLike,
  query: string | undefined,
  opSignal: AbortSignal,
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const spaceId = resolveUiSpaceId(settings, deps.runtime);
  const transport = await deps.getTransport(ctx, settings);
  const picked = await pickExpertForBrowse(deps, ctx, transport, spaceId, query, opSignal);
  if (!picked || opSignal.aborted) return;
  const detail = picked.deletedAt ? picked : await getExpert(transport, picked.expertId, opSignal);
  if (opSignal.aborted) return;
  const expertLabel = detail.config?.name || detail.slug || detail.expertId;
  const cardLines = formatExpertDetailLines(detail);
  const canMutate = isInteractiveTuiMainSession(ctx);
  const isDeleted = Boolean(detail.deletedAt);
  const extraActions = isDeleted
    ? [
        ...(canMutate ? [{ label: "Restore expert", value: "restore" }] : []),
        { label: "Version history", value: "versions" },
      ]
    : canMutate
      ? [
          { label: "Launch with custom target", value: "custom_target" },
          { label: "Launch as OMP subagent (agent://)", value: "subagent" },
          { label: "Edit Expert", value: "edit" },
          { label: "Version history", value: "versions" },
          { label: "Delete expert", value: "delete" },
        ]
      : [{ label: "Version history", value: "versions" }];
  const action = await showDetailCard(ctx, {
    title: `Expert: ${cleanOneLine(expertLabel, detail.expertId, 50)}`,
    lines: isDeleted
      ? [`Status: DELETED (${cleanOneLine(detail.deletedAt, "", 40)})`, ...cardLines]
      : cardLines,
    ...(!isDeleted && canMutate ? { acceptLabel: "Launch Expert" } : {}),
    extraActions,
    backLabel: "Back",
    signal: opSignal,
  });
  if (opSignal.aborted || action === "back") return;
  if (action === "versions") {
    await runExpertVersionHistory(detail, ctx, deps.flowDeps, opSignal);
    return;
  }
  if (!canMutate) return;
  if (action === "restore") {
    await runRestoreExpertFlow(detail, ctx, deps.flowDeps, opSignal);
    return;
  }
  if (action === "delete") {
    await runDeleteExpertFlow(detail, ctx, deps.flowDeps, opSignal);
    return;
  }
  if (action === "accept") {
    await runLaunchExpertFlow(deps, ctx, detail.expertId, opSignal, expertLabel);
    return;
  }
  if (action === "subagent") {
    await runLaunchExpertAsSubagent(detail, { deps: deps.flowDeps, ctx, opSignal });
    return;
  }
  if (action === "edit") {
    await runEditExpert(detail, ctx, deps.flowDeps, opSignal);
    return;
  }
  if (action === "custom_target") {
    const routingTarget = await pickExecutionTarget(
      deps.flowDeps,
      ctx,
      opSignal,
      detail.spaceSummary?.spaceId || spaceId,
    );
    if (!routingTarget || opSignal.aborted) return;
    await runLaunchExpertFlow(deps, ctx, detail.expertId, opSignal, expertLabel, routingTarget);
  }
}

async function showResidentSessionsFlow(
  deps: ExpertsResidentsFlowsDeps,
  ctx: CosmosCommandContextLike,
  sessions: readonly CosmosResidentSession[],
  opSignal: AbortSignal,
): Promise<void> {
  if (sessions.length === 0) {
    ctx.ui?.notify?.("No sessions found for this Resident.", "info");
    return;
  }
  const picked = await pickFromList(
    ctx,
    "Resident Sessions",
    sessions.map((session) => ({
      label: `${cleanOneLine(session.agentId, "unknown", 50)} [${cleanOneLine(session.status, "UNKNOWN", 24)}]`,
      description: session.startedAt ? cleanOneLine(session.startedAt, "", 40) : undefined,
      value: session,
    })),
    { noun: "resident sessions", signal: opSignal },
  );
  if (!picked || opSignal.aborted) return;
  await deps.showSessionActions(ctx, picked.agentId, opSignal);
}

async function pickResidentForBrowse(
  deps: ExpertsResidentsFlowsDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  spaceId: string | undefined,
  opSignal: AbortSignal,
): Promise<CosmosResident | undefined> {
  let includeDeleted = false;
  for (;;) {
    const res = await listResidents(transport, {
      spaceId,
      ...(includeDeleted ? { includeDeleted: true } : {}),
      signal: opSignal,
    });
    if (opSignal.aborted) return undefined;
    if (res.unavailable) {
      ctx.ui?.notify?.("Cosmos Residents are disabled or unavailable on this tenant.", "info");
      return undefined;
    }
    const canMutate = isInteractiveTuiMainSession(ctx);
    const listItems: Array<CosmosListItem<CosmosResident | "__create__" | "__toggle_deleted__">> = [
      ...res.residents.map((resident) => ({
        label: `${cleanOneLine(resident.config?.name, resident.residentId, 50)} [${resident.deletedAt ? "deleted" : resident.currentAgentId ? "running" : "idle"}]`,
        description: `${resident.deletedAt ? "DELETED · " : ""}${resident.scope}${resident.config?.expertId ? ` · expert:${cleanOneLine(resident.config.expertId)}` : ""}`,
        searchText: `${resident.residentId} ${resident.config?.name ?? ""} ${resident.config?.expertId ?? ""}`,
        value: resident,
      })),
      ...(canMutate
        ? [
            {
              label: "Create new resident",
              description: "Create a new USER or TENANT Resident",
              value: "__create__" as const,
            },
          ]
        : []),
      {
        label: includeDeleted ? "Hide deleted residents" : "Include deleted residents",
        description: includeDeleted
          ? "Currently showing deleted residents"
          : "Show soft-deleted residents for restore",
        value: "__toggle_deleted__" as const,
      },
    ];
    const selection = await pickFromList<CosmosResident | "__create__" | "__toggle_deleted__">(
      ctx,
      includeDeleted ? "Cosmos Residents (incl. deleted)" : "Cosmos Residents",
      listItems,
      { noun: "residents", signal: opSignal },
    );
    if (!selection || opSignal.aborted) return undefined;
    if (selection === "__toggle_deleted__") {
      includeDeleted = !includeDeleted;
      continue;
    }
    if (selection === "__create__") {
      await runCreateResidentFlow(ctx, deps.flowDeps, opSignal);
      return undefined;
    }
    return selection;
  }
}

async function inspectPickedResident(
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  picked: CosmosResident,
  opSignal: AbortSignal,
): Promise<void> {
  const detail = picked.deletedAt
    ? picked
    : await getResident(transport, picked.residentId, opSignal);
  if (opSignal.aborted) return;
  let boundExpert: CosmosExpert | undefined;
  const boundExpertId = detail.config?.expertId?.trim();
  if (boundExpertId) {
    try {
      boundExpert = await getExpert(transport, boundExpertId, opSignal);
    } catch {
      boundExpert = undefined;
    }
    if (opSignal.aborted) return;
  }
  await showDetailCard(ctx, {
    title: `Resident: ${cleanOneLine(detail.config?.name || detail.residentId, detail.residentId, 50)}`,
    lines: detail.deletedAt
      ? [
          `Status: DELETED (${cleanOneLine(detail.deletedAt, "", 40)})`,
          ...formatResidentDetailLines(detail, boundExpert),
        ]
      : formatResidentDetailLines(detail, boundExpert),
    backLabel: "Back",
    signal: opSignal,
  });
}

async function browseResidentsFlow(
  deps: ExpertsResidentsFlowsDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const spaceId = resolveUiSpaceId(settings, deps.runtime);
  const transport = await deps.getTransport(ctx, settings);
  const picked = await pickResidentForBrowse(deps, ctx, transport, spaceId, opSignal);
  if (!picked || opSignal.aborted) return;
  const freshSettings = deps.loadSettings(ctx);
  const canMutate = isInteractiveTuiMainSession(ctx);
  const canLifecycle = canMutate && freshSettings.enableResidentLifecycleTools === true;
  const isDeleted = Boolean(picked.deletedAt);
  type ResidentAction =
    | "inspect"
    | "sessions"
    | "versions"
    | "attach_active"
    | "start"
    | "stop"
    | "edit"
    | "delete"
    | "restore";
  const actions: Array<CosmosListItem<ResidentAction>> = [
    { label: "Inspect Resident", value: "inspect" },
    { label: "View Resident sessions", value: "sessions" },
    { label: "Version history", value: "versions" },
    ...(!isDeleted && picked.currentAgentId
      ? [{ label: "Attach to active session", value: "attach_active" as const }]
      : []),
    ...(!isDeleted && canLifecycle
      ? [
          { label: "Start Resident", value: "start" as const },
          { label: "Stop Resident", value: "stop" as const },
        ]
      : []),
    ...(!isDeleted && canMutate
      ? [
          { label: "Edit Resident", value: "edit" as const },
          { label: "Delete Resident", value: "delete" as const },
        ]
      : []),
    ...(isDeleted && canMutate ? [{ label: "Restore Resident", value: "restore" as const }] : []),
  ];
  const action = await pickFromList<ResidentAction>(
    ctx,
    `Resident: ${cleanOneLine(picked.config?.name || picked.residentId, picked.residentId, 40)}`,
    actions,
    { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!action || opSignal.aborted) return;
  if (action === "inspect") {
    await inspectPickedResident(ctx, transport, picked, opSignal);
    return;
  }
  if (action === "sessions") {
    const sessionsRes = await listResidentSessions(transport, picked.residentId, opSignal);
    if (opSignal.aborted) return;
    if (sessionsRes.unavailable) {
      ctx.ui?.notify?.("Resident session history is unavailable on this tenant.", "info");
      return;
    }
    await showResidentSessionsFlow(deps, ctx, sessionsRes.sessions, opSignal);
    return;
  }
  if (action === "versions") {
    await runViewResidentVersionsFlow(picked, ctx, deps.flowDeps, opSignal);
    return;
  }
  if (action === "attach_active" && picked.currentAgentId) {
    await deps.attachSession(ctx, picked.currentAgentId, opSignal);
    return;
  }
  if (action === "start") {
    await runResidentMutationFlow(deps, ctx, picked.residentId, "start_resident", opSignal);
    return;
  }
  if (action === "stop") {
    await runResidentMutationFlow(deps, ctx, picked.residentId, "stop_resident", opSignal);
    return;
  }
  if (action === "edit") {
    await runEditResidentFlow(picked.residentId, ctx, deps.flowDeps, opSignal);
    return;
  }
  if (action === "delete") {
    await runDeleteResidentFlow(picked, ctx, deps.flowDeps, opSignal);
    return;
  }
  if (action === "restore") {
    await runRestoreResidentFlow(picked, ctx, deps.flowDeps, opSignal);
  }
}

/**
 * Creates `browseExperts` and `browseResidents` interactive flow entrypoints bound to `deps`.
 */
export function createExpertsResidentsFlows(deps: ExpertsResidentsFlowsDeps) {
  return {
    browseExperts: (
      ctx: CosmosCommandContextLike,
      query: string | undefined,
      opSignal: AbortSignal,
    ) => browseExpertsFlow(deps, ctx, query, opSignal),
    browseResidents: (ctx: CosmosCommandContextLike, opSignal: AbortSignal) =>
      browseResidentsFlow(deps, ctx, opSignal),
  };
}
