// UI domain module: Experts browse/detail/edit/versions/subagent launch helpers.

import { randomUUID } from "node:crypto";
import {
  ENV_VAR_NAME_RE,
  MAX_ENV_VAR_NAME_CHARS,
  REDACTED_VALUE,
  sanitizeCosmosErrorMessage,
  sanitizeForDisplay,
  validateTagRecord,
} from "../client-core.ts";
import { mergeResidentOverridesForDisplay } from "../client/residents.ts";
import {
  COSMOS_SOFT_DELETE_WARNING,
  buildActionApprovalPrompt,
  buildExpertDisclosureFields,
  buildResidentDisclosureFields,
  cleanOneLine,
  formatApprovalPrompt,
  formatExpertTarget,
  type ApprovalPromptField,
} from "../format.ts";
import {
  checkCosmosToolCall,
  isInteractiveTuiMainSession,
  runGuardedTuiOnlyMutation,
} from "../guards.ts";
import type { CosmosSettings } from "../settings.ts";
import { startCosmosSubagent } from "../subagent.ts";
import {
  MAX_AGENT_NAME_CHARS,
  reconcileDeletion,
  trySaveAttachment,
  validateRequiredId,
  validateSingleLineInput,
  type CosmosClientLike,
} from "../tools-shared.ts";
import {
  isRecord,
  type CosmosAgent,
  type CosmosApprovalPrompt,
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
  MAX_LABEL_CHARS,
  formatExpertDetailLines,
  formatResidentDetailLines,
  pickFromList,
  postCosmosNotice,
  requestMaskedSecretInput,
  resolveUiSpaceId,
  showDetailCard,
  type CosmosCommandApiLike,
  type CosmosCommandContextLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
  type CosmosUiRuntime,
} from "../ui-core.ts";
import {
  pickExecutionTarget,
  promptTextContent,
  type CosmosUiFlowDeps,
} from "./env-net.ts";

const NO_FILTER_THRESHOLD = Number.POSITIVE_INFINITY;
const MASKED_SECRET_APPROVAL_PLACEHOLDER = "[masked secret — never shown or logged]";
const NO_EDITOR_WARNING = "Structured editing requires ctx.ui.editor; value left unchanged.";
const SECRET_PREPARE_ABORT = new Error("ENV_VAR_SECRET_ABORT");

type StructuredEditorResult =
  | { kind: "unavailable" }
  | { kind: "cancelled" }
  | { kind: "unchanged" }
  | { kind: "value"; value: string };

// Opens ctx.ui.editor with a real prefill; never falls back to ctx.ui.input and treats empty/unchanged submits as no-ops.
async function promptStructuredEditor(
  ctx: CosmosCommandContextLike,
  title: string,
  prefill: string,
  opSignal: AbortSignal,
): Promise<StructuredEditorResult> {
  if (typeof ctx.ui?.editor !== "function") {
    ctx.ui?.notify?.(NO_EDITOR_WARNING, "warning");
    return { kind: "unavailable" };
  }
  const raw = await ctx.ui.editor(title, prefill, { signal: opSignal });
  if (raw === undefined || opSignal.aborted) return { kind: "cancelled" };
  if (raw.trim().length === 0 || raw === prefill) return { kind: "unchanged" };
  return { kind: "value", value: raw };
}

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
    throw new Error("Invalid cloneRepos: expected a valid JSON array of { owner, name, branch? } objects.");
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
        throw new Error(`Invalid cloneRepos[${idx}]: unexpected field "${cleanOneLine(key, "", 40)}".`);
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

function formatTagsSummary(tags: Readonly<Record<string, string>> | undefined): string {
  if (!tags || Object.keys(tags).length === 0) return "(none)";
  return JSON.stringify(tags);
}

function parseTagsJsonInput(raw: string): Record<string, string> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Invalid tags: expected a valid JSON object of string values.");
  }
  return validateTagRecord(parsed, "tags", "tui");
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
  const label = (val: boolean) => `${val ? "Enabled (yes)" : "Disabled (no)"}${current === val ? " [current]" : ""}`;
  return pickFromList<boolean>(
    ctx,
    title,
    [
      { label: label(true), value: true },
      { label: label(false), value: false },
    ],
    { noun: "choice", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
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
    { noun: "scope", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
  );
}

async function pickBoundExpertId(
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  spaceId: string | undefined,
  opSignal: AbortSignal,
  currentExpertId?: string,
): Promise<string | undefined> {
  let experts: CosmosExpert[] = [];
  try {
    experts = (await loadAllExperts(client, spaceId, opSignal)).filter((e) => !e.deletedAt);
  } catch {
    experts = [];
  }
  if (opSignal.aborted) return undefined;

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
      "Select Bound Expert",
      items,
      { noun: "experts", signal: opSignal },
    );
    if (!picked || opSignal.aborted) return undefined;
    if (picked !== manualSentinel) return picked;
  }

  if (typeof ctx.ui?.input !== "function") return undefined;
  const raw = await ctx.ui.input(
    "Bound Expert ID",
    currentExpertId ?? "expert-id",
    { signal: opSignal },
  );
  if (raw === undefined || opSignal.aborted) return undefined;
  try {
    return validateRequiredId(raw, "expertId");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
}

async function editVmConfigSubmenu(
  ctx: CosmosCommandContextLike,
  current: CosmosExpertVmConfigPatch,
  base: CosmosExpert["config"],
  opSignal: AbortSignal,
): Promise<CosmosExpertVmConfigPatch | undefined> {
  const draft: CosmosExpertVmConfigPatch = { ...current };
  type VmField =
    | "baseImageId"
    | "cpuCores"
    | "memoryMib"
    | "timeoutSeconds"
    | "idleTimeoutSeconds"
    | "installGitCredentials"
    | "installUserSecrets"
    | "__done__"
    | "__cancel__";
  const baseVm = base?.vmConfig;
  const strPreview = (val: string | undefined, fallback: string | undefined) =>
    val !== undefined ? `${val} *` : (fallback ?? "(unset)");
  const numPreview = (val: number | undefined, fallback: number | undefined) =>
    val !== undefined ? `${val} *` : (fallback !== undefined ? String(fallback) : "(unset)");
  const boolPreview = (val: boolean | undefined, fallback: boolean | undefined) => {
    const shown = val ?? fallback;
    const text = shown === undefined ? "(unset)" : (shown ? "enabled" : "disabled");
    return val !== undefined ? `${text} *` : text;
  };

  for (;;) {
    const items: Array<CosmosListItem<VmField>> = [
      { label: "Done (keep staged VM config)", value: "__done__" },
      { label: "Base Image ID", description: strPreview(draft.baseImageId, baseVm?.baseImageId), value: "baseImageId" },
      { label: "CPU Cores", description: numPreview(draft.cpuCores, baseVm?.cpuCores), value: "cpuCores" },
      { label: "Memory (MiB)", description: numPreview(draft.memoryMib, baseVm?.memoryMib), value: "memoryMib" },
      { label: "Timeout (seconds)", description: numPreview(draft.timeoutSeconds, baseVm?.timeoutSeconds), value: "timeoutSeconds" },
      { label: "Idle Timeout (seconds)", description: numPreview(draft.idleTimeoutSeconds, baseVm?.idleTimeoutSeconds), value: "idleTimeoutSeconds" },
      { label: "Install Git Credentials", description: boolPreview(draft.installGitCredentials, baseVm?.installGitCredentials), value: "installGitCredentials" },
      { label: "Install User Secrets", description: boolPreview(draft.installUserSecrets, baseVm?.installUserSecrets), value: "installUserSecrets" },
      { label: "Cancel VM config edits", value: "__cancel__" },
    ];
    const picked = await pickFromList<VmField>(
      ctx,
      "VM Config (non-secret)",
      items,
      { noun: "VM config fields", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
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
    if (picked === "baseImageId") {
      const raw = await ctx.ui.input(
        "Base Image ID (leave empty to keep unchanged)",
        draft.baseImageId ?? baseVm?.baseImageId ?? "",
        { signal: opSignal },
      );
      if (raw === undefined || opSignal.aborted) return undefined;
      if (raw.length === 0) continue;
      try {
        draft.baseImageId = validateRequiredId(raw, "baseImageId");
      } catch (err) {
        ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
      }
      continue;
    }

    const labelMap = {
      cpuCores: "CPU Cores",
      memoryMib: "Memory (MiB)",
      timeoutSeconds: "Timeout (seconds)",
      idleTimeoutSeconds: "Idle Timeout (seconds)",
    } as const;
    const raw = await ctx.ui.input(
      `${labelMap[picked]} (positive integer; empty keeps unchanged)`,
      String(draft[picked] ?? baseVm?.[picked] ?? ""),
      { signal: opSignal },
    );
    if (raw === undefined || opSignal.aborted) return undefined;
    if (raw.length === 0) continue;
    try {
      draft[picked] = parsePositiveIntInput(raw, labelMap[picked]);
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
    { noun: "environment", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
  );
  if (!mode || opSignal.aborted) return undefined;
  if (mode === "clear") return "clear";
  if (typeof ctx.ui?.input !== "function") return undefined;

  if (mode === "pool") {
    const raw = await ctx.ui.input("Daemon Pool ID", "pool-id", { signal: opSignal });
    if (raw === undefined || opSignal.aborted) return undefined;
    try {
      return { type: "pool", daemonPoolId: validateRequiredId(raw, "daemonPoolId") };
    } catch (err) {
      ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
      return undefined;
    }
  }
  if (mode === "daemon") {
    const raw = await ctx.ui.input("Daemon VM ID", "daemon-vm-id", { signal: opSignal });
    if (raw === undefined || opSignal.aborted) return undefined;
    try {
      return { type: "daemon", daemonVmId: validateRequiredId(raw, "daemonVmId") };
    } catch (err) {
      ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
      return undefined;
    }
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
  const rawBase = await ctx.ui.input(baseLabel, "", { signal: opSignal });
  if (rawBase === undefined || opSignal.aborted) return undefined;
  const rawCpu = await ctx.ui.input(cpuLabel, "", { signal: opSignal });
  if (rawCpu === undefined || opSignal.aborted) return undefined;
  const rawMem = await ctx.ui.input(memLabel, "", { signal: opSignal });
  if (rawMem === undefined || opSignal.aborted) return undefined;
  try {
    const baseImageId = rawBase.trim().length > 0 ? validateRequiredId(rawBase, "baseImageId") : undefined;
    const cpuCores = rawCpu.trim().length > 0 ? parsePositiveIntInput(rawCpu, "cpuCores") : undefined;
    const memoryMib = rawMem.trim().length > 0 ? parsePositiveIntInput(rawMem, "memoryMib") : undefined;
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
  const env = merged?.environment !== undefined ? (merged.environment ?? undefined) : base?.environment;
  if (staged?.environment === null) {
    parts.push("env=(clear)");
  } else {
    parts.push(`${formatEnvOverrideSummary(env)}${staged?.environment !== undefined ? " *" : ""}`);
  }
  const model = staged?.model !== undefined ? staged.model : base?.model;
  if (model === null) parts.push("model=(clear)");
  else if (model) parts.push(`model=${model}${staged?.model !== undefined ? " *" : ""}`);
  const effort = staged?.reasoningEffort !== undefined ? staged.reasoningEffort : base?.reasoningEffort;
  if (effort === null) parts.push("effort=(clear)");
  else if (effort) parts.push(`effort=${effort}${staged?.reasoningEffort !== undefined ? " *" : ""}`);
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
    parts.push(`mentionable=${mentionable ? "yes" : "no"}${slackPatch?.mentionable !== undefined ? " *" : ""}`);
  }
  const handle = slackPatch?.usergroupHandle !== undefined ? slackPatch.usergroupHandle : baseSlack?.usergroupHandle;
  if (handle === null) parts.push("handle=(clear)");
  else if (handle) parts.push(`handle=${handle}${slackPatch?.usergroupHandle !== undefined ? " *" : ""}`);
  const channel = slackPatch?.homeChannelId !== undefined ? slackPatch.homeChannelId : baseSlack?.homeChannelId;
  if (channel === null) parts.push("channel=(clear)");
  else if (channel) parts.push(`channel=${channel}${slackPatch?.homeChannelId !== undefined ? " *" : ""}`);
  const dms = slackPatch?.directMessagesEnabled !== undefined
    ? slackPatch.directMessagesEnabled
    : baseSlack?.directMessagesEnabled;
  if (dms === null) parts.push("dms=(clear)");
  else if (dms !== undefined) parts.push(`dms=${dms ? "yes" : "no"}${slackPatch?.directMessagesEnabled !== undefined ? " *" : ""}`);
  return parts.length > 0 ? parts.join(", ") : "(none)";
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
    if (patch === null) {
      patch = { model: null, reasoningEffort: null, environment: null };
    }
    return patch;
  };
  type Action =
    | "model"
    | "clear_model"
    | "reasoningEffort"
    | "clear_reasoning"
    | "environment"
    | "clear_environment"
    | "clear_all"
    | "__done__"
    | "__cancel__";
  const strDesc = (patchVal: string | null | undefined, baseVal: string | undefined) => {
    if (patch === null) return "(cleared)";
    if (patchVal === null) return "(will clear)";
    if (patchVal !== undefined) return `${patchVal} *`;
    return baseVal ?? "(inherit expert)";
  };
  for (;;) {
    const effModel = patch === null ? undefined : (patch.model !== undefined ? (patch.model ?? undefined) : base?.model);
    const effReasoning = patch === null
      ? undefined
      : (patch.reasoningEffort !== undefined ? (patch.reasoningEffort ?? undefined) : base?.reasoningEffort);
    const merged = patch === null ? undefined : mergeResidentOverridesForDisplay(base, patch);
    const effEnv = patch === null
      ? undefined
      : (merged?.environment !== undefined ? (merged.environment ?? undefined) : base?.environment);
    const items: Array<CosmosListItem<Action>> = [
      { label: "Done (keep staged overrides)", value: "__done__" },
      { label: "Model Override", description: strDesc(patch?.model, base?.model), value: "model" },
      { label: "Clear model override", value: "clear_model" },
      { label: "Reasoning Effort Override", description: strDesc(patch?.reasoningEffort, base?.reasoningEffort), value: "reasoningEffort" },
      { label: "Clear reasoning override", value: "clear_reasoning" },
      {
        label: "Environment Override",
        description: patch === null
          ? "(cleared)"
          : (patch.environment === null ? "(will clear)" : `${formatEnvOverrideSummary(effEnv)}${patch.environment !== undefined ? " *" : ""}`),
        value: "environment",
      },
      { label: "Clear environment override", value: "clear_environment" },
      { label: "Clear all overrides", value: "clear_all" },
      { label: "Cancel override edits", value: "__cancel__" },
    ];
    const picked = await pickFromList<Action>(
      ctx,
      "Resident Overrides",
      items,
      { noun: "override fields", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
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
      if (env === undefined) continue;
      ensurePatch().environment = env === "clear" ? null : env;
      continue;
    }
    const label = picked === "model" ? "Model Override" : "Reasoning Effort Override";
    const currentVal = picked === "model" ? (effModel ?? "") : (effReasoning ?? "");
    const editorRes = await promptStructuredEditor(
      ctx,
      `${label} (empty or unchanged leaves current)`,
      currentVal,
      opSignal,
    );
    if (opSignal.aborted) return undefined;
    if (editorRes.kind !== "value") continue;
    try {
      const value = validateRequiredId(editorRes.value, picked);
      ensurePatch()[picked] = value;
    } catch (err) {
      ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    }
  }
}

async function editResidentSlackPresenceSubmenu(
  ctx: CosmosCommandContextLike,
  base: CosmosResidentPresence | null | undefined,
  initialPatch: CosmosResidentPresencePatch | null | undefined,
  opSignal: AbortSignal,
): Promise<{ value: CosmosResidentPresencePatch | null } | undefined> {
  let patch: CosmosResidentPresencePatch | null = initialPatch === null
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
  type Action =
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
  const baseSlack = base?.slack;
  const strDesc = (patchVal: string | null | undefined, baseVal: string | undefined) => {
    if (patch === null || patch.slack === null) return "(cleared)";
    if (patchVal === null) return "(will clear)";
    if (patchVal !== undefined) return `${patchVal} *`;
    return baseVal ?? "(unset)";
  };
  for (;;) {
    const slackCleared = patch === null || patch.slack === null;
    const slackPatch = patch !== null && patch.slack !== null ? patch.slack : undefined;
    const effMentionable = slackCleared
      ? undefined
      : (slackPatch?.mentionable ?? baseSlack?.mentionable);
    const effHandle = slackCleared
      ? undefined
      : (slackPatch?.usergroupHandle !== undefined ? (slackPatch.usergroupHandle ?? undefined) : baseSlack?.usergroupHandle);
    const effChannel = slackCleared
      ? undefined
      : (slackPatch?.homeChannelId !== undefined ? (slackPatch.homeChannelId ?? undefined) : baseSlack?.homeChannelId);
    const effDms = slackCleared
      ? undefined
      : (slackPatch?.directMessagesEnabled !== undefined
        ? (slackPatch.directMessagesEnabled ?? undefined)
        : baseSlack?.directMessagesEnabled);
    const summary = describePresencePreview(base, patch);
    const items: Array<CosmosListItem<Action>> = [
      { label: "Done (keep staged Slack presence)", description: summary, value: "__done__" },
      {
        label: "Mentionable",
        description: slackCleared
          ? "(cleared)"
          : `${effMentionable ? "yes" : "no"}${slackPatch?.mentionable !== undefined ? " *" : ""}`,
        value: "mentionable",
      },
      { label: "Usergroup Handle", description: strDesc(slackPatch?.usergroupHandle, baseSlack?.usergroupHandle), value: "usergroupHandle" },
      { label: "Clear usergroup handle", value: "clear_handle" },
      { label: "Home Channel ID", description: strDesc(slackPatch?.homeChannelId, baseSlack?.homeChannelId), value: "homeChannelId" },
      { label: "Clear home channel", value: "clear_channel" },
      {
        label: "Direct Messages Enabled",
        description: slackCleared
          ? "(cleared)"
          : (slackPatch?.directMessagesEnabled === null
            ? "(will clear)"
            : effDms === undefined
              ? "(unset)"
              : `${effDms ? "yes" : "no"}${slackPatch?.directMessagesEnabled !== undefined ? " *" : ""}`),
        value: "directMessagesEnabled",
      },
      { label: "Clear direct messages setting", value: "clear_dms" },
      { label: "Clear Slack presence", value: "clear_slack" },
      { label: "Clear all presence", value: "clear_all" },
      { label: "Cancel presence edits", value: "__cancel__" },
    ];
    const picked = await pickFromList<Action>(
      ctx,
      "Resident Slack Presence",
      items,
      { noun: "presence fields", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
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
    if (picked === "mentionable") {
      const next = await promptBooleanChoice(ctx, "Slack Mentionable", effMentionable, opSignal);
      if (next !== undefined) {
        ensureSlackPatch().mentionable = next;
      }
      continue;
    }
    if (picked === "directMessagesEnabled") {
      const next = await promptBooleanChoice(ctx, "Slack Direct Messages Enabled", effDms, opSignal);
      if (next !== undefined) {
        ensureSlackPatch().directMessagesEnabled = next;
      }
      continue;
    }
    const label = picked === "usergroupHandle" ? "Slack Usergroup Handle" : "Slack Home Channel ID";
    const currentVal = picked === "usergroupHandle" ? (effHandle ?? "") : (effChannel ?? "");
    const editorRes = await promptStructuredEditor(
      ctx,
      `${label} (empty or unchanged leaves current)`,
      currentVal,
      opSignal,
    );
    if (opSignal.aborted) return undefined;
    if (editorRes.kind !== "value") continue;
    try {
      const value = validateRequiredId(editorRes.value, picked);
      ensureSlackPatch()[picked] = value;
    } catch (err) {
      ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    }
  }
}

export async function loadAllExperts(
  client: CosmosClientLike,
  spaceId: string | undefined,
  signal: AbortSignal | undefined,
  includeDeleted?: boolean,
): Promise<CosmosExpert[]> {
  const all: CosmosExpert[] = [];
  const seenTokens = new Set<string>();
  let pageToken: string | undefined;
  for (;;) {
    if (signal?.aborted) break;
    const res = await client.listExperts({
      spaceId,
      ...(includeDeleted ? { includeDeleted: true } : {}),
      pageToken,
      signal,
    });
    all.push(...res.experts);
    const next = res.nextPageToken;
    if (!next || seenTokens.has(next)) break;
    seenTokens.add(next);
    pageToken = next;
  }
  return all;
}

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
    parts.push(`${cfg.workerExpertIds.length} ${cfg.workerExpertIds.length === 1 ? "worker" : "workers"}`);
  }
  parts.push(formatExpertTarget(expert));
  return {
    label: cleanOneLine(cfg?.name || expert.slug || expert.expertId, expert.expertId, MAX_LABEL_CHARS),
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
  const dialogOpts = { signal: opts.opSignal };

  let agentName: string | undefined;
  if (opts.agentName !== undefined) {
    agentName = opts.agentName.trim().length > 0
      ? validateSingleLineInput(opts.agentName, "agentName", { maxLength: MAX_AGENT_NAME_CHARS, displayName: true })
      : undefined;
  }
  if (opts.agentName === undefined && typeof opts.ctx.ui?.input === "function") {
    const rawName = await opts.ctx.ui.input(
      `Session name for ${promptLabel} (optional — leave blank for default)`,
      "Session name…",
      dialogOpts,
    );
    if (rawName === undefined || opts.opSignal.aborted) return { cancelled: true };
    if (rawName.trim().length > 0) {
      agentName = validateSingleLineInput(rawName, "agentName", { maxLength: MAX_AGENT_NAME_CHARS, displayName: true });
    }
  }

  let initialMessage: string | undefined;
  if (opts.initialMessage !== undefined) {
    initialMessage = opts.initialMessage.trim().length > 0 ? opts.initialMessage : undefined;
  }
  if (opts.initialMessage === undefined) {
    const rawInitial = typeof opts.ctx.ui?.editor === "function"
      ? await opts.ctx.ui.editor(
        `Initial message for ${promptLabel} (optional — leave blank to skip)`,
        "",
        dialogOpts,
        { promptStyle: true },
      )
      : typeof opts.ctx.ui?.input === "function"
        ? await opts.ctx.ui.input(
          `Initial message for ${promptLabel} (optional — leave blank to skip)`,
          "",
          dialogOpts,
        )
        : "";
    if (rawInitial === undefined || opts.opSignal.aborted) return { cancelled: true };
    if (rawInitial.trim().length > 0) {
      initialMessage = rawInitial;
    }
  }

  const client = await opts.deps.getClient(opts.ctx, initialSettings);
  if (opts.opSignal.aborted) return { cancelled: true };

  const freshSettings = opts.deps.loadSettings(opts.ctx);
  const recheckBlock = checkCosmosToolCall("cosmos_run_expert", opts.ctx, freshSettings);
  if (recheckBlock) {
    opts.ctx.ui?.notify?.(recheckBlock.reason, "warning");
    return { cancelled: true };
  }

  const effectiveSpaceId = expert.spaceSummary?.spaceId || resolveUiSpaceId(freshSettings, opts.deps.runtime);
  let created: { agentId: string; agentName: string };
  try {
    created = await client.createAgentFromExpert({
      expertId: expert.expertId,
      ...(agentName ? { agentName } : {}),
      ...(initialMessage ? { initialMessage } : {}),
      idempotencyKey: randomUUID(),
      spaceId: effectiveSpaceId,
      ...(opts.routingTarget ? { routingTarget: opts.routingTarget } : {}),
      signal: opts.opSignal,
    });
  } catch (err) {
    opts.ctx.ui?.notify?.(
      `Cosmos create-agent did not return a confirmed response (check /cosmos sessions before retrying): ${sanitizeCosmosErrorMessage(err)}`,
      "error",
    );
    return { cancelled: true };
  }

  const sessionLink = `cosmos:session/${cleanOneLine(created.agentId)}`;
  if (opts.opSignal.aborted) {
    opts.ctx.ui?.notify?.(
      `Launched Cosmos session ${cleanOneLine(created.agentId)} (${sessionLink}), but it was NOT opened as a subagent because the session transitioned or detached.`,
      "warning",
    );
    return { cancelled: true };
  }

  const createdAgent: CosmosAgent = {
    agentId: created.agentId,
    agentName: created.agentName || agentName || "",
    status: "STARTING",
    expertId: expert.expertId,
    spaceId: effectiveSpaceId,
    model: expert.config?.sessionConfig?.model || undefined,
  };
  const subResult = await startCosmosSubagent({
    mode: "launch",
    agent: createdAgent,
    expertName: expertDisplayName,
    client,
    settings: freshSettings,
    hasInitialMessage: Boolean(initialMessage),
    getOwnerContext: opts.deps.runtime.getOwnerContext,
    getSessionEpoch: opts.deps.runtime.getSessionEpoch,
    getLifecycleSignal: () => opts.deps.runtime.getLifecycleSignal(),
    tracker: opts.deps.runtime.subagentTracker,
  });

  if (!subResult.supported) {
    if (subResult.sessionChanged) {
      opts.ctx.ui?.notify?.(
        `Launched Cosmos session ${cleanOneLine(created.agentId)} (${sessionLink}), but it was NOT opened or attached because the session changed.`,
        "warning",
      );
      return { cancelled: false, agentId: created.agentId, subagentFallback: true, reason: subResult.reason };
    }
    opts.ctx.ui?.notify?.(
      `subagentFallback: started Cosmos session ${cleanOneLine(created.agentId)} (${sessionLink}), but could not open as an OMP subagent (${subResult.reason}). Attaching directly instead.`,
      "warning",
    );
    await opts.deps.attachSession(opts.ctx, created.agentId, opts.opSignal);
    return { cancelled: false, agentId: created.agentId, subagentFallback: true, reason: subResult.reason };
  }

  postCosmosNotice(
    opts.deps.pi,
    opts.ctx,
    `Launched Expert ${promptLabel} (cosmos:expert/${cleanOneLine(expert.expertId)}) as OMP subagent agent://${cleanOneLine(subResult.info.id)} (${sessionLink}).`,
  );
  return { cancelled: false, agentId: created.agentId, subagentFallback: false, subagentId: subResult.info.id };
}


export async function inspectCosmosExpert(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  rawExpertId: string,
  opSignal: AbortSignal,
): Promise<void> {
  try {
    const expertId = validateRequiredId(rawExpertId, "expertId");
    const settings = deps.loadSettings(ctx);
    const client = await deps.getClient(ctx, settings);
    const expert = await client.getExpert(expertId, opSignal);
    if (opSignal.aborted) return;
    await showDetailCard(ctx, {
      title: `Expert: ${cleanOneLine(expert.config?.name || expert.slug || expert.expertId, expert.expertId, 50)}`,
      lines: formatExpertDetailLines(expert),
      backLabel: "Close",
      signal: opSignal,
    });
  } catch (err) {
    if (opSignal.aborted) return;
    ctx.ui?.notify?.(
      `Could not inspect Cosmos Expert ${cleanOneLine(rawExpertId, "unknown", 60)}: ${sanitizeCosmosErrorMessage(err)}`,
      "error",
    );
  }
}


export async function runCreateExpertFlow(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosExpert | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Creating a Cosmos Expert requires an interactive TUI main session.", "warning");
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.createExpert !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support creating Experts.", "error");
    return undefined;
  }

  const scope = await promptScopeChoice(ctx, "Create Expert — Scope", opSignal);
  if (!scope || opSignal.aborted) return undefined;
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("Creating a Cosmos Expert requires interactive text input.", "warning");
    return undefined;
  }

  const rawName = await ctx.ui.input("Expert name (required)", "My Expert", { signal: opSignal });
  if (rawName === undefined || opSignal.aborted) return undefined;
  let name: string;
  try {
    const validated = validateSingleLineInput(rawName, "name", { required: true, maxLength: MAX_AGENT_NAME_CHARS, displayName: true });
    if (validated === undefined) return undefined;
    name = validated;
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }

  const rawDesc = await promptTextContent(ctx, "Expert description (optional — empty to skip)", "", opSignal);
  if (rawDesc === undefined || opSignal.aborted) return undefined;
  const description = rawDesc.trim().length > 0 ? rawDesc : undefined;

  const rawModel = await ctx.ui.input("Model ID (optional — empty for default)", "", { signal: opSignal });
  if (rawModel === undefined || opSignal.aborted) return undefined;
  let model: string | undefined;
  try {
    model = rawModel.trim().length > 0 ? validateRequiredId(rawModel, "model") : undefined;
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }

  const rawInstructions = await promptTextContent(ctx, "User instructions (optional — empty to skip)", "", opSignal);
  if (rawInstructions === undefined || opSignal.aborted) return undefined;
  const userInstructions = rawInstructions.trim().length > 0 ? rawInstructions : undefined;

  const defaultSpaceId = resolveUiSpaceId(settings, deps.runtime);
  const rawSpace = await ctx.ui.input(
    `Space ID (optional — empty uses ${defaultSpaceId ?? "default"})`,
    defaultSpaceId ?? "",
    { signal: opSignal },
  );
  if (rawSpace === undefined || opSignal.aborted) return undefined;
  let spaceId: string | undefined;
  try {
    spaceId = rawSpace.trim().length > 0 ? validateRequiredId(rawSpace, "spaceId") : defaultSpaceId;
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }

  const params: CosmosCreateExpertParams = {
    scope,
    name,
    ...(description !== undefined ? { description } : {}),
    ...(model !== undefined ? { model } : {}),
    ...(userInstructions !== undefined ? { userInstructions } : {}),
    ...(spaceId !== undefined ? { spaceId } : {}),
    signal: opSignal,
  };

  try {
    const outcome = await runGuardedTuiOnlyMutation({
      action: "create_expert",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () =>
        buildActionApprovalPrompt(
          "Create Cosmos Expert",
          buildExpertDisclosureFields({
            mode: "create",
            scope,
            name,
            model,
            spaceId,
            description,
            userInstructions,
          }),
        ),
      execute: () => {
        if (typeof client.createExpert !== "function") {
          throw new Error("Cosmos client does not support creating Experts.");
        }
        return client.createExpert(params);
      },
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return undefined;
    }
    const created = outcome.value;
    ctx.ui?.notify?.(
      `Created Expert ${cleanOneLine(created.config?.name || created.expertId, created.expertId, 50)} (id: ${cleanOneLine(created.expertId)}).`,
      "info",
    );
    return created;
  } catch (err) {
    ctx.ui?.notify?.(`Failed to create Expert: ${sanitizeCosmosErrorMessage(err)}`, "error");
    return undefined;
  }
}

async function runManageExpertEnvVars(
  expert: CosmosExpert,
  expectedVersion: number,
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<CosmosExpert | undefined> {
  if (typeof client.patchExpert !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support updating Experts.", "error");
    return undefined;
  }
  const existingNames = expert.config?.vmConfig?.envVarNames ?? [];
  const action = await pickFromList<"upsert" | "delete" | "cancel">(
    ctx,
    `Manage Env Vars (names only): ${cleanOneLine(expert.config?.name || expert.expertId, expert.expertId, 40)}`,
    [
      { label: "Add / update env var (masked secret)", value: "upsert" },
      { label: "Delete env var", description: `${existingNames.length} configured`, value: "delete" },
      { label: "Back", value: "cancel" },
    ],
    { noun: "env var actions", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
  );
  if (!action || action === "cancel" || opSignal.aborted) return undefined;

  if (action === "upsert") {
    if (!isInteractiveTuiMainSession(ctx)) {
      ctx.ui?.notify?.("Setting Expert env vars requires an interactive TUI main session.", "warning");
      return undefined;
    }
    if (typeof ctx.ui?.input !== "function") {
      ctx.ui?.notify?.("Interactive input is unavailable.", "warning");
      return undefined;
    }
    const preparedRef: { varName: string; value: string | undefined } = { varName: "", value: undefined };
    let prepareCancelReason: string | undefined;
    try {
      const outcome = await runGuardedTuiOnlyMutation<CosmosExpert, { varName: string; value: string | undefined }>({
        action: "upsert_expert_env_var",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        prepare: async () => {
          const rawName = await ctx.ui?.input?.("Environment variable name", "MY_ENV_VAR", { signal: opSignal });
          if (rawName === undefined || opSignal.aborted) {
            prepareCancelReason = "Cancelled.";
            throw SECRET_PREPARE_ABORT;
          }
          const varName = rawName.trim();
          if (varName.length === 0 || varName.length > MAX_ENV_VAR_NAME_CHARS || !ENV_VAR_NAME_RE.test(varName)) {
            prepareCancelReason = `Invalid environment variable name: must match /^[A-Za-z_][A-Za-z0-9_]*$/ and be <= ${MAX_ENV_VAR_NAME_CHARS} chars.`;
            throw SECRET_PREPARE_ABORT;
          }
          const secretRes = await requestMaskedSecretInput(
            ctx,
            `Secret value for ${varName} (masked)`,
            undefined,
            opSignal,
          );
          if (!secretRes.ok) {
            prepareCancelReason = secretRes.reason;
            throw SECRET_PREPARE_ABORT;
          }
          if (secretRes.value === REDACTED_VALUE) {
            prepareCancelReason = "Rejected placeholder secret value (cannot store redaction marker).";
            throw SECRET_PREPARE_ABORT;
          }
          preparedRef.varName = varName;
          preparedRef.value = secretRes.value;
          return preparedRef;
        },
        buildPrompt: (prepared) => {
          const existingEnvField: ApprovalPromptField = existingNames.length > 0
            ? { label: `Existing Env Vars (${existingNames.length})`, value: "", kind: "json", json: existingNames }
            : { label: "Existing Env Vars", value: "0 (none)" };
          return buildActionApprovalPrompt("Set Cosmos Expert Environment Variable", [
            { label: "Expert ID", value: expert.expertId, exact: true },
            { label: "Expected Resource Version", value: String(expectedVersion), exact: true },
            existingEnvField,
            { label: "Env Var Name", value: prepared.varName, exact: true },
            { label: "Value", value: MASKED_SECRET_APPROVAL_PLACEHOLDER },
          ]);
        },
        execute: (prepared) => {
          const valueToSend = prepared.value;
          prepared.value = undefined;
          if (valueToSend === undefined) {
            throw new Error("Secret value was cleared before execution.");
          }
          if (typeof client.patchExpert !== "function") {
            throw new Error("Cosmos client does not support updating Experts.");
          }
          return client.patchExpert({
            expertId: expert.expertId,
            expectedResourceVersion: expectedVersion,
            envVarUpserts: [{ name: prepared.varName, value: valueToSend }],
            signal: opSignal,
          });
        },
      });
      if (!outcome.ok) {
        ctx.ui?.notify?.(outcome.reason, "info");
        return undefined;
      }
      ctx.ui?.notify?.(
        `Updated env var ${cleanOneLine(preparedRef.varName)} on Expert ${cleanOneLine(expert.expertId)} (version ${outcome.value.resourceVersion !== undefined ? String(outcome.value.resourceVersion) : "unknown"}).`,
        "info",
      );
      return outcome.value;
    } catch (err) {
      if (err === SECRET_PREPARE_ABORT && prepareCancelReason !== undefined) {
        ctx.ui?.notify?.(
          prepareCancelReason,
          prepareCancelReason.toLowerCase().includes("cancelled") ? "info" : "warning",
        );
        return undefined;
      }
      const label = preparedRef.varName ? ` ${cleanOneLine(preparedRef.varName)}` : "";
      ctx.ui?.notify?.(
        `Failed to update env var${label} (error details suppressed to protect secret values).`,
        "error",
      );
      return undefined;
    } finally {
      preparedRef.value = undefined;
    }
  }

  if (existingNames.length === 0) {
    ctx.ui?.notify?.("This Expert has no configured environment variables.", "info");
    return undefined;
  }
  const varName = await pickFromList<string>(
    ctx,
    "Delete Env Var",
    existingNames.map((n) => ({ label: cleanOneLine(n), value: n })),
    { noun: "env vars", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
  );
  if (!varName || opSignal.aborted) return undefined;

  try {
    const outcome = await runGuardedTuiOnlyMutation({
      action: "delete_expert_env_var",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () =>
        buildActionApprovalPrompt("Delete Cosmos Expert Environment Variable", [
          { label: "Expert ID", value: expert.expertId, exact: true },
          { label: "Expected Resource Version", value: String(expectedVersion), exact: true },
          { label: "Env Var Name", value: varName, exact: true },
        ]),
      execute: () => {
        if (typeof client.patchExpert !== "function") {
          throw new Error("Cosmos client does not support updating Experts.");
        }
        return client.patchExpert({
          expertId: expert.expertId,
          expectedResourceVersion: expectedVersion,
          envVarDeletes: [varName],
          signal: opSignal,
        });
      },
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return undefined;
    }
    ctx.ui?.notify?.(
      `Deleted env var ${cleanOneLine(varName)} on Expert ${cleanOneLine(expert.expertId)} (version ${outcome.value.resourceVersion !== undefined ? String(outcome.value.resourceVersion) : "unknown"}).`,
      "info",
    );
    return outcome.value;
  } catch (err) {
    ctx.ui?.notify?.(`Failed to delete env var ${cleanOneLine(varName)}: ${sanitizeCosmosErrorMessage(err)}`, "error");
    return undefined;
  }
}

export async function runEditExpert(
  expert: CosmosExpert,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Editing a Cosmos Expert requires an interactive TUI main session.", "warning");
    return;
  }
  if (expert.resourceVersion === undefined) {
    ctx.ui?.notify?.("Cannot edit this Expert because resourceVersion is missing.", "warning");
    return;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.patchExpert !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support updating Experts.", "error");
    return;
  }

  let currentExpert = expert;
  let expectedVersion = expert.resourceVersion;
  type TextField = "name" | "description" | "userInstructions" | "model" | "reasoningEffort";
  const readCurrentText = (): Record<TextField, string> => ({
    name: currentExpert.config?.name ?? "",
    description: currentExpert.config?.description ?? "",
    userInstructions: currentExpert.config?.userInstructions ?? "",
    model: currentExpert.config?.sessionConfig?.model ?? "",
    reasoningEffort: currentExpert.config?.sessionConfig?.reasoningEffort ?? "",
  });
  const stagedText: Partial<Record<TextField, string>> = {};
  let stagedMcpConfigIds: string[] | undefined;
  let stagedCloneRepos: CosmosCloneRepo[] | undefined;
  let stagedSkillPins: CosmosSkillPins | undefined;
  let stagedTags: Record<string, string> | undefined;
  let stagedVmConfig: CosmosExpertVmConfigPatch | undefined;

  const textFieldMeta: ReadonlyArray<{ key: TextField; label: string; multiline?: true; singleLine?: true }> = [
    { key: "name", label: "Name", singleLine: true },
    { key: "description", label: "Description", multiline: true },
    { key: "userInstructions", label: "User Instructions", multiline: true },
    { key: "model", label: "Model", singleLine: true },
    { key: "reasoningEffort", label: "Reasoning Effort", singleLine: true },
  ];

  type MenuChoice =
    | TextField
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

  const collectChangedFields = (): string[] => [
    ...Object.keys(stagedText),
    ...(stagedMcpConfigIds !== undefined ? ["mcpConfigIds"] : []),
    ...(stagedCloneRepos !== undefined ? ["cloneRepos"] : []),
    ...(stagedSkillPins !== undefined ? ["skillPins"] : []),
    ...(stagedTags !== undefined ? ["tags"] : []),
    ...(stagedVmConfig !== undefined && Object.keys(stagedVmConfig).length > 0 ? ["vmConfig"] : []),
  ];

  for (;;) {
    const currentText = readCurrentText();
    const changedFields = collectChangedFields();
    const envNames = currentExpert.config?.vmConfig?.envVarNames ?? [];
    const items: Array<CosmosListItem<MenuChoice>> = [
      ...(changedFields.length > 0
        ? [{
          label: `Apply changes (${changedFields.length})`,
          description: changedFields.join(", "),
          value: "__apply__" as const,
        }]
        : []),
      ...textFieldMeta.map((field) => {
        const isChanged = stagedText[field.key] !== undefined;
        const preview = isChanged ? stagedText[field.key] : currentText[field.key];
        return {
          label: `${field.label}${isChanged ? " *" : ""}`,
          description: preview ? cleanOneLine(preview, "", 80) : "(empty)",
          value: field.key,
        };
      }),
      {
        label: `MCP config IDs${stagedMcpConfigIds !== undefined ? " *" : ""}`,
        description: (() => {
          const ids = stagedMcpConfigIds ?? currentExpert.config?.mcpConfigIds ?? [];
          return ids.length > 0 ? JSON.stringify(ids) : "(none)";
        })(),
        value: "mcpConfigIds",
      },
      { label: "Clear MCP config IDs", value: "clear_mcpConfigIds" },
      {
        label: `Clone repos${stagedCloneRepos !== undefined ? " *" : ""}`,
        description: formatCloneReposSummary(stagedCloneRepos ?? currentExpert.config?.vmConfig?.cloneRepos),
        value: "cloneRepos",
      },
      { label: "Clear clone repos", value: "clear_cloneRepos" },
      {
        label: `Skill pins${stagedSkillPins !== undefined ? " *" : ""}`,
        description: (() => {
          const pins = stagedSkillPins ?? currentExpert.config?.skillPins;
          if (!pins) return "(none)";
          const idsLabel = pins.skillIds.length > 0 ? JSON.stringify(pins.skillIds) : "(none)";
          return `${idsLabel} (onlyPinned=${pins.onlyPinned ? "yes" : "no"})`;
        })(),
        value: "skillPins",
      },
      {
        label: "Skill pins: onlyPinned",
        description: (stagedSkillPins ?? currentExpert.config?.skillPins)?.onlyPinned ? "yes" : "no",
        value: "skillPins_onlyPinned",
      },
      { label: "Clear skill pins", value: "clear_skillPins" },
      {
        label: `Tags${stagedTags !== undefined ? " *" : ""}`,
        description: formatTagsSummary(stagedTags ?? currentExpert.config?.tags),
        value: "tags",
      },
      { label: "Clear tags", value: "clear_tags" },
      {
        label: `VM config (non-secret)${stagedVmConfig && Object.keys(stagedVmConfig).length > 0 ? " *" : ""}`,
        description: stagedVmConfig && Object.keys(stagedVmConfig).length > 0
          ? Object.keys(stagedVmConfig).join(", ")
          : formatExpertTarget(currentExpert),
        value: "vmConfig",
      },
      {
        label: "Manage env vars (TUI-only secret boundary)",
        description: envNames.length > 0 ? `names: ${envNames.join(", ")}` : "(none)",
        value: "envVars",
      },
      { label: "Cancel", value: "__cancel__" },
    ];
    const choice = await pickFromList<MenuChoice>(
      ctx,
      `Edit Expert: ${cleanOneLine(currentText.name || currentExpert.slug || currentExpert.expertId, currentExpert.expertId, 40)}`,
      items,
      { noun: "fields", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
    );
    if (!choice || choice === "__cancel__" || opSignal.aborted) return;
    if (choice === "__apply__") break;

    if (choice === "envVars") {
      const updated = await runManageExpertEnvVars(currentExpert, expectedVersion, client, ctx, deps, opSignal);
      if (updated) {
        currentExpert = updated;
        if (updated.resourceVersion !== undefined) expectedVersion = updated.resourceVersion;
      }
      continue;
    }
    if (choice === "vmConfig") {
      const nextVm = await editVmConfigSubmenu(ctx, stagedVmConfig ?? {}, currentExpert.config, opSignal);
      if (nextVm) {
        stagedVmConfig = Object.keys(nextVm).length > 0 ? nextVm : undefined;
      }
      continue;
    }
    if (choice === "clear_mcpConfigIds") {
      stagedMcpConfigIds = [];
      continue;
    }
    if (choice === "clear_cloneRepos") {
      stagedCloneRepos = [];
      continue;
    }
    if (choice === "clear_skillPins") {
      stagedSkillPins = { skillIds: [], onlyPinned: false };
      continue;
    }
    if (choice === "clear_tags") {
      stagedTags = {};
      continue;
    }
    if (choice === "mcpConfigIds") {
      const prefill = (stagedMcpConfigIds ?? currentExpert.config?.mcpConfigIds ?? []).join("\n");
      const editorRes = await promptStructuredEditor(
        ctx,
        "MCP config IDs (one ID per line; empty/unchanged keeps current)",
        prefill,
        opSignal,
      );
      if (opSignal.aborted) return;
      if (editorRes.kind !== "value") continue;
      try {
        stagedMcpConfigIds = parseLineIdList(editorRes.value, "mcpConfigIds");
      } catch (err) {
        ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
      }
      continue;
    }
    if (choice === "cloneRepos") {
      const existing = stagedCloneRepos ?? currentExpert.config?.vmConfig?.cloneRepos ?? [];
      const prefill = JSON.stringify(existing, null, 2);
      const editorRes = await promptStructuredEditor(
        ctx,
        "Clone repos (JSON array of { owner, name, branch? }; empty/unchanged keeps current)",
        prefill,
        opSignal,
      );
      if (opSignal.aborted) return;
      if (editorRes.kind !== "value") continue;
      try {
        stagedCloneRepos = parseCloneReposJsonInput(editorRes.value);
      } catch (err) {
        ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
      }
      continue;
    }
    if (choice === "skillPins_onlyPinned") {
      const existing = stagedSkillPins ?? currentExpert.config?.skillPins;
      const onlyPinned = await promptBooleanChoice(
        ctx,
        "Restrict to pinned skills only (onlyPinned)?",
        existing?.onlyPinned ?? false,
        opSignal,
      );
      if (onlyPinned === undefined || opSignal.aborted) continue;
      stagedSkillPins = { skillIds: existing?.skillIds ? [...existing.skillIds] : [], onlyPinned };
      continue;
    }
    if (choice === "skillPins") {
      const existing = stagedSkillPins ?? currentExpert.config?.skillPins;
      const prefill = (existing?.skillIds ?? []).join("\n");
      const editorRes = await promptStructuredEditor(
        ctx,
        "Skill pin IDs (one ID per line; empty/unchanged keeps current)",
        prefill,
        opSignal,
      );
      if (opSignal.aborted) return;
      if (editorRes.kind !== "value") continue;
      let skillIds: string[];
      try {
        skillIds = parseLineIdList(editorRes.value, "skillPins.skillIds");
      } catch (err) {
        ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
        continue;
      }
      const onlyPinned = await promptBooleanChoice(
        ctx,
        "Restrict to pinned skills only (onlyPinned)?",
        existing?.onlyPinned ?? false,
        opSignal,
      );
      if (onlyPinned === undefined || opSignal.aborted) continue;
      stagedSkillPins = { skillIds, onlyPinned };
      continue;
    }
    if (choice === "tags") {
      const existing = stagedTags ?? currentExpert.config?.tags ?? {};
      const prefill = JSON.stringify(existing, null, 2);
      const editorRes = await promptStructuredEditor(
        ctx,
        "Tags (JSON object of string values; empty/unchanged keeps current)",
        prefill,
        opSignal,
      );
      if (opSignal.aborted) return;
      if (editorRes.kind !== "value") continue;
      try {
        stagedTags = parseTagsJsonInput(editorRes.value);
      } catch (err) {
        ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
      }
      continue;
    }

    const meta = textFieldMeta.find((f) => f.key === choice);
    if (!meta) continue;
    const prefill = stagedText[choice] ?? currentText[choice];
    let raw: string | undefined;
    if (meta.multiline) {
      const editorRes = await promptStructuredEditor(
        ctx,
        `Edit ${meta.label} (empty or unchanged leaves unchanged)`,
        prefill,
        opSignal,
      );
      if (opSignal.aborted) return;
      if (editorRes.kind !== "value") continue;
      raw = editorRes.value;
    } else {
      if (typeof ctx.ui?.input !== "function") continue;
      raw = await ctx.ui.input(`Edit ${meta.label} (leave empty to leave unchanged)`, prefill, { signal: opSignal });
      if (raw === undefined || opSignal.aborted) return;
      if (raw.length === 0) continue;
    }

    let nextValue: string | undefined;
    try {
      nextValue = meta.singleLine
        ? validateSingleLineInput(raw, meta.label, {
          required: true,
          ...(choice === "name" ? { maxLength: MAX_AGENT_NAME_CHARS, displayName: true } : {}),
        })
        : raw;
    } catch (err) {
      ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
      continue;
    }
    if (nextValue === undefined) continue;
    if (nextValue === currentText[choice]) {
      delete stagedText[choice];
      continue;
    }
    stagedText[choice] = nextValue;
  }

  const changedFields = collectChangedFields();
  if (changedFields.length === 0) {
    ctx.ui?.notify?.("No Expert changes to apply.", "info");
    return;
  }

  const patch: CosmosExpertPatch = {
    expertId: currentExpert.expertId,
    expectedResourceVersion: expectedVersion,
    ...(stagedText.name !== undefined ? { name: stagedText.name } : {}),
    ...(stagedText.description !== undefined ? { description: stagedText.description } : {}),
    ...(stagedText.userInstructions !== undefined ? { userInstructions: stagedText.userInstructions } : {}),
    ...(stagedText.model !== undefined ? { model: stagedText.model } : {}),
    ...(stagedText.reasoningEffort !== undefined ? { reasoningEffort: stagedText.reasoningEffort } : {}),
    ...(stagedMcpConfigIds !== undefined ? { mcpConfigIds: stagedMcpConfigIds } : {}),
    ...(stagedCloneRepos !== undefined ? { cloneRepos: stagedCloneRepos } : {}),
    ...(stagedSkillPins !== undefined ? { skillPins: stagedSkillPins } : {}),
    ...(stagedTags !== undefined ? { tags: stagedTags } : {}),
    ...(stagedVmConfig !== undefined && Object.keys(stagedVmConfig).length > 0 ? { vmConfig: stagedVmConfig } : {}),
    signal: opSignal,
  };

  try {
    const outcome = await runGuardedTuiOnlyMutation({
      action: "update_expert",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () =>
        buildActionApprovalPrompt(
          "Update Cosmos Expert",
          buildExpertDisclosureFields({
            mode: "patch",
            expertId: currentExpert.expertId,
            slug: currentExpert.slug,
            expectedResourceVersion: expectedVersion,
            changedFields,
            scope: currentExpert.scope,
            currentScope: currentExpert.scope,
            name: stagedText.name,
            currentName: currentExpert.config?.name,
            model: stagedText.model,
            currentModel: currentExpert.config?.sessionConfig?.model,
            reasoningEffort: stagedText.reasoningEffort,
            currentReasoningEffort: currentExpert.config?.sessionConfig?.reasoningEffort,
            mcpConfigIds: stagedMcpConfigIds,
            cloneRepos: stagedCloneRepos,
            skillPins: stagedSkillPins,
            tags: stagedTags,
            vmConfig: stagedVmConfig !== undefined && Object.keys(stagedVmConfig).length > 0 ? stagedVmConfig : undefined,
            description: stagedText.description,
            userInstructions: stagedText.userInstructions,
          }),
        ),
      execute: () => {
        if (typeof client.patchExpert !== "function") {
          throw new Error("Cosmos client does not support updating Experts.");
        }
        return client.patchExpert(patch);
      },
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    const updated = outcome.value;
    ctx.ui?.notify?.(
      `Updated Expert ${cleanOneLine(updated.config?.name || updated.expertId, updated.expertId, 50)} to version ${updated.resourceVersion !== undefined ? String(updated.resourceVersion) : "unknown"}.`,
      "info",
    );
  } catch (err) {
    ctx.ui?.notify?.(`Failed to update Expert: ${sanitizeCosmosErrorMessage(err)}`, "error");
  }
}

export async function runDeleteExpertFlow(
  expert: CosmosExpert,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Deleting a Cosmos Expert requires an interactive TUI main session.", "warning");
    return;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.deleteExperts !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support deleting Experts.", "error");
    return;
  }

  try {
    const outcome = await runGuardedTuiOnlyMutation({
      action: "delete_expert",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => {
        const fields: ApprovalPromptField[] = [
          { label: "Expert ID", value: expert.expertId, exact: true },
          ...(expert.config?.name ? [{ label: "Expert Name", value: expert.config.name, exact: true }] : []),
          ...(expert.slug ? [{ label: "Slug", value: expert.slug, exact: true }] : []),
          { label: "Scope", value: expert.scope, exact: true },
        ];
        return buildActionApprovalPrompt("Delete Cosmos Expert", fields, {
          header: COSMOS_SOFT_DELETE_WARNING,
        });
      },
      execute: () => {
        if (typeof client.deleteExperts !== "function") {
          throw new Error("Cosmos client does not support deleting Experts.");
        }
        return client.deleteExperts({ expertIds: [expert.expertId], signal: opSignal });
      },
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    const { deletedExpertIds, failedExpertIds } = outcome.value;
    const status = reconcileDeletion(expert.expertId, deletedExpertIds, failedExpertIds);
    if (status === "confirmed") {
      ctx.ui?.notify?.(`Deleted Expert ${cleanOneLine(expert.expertId)}.`, "info");
      return;
    }
    if (status === "failed") {
      ctx.ui?.notify?.(`Deletion of Expert ${cleanOneLine(expert.expertId)} failed.`, "error");
      return;
    }
    ctx.ui?.notify?.(
      `Deletion of Expert ${cleanOneLine(expert.expertId)} was not confirmed by Cosmos (verify status before retrying).`,
      "warning",
    );
  } catch (err) {
    ctx.ui?.notify?.(`Failed to delete Expert: ${sanitizeCosmosErrorMessage(err)}`, "error");
  }
}

export async function runRestoreExpertFlow(
  expert: CosmosExpert,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Restoring a Cosmos Expert requires an interactive TUI main session.", "warning");
    return;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.restoreExpert !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support restoring Experts.", "error");
    return;
  }

  try {
    const outcome = await runGuardedTuiOnlyMutation({
      action: "restore_expert",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => {
        const fields: ApprovalPromptField[] = [
          { label: "Expert ID", value: expert.expertId, exact: true },
          ...(expert.config?.name ? [{ label: "Expert Name", value: expert.config.name, exact: true }] : []),
          ...(expert.slug ? [{ label: "Slug", value: expert.slug, exact: true }] : []),
          { label: "Scope", value: expert.scope, exact: true },
        ];
        return buildActionApprovalPrompt("Restore Cosmos Expert", fields);
      },
      execute: () => {
        if (typeof client.restoreExpert !== "function") {
          throw new Error("Cosmos client does not support restoring Experts.");
        }
        return client.restoreExpert(expert.expertId, opSignal);
      },
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    const restored = outcome.value;
    ctx.ui?.notify?.(
      `Restored Expert ${cleanOneLine(restored.config?.name || restored.expertId, restored.expertId, 50)} (version ${restored.resourceVersion !== undefined ? String(restored.resourceVersion) : "unknown"}).`,
      "info",
    );
  } catch (err) {
    ctx.ui?.notify?.(`Failed to restore Expert: ${sanitizeCosmosErrorMessage(err)}`, "error");
  }
}

export async function runCreateResidentFlow(
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosResident | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Creating a Cosmos Resident requires an interactive TUI main session.", "warning");
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.createResident !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support creating Residents.", "error");
    return undefined;
  }

  const scope = await promptScopeChoice(ctx, "Create Resident — Scope", opSignal);
  if (!scope || opSignal.aborted) return undefined;
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("Creating a Cosmos Resident requires interactive text input.", "warning");
    return undefined;
  }

  const rawName = await ctx.ui.input("Resident name (required)", "My Resident", { signal: opSignal });
  if (rawName === undefined || opSignal.aborted) return undefined;
  let name: string;
  try {
    const validated = validateSingleLineInput(rawName, "name", { required: true, maxLength: MAX_AGENT_NAME_CHARS, displayName: true });
    if (validated === undefined) return undefined;
    name = validated;
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }

  const spaceId = resolveUiSpaceId(settings, deps.runtime);
  const expertId = await pickBoundExpertId(client, ctx, spaceId, opSignal);
  if (!expertId || opSignal.aborted) return undefined;

  const rawDesc = await promptTextContent(ctx, "Resident description (optional — empty to skip)", "", opSignal);
  if (rawDesc === undefined || opSignal.aborted) return undefined;
  const description = rawDesc.trim().length > 0 ? rawDesc : undefined;

  const rawInitial = await promptTextContent(ctx, "Initial message (optional — empty to skip)", "", opSignal);
  if (rawInitial === undefined || opSignal.aborted) return undefined;
  const initialMessage = rawInitial.trim().length > 0 ? rawInitial : undefined;

  let overrides: CosmosResidentOverrides | undefined;
  const configureOverrides = await pickFromList<boolean>(
    ctx,
    "Configure Resident Overrides?",
    [
      { label: "Skip (inherit bound Expert defaults)", value: false },
      { label: "Configure environment / model / reasoning overrides", value: true },
    ],
    { noun: "choice", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
  );
  if (configureOverrides === undefined || opSignal.aborted) return undefined;
  if (configureOverrides) {
    const edited = await editResidentOverridesSubmenu(ctx, undefined, undefined, opSignal);
    const p = edited?.value;
    if (p) {
      const next: CosmosResidentOverrides = {
        ...(p.model ? { model: p.model } : {}),
        ...(p.reasoningEffort ? { reasoningEffort: p.reasoningEffort } : {}),
        ...(p.environment ? { environment: p.environment } : {}),
      };
      if (Object.keys(next).length > 0) overrides = next;
    }
  }

  const rawTags = await ctx.ui.input("Tags (optional JSON object — empty to skip)", "", { signal: opSignal });
  if (rawTags === undefined || opSignal.aborted) return undefined;
  let tags: Record<string, string> | undefined;
  if (rawTags.trim().length > 0) {
    try {
      tags = parseTagsJsonInput(rawTags);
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
      ...(description !== undefined ? { description } : {}),
      ...(initialMessage !== undefined ? { initialMessage } : {}),
      ...(overrides !== undefined ? { overrides } : {}),
      ...(tags !== undefined ? { tags } : {}),
    },
    signal: opSignal,
  };

  try {
    const outcome = await runGuardedTuiOnlyMutation({
      action: "create_resident",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () =>
        buildActionApprovalPrompt(
          "Create Cosmos Resident",
          buildResidentDisclosureFields({
            mode: "create",
            scope,
            name,
            expertId,
            overrides,
            tags,
            description,
            initialMessage,
          }),
        ),
      execute: () => {
        if (typeof client.createResident !== "function") {
          throw new Error("Cosmos client does not support creating Residents.");
        }
        return client.createResident(params);
      },
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return undefined;
    }
    const created = outcome.value;
    ctx.ui?.notify?.(
      `Created Resident ${cleanOneLine(created.config?.name || created.residentId, created.residentId, 50)} (id: ${cleanOneLine(created.residentId)}).`,
      "info",
    );
    return created;
  } catch (err) {
    ctx.ui?.notify?.(`Failed to create Resident: ${sanitizeCosmosErrorMessage(err)}`, "error");
    return undefined;
  }
}

export async function runEditResidentFlow(
  residentId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Editing a Cosmos Resident requires an interactive TUI main session.", "warning");
    return;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.updateResident !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support updating Residents.", "error");
    return;
  }

  let fresh: CosmosResident;
  try {
    fresh = await client.getResident(residentId, opSignal);
  } catch (err) {
    if (!opSignal.aborted) {
      ctx.ui?.notify?.(`Could not load Resident: ${sanitizeCosmosErrorMessage(err)}`, "error");
    }
    return;
  }
  if (opSignal.aborted) return;
  if (fresh.resourceVersion === undefined) {
    ctx.ui?.notify?.("Cannot edit this Resident because resourceVersion is missing.", "warning");
    return;
  }
  const expectedVersion = fresh.resourceVersion;
  const spaceId = fresh.spaceSummary?.spaceId ?? resolveUiSpaceId(settings, deps.runtime);
  const cfg = fresh.config;

  let stagedScope: "USER" | "TENANT" | undefined;
  let stagedName: string | undefined;
  let stagedDescription: string | undefined;
  let stagedExpertId: string | undefined;
  let stagedInitialMessage: string | undefined;
  let stagedOverrides: CosmosResidentOverridesPatch | null | undefined;
  let stagedPresence: CosmosResidentPresencePatch | null | undefined;
  let stagedTags: Record<string, string> | undefined;

  const collectChanged = (): string[] => [
    ...(stagedScope !== undefined ? ["scope"] : []),
    ...(stagedName !== undefined ? ["name"] : []),
    ...(stagedDescription !== undefined ? ["description"] : []),
    ...(stagedExpertId !== undefined ? ["expertId"] : []),
    ...(stagedInitialMessage !== undefined ? ["initialMessage"] : []),
    ...(stagedOverrides !== undefined ? ["overrides"] : []),
    ...(stagedPresence !== undefined ? ["presence"] : []),
    ...(stagedTags !== undefined ? ["tags"] : []),
  ];

  type Choice =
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
  for (;;) {
    const changed = collectChanged();
    const items: Array<CosmosListItem<Choice>> = [
      ...(changed.length > 0
        ? [{ label: `Apply changes (${changed.length})`, description: changed.join(", "), value: "__apply__" as const }]
        : []),
      { label: `Scope${stagedScope !== undefined ? " *" : ""}`, description: stagedScope ?? fresh.scope, value: "scope" },
      { label: `Name${stagedName !== undefined ? " *" : ""}`, description: stagedName ?? cfg?.name ?? "(empty)", value: "name" },
      { label: `Description${stagedDescription !== undefined ? " *" : ""}`, description: cleanOneLine(stagedDescription ?? cfg?.description, "(empty)", 80), value: "description" },
      { label: `Bound Expert ID${stagedExpertId !== undefined ? " *" : ""}`, description: stagedExpertId ?? cfg?.expertId ?? "(none)", value: "expertId" },
      { label: `Initial Message${stagedInitialMessage !== undefined ? " *" : ""}`, description: cleanOneLine(stagedInitialMessage ?? cfg?.initialMessage, "(empty)", 80), value: "initialMessage" },
      {
        label: `Overrides${stagedOverrides !== undefined ? " *" : ""}`,
        description: describeOverridesPreview(cfg?.overrides, stagedOverrides),
        value: "overrides",
      },
      {
        label: `Slack Presence${stagedPresence !== undefined ? " *" : ""}`,
        description: describePresencePreview(cfg?.presence, stagedPresence),
        value: "presence",
      },
      { label: `Tags${stagedTags !== undefined ? " *" : ""}`, description: formatTagsSummary(stagedTags ?? cfg?.tags), value: "tags" },
      { label: "Clear tags", value: "clear_tags" },
      { label: "Cancel", value: "__cancel__" },
    ];
    const picked = await pickFromList<Choice>(
      ctx,
      `Edit Resident: ${cleanOneLine(stagedName ?? cfg?.name ?? fresh.residentId, fresh.residentId, 40)}`,
      items,
      { noun: "fields", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
    );
    if (!picked || picked === "__cancel__" || opSignal.aborted) return;
    if (picked === "__apply__") break;

    if (picked === "scope") {
      const next = await promptScopeChoice(ctx, "Edit Resident — Scope", opSignal);
      if (next !== undefined) stagedScope = next === fresh.scope ? undefined : next;
      continue;
    }
    if (picked === "expertId") {
      const next = await pickBoundExpertId(client, ctx, spaceId, opSignal, stagedExpertId ?? cfg?.expertId);
      if (next) stagedExpertId = next === cfg?.expertId ? undefined : next;
      continue;
    }
    if (picked === "overrides") {
      const res = await editResidentOverridesSubmenu(ctx, cfg?.overrides, stagedOverrides, opSignal);
      if (res) stagedOverrides = res.value;
      continue;
    }
    if (picked === "presence") {
      const res = await editResidentSlackPresenceSubmenu(ctx, cfg?.presence, stagedPresence, opSignal);
      if (res) stagedPresence = res.value;
      continue;
    }
    if (picked === "clear_tags") {
      stagedTags = {};
      continue;
    }
    if (picked === "tags") {
      const existing = stagedTags ?? cfg?.tags ?? {};
      const prefill = JSON.stringify(existing, null, 2);
      const editorRes = await promptStructuredEditor(
        ctx,
        "Tags (JSON object of string values; empty/unchanged keeps current)",
        prefill,
        opSignal,
      );
      if (opSignal.aborted) return;
      if (editorRes.kind !== "value") continue;
      try {
        stagedTags = parseTagsJsonInput(editorRes.value);
      } catch (err) {
        ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
      }
      continue;
    }
    if (picked === "description" || picked === "initialMessage") {
      const currentVal = picked === "description"
        ? (stagedDescription ?? cfg?.description ?? "")
        : (stagedInitialMessage ?? cfg?.initialMessage ?? "");
      const editorRes = await promptStructuredEditor(
        ctx,
        `Edit ${picked === "description" ? "Description" : "Initial Message"} (empty or unchanged leaves unchanged)`,
        currentVal,
        opSignal,
      );
      if (opSignal.aborted) return;
      if (editorRes.kind !== "value") continue;
      const baseVal = picked === "description" ? (cfg?.description ?? "") : (cfg?.initialMessage ?? "");
      if (picked === "description") {
        stagedDescription = editorRes.value === baseVal ? undefined : editorRes.value;
      } else {
        stagedInitialMessage = editorRes.value === baseVal ? undefined : editorRes.value;
      }
      continue;
    }
    if (typeof ctx.ui?.input !== "function") continue;
    const raw = await ctx.ui.input("Edit Name (empty leaves unchanged)", stagedName ?? cfg?.name ?? "", { signal: opSignal });
    if (raw === undefined || opSignal.aborted) return;
    if (raw.length === 0) continue;
    try {
      const next = validateSingleLineInput(raw, "name", { required: true, maxLength: MAX_AGENT_NAME_CHARS, displayName: true });
      if (next === undefined) continue;
      stagedName = next === cfg?.name ? undefined : next;
    } catch (err) {
      ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    }
  }

  const changedFields = collectChanged();
  if (changedFields.length === 0) {
    ctx.ui?.notify?.("No Resident changes to apply.", "info");
    return;
  }

  const params: CosmosUpdateResidentParams = {
    residentId: fresh.residentId,
    expectedResourceVersion: expectedVersion,
    ...(stagedScope !== undefined ? { scope: stagedScope } : {}),
    ...(stagedName !== undefined ? { name: stagedName } : {}),
    ...(stagedDescription !== undefined ? { description: stagedDescription } : {}),
    ...(stagedExpertId !== undefined ? { expertId: stagedExpertId } : {}),
    ...(stagedInitialMessage !== undefined ? { initialMessage: stagedInitialMessage } : {}),
    ...(stagedOverrides !== undefined ? { overrides: stagedOverrides } : {}),
    ...(stagedPresence !== undefined ? { presence: stagedPresence } : {}),
    ...(stagedTags !== undefined ? { tags: stagedTags } : {}),
    signal: opSignal,
  };

  try {
    const outcome = await runGuardedTuiOnlyMutation({
      action: "update_resident",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () =>
        buildActionApprovalPrompt(
          "Update Cosmos Resident",
          buildResidentDisclosureFields({
            mode: "update",
            residentId: fresh.residentId,
            expectedResourceVersion: expectedVersion,
            changedFields,
            scope: stagedScope ?? fresh.scope,
            currentScope: fresh.scope,
            name: stagedName,
            currentName: cfg?.name,
            expertId: stagedExpertId ?? cfg?.expertId,
            currentExpertId: cfg?.expertId,
            overrides: mergeResidentOverridesForDisplay(cfg?.overrides, stagedOverrides),
            currentOverrides: cfg?.overrides,
            presence: stagedPresence,
            currentPresence: cfg?.presence,
            tags: stagedTags,
            description: stagedDescription,
            initialMessage: stagedInitialMessage,
          }),
        ),
      execute: () => {
        if (typeof client.updateResident !== "function") {
          throw new Error("Cosmos client does not support updating Residents.");
        }
        return client.updateResident(params);
      },
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    const updated = outcome.value;
    ctx.ui?.notify?.(
      `Updated Resident ${cleanOneLine(updated.config?.name || updated.residentId, updated.residentId, 50)} to version ${updated.resourceVersion !== undefined ? String(updated.resourceVersion) : "unknown"}.`,
      "info",
    );
  } catch (err) {
    ctx.ui?.notify?.(`Failed to update Resident: ${sanitizeCosmosErrorMessage(err)}`, "error");
  }
}

export async function runViewResidentVersionsFlow(
  resident: CosmosResident,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.listResidentVersions !== "function" || typeof client.getResidentVersion !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support Resident version history.", "error");
    return;
  }
  const res = await client.listResidentVersions({ residentId: resident.residentId, signal: opSignal });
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

  const version = await client.getResidentVersion({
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

export async function runDeleteResidentFlow(
  resident: CosmosResident,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Deleting a Cosmos Resident requires an interactive TUI main session.", "warning");
    return;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.deleteResidents !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support deleting Residents.", "error");
    return;
  }

  const mode = await pickFromList<"soft" | "hard">(
    ctx,
    `Delete Resident: ${cleanOneLine(resident.config?.name || resident.residentId, resident.residentId, 40)}`,
    [
      { label: "Soft delete (can be restored while retained)", value: "soft" },
      { label: "Permanent hard delete (hard_delete: true — cannot be restored)", value: "hard" },
    ],
    { noun: "delete mode", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
  );
  if (!mode || opSignal.aborted) return;
  const hardDelete = mode === "hard";

  try {
    const outcome = await runGuardedTuiOnlyMutation({
      action: hardDelete ? "hard_delete_resident" : "delete_resident",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => {
        const fields: ApprovalPromptField[] = [
          { label: "Resident ID", value: resident.residentId, exact: true },
          ...(resident.config?.name ? [{ label: "Resident Name", value: resident.config.name, exact: true }] : []),
          { label: "Scope", value: resident.scope, exact: true },
          { label: "Delete Mode", value: hardDelete ? "hard_delete: true" : "soft_delete", exact: true },
          ...(hardDelete
            ? [
              { label: "Warning", value: "PERMANENT IRREVERSIBLE DELETE: hard_delete: true cannot be undone or restored." },
              { label: "Second Warning", value: "Resident configuration and state will be permanently purged." },
            ]
            : []),
        ];
        return buildActionApprovalPrompt(
          hardDelete ? "PERMANENTLY Hard-Delete Cosmos Resident" : "Delete Cosmos Resident",
          fields,
          {
            header: hardDelete
              ? "DESTRUCTIVE — CANNOT BE UNDONE (hard_delete: true — CANNOT BE RESTORED)!"
              : COSMOS_SOFT_DELETE_WARNING,
          },
        );
      },
      execute: () => {
        if (typeof client.deleteResidents !== "function") {
          throw new Error("Cosmos client does not support deleting Residents.");
        }
        return client.deleteResidents({
          residentIds: [resident.residentId],
          ...(hardDelete ? { hardDelete: true } : {}),
          signal: opSignal,
        });
      },
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    const { deletedResidentIds, failedResidentIds } = outcome.value;
    const status = reconcileDeletion(resident.residentId, deletedResidentIds, failedResidentIds);
    if (status === "confirmed") {
      ctx.ui?.notify?.(
        `${hardDelete ? "Permanently hard-deleted" : "Deleted"} Resident ${cleanOneLine(resident.residentId)}.`,
        "info",
      );
      return;
    }
    if (status === "failed") {
      ctx.ui?.notify?.(
        `${hardDelete ? "Hard deletion" : "Deletion"} of Resident ${cleanOneLine(resident.residentId)} failed.`,
        "error",
      );
      return;
    }
    ctx.ui?.notify?.(
      `${hardDelete ? "Hard deletion" : "Deletion"} of Resident ${cleanOneLine(resident.residentId)} was not confirmed by Cosmos (verify status before retrying).`,
      "warning",
    );
  } catch (err) {
    ctx.ui?.notify?.(`Failed to delete Resident: ${sanitizeCosmosErrorMessage(err)}`, "error");
  }
}

export async function runRestoreResidentFlow(
  resident: CosmosResident,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Restoring a Cosmos Resident requires an interactive TUI main session.", "warning");
    return;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.restoreResident !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support restoring Residents.", "error");
    return;
  }

  try {
    const outcome = await runGuardedTuiOnlyMutation({
      action: "restore_resident",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => {
        const fields: ApprovalPromptField[] = [
          { label: "Resident ID", value: resident.residentId, exact: true },
          ...(resident.config?.name ? [{ label: "Resident Name", value: resident.config.name, exact: true }] : []),
          { label: "Scope", value: resident.scope, exact: true },
        ];
        return buildActionApprovalPrompt("Restore Cosmos Resident", fields);
      },
      execute: () => {
        if (typeof client.restoreResident !== "function") {
          throw new Error("Cosmos client does not support restoring Residents.");
        }
        return client.restoreResident(resident.residentId, opSignal);
      },
    });
    if (!outcome.ok) {
      ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    const restored = outcome.value;
    ctx.ui?.notify?.(
      `Restored Resident ${cleanOneLine(restored.config?.name || restored.residentId, restored.residentId, 50)} (version ${restored.resourceVersion !== undefined ? String(restored.resourceVersion) : "unknown"}).`,
      "info",
    );
  } catch (err) {
    ctx.ui?.notify?.(`Failed to restore Resident: ${sanitizeCosmosErrorMessage(err)}`, "error");
  }
}

// Read-only browser for Expert version snapshots (never displays secret env values).
export async function runExpertVersionHistory(
  expert: CosmosExpert,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.listExpertVersions !== "function" || typeof client.getExpertVersion !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support Expert version history.", "error");
    return;
  }
  const res = await client.listExpertVersions({ expertId: expert.expertId, signal: opSignal });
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

  const version = await client.getExpertVersion({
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
  getClient: (ctx: CosmosCommandContextLike, settings: CosmosSettings) => Promise<CosmosClientLike>;
  approveMutation: (
    ctx: CosmosCommandContextLike,
    toolName: string,
    prompt: CosmosApprovalPrompt,
    signal: AbortSignal,
  ) => Promise<CosmosSettings | undefined>;
  startBackgroundPoll: NonNullable<CosmosUiFlowDeps["startBackgroundPoll"]>;
  flowDeps: CosmosUiFlowDeps;
  attachedHint: string;
  promptMessage: (
    ctx: CosmosCommandContextLike,
    title: string,
    signal: AbortSignal | undefined,
  ) => Promise<string | undefined>;
  attachSession: (ctx: CosmosCommandContextLike, agentId: string, opSignal: AbortSignal) => Promise<void>;
  showSessionActions: (
    ctx: CosmosCommandContextLike,
    agentOrId: string | CosmosAgent | Pick<CosmosAgent, "agentId" | "agentName" | "archived">,
    opSignal: AbortSignal,
    isPinned?: boolean,
  ) => Promise<void>;
}

export function createExpertsResidentsFlows(deps: ExpertsResidentsFlowsDeps) {
  const {
    pi,
    runtime,
    loadSettings,
    getClient,
    approveMutation,
    startBackgroundPoll,
    flowDeps,
    attachedHint: ATTACHED_HINT,
    promptMessage,
    attachSession,
    showSessionActions,
  } = deps;

  const runLaunchExpert = async (
    ctx: CosmosCommandContextLike,
    expertId: string,
    opSignal: AbortSignal,
    initialLabel?: string,
    routingTarget?: CosmosRoutingTarget,
  ): Promise<void> => {
    const initialSettings = loadSettings(ctx);
    const earlyBlock = checkCosmosToolCall("cosmos_run_expert", ctx, initialSettings);
    if (earlyBlock) {
      ctx.ui?.notify?.(earlyBlock.reason, "warning");
      return;
    }

    const promptLabel = cleanOneLine(initialLabel || expertId, expertId, 60);
    const message = await promptMessage(ctx, `Prompt for ${promptLabel}`, opSignal);
    if (!message || opSignal.aborted) return;

    const client = await getClient(ctx, initialSettings);
    const expert = await client.getExpert(expertId, opSignal);
    if (opSignal.aborted) return;

    const freshSettings = loadSettings(ctx);
    const recheckBlock = checkCosmosToolCall("cosmos_run_expert", ctx, freshSettings);
    if (recheckBlock) {
      ctx.ui?.notify?.(recheckBlock.reason, "warning");
      return;
    }

    const resolvedSpaceId = resolveUiSpaceId(freshSettings, runtime);
    const effectiveSpaceId = expert.spaceSummary?.spaceId || resolvedSpaceId;

    let created: { agentId: string; agentName: string };
    try {
      created = await client.createAgentFromExpert({
        expertId: expert.expertId,
        initialMessage: message,
        idempotencyKey: randomUUID(),
        spaceId: effectiveSpaceId,
        ...(routingTarget ? { routingTarget } : {}),
        signal: opSignal,
      });
    } catch (err) {
      ctx.ui?.notify?.(
        `Cosmos create-agent did not return a confirmed response (check /cosmos sessions before retrying): ${sanitizeCosmosErrorMessage(err)}`,
        "error",
      );
      return;
    }

    if (opSignal.aborted) {
      ctx.ui?.notify?.(
        `Launched Cosmos session ${cleanOneLine(created.agentId)}, but it was NOT attached because the session transitioned or detached.`,
        "warning",
      );
      return;
    }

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
    if (attachRes.error && !attachRes.saved) {
      runtime.onAttachment?.(attachEntry);
    }
    if (attachRes.error) {
      ctx.ui?.notify?.(
        `Launched Cosmos session ${cleanOneLine(created.agentId)} (Attach warning: ${attachRes.error}).`,
        "warning",
      );
    }
    postCosmosNotice(
      pi,
      ctx,
      `Launched Cosmos session ${cleanOneLine(created.agentId)} (cosmos:session/${cleanOneLine(created.agentId)}). ${ATTACHED_HINT}`,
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

    startBackgroundPoll({
      ctx,
      client,
      agentId: created.agentId,
      pollLabel: created.agentName || created.agentId,
      footerAdvisor: expertDisplayName,
      settings: freshSettings,
      signal: opSignal,
      syncAttachmentBase: attachEntry,
      refreshMetadataOnSettle: true,
      model: expertModel,
    });
  };


  const runResidentMutation = async (
    ctx: CosmosCommandContextLike,
    residentId: string,
    action: "start_resident" | "stop_resident",
    opSignal: AbortSignal,
  ): Promise<void> => {
    const toolName = action === "start_resident" ? "cosmos_start_resident" : "cosmos_stop_resident";
    const label = action === "start_resident" ? "Start Cosmos Resident" : "Stop Cosmos Resident";
    const initialSettings = loadSettings(ctx);
    const earlyBlock = checkCosmosToolCall(toolName, ctx, initialSettings);
    if (earlyBlock) {
      ctx.ui?.notify?.(earlyBlock.reason, "warning");
      return;
    }

    const client = await getClient(ctx, initialSettings);
    const resident = await client.getResident(residentId, opSignal);
    const expertId = resident.config?.expertId?.trim();
    if (!expertId) {
      ctx.ui?.notify?.(`Blocked ${label}: Resident ${cleanOneLine(residentId)} has no bound expertId.`, "warning");
      return;
    }
    const expert = await client.getExpert(expertId, opSignal);
    if (opSignal.aborted) return;

    const prompt = formatApprovalPrompt({ action, resident, expert });
    const approvedSettings = await approveMutation(ctx, toolName, prompt, opSignal);
    if (!approvedSettings) return;

    try {
      if (action === "start_resident") {
        const started = await client.startResident({ residentId, signal: opSignal });
        const agentSuffix = started.agent?.agentId ? ` (session: ${cleanOneLine(started.agent.agentId)})` : "";
        ctx.ui?.notify?.(`Started Resident ${cleanOneLine(started.resident.residentId)}${agentSuffix}.`, "info");
        return;
      }
      const stopped = await client.stopResident(residentId, opSignal);
      ctx.ui?.notify?.(`Stopped Resident ${cleanOneLine(stopped.resident.residentId)}.`, "info");
    } catch (err) {
      const verb = action === "start_resident" ? "starting" : "stopping";
      ctx.ui?.notify?.(
        `Failed while ${verb} Resident ${cleanOneLine(residentId)} (action may already have taken effect — check Resident status before retrying): ${sanitizeCosmosErrorMessage(err)}`,
        "error",
      );
    }
  };


  const browseExperts = async (
    ctx: CosmosCommandContextLike,
    query: string | undefined,
    opSignal: AbortSignal,
  ): Promise<void> => {
    const settings = loadSettings(ctx);
    const spaceId = resolveUiSpaceId(settings, runtime);
    const client = await getClient(ctx, settings);
    let includeDeleted = false;
    let picked: CosmosExpert | undefined;
    for (;;) {
      const experts = await loadAllExperts(client, spaceId, opSignal, includeDeleted);
      if (opSignal.aborted) return;
      const canMutate = isInteractiveTuiMainSession(ctx);
      const listItems: Array<CosmosListItem<CosmosExpert | "__create__" | "__toggle_deleted__">> = [
        ...experts.map(formatExpertListItem),
        ...(canMutate
          ? [{ label: "Create new expert", description: "Create a new USER or TENANT Expert", value: "__create__" as const }]
          : []),
        {
          label: includeDeleted ? "Hide deleted experts" : "Include deleted experts",
          description: includeDeleted ? "Currently showing deleted experts" : "Show soft-deleted experts for restore",
          value: "__toggle_deleted__" as const,
        },
      ];

      const selection = await pickFromList<CosmosExpert | "__create__" | "__toggle_deleted__">(
        ctx,
        includeDeleted ? "Cosmos Experts (incl. deleted)" : "Cosmos Experts",
        listItems,
        { noun: "experts", initialQuery: query, signal: opSignal },
      );
      if (!selection || opSignal.aborted) return;
      if (selection === "__toggle_deleted__") {
        includeDeleted = !includeDeleted;
        query = undefined;
        continue;
      }
      if (selection === "__create__") {
        await runCreateExpertFlow(ctx, flowDeps, opSignal);
        return;
      }
      picked = selection;
      break;
    }

    const detail = picked.deletedAt ? picked : await client.getExpert(picked.expertId, opSignal);
    if (opSignal.aborted) return;
    const expertLabel = detail.config?.name || detail.slug || detail.expertId;
    const cardTitle = `Expert: ${cleanOneLine(expertLabel, detail.expertId, 50)}`;
    const cardLines = formatExpertDetailLines(detail);
    const canMutate = isInteractiveTuiMainSession(ctx);
    const isDeleted = Boolean(detail.deletedAt);

    const action = await showDetailCard(ctx, {
      title: cardTitle,
      lines: isDeleted ? [`Status: DELETED (${cleanOneLine(detail.deletedAt, "", 40)})`, ...cardLines] : cardLines,
      ...(isDeleted
        ? {
          extraActions: [
            ...(canMutate ? [{ label: "Restore expert", value: "restore" }] : []),
            { label: "Version history", value: "versions" },
          ],
        }
        : canMutate
          ? {
            acceptLabel: "Launch Expert",
            extraActions: [
              { label: "Launch with custom target", value: "custom_target" },
              { label: "Launch as OMP subagent (agent://)", value: "subagent" },
              { label: "Edit Expert", value: "edit" },
              { label: "Version history", value: "versions" },
              { label: "Delete expert", value: "delete" },
            ],
          }
          : {
            extraActions: [{ label: "Version history", value: "versions" }],
          }),
      backLabel: "Back",
      signal: opSignal,
    });
    if (opSignal.aborted || action === "back") return;
    if (action === "versions") {
      await runExpertVersionHistory(detail, ctx, flowDeps, opSignal);
      return;
    }
    if (!canMutate) return;
    if (action === "restore") {
      await runRestoreExpertFlow(detail, ctx, flowDeps, opSignal);
      return;
    }
    if (action === "delete") {
      await runDeleteExpertFlow(detail, ctx, flowDeps, opSignal);
      return;
    }
    if (action === "accept") {
      await runLaunchExpert(ctx, detail.expertId, opSignal, expertLabel);
      return;
    }
    if (action === "subagent") {
      await runLaunchExpertAsSubagent(detail, { deps: flowDeps, ctx, opSignal });
      return;
    }
    if (action === "edit") {
      await runEditExpert(detail, ctx, flowDeps, opSignal);
      return;
    }
    if (action === "custom_target") {
      const routingTarget = await pickExecutionTarget(
        flowDeps,
        ctx,
        opSignal,
        detail.spaceSummary?.spaceId || spaceId,
      );
      if (!routingTarget || opSignal.aborted) return;
      await runLaunchExpert(ctx, detail.expertId, opSignal, expertLabel, routingTarget);
    }
  };


  const showResidentSessions = async (
    ctx: CosmosCommandContextLike,
    sessions: readonly CosmosResidentSession[],
    opSignal: AbortSignal,
  ): Promise<void> => {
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
    await showSessionActions(ctx, picked.agentId, opSignal);
  };

  const browseResidents = async (
    ctx: CosmosCommandContextLike,
    opSignal: AbortSignal,
  ): Promise<void> => {
    const settings = loadSettings(ctx);
    const spaceId = resolveUiSpaceId(settings, runtime);
    const client = await getClient(ctx, settings);
    let includeDeleted = false;
    let picked: CosmosResident | undefined;
    for (;;) {
      const res = await client.listResidents({
        spaceId,
        ...(includeDeleted ? { includeDeleted: true } : {}),
        signal: opSignal,
      });
      if (opSignal.aborted) return;
      if (res.unavailable) {
        ctx.ui?.notify?.("Cosmos Residents are disabled or unavailable on this tenant.", "info");
        return;
      }
      const canMutate = isInteractiveTuiMainSession(ctx);
      const listItems: Array<CosmosListItem<CosmosResident | "__create__" | "__toggle_deleted__">> = [
        ...res.residents.map((resident) => ({
          label: `${cleanOneLine(resident.config?.name, resident.residentId, 50)} [${resident.deletedAt ? "deleted" : (resident.currentAgentId ? "running" : "idle")}]`,
          description: `${resident.deletedAt ? "DELETED · " : ""}${resident.scope}${resident.config?.expertId ? ` · expert:${cleanOneLine(resident.config.expertId)}` : ""}`,
          searchText: `${resident.residentId} ${resident.config?.name ?? ""} ${resident.config?.expertId ?? ""}`,
          value: resident,
        })),
        ...(canMutate
          ? [{ label: "Create new resident", description: "Create a new USER or TENANT Resident", value: "__create__" as const }]
          : []),
        {
          label: includeDeleted ? "Hide deleted residents" : "Include deleted residents",
          description: includeDeleted ? "Currently showing deleted residents" : "Show soft-deleted residents for restore",
          value: "__toggle_deleted__" as const,
        },
      ];
      const selection = await pickFromList<CosmosResident | "__create__" | "__toggle_deleted__">(
        ctx,
        includeDeleted ? "Cosmos Residents (incl. deleted)" : "Cosmos Residents",
        listItems,
        { noun: "residents", signal: opSignal },
      );
      if (!selection || opSignal.aborted) return;
      if (selection === "__toggle_deleted__") {
        includeDeleted = !includeDeleted;
        continue;
      }
      if (selection === "__create__") {
        await runCreateResidentFlow(ctx, flowDeps, opSignal);
        return;
      }
      picked = selection;
      break;
    }

    const freshSettings = loadSettings(ctx);
    const canMutate = isInteractiveTuiMainSession(ctx);
    const canLifecycle = canMutate && freshSettings.enableResidentLifecycleTools === true;
    const isDeleted = Boolean(picked.deletedAt);
    type ResidentAction = "inspect" | "sessions" | "versions" | "attach_active" | "start" | "stop" | "edit" | "delete" | "restore";
    const actions: Array<CosmosListItem<ResidentAction>> = [
      { label: "Inspect Resident", value: "inspect" },
      { label: "View Resident sessions", value: "sessions" },
      { label: "Version history", value: "versions" },
      ...(!isDeleted && picked.currentAgentId ? [{ label: "Attach to active session", value: "attach_active" as const }] : []),
      ...(!isDeleted && canLifecycle ? [
        { label: "Start Resident", value: "start" as const },
        { label: "Stop Resident", value: "stop" as const },
      ] : []),
      ...(!isDeleted && canMutate ? [
        { label: "Edit Resident", value: "edit" as const },
        { label: "Delete Resident", value: "delete" as const },
      ] : []),
      ...(isDeleted && canMutate ? [
        { label: "Restore Resident", value: "restore" as const },
      ] : []),
    ];
    const action = await pickFromList<ResidentAction>(
      ctx,
      `Resident: ${cleanOneLine(picked.config?.name || picked.residentId, picked.residentId, 40)}`,
      actions,
      { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER_THRESHOLD },
    );
    if (!action || opSignal.aborted) return;
    if (action === "inspect") {
      const detail = picked.deletedAt ? picked : await client.getResident(picked.residentId, opSignal);
      if (opSignal.aborted) return;
      let boundExpert: CosmosExpert | undefined;
      const boundExpertId = detail.config?.expertId?.trim();
      if (boundExpertId) {
        try {
          boundExpert = await client.getExpert(boundExpertId, opSignal);
        } catch {
          boundExpert = undefined;
        }
        if (opSignal.aborted) return;
      }
      await showDetailCard(ctx, {
        title: `Resident: ${cleanOneLine(detail.config?.name || detail.residentId, detail.residentId, 50)}`,
        lines: detail.deletedAt
          ? [`Status: DELETED (${cleanOneLine(detail.deletedAt, "", 40)})`, ...formatResidentDetailLines(detail, boundExpert)]
          : formatResidentDetailLines(detail, boundExpert),
        backLabel: "Back",
        signal: opSignal,
      });
      return;
    }
    if (action === "sessions") {
      const sessionsRes = await client.listResidentSessions(picked.residentId, opSignal);
      if (opSignal.aborted) return;
      if (sessionsRes.unavailable) {
        ctx.ui?.notify?.("Resident session history is unavailable on this tenant.", "info");
        return;
      }
      await showResidentSessions(ctx, sessionsRes.sessions, opSignal);
      return;
    }
    if (action === "versions") {
      await runViewResidentVersionsFlow(picked, ctx, flowDeps, opSignal);
      return;
    }
    if (action === "attach_active" && picked.currentAgentId) {
      await attachSession(ctx, picked.currentAgentId, opSignal);
      return;
    }
    if (action === "start") {
      await runResidentMutation(ctx, picked.residentId, "start_resident", opSignal);
      return;
    }
    if (action === "stop") {
      await runResidentMutation(ctx, picked.residentId, "stop_resident", opSignal);
      return;
    }
    if (action === "edit") {
      await runEditResidentFlow(picked.residentId, ctx, flowDeps, opSignal);
      return;
    }
    if (action === "delete") {
      await runDeleteResidentFlow(picked, ctx, flowDeps, opSignal);
      return;
    }
    if (action === "restore") {
      await runRestoreResidentFlow(picked, ctx, flowDeps, opSignal);
    }
  };


  return {
    runLaunchExpert,
    runResidentMutation,
    browseExperts,
    showResidentSessions,
    browseResidents,
  };
}
