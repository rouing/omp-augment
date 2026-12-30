/**
 * @module cosmos/ui-core
 * Shared Cosmos UI layer: types, pickers, detail cards, prompts, mutation runner,
 * tag parsing, bounded UTF-8 file reading, secret display/input helpers, and display formatting.
 * Depends on `guards`, `tools-shared`, `mutations/types`, `client-core`, `format`, and `settings`.
 */

import { constants as fsConstants } from "node:fs";
import { open, unlink, type FileHandle } from "node:fs/promises";
import path from "node:path";
import type {
  ExtensionAPI,
  ExtensionTheme,
  ExtensionUIContext,
  InputEvent,
  InputEventResult,
  ReadonlySessionManager,
  RegisteredCommand,
} from "@oh-my-pi/pi-coding-agent";
import {
  CosmosApiError,
  ENV_VAR_NAME_RE,
  isExplicitRejectionError,
  isPlainObject,
  MAX_ENV_VAR_NAME_CHARS,
  REDACTED_VALUE,
  REDACTION_MARKER_RE,
  sanitizeCosmosErrorMessage,
  sanitizeForDisplay,
  scrubSecretStrings,
  stripControlChars,
  validateTagRecord,
  type CosmosTransport,
} from "./client-core.ts";
import { cleanOneLine, formatExpertTarget, neutralizeUntrustedMarkers } from "./format.ts";
import {
  assertInteractiveTuiMainSession,
  checkCosmosToolCall,
  isInteractiveTuiMainSession,
  runGuardedTuiOnlyMutation,
  type CosmosExtensionContextLike,
  type CosmosExtensionUiLike,
} from "./guards.ts";
import {
  cancelledMutation,
  formatFollowUpError,
  formatMutationError,
  preparedMutation,
  renderActionApprovalPromptInput,
  type CosmosMutationSpec,
  type MutationPrepareOutcome,
  type PreparedCosmosMutation,
  type TuiOnlyMutationSpec,
} from "./mutations/types.ts";
import {
  COSMOS_SETTINGS_SCHEMA,
  type CosmosSettingSource,
  type CosmosSettings,
} from "./settings.ts";
import type { CosmosSubagentTracker } from "./subagent.ts";
import {
  formatErrorMessage,
  validateOptionalId,
  validateRequiredId,
  validateSingleLineInput,
} from "./tools-shared.ts";
import type { AttachedTurnLease, AttachedTurnLock } from "./turn-lock.ts";
import {
  COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG,
  type CosmosAgentStatus,
  type CosmosAttachmentEntry,
  type CosmosExpert,
  type CosmosResident,
} from "./types.ts";
import type { DnsLookupAll, HttpsRequestFn } from "./uploads.ts";

export type CosmosAttachmentState = CosmosAttachmentEntry;

/** Maximum character length for picker labels. */
export const MAX_LABEL_CHARS = 80;
/** Maximum character length for picker descriptions. */
export const MAX_PICKER_DESCRIPTION_CHARS = 200;
/** Maximum character length for advisor names in the footer. */
export const MAX_FOOTER_NAME_CHARS = 32;
/** Maximum character length for model names in the footer. */
export const MAX_FOOTER_MODEL_CHARS = 48;
/** Maximum character length for detail card descriptions. */
export const MAX_DESCRIPTION_CHARS = 600;
/** Pickers offer a pre-filter prompt when the item count exceeds this value. */
export const DEFAULT_FILTER_THRESHOLD = 10;
export const NO_EDITOR_WARNING = "Structured editing requires ctx.ui.editor; value left unchanged.";
/** Sentinel disabling interactive filtering regardless of list size. */
export const NO_FILTER_VALUE = Number.POSITIVE_INFINITY;
export const MASKED_SECRET_APPROVAL_PLACEHOLDER = "[masked secret — never shown or logged]";

const SETTING_KEYS = Object.keys(COSMOS_SETTINGS_SCHEMA) as (keyof CosmosSettings)[];
const UTF8_FATAL_DECODER = new TextDecoder("utf-8", { fatal: true });

const SAFE_FS_ERROR_CODES: ReadonlySet<string> = new Set([
  "EEXIST",
  "ELOOP",
  "ENOENT",
  "EACCES",
  "EPERM",
  "EROFS",
  "ENOSPC",
  "EISDIR",
  "ENOTDIR",
  "EINVAL",
  "EMFILE",
  "ENFILE",
  "EAGAIN",
  "EWOULDBLOCK",
]);

/** Returns an allowlisted safe POSIX filesystem error code from SAFE_FS_ERROR_CODES, or fallback. */
export function getSafeFsErrorCode(err: unknown, fallback = "read error"): string {
  const code =
    err && typeof err === "object" && "code" in err && typeof err.code === "string" ? err.code : "";
  return SAFE_FS_ERROR_CODES.has(code) ? code : fallback;
}

function skipTerminatedEscString(text: string, start: number): number {
  const len = text.length;
  for (let i = start; i < len; i += 1) {
    const ch = text.charCodeAt(i);
    if (ch === 0x07) return i + 1;
    if (ch === 0x1b && i + 1 < len && text.charCodeAt(i + 1) === 0x5c) return i + 2;
  }
  return -1;
}

function findCsiEnd(text: string, start: number): number {
  const len = text.length;
  let i = start;
  while (i < len) {
    const ch = text.charCodeAt(i);
    if (ch >= 0x30 && ch <= 0x3f) {
      i += 1;
      continue;
    }
    break;
  }
  while (i < len) {
    const ch = text.charCodeAt(i);
    if (ch >= 0x20 && ch <= 0x2f) {
      i += 1;
      continue;
    }
    break;
  }
  if (i < len) {
    const final = text.charCodeAt(i);
    if (final >= 0x40 && final <= 0x7e) return i + 1;
  }
  return -1;
}

/** Linear O(N) terminal escape stripper covering OSC, DCS, APC, PM, SOS (BEL/ST), CSI, and 2-byte ESC sequences. */
export function stripTerminalEscapes(text: string): string {
  if (!text.includes("\x1b")) return text;
  const len = text.length;
  let out = "";
  let chunkStart = 0;
  let i = 0;
  let noEscStringTerminator = false;
  while (i < len) {
    if (text.charCodeAt(i) !== 0x1b) {
      i += 1;
      continue;
    }
    if (i + 1 >= len) break;
    const next = text.charCodeAt(i + 1);
    if (next === 0x5d || next === 0x50 || next === 0x5f || next === 0x5e || next === 0x58) {
      out += text.slice(chunkStart, i);
      // Remember when no BEL/ST terminator remains so repeated unterminated introducers stay O(N).
      const end = noEscStringTerminator ? -1 : skipTerminatedEscString(text, i + 2);
      if (end >= 0) {
        i = end;
      } else {
        noEscStringTerminator = true;
        i += 2;
      }
      chunkStart = i;
      continue;
    }
    if (next === 0x5b) {
      const end = findCsiEnd(text, i + 2);
      if (end >= 0) {
        out += text.slice(chunkStart, i);
        i = end;
        chunkStart = i;
        continue;
      }
      i += 2;
      continue;
    }
    if (next >= 0x40 && next <= 0x5f) {
      out += text.slice(chunkStart, i);
      i += 2;
      chunkStart = i;
      continue;
    }
    i += 1;
  }
  return out + text.slice(chunkStart);
}

export type CosmosAutocompleteItemLike = Pick<
  NonNullable<ReturnType<NonNullable<RegisteredCommand["getArgumentCompletions"]>>>[number],
  "value" | "label" | "description"
>;

export type CosmosInteractiveUiLike = CosmosExtensionUiLike &
  Partial<Pick<ExtensionUIContext, "select" | "searchSelect" | "input" | "editor">>;

export type CosmosMessageThemeLike = Partial<Pick<ExtensionTheme, "fg" | "bg">>;

export type CosmosSessionManagerLike = Partial<Pick<ReadonlySessionManager, "getBranch">>;

export interface CosmosCommandContextLike extends CosmosExtensionContextLike {
  ui?: CosmosInteractiveUiLike;
  sessionManager?: CosmosSessionManagerLike;
}

export type CosmosCommandApiLike = Partial<
  Pick<
    ExtensionAPI,
    | "getSessionName"
    | "setSessionName"
    | "appendEntry"
    | "sendMessage"
    | "registerMessageRenderer"
    | "getShortcutConflict"
  >
>;

export type CosmosInputEventLike = Partial<Pick<InputEvent, "type" | "images" | "source">> &
  Pick<InputEvent, "text">;

export type CosmosInputResultLike = Pick<InputEventResult, "handled"> | undefined;

export interface CosmosUiRuntime {
  sessionId?: string;
  loadSettings?: (ctx?: CosmosExtensionContextLike) => {
    settings: CosmosSettings;
    sources: Record<keyof CosmosSettings, CosmosSettingSource>;
  };
  transportFactory?: (
    ctx: CosmosExtensionContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>;
  checkAuth?: (ctx: CosmosExtensionContextLike) => Promise<boolean>;
  getAttachment: () => CosmosAttachmentState | null;
  onAttachment: (entry: CosmosAttachmentEntry) => void;
  getSelectedSpaceId?: () => string | undefined;
  setSelectedSpaceId?: (spaceId: string | undefined) => void;
  getLifecycleSignal: () => AbortSignal;
  abortAndRotateLifecycle: (reason?: string) => void;
  getOwnerContext: () => CosmosCommandContextLike | undefined;
  getSessionEpoch: () => number;
  subagentTracker?: CosmosSubagentTracker;
  turnLock: AttachedTurnLock;
  registerQueuedPromptDrainer: (drain: (agentId: string) => void) => void;
  registeredShortcut?: string;
  uploadTransportOptions?: {
    lookupImpl?: DnsLookupAll;
    requestImpl?: HttpsRequestFn;
    timeoutMs?: number;
  };
}

export interface CosmosBackgroundPollOptions {
  ctx: CosmosCommandContextLike;
  transport: CosmosTransport;
  agentId: string;
  pollLabel: string;
  footerAdvisor?: string;
  previousMessageIds?: ReadonlySet<string>;
  settings: CosmosSettings;
  lease: AttachedTurnLease;
  syncAttachmentBase?: CosmosAttachmentEntry;
  refreshMetadataOnSettle?: boolean;
  model?: string;
}

export interface CosmosUiFlowDeps {
  pi: CosmosCommandApiLike;
  runtime: CosmosUiRuntime;
  loadSettings: (ctx?: CosmosCommandContextLike) => CosmosSettings;
  getTransport: (
    ctx: CosmosCommandContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>;
  setFooter: (
    ctx: CosmosCommandContextLike,
    settings: CosmosSettings,
    attachment: CosmosAttachmentEntry | null,
  ) => void;
  attachSession: (
    ctx: CosmosCommandContextLike,
    agentId: string,
    opSignal: AbortSignal,
  ) => Promise<void>;
  viewTranscript: (
    ctx: CosmosCommandContextLike,
    agentId: string,
    opSignal: AbortSignal,
  ) => Promise<void>;
  detachSession: (ctx: CosmosCommandContextLike) => void;
  startBackgroundPoll?: (opts: CosmosBackgroundPollOptions) => void;
}

export interface DetailCardOptions<TAction extends string = string> {
  title: string;
  lines: readonly string[];
  acceptLabel?: string;
  extraActions?: ReadonlyArray<{ label: string; value: TAction }>;
  backLabel?: string;
  signal?: AbortSignal;
}

export interface BrowseSessionsOptions {
  includeArchived?: boolean;
  expertId?: string;
}

export interface CosmosListItem<T> {
  label: string;
  description?: string;
  value: T;
  searchText?: string;
}

export interface PickFromListOptions {
  noun?: string;
  placeholder?: string;
  signal?: AbortSignal;
  filterThreshold?: number;
  initialQuery?: string;
}

export interface CosmosStatusFormatOptions {
  attachment: CosmosAttachmentState | null;
  activeSpaceId?: string;
  authenticated: boolean;
  settings: CosmosSettings;
  sources: Record<keyof CosmosSettings, CosmosSettingSource>;
  shortcutStatus?: string;
  activeSubagents?: readonly string[];
}

/** Resolves the effective UI Space filter from the per-instance override or configured defaultSpaceId. */
export function resolveUiSpaceId(
  settings: Pick<CosmosSettings, "defaultSpaceId">,
  runtime: Pick<CosmosUiRuntime, "getSelectedSpaceId">,
): string | undefined {
  const override = runtime.getSelectedSpaceId?.();
  if (override === "all" || override === "") return undefined;
  if (override !== undefined) return validateOptionalId(override, "selectedSpaceId");
  return validateOptionalId(settings.defaultSpaceId || undefined, "defaultSpaceId");
}

export function resolveCosmosAdvisorLabel(attachment: CosmosAttachmentState): string {
  const rawAdvisor = attachment.expertName || attachment.expertId || "Cloud";
  return cleanOneLine(rawAdvisor, "Cloud", MAX_FOOTER_NAME_CHARS);
}

export function syncOmpSessionName(
  pi: Pick<CosmosCommandApiLike, "getSessionName" | "setSessionName">,
  attachment: CosmosAttachmentState | null,
): void {
  if (!attachment?.agentName || typeof pi.setSessionName !== "function") return;
  const desired = cleanOneLine(attachment.agentName, "", 80);
  if (desired.length === 0) return;
  if (pi.getSessionName?.() === desired) return;
  void Promise.resolve(pi.setSessionName(desired)).catch(() => undefined);
}

export function formatCosmosPollingStatus(
  advisorLabel: string,
  status: CosmosAgentStatus | "SENDING" | "UPLOADING",
  elapsedSeconds?: number,
  model?: string,
): string {
  const safeAdvisor = cleanOneLine(advisorLabel, "Cloud", MAX_FOOTER_NAME_CHARS);
  const safeModel = model ? cleanOneLine(model, "", MAX_FOOTER_MODEL_CHARS) : "";
  const safeStatus = cleanOneLine(status, "UNKNOWN", 24);
  const elapsed =
    elapsedSeconds !== undefined && Number.isFinite(elapsedSeconds)
      ? ` ${Math.max(0, Math.floor(elapsedSeconds))}s`
      : "";
  const parts = [
    safeAdvisor,
    ...(safeModel.length > 0 ? [safeModel] : []),
    `${safeStatus}${elapsed}`,
  ];
  return `Cosmos: ${parts.join(" · ")}`;
}

export function formatCosmosFooterStatus(
  attachment: CosmosAttachmentState | null,
): string | undefined {
  if (!attachment) return undefined;
  const advisor = resolveCosmosAdvisorLabel(attachment);
  const model = attachment.model ? cleanOneLine(attachment.model, "", MAX_FOOTER_MODEL_CHARS) : "";
  const status = attachment.lastStatus ? cleanOneLine(attachment.lastStatus, "UNKNOWN", 24) : "";
  const parts = [
    advisor,
    ...(model.length > 0 ? [model] : []),
    ...(status.length > 0 ? [status] : []),
  ];
  return `Cosmos: ${parts.join(" · ")}`;
}

function formatFlagIndicator(value: boolean | undefined): string {
  if (value === true) return "enabled";
  if (value === false) return "disabled";
  return "unknown";
}

export function formatExpertDetailLines(expert: CosmosExpert): string[] {
  const cfg = expert.config;
  const name = cleanOneLine(cfg?.name, "(unnamed)", MAX_LABEL_CHARS);
  const slug = cleanOneLine(expert.slug, "-");
  const spaceLabel = expert.spaceSummary?.spaceId
    ? `${cleanOneLine(expert.spaceSummary.displayName, expert.spaceSummary.spaceId, 60)} (${cleanOneLine(expert.spaceSummary.spaceId)})`
    : "default (unpinned)";

  const vmParts = [formatExpertTarget(expert)];
  if (cfg?.vmConfig?.cpuCores !== undefined && cfg.vmConfig.cpuCores > 0) {
    vmParts.push(`${cfg.vmConfig.cpuCores} vCPU`);
  }
  if (cfg?.vmConfig?.memoryMib !== undefined && cfg.vmConfig.memoryMib > 0) {
    vmParts.push(`${cfg.vmConfig.memoryMib} MiB`);
  }

  const workersLine =
    cfg?.useAllExpertsAsWorkers === true
      ? "ALL Experts"
      : cfg && cfg.workerExpertIds.length > 0
        ? `${cfg.workerExpertIds.length} (${cfg.workerExpertIds.map((id) => cleanOneLine(id)).join(", ")})`
        : "none";

  const mcpLine = !cfg
    ? "unknown"
    : cfg.mcpConfigIds && cfg.mcpConfigIds.length > 0
      ? `${cfg.mcpConfigIdsCount} (${cfg.mcpConfigIds.map((id) => cleanOneLine(id)).join(", ")})`
      : String(cfg.mcpConfigIdsCount);

  const lines = [
    `Expert: ${name}`,
    `Slug / ID: ${slug} / ${cleanOneLine(expert.expertId)}`,
    `Link: cosmos:expert/${cleanOneLine(expert.expertId)}`,
    `Scope: ${expert.scope}`,
    `Space: ${spaceLabel}`,
    `Target: ${vmParts.join(", ")}`,
    `Git Credentials: ${formatFlagIndicator(cfg?.vmConfig?.installGitCredentials)}`,
    `User Secrets: ${formatFlagIndicator(cfg?.vmConfig?.installUserSecrets)}`,
    `MCP Configs: ${mcpLine}`,
    `Workers: ${workersLine}`,
  ];
  if (cfg?.vmConfig?.cloneRepos && cfg.vmConfig.cloneRepos.length > 0) {
    const repos = cfg.vmConfig.cloneRepos.map((repo) => {
      const slugRepo = `${cleanOneLine(repo.owner)}/${cleanOneLine(repo.name)}`;
      return repo.branch ? `${slugRepo}:${cleanOneLine(repo.branch)}` : slugRepo;
    });
    lines.push(`Clone Repos: ${repos.join(", ")}`);
  }
  if (cfg?.skillPins) {
    const ids = cfg.skillPins.skillIds.map((id) => cleanOneLine(id));
    const list = ids.length > 0 ? ids.join(", ") : "(none)";
    lines.push(`Skill Pins: ${list} (onlyPinned=${cfg.skillPins.onlyPinned ? "yes" : "no"})`);
  }
  if (cfg?.vmConfig?.envVarNames && cfg.vmConfig.envVarNames.length > 0) {
    lines.push(`Env Var Names: ${cfg.vmConfig.envVarNames.map((n) => cleanOneLine(n)).join(", ")}`);
  }
  if (cfg?.hidden) {
    lines.push("Hidden: yes");
  }
  const rawDesc = cfg?.description;
  if (rawDesc && rawDesc.trim().length > 0) {
    lines.push(`Description: ${cleanOneLine(rawDesc, "", MAX_DESCRIPTION_CHARS)}`);
  }
  return lines;
}

export function formatResidentDetailLines(
  resident: CosmosResident,
  expert?: CosmosExpert,
): string[] {
  const cfg = resident.config;
  const name = cleanOneLine(cfg?.name, "(unnamed)", MAX_LABEL_CHARS);
  const spaceLabel = resident.spaceSummary?.spaceId
    ? `${cleanOneLine(resident.spaceSummary.displayName, resident.spaceSummary.spaceId, 60)} (${cleanOneLine(resident.spaceSummary.spaceId)})`
    : "unknown";
  const boundExpertId = cfg?.expertId;
  const expertLabel = expert
    ? `${cleanOneLine(expert.config?.name || expert.slug || expert.expertId, expert.expertId, 60)} (${cleanOneLine(expert.expertId)})`
    : boundExpertId
      ? cleanOneLine(boundExpertId)
      : "none";
  const lines = [
    `Resident: ${name}`,
    `ID: ${cleanOneLine(resident.residentId)}`,
    `Scope: ${resident.scope}`,
    `Space: ${spaceLabel}`,
    `Bound Expert: ${expertLabel}`,
    `Active Session: ${resident.currentAgentId ? cleanOneLine(resident.currentAgentId) : "idle"}`,
  ];
  if (resident.startedAt) lines.push(`Started At: ${cleanOneLine(resident.startedAt, "", 60)}`);
  if (resident.presenceError)
    lines.push(
      `Presence Error: ${cleanOneLine(resident.presenceError, "", MAX_DESCRIPTION_CHARS)}`,
    );
  const slack = cfg?.presence?.slack;
  if (slack) {
    const slackParts = [`mentionable=${slack.mentionable ? "yes" : "no"}`];
    if (slack.usergroupHandle) slackParts.push(`handle=${cleanOneLine(slack.usergroupHandle)}`);
    if (slack.homeChannelId) slackParts.push(`channel=${cleanOneLine(slack.homeChannelId)}`);
    if (slack.directMessagesEnabled !== undefined) {
      slackParts.push(`dms=${slack.directMessagesEnabled ? "enabled" : "disabled"}`);
    }
    lines.push(`Presence: Slack (${slackParts.join(", ")})`);
  }
  if (cfg?.icon && cfg.icon.trim().length > 0) {
    lines.push(`Icon: ${cleanOneLine(cfg.icon, "", MAX_LABEL_CHARS)}`);
  }
  if (cfg?.runAsUserId) lines.push(`Run-As User: ${cleanOneLine(cfg.runAsUserId)}`);
  const overrides = cfg?.overrides;
  if (overrides?.model) lines.push(`Model Override: ${cleanOneLine(overrides.model)}`);
  if (overrides?.reasoningEffort)
    lines.push(`Reasoning Override: ${cleanOneLine(overrides.reasoningEffort)}`);
  const env = overrides?.environment;
  if (env) {
    if (env.type === "pool") {
      lines.push(`Target Override: pool:${cleanOneLine(env.daemonPoolId)}`);
    }
    if (env.type === "daemon") {
      lines.push(`Target Override: daemon:${cleanOneLine(env.daemonVmId)}`);
    }
    if (env.type === "base_image") {
      const cpu = env.cpuCores !== undefined && env.cpuCores > 0 ? ` ${env.cpuCores} vCPU` : "";
      const mem = env.memoryMib !== undefined && env.memoryMib > 0 ? ` ${env.memoryMib} MiB` : "";
      lines.push(
        `Target Override: base_image:${cleanOneLine(env.baseImageId, "unknown")}${cpu}${mem}`,
      );
    }
  }
  if (expert?.config) {
    lines.push(`Expert Target: ${formatExpertTarget(expert)}`);
    lines.push(
      `Git Credentials: ${formatFlagIndicator(expert.config.vmConfig?.installGitCredentials)}`,
    );
    lines.push(`User Secrets: ${formatFlagIndicator(expert.config.vmConfig?.installUserSecrets)}`);
  }
  const tagEntries = cfg?.tags ? Object.entries(cfg.tags) : [];
  if (tagEntries.length > 0) {
    lines.push(
      `Tags: ${tagEntries.map(([k, v]) => `${cleanOneLine(k)}=${cleanOneLine(v)}`).join(", ")}`,
    );
  }
  if (cfg?.description && cfg.description.trim().length > 0) {
    lines.push(`Description: ${cleanOneLine(cfg.description, "", MAX_DESCRIPTION_CHARS)}`);
  }
  if (cfg?.initialMessage && cfg.initialMessage.trim().length > 0) {
    lines.push(`Initial Message: ${cleanOneLine(cfg.initialMessage, "", MAX_DESCRIPTION_CHARS)}`);
  }
  return lines;
}

export function formatCosmosStatusLines(opts: CosmosStatusFormatOptions): string[] {
  const attached = opts.attachment?.agentId
    ? `${cleanOneLine(opts.attachment.agentName || opts.attachment.expertName || opts.attachment.agentId, "session", 60)} (${cleanOneLine(opts.attachment.agentId)})${opts.attachment.lastStatus ? ` [${cleanOneLine(opts.attachment.lastStatus, "UNKNOWN", 24)}]` : ""}`
    : "none";
  const attachedExpert = opts.attachment?.expertName
    ? cleanOneLine(opts.attachment.expertName, "", MAX_FOOTER_NAME_CHARS)
    : "";
  const attachedModel = opts.attachment?.model
    ? cleanOneLine(opts.attachment.model, "", MAX_FOOTER_MODEL_CHARS)
    : "";
  const space = opts.activeSpaceId ? cleanOneLine(opts.activeSpaceId) : "all spaces";
  const auth = opts.authenticated ? "authenticated" : "not authenticated";
  const lines = [
    "Cosmos Status",
    `Attached Session: ${attached}`,
    ...(attachedExpert.length > 0 ? [`Attached Expert: ${attachedExpert}`] : []),
    ...(attachedModel.length > 0 ? [`Attached Model: ${attachedModel}`] : []),
    `Active Space Filter: ${space}`,
    `Auth: ${auth}`,
    ...(opts.shortcutStatus ? [`Hub Shortcut: ${opts.shortcutStatus}`] : []),
    ...(opts.activeSubagents && opts.activeSubagents.length > 0
      ? [`Active Subagents (${opts.activeSubagents.length}): ${opts.activeSubagents.join(", ")}`]
      : []),
    "Settings:",
  ];
  for (const key of SETTING_KEYS) {
    const value = opts.settings[key];
    const displayValue =
      typeof value === "string"
        ? value.length > 0
          ? cleanOneLine(value, "", 80)
          : "(empty)"
        : String(value);
    lines.push(`  ${key}: ${displayValue} [${opts.sources[key]}]`);
  }
  return lines;
}

function matchesItem<T>(item: CosmosListItem<T>, loweredQuery: string): boolean {
  if (!loweredQuery) return true;
  const haystacks = [item.label, item.description ?? "", item.searchText ?? ""];
  return haystacks.some((text) => text.toLowerCase().includes(loweredQuery));
}

export function toPickerItem<T>(item: CosmosListItem<T>): {
  label: string;
  description?: string;
  value: T;
} {
  return {
    label: cleanOneLine(item.label, "(unnamed)", MAX_LABEL_CHARS),
    ...(item.description
      ? { description: cleanOneLine(item.description, "", MAX_PICKER_DESCRIPTION_CHARS) }
      : {}),
    value: item.value,
  };
}

export function disambiguateLabels<T>(items: readonly CosmosListItem<T>[]): Array<{
  label: string;
  description?: string;
  value: T;
}> {
  const mapped = items.map(toPickerItem);
  const counts = new Map<string, number>();
  for (const item of mapped) {
    counts.set(item.label, (counts.get(item.label) ?? 0) + 1);
  }
  const used = new Set<string>();
  return mapped.map((item) => {
    let label = item.label;
    if ((counts.get(item.label) ?? 1) > 1 || used.has(label)) {
      let suffix = 1;
      label = `${item.label} (#${suffix})`;
      while (used.has(label)) {
        suffix++;
        label = `${item.label} (#${suffix})`;
      }
    }
    used.add(label);
    return { ...item, label };
  });
}

/**
 * Prompts the user to pick an item using `ui.searchSelect` (preferred) or `ui.select` with an
 * optional pre-filter prompt when `items.length > filterThreshold` (default {@link DEFAULT_FILTER_THRESHOLD}).
 * Returns `undefined` when aborted, UI is unavailable, no items match, or the user cancels.
 */
export async function pickFromList<T>(
  ctx: CosmosCommandContextLike,
  title: string,
  items: readonly CosmosListItem<T>[],
  opts: PickFromListOptions = {},
): Promise<T | undefined> {
  if (opts.signal?.aborted) return undefined;
  const ui = ctx.ui;
  if (!ui) return undefined;
  const noun = opts.noun ?? "items";
  const safeTitle = cleanOneLine(title, "Select", MAX_LABEL_CHARS);
  const initialQuery = (opts.initialQuery ?? "").trim();
  let working: readonly CosmosListItem<T>[] =
    initialQuery.length > 0
      ? items.filter((item) => matchesItem(item, initialQuery.toLowerCase()))
      : items;

  if (typeof ui.searchSelect !== "function" && typeof ui.select !== "function") return undefined;
  if (working.length === 0) {
    ui.notify?.(`No ${noun} found.`, "info");
    return undefined;
  }

  if (typeof ui.searchSelect === "function") {
    return ui.searchSelect<T>(
      safeTitle,
      {
        noun,
        placeholder: opts.placeholder ?? `Filter ${noun}…`,
        minQueryLength: 0,
        search: (query) => {
          const normalized = query.trim().toLowerCase();
          return Promise.resolve({
            items: working.filter((item) => matchesItem(item, normalized)).map(toPickerItem),
          });
        },
      },
      opts.signal ? { signal: opts.signal } : undefined,
    );
  }
  if (typeof ui.select !== "function") return undefined;

  const filterThreshold = opts.filterThreshold ?? DEFAULT_FILTER_THRESHOLD;
  if (working.length > filterThreshold && typeof ui.input === "function") {
    const filter = await ui.input(
      `Filter ${noun} (leave blank to show all ${working.length})`,
      opts.placeholder ?? "Search…",
      opts.signal ? { signal: opts.signal } : undefined,
    );
    if (filter === undefined || opts.signal?.aborted) return undefined;
    if (filter.trim().length > 0) {
      const lowered = filter.trim().toLowerCase();
      working = working.filter((item) => matchesItem(item, lowered));
      if (working.length === 0) {
        ui.notify?.(`No ${noun} matched "${cleanOneLine(filter, "", 40)}".`, "info");
        return undefined;
      }
    }
  }

  const options = disambiguateLabels(working);
  const pickedLabel = await ui.select(
    safeTitle,
    options.map((opt) => ({
      label: opt.label,
      ...(opt.description ? { description: opt.description } : {}),
    })),
    opts.signal ? { signal: opts.signal } : undefined,
  );
  if (pickedLabel === undefined || opts.signal?.aborted) return undefined;
  return options.find((opt) => opt.label === pickedLabel)?.value;
}

export function postCosmosNotice(
  pi: CosmosCommandApiLike,
  ctx: CosmosCommandContextLike,
  text: string,
): void {
  const safeText = sanitizeForDisplay(stripTerminalEscapes(text));
  if (typeof pi.sendMessage === "function") {
    pi.sendMessage(
      {
        customType: "cosmos-notice",
        content: safeText,
        display: true,
        excludeFromContext: true,
      },
      { triggerTurn: false },
    );
    return;
  }
  ctx.ui?.notify?.(safeText, "info");
}

export async function showDetailCard<TAction extends string = never>(
  ctx: CosmosCommandContextLike,
  opts: DetailCardOptions<TAction>,
): Promise<"accept" | "back" | TAction> {
  const acceptLabel = opts.acceptLabel || undefined;
  const backLabel = opts.backLabel ?? "Back";
  const ui = ctx.ui;
  const safeTitle = cleanOneLine(stripTerminalEscapes(opts.title), "Details", MAX_LABEL_CHARS);
  const safeLines = opts.lines.map((line) => sanitizeForDisplay(stripTerminalEscapes(line)));
  const bodyLines =
    safeLines.length > 0 && cleanOneLine(safeLines[0], "", MAX_LABEL_CHARS) === safeTitle
      ? safeLines.slice(1)
      : safeLines;

  if (typeof ui?.select === "function") {
    const usedLabels = new Set<string>([backLabel]);
    if (acceptLabel !== undefined) usedLabels.add(acceptLabel);
    const extraByLabel = new Map<string, TAction>();
    const extraLabels: string[] = [];
    for (const item of opts.extraActions ?? []) {
      let label = item.label;
      if (usedLabels.has(label)) {
        let suffix = 2;
        while (usedLabels.has(`${item.label} (#${suffix})`)) suffix += 1;
        label = `${item.label} (#${suffix})`;
      }
      usedLabels.add(label);
      extraByLabel.set(label, item.value);
      extraLabels.push(label);
    }
    const choices = [
      ...(acceptLabel !== undefined ? [acceptLabel] : []),
      ...extraLabels,
      backLabel,
    ];
    const picked = await ui.select(
      [safeTitle, "", ...bodyLines].join("\n"),
      choices,
      opts.signal ? { signal: opts.signal } : undefined,
    );
    if (acceptLabel !== undefined && picked === acceptLabel) return "accept";
    if (picked !== undefined) {
      const matched = extraByLabel.get(picked);
      if (matched !== undefined) return matched;
    }
    return "back";
  }

  ui?.notify?.([safeTitle, ...bodyLines].join("\n"), "info");
  return "back";
}

export interface PromptSingleLineInputOptions {
  readonly placeholder?: string;
  readonly signal?: AbortSignal;
  readonly required?: boolean;
  readonly maxLength?: number;
  readonly displayName?: boolean;
  readonly fieldName?: string;
  readonly treatBlankAsCancel?: boolean;
}

/**
 * Parses tag edits from either a JSON string-map object (when trimmed input starts with `{`)
 * or newline-delimited `key=value` lines (rejecting duplicate keys and malformed lines), then
 * validates via {@link validateTagRecord}. Blank input returns `{}`.
 */
export function parseTagsInput(raw: string): Record<string, string> {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return {};
  const candidate = Object.create(null) as Record<string, string>;
  if (trimmed.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error("Invalid tags JSON object.");
    }
    if (!isPlainObject(parsed)) {
      throw new Error("Tags JSON must be an object.");
    }
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v !== "string") {
        throw new Error(`Tag "${cleanOneLine(k, "", 40)}" value must be a string.`);
      }
      candidate[k] = v.trim();
    }
    return validateTagRecord(candidate, "tags", "tui");
  }
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const eqIdx = line.indexOf("=");
    if (eqIdx <= 0) {
      throw new Error(`Invalid tag line "${cleanOneLine(line, "", 60)}": expected key=value.`);
    }
    const key = line.slice(0, eqIdx).trim();
    if (Object.hasOwn(candidate, key)) {
      throw new Error(`Duplicate tag key "${cleanOneLine(key, "", 40)}".`);
    }
    candidate[key] = line.slice(eqIdx + 1).trim();
  }
  return validateTagRecord(candidate, "tags", "tui");
}

/** Formats a tag map as sanitized `key=value` pairs, or `"(none)"` when absent/empty. */
export function formatTagsSummary(tags: Readonly<Record<string, string>> | undefined): string {
  if (!tags) return "(none)";
  const entries = Object.entries(tags);
  if (entries.length === 0) return "(none)";
  return entries.map(([k, v]) => `${cleanOneLine(k)}=${cleanOneLine(v)}`).join(", ");
}

export async function promptSingleLineInput(
  ctx: CosmosCommandContextLike,
  title: string,
  opts: PromptSingleLineInputOptions = {},
): Promise<string | undefined> {
  const res = await promptValidatedLineRaw(ctx, title, opts);
  if (res.cancelled) return undefined;
  if (opts.treatBlankAsCancel && res.value.trim().length === 0) return undefined;
  if (opts.required || opts.maxLength !== undefined || opts.displayName) {
    return validateSingleLineInput(res.value, opts.fieldName ?? res.safeTitle, {
      ...(opts.required ? { required: true } : {}),
      ...(opts.maxLength !== undefined ? { maxLength: opts.maxLength } : {}),
      ...(opts.displayName ? { displayName: true } : {}),
    });
  }
  return res.value.trim();
}

export type PromptLineOutcome<T> =
  { readonly cancelled: true } | { readonly cancelled: false; readonly value: T };

export interface PromptValidatedLineInputOptions {
  readonly placeholder?: string;
  readonly signal?: AbortSignal;
  readonly fieldName?: string;
  readonly maxLength?: number;
  readonly displayName?: boolean;
  readonly id?: boolean;
  readonly validate?: boolean;
  readonly blankAsEmpty?: boolean;
}

function validatePromptLineValue(
  raw: string,
  fieldName: string,
  opts: PromptValidatedLineInputOptions,
): string {
  if (opts.validate === false) return raw.trim();
  if (opts.id) return validateRequiredId(raw, fieldName);
  return validateSingleLineInput(raw, fieldName, {
    required: true,
    ...(opts.maxLength !== undefined ? { maxLength: opts.maxLength } : {}),
    ...(opts.displayName ? { displayName: true } : {}),
  });
}

async function promptValidatedLineRaw(
  ctx: CosmosCommandContextLike,
  title: string,
  opts: PromptValidatedLineInputOptions,
): Promise<
  | { readonly cancelled: true }
  | { readonly cancelled: false; readonly value: string; readonly safeTitle: string }
> {
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("This action requires interactive input support.", "warning");
    return { cancelled: true };
  }
  const safeTitle = cleanOneLine(stripTerminalEscapes(title), "Enter value", MAX_LABEL_CHARS);
  const safePlaceholder =
    opts.placeholder !== undefined
      ? cleanOneLine(stripTerminalEscapes(opts.placeholder), "", MAX_LABEL_CHARS)
      : undefined;
  const raw = await ctx.ui.input(
    safeTitle,
    safePlaceholder,
    opts.signal ? { signal: opts.signal } : undefined,
  );
  if (raw === undefined || opts.signal?.aborted) return { cancelled: true };
  return { cancelled: false, value: raw, safeTitle };
}

export async function promptOptionalLineInput(
  ctx: CosmosCommandContextLike,
  title: string,
  opts: PromptValidatedLineInputOptions = {},
): Promise<PromptLineOutcome<string | undefined>> {
  const res = await promptValidatedLineRaw(ctx, title, opts);
  if (res.cancelled) return res;
  if (res.value.trim().length === 0) {
    return { cancelled: false, value: opts.blankAsEmpty ? "" : undefined };
  }
  try {
    return {
      cancelled: false,
      value: validatePromptLineValue(res.value, opts.fieldName ?? res.safeTitle, opts),
    };
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return { cancelled: true };
  }
}

export async function promptRequiredLineInput(
  ctx: CosmosCommandContextLike,
  title: string,
  opts: Omit<PromptValidatedLineInputOptions, "blankAsEmpty"> = {},
): Promise<string | undefined> {
  const res = await promptValidatedLineRaw(ctx, title, opts);
  if (res.cancelled) return undefined;
  try {
    return validatePromptLineValue(res.value, opts.fieldName ?? res.safeTitle, opts);
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
}

export type StructuredEditorResult =
  | { readonly kind: "unavailable" }
  | { readonly kind: "cancelled" }
  | { readonly kind: "unchanged" }
  | { readonly kind: "value"; readonly value: string };

export interface PromptStructuredEditorOptions {
  readonly blankIsUnchanged?: boolean;
  readonly promptStyle?: boolean;
}

/** Opens ctx.ui.editor with a control-stripped prefill and never falls back to ctx.ui.input. */
export async function promptStructuredEditor(
  ctx: CosmosCommandContextLike,
  title: string,
  prefill: string,
  opSignal: AbortSignal,
  opts: PromptStructuredEditorOptions = {},
): Promise<StructuredEditorResult> {
  if (typeof ctx.ui?.editor !== "function") {
    ctx.ui?.notify?.(NO_EDITOR_WARNING, "warning");
    return { kind: "unavailable" };
  }
  const safeTitle = cleanOneLine(stripTerminalEscapes(title), "Edit content", MAX_LABEL_CHARS);
  const safePrefill = stripControlChars(stripTerminalEscapes(prefill));
  const raw = opts.promptStyle
    ? await ctx.ui.editor(safeTitle, safePrefill, { signal: opSignal }, { promptStyle: true })
    : await ctx.ui.editor(safeTitle, safePrefill, { signal: opSignal });
  if (raw === undefined || opSignal.aborted) return { kind: "cancelled" };
  const isBlank = raw.trim().length === 0;
  if (raw === safePrefill || (isBlank && (opts.blankIsUnchanged || prefill === ""))) {
    return { kind: "unchanged" };
  }
  return { kind: "value", value: raw };
}

export interface PromptTextContentOptions {
  readonly inputPlaceholder?: string;
  readonly blankKeepsPrefill?: boolean;
}

export async function promptTextContent(
  ctx: CosmosCommandContextLike,
  title: string,
  prefill: string,
  opSignal: AbortSignal,
  options?: PromptTextContentOptions,
): Promise<string | undefined> {
  const safeTitle = cleanOneLine(stripTerminalEscapes(title), "Edit content", MAX_LABEL_CHARS);
  if (typeof ctx.ui?.editor === "function") {
    const safePrefill = stripControlChars(stripTerminalEscapes(prefill));
    const raw = await ctx.ui.editor(
      safeTitle,
      safePrefill,
      { signal: opSignal },
      { promptStyle: true },
    );
    if (raw === undefined || opSignal.aborted) return raw;
    return raw === safePrefill ? prefill : raw;
  }
  if (typeof ctx.ui?.input === "function") {
    const rawPlaceholder =
      options?.inputPlaceholder ?? (prefill.length > 0 ? prefill.slice(0, 80) : "Enter content…");
    const safePlaceholder = cleanOneLine(
      stripTerminalEscapes(rawPlaceholder),
      "Enter content…",
      MAX_LABEL_CHARS,
    );
    const raw = await ctx.ui.input(safeTitle, safePlaceholder, { signal: opSignal });
    if (raw === undefined || opSignal.aborted) return raw;
    if (options?.blankKeepsPrefill && prefill.length > 0 && raw.trim().length === 0) return prefill;
    return raw;
  }
  ctx.ui?.notify?.("This action requires interactive editor or input support.", "warning");
  return undefined;
}

/**
 * Reads a non-symlink regular file as strict UTF-8 up to `maxBytes` bytes relative to `ctx.cwd` (or `process.cwd()`).
 * Rejects aborted signals, empty/NUL-bearing paths, and files exceeding `maxBytes`.
 */
export async function readBoundedUtf8File(
  filePath: string,
  maxBytes: number,
  ctx?: { cwd?: string },
  signal?: AbortSignal,
): Promise<{ readonly text: string; readonly resolvedPath: string }> {
  if (signal?.aborted) {
    throw new Error("File read cancelled (signal aborted).");
  }
  if (filePath.length === 0 || filePath.includes("\0")) {
    throw new Error("Invalid file path: must be non-empty without NUL bytes.");
  }
  const resolvedPath = path.resolve(ctx?.cwd ?? process.cwd(), filePath);
  const flags = fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK;
  let handle: FileHandle | undefined;
  let buf: Buffer | undefined;
  let safeReadErrorCode: string;
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- intentional user-selected path opened with O_RDONLY|O_NOFOLLOW|O_NONBLOCK and verified via fstat().isFile()
    handle = await open(resolvedPath, flags);
    const stat = await handle.stat();
    if (!stat.isFile()) {
      throw new Error("File path must refer to a regular file.");
    }
    if (stat.size <= 0 || stat.size > maxBytes) {
      throw new Error(`File must be between 1 and ${maxBytes} bytes.`);
    }
    buf = Buffer.alloc(maxBytes + 1);
    let totalRead = 0;
    while (totalRead < buf.length) {
      if (signal?.aborted) {
        throw new Error("File read cancelled (signal aborted).");
      }
      const { bytesRead } = await handle.read(buf, totalRead, buf.length - totalRead, totalRead);
      if (bytesRead === 0) break;
      totalRead += bytesRead;
    }
    if (totalRead <= 0 || totalRead > maxBytes) {
      throw new Error(`File must be between 1 and ${maxBytes} bytes.`);
    }
    try {
      return { text: UTF8_FATAL_DECODER.decode(buf.subarray(0, totalRead)), resolvedPath };
    } catch {
      throw new Error("File must contain valid UTF-8 text.");
    }
  } catch (err) {
    if (err instanceof Error && !("code" in err)) throw err;
    safeReadErrorCode = getSafeFsErrorCode(err, "read error");
  } finally {
    buf?.fill(0);
    await handle?.close().catch(() => {});
  }
  throw new Error(`Failed to read file (${safeReadErrorCode}).`);
}

/** Discriminated result of {@link runUiMutation}: executed, user-cancelled, or blocked/failed. */
export type RunUiMutationOutcome<TResult> =
  | { readonly executed: true; readonly result: TResult }
  | { readonly executed: false; readonly cancelled: true; readonly reason: string }
  | { readonly executed: false; readonly cancelled: false; readonly reason: string };

/** Options controlling precondition checks, confirmation, dispatch locking, and presentation in {@link runUiMutation}. */
export interface RunUiMutationOptions<TInput, TResult, TApplied = TResult> {
  readonly spec:
    CosmosMutationSpec<TInput, TResult, TApplied> | TuiOnlyMutationSpec<TInput, TResult, TApplied>;
  readonly input: TInput;
  readonly deps: CosmosUiFlowDeps;
  readonly ctx: CosmosCommandContextLike;
  readonly opSignal: AbortSignal;
  readonly transport?: CosmosTransport;
  readonly settings?: CosmosSettings;
  readonly gateToolName?: string;
  readonly requireEphemeralDisplay?: boolean;
  readonly acquireDispatch?: () =>
    | { readonly ok: true; readonly signal: AbortSignal }
    | { readonly ok: false; readonly reason: string };
  readonly onProgress?: (message: string) => void;
  readonly presentResult?: (args: {
    readonly result: TResult;
    readonly input: TInput;
    readonly ctx: CosmosCommandContextLike;
    readonly settings: CosmosSettings;
    readonly transport: CosmosTransport;
    readonly opSignal: AbortSignal;
  }) => Promise<void> | void;
  readonly notifyMessage?: (result: TResult, input: TInput) => string | undefined;
}

type UiMutationPhase = "prepare" | "dispatch" | "afterApplied" | "present";

async function executePreparedUiMutation<TResult, TApplied>(
  prepared: PreparedCosmosMutation<TResult, TApplied>,
  freshSettings: CosmosSettings,
  opSignal: AbortSignal,
  setPhase: (phase: UiMutationPhase) => void,
): Promise<TResult> {
  setPhase("dispatch");
  if (prepared.afterApplied !== undefined) {
    const applied = await prepared.dispatch(freshSettings, opSignal);
    setPhase("afterApplied");
    return prepared.afterApplied(applied, freshSettings, opSignal);
  }
  return prepared.dispatch(freshSettings, opSignal);
}

function formatUiMutationError(
  err: unknown,
  channel: "shared" | "tui-secret",
  phase: UiMutationPhase,
  actionLabel: string,
  ambiguousNote: string,
): { readonly message: string; readonly level: "warning" | "error" } {
  if (channel === "tui-secret") {
    if (phase === "prepare") {
      return {
        message: `${actionLabel} could not be prepared (error details suppressed to protect secret values).`,
        level: "error",
      };
    }
    if (phase === "afterApplied" || phase === "present") {
      return {
        message: `${actionLabel} applied, but follow-up failed (error details suppressed to protect secret values).`,
        level: "error",
      };
    }
    const status =
      err instanceof CosmosApiError && err.notDispatched === true
        ? "was not dispatched (not applied)"
        : isExplicitRejectionError(err)
          ? "was rejected by Cosmos (not applied)"
          : "was not confirmed and may have taken effect";
    return {
      message: `${actionLabel} ${status} (error details suppressed to protect secret values).`,
      level: "error",
    };
  }
  if (phase === "prepare") {
    return {
      message: `${actionLabel} could not be prepared: ${sanitizeCosmosErrorMessage(err)}`,
      level: "error",
    };
  }
  if (phase === "afterApplied" || phase === "present") {
    return { message: formatFollowUpError(err, actionLabel), level: "error" };
  }
  if (
    err instanceof CosmosApiError &&
    err.status === 400 &&
    err.message === COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG
  ) {
    return { message: COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG, level: "warning" };
  }
  return { message: formatMutationError(err, actionLabel, ambiguousNote), level: "error" };
}

function checkUiMutationPreconditions<TInput, TResult, TApplied>(
  opts: RunUiMutationOptions<TInput, TResult, TApplied>,
  settings: CosmosSettings,
  stage: "early" | "recheck",
): string | null {
  if (opts.requireEphemeralDisplay && !hasEphemeralSecretDisplay(opts.ctx)) {
    return stage === "early"
      ? `Blocked ${opts.spec.actionLabel}: requires interactive ephemeral secret display (ctx.ui.custom).`
      : `Blocked ${opts.spec.actionLabel}: ephemeral secret display (ctx.ui.custom) became unavailable before dispatch.`;
  }
  if (opts.gateToolName) {
    const block = checkCosmosToolCall(opts.gateToolName, opts.ctx, settings);
    if (block) return block.reason;
  }
  return null;
}

async function presentUiMutationResult<TInput, TResult, TApplied>(
  opts: RunUiMutationOptions<TInput, TResult, TApplied>,
  result: TResult,
  freshSettings: CosmosSettings,
  transport: CosmosTransport,
  dispatchSignal: AbortSignal,
): Promise<void> {
  if (opts.presentResult) {
    await opts.presentResult({
      result,
      input: opts.input,
      ctx: opts.ctx,
      settings: freshSettings,
      transport,
      opSignal: dispatchSignal,
    });
    return;
  }
  if (opts.notifyMessage) {
    const msg = opts.notifyMessage(result, opts.input);
    if (msg && !dispatchSignal.aborted) {
      opts.ctx.ui?.notify?.(sanitizeForDisplay(stripTerminalEscapes(msg)), "info");
    }
  }
}

/**
 * Executes a guarded TUI-only mutation flow across precondition check, prepare, confirmation,
 * transport apply, and notification phases.
 */
export async function runUiMutation<TInput, TResult, TApplied = TResult>(
  opts: RunUiMutationOptions<TInput, TResult, TApplied>,
): Promise<RunUiMutationOutcome<TResult>> {
  const { spec, ctx, deps, opSignal } = opts;
  const earlyReason = checkUiMutationPreconditions(
    opts,
    opts.settings ?? deps.loadSettings(ctx),
    "early",
  );
  if (earlyReason) {
    ctx.ui?.notify?.(earlyReason, "warning");
    return { executed: false, cancelled: false, reason: earlyReason };
  }
  let phase: UiMutationPhase = "prepare";
  let ambiguousNote = "outcome could not be confirmed; refresh before retrying";
  try {
    const outcome = await runGuardedTuiOnlyMutation<
      | { readonly blocked: true; readonly reason: string }
      | {
          readonly blocked: false;
          readonly result: TResult;
          readonly freshSettings: CosmosSettings;
          readonly transport: CosmosTransport;
          readonly dispatchSignal: AbortSignal;
        },
      {
        readonly prepared: PreparedCosmosMutation<TResult, TApplied>;
        readonly transport: CosmosTransport;
      }
    >({
      action: spec.actionLabel,
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      prepare: async () => {
        const settings = opts.settings ?? deps.loadSettings(ctx);
        const transport = opts.transport ?? (await deps.getTransport(ctx, settings));
        if (opSignal.aborted)
          return { cancelled: true, reason: `${spec.actionLabel} cancelled (signal aborted).` };
        const prep = await spec.prepare({
          input: opts.input,
          transport,
          settings,
          signal: opSignal,
          onProgress: opts.onProgress,
        });
        if (!prep.ok) return { cancelled: true, reason: prep.reason };
        ambiguousNote = prep.prepared.ambiguousNote;
        return { prepared: prep.prepared, transport };
      },
      buildPrompt: ({ prepared }) => renderActionApprovalPromptInput(prepared.prompt),
      execute: async ({ prepared, transport }) => {
        const freshSettings = deps.loadSettings(ctx);
        const recheckReason = checkUiMutationPreconditions(opts, freshSettings, "recheck");
        if (recheckReason) return { blocked: true as const, reason: recheckReason };
        const dispatchLease = opts.acquireDispatch?.();
        if (dispatchLease && !dispatchLease.ok) {
          return { blocked: true as const, reason: dispatchLease.reason };
        }
        const dispatchSignal = dispatchLease ? dispatchLease.signal : opSignal;
        const result = await executePreparedUiMutation(
          prepared,
          freshSettings,
          dispatchSignal,
          (next) => {
            phase = next;
          },
        );
        return { blocked: false as const, result, freshSettings, transport, dispatchSignal };
      },
    });
    if (!outcome.ok) {
      const cancelled = "cancelled" in outcome;
      if (!(cancelled && opSignal.aborted)) ctx.ui?.notify?.(outcome.reason, "info");
      return { executed: false, cancelled, reason: outcome.reason };
    }
    if (outcome.value.blocked) {
      ctx.ui?.notify?.(outcome.value.reason, "warning");
      return { executed: false, cancelled: false, reason: outcome.value.reason };
    }
    phase = "present";
    await presentUiMutationResult(
      opts,
      outcome.value.result,
      outcome.value.freshSettings,
      outcome.value.transport,
      outcome.value.dispatchSignal,
    );
    return { executed: true, result: outcome.value.result };
  } catch (err) {
    if (opSignal.aborted && phase === "prepare") {
      return {
        executed: false,
        cancelled: true,
        reason: `${spec.actionLabel} cancelled (signal aborted).`,
      };
    }
    const formatted = formatUiMutationError(
      err,
      spec.channel,
      phase,
      spec.actionLabel,
      ambiguousNote,
    );
    ctx.ui?.notify?.(formatted.message, formatted.level);
    return { executed: false, cancelled: false, reason: formatted.message };
  }
}

export async function runDirectUiAction<T>(opts: {
  readonly actionLabel: string;
  readonly ambiguousNote: string;
  readonly ctx: CosmosCommandContextLike;
  readonly opSignal: AbortSignal;
  readonly run: () => Promise<T>;
}): Promise<
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly cancelled: boolean; readonly reason: string }
> {
  if (opts.opSignal.aborted) {
    return {
      ok: false,
      cancelled: true,
      reason: `${opts.actionLabel} cancelled (signal aborted).`,
    };
  }
  try {
    return { ok: true, value: await opts.run() };
  } catch (err) {
    const reason = formatMutationError(err, opts.actionLabel, opts.ambiguousNote);
    opts.ctx.ui?.notify?.(reason, "error");
    return { ok: false, cancelled: false, reason };
  }
}

export interface PreparedMaskedEnvVar {
  name: string;
  value: string;
}

export async function promptMaskedEnvVarUpsert(
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
  opts?: { readonly nameTitle?: string; readonly namePlaceholder?: string },
): Promise<MutationPrepareOutcome<PreparedMaskedEnvVar>> {
  const rawName = await promptSingleLineInput(ctx, opts?.nameTitle ?? "Environment variable name", {
    placeholder: opts?.namePlaceholder ?? "MY_ENV_VAR",
    signal: opSignal,
    treatBlankAsCancel: true,
  });
  if (rawName === undefined || opSignal.aborted) {
    return cancelledMutation("Cancelled.");
  }
  const name = rawName.trim();
  if (name.length === 0 || name.length > MAX_ENV_VAR_NAME_CHARS || !ENV_VAR_NAME_RE.test(name)) {
    return cancelledMutation(
      `Invalid environment variable name: must match ${ENV_VAR_NAME_RE.source} and be <= ${MAX_ENV_VAR_NAME_CHARS} chars.`,
    );
  }
  const secretRes = await requestMaskedSecretInput(
    ctx,
    `Secret value for ${name} (masked)`,
    undefined,
    opSignal,
  );
  if (!secretRes.ok) {
    return cancelledMutation(secretRes.reason);
  }
  const trimmedSecret = secretRes.value.trim();
  if (trimmedSecret === REDACTED_VALUE || REDACTION_MARKER_RE.test(trimmedSecret)) {
    return cancelledMutation("Rejected placeholder secret value (cannot store redaction marker).");
  }
  return preparedMutation({ name, value: secretRes.value });
}

export interface CosmosLinkInspectorDeps {
  loadSettings: (ctx?: CosmosCommandContextLike) => CosmosSettings;
  getTransport: (
    ctx: CosmosCommandContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>;
}

export interface LinkInspectionCard {
  title: string;
  lines: string[];
}

/** Runs a read-only `cosmos:` link inspection in an interactive UI and displays the resulting detail card. */
export async function runLinkInspection(
  ctx: CosmosCommandContextLike,
  deps: CosmosLinkInspectorDeps,
  opSignal: AbortSignal,
  noun: string,
  load: (transport: CosmosTransport) => Promise<LinkInspectionCard | undefined>,
): Promise<void> {
  if (!ctx.hasUI) {
    ctx.ui?.notify?.(`Inspecting ${noun} requires an interactive UI.`, "info");
    return;
  }
  try {
    if (opSignal.aborted) return;
    const settings = deps.loadSettings(ctx);
    const transport = await deps.getTransport(ctx, settings);
    if (opSignal.aborted) return;
    const card = await load(transport);
    if (!card || opSignal.aborted) return;
    await showDetailCard(ctx, {
      title: neutralizeUntrustedMarkers(scrubSecretStrings(card.title)),
      lines: card.lines,
      backLabel: "Close",
      signal: opSignal,
    });
  } catch (err) {
    if (opSignal.aborted) return;
    const msg =
      err instanceof CosmosApiError && err.remoteDetail
        ? formatErrorMessage(err)
        : sanitizeCosmosErrorMessage(err);
    ctx.ui?.notify?.(`Cosmos error: ${msg}`, "error");
  }
}

/** Returns `true` when running in an interactive TUI main session supporting `ctx.ui.custom`. */
export function hasEphemeralSecretDisplay(ctx: CosmosExtensionContextLike | undefined): boolean {
  return isInteractiveTuiMainSession(ctx) && typeof ctx?.ui?.custom === "function";
}

/** Result of {@link requestMaskedSecretInput}: captured secret value or refusal/cancel reason. */
export type MaskedSecretInputOutcome = { ok: true; value: string } | { ok: false; reason: string };

/** Collects a masked secret in an interactive TUI main session without falling back to unmasked input. */
export async function requestMaskedSecretInput(
  ctx: CosmosCommandContextLike | undefined,
  title: string,
  placeholder?: string,
  signal?: AbortSignal,
): Promise<MaskedSecretInputOutcome> {
  if (!isInteractiveTuiMainSession(ctx)) {
    return {
      ok: false,
      reason: "Blocked secret input: requires an interactive TUI main session.",
    };
  }
  if (typeof ctx?.ui?.input !== "function") {
    return {
      ok: false,
      reason: "Blocked secret input: interactive masked ctx.ui.input is unavailable.",
    };
  }
  if (signal?.aborted) {
    return { ok: false, reason: "Secret input cancelled (signal aborted)." };
  }
  const safePlaceholder =
    placeholder !== undefined
      ? cleanOneLine(stripTerminalEscapes(placeholder), "", MAX_LABEL_CHARS)
      : undefined;
  const raw = await ctx.ui.input(
    cleanOneLine(stripTerminalEscapes(title), "Enter secret", MAX_LABEL_CHARS),
    safePlaceholder,
    { ...(signal ? { signal } : {}), secret: true },
  );
  if (signal?.aborted) {
    return { ok: false, reason: "Secret input cancelled (signal aborted)." };
  }
  if (raw === undefined) {
    return { ok: false, reason: "Secret input cancelled." };
  }
  if (raw.trim().length === 0) {
    return { ok: false, reason: "Secret input cancelled (empty value)." };
  }
  return { ok: true, value: raw };
}

/** Options for {@link showEphemeralSecretOnce}; when `exportPath` is set, creates the file exclusively at mode `0600` (`O_CREAT|O_EXCL|O_NOFOLLOW`). */
export interface ShowEphemeralSecretOnceOptions {
  title: string;
  secret: string;
  label?: string;
  exportPath?: string;
  signal?: AbortSignal;
}

/** Result of {@link showEphemeralSecretOnce}: whether the secret was shown/exported or why it was refused. */
export type ShowEphemeralSecretOnceOutcome =
  { shown: true; exportedPath?: string } | { shown: false; reason: string };

async function writeSecretAtomic0600(
  exportPath: string,
  secret: string,
): Promise<string | undefined> {
  if (exportPath.length === 0 || exportPath.includes("\0")) {
    return "Invalid exportPath: must be a non-empty path without NUL bytes.";
  }
  const flags =
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW;
  let handle: FileHandle | undefined;
  let createdFile = false;
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- intentional user-selected exportPath opened with O_CREAT|O_EXCL|O_NOFOLLOW at 0600
    handle = await open(exportPath, flags, 0o600);
    createdFile = true;
    await handle.writeFile(secret, { encoding: "utf8" });
    await handle.close();
    handle = undefined;
    return undefined;
  } catch (err) {
    if (handle) {
      await handle.close().catch(() => {});
    }
    if (createdFile) {
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- cleans up the exact file created by O_CREAT|O_EXCL above
      await unlink(exportPath).catch(() => {});
    }
    return `Failed to export secret atomically (${getSafeFsErrorCode(err, "write error")}).`;
  }
}

const SECRET_MODAL_NOTICE =
  "Shown once — copy now. This value is never written to chat history or session entries.";
const SECRET_ESCAPE_NOTE =
  "Escaped: \\\\ for backslash, \\n/\\r/\\t/\\xHH/\\u{...} for non-printable chars.";
const KITTY_MOD_SUFFIXES: ReadonlySet<string> = new Set([
  "",
  ";1",
  ";65",
  ";129",
  ";193",
  ";1:1",
  ";65:1",
  ";129:1",
  ";193:1",
]);
const CSI_MOD_PREFIXES: ReadonlySet<string> = new Set([
  "",
  "1;1",
  "1;65",
  "1;129",
  "1;193",
  "1;1:1",
  "1;65:1",
  "1;129:1",
  "1;193:1",
]);

function matchesEscSuffix(data: string, codes: readonly string[], final: string): boolean {
  if (!data.startsWith("\x1b[") || !data.endsWith(final)) return false;
  const body = data.slice(2, -final.length);
  return codes.some(
    (code) => body.startsWith(code) && KITTY_MOD_SUFFIXES.has(body.slice(code.length)),
  );
}

function matchesCsiArrow(data: string, finals: readonly string[]): boolean {
  if (!data.startsWith("\x1b[") || data.length < 3) return false;
  return finals.includes(data.slice(-1)) && CSI_MOD_PREFIXES.has(data.slice(2, -1));
}

function isSecretModalCloseKey(data: string): boolean {
  return (
    data === "\r" || data === "\n" || data === "\x1b" || matchesEscSuffix(data, ["13", "27"], "u")
  );
}

function isSecretModalNextPageKey(data: string): boolean {
  return (
    data === "n" ||
    data === "N" ||
    data === " " ||
    matchesEscSuffix(data, ["6"], "~") ||
    matchesCsiArrow(data, ["B", "C"]) ||
    matchesEscSuffix(data, ["110", "78", "32"], "u")
  );
}

function isSecretModalPrevPageKey(data: string): boolean {
  return (
    data === "p" ||
    data === "P" ||
    matchesEscSuffix(data, ["5"], "~") ||
    matchesCsiArrow(data, ["A", "D"]) ||
    matchesEscSuffix(data, ["112", "80"], "u")
  );
}

function escapeNonPrintableAscii(secret: string): { text: string; wasEscaped: boolean } {
  let needsEscape = false;
  for (const ch of secret) {
    const code = ch.codePointAt(0) ?? 0;
    if (code < 0x20 || code > 0x7e) {
      needsEscape = true;
      break;
    }
  }
  if (!needsEscape) {
    return { text: secret, wasEscaped: false };
  }
  let out = "";
  for (const ch of secret) {
    const code = ch.codePointAt(0) ?? 0;
    if (ch === "\\") out += "\\\\";
    else if (code >= 0x20 && code <= 0x7e) out += ch;
    else if (code === 0x0a) out += "\\n";
    else if (code === 0x0d) out += "\\r";
    else if (code === 0x09) out += "\\t";
    else if (code <= 0xff) out += `\\x${code.toString(16).padStart(2, "0")}`;
    else out += `\\u{${code.toString(16)}}`;
  }
  return { text: out, wasEscaped: true };
}

function wrapHardAscii(text: string, width: number): string[] {
  const rowWidth = Math.max(1, Math.floor(width) || 80);
  if (text.length === 0) return [""];
  const rows: string[] = [];
  for (let i = 0; i < text.length; i += rowWidth) {
    rows.push(text.slice(i, i + rowWidth));
  }
  return rows;
}

function buildEphemeralSecretPageLayout(params: {
  readonly escapedSecret: string;
  readonly width: number;
  readonly rawRows: number | undefined;
  readonly safeTitle: string;
  readonly safeLabel: string;
  readonly exportError: string | undefined;
  readonly wasEscaped: boolean;
  readonly pageIndex: number;
}): { readonly rows: string[]; readonly pageIndex: number; readonly maxPage: number } {
  const terminalRows =
    typeof params.rawRows === "number" && Number.isFinite(params.rawRows) && params.rawRows > 0
      ? Math.floor(params.rawRows)
      : 24;
  const wrappedLines = wrapHardAscii(params.escapedSecret, params.width);

  // Supported minimum viewport is 20 columns x 3 rows; lower dropRank values are discarded first.
  const headerCandidates: Array<{ text: string; dropRank: number }> = [
    { text: params.safeTitle, dropRank: 3 },
    { text: SECRET_MODAL_NOTICE, dropRank: 1 },
    ...(params.exportError ? [{ text: `Warning: ${params.exportError}`, dropRank: 4 }] : []),
    ...(params.wasEscaped ? [{ text: SECRET_ESCAPE_NOTE, dropRank: 5 }] : []),
    { text: `${params.safeLabel}:`, dropRank: 2 },
  ];

  const singlePageCapacity = terminalRows - headerCandidates.length - 1;
  const needsPaging = wrappedLines.length > Math.max(1, singlePageCapacity);
  const reservedFooterRows = needsPaging && terminalRows >= 4 ? 2 : 1;
  const maxHeaderRows = Math.max(0, terminalRows - reservedFooterRows - 1);

  const dropped = new Set<number>();
  for (const rank of [1, 2, 3, 4, 5]) {
    if (headerCandidates.length - dropped.size <= maxHeaderRows) break;
    const idx = headerCandidates.findIndex((item) => item.dropRank === rank);
    if (idx >= 0) dropped.add(idx);
  }
  const headerRows = headerCandidates
    .filter((_, idx) => !dropped.has(idx))
    .map((item) => item.text);

  const linesPerPage = Math.max(1, terminalRows - headerRows.length - reservedFooterRows);
  const pageCount = Math.max(1, Math.ceil(wrappedLines.length / linesPerPage));
  const maxPage = pageCount - 1;
  const pageIndex = Math.min(Math.max(0, params.pageIndex), maxPage);
  const start = pageIndex * linesPerPage;
  const pageRows = wrappedLines.slice(start, start + linesPerPage);

  const footerRows =
    pageCount > 1
      ? reservedFooterRows >= 2
        ? [
            `Part ${pageIndex + 1} of ${pageCount}`,
            "Esc close · n/p page · also Enter, PgUp/PgDn, arrows",
          ]
        : [`${pageIndex + 1}/${pageCount} n/p Esc close`]
      : ["Press Enter or Esc to close."];

  return { rows: [...headerRows, ...pageRows, ...footerRows], pageIndex, maxPage };
}

/**
 * Displays a newly issued secret once via `ctx.ui.custom` or exports it via exclusive file creation at mode `0600` (`O_CREAT|O_EXCL|O_NOFOLLOW`).
 * Requires an interactive TUI main session and never accepts `pi`.
 */
export async function showEphemeralSecretOnce(
  ctx: CosmosExtensionContextLike | undefined,
  opts: ShowEphemeralSecretOnceOptions,
): Promise<ShowEphemeralSecretOnceOutcome> {
  const gate = assertInteractiveTuiMainSession(ctx, "Cosmos secret display");
  if (!gate.ok) {
    return { shown: false, reason: gate.reason };
  }
  if (opts.signal?.aborted) {
    return { shown: false, reason: "Ephemeral secret display cancelled (signal aborted)." };
  }

  let exportError: string | undefined;
  if (opts.exportPath !== undefined) {
    exportError = await writeSecretAtomic0600(opts.exportPath, opts.secret);
    if (!exportError) {
      return { shown: true, exportedPath: opts.exportPath };
    }
  }

  const custom = ctx?.ui?.custom;
  if (typeof custom !== "function") {
    return {
      shown: false,
      reason: exportError
        ? `${exportError} Interactive ctx.ui.custom is unavailable.`
        : "Blocked ephemeral secret display: neither ctx.ui.custom nor exportPath is available.",
    };
  }

  const safeTitle = cleanOneLine(opts.title, "Secret (shown once)", MAX_LABEL_CHARS);
  const safeLabel = opts.label ? cleanOneLine(opts.label, "Value", MAX_LABEL_CHARS) : "Value";
  let escapedSecret = "";
  let wasEscaped = false;
  {
    const escaped = escapeNonPrintableAscii(opts.secret);
    escapedSecret = escaped.text;
    wasEscaped = escaped.wasEscaped;
  }
  const renderedRows: string[] = [];
  let pageIndex = 0;
  let maxPage = 0;

  try {
    await custom<boolean>(
      (tui, _theme, _keybindings, done) => ({
        render: (width: number) => {
          const layout = buildEphemeralSecretPageLayout({
            escapedSecret,
            width,
            rawRows: tui?.size?.()?.rows,
            safeTitle,
            safeLabel,
            exportError,
            wasEscaped,
            pageIndex,
          });
          maxPage = layout.maxPage;
          pageIndex = layout.pageIndex;
          renderedRows.length = 0;
          renderedRows.push(...layout.rows);
          return renderedRows;
        },
        dispose: () => {
          renderedRows.length = 0;
        },
        handleInput: (data: string) => {
          if (isSecretModalCloseKey(data)) {
            done(true);
          } else if (isSecretModalNextPageKey(data)) {
            pageIndex = Math.min(maxPage, pageIndex + 1);
          } else if (isSecretModalPrevPageKey(data)) {
            pageIndex = Math.max(0, pageIndex - 1);
          }
        },
      }),
      { overlay: true, ...(opts.signal ? { signal: opts.signal } : {}) },
    );
  } catch {
    const detail = opts.signal?.aborted
      ? "Ephemeral secret display cancelled (signal aborted)."
      : "Ephemeral secret display failed.";
    return { shown: false, reason: exportError ? `${exportError} ${detail}` : detail };
  } finally {
    renderedRows.length = 0;
    escapedSecret = "";
  }

  if (opts.signal?.aborted) {
    const msg = "Ephemeral secret display cancelled (signal aborted).";
    return { shown: false, reason: exportError ? `${exportError} ${msg}` : msg };
  }
  return { shown: true };
}
