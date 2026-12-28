// Leaf module: shared Cosmos UI types, pickers, detail cards, footer and display formatting helpers.

import { constants as fsConstants } from "node:fs";
import { open, unlink, type FileHandle } from "node:fs/promises";
import {
  CosmosApiError,
  sanitizeCosmosErrorMessage,
  sanitizeForDisplay,
  scrubSecretStrings,
} from "./client-core.ts";
import {
  cleanOneLine,
  formatExpertTarget,
  neutralizeUntrustedMarkers,
} from "./format.ts";
import {
  assertInteractiveTuiMainSession,
  isInteractiveTuiMainSession,
  type CosmosExtensionContextLike,
  type CosmosExtensionUiLike,
} from "./guards.ts";
import {
  COSMOS_SETTINGS_SCHEMA,
  type CosmosSettingSource,
  type CosmosSettings,
} from "./settings.ts";
import type { CosmosStartAgentContextLike, CosmosSubagentTracker } from "./subagent.ts";
import { formatErrorMessage, validateOptionalId, type CosmosClientLike } from "./tools-shared.ts";
import type {
  CosmosAgentStatus,
  CosmosAttachmentEntry,
  CosmosExpert,
  CosmosResident,
} from "./types.ts";
import type { CosmosShortcutConflict } from "./ux.ts";
import type { DnsLookupAll, HttpsRequestFn } from "./uploads.ts";

export type CosmosAttachmentState = CosmosAttachmentEntry;

export const MAX_LABEL_CHARS = 80;
export const MAX_PICKER_DESCRIPTION_CHARS = 200;
export const MAX_FOOTER_NAME_CHARS = 32;
export const MAX_FOOTER_MODEL_CHARS = 48;
export const MAX_DESCRIPTION_CHARS = 600;
export const DEFAULT_FILTER_THRESHOLD = 10;

const SETTING_KEYS = Object.keys(COSMOS_SETTINGS_SCHEMA) as (keyof CosmosSettings)[];

const SAFE_FS_ERROR_CODES: Readonly<Record<string, true>> = Object.freeze({
  ELOOP: true,
  ENOENT: true,
  EACCES: true,
  EPERM: true,
  EISDIR: true,
  ENOTDIR: true,
  EINVAL: true,
  EMFILE: true,
  ENFILE: true,
  EAGAIN: true,
  EWOULDBLOCK: true,
});

export function getSafeFsErrorCode(err: unknown): string {
  const code = err && typeof err === "object" && "code" in err && typeof err.code === "string"
    ? err.code
    : "";
  return Object.hasOwn(SAFE_FS_ERROR_CODES, code) ? code : "read error";
}

export interface CosmosAutocompleteItemLike {
  value: string;
  label: string;
  description?: string;
}

export interface CosmosDialogOptionsLike {
  signal?: AbortSignal;
  secret?: boolean;
}

export interface CosmosSelectOptionLike {
  label: string;
  description?: string;
}

export interface CosmosSearchItemLike<T> extends CosmosSelectOptionLike {
  value: T;
}

export interface CosmosSearchPageLike<T> {
  items: CosmosSearchItemLike<T>[];
  next?: string;
}

export interface CosmosSearchSourceLike<T> {
  search: (query: string, cursor: string | undefined, signal: AbortSignal) => Promise<CosmosSearchPageLike<T>>;
  direct?: (query: string) => CosmosSearchItemLike<T>[];
  noun?: string;
  placeholder?: string;
  minQueryLength?: number;
  debounceMs?: number;
}

export interface CosmosInteractiveUiLike extends CosmosExtensionUiLike {
  select?: (
    title: string,
    options: Array<string | CosmosSelectOptionLike>,
    dialogOptions?: CosmosDialogOptionsLike,
  ) => Promise<string | undefined>;
  searchSelect?: <T>(
    title: string,
    source: CosmosSearchSourceLike<T>,
    dialogOptions?: CosmosDialogOptionsLike,
  ) => Promise<T | undefined>;
  input?: (
    title: string,
    placeholder?: string,
    dialogOptions?: CosmosDialogOptionsLike,
  ) => Promise<string | undefined>;
  editor?: (
    title: string,
    prefill?: string,
    dialogOptions?: CosmosDialogOptionsLike,
    editorOptions?: { promptStyle?: boolean },
  ) => Promise<string | undefined>;
}

export interface CosmosMessageThemeLike {
  fg?: (color: "accent" | "muted" | "userMessageText", text: string) => string;
  bg?: (color: "userMessageBg", text: string) => string;
}

export interface CosmosCustomMessageLike {
  customType?: string;
  content?: unknown;
  details?: unknown;
}

export interface CosmosRenderedMessageLike {
  render: (width: number) => readonly string[];
  isTranscriptBlockCompact?: () => boolean;
}

export type CosmosMessageRendererLike = (
  message: CosmosCustomMessageLike,
  options: unknown,
  theme: CosmosMessageThemeLike | undefined,
) => CosmosRenderedMessageLike;

export interface CosmosSessionManagerLike {
  getBranch?: () => readonly unknown[];
}

export interface CosmosCommandContextLike extends CosmosExtensionContextLike {
  ui?: CosmosInteractiveUiLike;
  sessionManager?: CosmosSessionManagerLike;
}

export interface CosmosCommandApiLike {
  getSessionName?: () => string | undefined;
  setSessionName?: (name: string) => Promise<void> | void;
  appendEntry?: <T = unknown>(customType: string, data?: T) => void;
  sendMessage?: (
    message: {
      customType: string;
      content: string;
      display: boolean;
      excludeFromContext?: boolean;
      details?: unknown;
    },
    options?: { triggerTurn?: boolean },
  ) => void;
  registerMessageRenderer?: (customType: string, renderer: CosmosMessageRendererLike) => void;
  getShortcutConflict?(shortcut: string): CosmosShortcutConflict | undefined;
}

export interface CosmosInputEventLike {
  type?: "input";
  text: string;
  images?: readonly unknown[];
  source?: "interactive" | "rpc" | "extension";
}

export type CosmosInputResultLike = { handled?: boolean } | undefined;

export interface CosmosUiRuntime {
  sessionId?: string;
  loadSettings?: (ctx?: CosmosExtensionContextLike) => {
    settings: CosmosSettings;
    sources: Record<keyof CosmosSettings, CosmosSettingSource>;
  };
  clientFactory?: (ctx: CosmosExtensionContextLike, settings: CosmosSettings) => Promise<CosmosClientLike>;
  checkAuth?: (ctx: CosmosExtensionContextLike) => Promise<boolean>;
  getAttachment: () => CosmosAttachmentState | null;
  onAttachment: (entry: CosmosAttachmentEntry) => void;
  getSelectedSpaceId?: () => string | undefined;
  setSelectedSpaceId?: (spaceId: string | undefined) => void;
  getLifecycleSignal: () => AbortSignal;
  abortAndRotateLifecycle: (reason?: string) => void;
  getOwnerContext: () => CosmosStartAgentContextLike | undefined;
  getSessionEpoch: () => number;
  subagentTracker?: CosmosSubagentTracker;
  registeredShortcut?: string;
  uploadTransportOptions?: { lookupImpl?: DnsLookupAll; requestImpl?: HttpsRequestFn; timeoutMs?: number };
}

export interface DetailCardOptions {
  title: string;
  lines: readonly string[];
  acceptLabel?: string;
  extraActions?: ReadonlyArray<{ label: string; value: string }>;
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

// Resolves the effective UI Space filter from the per-instance override or configured defaultSpaceId.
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
  const elapsed = elapsedSeconds !== undefined && Number.isFinite(elapsedSeconds)
    ? ` ${Math.max(0, Math.floor(elapsedSeconds))}s`
    : "";
  const parts = [safeAdvisor, ...(safeModel.length > 0 ? [safeModel] : []), `${safeStatus}${elapsed}`];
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

  const workersLine = cfg?.useAllExpertsAsWorkers === true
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

export function formatResidentDetailLines(resident: CosmosResident, expert?: CosmosExpert): string[] {
  const cfg = resident.config;
  const name = cleanOneLine(cfg?.name, "(unnamed)", MAX_LABEL_CHARS);
  const spaceLabel = resident.spaceSummary?.spaceId
    ? `${cleanOneLine(resident.spaceSummary.displayName, resident.spaceSummary.spaceId, 60)} (${cleanOneLine(resident.spaceSummary.spaceId)})`
    : "unknown";
  const boundExpertId = cfg?.expertId;
  const expertLabel = expert
    ? `${cleanOneLine(expert.config?.name || expert.slug || expert.expertId, expert.expertId, 60)} (${cleanOneLine(expert.expertId)})`
    : (boundExpertId ? cleanOneLine(boundExpertId) : "none");
  const lines = [
    `Resident: ${name}`,
    `ID: ${cleanOneLine(resident.residentId)}`,
    `Scope: ${resident.scope}`,
    `Space: ${spaceLabel}`,
    `Bound Expert: ${expertLabel}`,
    `Active Session: ${resident.currentAgentId ? cleanOneLine(resident.currentAgentId) : "idle"}`,
  ];
  if (resident.startedAt) lines.push(`Started At: ${cleanOneLine(resident.startedAt, "", 60)}`);
  if (resident.presenceError) lines.push(`Presence Error: ${cleanOneLine(resident.presenceError, "", MAX_DESCRIPTION_CHARS)}`);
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
  if (overrides?.reasoningEffort) lines.push(`Reasoning Override: ${cleanOneLine(overrides.reasoningEffort)}`);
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
      lines.push(`Target Override: base_image:${cleanOneLine(env.baseImageId, "unknown")}${cpu}${mem}`);
    }
  }
  if (expert?.config) {
    lines.push(`Expert Target: ${formatExpertTarget(expert)}`);
    lines.push(`Git Credentials: ${formatFlagIndicator(expert.config.vmConfig?.installGitCredentials)}`);
    lines.push(`User Secrets: ${formatFlagIndicator(expert.config.vmConfig?.installUserSecrets)}`);
  }
  const tagEntries = cfg?.tags ? Object.entries(cfg.tags) : [];
  if (tagEntries.length > 0) {
    lines.push(`Tags: ${tagEntries.map(([k, v]) => `${cleanOneLine(k)}=${cleanOneLine(v)}`).join(", ")}`);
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
    const displayValue = typeof value === "string"
      ? (value.length > 0 ? cleanOneLine(value, "", 80) : "(empty)")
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

export function toPickerItem<T>(item: CosmosListItem<T>): { label: string; description?: string; value: T } {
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
  let working: readonly CosmosListItem<T>[] = initialQuery.length > 0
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
        search: async (query) => {
          const normalized = query.trim().toLowerCase();
          return {
            items: working.filter((item) => matchesItem(item, normalized)).map(toPickerItem),
          };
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
  level: "info" | "warning" | "error" = "info",
): void {
  if (typeof pi.sendMessage === "function") {
    pi.sendMessage(
      {
        customType: "cosmos-notice",
        content: sanitizeForDisplay(text),
        display: true,
        excludeFromContext: true,
      },
      { triggerTurn: false },
    );
    return;
  }
  ctx.ui?.notify?.(text, level);
}

export async function showDetailCard(
  ctx: CosmosCommandContextLike,
  opts: DetailCardOptions,
): Promise<string> {
  const hasAccept = Boolean(opts.acceptLabel);
  const backLabel = opts.backLabel ?? "Back";
  const ui = ctx.ui;
  const safeTitle = cleanOneLine(opts.title, "Details", MAX_LABEL_CHARS);
  const bodyLines = opts.lines.length > 0 && cleanOneLine(opts.lines[0], "", MAX_LABEL_CHARS) === safeTitle
    ? opts.lines.slice(1)
    : opts.lines;

  if (typeof ui?.select === "function") {
    const acceptLabel = opts.acceptLabel;
    const usedLabels = new Set<string>([backLabel]);
    if (hasAccept && acceptLabel !== undefined) usedLabels.add(acceptLabel);
    const extraByLabel = new Map<string, string>();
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
      ...(hasAccept && acceptLabel !== undefined ? [acceptLabel] : []),
      ...extraLabels,
      backLabel,
    ];
    const picked = await ui.select(
      [safeTitle, "", ...bodyLines].join("\n"),
      choices,
      opts.signal ? { signal: opts.signal } : undefined,
    );
    if (hasAccept && picked === acceptLabel) return "accept";
    if (picked !== undefined) {
      const matched = extraByLabel.get(picked);
      if (matched !== undefined) return matched;
    }
    return "back";
  }

  ui?.notify?.([safeTitle, ...bodyLines].join("\n"), "info");
  return "back";
}

export interface CosmosLinkInspectorDeps {
  loadSettings: (ctx?: CosmosCommandContextLike) => CosmosSettings;
  getClient: (ctx: CosmosCommandContextLike, settings: CosmosSettings) => Promise<CosmosClientLike>;
}

export interface LinkInspectionCard {
  title: string;
  lines: string[];
}

export async function runLinkInspection(
  ctx: CosmosCommandContextLike,
  deps: CosmosLinkInspectorDeps,
  opSignal: AbortSignal,
  noun: string,
  load: (client: CosmosClientLike) => Promise<LinkInspectionCard | undefined>,
): Promise<void> {
  if (!ctx.hasUI) {
    ctx.ui?.notify?.(`Inspecting ${noun} requires an interactive UI.`, "info");
    return;
  }
  try {
    if (opSignal.aborted) return;
    const settings = deps.loadSettings(ctx);
    const client = await deps.getClient(ctx, settings);
    if (opSignal.aborted) return;
    const card = await load(client);
    if (!card || opSignal.aborted) return;
    await showDetailCard(ctx, {
      title: neutralizeUntrustedMarkers(scrubSecretStrings(card.title)),
      lines: card.lines,
      backLabel: "Close",
      signal: opSignal,
    });
  } catch (err) {
    if (opSignal.aborted) return;
    const msg = err instanceof CosmosApiError && err.remoteDetail
      ? formatErrorMessage(err)
      : sanitizeCosmosErrorMessage(err);
    ctx.ui?.notify?.(`Cosmos error: ${msg}`, "error");
  }
}

export function hasEphemeralSecretDisplay(ctx: CosmosExtensionContextLike | undefined): boolean {
  return isInteractiveTuiMainSession(ctx) && typeof ctx?.ui?.custom === "function";
}

export type MaskedSecretInputOutcome =
  | { ok: true; value: string }
  | { ok: false; reason: string };

// Collects a masked secret in an interactive TUI main session without falling back to unmasked input.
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
  const raw = await ctx.ui.input(
    cleanOneLine(title, "Enter secret", MAX_LABEL_CHARS),
    placeholder,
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

export interface ShowEphemeralSecretOnceOptions {
  title: string;
  secret: string;
  label?: string;
  exportPath?: string;
  signal?: AbortSignal;
}

export type ShowEphemeralSecretOnceOutcome =
  | { shown: true; exportedPath?: string }
  | { shown: false; reason: string };

const SAFE_EXPORT_ERROR_CODES: Readonly<Record<string, true>> = Object.freeze({
  EEXIST: true,
  ELOOP: true,
  ENOENT: true,
  EACCES: true,
  EPERM: true,
  EROFS: true,
  ENOSPC: true,
  EISDIR: true,
  ENOTDIR: true,
  EINVAL: true,
  EMFILE: true,
  ENFILE: true,
});

async function writeSecretAtomic0600(exportPath: string, secret: string): Promise<string | undefined> {
  if (exportPath.length === 0 || exportPath.includes("\0")) {
    return "Invalid exportPath: must be a non-empty path without NUL bytes.";
  }
  const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW;
  let handle: FileHandle | undefined;
  let createdFile = false;
  try {
    handle = await open(exportPath, flags, 0o600);
    createdFile = true;
    await handle.writeFile(secret, { encoding: "utf8" });
    await handle.close();
    handle = undefined;
    return undefined;
  } catch (err) {
    if (handle) {
      await handle.close().catch(() => {});
      handle = undefined;
    }
    if (createdFile) {
      await unlink(exportPath).catch(() => {});
    }
    const rawCode = err && typeof err === "object" && "code" in err && typeof err.code === "string"
      ? err.code
      : "";
    const detail = Object.hasOwn(SAFE_EXPORT_ERROR_CODES, rawCode) ? rawCode : "write error";
    return `Failed to export secret atomically (${detail}).`;
  }
}

const SECRET_MODAL_NOTICE =
  "Shown once — copy now. This value is never written to chat history or session entries.";
const SECRET_ESCAPE_NOTE =
  "Escaped: \\\\ for backslash, \\n/\\r/\\t/\\xHH/\\u{...} for non-printable chars.";
const SECRET_MODAL_CLOSE_KEY_RE =
  /^(?:\r|\n|\x1b|\x1b\[(?:13|27)(?:;(?:1|65|129|193)(?::1)?)?u)$/;
const SECRET_MODAL_NEXT_PAGE_KEY_RE =
  /^(?:n|N| |\x1b\[(?:6(?:;(?:1|65|129|193)(?::1)?)?~|(?:1;(?:1|65|129|193)(?::1)?)?[BC]|(?:110|78|32)(?:;(?:1|65|129|193)(?::1)?)?u))$/;
const SECRET_MODAL_PREV_PAGE_KEY_RE =
  /^(?:p|P|\x1b\[(?:5(?:;(?:1|65|129|193)(?::1)?)?~|(?:1;(?:1|65|129|193)(?::1)?)?[AD]|(?:112|80)(?:;(?:1|65|129|193)(?::1)?)?u))$/;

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

// Displays a newly issued secret once via ctx.ui.custom or exports it atomically at 0600; never accepts pi.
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
          renderedRows.length = 0;
          const rawRows = tui?.size?.()?.rows;
          const terminalRows =
            typeof rawRows === "number" && Number.isFinite(rawRows) && rawRows > 0
              ? Math.floor(rawRows)
              : 24;
          const wrappedLines = wrapHardAscii(escapedSecret, width);

          // Supported minimum viewport is 20 columns x 3 rows; lower dropRank values are discarded first.
          const headerCandidates: Array<{ text: string; dropRank: number }> = [
            { text: safeTitle, dropRank: 3 },
            { text: SECRET_MODAL_NOTICE, dropRank: 1 },
            ...(exportError ? [{ text: `Warning: ${exportError}`, dropRank: 4 }] : []),
            ...(wasEscaped ? [{ text: SECRET_ESCAPE_NOTE, dropRank: 5 }] : []),
            { text: `${safeLabel}:`, dropRank: 2 },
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
          maxPage = pageCount - 1;
          pageIndex = Math.min(Math.max(0, pageIndex), maxPage);
          const start = pageIndex * linesPerPage;
          const pageRows = wrappedLines.slice(start, start + linesPerPage);

          const footerRows = pageCount > 1
            ? (reservedFooterRows >= 2
              ? [
                  `Part ${pageIndex + 1} of ${pageCount}`,
                  "Esc close · n/p page · also Enter, PgUp/PgDn, arrows",
                ]
              : [`${pageIndex + 1}/${pageCount} n/p Esc close`])
            : ["Press Enter or Esc to close."];

          renderedRows.push(...headerRows, ...pageRows, ...footerRows);
          return renderedRows;
        },
        invalidate: () => {
          renderedRows.length = 0;
        },
        handleInput: (data: string) => {
          if (SECRET_MODAL_CLOSE_KEY_RE.test(data)) {
            done(true);
          } else if (SECRET_MODAL_NEXT_PAGE_KEY_RE.test(data)) {
            pageIndex = Math.min(maxPage, pageIndex + 1);
          } else if (SECRET_MODAL_PREV_PAGE_KEY_RE.test(data)) {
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
