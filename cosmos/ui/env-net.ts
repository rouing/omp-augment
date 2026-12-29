// Leaf UI domain module: shared flow dependency interfaces, promptTextContent helper, and live execution target picker.

import { createHash, randomUUID } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { open, type FileHandle } from "node:fs/promises";
import {
  CosmosApiError,
  ENV_VAR_NAME_RE,
  MAX_ENV_VAR_NAME_CHARS,
  MAX_REDACT_DEPTH,
  REDACTED_VALUE,
  asNumber,
  asRawString,
  asString,
  asStringArray,
  asStringRecord,
  isPlainObject,
  isRedactedOutputKey,
  redactSecretLeaves,
  sanitizeCosmosErrorMessage,
  type JsonRecord,
} from "../client-core.ts";
import { validateLoopbackTunnelHost } from "../client/env.ts";
import {
  isNetworkRedactedKey,
  validateCertificatePem,
  validateJwksJson,
  validateNetworkPrincipal,
  validateOidcIssuerUrl,
  validateSourceCidr,
} from "../client/networks.ts";
import {
  MAX_TRANSCRIPT_TOTAL_CHARS,
  UNTRUSTED_ENVIRONMENT_LABEL,
  UNTRUSTED_NETWORK_LABEL,
  buildActionApprovalPrompt,
  cleanOneLine,
  clipTextToBudget,
  formatUntrustedCardLines,
  neutralizeUntrustedMarkers,
  redactCosmosSecretObject,
  type ApprovalPromptField,
} from "../format.ts";
import { isInteractiveTuiMainSession, runGuardedTuiOnlyMutation } from "../guards.ts";
import { pollEnvironmentOperation, type PollEnvironmentOperationResult } from "../poller.ts";
import type { CosmosSettings } from "../settings.ts";
import { validateRequiredId, validateSingleLineInput, type CosmosClientLike } from "../tools-shared.ts";
import {
  COSMOS_NETWORK_PRINCIPAL_TYPES,
  MAX_NETWORK_JWKS_BYTES,
  MAX_NETWORK_PEM_BYTES,
  MAX_SOURCE_CIDRS,
  isRecord,
  type CosmosAttachmentEntry,
  type CosmosBaseImage,
  type CosmosBaseImageBuild,
  type CosmosBaseImageEnvVarUpsert,
  type CosmosBaseImageRepo,
  type CosmosBaseImageVersion,
  type CosmosBaseImageVisibility,
  type CosmosCloudEnvironment,
  type CosmosEnvironmentOperation,
  type CosmosNetworkGrant,
  type CosmosNetworkPrincipal,
  type CosmosNetworkPrincipalType,
  type CosmosPoolDaemon,
  type CosmosPoolWorkspaceIsolation,
  type CosmosPrivateNetwork,
  type CosmosPrivateNetworkCa,
  type CosmosPrivateNetworkFederationRule,
  type CosmosPrivateNetworkInstallTokenMeta,
  type CosmosPrivateNetworkInstallTokenSecret,
  type CosmosPrivateNetworkMutationAck,
  type CosmosPrivateNetworkReplica,
  type CosmosPrivateNetworkReplicaRoute,
  type CosmosPrivateNetworkRoute,
  type CosmosRoutingTarget,
  type CosmosTunnel,
  type CreatePrivateNetworkFederationRuleResult,
  type CreatePrivateNetworkResult,
  type GetPrivateNetworkResult,
  type StartCreateBaseImageResult,
  type StartEnvironmentOperationResult,
} from "../types.ts";
import {
  getSafeFsErrorCode,
  hasEphemeralSecretDisplay,
  pickFromList,
  requestMaskedSecretInput,
  resolveUiSpaceId,
  runLinkInspection,
  showDetailCard,
  showEphemeralSecretOnce,
  type CosmosCommandApiLike,
  type CosmosCommandContextLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
  type CosmosUiRuntime,
} from "../ui-core.ts";

export interface CosmosBackgroundPollOptions {
  ctx: CosmosCommandContextLike;
  client: CosmosClientLike;
  agentId: string;
  pollLabel: string;
  footerAdvisor?: string;
  previousMessageIds?: ReadonlySet<string>;
  settings: CosmosSettings;
  signal: AbortSignal;
  syncAttachmentBase?: CosmosAttachmentEntry;
  refreshMetadataOnSettle?: boolean;
  model?: string;
}

export interface CosmosUiFlowDeps {
  pi: CosmosCommandApiLike;
  runtime: CosmosUiRuntime;
  loadSettings: (ctx?: CosmosCommandContextLike) => CosmosSettings;
  getClient: (ctx: CosmosCommandContextLike, settings: CosmosSettings) => Promise<CosmosClientLike>;
  setFooter: (
    ctx: CosmosCommandContextLike,
    settings: CosmosSettings,
    attachment: CosmosAttachmentEntry | null,
  ) => void;
  attachSession: (ctx: CosmosCommandContextLike, agentId: string, opSignal: AbortSignal) => Promise<void>;
  viewTranscript: (ctx: CosmosCommandContextLike, agentId: string, opSignal: AbortSignal) => Promise<void>;
  detachSession: (ctx: CosmosCommandContextLike) => void;
  startBackgroundPoll?: (opts: CosmosBackgroundPollOptions) => void;
  acquireAttachedTurnLock?: (signal: AbortSignal) => boolean;
  releaseAttachedTurnLock?: (signal: AbortSignal) => void;
}


export interface PromptTextContentOptions {
  inputPlaceholder?: string;
  blankKeepsPrefill?: boolean;
}

export async function promptTextContent(
  ctx: CosmosCommandContextLike,
  title: string,
  prefill: string,
  opSignal: AbortSignal,
  options?: PromptTextContentOptions,
): Promise<string | undefined> {
  if (typeof ctx.ui?.editor === "function") {
    return ctx.ui.editor(title, prefill, { signal: opSignal }, { promptStyle: true });
  }
  if (typeof ctx.ui?.input === "function") {
    const placeholder =
      options?.inputPlaceholder ??
      (prefill.length > 0 ? prefill.slice(0, 80) : "Enter content…");
    const raw = await ctx.ui.input(title, placeholder, { signal: opSignal });
    if (raw === undefined || opSignal.aborted) return raw;
    if (options?.blankKeepsPrefill && prefill.length > 0 && raw.trim().length === 0) return prefill;
    return raw;
  }
  ctx.ui?.notify?.("This action requires interactive editor or input support.", "warning");
  return undefined;
}


function formatEnvironmentItem(env: CosmosCloudEnvironment): CosmosListItem<CosmosCloudEnvironment> {
  const baseName = cleanOneLine(env.displayName || env.id, env.id, 60);
  if (env.kind === "daemon_pool") {
    const online = env.poolStatus?.daemonsOnline ?? "?";
    const inUse = env.poolStatus?.slotsInUse ?? "?";
    const total = env.poolStatus?.slotsTotal ?? "?";
    return {
      label: `${baseName} [pool]`,
      description: `daemonsOnline:${online} · slots:${inUse}/${total} · id:${cleanOneLine(env.id)}`,
      searchText: `${env.id} ${env.displayName} ${env.description ?? ""} pool`,
      value: env,
    };
  }
  if (env.kind === "daemon") {
    const workspace = env.unpooled?.workspacePath ? cleanOneLine(env.unpooled.workspacePath, "", 80) : "unknown";
    const current = env.unpooled?.currentAgentCount ?? "?";
    const max = env.unpooled?.maxAgents ?? "?";
    const vmId = env.unpooled?.vmId ?? env.id;
    return {
      label: `${baseName} [daemon]`,
      description: `workspace:${workspace} · agents:${current}/${max} · id:${cleanOneLine(vmId)}`,
      searchText: `${env.id} ${vmId} ${env.displayName} ${workspace} daemon`,
      value: env,
    };
  }
  const versionPart = env.currentVersion !== undefined ? ` · v${cleanOneLine(String(env.currentVersion), "", 20)}` : "";
  return {
    label: `${baseName} [base image — info only]`,
    description: `informational only (not selectable)${versionPart} · id:${cleanOneLine(env.id)}`,
    searchText: `${env.id} ${env.displayName} ${env.description ?? ""} base_image`,
    value: env,
  };
}

function formatPoolDaemonItem(daemon: CosmosPoolDaemon): CosmosListItem<CosmosPoolDaemon> {
  const label = cleanOneLine(daemon.name || daemon.vmId, daemon.vmId, 60);
  const inUse = daemon.slotsInUse ?? "?";
  const total = daemon.slotsTotal ?? "?";
  const parts = [
    `vmId:${cleanOneLine(daemon.vmId)}`,
    `slots:${inUse}/${total}`,
  ];
  if (daemon.workspacePath) {
    parts.push(`workspace:${cleanOneLine(daemon.workspacePath, "", 80)}`);
  }
  return {
    label,
    description: parts.join(" · "),
    searchText: `${daemon.vmId} ${daemon.name ?? ""} ${daemon.workspacePath ?? ""}`,
    value: daemon,
  };
}

async function promptManualExecutionTarget(
  ctx: CosmosCommandContextLike,
  notice: string,
  opSignal: AbortSignal,
): Promise<CosmosRoutingTarget | undefined> {
  ctx.ui?.notify?.(notice, "info");
  const mode = await pickFromList(
    ctx,
    "Manual Execution Target",
    [
      { label: "Enter pool ID manually", description: "Route Expert launch to a specific daemon pool", value: "pool" as const },
      { label: "Enter daemon VM ID manually", description: "Route Expert launch to a specific daemon VM", value: "daemon" as const },
      { label: "Cancel", description: "Do not set a custom target", value: "cancel" as const },
    ],
    { noun: "target options", signal: opSignal },
  );
  if (!mode || mode === "cancel" || opSignal.aborted) return undefined;
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("Manual target entry requires interactive input support.", "warning");
    return undefined;
  }
  const promptTitle = mode === "pool" ? "Daemon Pool ID" : "Daemon VM ID";
  const rawId = await ctx.ui.input(promptTitle, mode === "pool" ? "pool-id…" : "daemon-vm-id…", { signal: opSignal });
  if (rawId === undefined || opSignal.aborted) return undefined;
  const trimmed = validateSingleLineInput(rawId, promptTitle, { required: true });
  if (!trimmed) return undefined;
  return mode === "pool" ? { poolId: trimmed } : { daemonVmId: trimmed };
}

export async function pickExecutionTarget(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
  spaceId?: string,
): Promise<CosmosRoutingTarget | undefined> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (typeof client.listCloudEnvironments !== "function") {
    return promptManualExecutionTarget(
      ctx,
      "Cloud environment discovery is unavailable on this client. Enter a target ID manually or cancel.",
      opSignal,
    );
  }

  let environments: CosmosCloudEnvironment[];
  try {
    const res = await client.listCloudEnvironments({ spaceId, signal: opSignal });
    if (opSignal.aborted) return undefined;
    if (res.unavailable || res.environments.length === 0) {
      const reason = res.unavailable
        ? "Cloud environments are unavailable on this tenant."
        : "No cloud environments were returned for this Space.";
      return promptManualExecutionTarget(ctx, `${reason} Enter a target ID manually or cancel.`, opSignal);
    }
    environments = res.environments;
  } catch (err) {
    if (opSignal.aborted) return undefined;
    return promptManualExecutionTarget(
      ctx,
      `Failed to load cloud environments (${sanitizeCosmosErrorMessage(err)}). Enter a target ID manually or cancel.`,
      opSignal,
    );
  }

  const items = environments.map(formatEnvironmentItem);
  for (;;) {
    const picked = await pickFromList(ctx, "Select Execution Target", items, {
      noun: "environments",
      signal: opSignal,
    });
    if (!picked || opSignal.aborted) return undefined;

    if (picked.kind === "daemon") {
      return { daemonVmId: picked.unpooled?.vmId ?? picked.id };
    }

    if (picked.kind === "daemon_pool") {
      const poolAction = await pickFromList(
        ctx,
        `Pool: ${cleanOneLine(picked.displayName || picked.id, picked.id, 50)}`,
        [
          {
            label: `Use pool (${cleanOneLine(picked.id, picked.id, 40)})`,
            description: `daemonsOnline:${picked.poolStatus?.daemonsOnline ?? "?"} · slots:${picked.poolStatus?.slotsInUse ?? "?"}/${picked.poolStatus?.slotsTotal ?? "?"}`,
            value: "use_pool" as const,
          },
          {
            label: "Inspect pool daemons",
            description: "Pick a specific daemon VM inside this pool",
            value: "inspect" as const,
          },
        ],
        { noun: "pool actions", signal: opSignal },
      );
      if (!poolAction || opSignal.aborted) continue;
      if (poolAction === "use_pool") {
        return { poolId: picked.id };
      }
      if (typeof client.listPoolDaemons !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support inspecting pool daemons.", "warning");
        continue;
      }
      let daemonsRes: { daemons: CosmosPoolDaemon[] };
      try {
        daemonsRes = await client.listPoolDaemons(picked.id, opSignal);
      } catch (err) {
        if (opSignal.aborted) return undefined;
        ctx.ui?.notify?.(
          `Failed to list daemons for pool ${cleanOneLine(picked.id)}: ${sanitizeCosmosErrorMessage(err)}`,
          "error",
        );
        continue;
      }
      if (opSignal.aborted) return undefined;
      if (daemonsRes.daemons.length === 0) {
        ctx.ui?.notify?.(`No online daemons found in pool ${cleanOneLine(picked.id)}.`, "info");
        continue;
      }
      const pickedDaemon = await pickFromList(
        ctx,
        `Daemons in ${cleanOneLine(picked.displayName || picked.id, picked.id, 40)}`,
        daemonsRes.daemons.map(formatPoolDaemonItem),
        { noun: "daemons", signal: opSignal },
      );
      if (!pickedDaemon || opSignal.aborted) continue;
      return { daemonVmId: pickedDaemon.vmId };
    }

    // base_image (and unknown kinds) are strictly informational and never returned as a routingTarget.
    const infoLines = [
      `ID: ${cleanOneLine(picked.id)}`,
      `Kind: ${cleanOneLine(picked.kind)} (informational only — cannot be selected as a routing target)`,
      ...(picked.currentVersion !== undefined ? [`Version: ${cleanOneLine(String(picked.currentVersion))}`] : []),
      ...(picked.status ? [`Status: ${cleanOneLine(picked.status)}`] : []),
      ...(picked.description ? [`Description: ${cleanOneLine(picked.description, "", 400)}`] : []),
    ];
    await showDetailCard(ctx, {
      title: `Environment: ${cleanOneLine(picked.displayName || picked.id, picked.id, 50)}`,
      lines: infoLines,
      backLabel: "Back to targets",
      signal: opSignal,
    });
    if (opSignal.aborted) return undefined;
  }
}

// --- Wave 5 shared helpers ---

const DESTRUCTIVE_WARNING = "DESTRUCTIVE";
const NETWORK_EXPOSURE_WARNING = "NETWORK EXPOSURE";
const ACCESS_CHANGE_WARNING = "ACCESS CHANGE";
const NETWORK_SECURITY_WARNING = "NETWORK SECURITY";
const MASKED_SECRET_APPROVAL_PLACEHOLDER = "[masked TUI input — value omitted from prompt]";
const PREPARE_ABORT = Symbol("env_net_prepare_abort");
const UTF8_FATAL_DECODER = new TextDecoder("utf-8", { fatal: true });
const NO_FILTER = Number.POSITIVE_INFINITY;
const TUNNEL_OPEN_ENDPOINT = "/cloud-tunnels/tunnels/open";
const NETWORK_CIDRS_ENDPOINT = "/cloud-networks/networks/set-source-cidrs";
const NETWORK_CA_ENDPOINT = "/cloud-networks/cas/register";
const NETWORK_FEDERATION_ENDPOINT = "/cloud-networks/federation-rules/create";
const NETWORK_GRANT_ENDPOINT = "/cloud-networks/routes/grant";
const AMBIGUOUS_ERROR_CODES: Readonly<Partial<Record<string, true>>> = {
  ETIMEDOUT: true,
  ECONNRESET: true,
  EPIPE: true,
  UND_ERR_CONNECT_TIMEOUT: true,
  UND_ERR_SOCKET: true,
  UND_ERR_HEADERS_TIMEOUT: true,
  UND_ERR_BODY_TIMEOUT: true,
};

function setWorkingMessage(ctx: CosmosCommandContextLike, message: string | undefined): void {
  const ui = ctx.ui as { setWorkingMessage?: (msg?: string) => void } | undefined;
  ui?.setWorkingMessage?.(message);
}

function notifyNetworkMutationAck(
  ctx: CosmosCommandContextLike,
  ack: CosmosPrivateNetworkMutationAck,
  successMessage: string,
): void {
  if (!ack.recognized) {
    ctx.ui?.notify?.(cleanOneLine(ack.message, "succeeded, response shape unrecognized"), "warning");
    return;
  }
  ctx.ui?.notify?.(successMessage, "info");
}

function hasAmbiguousNetworkCode(err: unknown, depth = 0): boolean {
  if (depth > 3 || typeof err !== "object" || err === null) return false;
  if ("code" in err && typeof err.code === "string" && AMBIGUOUS_ERROR_CODES[err.code]) return true;
  if ("cause" in err && err.cause !== err) return hasAmbiguousNetworkCode(err.cause, depth + 1);
  return false;
}

function isAmbiguousStartError(err: unknown, opSignal: AbortSignal): boolean {
  if (opSignal.aborted) return false;
  if (err instanceof CosmosApiError) {
    return (
      err.retryable ||
      err.status === 408 ||
      err.status === 504 ||
      err.code === "TIMEOUT" ||
      err.code === "NETWORK_ERROR"
    );
  }
  if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) return true;
  if (err instanceof TypeError) return true;
  return hasAmbiguousNetworkCode(err);
}

async function runWithSameKeyRetry<T>(
  ctx: CosmosCommandContextLike,
  label: string,
  idempotencyKey: string,
  opSignal: AbortSignal,
  invoke: (key: string) => Promise<T>,
): Promise<T | undefined> {
  for (;;) {
    try {
      return await invoke(idempotencyKey);
    } catch (err) {
      if (opSignal.aborted) return undefined;
      if (!isAmbiguousStartError(err, opSignal)) throw err;
      const choice = await pickFromList(
        ctx,
        `${cleanOneLine(label, "Operation", 48)} timed out (ambiguous outcome)`,
        [
          {
            label: "Retry with same idempotency key",
            description: `Reuses ${idempotencyKey}`,
            value: "retry" as const,
          },
          {
            label: "Stop and check status manually",
            description: `Key: ${idempotencyKey}`,
            value: "stop" as const,
          },
        ],
        { noun: "options", signal: opSignal, filterThreshold: NO_FILTER },
      );
      if (choice !== "retry" || opSignal.aborted) return undefined;
    }
  }
}

async function promptOptionalSingleLine(
  ctx: CosmosCommandContextLike,
  title: string,
  placeholder: string,
  opSignal: AbortSignal,
  displayName = false,
): Promise<{ cancelled: true } | { cancelled: false; value: string | undefined }> {
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("This action requires interactive input support.", "warning");
    return { cancelled: true };
  }
  const raw = await ctx.ui.input(title, placeholder, { signal: opSignal });
  if (raw === undefined || opSignal.aborted) return { cancelled: true };
  if (raw.trim().length === 0) return { cancelled: false, value: undefined };
  try {
    return {
      cancelled: false,
      value: validateSingleLineInput(raw, title, displayName ? { displayName: true } : {}),
    };
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return { cancelled: true };
  }
}

async function promptRequiredSingleLine(
  ctx: CosmosCommandContextLike,
  title: string,
  placeholder: string,
  opSignal: AbortSignal,
  displayName = false,
): Promise<string | undefined> {
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("This action requires interactive input support.", "warning");
    return undefined;
  }
  const raw = await ctx.ui.input(title, placeholder, { signal: opSignal });
  if (raw === undefined || opSignal.aborted) return undefined;
  try {
    return displayName
      ? validateSingleLineInput(raw, title, { required: true, displayName: true })
      : validateRequiredId(raw, title);
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
}

async function promptYesNo(
  ctx: CosmosCommandContextLike,
  title: string,
  yesLabel: string,
  noLabel: string,
  opSignal: AbortSignal,
): Promise<boolean | undefined> {
  return pickFromList(
    ctx,
    title,
    [
      { label: yesLabel, value: true },
      { label: noLabel, value: false },
    ],
    { noun: "choices", signal: opSignal, filterThreshold: NO_FILTER },
  );
}

async function readBoundedUtf8File(
  filePath: string,
  maxBytes: number,
  label: string,
): Promise<{ ok: true; text: string } | { ok: false; reason: string }> {
  if (filePath.length === 0 || filePath.includes("\0")) {
    return { ok: false, reason: `Invalid ${label} path: must be non-empty without NUL bytes.` };
  }
  const flags = fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK;
  let handle: FileHandle | undefined;
  let buf: Buffer | undefined;
  try {
    handle = await open(filePath, flags);
    const stat = await handle.stat();
    if (!stat.isFile()) return { ok: false, reason: `${label} path must refer to a regular file.` };
    if (stat.size <= 0 || stat.size > maxBytes) {
      return { ok: false, reason: `${label} file must be between 1 and ${maxBytes} bytes.` };
    }
    buf = Buffer.alloc(maxBytes + 1);
    let totalRead = 0;
    while (totalRead < buf.length) {
      const { bytesRead } = await handle.read(buf, totalRead, buf.length - totalRead, totalRead);
      if (bytesRead === 0) break;
      totalRead += bytesRead;
    }
    if (totalRead <= 0 || totalRead > maxBytes) {
      return { ok: false, reason: `${label} file must be between 1 and ${maxBytes} bytes.` };
    }
    try {
      return { ok: true, text: UTF8_FATAL_DECODER.decode(buf.subarray(0, totalRead)) };
    } catch {
      return { ok: false, reason: `${label} file must contain valid UTF-8 text.` };
    }
  } catch (err) {
    return { ok: false, reason: `Failed to read ${label} file (${getSafeFsErrorCode(err)}).` };
  } finally {
    buf?.fill(0);
    await handle?.close().catch(() => {});
  }
}

function formatBudgetedDetailLines(value: unknown, isSecretKey?: (key: string) => boolean): string[] {
  const redacted = redactCosmosSecretObject(value, MAX_REDACT_DEPTH, isSecretKey);
  const json = JSON.stringify(redacted, null, 2) ?? "null";
  return clipTextToBudget(neutralizeUntrustedMarkers(json), MAX_TRANSCRIPT_TOTAL_CHARS).text.split("\n");
}

interface RepoDisplay {
  readonly owner: string;
  readonly name: string;
  readonly branch?: string;
  readonly host?: string;
  readonly project?: string;
}

function formatReposSummary(repos: readonly RepoDisplay[] | undefined): string {
  if (!repos || repos.length === 0) return "(none)";
  return repos
    .map((r) => {
      const base = `${r.host ? `${r.host}/` : ""}${r.owner}/${r.name}${r.branch ? `@${r.branch}` : ""}`;
      return r.project ? `${base} (project:${r.project})` : base;
    })
    .join(", ");
}

function serializeReposPrefill(repos: readonly CosmosBaseImageRepo[] | undefined): string {
  if (!repos || repos.length === 0) return "";
  return JSON.stringify(repos, null, 2);
}

function parseReposText(raw: string): { ok: true; repos: CosmosBaseImageRepo[] } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return { ok: true, repos: [] };
  if (trimmed.startsWith("[")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return { ok: false, error: "Invalid repos JSON array." };
    }
    if (!Array.isArray(parsed)) return { ok: false, error: "Repos JSON must be an array." };
    const repos: CosmosBaseImageRepo[] = [];
    for (let i = 0; i < parsed.length; i++) {
      const item: unknown = parsed[i];
      if (!isRecord(item) || typeof item.owner !== "string" || typeof item.name !== "string") {
        return { ok: false, error: `Invalid repos[${i}]: expected {owner, name, branch?, host?, project?}.` };
      }
      repos.push({
        owner: item.owner.trim(),
        name: item.name.trim(),
        ...(typeof item.branch === "string" && item.branch.trim() ? { branch: item.branch.trim() } : {}),
        ...(typeof item.host === "string" && item.host.trim() ? { host: item.host.trim() } : {}),
        ...(typeof item.project === "string" && item.project.trim() ? { project: item.project.trim() } : {}),
      });
    }
    return { ok: true, repos };
  }
  const repos: CosmosBaseImageRepo[] = [];
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const atIdx = line.lastIndexOf("@");
    const pathPart = atIdx > 0 ? line.slice(0, atIdx) : line;
    const branch = atIdx > 0 ? line.slice(atIdx + 1).trim() : undefined;
    const segments = pathPart.split("/").filter((s) => s.length > 0);
    const [seg0, seg1, seg2] = segments;
    if (segments.length === 2 && seg0 !== undefined && seg1 !== undefined) {
      repos.push({ owner: seg0, name: seg1, ...(branch ? { branch } : {}) });
    } else if (segments.length === 3 && seg0 !== undefined && seg1 !== undefined && seg2 !== undefined) {
      repos.push({ host: seg0, owner: seg1, name: seg2, ...(branch ? { branch } : {}) });
    } else {
      return { ok: false, error: `Invalid repo line "${cleanOneLine(line, "", 60)}": use owner/name[@branch] or host/owner/name[@branch].` };
    }
  }
  return { ok: true, repos };
}

function serializeTagsPrefill(tags: Readonly<Record<string, string>>): string {
  return Object.keys(tags).length === 0 ? "" : JSON.stringify(tags, null, 2);
}

function parseTagsText(raw: string): { ok: true; tags: Record<string, string> } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return { ok: true, tags: {} };
  if (trimmed.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return { ok: false, error: "Invalid tags JSON object." };
    }
    if (!isRecord(parsed)) return { ok: false, error: "Tags JSON must be an object." };
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v !== "string") return { ok: false, error: `Tag "${cleanOneLine(k, "", 40)}" value must be a string.` };
      out[k] = v;
    }
    return { ok: true, tags: out };
  }
  const out: Record<string, string> = {};
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const eqIdx = line.indexOf("=");
    if (eqIdx <= 0) return { ok: false, error: `Invalid tag line "${cleanOneLine(line, "", 60)}": expected key=value.` };
    out[line.slice(0, eqIdx).trim()] = line.slice(eqIdx + 1);
  }
  return { ok: true, tags: out };
}

function formatTagsSummary(tags: Readonly<Record<string, string>>): string {
  const entries = Object.entries(tags);
  if (entries.length === 0) return "(none)";
  return entries.map(([k, v]) => `${cleanOneLine(k)}=${cleanOneLine(v)}`).join(", ");
}

function parseVisibility(raw: string | undefined): CosmosBaseImageVisibility | undefined {
  if (raw === "tenant" || raw === "user") return raw;
  return undefined;
}

interface BaseImageDisplay {
  readonly imageId: string;
  readonly displayName: string;
  readonly status?: string;
  readonly currentVersion?: string | number;
  readonly resourceVersion?: string | number;
  readonly visibility?: string;
  readonly spaceId?: string;
  readonly repos?: readonly RepoDisplay[];
  readonly envVarNames: readonly string[];
  readonly tags: Readonly<Record<string, string>>;
  readonly baseImage?: string;
  readonly refreshEnabled?: boolean;
  readonly sandboxProviderId?: string;
  readonly description?: string;
}

function formatBaseImageDetailLines(img: BaseImageDisplay): string[] {
  return [
    `Image ID: ${cleanOneLine(img.imageId, "")}`,
    `Display Name: ${cleanOneLine(img.displayName, "(unnamed)")}`,
    `Status: ${cleanOneLine(img.status, "unknown")}`,
    `Current Version: ${img.currentVersion !== undefined ? cleanOneLine(String(img.currentVersion)) : "(none)"}`,
    `Resource Version: ${img.resourceVersion !== undefined ? cleanOneLine(String(img.resourceVersion)) : "(none)"}`,
    `Visibility: ${cleanOneLine(img.visibility, "unknown")}`,
    `Space ID: ${cleanOneLine(img.spaceId, "(none)")}`,
    `Repos: ${formatReposSummary(img.repos)}`,
    // Names ONLY — never env var values.
    `Env Var Names: ${img.envVarNames.length > 0 ? img.envVarNames.map((n) => cleanOneLine(n)).join(", ") : "(none)"}`,
    `Tags: ${formatTagsSummary(img.tags)}`,
    ...(img.baseImage ? [`Base Image: ${cleanOneLine(img.baseImage)}`] : []),
    ...(img.refreshEnabled !== undefined ? [`Refresh Enabled: ${img.refreshEnabled ? "yes" : "no"}`] : []),
    ...(img.sandboxProviderId ? [`Sandbox Provider ID: ${cleanOneLine(img.sandboxProviderId)}`] : []),
    ...(img.description ? [`Description: ${cleanOneLine(img.description, "", 400)}`] : []),
  ];
}

function formatOperationDetailLines(op: CosmosEnvironmentOperation): string[] {
  const lines = [
    `Operation ID: ${cleanOneLine(op.operationId, "")}`,
    `Environment ID: ${cleanOneLine(op.environmentId, "")}`,
    `Type: ${cleanOneLine(op.operationType, "unknown")}`,
    `State: ${cleanOneLine(op.state, "unknown")}`,
    `Phase: ${cleanOneLine(op.phase, "unknown")}`,
  ];
  if (op.result) {
    lines.push(`Result Version: ${cleanOneLine(op.result.version)}`);
    lines.push(`Result Modal Image ID: ${cleanOneLine(op.result.modalImageId)}`);
    lines.push(`Result Resource Version: ${String(op.result.resourceVersion)}`);
  }
  if (op.error) {
    lines.push(`Error Code: ${String(op.error.code)} (retryable: ${op.error.retryable ? "yes" : "no"})`);
    const safeMsg = op.error.message.trim().length > 0
      ? sanitizeCosmosErrorMessage(redactCosmosSecretObject(op.error.message))
      : "(none)";
    lines.push(`Error Message: ${cleanOneLine(safeMsg, "(none)", 400)}`);
  }
  if (op.createdAt) lines.push(`Created At: ${cleanOneLine(op.createdAt)}`);
  if (op.updatedAt) lines.push(`Updated At: ${cleanOneLine(op.updatedAt)}`);
  return lines;
}

interface PoolStatusDisplay {
  readonly daemonsOnline?: number;
  readonly slotsInUse?: number;
  readonly slotsTotal?: number;
}

interface DaemonPoolDisplay {
  readonly id: string;
  readonly displayName: string;
  readonly visibility?: string;
  readonly workspaceIsolation: string;
  readonly daemonConnectorUserId?: string;
  readonly daemonConnectorServiceAccountName?: string;
  readonly resourceVersion?: string | number;
  readonly spaceId?: string;
  readonly description?: string;
}

interface EnvironmentSummaryDisplay {
  readonly id: string;
  readonly displayName: string;
  readonly kind: string;
  readonly visibility?: string;
  readonly status?: string;
  readonly sandboxProviderId?: string;
  readonly currentVersion?: string | number;
  readonly poolStatus?: PoolStatusDisplay;
  readonly unpooled?: {
    readonly vmId?: string;
    readonly workspacePath?: string;
    readonly currentAgentCount?: number;
    readonly maxAgents?: number;
  };
  readonly description?: string;
}

interface PrivateNetworkDetailDisplay {
  readonly network: {
    readonly tunnelId: string;
    readonly name: string;
    readonly status?: string;
    readonly version?: number;
    readonly tunnelDomain?: string;
    readonly autoApproveCa?: boolean;
    readonly sourceCidrs: readonly string[];
    readonly health?: { readonly status?: string; readonly reasons: readonly string[] };
    readonly createdAt?: string;
    readonly updatedAt?: string;
    readonly archivedAt?: string;
  };
  readonly cas: readonly unknown[];
  readonly federationRules: readonly unknown[];
  readonly defaultGrants: readonly unknown[];
}

function toPoolStatusDisplay(raw: unknown): PoolStatusDisplay | undefined {
  if (!isPlainObject(raw)) return undefined;
  return {
    daemonsOnline: asNumber(raw.daemonsOnline),
    slotsInUse: asNumber(raw.slotsInUse),
    slotsTotal: asNumber(raw.slotsTotal),
  };
}

function toEnvironmentSummaryDisplay(raw: unknown): EnvironmentSummaryDisplay {
  const obj: JsonRecord = isPlainObject(raw) ? raw : {};
  const unpooledRaw = isPlainObject(obj.unpooled) ? obj.unpooled : undefined;
  return {
    id: asRawString(obj.id) ?? "",
    displayName: asRawString(obj.displayName) ?? "",
    kind: asRawString(obj.kind) ?? "unknown",
    visibility: asRawString(obj.visibility) ?? "unknown",
    status: asRawString(obj.status) ?? "unknown",
    sandboxProviderId: asString(obj.sandboxProviderId),
    currentVersion: asNumber(obj.currentVersion) ?? asString(obj.currentVersion),
    poolStatus: toPoolStatusDisplay(obj.poolStatus),
    unpooled: unpooledRaw
      ? {
          vmId: asString(unpooledRaw.vmId),
          workspacePath: asString(unpooledRaw.workspacePath),
          currentAgentCount: asNumber(unpooledRaw.currentAgentCount),
          maxAgents: asNumber(unpooledRaw.maxAgents),
        }
      : undefined,
    description: asString(obj.description),
  };
}

function toBaseImageDisplay(raw: unknown, safeTags: Readonly<Record<string, string>>): BaseImageDisplay {
  const obj: JsonRecord = isPlainObject(raw) ? raw : {};
  const repos = Array.isArray(obj.repos)
    ? obj.repos.filter(isPlainObject).map((r) => ({
        owner: asRawString(r.owner) ?? "",
        name: asRawString(r.name) ?? "",
        branch: asString(r.branch),
        host: asString(r.host),
        project: asString(r.project),
      }))
    : undefined;
  return {
    imageId: asRawString(obj.imageId) ?? "",
    displayName: asRawString(obj.displayName) ?? "",
    status: asRawString(obj.status) ?? "unknown",
    currentVersion: asNumber(obj.currentVersion) ?? asString(obj.currentVersion),
    resourceVersion: asNumber(obj.resourceVersion) ?? asString(obj.resourceVersion),
    visibility: asRawString(obj.visibility) ?? "unknown",
    spaceId: asRawString(obj.spaceId) ?? "",
    repos,
    envVarNames: asStringArray(obj.envVarNames),
    tags: safeTags,
    baseImage: asString(obj.baseImage),
    refreshEnabled: typeof obj.refreshEnabled === "boolean" ? obj.refreshEnabled : undefined,
    sandboxProviderId: asString(obj.sandboxProviderId),
    description: asString(obj.description),
  };
}

function toDaemonPoolDisplay(raw: JsonRecord): DaemonPoolDisplay {
  return {
    id: asRawString(raw.id) ?? "",
    displayName: asRawString(raw.displayName) ?? "",
    visibility: asRawString(raw.visibility) ?? "unknown",
    workspaceIsolation: asRawString(raw.workspaceIsolation) ?? "unspecified",
    daemonConnectorUserId: asRawString(raw.daemonConnectorUserId) ?? "",
    daemonConnectorServiceAccountName: asRawString(raw.daemonConnectorServiceAccountName) ?? "",
    resourceVersion: asNumber(raw.resourceVersion) ?? asString(raw.resourceVersion),
    spaceId: asString(raw.spaceId),
    description: asString(raw.description),
  };
}

function toPrivateNetworkDetailDisplay(raw: unknown): PrivateNetworkDetailDisplay {
  const obj: JsonRecord = isPlainObject(raw) ? raw : {};
  const net: JsonRecord = isPlainObject(obj.network) ? obj.network : {};
  const healthRaw = isPlainObject(net.health) ? net.health : undefined;
  return {
    network: {
      tunnelId: asRawString(net.tunnelId) ?? "",
      name: asRawString(net.name) ?? "",
      status: asRawString(net.status) ?? "unknown",
      version: asNumber(net.version),
      tunnelDomain: asString(net.tunnelDomain),
      autoApproveCa: typeof net.autoApproveCa === "boolean" ? net.autoApproveCa : undefined,
      sourceCidrs: asStringArray(net.sourceCidrs),
      health: healthRaw
        ? {
            status: asRawString(healthRaw.status) ?? "unknown",
            reasons: asStringArray(healthRaw.reasons),
          }
        : undefined,
      createdAt: asString(net.createdAt),
      updatedAt: asString(net.updatedAt),
      archivedAt: asString(net.archivedAt),
    },
    cas: Array.isArray(obj.cas) ? obj.cas : [],
    federationRules: Array.isArray(obj.federationRules) ? obj.federationRules : [],
    defaultGrants: Array.isArray(obj.defaultGrants) ? obj.defaultGrants : [],
  };
}

function formatDaemonPoolDetailLines(
  pool: DaemonPoolDisplay,
  summary?: { readonly poolStatus?: PoolStatusDisplay },
): string[] {
  const statusLine = summary?.poolStatus
    ? `daemonsOnline:${summary.poolStatus.daemonsOnline ?? "?"} · slots:${summary.poolStatus.slotsInUse ?? "?"}/${summary.poolStatus.slotsTotal ?? "?"}`
    : "unknown";
  return [
    `Pool ID: ${cleanOneLine(pool.id, "")}`,
    `Display Name: ${cleanOneLine(pool.displayName, "(unnamed)")}`,
    `Visibility: ${cleanOneLine(pool.visibility, "unknown")}`,
    `Workspace Isolation: ${cleanOneLine(pool.workspaceIsolation, "unspecified")}`,
    `Connector User ID: ${cleanOneLine(pool.daemonConnectorUserId, "(none)")}`,
    `Connector Service Account: ${cleanOneLine(pool.daemonConnectorServiceAccountName, "(none)")}`,
    `Resource Version: ${pool.resourceVersion !== undefined ? cleanOneLine(String(pool.resourceVersion)) : "(none)"}`,
    `Pool Status: ${statusLine}`,
    ...(pool.spaceId ? [`Space ID: ${cleanOneLine(pool.spaceId)}`] : []),
    ...(pool.description ? [`Description: ${cleanOneLine(pool.description, "", 400)}`] : []),
  ];
}

// --- Live Environment Operation Poller ---

async function watchEnvironmentOperation(
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
  operationId: string,
  label: string,
): Promise<PollEnvironmentOperationResult | undefined> {
  if (typeof client.getEnvironmentOperation !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support polling environment operations.", "warning");
    return undefined;
  }
  const getOpFn = client.getEnvironmentOperation;
  const settings = deps.loadSettings(ctx);
  let res: PollEnvironmentOperationResult;
  try {
    setWorkingMessage(ctx, `Cosmos env op ${cleanOneLine(label, "", 40)}: starting…`);
    res = await pollEnvironmentOperation({
      client: { getEnvironmentOperation: (id, sig) => getOpFn.call(client, id, sig) },
      operationId,
      pollIntervalMs: settings.pollIntervalSeconds * 1000,
      timeoutMs: settings.pollTimeoutSeconds * 1000,
      signal: opSignal,
      onProgress: (op) => {
        if (opSignal.aborted) return;
        setWorkingMessage(
          ctx,
          `Cosmos env op ${cleanOneLine(label, "", 40)}: ${cleanOneLine(op.state)} (${cleanOneLine(op.phase)})`,
        );
      },
    });
  } catch (err) {
    if (opSignal.aborted) return undefined;
    ctx.ui?.notify?.(`Failed to poll operation ${cleanOneLine(operationId)}: ${sanitizeCosmosErrorMessage(err)}`, "error");
    return undefined;
  } finally {
    setWorkingMessage(ctx, undefined);
  }

  if (res.outcome === "succeeded") {
    const versionPart = res.operation?.result?.version ? ` (version ${cleanOneLine(res.operation.result.version)})` : "";
    ctx.ui?.notify?.(`${cleanOneLine(label)} succeeded${versionPart}.`, "info");
    return res;
  }
  if (res.outcome === "failed") {
    const rawErr = res.operation?.error?.message;
    const msg = rawErr && rawErr.trim().length > 0
      ? `: ${cleanOneLine(sanitizeCosmosErrorMessage(redactCosmosSecretObject(rawErr)), "", 240)}`
      : "";
    ctx.ui?.notify?.(`${cleanOneLine(label)} failed${msg}`, "error");
    return res;
  }
  if (res.outcome === "canceled") {
    ctx.ui?.notify?.(`${cleanOneLine(label)} was canceled.`, "info");
    return res;
  }
  if (res.outcome === "aborted") {
    return res;
  }
  const reason = res.outcome === "unknownStateLimit"
    ? "reported unknown state repeatedly"
    : "timed out while still running";
  const next = await pickFromList(
    ctx,
    `Operation ${cleanOneLine(operationId, operationId, 48)} ${reason}`,
    [
      { label: "Stop watching (leave running)", value: "stop" as const },
      ...(typeof client.cancelEnvironmentOperation === "function"
        ? [{ label: "Cancel operation", value: "cancel" as const }]
        : []),
    ],
    { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER },
  );
  if (next === "cancel" && !opSignal.aborted) {
    await runCancelOperationFlow(client, ctx, deps, opSignal, operationId);
  }
  return res;
}

async function runCancelOperationFlow(
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
  operationId: string,
): Promise<CosmosEnvironmentOperation | undefined> {
  if (typeof client.cancelEnvironmentOperation !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support canceling environment operations.", "warning");
    return undefined;
  }
  const cancelFn = client.cancelEnvironmentOperation;
  const outcome = await runGuardedTuiOnlyMutation({
    action: "cancel_environment_operation",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    buildPrompt: () => buildActionApprovalPrompt(
      "Cancel Cosmos Environment Operation",
      [{ label: "Operation ID", value: operationId, exact: true }],
    ),
    execute: () => cancelFn.call(client, operationId, opSignal),
  });
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return undefined;
  }
  ctx.ui?.notify?.(`Cancel requested for ${cleanOneLine(operationId)} (state: ${cleanOneLine(outcome.value.state)}).`, "info");
  return outcome.value;
}

// --- TUI-only secret env var helper ---

async function collectEnvVarUpserts(
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<CosmosBaseImageEnvVarUpsert[] | undefined> {
  const upserts: CosmosBaseImageEnvVarUpsert[] = [];
  for (;;) {
    const rawName = await promptOptionalSingleLine(
      ctx,
      upserts.length === 0 ? "Env var name (blank to skip)" : "Another env var name (blank when done)",
      "MY_SECRET_VAR",
      opSignal,
    );
    if (rawName.cancelled) return undefined;
    if (!rawName.value) break;
    const name = rawName.value;
    if (name.length > MAX_ENV_VAR_NAME_CHARS || !ENV_VAR_NAME_RE.test(name)) {
      ctx.ui?.notify?.(`Invalid env var name: must match ${ENV_VAR_NAME_RE.source}.`, "warning");
      return undefined;
    }
    const secretRes = await requestMaskedSecretInput(
      ctx,
      `Value for ${name} (masked — TUI only)`,
      undefined,
      opSignal,
    );
    if (!secretRes.ok) {
      ctx.ui?.notify?.(secretRes.reason, "info");
      return undefined;
    }
    if (secretRes.value.trim() === REDACTED_VALUE) {
      ctx.ui?.notify?.("Rejected placeholder secret value (cannot store redaction marker).", "warning");
      return undefined;
    }
    upserts.push({ name, value: secretRes.value });
  }
  return upserts;
}

// --- Base Image flows ---

async function runManageBaseImageEnvVarsFlow(
  img: CosmosBaseImage,
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (typeof client.updateBaseImage !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support updating base image env vars.", "warning");
    return;
  }
  if (img.resourceVersion === undefined) {
    ctx.ui?.notify?.("Base image is missing resourceVersion; refresh and retry.", "warning");
    return;
  }
  const expectedResourceVersion = img.resourceVersion;
  const updateFn = client.updateBaseImage;
  const mode = await pickFromList(
    ctx,
    `Env Vars: ${cleanOneLine(img.displayName || img.imageId, img.imageId, 40)}`,
    [
      { label: "Upsert secret env var (TUI-only masked)", description: "Value never persisted to chat or session entries", value: "upsert" as const },
      { label: "Delete env var (by name)", description: "Removes a variable name from this base image", value: "delete" as const },
    ],
    { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER },
  );
  if (!mode || opSignal.aborted) return;

  if (mode === "delete") {
    if (img.envVarNames.length === 0) {
      ctx.ui?.notify?.("This base image has no env vars to delete.", "info");
      return;
    }
    const varName = await pickFromList(
      ctx,
      "Delete Env Var",
      img.envVarNames.map((n) => ({ label: cleanOneLine(n), value: n })),
      { noun: "env vars", signal: opSignal, filterThreshold: NO_FILTER },
    );
    if (!varName || opSignal.aborted) return;
    const outcome = await runGuardedTuiOnlyMutation({
      action: "delete_base_image_env_var",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => buildActionApprovalPrompt(
        "Delete Base Image Env Var",
        [
          { label: "Image ID", value: img.imageId, exact: true },
          { label: "Expected Resource Version", value: String(expectedResourceVersion), exact: true },
          { label: "Delete Env Var", value: varName, exact: true },
        ],
        { header: DESTRUCTIVE_WARNING },
      ),
      execute: () => updateFn.call(client, {
        imageId: img.imageId,
        expectedResourceVersion,
        envVarDeletes: [varName],
        signal: opSignal,
      }),
    });
    if (!outcome.ok) {
      if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    ctx.ui?.notify?.(`Deleted env var ${cleanOneLine(varName)} from ${cleanOneLine(img.imageId)}.`, "info");
    return;
  }

  // Secret upsert: collect name + masked value inside prepare so it is never persisted anywhere.
  const preparedRef: { entry: CosmosBaseImageEnvVarUpsert | undefined } = { entry: undefined };
  let cancelReason: string | undefined;
  try {
    const outcome = await runGuardedTuiOnlyMutation<CosmosBaseImage, CosmosBaseImageEnvVarUpsert>({
      action: "upsert_base_image_env_var",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      prepare: async () => {
        const name = await promptRequiredSingleLine(ctx, "Env var name", "MY_SECRET_VAR", opSignal);
        if (!name || name.length > MAX_ENV_VAR_NAME_CHARS || !ENV_VAR_NAME_RE.test(name)) {
          cancelReason = name ? `Invalid env var name: must match ${ENV_VAR_NAME_RE.source}.` : "Cancelled.";
          throw PREPARE_ABORT;
        }
        const secretRes = await requestMaskedSecretInput(
          ctx,
          `Value for ${name} (masked — TUI only)`,
          undefined,
          opSignal,
        );
        if (!secretRes.ok) {
          cancelReason = secretRes.reason;
          throw PREPARE_ABORT;
        }
        if (secretRes.value.trim() === REDACTED_VALUE) {
          cancelReason = "Rejected placeholder secret value (cannot store redaction marker).";
          throw PREPARE_ABORT;
        }
        const entry: CosmosBaseImageEnvVarUpsert = { name, value: secretRes.value };
        preparedRef.entry = entry;
        return entry;
      },
      buildPrompt: (entry) => buildActionApprovalPrompt("Upsert Base Image Env Var (TUI-only)", [
        { label: "Image ID", value: img.imageId, exact: true },
        { label: "Expected Resource Version", value: String(expectedResourceVersion), exact: true },
        { label: "Current Env Var Names", value: "", kind: "json", json: img.envVarNames },
        { label: "Env Var Name", value: entry.name, exact: true },
        { label: "Env Var Value", value: MASKED_SECRET_APPROVAL_PLACEHOLDER },
      ]),
      execute: (entry) => {
        const toSend = { name: entry.name, value: entry.value };
        entry.value = "";
        preparedRef.entry = undefined;
        return updateFn.call(client, {
          imageId: img.imageId,
          expectedResourceVersion,
          envVarUpserts: [toSend],
          signal: opSignal,
        });
      },
    });
    if (!outcome.ok) {
      if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    ctx.ui?.notify?.(`Updated secret env var on ${cleanOneLine(img.imageId)}.`, "info");
  } catch (err) {
    if (err === PREPARE_ABORT) {
      if (cancelReason && !opSignal.aborted) ctx.ui?.notify?.(cancelReason, "info");
      return;
    }
    // Suppress raw error details to avoid leaking secret env var values.
    ctx.ui?.notify?.(
      "Env var upsert was not confirmed and may have taken effect (error details suppressed to protect secret values).",
      "error",
    );
  } finally {
    if (preparedRef.entry) preparedRef.entry.value = "";
    preparedRef.entry = undefined;
  }
}

async function runEditBaseImageFlow(
  img: CosmosBaseImage,
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (typeof client.updateBaseImage !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support updating base images.", "warning");
    return;
  }
  if (img.resourceVersion === undefined) {
    ctx.ui?.notify?.("Base image is missing resourceVersion; refresh and retry.", "warning");
    return;
  }
  const updateFn = client.updateBaseImage;
  const expectedResourceVersion = img.resourceVersion;

  const displayNameRes = await promptOptionalSingleLine(
    ctx,
    `Display name (current: ${cleanOneLine(img.displayName, "(unnamed)", 40)})`,
    img.displayName,
    opSignal,
    true,
  );
  if (displayNameRes.cancelled) return;
  const descRes = await promptOptionalSingleLine(
    ctx,
    "Description (blank to keep current)",
    img.description ?? "",
    opSignal,
  );
  if (descRes.cancelled) return;
  const visChoice = await pickFromList(
    ctx,
    `Visibility (current: ${cleanOneLine(img.visibility, "unknown")})`,
    [
      { label: "Keep current", value: "keep" as const },
      { label: "tenant", value: "tenant" as const },
      { label: "user", value: "user" as const },
    ],
    { noun: "options", signal: opSignal, filterThreshold: NO_FILTER },
  );
  if (!visChoice || opSignal.aborted) return;
  const reposPrefill = serializeReposPrefill(img.repos);
  const reposRaw = await promptTextContent(
    ctx,
    "Repositories (one per line: owner/name[@branch] or JSON)",
    reposPrefill,
    opSignal,
    reposPrefill.length > 0
      ? { inputPlaceholder: "Leave blank to keep current, or enter [] / JSON…", blankKeepsPrefill: true }
      : undefined,
  );
  if (reposRaw === undefined || opSignal.aborted) return;
  let nextRepos: CosmosBaseImageRepo[] | undefined;
  if (reposRaw !== reposPrefill) {
    const parsedRepos = parseReposText(reposRaw);
    if (!parsedRepos.ok) {
      ctx.ui?.notify?.(parsedRepos.error, "warning");
      return;
    }
    nextRepos = parsedRepos.repos;
  }
  const tagsPrefill = serializeTagsPrefill(img.tags);
  const tagsRaw = await promptTextContent(
    ctx,
    "Tags (one per line: key=value or JSON)",
    tagsPrefill,
    opSignal,
    tagsPrefill.length > 0
      ? { inputPlaceholder: "Leave blank to keep current, or enter {} / JSON…", blankKeepsPrefill: true }
      : undefined,
  );
  if (tagsRaw === undefined || opSignal.aborted) return;
  let nextTags: Record<string, string> | undefined;
  if (tagsRaw !== tagsPrefill) {
    const parsedTags = parseTagsText(tagsRaw);
    if (!parsedTags.ok) {
      ctx.ui?.notify?.(parsedTags.error, "warning");
      return;
    }
    nextTags = parsedTags.tags;
  }

  const nextDisplayName =
    displayNameRes.value !== undefined && displayNameRes.value !== img.displayName
      ? displayNameRes.value
      : undefined;
  const nextDescription =
    descRes.value !== undefined && descRes.value !== img.description
      ? descRes.value
      : undefined;
  const nextVisibility = visChoice === "keep" || visChoice === img.visibility ? undefined : visChoice;

  if (
    nextDisplayName === undefined &&
    nextDescription === undefined &&
    nextVisibility === undefined &&
    nextRepos === undefined &&
    nextTags === undefined
  ) {
    ctx.ui?.notify?.("No changes specified.", "info");
    return;
  }

  const outcome = await runGuardedTuiOnlyMutation({
    action: "update_base_image",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    buildPrompt: () => {
      const fields: ApprovalPromptField[] = [
        { label: "Image ID", value: img.imageId, exact: true },
        { label: "Expected Resource Version", value: String(expectedResourceVersion), exact: true },
        { label: "Display Name", value: `${img.displayName} → ${nextDisplayName ?? img.displayName}` },
        { label: "Description", value: `${img.description ?? "(none)"} → ${nextDescription ?? img.description ?? "(none)"}` },
        { label: "Visibility", value: `${img.visibility ?? "unknown"} → ${nextVisibility ?? img.visibility ?? "unknown"}` },
        { label: "Current Repos", value: "", kind: "json", json: img.repos ?? null },
        nextRepos !== undefined
          ? { label: "New Repos", value: "", kind: "json", json: nextRepos }
          : { label: "New Repos", value: "(unchanged)", kind: "json" },
        { label: "Current Tags", value: "", kind: "json", json: img.tags },
        nextTags !== undefined
          ? { label: "New Tags", value: "", kind: "json", json: nextTags }
          : { label: "New Tags", value: "(unchanged)", kind: "json" },
      ];
      return buildActionApprovalPrompt("Update Base Image", fields);
    },
    execute: () => updateFn.call(client, {
      imageId: img.imageId,
      expectedResourceVersion,
      ...(nextDisplayName !== undefined ? { displayName: nextDisplayName } : {}),
      ...(nextDescription !== undefined ? { description: nextDescription } : {}),
      ...(nextVisibility !== undefined ? { visibility: nextVisibility } : {}),
      ...(nextRepos !== undefined ? { repos: nextRepos } : {}),
      ...(nextTags !== undefined ? { tags: nextTags } : {}),
      signal: opSignal,
    }),
  });
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return;
  }
  ctx.ui?.notify?.(`Updated base image ${cleanOneLine(img.imageId)}.`, "info");
}

async function runCreateBaseImageFlow(
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
  defaultSpaceId?: string,
): Promise<void> {
  if (typeof client.startCreateBaseImage !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support async base image creation.", "warning");
    return;
  }
  const startCreateFn = client.startCreateBaseImage;
  const displayName = await promptRequiredSingleLine(ctx, "Base image display name", "my-env", opSignal, true);
  if (!displayName) return;
  const descRes = await promptOptionalSingleLine(ctx, "Description (optional)", "", opSignal);
  if (descRes.cancelled) return;
  const visChoice = await pickFromList<CosmosBaseImageVisibility>(
    ctx,
    "Visibility",
    [
      { label: "tenant", value: "tenant" },
      { label: "user", value: "user" },
    ],
    { noun: "visibility", signal: opSignal, filterThreshold: NO_FILTER },
  );
  if (!visChoice || opSignal.aborted) return;
  const baseImageRes = await promptOptionalSingleLine(ctx, "Base image ref (optional)", "", opSignal);
  if (baseImageRes.cancelled) return;
  const refreshEnabled = await promptYesNo(ctx, "Enable automatic refresh?", "Yes", "No", opSignal);
  if (refreshEnabled === undefined || opSignal.aborted) return;
  const spaceRes = await promptOptionalSingleLine(
    ctx,
    `Space ID (optional${defaultSpaceId ? `, active: ${cleanOneLine(defaultSpaceId)}` : ""})`,
    defaultSpaceId ?? "",
    opSignal,
  );
  if (spaceRes.cancelled) return;
  const regCredRes = await promptOptionalSingleLine(ctx, "Registry credential name (optional)", "", opSignal);
  if (regCredRes.cancelled) return;
  const reposRaw = await promptTextContent(
    ctx,
    "Repositories (optional — owner/name[@branch] per line)",
    "",
    opSignal,
  );
  if (reposRaw === undefined || opSignal.aborted) return;
  const parsedRepos = parseReposText(reposRaw);
  if (!parsedRepos.ok) {
    ctx.ui?.notify?.(parsedRepos.error, "warning");
    return;
  }
  const tagsRaw = await promptTextContent(ctx, "Tags (optional — key=value per line)", "", opSignal);
  if (tagsRaw === undefined || opSignal.aborted) return;
  const parsedTags = parseTagsText(tagsRaw);
  if (!parsedTags.ok) {
    ctx.ui?.notify?.(parsedTags.error, "warning");
    return;
  }
  const addEnvVars = await promptYesNo(
    ctx,
    "Add TUI-only secret env vars?",
    "Yes (masked input)",
    "No",
    opSignal,
  );
  if (addEnvVars === undefined || opSignal.aborted) return;

  const idempotencyKey = randomUUID();
  const preparedRef: { envVars: CosmosBaseImageEnvVarUpsert[] } = { envVars: [] };
  const outcome = await runGuardedTuiOnlyMutation<
    StartCreateBaseImageResult | undefined,
    CosmosBaseImageEnvVarUpsert[]
  >({
    action: "create_base_image",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    prepare: async () => {
      if (!addEnvVars) return [];
      const collected = await collectEnvVarUpserts(ctx, opSignal);
      if (!collected) throw PREPARE_ABORT;
      preparedRef.envVars = collected;
      return collected;
    },
    buildPrompt: (envVars) => buildActionApprovalPrompt("Create Base Image (async)", [
      { label: "Display Name", value: displayName, exact: true },
      { label: "Description", value: descRes.value ?? "(none)" },
      { label: "Visibility", value: visChoice, exact: true },
      { label: "Base Image Ref", value: baseImageRes.value ?? "(default)" },
      { label: "Refresh Enabled", value: refreshEnabled ? "yes" : "no" },
      { label: "Space ID", value: spaceRes.value ?? defaultSpaceId ?? "(none)", exact: true },
      { label: "Registry Credential", value: regCredRes.value ?? "(none)", exact: true },
      { label: "Repos", value: formatReposSummary(parsedRepos.repos) },
      { label: "Tags", value: formatTagsSummary(parsedTags.tags) },
      {
        label: "Secret Env Var Names (TUI-only)",
        value: envVars.length > 0 ? envVars.map((e) => e.name).join(", ") : "(none)",
      },
      { label: "Idempotency Key", value: idempotencyKey, exact: true },
    ]),
    execute: (envVars) => {
      const payloadEnvVars = envVars.map((e) => ({ name: e.name, value: e.value }));
      for (const e of envVars) e.value = "";
      preparedRef.envVars = [];
      return runWithSameKeyRetry(ctx, "Create base image", idempotencyKey, opSignal, (key) =>
        startCreateFn.call(client, {
          displayName,
          ...(descRes.value ? { description: descRes.value } : {}),
          visibility: visChoice,
          ...(baseImageRes.value ? { baseImage: baseImageRes.value } : {}),
          refreshEnabled,
          ...(parsedRepos.repos.length > 0 ? { repos: parsedRepos.repos } : {}),
          ...(payloadEnvVars.length > 0 ? { envVarUpserts: payloadEnvVars } : {}),
          ...(Object.keys(parsedTags.tags).length > 0 ? { tags: parsedTags.tags } : {}),
          ...(spaceRes.value || defaultSpaceId ? { spaceId: spaceRes.value ?? defaultSpaceId } : {}),
          ...(regCredRes.value ? { registryCredentialName: regCredRes.value } : {}),
          idempotencyKey: key,
          signal: opSignal,
        }),
      );
    },
  }).catch((err: unknown) => {
    if (err === PREPARE_ABORT) return { ok: false as const, reason: "Base image creation cancelled." };
    return {
      ok: false as const,
      reason: addEnvVars
        ? "Base image creation failed (error details suppressed to protect secret env vars)."
        : sanitizeCosmosErrorMessage(err),
    };
  });
  for (const e of preparedRef.envVars) e.value = "";
  preparedRef.envVars = [];
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return;
  }
  if (!outcome.value) return;
  ctx.ui?.notify?.(
    `Started create for ${cleanOneLine(outcome.value.environment.imageId)} (operation ${cleanOneLine(outcome.value.operation.operationId)}).`,
    "info",
  );
  await watchEnvironmentOperation(
    client,
    ctx,
    deps,
    opSignal,
    outcome.value.operation.operationId,
    `Create ${displayName}`,
  );
}

async function runBaseImageDetailFlow(
  imageId: string,
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  for (;;) {
    if (typeof client.getEnvironment !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support inspecting environments.", "warning");
      return;
    }
    const detail = await client.getEnvironment({ baseImageId: imageId }, opSignal);
    if (opSignal.aborted) return;
    const img = detail.baseImage;
    if (!img) {
      ctx.ui?.notify?.(`Base image ${cleanOneLine(imageId)} details were unavailable.`, "warning");
      return;
    }
    const title = `Base Image: ${cleanOneLine(img.displayName || img.imageId, img.imageId, 50)}`;
    const cardChoice = await showDetailCard(ctx, {
      title,
      lines: formatBaseImageDetailLines(img),
      acceptLabel: "Actions",
      backLabel: "Back",
      signal: opSignal,
    });
    if (opSignal.aborted || cardChoice !== "accept") return;

    const action = await pickFromList(
      ctx,
      `Actions: ${cleanOneLine(img.displayName || img.imageId, img.imageId, 44)}`,
      [
        { label: "Edit metadata / repos / tags", value: "edit" as const },
        { label: "Manage env vars (TUI-only secret upsert/delete)", value: "env_vars" as const },
        { label: "Rebuild (async + live poll)", value: "rebuild" as const },
        { label: "Refresh (async + live poll)", value: "refresh" as const },
        { label: "Update snapshot (async + live poll)", value: "update_snapshot" as const },
        { label: "Reconcile repositories (async + live poll)", value: "reconcile" as const },
        { label: "View active operation / cancel", value: "active_op" as const },
        { label: "Browse builds", value: "builds" as const },
        { label: "Browse versions", value: "versions" as const },
        { label: "Duplicate", value: "duplicate" as const },
        { label: "Restore", value: "restore" as const },
        { label: "Delete", value: "delete" as const },
      ],
      { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER },
    );
    if (!action || opSignal.aborted) continue;

    if (action === "edit") {
      await runEditBaseImageFlow(img, client, ctx, deps, opSignal);
      continue;
    }
    if (action === "env_vars") {
      await runManageBaseImageEnvVarsFlow(img, client, ctx, deps, opSignal);
      continue;
    }
    if (action === "rebuild") {
      if (typeof client.startRebuildBaseImage !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support async rebuild.", "warning");
        continue;
      }
      const rebuildFn = client.startRebuildBaseImage;
      const baseRefRes = await promptOptionalSingleLine(ctx, "Base image ref override (optional)", "", opSignal);
      if (baseRefRes.cancelled) continue;
      const regRes = await promptOptionalSingleLine(ctx, "Registry credential name (optional)", "", opSignal);
      if (regRes.cancelled) continue;
      const provRes = await promptOptionalSingleLine(ctx, "Provision script? (leave blank to skip, type 'edit' to open editor)", "", opSignal);
      if (provRes.cancelled) continue;
      let provisionScript: string | undefined;
      if (provRes.value?.toLowerCase() === "edit") {
        const text = await promptTextContent(ctx, "Provision script", "", opSignal);
        if (text === undefined || opSignal.aborted) continue;
        if (text.length > 0) provisionScript = text;
      } else if (provRes.value) {
        provisionScript = provRes.value;
      }
      const idempotencyKey = randomUUID();
      const outcome = await runGuardedTuiOnlyMutation<StartEnvironmentOperationResult | undefined>({
        action: "rebuild_base_image",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt("Rebuild Base Image (async)", [
          { label: "Image ID", value: img.imageId, exact: true },
          { label: "Base Image Ref", value: baseRefRes.value ?? "(default)" },
          { label: "Registry Credential", value: regRes.value ?? "(none)", exact: true },
          { label: "Provision Script", value: provisionScript ?? "(default)", kind: "payload" },
          { label: "Idempotency Key", value: idempotencyKey, exact: true },
        ]),
        execute: () => runWithSameKeyRetry(ctx, "Rebuild base image", idempotencyKey, opSignal, (key) =>
          rebuildFn.call(client, {
            environmentId: img.imageId,
            idempotencyKey: key,
            ...(baseRefRes.value ? { baseImageRef: baseRefRes.value } : {}),
            ...(regRes.value ? { registryCredentialName: regRes.value } : {}),
            ...(provisionScript ? { provisionScript } : {}),
            signal: opSignal,
          }),
        ),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      if (outcome.value) {
        await watchEnvironmentOperation(client, ctx, deps, opSignal, outcome.value.operation.operationId, `Rebuild ${img.displayName}`);
      }
      continue;
    }
    if (action === "refresh") {
      if (typeof client.startRefreshBaseImage !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support async refresh.", "warning");
        continue;
      }
      const refreshFn = client.startRefreshBaseImage;
      const idempotencyKey = randomUUID();
      const outcome = await runGuardedTuiOnlyMutation<StartEnvironmentOperationResult | undefined>({
        action: "refresh_base_image",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt("Refresh Base Image (async)", [
          { label: "Image ID", value: img.imageId, exact: true },
          { label: "Idempotency Key", value: idempotencyKey, exact: true },
        ]),
        execute: () => runWithSameKeyRetry(ctx, "Refresh base image", idempotencyKey, opSignal, (key) =>
          refreshFn.call(client, { environmentId: img.imageId, idempotencyKey: key, signal: opSignal }),
        ),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      if (outcome.value) {
        await watchEnvironmentOperation(client, ctx, deps, opSignal, outcome.value.operation.operationId, `Refresh ${img.displayName}`);
      }
      continue;
    }
    if (action === "update_snapshot") {
      if (typeof client.startUpdateEnvironmentSnapshot !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support async snapshot update.", "warning");
        continue;
      }
      if (img.currentVersion === undefined) {
        ctx.ui?.notify?.("Base image is missing currentVersion; rebuild first or refresh.", "warning");
        continue;
      }
      const expectedCurrentVersion = String(img.currentVersion);
      const script = await promptTextContent(ctx, "Snapshot update script", "", opSignal);
      if (script === undefined || opSignal.aborted) continue;
      if (script.trim().length === 0) {
        ctx.ui?.notify?.("Snapshot update script must not be empty.", "warning");
        continue;
      }
      const updateSnapFn = client.startUpdateEnvironmentSnapshot;
      const idempotencyKey = randomUUID();
      const outcome = await runGuardedTuiOnlyMutation<StartEnvironmentOperationResult | undefined>({
        action: "update_environment_snapshot",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt("Update Environment Snapshot (async)", [
          { label: "Image ID", value: img.imageId, exact: true },
          { label: "Expected Current Version", value: expectedCurrentVersion, exact: true },
          { label: "Script", value: script, kind: "payload" },
          { label: "Idempotency Key", value: idempotencyKey, exact: true },
        ]),
        execute: () => runWithSameKeyRetry(ctx, "Update snapshot", idempotencyKey, opSignal, (key) =>
          updateSnapFn.call(client, {
            environmentId: img.imageId,
            script,
            expectedCurrentVersion,
            idempotencyKey: key,
            signal: opSignal,
          }),
        ),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      if (outcome.value) {
        await watchEnvironmentOperation(client, ctx, deps, opSignal, outcome.value.operation.operationId, `Snapshot ${img.displayName}`);
      }
      continue;
    }
    if (action === "reconcile") {
      if (typeof client.startReconcileBaseImageRepositories !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support reconciling repositories.", "warning");
        continue;
      }
      const reposPrefill = serializeReposPrefill(img.repos);
      const reposRaw = await promptTextContent(
        ctx,
        "Repositories to reconcile (owner/name[@branch] per line or JSON)",
        reposPrefill,
        opSignal,
        reposPrefill.length > 0
          ? { inputPlaceholder: "Leave blank to keep current, or enter [] / JSON…", blankKeepsPrefill: true }
          : undefined,
      );
      if (reposRaw === undefined || opSignal.aborted) continue;
      let nextRepos: CosmosBaseImageRepo[] | undefined;
      if (reposRaw !== reposPrefill) {
        const parsedRepos = parseReposText(reposRaw);
        if (!parsedRepos.ok) {
          ctx.ui?.notify?.(parsedRepos.error, "warning");
          continue;
        }
        nextRepos = parsedRepos.repos;
      }
      const reconcileFn = client.startReconcileBaseImageRepositories;
      const idempotencyKey = randomUUID();
      const outcome = await runGuardedTuiOnlyMutation<StartEnvironmentOperationResult | undefined>({
        action: "reconcile_base_image_repos",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt("Reconcile Base Image Repositories (async)", [
          { label: "Image ID", value: img.imageId, exact: true },
          { label: "Expected Resource Version", value: img.resourceVersion !== undefined ? String(img.resourceVersion) : "(none)", exact: true },
          { label: "Expected Current Version", value: img.currentVersion !== undefined ? String(img.currentVersion) : "(none)", exact: true },
          { label: "Current Repos", value: "", kind: "json", json: img.repos ?? null },
          nextRepos !== undefined
            ? { label: "New Repos", value: "", kind: "json", json: nextRepos }
            : { label: "New Repos", value: "(unchanged)", kind: "json" },
          { label: "Idempotency Key", value: idempotencyKey, exact: true },
        ]),
        execute: () => runWithSameKeyRetry(ctx, "Reconcile repos", idempotencyKey, opSignal, (key) =>
          reconcileFn.call(client, {
            environmentId: img.imageId,
            ...(img.resourceVersion !== undefined ? { expectedResourceVersion: img.resourceVersion } : {}),
            ...(img.currentVersion !== undefined ? { expectedCurrentVersion: String(img.currentVersion) } : {}),
            ...(nextRepos !== undefined ? { repos: nextRepos } : {}),
            idempotencyKey: key,
            signal: opSignal,
          }),
        ),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      if (outcome.value) {
        await watchEnvironmentOperation(client, ctx, deps, opSignal, outcome.value.operation.operationId, `Reconcile ${img.displayName}`);
      }
      continue;
    }
    if (action === "active_op") {
      if (typeof client.getActiveEnvironmentOperation !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support checking active operations.", "warning");
        continue;
      }
      const op = await client.getActiveEnvironmentOperation(img.imageId, opSignal);
      if (opSignal.aborted) return;
      if (!op) {
        ctx.ui?.notify?.("No active operation for this base image.", "info");
        continue;
      }
      const opAction = await showDetailCard(ctx, {
        title: `Active Op: ${cleanOneLine(op.operationId, op.operationId, 48)}`,
        lines: formatOperationDetailLines(op),
        acceptLabel: "Watch live",
        extraActions: [{ label: "Cancel operation", value: "cancel" }],
        backLabel: "Back",
        signal: opSignal,
      });
      if (opAction === "accept") {
        await watchEnvironmentOperation(client, ctx, deps, opSignal, op.operationId, `Op ${op.operationType}`);
      } else if (opAction === "cancel") {
        await runCancelOperationFlow(client, ctx, deps, opSignal, op.operationId);
      }
      continue;
    }
    if (action === "builds") {
      if (typeof client.listBaseImageBuilds !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support listing builds.", "warning");
        continue;
      }
      const res = await client.listBaseImageBuilds({ imageId: img.imageId, includeUpdateScripts: false, signal: opSignal });
      if (opSignal.aborted) return;
      const pickedBuild = await pickFromList<CosmosBaseImageBuild>(
        ctx,
        `Builds: ${cleanOneLine(img.displayName || img.imageId, img.imageId, 40)}`,
        res.builds.map((b) => ({
          label: `v${cleanOneLine(b.version, "?")}${b.status ? ` [${cleanOneLine(b.status)}]` : ""}`,
          description: `${cleanOneLine(b.createdAt, "")}${b.hasUpdateScript ? " · hasUpdateScript" : ""}`,
          value: b,
        })),
        { noun: "builds", signal: opSignal },
      );
      if (!pickedBuild || opSignal.aborted) continue;
      const sanitizedBuild: CosmosBaseImageBuild = pickedBuild.errorMessage
        ? { ...pickedBuild, errorMessage: sanitizeCosmosErrorMessage(pickedBuild.errorMessage) }
        : pickedBuild;
      await showDetailCard(ctx, {
        title: `Build v${cleanOneLine(pickedBuild.version, "?")}`,
        lines: formatBudgetedDetailLines(sanitizedBuild),
        backLabel: "Back",
        signal: opSignal,
      });
      continue;
    }
    if (action === "versions") {
      if (typeof client.listBaseImageVersions !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support listing versions.", "warning");
        continue;
      }
      const res = await client.listBaseImageVersions({ imageId: img.imageId, signal: opSignal });
      if (opSignal.aborted) return;
      const pickedVer = await pickFromList<CosmosBaseImageVersion>(
        ctx,
        `Versions: ${cleanOneLine(img.displayName || img.imageId, img.imageId, 40)}`,
        res.versions.map((v) => ({
          label: `rev ${cleanOneLine(String(v.resourceVersion))} [${cleanOneLine(v.changeType, "change")}]`,
          description: `by ${cleanOneLine(v.modifiedBy, "unknown")}${v.modifiedAt ? ` · ${cleanOneLine(v.modifiedAt)}` : ""}`,
          value: v,
        })),
        { noun: "versions", signal: opSignal },
      );
      if (!pickedVer || opSignal.aborted) continue;
      const fullVer = typeof client.getBaseImageVersion === "function"
        ? await client.getBaseImageVersion({ imageId: img.imageId, resourceVersion: pickedVer.resourceVersion, signal: opSignal })
        : pickedVer;
      if (opSignal.aborted) return;
      await showDetailCard(ctx, {
        title: `Version rev ${cleanOneLine(String(fullVer.resourceVersion))}`,
        lines: formatBudgetedDetailLines(fullVer),
        backLabel: "Back",
        signal: opSignal,
      });
      continue;
    }
    if (action === "duplicate") {
      if (typeof client.duplicateBaseImage !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support duplicating base images.", "warning");
        continue;
      }
      const dupFn = client.duplicateBaseImage;
      const newName = await promptRequiredSingleLine(ctx, "New display name", `${img.displayName}-copy`, opSignal, true);
      if (!newName) continue;
      const visChoice = await pickFromList(
        ctx,
        "Visibility for duplicate",
        [
          { label: "Keep source visibility", value: "keep" as const },
          { label: "tenant", value: "tenant" as const },
          { label: "user", value: "user" as const },
        ],
        { noun: "options", signal: opSignal, filterThreshold: NO_FILTER },
      );
      if (!visChoice || opSignal.aborted) continue;
      const nextVis = visChoice === "keep" ? parseVisibility(img.visibility) : visChoice;
      const outcome = await runGuardedTuiOnlyMutation({
        action: "duplicate_base_image",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt("Duplicate Base Image", [
          { label: "Source Image ID", value: img.imageId, exact: true },
          { label: "New Display Name", value: newName, exact: true },
          { label: "Visibility", value: nextVis ?? "(source default)", exact: true },
        ]),
        execute: () => dupFn.call(client, {
          sourceImageId: img.imageId,
          newDisplayName: newName,
          ...(nextVis ? { visibility: nextVis } : {}),
          signal: opSignal,
        }),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      ctx.ui?.notify?.(`Duplicated to ${cleanOneLine(outcome.value.imageId)}.`, "info");
      continue;
    }
    if (action === "restore") {
      if (typeof client.restoreBaseImage !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support restoring base images.", "warning");
        continue;
      }
      const restoreFn = client.restoreBaseImage;
      const outcome = await runGuardedTuiOnlyMutation({
        action: "restore_base_image",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt("Restore Base Image", [
          { label: "Image ID", value: img.imageId, exact: true },
          { label: "Display Name", value: img.displayName },
        ]),
        execute: () => restoreFn.call(client, img.imageId, opSignal),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      ctx.ui?.notify?.(`Restored base image ${cleanOneLine(outcome.value.imageId)}.`, "info");
      continue;
    }
    if (action === "delete") {
      if (typeof client.deleteBaseImage !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support deleting base images.", "warning");
        continue;
      }
      const deleteFn = client.deleteBaseImage;
      const outcome = await runGuardedTuiOnlyMutation({
        action: "delete_base_image",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt(
          "Delete Base Image",
          [
            { label: "Warning", value: `${DESTRUCTIVE_WARNING}: deletes this base image.` },
            { label: "Image ID", value: img.imageId, exact: true },
            { label: "Display Name", value: img.displayName },
          ],
          { header: DESTRUCTIVE_WARNING },
        ),
        execute: () => deleteFn.call(client, img.imageId, opSignal),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      ctx.ui?.notify?.(`Deleted base image ${cleanOneLine(img.imageId)}.`, "info");
      return;
    }
  }
}

// --- Daemon Pool flows ---

async function promptPoolConnectorXor(
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
  allowKeepCurrent: boolean,
): Promise<{ cancelled: true } | { cancelled: false; connectorUserId?: string; connectorServiceAccount?: string }> {
  const options: Array<CosmosListItem<"keep" | "none" | "user" | "sa">> = [
    ...(allowKeepCurrent ? [{ label: "Keep current connector", value: "keep" as const }] : []),
    ...(!allowKeepCurrent ? [{ label: "No connector", value: "none" as const }] : []),
    { label: "Connector user ID (mutually exclusive)", value: "user" as const },
    { label: "Connector service account (mutually exclusive)", value: "sa" as const },
  ];
  const mode = await pickFromList(ctx, "Daemon Pool Connector (XOR)", options, {
    noun: "options",
    signal: opSignal,
    filterThreshold: NO_FILTER,
  });
  if (!mode || opSignal.aborted) return { cancelled: true };
  if (mode === "keep" || mode === "none") return { cancelled: false };
  if (mode === "user") {
    const userId = await promptRequiredSingleLine(ctx, "Connector user ID", "user-id", opSignal);
    return userId ? { cancelled: false, connectorUserId: userId } : { cancelled: true };
  }
  const sa = await promptRequiredSingleLine(ctx, "Connector service account name", "sa-name", opSignal);
  return sa ? { cancelled: false, connectorServiceAccount: sa } : { cancelled: true };
}

async function runCreateDaemonPoolFlow(
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
  defaultSpaceId?: string,
): Promise<void> {
  if (typeof client.createPool !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support creating daemon pools.", "warning");
    return;
  }
  const createFn = client.createPool;
  const displayName = await promptRequiredSingleLine(ctx, "Daemon pool display name", "my-pool", opSignal, true);
  if (!displayName) return;
  const descRes = await promptOptionalSingleLine(ctx, "Description (optional)", "", opSignal);
  if (descRes.cancelled) return;
  const visChoice = await pickFromList<CosmosBaseImageVisibility>(
    ctx,
    "Visibility",
    [
      { label: "tenant", value: "tenant" },
      { label: "user", value: "user" },
    ],
    { noun: "visibility", signal: opSignal, filterThreshold: NO_FILTER },
  );
  if (!visChoice || opSignal.aborted) return;
  const isolation = await pickFromList<CosmosPoolWorkspaceIsolation>(
    ctx,
    "Workspace Isolation Policy",
    [
      { label: "unspecified", value: "unspecified" },
      { label: "isolated", value: "isolated" },
      { label: "shared", value: "shared" },
    ],
    { noun: "policies", signal: opSignal, filterThreshold: NO_FILTER },
  );
  if (!isolation || opSignal.aborted) return;
  const connector = await promptPoolConnectorXor(ctx, opSignal, false);
  if (connector.cancelled) return;
  const spaceRes = await promptOptionalSingleLine(
    ctx,
    `Space ID (optional${defaultSpaceId ? `, active: ${cleanOneLine(defaultSpaceId)}` : ""})`,
    defaultSpaceId ?? "",
    opSignal,
  );
  if (spaceRes.cancelled) return;
  const outcome = await runGuardedTuiOnlyMutation({
    action: "create_daemon_pool",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    buildPrompt: () => buildActionApprovalPrompt("Create Daemon Pool", [
      { label: "Display Name", value: displayName, exact: true },
      { label: "Description", value: descRes.value ?? "(none)" },
      { label: "Visibility", value: visChoice, exact: true },
      { label: "Workspace Isolation", value: isolation, exact: true },
      { label: "Connector User ID", value: connector.connectorUserId ?? "(none)", exact: true },
      { label: "Connector Service Account", value: connector.connectorServiceAccount ?? "(none)", exact: true },
      { label: "Space ID", value: spaceRes.value ?? defaultSpaceId ?? "(none)", exact: true },
    ]),
    execute: () => createFn.call(client, {
      displayName,
      ...(descRes.value ? { description: descRes.value } : {}),
      visibility: visChoice,
      workspaceIsolationPolicy: isolation,
      ...(connector.connectorUserId ? { connectorUserId: connector.connectorUserId } : {}),
      ...(connector.connectorServiceAccount ? { connectorServiceAccount: connector.connectorServiceAccount } : {}),
      ...(spaceRes.value || defaultSpaceId ? { spaceId: spaceRes.value ?? defaultSpaceId } : {}),
      signal: opSignal,
    }),
  });
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return;
  }
  ctx.ui?.notify?.(`Created daemon pool ${cleanOneLine(outcome.value.id)}.`, "info");
}

async function runDaemonPoolDetailFlow(
  poolId: string,
  summary: CosmosCloudEnvironment | undefined,
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  for (;;) {
    if (typeof client.getEnvironment !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support inspecting daemon pools.", "warning");
      return;
    }
    const detail = await client.getEnvironment({ daemonPoolId: poolId }, opSignal);
    if (opSignal.aborted) return;
    const pool = detail.pool;
    if (!pool) {
      ctx.ui?.notify?.(`Daemon pool ${cleanOneLine(poolId)} details were unavailable.`, "warning");
      return;
    }
    const cardAction = await showDetailCard(ctx, {
      title: `Pool: ${cleanOneLine(pool.displayName || pool.id, pool.id, 50)}`,
      lines: formatDaemonPoolDetailLines(pool, summary ?? detail.summary),
      acceptLabel: "Inspect pool daemons",
      extraActions: [
        { label: "Edit pool", value: "edit" },
        { label: "Delete pool", value: "delete" },
      ],
      backLabel: "Back",
      signal: opSignal,
    });
    if (opSignal.aborted || cardAction === "back") return;
    if (cardAction === "accept") {
      if (typeof client.listPoolDaemons !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support listing pool daemons.", "warning");
        continue;
      }
      const res = await client.listPoolDaemons(pool.id, opSignal);
      if (opSignal.aborted) return;
      const picked = await pickFromList(
        ctx,
        `Daemons in ${cleanOneLine(pool.displayName || pool.id, pool.id, 40)}`,
        res.daemons.map(formatPoolDaemonItem),
        { noun: "daemons", signal: opSignal },
      );
      if (!picked || opSignal.aborted) continue;
      await showDetailCard(ctx, {
        title: `Daemon: ${cleanOneLine(picked.name || picked.vmId, picked.vmId, 50)}`,
        lines: formatBudgetedDetailLines(picked),
        backLabel: "Back",
        signal: opSignal,
      });
      continue;
    }
    if (cardAction === "edit") {
      if (typeof client.updatePool !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support updating daemon pools.", "warning");
        continue;
      }
      if (pool.resourceVersion === undefined) {
        ctx.ui?.notify?.("Pool is missing resourceVersion; refresh and retry.", "warning");
        continue;
      }
      const updateFn = client.updatePool;
      const expectedResourceVersion = pool.resourceVersion;
      const nameRes = await promptOptionalSingleLine(
        ctx,
        `Display name (current: ${cleanOneLine(pool.displayName, "(unnamed)", 40)})`,
        pool.displayName,
        opSignal,
        true,
      );
      if (nameRes.cancelled) continue;
      const descRes = await promptOptionalSingleLine(ctx, "Description (blank to keep current)", pool.description ?? "", opSignal);
      if (descRes.cancelled) continue;
      const visChoice = await pickFromList(
        ctx,
        `Visibility (current: ${cleanOneLine(pool.visibility, "unknown")})`,
        [
          { label: "Keep current", value: "keep" as const },
          { label: "tenant", value: "tenant" as const },
          { label: "user", value: "user" as const },
        ],
        { noun: "options", signal: opSignal, filterThreshold: NO_FILTER },
      );
      if (!visChoice || opSignal.aborted) continue;
      const isolationChoice = await pickFromList(
        ctx,
        `Workspace isolation (current: ${cleanOneLine(pool.workspaceIsolation)})`,
        [
          { label: "Keep current", value: "keep" as const },
          { label: "unspecified", value: "unspecified" as const },
          { label: "isolated", value: "isolated" as const },
          { label: "shared", value: "shared" as const },
        ],
        { noun: "policies", signal: opSignal, filterThreshold: NO_FILTER },
      );
      if (!isolationChoice || opSignal.aborted) continue;
      const connector = await promptPoolConnectorXor(ctx, opSignal, true);
      if (connector.cancelled) continue;
      const nextName =
        nameRes.value !== undefined && nameRes.value !== pool.displayName ? nameRes.value : undefined;
      const nextDesc =
        descRes.value !== undefined && descRes.value !== pool.description ? descRes.value : undefined;
      const nextVis = visChoice === "keep" || visChoice === pool.visibility ? undefined : visChoice;
      const nextIso =
        isolationChoice === "keep" || isolationChoice === pool.workspaceIsolation ? undefined : isolationChoice;
      const nextConnUser =
        connector.connectorUserId !== undefined &&
        (connector.connectorUserId !== pool.daemonConnectorUserId || pool.daemonConnectorServiceAccountName !== undefined)
          ? connector.connectorUserId
          : undefined;
      const nextConnSa =
        connector.connectorServiceAccount !== undefined &&
        (connector.connectorServiceAccount !== pool.daemonConnectorServiceAccountName || pool.daemonConnectorUserId !== undefined)
          ? connector.connectorServiceAccount
          : undefined;
      if (
        nextName === undefined &&
        nextDesc === undefined &&
        nextVis === undefined &&
        nextIso === undefined &&
        nextConnUser === undefined &&
        nextConnSa === undefined
      ) {
        ctx.ui?.notify?.("No changes specified.", "info");
        continue;
      }
      const outcome = await runGuardedTuiOnlyMutation({
        action: "update_daemon_pool",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt("Update Daemon Pool", [
          { label: "Pool ID", value: pool.id, exact: true },
          { label: "Expected Resource Version", value: String(expectedResourceVersion), exact: true },
          { label: "Display Name", value: `${pool.displayName} → ${nextName ?? pool.displayName}` },
          { label: "Description", value: `${pool.description ?? "(none)"} → ${nextDesc ?? pool.description ?? "(none)"}` },
          { label: "Visibility", value: `${pool.visibility ?? "unknown"} → ${nextVis ?? pool.visibility ?? "unknown"}` },
          { label: "Workspace Isolation", value: `${pool.workspaceIsolation} → ${nextIso ?? pool.workspaceIsolation}` },
          { label: "Connector User ID", value: `${pool.daemonConnectorUserId ?? "(none)"} → ${nextConnUser ?? (nextConnSa ? "(cleared)" : pool.daemonConnectorUserId ?? "(none)")}` },
          { label: "Connector Service Account", value: `${pool.daemonConnectorServiceAccountName ?? "(none)"} → ${nextConnSa ?? (nextConnUser ? "(cleared)" : pool.daemonConnectorServiceAccountName ?? "(none)")}` },
        ]),
        execute: () => updateFn.call(client, {
          poolId: pool.id,
          expectedResourceVersion,
          ...(nextName ? { displayName: nextName } : {}),
          ...(nextDesc ? { description: nextDesc } : {}),
          ...(nextVis !== undefined ? { visibility: nextVis } : {}),
          ...(nextIso !== undefined ? { workspaceIsolationPolicy: nextIso } : {}),
          ...(nextConnUser ? { connectorUserId: nextConnUser } : {}),
          ...(nextConnSa ? { connectorServiceAccount: nextConnSa } : {}),
          signal: opSignal,
        }),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      ctx.ui?.notify?.(`Updated daemon pool ${cleanOneLine(pool.id)}.`, "info");
      continue;
    }
    if (cardAction === "delete") {
      if (typeof client.deletePool !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support deleting daemon pools.", "warning");
        continue;
      }
      const deleteFn = client.deletePool;
      const outcome = await runGuardedTuiOnlyMutation({
        action: "delete_daemon_pool",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt(
          "Delete Daemon Pool",
          [
            { label: "Warning", value: `${DESTRUCTIVE_WARNING}: deletes this daemon pool.` },
            { label: "Pool ID", value: pool.id, exact: true },
            { label: "Display Name", value: pool.displayName },
          ],
          { header: DESTRUCTIVE_WARNING },
        ),
        execute: () => deleteFn.call(client, pool.id, opSignal),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      ctx.ui?.notify?.(`Deleted daemon pool ${cleanOneLine(pool.id)}.`, "info");
      return;
    }
  }
}

// --- Public Flow 1: /cosmos envs ---

export async function browseEnvironments(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return;
  if (typeof client.listCloudEnvironments !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support listing cloud environments.", "warning");
    return;
  }
  const spaceId = resolveUiSpaceId(settings, deps.runtime);
  let includeDeleted = false;

  for (;;) {
    const res = await client.listCloudEnvironments({ spaceId, includeDeleted, signal: opSignal });
    if (opSignal.aborted) return;
    if (res.unavailable) {
      ctx.ui?.notify?.("Cloud environments are unavailable on this tenant.", "info");
      return;
    }
    type EnvMenuItem =
      | { kind: "env"; env: CosmosCloudEnvironment }
      | { kind: "create_image" }
      | { kind: "create_pool" }
      | { kind: "check_op" }
      | { kind: "toggle_deleted" };
    // Items FIRST, then Create / utility / toggle actions.
    const items: Array<CosmosListItem<EnvMenuItem>> = [
      ...res.environments.map((env) => ({
        ...formatEnvironmentItem(env),
        label: env.kind === "base_image"
          ? `${cleanOneLine(env.displayName || env.id, env.id, 60)} [base image]`
          : formatEnvironmentItem(env).label,
        value: { kind: "env" as const, env },
      })),
      { label: "+ Create base image", description: "Async create with live polling", value: { kind: "create_image" } },
      { label: "+ Create daemon pool", description: "Configure connector XOR and isolation", value: { kind: "create_pool" } },
      { label: "Check operation by ID", description: "Inspect, watch, or cancel an environment operation", value: { kind: "check_op" } },
      {
        label: `Toggle include deleted (currently: ${includeDeleted ? "on" : "off"})`,
        value: { kind: "toggle_deleted" },
      },
    ];
    const picked = await pickFromList(ctx, "Cosmos Environments", items, {
      noun: "environments",
      signal: opSignal,
      filterThreshold: NO_FILTER,
    });
    if (!picked || opSignal.aborted) return;
    if (picked.kind === "toggle_deleted") {
      includeDeleted = !includeDeleted;
      continue;
    }
    if (picked.kind === "create_image") {
      await runCreateBaseImageFlow(client, ctx, deps, opSignal, spaceId);
      continue;
    }
    if (picked.kind === "create_pool") {
      await runCreateDaemonPoolFlow(client, ctx, deps, opSignal, spaceId);
      continue;
    }
    if (picked.kind === "check_op") {
      const opId = await promptRequiredSingleLine(ctx, "Environment Operation ID", "op-id", opSignal);
      if (!opId) continue;
      if (typeof client.getEnvironmentOperation !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support inspecting operations.", "warning");
        continue;
      }
      const op = await client.getEnvironmentOperation(opId, opSignal);
      if (opSignal.aborted) return;
      const opAction = await showDetailCard(ctx, {
        title: `Operation: ${cleanOneLine(op.operationId, op.operationId, 48)}`,
        lines: formatOperationDetailLines(op),
        acceptLabel: "Watch live",
        extraActions: [{ label: "Cancel operation", value: "cancel" }],
        backLabel: "Back",
        signal: opSignal,
      });
      if (opAction === "accept") {
        await watchEnvironmentOperation(client, ctx, deps, opSignal, op.operationId, `Op ${op.operationType}`);
      } else if (opAction === "cancel") {
        await runCancelOperationFlow(client, ctx, deps, opSignal, op.operationId);
      }
      continue;
    }
    const env = picked.env;
    if (env.kind === "base_image") {
      await runBaseImageDetailFlow(env.id, client, ctx, deps, opSignal);
    } else if (env.kind === "daemon_pool") {
      await runDaemonPoolDetailFlow(env.id, env, client, ctx, deps, opSignal);
    } else {
      await showDetailCard(ctx, {
        title: `Daemon: ${cleanOneLine(env.displayName || env.id, env.id, 50)}`,
        lines: formatBudgetedDetailLines(env),
        backLabel: "Back",
        signal: opSignal,
      });
    }
  }
}

// --- Public Flow 2: /cosmos tunnels [agentId] ---

function formatTunnelDetailLines(t: CosmosTunnel): string[] {
  return [
    `Tunnel ID: ${cleanOneLine(t.tunnelId, "")}`,
    `Agent ID: ${cleanOneLine(t.agentId, "")}`,
    `VM ID: ${cleanOneLine(t.vmId, "(none)")}`,
    `Host: ${cleanOneLine(t.host, "(none)")}`,
    `Target: ${cleanOneLine(t.localHost, "127.0.0.1")}:${String(t.localPort)}`,
    `Status: ${cleanOneLine(t.status, "unspecified")}`,
    `Label: ${cleanOneLine(t.label, "(none)")}`,
    `Mode: ${String(t.mode)}`,
    `Created At: ${cleanOneLine(t.createdAt, "(none)")}`,
    `Expires At: ${cleanOneLine(t.expiresAt, "(none)")}`,
  ];
}

export async function browseTunnels(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
  initialAgentId?: string,
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return;
  if (typeof client.listTunnels !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support listing tunnels.", "warning");
    return;
  }
  let agentId: string | undefined;
  if (initialAgentId !== undefined) {
    try {
      agentId = validateRequiredId(initialAgentId, "agentId");
    } catch (err) {
      ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
      return;
    }
  } else {
    agentId = deps.runtime.getAttachment()?.agentId ?? undefined;
  }
  if (!agentId) {
    agentId = await promptRequiredSingleLine(ctx, "Agent ID for tunnels", "agent-id", opSignal);
    if (!agentId) return;
  }

  for (;;) {
    const res = await client.listTunnels(agentId, opSignal);
    if (opSignal.aborted) return;
    type TunnelMenuItem = { kind: "tunnel"; tunnel: CosmosTunnel } | { kind: "open" };
    const items: Array<CosmosListItem<TunnelMenuItem>> = [
      ...res.tunnels.map((t) => ({
        label: `${cleanOneLine(t.label || t.tunnelId, t.tunnelId, 48)} [${cleanOneLine(t.status)}]`,
        description: `${cleanOneLine(t.localHost || "127.0.0.1")}:${String(t.localPort)} · id:${cleanOneLine(t.tunnelId)}`,
        searchText: `${t.tunnelId} ${t.label} ${t.host} ${t.status}`,
        value: { kind: "tunnel" as const, tunnel: t },
      })),
      { label: "+ Open tunnel", description: "Expose a loopback port on this session", value: { kind: "open" } },
    ];
    const picked = await pickFromList(ctx, `Tunnels: ${cleanOneLine(agentId, agentId, 40)}`, items, {
      noun: "tunnels",
      signal: opSignal,
      filterThreshold: NO_FILTER,
    });
    if (!picked || opSignal.aborted) return;
    if (picked.kind === "open") {
      if (typeof client.openTunnel !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support opening tunnels.", "warning");
        continue;
      }
      const openFn = client.openTunnel;
      const rawPort = await promptRequiredSingleLine(ctx, "Local port (1-65535)", "3000", opSignal);
      if (!rawPort) continue;
      if (!/^[0-9]+$/.test(rawPort)) {
        ctx.ui?.notify?.("Invalid localPort: must be an integer between 1 and 65535.", "warning");
        continue;
      }
      const localPort = Number(rawPort);
      if (!Number.isSafeInteger(localPort) || localPort < 1 || localPort > 65535) {
        ctx.ui?.notify?.("Invalid localPort: must be an integer between 1 and 65535.", "warning");
        continue;
      }
      const hostRes = await promptOptionalSingleLine(ctx, "VM loopback host (default: 127.0.0.1)", "127.0.0.1", opSignal);
      if (hostRes.cancelled) continue;
      let localHost: string;
      try {
        localHost = validateLoopbackTunnelHost(hostRes.value ?? "127.0.0.1", TUNNEL_OPEN_ENDPOINT);
      } catch (err) {
        ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
        continue;
      }
      const labelRes = await promptOptionalSingleLine(ctx, "Label (optional)", "", opSignal);
      if (labelRes.cancelled) continue;
      const hostPort = localHost.includes(":") ? `[${localHost}]:${String(localPort)}` : `${localHost}:${String(localPort)}`;
      const openHeader = `${NETWORK_EXPOSURE_WARNING}: exposes loopback port ${hostPort} on the cloud agent VM through a tunnel host.`;
      const outcome = await runGuardedTuiOnlyMutation({
        action: "open_tunnel",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt(
          "Open Cloud Tunnel",
          [
            { label: "Warning", value: openHeader },
            { label: "Agent ID", value: agentId, exact: true },
            { label: "VM Loopback Host", value: localHost, exact: true },
            { label: "VM Port", value: String(localPort), exact: true },
            { label: "Label", value: labelRes.value ?? "(none)" },
            { label: "Activate", value: "true" },
          ],
          { header: openHeader },
        ),
        execute: () => openFn.call(client, {
          agentId,
          localPort,
          localHost,
          ...(labelRes.value ? { label: labelRes.value } : {}),
          activate: true,
          signal: opSignal,
        }),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      const t = outcome.value;
      await showDetailCard(ctx, {
        title: `Tunnel Opened: ${cleanOneLine(t.tunnelId, t.tunnelId, 48)}`,
        lines: [
          `Tunnel ID: ${cleanOneLine(t.tunnelId, "")}`,
          `Host: ${cleanOneLine(t.host, "(none)")}`,
          `Target: ${cleanOneLine(t.localHost || localHost)}:${String(t.localPort)}`,
          `Status: ${cleanOneLine(t.status)}`,
          `Expires At: ${cleanOneLine(t.expiresAt, "(none)")}`,
        ],
        backLabel: "Back",
        signal: opSignal,
      });
      continue;
    }

    const tunnel = picked.tunnel;
    const cardChoice = await showDetailCard(ctx, {
      title: `Tunnel: ${cleanOneLine(tunnel.label || tunnel.tunnelId, tunnel.tunnelId, 48)}`,
      lines: formatTunnelDetailLines(tunnel),
      acceptLabel: "Close tunnel",
      backLabel: "Back",
      signal: opSignal,
    });
    if (opSignal.aborted || cardChoice !== "accept") continue;
    if (typeof client.closeTunnel !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support closing tunnels.", "warning");
      continue;
    }
    const closeFn = client.closeTunnel;
    const reasonRes = await promptOptionalSingleLine(ctx, "Close reason (optional)", "", opSignal);
    if (reasonRes.cancelled) continue;
    const outcome = await runGuardedTuiOnlyMutation({
      action: "close_tunnel",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => buildActionApprovalPrompt(
        "Close Cloud Tunnel",
        [
          { label: "Tunnel ID", value: tunnel.tunnelId, exact: true },
          { label: "Agent ID", value: tunnel.agentId, exact: true },
          { label: "Target", value: `${tunnel.localHost || "127.0.0.1"}:${String(tunnel.localPort)}`, exact: true },
          { label: "Reason", value: reasonRes.value ?? "(none)" },
        ],
        { header: `${NETWORK_EXPOSURE_WARNING}: closing this tunnel terminates active forwarded connections.` },
      ),
      execute: () => closeFn.call(client, {
        tunnelId: tunnel.tunnelId,
        ...(reasonRes.value ? { reason: reasonRes.value } : {}),
        signal: opSignal,
      }),
    });
    if (!outcome.ok) {
      if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
      continue;
    }
    ctx.ui?.notify?.(`Closed tunnel ${cleanOneLine(tunnel.tunnelId)}.`, "info");
  }
}

// --- Public Flow 3 & 4: Private Networks & TUI-only Install Token ---

function formatPrincipal(p: CosmosNetworkGrant): string {
  return p.principalId ? `${cleanOneLine(p.principalType)}:${cleanOneLine(p.principalId)}` : cleanOneLine(p.principalType);
}

function formatReplicaDetailLines(replicas: readonly CosmosPrivateNetworkReplica[]): string[] {
  if (replicas.length === 0) return ["(no replicas)"];
  const lines: string[] = [];
  for (const r of replicas) {
    lines.push(
      `Replica: ${cleanOneLine(r.replicaId, "(unnamed)")} [${r.attached ? "attached" : "detached"}]${r.status ? ` (${cleanOneLine(r.status)})` : ""}`,
    );
    if (r.connectorVersion) lines.push(`  Connector Version: ${cleanOneLine(r.connectorVersion)}`);
    if (r.configHash) lines.push(`  Config Hash: ${cleanOneLine(r.configHash)}`);
    if (r.connectedAt) lines.push(`  Connected At: ${cleanOneLine(r.connectedAt)}`);
    if (r.lastHeartbeatAt) lines.push(`  Last Heartbeat At: ${cleanOneLine(r.lastHeartbeatAt)}`);
    if (r.statusReportedAt) lines.push(`  Status Reported At: ${cleanOneLine(r.statusReportedAt)}`);
    if (r.routes.length === 0) {
      lines.push("  Routes: (none)");
    } else {
      lines.push(`  Routes (${String(r.routes.length)}):`);
      for (const route of r.routes as readonly CosmosPrivateNetworkReplicaRoute[]) {
        const parts = [cleanOneLine(route.route, "(route)")];
        if (route.egress) parts.push(`egress=${cleanOneLine(route.egress)}`);
        if (route.lastErrorReason && route.lastErrorReason.trim().length > 0) {
          parts.push(`lastError=${cleanOneLine(sanitizeCosmosErrorMessage(redactCosmosSecretObject(route.lastErrorReason)), "", 200)}`);
        }
        if (route.lastErrorAt) parts.push(`lastErrorAt=${cleanOneLine(route.lastErrorAt)}`);
        lines.push(`    - ${parts.join(" · ")}`);
      }
    }
  }
  return clipTextToBudget(neutralizeUntrustedMarkers(lines.join("\n")), MAX_TRANSCRIPT_TOTAL_CHARS).text.split("\n");
}

function formatPrivateNetworkDetailLines(detail: PrivateNetworkDetailDisplay): string[] {
  const n = detail.network;
  const healthText = n.health
    ? `${cleanOneLine(n.health.status, "unknown")}${n.health.reasons.length > 0 ? ` (${n.health.reasons.map((r) => cleanOneLine(r)).join("; ")})` : ""}`
    : "(none)";
  // Allowlisted metadata ONLY — NEVER echoes secret tokens or setupUrl.
  return [
    `Tunnel ID: ${cleanOneLine(n.tunnelId, "")}`,
    `Name: ${cleanOneLine(n.name, "(unnamed)")}`,
    `Status: ${cleanOneLine(n.status, "unknown")}`,
    `Version: ${n.version !== undefined ? String(n.version) : "(none)"}`,
    `Tunnel Domain: ${cleanOneLine(n.tunnelDomain, "(none)")}`,
    `Auto-Approve CA: ${n.autoApproveCa === undefined ? "unknown" : n.autoApproveCa ? "yes" : "no"}`,
    `Source CIDRs: ${n.sourceCidrs.length > 0 ? n.sourceCidrs.map((c) => cleanOneLine(c)).join(", ") : "(none)"}`,
    `Health: ${healthText}`,
    `CAs: ${String(detail.cas.length)}`,
    `Federation Rules: ${String(detail.federationRules.length)}`,
    `Default Grants: ${String(detail.defaultGrants.length)}`,
    ...(n.createdAt ? [`Created At: ${cleanOneLine(n.createdAt)}`] : []),
    ...(n.updatedAt ? [`Updated At: ${cleanOneLine(n.updatedAt)}`] : []),
    ...(n.archivedAt ? [`Archived At: ${cleanOneLine(n.archivedAt)}`] : []),
  ];
}

async function promptNetworkPrincipal(
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<CosmosNetworkPrincipal | undefined> {
  const principalType = await pickFromList<CosmosNetworkPrincipalType>(
    ctx,
    "Principal Type",
    COSMOS_NETWORK_PRINCIPAL_TYPES.map((t) => ({ label: t, value: t })),
    { noun: "principal types", signal: opSignal, filterThreshold: NO_FILTER },
  );
  if (!principalType || opSignal.aborted) return undefined;
  let principalId = "";
  if (principalType !== "SELF" && principalType !== "TENANT") {
    const entered = await promptRequiredSingleLine(ctx, `Principal ID for ${principalType}`, "principal-id", opSignal);
    if (!entered) return undefined;
    principalId = entered;
  }
  try {
    return validateNetworkPrincipal({ principalType, principalId }, NETWORK_GRANT_ENDPOINT);
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
}

// Strict TUI-only one-time install token flow: checks ephemeral display BEFORE dispatching, never persists token.
export async function runCreateNetworkInstallTokenFlow(
  tunnelId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosPrivateNetworkInstallTokenMeta | undefined> {
  if (!isInteractiveTuiMainSession(ctx)) {
    ctx.ui?.notify?.("Creating a Private Network install token requires an interactive TUI main session.", "warning");
    return undefined;
  }
  if (!hasEphemeralSecretDisplay(ctx)) {
    ctx.ui?.notify?.(
      "Cannot create install token: ephemeral secret display (ctx.ui.custom) is unavailable in this UI.",
      "warning",
    );
    return undefined;
  }
  let validTunnelId: string;
  try {
    validTunnelId = validateRequiredId(tunnelId, "tunnelId");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return undefined;
  if (typeof client.createPrivateNetworkInstallToken !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support creating private network install tokens.", "error");
    return undefined;
  }
  const createTokenFn = client.createPrivateNetworkInstallToken;
  let res: CosmosPrivateNetworkInstallTokenSecret | undefined;
  try {
    const outcome = await runGuardedTuiOnlyMutation({
      action: "create_network_install_token",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => buildActionApprovalPrompt(
        "Create One-Time Private Network Install Token (TUI-only)",
        [
          { label: "Warning", value: `${NETWORK_SECURITY_WARNING}: issues a one-time install credential for this network.` },
          { label: "Tunnel ID", value: validTunnelId, exact: true },
        ],
        { header: NETWORK_SECURITY_WARNING },
      ),
      execute: async () => {
        if (!hasEphemeralSecretDisplay(ctx)) {
          return { displayLost: true as const };
        }
        const secretRes = await createTokenFn.call(client, validTunnelId, opSignal);
        return { displayLost: false as const, secretRes };
      },
    });
    if (!outcome.ok) {
      if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
      return undefined;
    }
    if (outcome.value.displayLost) {
      ctx.ui?.notify?.(
        "Cannot create install token: ephemeral secret display became unavailable; token was not created.",
        "error",
      );
      return undefined;
    }
    res = outcome.value.secretRes;
  } catch {
    ctx.ui?.notify?.(
      "Install token creation failed or was unconfirmed (error details suppressed to protect secret values). Check /cosmos networks install tokens.",
      "error",
    );
    return undefined;
  }

  if (!res) return undefined;
  const shown = await showEphemeralSecretOnce(ctx, {
    title: "Private Network Install Token",
    label: res.tokenId ? `Network ${validTunnelId} · token ${res.tokenId}` : `Network ${validTunnelId}`,
    secret: res.installToken,
    signal: opSignal,
  });
  const tokenMeta: CosmosPrivateNetworkInstallTokenMeta = {
    tokenId: res.tokenId ?? "",
    ...(res.expiresAt ? { expiresAt: res.expiresAt } : {}),
  };
  res.installToken = "";
  if (!shown.shown && !opSignal.aborted) {
    ctx.ui?.notify?.(
      `Install token was issued for ${cleanOneLine(validTunnelId)} but could not be displayed (${shown.reason}). Revoke it in /cosmos networks before retrying.`,
      "error",
    );
  }
  return tokenMeta;
}

async function runNetworkRoutesSubmenu(
  detail: GetPrivateNetworkResult,
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (typeof client.listPrivateNetworkRoutes !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support listing network routes.", "warning");
    return;
  }
  const tunnelId = detail.network.tunnelId;
  for (;;) {
    const res = await client.listPrivateNetworkRoutes(tunnelId, opSignal);
    if (opSignal.aborted) return;
    type RouteMenuItem = { kind: "route"; route: CosmosPrivateNetworkRoute } | { kind: "default_grants" };
    const items: Array<CosmosListItem<RouteMenuItem>> = [
      ...res.routes.map((r) => ({
        label: cleanOneLine(r.name, "(route)"),
        description: `gen:${r.routeGeneration ?? "?"} · grants:${String(r.grants.length)}${r.status ? ` · ${cleanOneLine(r.status)}` : ""}`,
        value: { kind: "route" as const, route: r },
      })),
      {
        label: "Set default grants",
        description: `Current: ${detail.defaultGrants.length} principal(s)`,
        value: { kind: "default_grants" },
      },
    ];
    const picked = await pickFromList(ctx, `Routes & Grants: ${cleanOneLine(detail.network.name || tunnelId, tunnelId, 40)}`, items, {
      noun: "routes",
      signal: opSignal,
      filterThreshold: NO_FILTER,
    });
    if (!picked || opSignal.aborted) return;
    if (picked.kind === "default_grants") {
      if (typeof client.setPrivateNetworkDefaultGrants !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support setting default grants.", "warning");
        continue;
      }
      if (detail.network.version === undefined) {
        ctx.ui?.notify?.("Network is missing version; refresh and retry.", "warning");
        continue;
      }
      const expectedVersion = detail.network.version;
      const setGrantsFn = client.setPrivateNetworkDefaultGrants;
      const nextPrincipals: CosmosNetworkPrincipal[] = [];
      let committed = false;
      for (;;) {
        const choice = await pickFromList(
          ctx,
          `Default grants (${nextPrincipals.length} staged)`,
          [
            { label: "Add principal", value: "add" as const },
            {
              label: nextPrincipals.length === 0 ? "Clear all" : "Done",
              description: nextPrincipals.length === 0
                ? "Proceed to approval with empty default grants list"
                : `Proceed to approval with ${nextPrincipals.length} staged principal(s)`,
              value: "done" as const,
            },
            { label: "Cancel", description: "Return to menu without changes", value: "cancel" as const },
          ],
          { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER },
        );
        if (!choice || choice === "cancel" || opSignal.aborted) break;
        if (choice === "done") {
          committed = true;
          break;
        }
        const p = await promptNetworkPrincipal(ctx, opSignal);
        if (!p || opSignal.aborted) break;
        nextPrincipals.push(p);
      }
      if (!committed || opSignal.aborted) continue;
      const outcome = await runGuardedTuiOnlyMutation({
        action: "set_network_default_grants",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt(
          "Set Private Network Default Grants",
          [
            { label: "Warning", value: `${ACCESS_CHANGE_WARNING}: changes default network access grants.` },
            { label: "Tunnel ID", value: tunnelId, exact: true },
            { label: "Expected Version", value: String(expectedVersion), exact: true },
            { label: "Current Grants", value: "", kind: "json", json: detail.defaultGrants },
            { label: "New Grants", value: "", kind: "json", json: nextPrincipals },
          ],
          { header: ACCESS_CHANGE_WARNING },
        ),
        execute: () => setGrantsFn.call(client, {
          tunnelId,
          expectedVersion,
          principals: nextPrincipals,
          signal: opSignal,
        }),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      notifyNetworkMutationAck(ctx, outcome.value, `Updated default grants for ${cleanOneLine(tunnelId)}.`);
      return;
    }

    const route = picked.route;
    const action = await showDetailCard(ctx, {
      title: `Route: ${cleanOneLine(route.name, "(route)", 50)}`,
      lines: [
        `Name: ${cleanOneLine(route.name)}`,
        `Upstream: ${cleanOneLine(route.upstream, "(none)")}`,
        `Status: ${cleanOneLine(route.status, "unknown")}`,
        `Route Generation: ${route.routeGeneration !== undefined ? String(route.routeGeneration) : "(none)"}`,
        `Grants: ${route.grants.length > 0 ? route.grants.map(formatPrincipal).join(", ") : "(none)"}`,
      ],
      acceptLabel: "Grant / revoke route",
      backLabel: "Back",
      signal: opSignal,
    });
    if (action !== "accept" || opSignal.aborted) continue;
    if (typeof client.grantPrivateNetworkRoute !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support granting or revoking routes.", "warning");
      continue;
    }
    if (route.routeGeneration === undefined) {
      ctx.ui?.notify?.("Route is missing routeGeneration; refresh and retry.", "warning");
      continue;
    }
    const granted = await promptYesNo(ctx, `Route ${cleanOneLine(route.name)}: action?`, "Grant access", "Revoke access", opSignal);
    if (granted === undefined || opSignal.aborted) continue;
    const principal = await promptNetworkPrincipal(ctx, opSignal);
    if (!principal) continue;
    const grantFn = client.grantPrivateNetworkRoute;
    const expectedRouteGeneration = route.routeGeneration;
    const outcome = await runGuardedTuiOnlyMutation({
      action: "grant_network_route",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => buildActionApprovalPrompt(
        granted ? "Grant Private Network Route Access" : "Revoke Private Network Route Access",
        [
          { label: "Warning", value: `${ACCESS_CHANGE_WARNING}: ${granted ? "grants" : "revokes"} route access.` },
          { label: "Tunnel ID", value: tunnelId, exact: true },
          { label: "Route", value: route.name, exact: true },
          { label: "Expected Route Generation", value: String(expectedRouteGeneration), exact: true },
          { label: "Principal", value: formatPrincipal(principal), exact: true },
          { label: "Granted", value: granted ? "true" : "false", exact: true },
        ],
        { header: ACCESS_CHANGE_WARNING },
      ),
      execute: () => grantFn.call(client, {
        tunnelId,
        route: route.name,
        principal,
        granted,
        expectedRouteGeneration,
        signal: opSignal,
      }),
    });
    if (!outcome.ok) {
      if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
      continue;
    }
    notifyNetworkMutationAck(ctx, outcome.value, `${granted ? "Granted" : "Revoked"} route ${cleanOneLine(route.name)}.`);
  }
}

async function runNetworkInstallTokensSubmenu(
  tunnelId: string,
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (typeof client.listPrivateNetworkInstallTokens !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support listing install tokens.", "warning");
    return;
  }
  for (;;) {
    const res = await client.listPrivateNetworkInstallTokens(tunnelId, opSignal);
    if (opSignal.aborted) return;
    type TokenMenuItem = { kind: "token"; token: CosmosPrivateNetworkInstallTokenMeta } | { kind: "create" };
    const items: Array<CosmosListItem<TokenMenuItem>> = [
      ...res.tokens.map((tok) => ({
        label: `${cleanOneLine(tok.tokenId, "(token)")}${tok.status ? ` [${cleanOneLine(tok.status)}]` : ""}`,
        description: `expires:${cleanOneLine(tok.expiresAt, "?")}${tok.revokedAt ? ` · revoked:${cleanOneLine(tok.revokedAt)}` : ""}`,
        value: { kind: "token" as const, token: tok },
      })),
      {
        label: "+ Create one-time install token (TUI-only)",
        description: "Shown once ephemerally; never persisted to chat",
        value: { kind: "create" },
      },
    ];
    const picked = await pickFromList(ctx, `Install Tokens: ${cleanOneLine(tunnelId, tunnelId, 40)}`, items, {
      noun: "install tokens",
      signal: opSignal,
      filterThreshold: NO_FILTER,
    });
    if (!picked || opSignal.aborted) return;
    if (picked.kind === "create") {
      await runCreateNetworkInstallTokenFlow(tunnelId, ctx, deps, opSignal);
      continue;
    }
    const tok = picked.token;
    const choice = await showDetailCard(ctx, {
      title: `Install Token: ${cleanOneLine(tok.tokenId, tok.tokenId, 48)}`,
      lines: formatBudgetedDetailLines(tok, isNetworkRedactedKey),
      acceptLabel: "Revoke token",
      backLabel: "Back",
      signal: opSignal,
    });
    if (choice !== "accept" || opSignal.aborted) continue;
    if (typeof client.revokePrivateNetworkInstallToken !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support revoking install tokens.", "warning");
      continue;
    }
    const revokeFn = client.revokePrivateNetworkInstallToken;
    const outcome = await runGuardedTuiOnlyMutation({
      action: "revoke_network_install_token",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => buildActionApprovalPrompt(
        "Revoke Private Network Install Token",
        [
          { label: "Warning", value: `${NETWORK_SECURITY_WARNING}: revokes this install token.` },
          { label: "Tunnel ID", value: tunnelId, exact: true },
          { label: "Token ID", value: tok.tokenId, exact: true },
        ],
        { header: NETWORK_SECURITY_WARNING },
      ),
      execute: () => revokeFn.call(client, { tunnelId, tokenId: tok.tokenId, signal: opSignal }),
    });
    if (!outcome.ok) {
      if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
      continue;
    }
    notifyNetworkMutationAck(ctx, outcome.value, `Revoked install token ${cleanOneLine(tok.tokenId)}.`);
  }
}

async function runCaFingerprintActionFlow(opts: {
  mode: "approve" | "revoke";
  tunnelId: string;
  fingerprint: string;
  client: CosmosClientLike;
  ctx: CosmosCommandContextLike;
  deps: CosmosUiFlowDeps;
  opSignal: AbortSignal;
}): Promise<void> {
  const isApprove = opts.mode === "approve";
  const fn = isApprove ? opts.client.approvePrivateNetworkCa : opts.client.revokePrivateNetworkCa;
  if (typeof fn !== "function") {
    opts.ctx.ui?.notify?.(
      `Cosmos client does not support ${isApprove ? "approving" : "revoking"} CAs.`,
      "warning",
    );
    return;
  }
  const outcome = await runGuardedTuiOnlyMutation({
    action: isApprove ? "approve_network_ca" : "revoke_network_ca",
    ctx: opts.ctx,
    getOwnerContext: opts.deps.runtime.getOwnerContext,
    getSessionEpoch: opts.deps.runtime.getSessionEpoch,
    signal: opts.opSignal,
    buildPrompt: () => buildActionApprovalPrompt(
      `${isApprove ? "Approve" : "Revoke"} Private Network CA`,
      [
        {
          label: "Warning",
          value: `${NETWORK_SECURITY_WARNING}: ${isApprove ? "approves" : "revokes"} this CA certificate.`,
        },
        { label: "Tunnel ID", value: opts.tunnelId, exact: true },
        { label: "Fingerprint", value: opts.fingerprint, exact: true },
      ],
      { header: NETWORK_SECURITY_WARNING },
    ),
    execute: () => fn.call(opts.client, {
      tunnelId: opts.tunnelId,
      fingerprint: opts.fingerprint,
      signal: opts.opSignal,
    }),
  });
  if (!outcome.ok) {
    if (!opts.opSignal.aborted) opts.ctx.ui?.notify?.(outcome.reason, "info");
    return;
  }
  notifyNetworkMutationAck(
    opts.ctx,
    outcome.value,
    `${isApprove ? "Approved" : "Revoked"} CA ${cleanOneLine(opts.fingerprint)}.`,
  );
}

async function runNetworkCasSubmenu(
  detail: GetPrivateNetworkResult,
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const tunnelId = detail.network.tunnelId;
  type CaMenuItem =
    | { kind: "ca"; ca: CosmosPrivateNetworkCa }
    | { kind: "register" }
    | { kind: "revoke_server_cert" };
  const items: Array<CosmosListItem<CaMenuItem>> = [
    ...detail.cas.map((ca) => ({
      label: `${cleanOneLine(ca.fingerprint, "(ca)", 44)}${ca.status ? ` [${cleanOneLine(ca.status)}]` : ""}`,
      description: cleanOneLine(ca.subject, ""),
      value: { kind: "ca" as const, ca },
    })),
    { label: "+ Register CA (PEM file or editor)", value: { kind: "register" } },
    { label: "Revoke server cert (by fingerprint)", value: { kind: "revoke_server_cert" } },
  ];
  const picked = await pickFromList(ctx, `CAs & Certs: ${cleanOneLine(detail.network.name || tunnelId, tunnelId, 40)}`, items, {
    noun: "certificates",
    signal: opSignal,
    filterThreshold: NO_FILTER,
  });
  if (!picked || opSignal.aborted) return;

  if (picked.kind === "register") {
    if (typeof client.registerPrivateNetworkCa !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support registering CAs.", "warning");
      return;
    }
    const registerFn = client.registerPrivateNetworkCa;
    let cancelReason: string | undefined;
    try {
      const outcome = await runGuardedTuiOnlyMutation<CosmosPrivateNetworkMutationAck, string>({
        action: "register_network_ca",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        prepare: async () => {
          const source = await pickFromList(
            ctx,
            "CA Certificate PEM Source",
            [
              { label: "Read from local PEM file", value: "file" as const },
              { label: "Paste in editor", value: "editor" as const },
            ],
            { noun: "sources", signal: opSignal, filterThreshold: NO_FILTER },
          );
          if (!source || opSignal.aborted) throw PREPARE_ABORT;
          let pemRaw: string | undefined;
          if (source === "file") {
            const path = await promptRequiredSingleLine(ctx, "PEM file path", "/path/to/ca.pem", opSignal);
            if (!path || opSignal.aborted) throw PREPARE_ABORT;
            const readRes = await readBoundedUtf8File(path, MAX_NETWORK_PEM_BYTES, "certificate PEM");
            if (!readRes.ok) {
              cancelReason = readRes.reason;
              throw PREPARE_ABORT;
            }
            pemRaw = readRes.text;
          } else {
            pemRaw = await promptTextContent(ctx, "Certificate PEM", "", opSignal);
          }
          if (pemRaw === undefined || opSignal.aborted) throw PREPARE_ABORT;
          try {
            return validateCertificatePem(pemRaw, NETWORK_CA_ENDPOINT);
          } catch (err) {
            cancelReason = sanitizeCosmosErrorMessage(err);
            throw PREPARE_ABORT;
          }
        },
        buildPrompt: (certificatePem) => buildActionApprovalPrompt(
          "Register Private Network CA",
          [
            { label: "Warning", value: `${NETWORK_SECURITY_WARNING}: registers a CA certificate for this private network.` },
            { label: "Tunnel ID", value: tunnelId, exact: true },
            { label: "Certificate PEM SHA-256", value: createHash("sha256").update(certificatePem, "utf8").digest("hex"), exact: true },
            { label: "Certificate PEM Bytes", value: String(Buffer.byteLength(certificatePem, "utf8")), exact: true },
          ],
          { header: NETWORK_SECURITY_WARNING },
        ),
        execute: (certificatePem) => registerFn.call(client, { tunnelId, certificatePem, signal: opSignal }),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        return;
      }
      notifyNetworkMutationAck(
        ctx,
        outcome.value,
        `CA registration submitted: ${cleanOneLine(outcome.value.message, "ok")}.`,
      );
    } catch (err) {
      if (err === PREPARE_ABORT) {
        if (cancelReason && !opSignal.aborted) ctx.ui?.notify?.(cancelReason, "warning");
        return;
      }
      throw err;
    }
    return;
  }

  if (picked.kind === "revoke_server_cert") {
    if (typeof client.revokePrivateNetworkServerCert !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support revoking server certs.", "warning");
      return;
    }
    const fingerprint = await promptRequiredSingleLine(ctx, "Server certificate fingerprint", "sha256:...", opSignal);
    if (!fingerprint) return;
    const revokeCertFn = client.revokePrivateNetworkServerCert;
    const outcome = await runGuardedTuiOnlyMutation({
      action: "revoke_network_server_cert",
      ctx,
      getOwnerContext: deps.runtime.getOwnerContext,
      getSessionEpoch: deps.runtime.getSessionEpoch,
      signal: opSignal,
      buildPrompt: () => buildActionApprovalPrompt(
        "Revoke Private Network Server Certificate",
        [
          { label: "Warning", value: `${NETWORK_SECURITY_WARNING}: revokes this server certificate.` },
          { label: "Tunnel ID", value: tunnelId, exact: true },
          { label: "Fingerprint", value: fingerprint, exact: true },
        ],
        { header: NETWORK_SECURITY_WARNING },
      ),
      execute: () => revokeCertFn.call(client, { tunnelId, fingerprint, signal: opSignal }),
    });
    if (!outcome.ok) {
      if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
      return;
    }
    notifyNetworkMutationAck(ctx, outcome.value, `Revoked server cert ${cleanOneLine(fingerprint)}.`);
    return;
  }

  const ca = picked.ca;
  const action = await showDetailCard(ctx, {
    title: `CA: ${cleanOneLine(ca.fingerprint, "(ca)", 48)}`,
    lines: formatBudgetedDetailLines(ca),
    acceptLabel: "Approve CA",
    extraActions: [{ label: "Revoke CA", value: "revoke" }],
    backLabel: "Back",
    signal: opSignal,
  });
  if (action === "accept" || action === "revoke") {
    await runCaFingerprintActionFlow({
      mode: action === "accept" ? "approve" : "revoke",
      tunnelId,
      fingerprint: ca.fingerprint,
      client,
      ctx,
      deps,
      opSignal,
    });
  }
}

async function runNetworkFederationSubmenu(
  detail: GetPrivateNetworkResult,
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const tunnelId = detail.network.tunnelId;
  type FedMenuItem = { kind: "rule"; rule: CosmosPrivateNetworkFederationRule } | { kind: "create" };
  const items: Array<CosmosListItem<FedMenuItem>> = [
    ...detail.federationRules.map((r) => ({
      label: cleanOneLine(r.ruleId, "(rule)"),
      description: `issuer:${cleanOneLine(r.issuer, "", 60)} · sub:${cleanOneLine(r.subject, "", 40)}`,
      value: { kind: "rule" as const, rule: r },
    })),
    { label: "+ Create federation rule", value: { kind: "create" } },
  ];
  const picked = await pickFromList(ctx, `Federation Rules: ${cleanOneLine(detail.network.name || tunnelId, tunnelId, 40)}`, items, {
    noun: "federation rules",
    signal: opSignal,
    filterThreshold: NO_FILTER,
  });
  if (!picked || opSignal.aborted) return;

  if (picked.kind === "create") {
    if (typeof client.createPrivateNetworkFederationRule !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support creating federation rules.", "warning");
      return;
    }
    const createRuleFn = client.createPrivateNetworkFederationRule;
    const idempotencyKey = randomUUID();
    interface PreparedFederationRule {
      issuer: string;
      subject: string;
      jwksJson?: string;
    }
    let cancelReason: string | undefined;
    try {
      const outcome = await runGuardedTuiOnlyMutation<
        CreatePrivateNetworkFederationRuleResult | undefined,
        PreparedFederationRule
      >({
        action: "create_network_federation_rule",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        prepare: async () => {
          const rawIssuer = await promptRequiredSingleLine(
            ctx,
            "OIDC issuer URL (https://...)",
            "https://issuer.example.com",
            opSignal,
          );
          if (!rawIssuer || opSignal.aborted) throw PREPARE_ABORT;
          let issuer: string;
          try {
            issuer = validateOidcIssuerUrl(rawIssuer, NETWORK_FEDERATION_ENDPOINT);
          } catch (err) {
            cancelReason = sanitizeCosmosErrorMessage(err);
            throw PREPARE_ABORT;
          }
          const subject = await promptRequiredSingleLine(ctx, "Subject", "system:serviceaccount:ns:sa", opSignal);
          if (!subject || opSignal.aborted) throw PREPARE_ABORT;
          const jwksSource = await pickFromList(
            ctx,
            "JWKS JSON (optional)",
            [
              { label: "Skip (use issuer discovery)", value: "skip" as const },
              { label: "Read from local JSON file", value: "file" as const },
              { label: "Paste in editor", value: "editor" as const },
            ],
            { noun: "options", signal: opSignal, filterThreshold: NO_FILTER },
          );
          if (!jwksSource || opSignal.aborted) throw PREPARE_ABORT;
          let jwksJson: string | undefined;
          if (jwksSource === "file") {
            const path = await promptRequiredSingleLine(ctx, "JWKS JSON file path", "/path/to/jwks.json", opSignal);
            if (!path || opSignal.aborted) throw PREPARE_ABORT;
            const readRes = await readBoundedUtf8File(path, MAX_NETWORK_JWKS_BYTES, "JWKS JSON");
            if (!readRes.ok) {
              cancelReason = readRes.reason;
              throw PREPARE_ABORT;
            }
            jwksJson = readRes.text;
          } else if (jwksSource === "editor") {
            const edited = await promptTextContent(ctx, "JWKS JSON", "", opSignal);
            if (edited === undefined || opSignal.aborted) throw PREPARE_ABORT;
            if (edited.trim().length > 0) jwksJson = edited;
          }
          if (jwksJson !== undefined) {
            try {
              jwksJson = validateJwksJson(jwksJson, NETWORK_FEDERATION_ENDPOINT);
            } catch (err) {
              cancelReason = sanitizeCosmosErrorMessage(err);
              throw PREPARE_ABORT;
            }
          }
          return { issuer, subject, ...(jwksJson !== undefined ? { jwksJson } : {}) };
        },
        buildPrompt: (prepared) => buildActionApprovalPrompt(
          "Create Private Network Federation Rule",
          [
            { label: "Warning", value: `${NETWORK_SECURITY_WARNING}: adds a federated identity trust rule.` },
            { label: "Tunnel ID", value: tunnelId, exact: true },
            { label: "Issuer", value: prepared.issuer, exact: true },
            { label: "Subject", value: prepared.subject, exact: true },
            { label: "Has JWKS", value: String(prepared.jwksJson !== undefined), exact: true },
            ...(prepared.jwksJson !== undefined
              ? [
                  { label: "JWKS SHA-256", value: createHash("sha256").update(prepared.jwksJson, "utf8").digest("hex"), exact: true },
                  { label: "JWKS Bytes", value: String(Buffer.byteLength(prepared.jwksJson, "utf8")), exact: true },
                ]
              : []),
            { label: "Idempotency Key", value: idempotencyKey, exact: true },
          ],
          { header: NETWORK_SECURITY_WARNING },
        ),
        execute: (prepared) => runWithSameKeyRetry(ctx, "Create federation rule", idempotencyKey, opSignal, (key) =>
          createRuleFn.call(client, {
            tunnelId,
            issuer: prepared.issuer,
            subject: prepared.subject,
            ...(prepared.jwksJson !== undefined ? { jwksJson: prepared.jwksJson } : {}),
            idempotencyKey: key,
            signal: opSignal,
          }),
        ),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        return;
      }
      if (outcome.value) {
        notifyNetworkMutationAck(
          ctx,
          outcome.value,
          `Federation rule submitted: ${cleanOneLine(outcome.value.message, "ok")}.`,
        );
      }
    } catch (err) {
      if (err === PREPARE_ABORT) {
        if (cancelReason && !opSignal.aborted) ctx.ui?.notify?.(cancelReason, "warning");
        return;
      }
      throw err;
    }
    return;
  }

  const rule = picked.rule;
  const action = await showDetailCard(ctx, {
    title: `Rule: ${cleanOneLine(rule.ruleId, "(rule)", 48)}`,
    lines: formatBudgetedDetailLines(rule),
    acceptLabel: "Delete federation rule",
    backLabel: "Back",
    signal: opSignal,
  });
  if (action !== "accept" || opSignal.aborted) return;
  if (typeof client.deletePrivateNetworkFederationRule !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support deleting federation rules.", "warning");
    return;
  }
  const deleteRuleFn = client.deletePrivateNetworkFederationRule;
  const outcome = await runGuardedTuiOnlyMutation({
    action: "delete_network_federation_rule",
    ctx,
    getOwnerContext: deps.runtime.getOwnerContext,
    getSessionEpoch: deps.runtime.getSessionEpoch,
    signal: opSignal,
    buildPrompt: () => buildActionApprovalPrompt(
      "Delete Private Network Federation Rule",
      [
        { label: "Warning", value: `${DESTRUCTIVE_WARNING}: deletes this federation rule.` },
        { label: "Tunnel ID", value: tunnelId, exact: true },
        { label: "Rule ID", value: rule.ruleId, exact: true },
        { label: "Issuer", value: rule.issuer, exact: true },
        { label: "Subject", value: rule.subject, exact: true },
      ],
      { header: DESTRUCTIVE_WARNING },
    ),
    execute: () => deleteRuleFn.call(client, { tunnelId, ruleId: rule.ruleId, signal: opSignal }),
  });
  if (!outcome.ok) {
    if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
    return;
  }
  notifyNetworkMutationAck(ctx, outcome.value, `Deleted federation rule ${cleanOneLine(rule.ruleId)}.`);
}

async function runNetworkDetailFlow(
  tunnelId: string,
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (typeof client.getPrivateNetwork !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support inspecting private networks.", "warning");
    return;
  }
  for (;;) {
    const detail = await client.getPrivateNetwork(tunnelId, opSignal);
    if (opSignal.aborted) return;
    const net = detail.network;
    const cardChoice = await showDetailCard(ctx, {
      title: `Network: ${cleanOneLine(net.name || net.tunnelId, net.tunnelId, 50)}`,
      lines: formatPrivateNetworkDetailLines(detail),
      acceptLabel: "Actions",
      backLabel: "Back",
      signal: opSignal,
    });
    if (opSignal.aborted || cardChoice !== "accept") return;

    const action = await pickFromList(
      ctx,
      `Actions: ${cleanOneLine(net.name || net.tunnelId, net.tunnelId, 44)}`,
      [
        { label: "Inspect replicas", value: "replicas" as const },
        { label: "Inspect activity", value: "activity" as const },
        { label: "Inspect routes & grants", value: "routes" as const },
        { label: "Manage install tokens", value: "tokens" as const },
        { label: "Manage CAs & server certs", value: "cas" as const },
        { label: "Manage federation rules", value: "federation" as const },
        { label: "Set source CIDRs", value: "cidrs" as const },
        { label: "Update network", value: "update" as const },
        { label: "Archive network", value: "archive" as const },
      ],
      { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER },
    );
    if (!action || opSignal.aborted) continue;

    if (action === "replicas") {
      if (typeof client.listPrivateNetworkReplicas !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support listing replicas.", "warning");
        continue;
      }
      const res = await client.listPrivateNetworkReplicas(tunnelId, opSignal);
      if (opSignal.aborted) return;
      await showDetailCard(ctx, {
        title: `Replicas: ${cleanOneLine(net.name || tunnelId, tunnelId, 44)}`,
        lines: formatReplicaDetailLines(res.replicas),
        backLabel: "Back",
        signal: opSignal,
      });
      continue;
    }
    if (action === "activity") {
      if (typeof client.listPrivateNetworkActivity !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support listing activity.", "warning");
        continue;
      }
      let pageToken: string | undefined;
      for (;;) {
        const res = await client.listPrivateNetworkActivity({ tunnelId, pageToken, signal: opSignal });
        if (opSignal.aborted) return;
        const choice = await showDetailCard(ctx, {
          title: `Activity: ${cleanOneLine(net.name || tunnelId, tunnelId, 44)}`,
          lines: formatBudgetedDetailLines(res.events),
          ...(res.nextPageToken ? { acceptLabel: "Next page" } : {}),
          backLabel: "Back",
          signal: opSignal,
        });
        if (choice === "accept" && res.nextPageToken) {
          pageToken = res.nextPageToken;
          continue;
        }
        break;
      }
      continue;
    }
    if (action === "routes") {
      await runNetworkRoutesSubmenu(detail, client, ctx, deps, opSignal);
      continue;
    }
    if (action === "tokens") {
      await runNetworkInstallTokensSubmenu(tunnelId, client, ctx, deps, opSignal);
      continue;
    }
    if (action === "cas") {
      await runNetworkCasSubmenu(detail, client, ctx, deps, opSignal);
      continue;
    }
    if (action === "federation") {
      await runNetworkFederationSubmenu(detail, client, ctx, deps, opSignal);
      continue;
    }
    if (action === "cidrs") {
      if (typeof client.setPrivateNetworkSourceCidrs !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support setting source CIDRs.", "warning");
        continue;
      }
      if (net.version === undefined) {
        ctx.ui?.notify?.("Network is missing version; refresh and retry.", "warning");
        continue;
      }
      const rawCidrs = await promptTextContent(
        ctx,
        "Source CIDRs (one per line or comma-separated; /0 rejected)",
        net.sourceCidrs.join("\n"),
        opSignal,
      );
      if (rawCidrs === undefined || opSignal.aborted) continue;
      const entries = rawCidrs
        .split(/[\r\n,]+/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      if (entries.length > MAX_SOURCE_CIDRS) {
        ctx.ui?.notify?.(`Too many CIDRs: max ${MAX_SOURCE_CIDRS}.`, "warning");
        continue;
      }
      let sourceCidrs: string[];
      try {
        sourceCidrs = entries.map((entry) => validateSourceCidr(entry, NETWORK_CIDRS_ENDPOINT));
      } catch (err) {
        ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
        continue;
      }
      const clearsAll = sourceCidrs.length === 0;
      const cidrChoice = await pickFromList(
        ctx,
        clearsAll
          ? "Source CIDRs (empty — removes all restrictions)"
          : `Source CIDRs (${sourceCidrs.length} staged)`,
        [
          {
            label: clearsAll ? "Clear all" : "Done",
            description: clearsAll
              ? "Proceed to approval and remove all source IP restrictions"
              : `Proceed to approval with ${sourceCidrs.length} source CIDR(s)`,
            value: "proceed" as const,
          },
          { label: "Cancel", description: "Return to menu without changes", value: "cancel" as const },
        ],
        { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER },
      );
      if (cidrChoice !== "proceed" || opSignal.aborted) continue;
      const setCidrsFn = client.setPrivateNetworkSourceCidrs;
      const expectedVersion = net.version;
      const cidrHeader = clearsAll
        ? "NETWORK SECURITY: REMOVES ALL SOURCE IP RESTRICTIONS"
        : NETWORK_SECURITY_WARNING;
      const cidrWarning = clearsAll
        ? "NETWORK SECURITY: REMOVES ALL SOURCE IP RESTRICTIONS on this private network."
        : `${NETWORK_SECURITY_WARNING}: changes allowed source CIDR ranges.`;
      const outcome = await runGuardedTuiOnlyMutation({
        action: "set_network_source_cidrs",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt(
          "Set Private Network Source CIDRs",
          [
            { label: "Warning", value: cidrWarning },
            { label: "Tunnel ID", value: tunnelId, exact: true },
            { label: "Expected Version", value: String(expectedVersion), exact: true },
            { label: "Current Source CIDRs", value: "", kind: "json", json: net.sourceCidrs },
            { label: "New Source CIDRs", value: "", kind: "json", json: sourceCidrs },
          ],
          { header: cidrHeader },
        ),
        execute: () => setCidrsFn.call(client, { tunnelId, sourceCidrs, expectedVersion, signal: opSignal }),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      ctx.ui?.notify?.(`Updated source CIDRs for ${cleanOneLine(tunnelId)}.`, "info");
      continue;
    }
    if (action === "update") {
      if (typeof client.updatePrivateNetwork !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support updating private networks.", "warning");
        continue;
      }
      if (net.version === undefined) {
        ctx.ui?.notify?.("Network is missing version; refresh and retry.", "warning");
        continue;
      }
      const nameRes = await promptOptionalSingleLine(
        ctx,
        `Network name (current: ${cleanOneLine(net.name, "(unnamed)", 40)})`,
        net.name,
        opSignal,
        true,
      );
      if (nameRes.cancelled) continue;
      const autoApproveChoice = await pickFromList(
        ctx,
        `Auto-approve CA (current: ${net.autoApproveCa === undefined ? "unknown" : net.autoApproveCa ? "yes" : "no"})`,
        [
          { label: "Keep current", value: "keep" as const },
          { label: "Enable auto-approve CA", value: "on" as const },
          { label: "Disable auto-approve CA", value: "off" as const },
        ],
        { noun: "options", signal: opSignal, filterThreshold: NO_FILTER },
      );
      if (!autoApproveChoice || opSignal.aborted) continue;
      const nextName = nameRes.value !== undefined && nameRes.value !== net.name ? nameRes.value : undefined;
      const nextAutoApproveCa =
        autoApproveChoice === "keep" || (autoApproveChoice === "on") === net.autoApproveCa
          ? undefined
          : autoApproveChoice === "on";
      if (nextName === undefined && nextAutoApproveCa === undefined) {
        ctx.ui?.notify?.("No changes specified.", "info");
        continue;
      }
      const updateFn = client.updatePrivateNetwork;
      const expectedVersion = net.version;
      const outcome = await runGuardedTuiOnlyMutation({
        action: "update_private_network",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt(
          "Update Private Network",
          [
            { label: "Warning", value: `${NETWORK_SECURITY_WARNING}: updates private network configuration.` },
            { label: "Tunnel ID", value: tunnelId, exact: true },
            { label: "Expected Version", value: String(expectedVersion), exact: true },
            { label: "Name", value: `${net.name} → ${nextName ?? net.name}` },
            {
              label: "Auto-Approve CA",
              value: `${net.autoApproveCa === undefined ? "unknown" : String(net.autoApproveCa)} → ${nextAutoApproveCa === undefined ? String(net.autoApproveCa ?? "unknown") : String(nextAutoApproveCa)}`,
            },
          ],
          { header: NETWORK_SECURITY_WARNING },
        ),
        execute: () => updateFn.call(client, {
          tunnelId,
          expectedVersion,
          ...(nextName ? { name: nextName } : {}),
          ...(nextAutoApproveCa !== undefined ? { autoApproveCa: nextAutoApproveCa } : {}),
          signal: opSignal,
        }),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      ctx.ui?.notify?.(`Updated private network ${cleanOneLine(tunnelId)}.`, "info");
      continue;
    }
    if (action === "archive") {
      if (typeof client.archivePrivateNetwork !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support archiving private networks.", "warning");
        continue;
      }
      const archiveFn = client.archivePrivateNetwork;
      const outcome = await runGuardedTuiOnlyMutation({
        action: "archive_private_network",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt(
          "Archive Private Network",
          [
            { label: "Warning", value: `${DESTRUCTIVE_WARNING}: archives this private network.` },
            { label: "Tunnel ID", value: tunnelId, exact: true },
            { label: "Name", value: net.name },
          ],
          { header: DESTRUCTIVE_WARNING },
        ),
        execute: () => archiveFn.call(client, tunnelId, opSignal),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      ctx.ui?.notify?.(`Archived private network ${cleanOneLine(tunnelId)}.`, "info");
      return;
    }
  }
}

export async function browseNetworks(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  if (opSignal.aborted) return;
  if (typeof client.listPrivateNetworks !== "function") {
    ctx.ui?.notify?.("Cosmos client does not support listing private networks.", "warning");
    return;
  }
  let includeArchived = false;

  for (;;) {
    const res = await client.listPrivateNetworks({ includeArchived, signal: opSignal });
    if (opSignal.aborted) return;
    type NetworkMenuItem =
      | { kind: "network"; network: CosmosPrivateNetwork }
      | { kind: "create" }
      | { kind: "policy" }
      | { kind: "toggle_archived" };
    // Items FIRST, then Create / policy / toggle actions.
    const items: Array<CosmosListItem<NetworkMenuItem>> = [
      ...res.networks.map((n) => ({
        label: `${cleanOneLine(n.name || n.tunnelId, n.tunnelId, 52)}${n.status ? ` [${cleanOneLine(n.status)}]` : ""}`,
        description: `id:${cleanOneLine(n.tunnelId)}${n.tunnelDomain ? ` · ${cleanOneLine(n.tunnelDomain, "", 60)}` : ""}`,
        searchText: `${n.tunnelId} ${n.name} ${n.tunnelDomain ?? ""} ${n.status ?? ""}`,
        value: { kind: "network" as const, network: n },
      })),
      { label: "+ Create private network", value: { kind: "create" } },
      { label: "View connector policy", value: { kind: "policy" } },
      { label: `Toggle include archived (currently: ${includeArchived ? "on" : "off"})`, value: { kind: "toggle_archived" } },
    ];
    const picked = await pickFromList(ctx, "Cosmos Private Networks", items, {
      noun: "private networks",
      signal: opSignal,
      filterThreshold: NO_FILTER,
    });
    if (!picked || opSignal.aborted) return;
    if (picked.kind === "toggle_archived") {
      includeArchived = !includeArchived;
      continue;
    }
    if (picked.kind === "policy") {
      if (typeof client.getPrivateNetworkPolicy !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support reading connector policy.", "warning");
        continue;
      }
      const policy = await client.getPrivateNetworkPolicy(opSignal);
      if (opSignal.aborted) return;
      await showDetailCard(ctx, {
        title: "Private Network Connector Policy",
        lines: formatBudgetedDetailLines(policy),
        backLabel: "Back",
        signal: opSignal,
      });
      continue;
    }
    if (picked.kind === "create") {
      if (typeof client.createPrivateNetwork !== "function") {
        ctx.ui?.notify?.("Cosmos client does not support creating private networks.", "warning");
        continue;
      }
      const name = await promptRequiredSingleLine(ctx, "Private network name", "corp-net", opSignal, true);
      if (!name) continue;
      const autoApproveCa = await promptYesNo(ctx, "Auto-approve connector CAs?", "Yes", "No", opSignal);
      if (autoApproveCa === undefined || opSignal.aborted) continue;
      const createFn = client.createPrivateNetwork;
      const idempotencyKey = randomUUID();
      const outcome = await runGuardedTuiOnlyMutation<CreatePrivateNetworkResult | undefined>({
        action: "create_private_network",
        ctx,
        getOwnerContext: deps.runtime.getOwnerContext,
        getSessionEpoch: deps.runtime.getSessionEpoch,
        signal: opSignal,
        buildPrompt: () => buildActionApprovalPrompt(
          "Create Private Network",
          [
            { label: "Warning", value: `${NETWORK_SECURITY_WARNING}: creates a new private network.` },
            { label: "Name", value: name, exact: true },
            { label: "Auto-Approve CA", value: autoApproveCa ? "true" : "false", exact: true },
            { label: "Idempotency Key", value: idempotencyKey, exact: true },
          ],
          { header: NETWORK_SECURITY_WARNING },
        ),
        execute: () => runWithSameKeyRetry(ctx, "Create private network", idempotencyKey, opSignal, (key) =>
          createFn.call(client, { name, autoApproveCa, idempotencyKey: key, signal: opSignal }),
        ),
      });
      if (!outcome.ok) {
        if (!opSignal.aborted) ctx.ui?.notify?.(outcome.reason, "info");
        continue;
      }
      if (outcome.value) {
        ctx.ui?.notify?.(`Created private network ${cleanOneLine(outcome.value.network.tunnelId)}.`, "info");
      }
      continue;
    }
    await runNetworkDetailFlow(picked.network.tunnelId, client, ctx, deps, opSignal);
  }
}

const MAX_INSPECT_ROUTES = 20;

function formatEnvironmentSummaryDetailLines(env: EnvironmentSummaryDisplay): string[] {
  const lines = [
    `ID: ${cleanOneLine(env.id, "")}`,
    `Display Name: ${cleanOneLine(env.displayName, "(unnamed)")}`,
    `Kind: ${cleanOneLine(env.kind, "unknown")}`,
    `Visibility: ${cleanOneLine(env.visibility, "unknown")}`,
    `Status: ${cleanOneLine(env.status, "unknown")}`,
  ];
  if (env.sandboxProviderId) lines.push(`Sandbox Provider ID: ${cleanOneLine(env.sandboxProviderId)}`);
  if (env.currentVersion !== undefined) lines.push(`Current Version: ${cleanOneLine(String(env.currentVersion))}`);
  if (env.poolStatus) {
    lines.push(
      `Pool Status: daemonsOnline:${env.poolStatus.daemonsOnline ?? "?"} · slots:${env.poolStatus.slotsInUse ?? "?"}/${env.poolStatus.slotsTotal ?? "?"}`,
    );
  }
  if (env.unpooled) {
    if (env.unpooled.vmId) lines.push(`VM ID: ${cleanOneLine(env.unpooled.vmId)}`);
    if (env.unpooled.workspacePath) lines.push(`Workspace Path: ${cleanOneLine(env.unpooled.workspacePath, "", 200)}`);
    if (env.unpooled.currentAgentCount !== undefined || env.unpooled.maxAgents !== undefined) {
      lines.push(`Agents: ${env.unpooled.currentAgentCount ?? "?"}/${env.unpooled.maxAgents ?? "?"}`);
    }
  }
  if (env.description) lines.push(`Description: ${cleanOneLine(env.description, "", 400)}`);
  return lines;
}

// Strictly read-only: displays base image, pool, or daemon metadata; never exposes env var values.
export async function inspectCosmosEnvironment(
  envId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosLinkInspectorDeps,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos environment", async (client) => {
    const validId = validateRequiredId(envId, "environmentId");
    if (typeof client.listCloudEnvironments !== "function") {
      ctx.ui?.notify?.("Cloud environments are unsupported by this client.", "warning");
      return undefined;
    }
    const listRes = await client.listCloudEnvironments({ includeDeleted: true, signal: opSignal });
    if (opSignal.aborted) return undefined;
    if (listRes.unavailable) {
      ctx.ui?.notify?.("Cloud environments are unavailable on this tenant.", "info");
      return undefined;
    }
    const matched = listRes.environments.find((env) => env.id === validId || env.unpooled?.vmId === validId);
    if (!matched) {
      ctx.ui?.notify?.("Cosmos environment not found.", "info");
      return undefined;
    }

    const safeMatched = toEnvironmentSummaryDisplay(redactSecretLeaves(matched));
    let title = `Environment: ${cleanOneLine(safeMatched.displayName || safeMatched.id, safeMatched.id, 50)}`;
    let detailLines: string[] | undefined;

    if ((matched.kind === "base_image" || matched.kind === "daemon_pool") && typeof client.getEnvironment === "function") {
      try {
        const res = await client.getEnvironment(
          matched.kind === "base_image" ? { baseImageId: matched.id } : { daemonPoolId: matched.id },
          opSignal,
        );
        if (opSignal.aborted) return undefined;
        const rawImage = res.baseImage;
        if (matched.kind === "base_image" && rawImage) {
          const safeTags = asStringRecord(
            redactCosmosSecretObject(rawImage.tags, MAX_REDACT_DEPTH, isRedactedOutputKey),
          );
          const safeImage = toBaseImageDisplay(redactSecretLeaves(rawImage), safeTags);
          title = `Environment: ${cleanOneLine(safeImage.displayName || safeImage.imageId, safeImage.imageId, 50)}`;
          detailLines = ["Kind: base_image", ...formatBaseImageDetailLines(safeImage)];
        } else {
          const redactedRes = redactSecretLeaves(res);
          const safeRes = isPlainObject(redactedRes) ? redactedRes : {};
          const safeSummary = toEnvironmentSummaryDisplay(safeRes.summary);
          if (matched.kind === "daemon_pool" && isPlainObject(safeRes.pool)) {
            const safePool = toDaemonPoolDisplay(safeRes.pool);
            title = `Environment: ${cleanOneLine(safePool.displayName || safePool.id, safePool.id, 50)}`;
            detailLines = ["Kind: daemon_pool", ...formatDaemonPoolDetailLines(safePool, safeSummary)];
          } else {
            title = `Environment: ${cleanOneLine(safeSummary.displayName || safeSummary.id, safeSummary.id, 50)}`;
            detailLines = formatEnvironmentSummaryDetailLines(safeSummary);
          }
        }
      } catch (err) {
        if (opSignal.aborted) return undefined;
        const isNotFound = err instanceof CosmosApiError && (err.status === 404 || err.code === "NOT_FOUND");
        if (!isNotFound) throw err;
      }
    }

    return {
      title,
      lines: formatUntrustedCardLines(
        UNTRUSTED_ENVIRONMENT_LABEL,
        detailLines ?? formatEnvironmentSummaryDetailLines(safeMatched),
      ),
    };
  });
}

// Strictly read-only: displays allowlisted private network metadata and route summary; never exposes tokens/setupUrl/PEM/JWKS.
export async function inspectCosmosNetwork(
  networkId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosLinkInspectorDeps,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos private network", async (client) => {
    const validId = validateRequiredId(networkId, "networkId");
    if (typeof client.getPrivateNetwork !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support inspecting private networks.", "warning");
      return undefined;
    }
    const detail = toPrivateNetworkDetailDisplay(
      redactSecretLeaves(await client.getPrivateNetwork(validId, opSignal)),
    );
    if (opSignal.aborted) return undefined;

    const lines = formatPrivateNetworkDetailLines(detail);
    if (typeof client.listPrivateNetworkRoutes === "function") {
      try {
        const routesRes = await client.listPrivateNetworkRoutes(validId, opSignal);
        if (opSignal.aborted) return undefined;
        const redactedRoutes = redactSecretLeaves(routesRes.routes);
        const routes = Array.isArray(redactedRoutes) ? redactedRoutes.filter(isPlainObject) : [];
        if (routes.length === 0) {
          lines.push("Routes: (none)");
        } else {
          lines.push("", `Routes (${routes.length}):`);
          for (const route of routes.slice(0, MAX_INSPECT_ROUTES)) {
            const routeGen = asNumber(route.routeGeneration);
            const grantCount = Array.isArray(route.grants) ? route.grants.length : 0;
            const status = asRawString(route.status);
            const upstream = asRawString(route.upstream);
            const parts = [
              `gen:${routeGen ?? "?"}`,
              `grants:${String(grantCount)}`,
              ...(status ? [cleanOneLine(status, "", 32)] : []),
              ...(upstream ? [`upstream:${cleanOneLine(upstream, "", 120)}`] : []),
            ];
            lines.push(`  - ${cleanOneLine(asRawString(route.name) ?? "", "(route)", 60)} (${parts.join(" · ")})`);
          }
          if (routes.length > MAX_INSPECT_ROUTES) {
            lines.push(`  … (+${routes.length - MAX_INSPECT_ROUTES} more)`);
          }
        }
      } catch (routeErr) {
        if (opSignal.aborted) return undefined;
        lines.push(`Routes: unavailable (${sanitizeCosmosErrorMessage(routeErr)})`);
      }
    }

    const net = detail.network;
    return {
      title: `Network: ${cleanOneLine(net.name || net.tunnelId, net.tunnelId, 50)}`,
      lines: formatUntrustedCardLines(UNTRUSTED_NETWORK_LABEL, lines),
    };
  });
}
