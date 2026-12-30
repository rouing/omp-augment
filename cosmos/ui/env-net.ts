/**
 * @module cosmos/ui/env-net
 * Interactive UI flows and read-only link inspectors for Cosmos cloud environments,
 * daemon pools, loopback tunnels, and private networks.
 */

import { randomUUID } from "node:crypto";
import {
  CosmosApiError,
  ENV_VAR_NAME_RE,
  MAX_ENV_VAR_NAME_CHARS,
  MAX_REDACT_DEPTH,
  REDACTED_VALUE,
  REDACTION_MARKER_RE,
  asNumber,
  asRawString,
  asString,
  asStringArray,
  asStringRecord,
  isPlainObject,
  isRedactedOutputKey,
  redactSecretLeaves,
  sanitizeCosmosErrorMessage,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import {
  getActiveEnvironmentOperation,
  getBaseImageVersion,
  getEnvironment,
  getEnvironmentOperation,
  listBaseImageBuilds,
  listBaseImageVersions,
  listCloudEnvironments,
  listPoolDaemons,
  listTunnels,
  startCreateBaseImage,
  updateBaseImage,
  validateLoopbackTunnelHost,
} from "../client/env.ts";
import {
  createPrivateNetworkInstallToken,
  getPrivateNetwork,
  getPrivateNetworkPolicy,
  isNetworkRedactedKey,
  listPrivateNetworkActivity,
  listPrivateNetworkInstallTokens,
  listPrivateNetworkReplicas,
  listPrivateNetworkRoutes,
  listPrivateNetworks,
  revokePrivateNetworkInstallToken,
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
  cleanOneLine,
  clipTextToBudget,
  formatUntrustedCardLines,
  neutralizeUntrustedMarkers,
  redactCosmosSecretObject,
  type ApprovalPromptField,
} from "../format.ts";
import { deleteResourceMutationSpec } from "../mutations/destructive.ts";
import {
  manageEnvironmentMutationSpec,
  manageNetworkMutationSpec,
  manageTunnelMutationSpec,
  type ManageEnvironmentResult,
  type ManageNetworkResult,
} from "../mutations/env-net.ts";
import {
  cancelledMutation,
  preparedMutation,
  type CosmosMutationSpec,
  type TuiOnlyMutationSpec,
} from "../mutations/types.ts";
import { pollEnvironmentOperation, type PollEnvironmentOperationResult } from "../poller.ts";
import { validateRequiredId } from "../tools-shared.ts";
import {
  COSMOS_NETWORK_PRINCIPAL_TYPES,
  MAX_NETWORK_JWKS_BYTES,
  MAX_NETWORK_PEM_BYTES,
  MAX_SOURCE_CIDRS,
  isRecord,
  type CosmosBaseImage,
  type CosmosBaseImageBuild,
  type CosmosBaseImageRepo,
  type CosmosBaseImageVersion,
  type CosmosBaseImageVisibility,
  type CosmosCloudEnvironment,
  type CosmosDaemonPool,
  type CosmosEnvVarUpsert,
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
  type CosmosPrivateNetworkRoute,
  type CosmosRoutingTarget,
  type CosmosTunnel,
  type GetPrivateNetworkResult,
  type StartCreateBaseImageResult,
} from "../types.ts";
import {
  MASKED_SECRET_APPROVAL_PLACEHOLDER,
  NO_FILTER_VALUE,
  formatTagsSummary,
  parseTagsInput,
  pickFromList,
  promptMaskedEnvVarUpsert,
  promptOptionalLineInput,
  promptRequiredLineInput,
  promptTextContent,
  readBoundedUtf8File,
  requestMaskedSecretInput,
  resolveUiSpaceId,
  runLinkInspection,
  runUiMutation,
  showDetailCard,
  showEphemeralSecretOnce,
  type CosmosCommandContextLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
  type CosmosUiFlowDeps,
  type ShowEphemeralSecretOnceOutcome,
} from "../ui-core.ts";
import { clearCosmosWorkingMessage, setCosmosWorkingMessage } from "../ux.ts";

const NETWORK_SECURITY_WARNING = "NETWORK SECURITY";
const INSTALL_TOKEN_CLEANUP_TIMEOUT_MS = 10_000;
const MAX_INSPECT_ROUTES = 20;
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

type RetryChoice = "retry" | "stop";
type ManualTargetMode = "pool" | "daemon" | "cancel";
type PoolActionChoice = "use_pool" | "inspect";
type PoolConnectorXorMode = "create" | "edit";
type PoolConnectorSelection = "keep" | "none" | "user" | "sa";
type VisibilityChoice = "keep" | CosmosBaseImageVisibility;
type IsolationChoice = "keep" | CosmosPoolWorkspaceIsolation;
type AutoApproveChoice = "keep" | "on" | "off";
type FileOrEditorSource = "file" | "editor";
type JwksSource = "skip" | "file" | "editor";
type CaActionMode = "approve" | "revoke";
type RevocationOutcome = "confirmed" | "unconfirmed";

type EnvMenuItem =
  | { readonly kind: "env"; readonly env: CosmosCloudEnvironment }
  | { readonly kind: "create_image" }
  | { readonly kind: "create_pool" }
  | { readonly kind: "check_op" }
  | { readonly kind: "toggle_deleted" };

type TunnelMenuItem =
  { readonly kind: "tunnel"; readonly tunnel: CosmosTunnel } | { readonly kind: "open" };

type NetworkMenuItem =
  | { readonly kind: "network"; readonly network: CosmosPrivateNetwork }
  | { readonly kind: "create" }
  | { readonly kind: "policy" }
  | { readonly kind: "toggle_archived" };

type RouteMenuItem =
  | { readonly kind: "route"; readonly route: CosmosPrivateNetworkRoute }
  | { readonly kind: "default_grants" };

type TokenMenuItem =
  | { readonly kind: "token"; readonly token: CosmosPrivateNetworkInstallTokenMeta }
  | { readonly kind: "create" };

type CaMenuItem =
  | { readonly kind: "ca"; readonly ca: CosmosPrivateNetworkCa }
  | { readonly kind: "register" }
  | { readonly kind: "revoke_server_cert" };

type FedMenuItem =
  | { readonly kind: "rule"; readonly rule: CosmosPrivateNetworkFederationRule }
  | { readonly kind: "create" };

type BaseImageAction =
  | "edit"
  | "env_vars"
  | "rebuild"
  | "refresh"
  | "update_snapshot"
  | "reconcile"
  | "active_op"
  | "builds"
  | "versions"
  | "duplicate"
  | "restore"
  | "delete";

type NetworkAction =
  | "replicas"
  | "activity"
  | "routes"
  | "tokens"
  | "cas"
  | "federation"
  | "cidrs"
  | "update"
  | "archive";

// --- Shared display, prompt, validation, and retry helpers ---

function notifyNetworkMutationAck(
  ctx: CosmosCommandContextLike,
  ack: CosmosPrivateNetworkMutationAck,
  successMessage: string,
): void {
  if (!ack.recognized) {
    ctx.ui?.notify?.(
      cleanOneLine(ack.message, "succeeded, response shape unrecognized"),
      "warning",
    );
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
  if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError"))
    return true;
  if (err instanceof TypeError) return true;
  return hasAmbiguousNetworkCode(err);
}

async function runWithSameKeyRetry<T>(
  ctx: CosmosCommandContextLike,
  label: string,
  idempotencyKey: string,
  opSignal: AbortSignal,
  invoke: (key: string) => Promise<T>,
): Promise<T> {
  for (;;) {
    try {
      return await invoke(idempotencyKey);
    } catch (err) {
      if (opSignal.aborted || !isAmbiguousStartError(err, opSignal)) throw err;
      const choice = await pickFromList<RetryChoice>(
        ctx,
        `${cleanOneLine(label, "Operation", 48)} timed out (ambiguous outcome)`,
        [
          {
            label: "Retry with same idempotency key",
            description: `Reuses ${idempotencyKey}`,
            value: "retry",
          },
          {
            label: "Stop and check status manually",
            description: `Key: ${idempotencyKey}`,
            value: "stop",
          },
        ],
        { noun: "options", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
      );
      if (choice !== "retry" || opSignal.aborted) throw err;
    }
  }
}

function wrapSameKeyRetrySpec<TResult>(
  baseSpec: CosmosMutationSpec<Record<string, unknown>, TResult>,
  ctx: CosmosCommandContextLike,
  retryLabel: string,
  idempotencyKey: string,
): CosmosMutationSpec<Record<string, unknown>, TResult> {
  return {
    channel: "shared",
    actionLabel: baseSpec.actionLabel,
    prepare: async (args) => {
      const prep = await baseSpec.prepare(args);
      if (!prep.ok) return prep;
      const inner = prep.prepared;
      if (inner.afterApplied !== undefined) {
        return prep;
      }
      return preparedMutation({
        ...inner,
        dispatch: (freshSettings, opSignal) =>
          runWithSameKeyRetry(ctx, retryLabel, idempotencyKey, opSignal, () =>
            inner.dispatch(freshSettings, opSignal),
          ),
      });
    },
  };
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
    { noun: "choices", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
}

function formatBudgetedDetailLines(
  value: unknown,
  isSecretKey?: (key: string) => boolean,
): string[] {
  const redacted = redactCosmosSecretObject(value, MAX_REDACT_DEPTH, isSecretKey);
  const json = JSON.stringify(redacted, null, 2) ?? "null";
  return clipTextToBudget(neutralizeUntrustedMarkers(json), MAX_TRANSCRIPT_TOTAL_CHARS).text.split(
    "\n",
  );
}

// --- Execution target picker (shared with sessions/experts flows) ---

function formatEnvironmentItem(
  env: CosmosCloudEnvironment,
): CosmosListItem<CosmosCloudEnvironment> {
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
    const workspace = env.unpooled?.workspacePath
      ? cleanOneLine(env.unpooled.workspacePath, "", 80)
      : "unknown";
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
  const versionPart =
    env.currentVersion !== undefined
      ? ` · v${cleanOneLine(String(env.currentVersion), "", 20)}`
      : "";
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
  const parts = [`vmId:${cleanOneLine(daemon.vmId)}`, `slots:${inUse}/${total}`];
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
  const mode = await pickFromList<ManualTargetMode>(
    ctx,
    "Manual Execution Target",
    [
      {
        label: "Enter pool ID manually",
        description: "Route Expert launch to a specific daemon pool",
        value: "pool",
      },
      {
        label: "Enter daemon VM ID manually",
        description: "Route Expert launch to a specific daemon VM",
        value: "daemon",
      },
      { label: "Cancel", description: "Do not set a custom target", value: "cancel" },
    ],
    { noun: "target options", signal: opSignal },
  );
  if (!mode || mode === "cancel" || opSignal.aborted) return undefined;
  const promptTitle = mode === "pool" ? "Daemon Pool ID" : "Daemon VM ID";
  const trimmed = await promptRequiredLineInput(ctx, promptTitle, {
    placeholder: mode === "pool" ? "pool-id…" : "daemon-vm-id…",
    signal: opSignal,
    id: true,
  });
  if (!trimmed) return undefined;
  return mode === "pool" ? { poolId: trimmed } : { daemonVmId: trimmed };
}

async function pickPoolExecutionTarget(
  picked: CosmosCloudEnvironment,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<CosmosRoutingTarget | undefined> {
  const poolAction = await pickFromList<PoolActionChoice>(
    ctx,
    `Pool: ${cleanOneLine(picked.displayName || picked.id, picked.id, 50)}`,
    [
      {
        label: `Use pool (${cleanOneLine(picked.id, picked.id, 40)})`,
        description: `daemonsOnline:${picked.poolStatus?.daemonsOnline ?? "?"} · slots:${picked.poolStatus?.slotsInUse ?? "?"}/${picked.poolStatus?.slotsTotal ?? "?"}`,
        value: "use_pool",
      },
      {
        label: "Inspect pool daemons",
        description: "Pick a specific daemon VM inside this pool",
        value: "inspect",
      },
    ],
    { noun: "pool actions", signal: opSignal },
  );
  if (!poolAction || opSignal.aborted) return undefined;
  if (poolAction === "use_pool") return { poolId: picked.id };
  let daemonsRes: { daemons: CosmosPoolDaemon[] };
  try {
    daemonsRes = await listPoolDaemons(transport, picked.id, opSignal);
  } catch (err) {
    if (opSignal.aborted) return undefined;
    ctx.ui?.notify?.(
      `Failed to list daemons for pool ${cleanOneLine(picked.id)}: ${sanitizeCosmosErrorMessage(err)}`,
      "error",
    );
    return undefined;
  }
  if (opSignal.aborted) return undefined;
  if (daemonsRes.daemons.length === 0) {
    ctx.ui?.notify?.(`No online daemons found in pool ${cleanOneLine(picked.id)}.`, "info");
    return undefined;
  }
  const pickedDaemon = await pickFromList(
    ctx,
    `Daemons in ${cleanOneLine(picked.displayName || picked.id, picked.id, 40)}`,
    daemonsRes.daemons.map(formatPoolDaemonItem),
    { noun: "daemons", signal: opSignal },
  );
  return pickedDaemon && !opSignal.aborted ? { daemonVmId: pickedDaemon.vmId } : undefined;
}

/**
 * Interactive picker for selecting a daemon pool or unpooled daemon routing target.
 * Falls back to manual ID entry if cloud environments are unavailable, empty, or fail to load.
 */
export async function pickExecutionTarget(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
  spaceId?: string,
): Promise<CosmosRoutingTarget | undefined> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  let environments: CosmosCloudEnvironment[];
  try {
    const res = await listCloudEnvironments(transport, { spaceId, signal: opSignal });
    if (opSignal.aborted) return undefined;
    if (res.unavailable || res.environments.length === 0) {
      const reason = res.unavailable
        ? "Cloud environments are unavailable on this tenant."
        : "No cloud environments were returned for this Space.";
      return promptManualExecutionTarget(
        ctx,
        `${reason} Enter a target ID manually or cancel.`,
        opSignal,
      );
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
      const target = await pickPoolExecutionTarget(picked, transport, ctx, opSignal);
      if (target) return target;
      if (opSignal.aborted) return undefined;
      continue;
    }
    await showDetailCard(ctx, {
      title: `Environment: ${cleanOneLine(picked.displayName || picked.id, picked.id, 50)}`,
      lines: [
        `ID: ${cleanOneLine(picked.id)}`,
        `Kind: ${cleanOneLine(picked.kind)} (informational only — cannot be selected as a routing target)`,
        ...(picked.currentVersion !== undefined
          ? [`Version: ${cleanOneLine(String(picked.currentVersion))}`]
          : []),
        ...(picked.status ? [`Status: ${cleanOneLine(picked.status)}`] : []),
        ...(picked.description
          ? [`Description: ${cleanOneLine(picked.description, "", 400)}`]
          : []),
      ],
      backLabel: "Back to targets",
      signal: opSignal,
    });
    if (opSignal.aborted) return undefined;
  }
}

// --- Repos, tags, and display converters ---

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
      const host = r.host ? `${cleanOneLine(r.host)}/` : "";
      const branch = r.branch ? `@${cleanOneLine(r.branch)}` : "";
      const base = `${host}${cleanOneLine(r.owner, "(unknown)")}/${cleanOneLine(r.name, "(unknown)")}${branch}`;
      return r.project ? `${base} (project:${cleanOneLine(r.project)})` : base;
    })
    .join(", ");
}

function serializeReposPrefill(repos: readonly CosmosBaseImageRepo[] | undefined): string {
  return !repos || repos.length === 0 ? "" : JSON.stringify(repos, null, 2);
}

function parseReposJson(
  trimmed: string,
): { ok: true; repos: CosmosBaseImageRepo[] } | { ok: false; error: string } {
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
      return {
        ok: false,
        error: `Invalid repos[${i}]: expected {owner, name, branch?, host?, project?}.`,
      };
    }
    const owner = item.owner.trim();
    const name = item.name.trim();
    if (owner.length === 0 || name.length === 0) {
      return { ok: false, error: `Invalid repos[${i}]: owner and name must be non-empty.` };
    }
    const branch = typeof item.branch === "string" ? item.branch.trim() : "";
    const host = typeof item.host === "string" ? item.host.trim() : "";
    const project = typeof item.project === "string" ? item.project.trim() : "";
    repos.push({
      owner,
      name,
      ...(branch ? { branch } : {}),
      ...(host ? { host } : {}),
      ...(project ? { project } : {}),
    });
  }
  return { ok: true, repos };
}

function parseReposText(
  raw: string,
): { ok: true; repos: CosmosBaseImageRepo[] } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return { ok: true, repos: [] };
  if (trimmed.startsWith("[")) return parseReposJson(trimmed);
  const repos: CosmosBaseImageRepo[] = [];
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const atIdx = line.lastIndexOf("@");
    const pathPart = atIdx > 0 ? line.slice(0, atIdx) : line;
    const branch = atIdx > 0 ? line.slice(atIdx + 1).trim() : undefined;
    const segments = pathPart.split("/").map((s) => s.trim());
    const hasEmptySegment = segments.some((s) => s.length === 0);
    const [seg0, seg1, seg2] = segments;
    if (!hasEmptySegment && segments.length === 2 && seg0 !== undefined && seg1 !== undefined) {
      repos.push({ owner: seg0, name: seg1, ...(branch ? { branch } : {}) });
    } else if (
      !hasEmptySegment &&
      segments.length === 3 &&
      seg0 !== undefined &&
      seg1 !== undefined &&
      seg2 !== undefined
    ) {
      repos.push({ host: seg0, owner: seg1, name: seg2, ...(branch ? { branch } : {}) });
    } else {
      return {
        ok: false,
        error: `Invalid repo line "${cleanOneLine(line, "", 60)}": use owner/name[@branch] or host/owner/name[@branch].`,
      };
    }
  }
  return { ok: true, repos };
}

function serializeTagsPrefill(tags: Readonly<Record<string, string>>): string {
  return Object.keys(tags).length === 0 ? "" : JSON.stringify(tags, null, 2);
}

function parseVisibility(raw: string | undefined): CosmosBaseImageVisibility | undefined {
  return raw === "tenant" || raw === "user" ? raw : undefined;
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
    ...(img.refreshEnabled !== undefined
      ? [`Refresh Enabled: ${img.refreshEnabled ? "yes" : "no"}`]
      : []),
    ...(img.sandboxProviderId
      ? [`Sandbox Provider ID: ${cleanOneLine(img.sandboxProviderId)}`]
      : []),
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
    lines.push(
      `Error Code: ${String(op.error.code)} (retryable: ${op.error.retryable ? "yes" : "no"})`,
    );
    const safeMsg =
      op.error.message.trim().length > 0 ? sanitizeCosmosErrorMessage(op.error.message) : "(none)";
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

function toBaseImageDisplay(
  raw: unknown,
  safeTags: Readonly<Record<string, string>>,
): BaseImageDisplay {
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
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
  operationId: string,
  label: string,
): Promise<PollEnvironmentOperationResult | undefined> {
  const settings = deps.loadSettings(ctx);
  let res: PollEnvironmentOperationResult;
  try {
    setCosmosWorkingMessage(ctx, `Cosmos env op ${cleanOneLine(label, "", 40)}: starting…`);
    res = await pollEnvironmentOperation({
      transport,
      operationId,
      pollIntervalMs: settings.pollIntervalSeconds * 1000,
      timeoutMs: settings.pollTimeoutSeconds * 1000,
      signal: opSignal,
      onProgress: (op) => {
        if (opSignal.aborted) return;
        setCosmosWorkingMessage(
          ctx,
          `Cosmos env op ${cleanOneLine(label, "", 40)}: ${cleanOneLine(op.state)} (${cleanOneLine(op.phase)})`,
        );
      },
    });
  } catch (err) {
    if (opSignal.aborted) return undefined;
    ctx.ui?.notify?.(
      `Failed to poll operation ${cleanOneLine(operationId)}: ${sanitizeCosmosErrorMessage(err)}`,
      "error",
    );
    return undefined;
  } finally {
    clearCosmosWorkingMessage(ctx);
  }

  if (res.outcome === "succeeded") {
    const versionPart = res.operation?.result?.version
      ? ` (version ${cleanOneLine(res.operation.result.version)})`
      : "";
    ctx.ui?.notify?.(`${cleanOneLine(label)} succeeded${versionPart}.`, "info");
    return res;
  }
  if (res.outcome === "failed") {
    const rawErr = res.operation?.error?.message;
    const msg =
      rawErr && rawErr.trim().length > 0
        ? `: ${cleanOneLine(sanitizeCosmosErrorMessage(rawErr), "", 240)}`
        : "";
    ctx.ui?.notify?.(`${cleanOneLine(label)} failed${msg}`, "error");
    return res;
  }
  if (res.outcome === "canceled") {
    ctx.ui?.notify?.(`${cleanOneLine(label)} was canceled.`, "info");
    return res;
  }
  if (res.outcome === "aborted") return res;
  const reason =
    res.outcome === "unknownStateLimit"
      ? "reported unknown state repeatedly"
      : "timed out while still running";
  const next = await pickFromList(
    ctx,
    `Operation ${cleanOneLine(operationId, operationId, 48)} ${reason}`,
    [
      { label: "Stop watching (leave running)", value: "stop" as const },
      { label: "Cancel operation", value: "cancel" as const },
    ],
    { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (next === "cancel" && !opSignal.aborted) {
    await runCancelOperationFlow(transport, ctx, deps, opSignal, operationId);
  }
  return res;
}

async function runCancelOperationFlow(
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
  operationId: string,
): Promise<CosmosEnvironmentOperation | undefined> {
  const outcome = await runUiMutation<Record<string, unknown>, ManageEnvironmentResult>({
    spec: manageEnvironmentMutationSpec,
    input: { action: "cancel_operation", operationId },
    deps,
    ctx,
    transport,
    opSignal,
    notifyMessage: (res) =>
      res.kind === "operation"
        ? `Cancel requested for ${cleanOneLine(operationId)} (state: ${cleanOneLine(res.operation.state)}).`
        : undefined,
  });
  return outcome.executed && outcome.result.kind === "operation"
    ? outcome.result.operation
    : undefined;
}

async function runEnvMutationWithWatch(opts: {
  readonly input: Record<string, unknown>;
  readonly retryLabel: string;
  readonly idempotencyKey: string;
  readonly watchLabel: string;
  readonly transport: CosmosTransport;
  readonly ctx: CosmosCommandContextLike;
  readonly deps: CosmosUiFlowDeps;
  readonly opSignal: AbortSignal;
}): Promise<void> {
  const spec = wrapSameKeyRetrySpec(
    manageEnvironmentMutationSpec,
    opts.ctx,
    opts.retryLabel,
    opts.idempotencyKey,
  );
  const outcome = await runUiMutation({
    spec,
    input: opts.input,
    deps: opts.deps,
    ctx: opts.ctx,
    transport: opts.transport,
    opSignal: opts.opSignal,
  });
  if (!outcome.executed || outcome.result.kind !== "operation") return;
  await watchEnvironmentOperation(
    opts.transport,
    opts.ctx,
    opts.deps,
    opts.opSignal,
    outcome.result.operation.operationId,
    opts.watchLabel,
  );
}

// --- TUI-only secret env var helper ---

async function collectEnvVarUpserts(
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<
  | { readonly ok: true; readonly upserts: CosmosEnvVarUpsert[] }
  | { readonly ok: false; readonly reason: string }
> {
  const upserts: CosmosEnvVarUpsert[] = [];
  const clearAll = () => {
    for (const entry of upserts) entry.value = "";
    upserts.length = 0;
  };
  for (;;) {
    const rawName = await promptOptionalLineInput(
      ctx,
      upserts.length === 0
        ? "Env var name (blank to skip)"
        : "Another env var name (blank when done)",
      { placeholder: "MY_SECRET_VAR", signal: opSignal },
    );
    if (rawName.cancelled) {
      clearAll();
      return { ok: false, reason: "Base image creation cancelled." };
    }
    if (!rawName.value) break;
    const name = rawName.value.trim();
    if (name.length > MAX_ENV_VAR_NAME_CHARS || !ENV_VAR_NAME_RE.test(name)) {
      clearAll();
      return { ok: false, reason: `Invalid env var name: must match ${ENV_VAR_NAME_RE.source}.` };
    }
    const secretRes = await requestMaskedSecretInput(
      ctx,
      `Value for ${name} (masked — TUI only)`,
      undefined,
      opSignal,
    );
    if (!secretRes.ok) {
      clearAll();
      return { ok: false, reason: secretRes.reason };
    }
    const trimmedSecret = secretRes.value.trim();
    if (trimmedSecret === REDACTED_VALUE || REDACTION_MARKER_RE.test(trimmedSecret)) {
      clearAll();
      return {
        ok: false,
        reason: "Rejected placeholder secret value (cannot store redaction marker).",
      };
    }
    upserts.push({ name, value: secretRes.value });
  }
  return { ok: true, upserts };
}

// --- Base Image flows ---

async function runUpsertBaseImageEnvVarFlow(
  img: CosmosBaseImage,
  expectedResourceVersion: string | number,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const preparedRef: { entry: CosmosEnvVarUpsert | undefined } = { entry: undefined };
  const spec: TuiOnlyMutationSpec<void, CosmosBaseImage> = {
    channel: "tui-secret",
    actionLabel: "Upsert Base Image Env Var (TUI-only)",
    prepare: async ({ signal }) => {
      const entryOutcome = await promptMaskedEnvVarUpsert(ctx, signal, {
        nameTitle: "Env var name",
        namePlaceholder: "MY_SECRET_VAR",
      });
      if (!entryOutcome.ok) return entryOutcome;
      const entry: CosmosEnvVarUpsert = {
        name: entryOutcome.prepared.name,
        value: entryOutcome.prepared.value,
      };
      preparedRef.entry = entry;
      return preparedMutation({
        prompt: {
          actionLabel: "Upsert Base Image Env Var (TUI-only)",
          fields: [
            { label: "Image ID", value: img.imageId, exact: true },
            {
              label: "Expected Resource Version",
              value: String(expectedResourceVersion),
              exact: true,
            },
            { label: "Current Env Var Names", value: "", kind: "json", json: img.envVarNames },
            { label: "Env Var Name", value: entry.name, exact: true },
            { label: "Env Var Value", value: MASKED_SECRET_APPROVAL_PLACEHOLDER },
          ],
        },
        ambiguousNote: "the env var upsert may have taken effect",
        dispatch: async (_freshSettings, dispatchSignal) => {
          const toSend = { name: entry.name, value: entry.value };
          entry.value = "";
          preparedRef.entry = undefined;
          try {
            return await updateBaseImage(transport, {
              imageId: img.imageId,
              expectedResourceVersion,
              envVarUpserts: [toSend],
              signal: dispatchSignal,
            });
          } finally {
            toSend.value = "";
          }
        },
      });
    },
  };
  try {
    await runUiMutation({
      spec,
      input: undefined,
      deps,
      ctx,
      transport,
      opSignal,
      notifyMessage: () => `Updated secret env var on ${cleanOneLine(img.imageId)}.`,
    });
  } finally {
    if (preparedRef.entry) preparedRef.entry.value = "";
    preparedRef.entry = undefined;
  }
}

async function runManageBaseImageEnvVarsFlow(
  img: CosmosBaseImage,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (img.resourceVersion === undefined) {
    ctx.ui?.notify?.("Base image is missing resourceVersion; refresh and retry.", "warning");
    return;
  }
  const expectedResourceVersion = img.resourceVersion;
  const mode = await pickFromList(
    ctx,
    `Env Vars: ${cleanOneLine(img.displayName || img.imageId, img.imageId, 40)}`,
    [
      {
        label: "Upsert secret env var (TUI-only masked)",
        description: "Value never persisted to chat or session entries",
        value: "upsert" as const,
      },
      {
        label: "Delete env var (by name)",
        description: "Removes a variable name from this base image",
        value: "delete" as const,
      },
    ],
    { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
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
      { noun: "env vars", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!varName || opSignal.aborted) return;
    await runUiMutation({
      spec: manageEnvironmentMutationSpec,
      input: {
        action: "update_base_image",
        imageId: img.imageId,
        expectedResourceVersion,
        envVarDeletes: [varName],
      },
      deps,
      ctx,
      transport,
      opSignal,
      notifyMessage: () =>
        `Deleted env var ${cleanOneLine(varName)} from ${cleanOneLine(img.imageId)}.`,
    });
    return;
  }
  await runUpsertBaseImageEnvVarFlow(img, expectedResourceVersion, transport, ctx, deps, opSignal);
}

async function promptOptionalReposEdit(
  ctx: CosmosCommandContextLike,
  currentRepos: readonly CosmosBaseImageRepo[] | undefined,
  opSignal: AbortSignal,
): Promise<
  | { readonly cancelled: true }
  | { readonly cancelled: false; readonly value: CosmosBaseImageRepo[] | undefined }
> {
  const prefill = serializeReposPrefill(currentRepos);
  const raw = await promptTextContent(
    ctx,
    "Repositories (one per line: owner/name[@branch] or JSON)",
    prefill,
    opSignal,
    prefill.length > 0
      ? {
          inputPlaceholder: "Leave blank to keep current, or enter [] / JSON…",
          blankKeepsPrefill: true,
        }
      : undefined,
  );
  if (raw === undefined || opSignal.aborted) return { cancelled: true };
  if (raw === prefill) return { cancelled: false, value: undefined };
  const parsed = parseReposText(raw);
  if (!parsed.ok) {
    ctx.ui?.notify?.(parsed.error, "warning");
    return { cancelled: true };
  }
  return { cancelled: false, value: parsed.repos };
}

async function promptOptionalTagsEdit(
  ctx: CosmosCommandContextLike,
  currentTags: Readonly<Record<string, string>>,
  opSignal: AbortSignal,
): Promise<
  | { readonly cancelled: true }
  | { readonly cancelled: false; readonly value: Record<string, string> | undefined }
> {
  const prefill = serializeTagsPrefill(currentTags);
  const raw = await promptTextContent(
    ctx,
    "Tags (one per line: key=value or JSON)",
    prefill,
    opSignal,
    prefill.length > 0
      ? {
          inputPlaceholder: "Leave blank to keep current, or enter {} / JSON…",
          blankKeepsPrefill: true,
        }
      : undefined,
  );
  if (raw === undefined || opSignal.aborted) return { cancelled: true };
  if (raw === prefill) return { cancelled: false, value: undefined };
  try {
    return { cancelled: false, value: parseTagsInput(raw) };
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return { cancelled: true };
  }
}

async function runEditBaseImageFlow(
  img: CosmosBaseImage,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (img.resourceVersion === undefined) {
    ctx.ui?.notify?.("Base image is missing resourceVersion; refresh and retry.", "warning");
    return;
  }
  const displayNameRes = await promptOptionalLineInput(
    ctx,
    `Display name (current: ${cleanOneLine(img.displayName, "(unnamed)", 40)})`,
    { placeholder: img.displayName, signal: opSignal, displayName: true },
  );
  if (displayNameRes.cancelled) return;
  const descRes = await promptOptionalLineInput(ctx, "Description (blank to keep current)", {
    placeholder: img.description ?? "",
    signal: opSignal,
  });
  if (descRes.cancelled) return;
  const visChoice = await pickFromList<VisibilityChoice>(
    ctx,
    `Visibility (current: ${cleanOneLine(img.visibility, "unknown")})`,
    [
      { label: "Keep current", value: "keep" },
      { label: "tenant", value: "tenant" },
      { label: "user", value: "user" },
    ],
    { noun: "options", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!visChoice || opSignal.aborted) return;
  const reposRes = await promptOptionalReposEdit(ctx, img.repos, opSignal);
  if (reposRes.cancelled) return;
  const tagsRes = await promptOptionalTagsEdit(ctx, img.tags, opSignal);
  if (tagsRes.cancelled) return;
  const nextRepos = reposRes.value;
  const nextTags = tagsRes.value;
  const nextDisplayName =
    displayNameRes.value !== undefined && displayNameRes.value !== img.displayName
      ? displayNameRes.value
      : undefined;
  const nextDescription =
    descRes.value !== undefined && descRes.value !== img.description ? descRes.value : undefined;
  const nextVisibility =
    visChoice === "keep" || visChoice === img.visibility ? undefined : visChoice;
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
  await runUiMutation({
    spec: manageEnvironmentMutationSpec,
    input: {
      action: "update_base_image",
      imageId: img.imageId,
      expectedResourceVersion: img.resourceVersion,
      ...(nextDisplayName !== undefined ? { displayName: nextDisplayName } : {}),
      ...(nextDescription !== undefined ? { description: nextDescription } : {}),
      ...(nextVisibility !== undefined ? { visibility: nextVisibility } : {}),
      ...(nextRepos !== undefined ? { repos: nextRepos } : {}),
      ...(nextTags !== undefined ? { tags: nextTags } : {}),
    },
    deps,
    ctx,
    transport,
    opSignal,
    notifyMessage: () => `Updated base image ${cleanOneLine(img.imageId)}.`,
  });
}

interface CreateBaseImageDraft {
  readonly displayName: string;
  readonly description?: string;
  readonly visibility: CosmosBaseImageVisibility;
  readonly baseImage?: string;
  readonly refreshEnabled: boolean;
  readonly spaceId?: string;
  readonly registryCredentialName?: string;
  readonly repos: CosmosBaseImageRepo[];
  readonly tags: Record<string, string>;
  readonly idempotencyKey: string;
}

async function runCreateBaseImageWithSecrets(
  draft: CreateBaseImageDraft,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const preparedRef: { envVars: CosmosEnvVarUpsert[] } = { envVars: [] };
  const clearRef = () => {
    for (const e of preparedRef.envVars) e.value = "";
    preparedRef.envVars = [];
  };
  const spec: TuiOnlyMutationSpec<void, StartCreateBaseImageResult> = {
    channel: "tui-secret",
    actionLabel: "Create Base Image (async)",
    prepare: async ({ signal }) => {
      const collected = await collectEnvVarUpserts(ctx, signal);
      if (!collected.ok) return cancelledMutation(collected.reason);
      preparedRef.envVars = collected.upserts;
      return preparedMutation({
        prompt: {
          actionLabel: "Create Base Image (async)",
          fields: [
            { label: "Display Name", value: draft.displayName, exact: true },
            { label: "Description", value: draft.description ?? "(none)" },
            { label: "Visibility", value: draft.visibility, exact: true },
            { label: "Base Image Ref", value: draft.baseImage ?? "(default)" },
            { label: "Refresh Enabled", value: draft.refreshEnabled ? "yes" : "no" },
            { label: "Space ID", value: draft.spaceId ?? "(none)", exact: true },
            {
              label: "Registry Credential",
              value: draft.registryCredentialName ?? "(none)",
              exact: true,
            },
            { label: "Repos", value: formatReposSummary(draft.repos) },
            { label: "Tags", value: formatTagsSummary(draft.tags) },
            {
              label: "Secret Env Var Names (TUI-only)",
              value:
                collected.upserts.length > 0
                  ? collected.upserts.map((e) => e.name).join(", ")
                  : "(none)",
            },
            { label: "Idempotency Key", value: draft.idempotencyKey, exact: true },
          ],
        },
        ambiguousNote: `the base image may already have been created; idempotency key: ${draft.idempotencyKey}`,
        dispatch: async (_freshSettings, dispatchSignal) => {
          const payloadEnvVars = collected.upserts.map((e) => ({ name: e.name, value: e.value }));
          clearRef();
          try {
            return await runWithSameKeyRetry(
              ctx,
              "Create base image",
              draft.idempotencyKey,
              dispatchSignal,
              (key) =>
                startCreateBaseImage(transport, {
                  displayName: draft.displayName,
                  ...(draft.description ? { description: draft.description } : {}),
                  visibility: draft.visibility,
                  ...(draft.baseImage ? { baseImage: draft.baseImage } : {}),
                  refreshEnabled: draft.refreshEnabled,
                  ...(draft.repos.length > 0 ? { repos: draft.repos } : {}),
                  ...(payloadEnvVars.length > 0 ? { envVarUpserts: payloadEnvVars } : {}),
                  ...(Object.keys(draft.tags).length > 0 ? { tags: draft.tags } : {}),
                  ...(draft.spaceId ? { spaceId: draft.spaceId } : {}),
                  ...(draft.registryCredentialName
                    ? { registryCredentialName: draft.registryCredentialName }
                    : {}),
                  idempotencyKey: key,
                  signal: dispatchSignal,
                }),
            );
          } finally {
            for (const e of payloadEnvVars) e.value = "";
          }
        },
      });
    },
  };
  try {
    const outcome = await runUiMutation({ spec, input: undefined, deps, ctx, transport, opSignal });
    if (!outcome.executed) return;
    ctx.ui?.notify?.(
      `Started create for ${cleanOneLine(outcome.result.environment.imageId)} (operation ${cleanOneLine(outcome.result.operation.operationId)}).`,
      "info",
    );
    await watchEnvironmentOperation(
      transport,
      ctx,
      deps,
      opSignal,
      outcome.result.operation.operationId,
      `Create ${draft.displayName}`,
    );
  } finally {
    clearRef();
  }
}

async function promptCreateBaseImageDraft(
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
  defaultSpaceId?: string,
): Promise<{ readonly draft: CreateBaseImageDraft; readonly addEnvVars: boolean } | undefined> {
  const displayName = await promptRequiredLineInput(ctx, "Base image display name", {
    placeholder: "my-env",
    signal: opSignal,
    displayName: true,
  });
  if (!displayName) return undefined;
  const descRes = await promptOptionalLineInput(ctx, "Description (optional)", {
    signal: opSignal,
  });
  if (descRes.cancelled) return undefined;
  const visChoice = await pickFromList<CosmosBaseImageVisibility>(
    ctx,
    "Visibility",
    [
      { label: "tenant", value: "tenant" },
      { label: "user", value: "user" },
    ],
    { noun: "visibility", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!visChoice || opSignal.aborted) return undefined;
  const baseImageRes = await promptOptionalLineInput(ctx, "Base image ref (optional)", {
    signal: opSignal,
  });
  if (baseImageRes.cancelled) return undefined;
  const refreshEnabled = await promptYesNo(ctx, "Enable automatic refresh?", "Yes", "No", opSignal);
  if (refreshEnabled === undefined || opSignal.aborted) return undefined;
  const spaceRes = await promptOptionalLineInput(
    ctx,
    `Space ID (optional${defaultSpaceId ? `, active: ${cleanOneLine(defaultSpaceId)}` : ""})`,
    { placeholder: defaultSpaceId ?? "", signal: opSignal },
  );
  if (spaceRes.cancelled) return undefined;
  const regCredRes = await promptOptionalLineInput(ctx, "Registry credential name (optional)", {
    signal: opSignal,
  });
  if (regCredRes.cancelled) return undefined;
  const reposRaw = await promptTextContent(
    ctx,
    "Repositories (optional — owner/name[@branch] per line)",
    "",
    opSignal,
  );
  if (reposRaw === undefined || opSignal.aborted) return undefined;
  const parsedRepos = parseReposText(reposRaw);
  if (!parsedRepos.ok) {
    ctx.ui?.notify?.(parsedRepos.error, "warning");
    return undefined;
  }
  const tagsRaw = await promptTextContent(
    ctx,
    "Tags (optional — key=value per line)",
    "",
    opSignal,
  );
  if (tagsRaw === undefined || opSignal.aborted) return undefined;
  let tags: Record<string, string>;
  try {
    tags = parseTagsInput(tagsRaw);
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
  const addEnvVars = await promptYesNo(
    ctx,
    "Add TUI-only secret env vars?",
    "Yes (masked input)",
    "No",
    opSignal,
  );
  if (addEnvVars === undefined || opSignal.aborted) return undefined;
  return {
    addEnvVars,
    draft: {
      displayName,
      description: descRes.value,
      visibility: visChoice,
      baseImage: baseImageRes.value,
      refreshEnabled,
      spaceId: spaceRes.value ?? defaultSpaceId,
      registryCredentialName: regCredRes.value,
      repos: parsedRepos.repos,
      tags,
      idempotencyKey: randomUUID(),
    },
  };
}

async function runCreateBaseImageFlow(
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
  defaultSpaceId?: string,
): Promise<void> {
  const collected = await promptCreateBaseImageDraft(ctx, opSignal, defaultSpaceId);
  if (!collected) return;
  const { draft, addEnvVars } = collected;
  if (addEnvVars) {
    await runCreateBaseImageWithSecrets(draft, transport, ctx, deps, opSignal);
    return;
  }
  await runEnvMutationWithWatch({
    input: {
      action: "create_base_image",
      sync: false,
      displayName: draft.displayName,
      ...(draft.description ? { description: draft.description } : {}),
      visibility: draft.visibility,
      ...(draft.baseImage ? { baseImage: draft.baseImage } : {}),
      refreshEnabled: draft.refreshEnabled,
      ...(draft.repos.length > 0 ? { repos: draft.repos } : {}),
      ...(Object.keys(draft.tags).length > 0 ? { tags: draft.tags } : {}),
      ...(draft.spaceId ? { spaceId: draft.spaceId } : {}),
      ...(draft.registryCredentialName
        ? { registryCredentialName: draft.registryCredentialName }
        : {}),
      idempotencyKey: draft.idempotencyKey,
    },
    retryLabel: "Create base image",
    idempotencyKey: draft.idempotencyKey,
    watchLabel: `Create ${draft.displayName}`,
    transport,
    ctx,
    deps,
    opSignal,
  });
}

async function runRebuildBaseImageAction(
  img: CosmosBaseImage,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const baseRefRes = await promptOptionalLineInput(ctx, "Base image ref override (optional)", {
    signal: opSignal,
  });
  if (baseRefRes.cancelled) return;
  const regRes = await promptOptionalLineInput(ctx, "Registry credential name (optional)", {
    signal: opSignal,
  });
  if (regRes.cancelled) return;
  const provRes = await promptOptionalLineInput(
    ctx,
    "Provision script? (leave blank to skip, type 'edit' to open editor)",
    { signal: opSignal },
  );
  if (provRes.cancelled) return;
  let provisionScript: string | undefined;
  if (provRes.value?.toLowerCase() === "edit") {
    const text = await promptTextContent(ctx, "Provision script", "", opSignal);
    if (text === undefined || opSignal.aborted) return;
    if (text.length > 0) provisionScript = text;
  } else if (provRes.value) {
    provisionScript = provRes.value;
  }
  const idempotencyKey = randomUUID();
  await runEnvMutationWithWatch({
    input: {
      action: "rebuild_base_image",
      imageId: img.imageId,
      sync: false,
      idempotencyKey,
      ...(baseRefRes.value ? { baseImageRef: baseRefRes.value } : {}),
      ...(regRes.value ? { registryCredentialName: regRes.value } : {}),
      ...(provisionScript ? { provisionScript } : {}),
    },
    retryLabel: "Rebuild base image",
    idempotencyKey,
    watchLabel: `Rebuild ${img.displayName}`,
    transport,
    ctx,
    deps,
    opSignal,
  });
}

async function runUpdateSnapshotAction(
  img: CosmosBaseImage,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (img.currentVersion === undefined) {
    ctx.ui?.notify?.("Base image is missing currentVersion; rebuild first or refresh.", "warning");
    return;
  }
  const script = await promptTextContent(ctx, "Snapshot update script", "", opSignal);
  if (script === undefined || opSignal.aborted) return;
  if (script.trim().length === 0) {
    ctx.ui?.notify?.("Snapshot update script must not be empty.", "warning");
    return;
  }
  const idempotencyKey = randomUUID();
  await runEnvMutationWithWatch({
    input: {
      action: "update_snapshot",
      environmentId: img.imageId,
      sync: false,
      script,
      expectedCurrentVersion: String(img.currentVersion),
      idempotencyKey,
    },
    retryLabel: "Update snapshot",
    idempotencyKey,
    watchLabel: `Snapshot ${img.displayName}`,
    transport,
    ctx,
    deps,
    opSignal,
  });
}

async function runReconcileReposAction(
  img: CosmosBaseImage,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const reposPrefill = serializeReposPrefill(img.repos);
  const reposRaw = await promptTextContent(
    ctx,
    "Repositories to reconcile (owner/name[@branch] per line or JSON)",
    reposPrefill,
    opSignal,
    reposPrefill.length > 0
      ? {
          inputPlaceholder: "Leave blank to keep current, or enter [] / JSON…",
          blankKeepsPrefill: true,
        }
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
  const idempotencyKey = randomUUID();
  await runEnvMutationWithWatch({
    input: {
      action: "reconcile_repositories",
      environmentId: img.imageId,
      idempotencyKey,
      ...(img.resourceVersion !== undefined
        ? { expectedResourceVersion: img.resourceVersion }
        : {}),
      ...(img.currentVersion !== undefined
        ? { expectedCurrentVersion: String(img.currentVersion) }
        : {}),
      ...(nextRepos !== undefined ? { repos: nextRepos } : {}),
    },
    retryLabel: "Reconcile repos",
    idempotencyKey,
    watchLabel: `Reconcile ${img.displayName}`,
    transport,
    ctx,
    deps,
    opSignal,
  });
}

async function runBrowseBaseImageBuildsAction(
  img: CosmosBaseImage,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  const res = await listBaseImageBuilds(transport, {
    imageId: img.imageId,
    includeUpdateScripts: false,
    signal: opSignal,
  });
  if (opSignal.aborted) return;
  if (res.truncated) {
    ctx.ui?.notify?.(
      `Showing ${res.builds.length} builds for ${cleanOneLine(img.displayName || img.imageId, img.imageId, 40)}; additional builds were omitted.`,
      "warning",
    );
  }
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
  if (!pickedBuild || opSignal.aborted) return;
  const sanitizedBuild: CosmosBaseImageBuild = pickedBuild.errorMessage
    ? { ...pickedBuild, errorMessage: sanitizeCosmosErrorMessage(pickedBuild.errorMessage) }
    : pickedBuild;
  await showDetailCard(ctx, {
    title: `Build v${cleanOneLine(pickedBuild.version, "?")}`,
    lines: formatBudgetedDetailLines(sanitizedBuild),
    backLabel: "Back",
    signal: opSignal,
  });
}

async function runBrowseBaseImageVersionsAction(
  img: CosmosBaseImage,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  const res = await listBaseImageVersions(transport, { imageId: img.imageId, signal: opSignal });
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
  if (!pickedVer || opSignal.aborted) return;
  const fullVer = await getBaseImageVersion(transport, {
    imageId: img.imageId,
    resourceVersion: pickedVer.resourceVersion,
    signal: opSignal,
  });
  if (opSignal.aborted) return;
  await showDetailCard(ctx, {
    title: `Version rev ${cleanOneLine(String(fullVer.resourceVersion))}`,
    lines: formatBudgetedDetailLines(fullVer),
    backLabel: "Back",
    signal: opSignal,
  });
}

async function runDuplicateBaseImageAction(
  img: CosmosBaseImage,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const newName = await promptRequiredLineInput(ctx, "New display name", {
    placeholder: `${img.displayName}-copy`,
    signal: opSignal,
    displayName: true,
  });
  if (!newName) return;
  const visChoice = await pickFromList<VisibilityChoice>(
    ctx,
    "Visibility for duplicate",
    [
      { label: "Keep source visibility", value: "keep" },
      { label: "tenant", value: "tenant" },
      { label: "user", value: "user" },
    ],
    { noun: "options", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!visChoice || opSignal.aborted) return;
  const nextVis = visChoice === "keep" ? parseVisibility(img.visibility) : visChoice;
  await runUiMutation({
    spec: manageEnvironmentMutationSpec,
    input: {
      action: "duplicate_base_image",
      sourceImageId: img.imageId,
      newDisplayName: newName,
      ...(nextVis ? { visibility: nextVis } : {}),
    },
    deps,
    ctx,
    transport,
    opSignal,
    notifyMessage: (res) =>
      res.kind === "base_image" ? `Duplicated to ${cleanOneLine(res.image.imageId)}.` : undefined,
  });
}

async function runActiveOperationAction(
  img: CosmosBaseImage,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<"continue" | "exit"> {
  const op = await getActiveEnvironmentOperation(transport, img.imageId, opSignal);
  if (opSignal.aborted) return "exit";
  if (!op) {
    ctx.ui?.notify?.("No active operation for this base image.", "info");
    return "continue";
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
    await watchEnvironmentOperation(
      transport,
      ctx,
      deps,
      opSignal,
      op.operationId,
      `Op ${op.operationType}`,
    );
  } else if (opAction === "cancel") {
    await runCancelOperationFlow(transport, ctx, deps, opSignal, op.operationId);
  }
  return "continue";
}

async function dispatchBaseImageAction(
  action: BaseImageAction,
  img: CosmosBaseImage,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<"continue" | "exit"> {
  switch (action) {
    case "edit":
      await runEditBaseImageFlow(img, transport, ctx, deps, opSignal);
      return "continue";
    case "env_vars":
      await runManageBaseImageEnvVarsFlow(img, transport, ctx, deps, opSignal);
      return "continue";
    case "rebuild":
      await runRebuildBaseImageAction(img, transport, ctx, deps, opSignal);
      return "continue";
    case "refresh": {
      const idempotencyKey = randomUUID();
      await runEnvMutationWithWatch({
        input: { action: "refresh_base_image", imageId: img.imageId, sync: false, idempotencyKey },
        retryLabel: "Refresh base image",
        idempotencyKey,
        watchLabel: `Refresh ${img.displayName}`,
        transport,
        ctx,
        deps,
        opSignal,
      });
      return "continue";
    }
    case "update_snapshot":
      await runUpdateSnapshotAction(img, transport, ctx, deps, opSignal);
      return "continue";
    case "reconcile":
      await runReconcileReposAction(img, transport, ctx, deps, opSignal);
      return "continue";
    case "active_op":
      return runActiveOperationAction(img, transport, ctx, deps, opSignal);
    case "builds":
      await runBrowseBaseImageBuildsAction(img, transport, ctx, opSignal);
      return "continue";
    case "versions":
      await runBrowseBaseImageVersionsAction(img, transport, ctx, opSignal);
      return "continue";
    case "duplicate":
      await runDuplicateBaseImageAction(img, transport, ctx, deps, opSignal);
      return "continue";
    case "restore":
      await runUiMutation({
        spec: manageEnvironmentMutationSpec,
        input: { action: "restore_base_image", imageId: img.imageId },
        deps,
        ctx,
        transport,
        opSignal,
        notifyMessage: (res) =>
          res.kind === "base_image"
            ? `Restored base image ${cleanOneLine(res.image.imageId)}.`
            : undefined,
      });
      return "continue";
    case "delete": {
      const outcome = await runUiMutation({
        spec: deleteResourceMutationSpec,
        input: { params: { resourceType: "base_image", id: img.imageId } },
        deps,
        ctx,
        transport,
        opSignal,
        notifyMessage: () => `Deleted base image ${cleanOneLine(img.imageId)}.`,
      });
      return outcome.executed ? "exit" : "continue";
    }
  }
}

async function runBaseImageDetailFlow(
  imageId: string,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  for (;;) {
    const detail = await getEnvironment(transport, { baseImageId: imageId }, opSignal);
    if (opSignal.aborted) return;
    const img = detail.baseImage;
    if (!img) {
      ctx.ui?.notify?.(`Base image ${cleanOneLine(imageId)} details were unavailable.`, "warning");
      return;
    }
    const cardChoice = await showDetailCard(ctx, {
      title: `Base Image: ${cleanOneLine(img.displayName || img.imageId, img.imageId, 50)}`,
      lines: formatBaseImageDetailLines(img),
      acceptLabel: "Actions",
      backLabel: "Back",
      signal: opSignal,
    });
    if (opSignal.aborted || cardChoice !== "accept") return;
    const action = await pickFromList<BaseImageAction>(
      ctx,
      `Actions: ${cleanOneLine(img.displayName || img.imageId, img.imageId, 44)}`,
      [
        { label: "Edit metadata / repos / tags", value: "edit" },
        { label: "Manage env vars (TUI-only secret upsert/delete)", value: "env_vars" },
        { label: "Rebuild (async + live poll)", value: "rebuild" },
        { label: "Refresh (async + live poll)", value: "refresh" },
        { label: "Update snapshot (async + live poll)", value: "update_snapshot" },
        { label: "Reconcile repositories (async + live poll)", value: "reconcile" },
        { label: "View active operation / cancel", value: "active_op" },
        { label: "Browse builds", value: "builds" },
        { label: "Browse versions", value: "versions" },
        { label: "Duplicate", value: "duplicate" },
        { label: "Restore", value: "restore" },
        { label: "Delete", value: "delete" },
      ],
      { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!action || opSignal.aborted) continue;
    const result = await dispatchBaseImageAction(action, img, transport, ctx, deps, opSignal);
    if (result === "exit") return;
  }
}

// --- Daemon Pool flows ---

async function promptPoolConnectorXor(
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
  modeKind: PoolConnectorXorMode,
): Promise<
  | { cancelled: true }
  | { cancelled: false; connectorUserId?: string; connectorServiceAccount?: string }
> {
  const options: Array<CosmosListItem<PoolConnectorSelection>> = [
    modeKind === "edit"
      ? { label: "Keep current connector", value: "keep" }
      : { label: "No connector", value: "none" },
    { label: "Connector user ID (mutually exclusive)", value: "user" },
    { label: "Connector service account (mutually exclusive)", value: "sa" },
  ];
  const mode = await pickFromList(ctx, "Daemon Pool Connector (XOR)", options, {
    noun: "options",
    signal: opSignal,
    filterThreshold: NO_FILTER_VALUE,
  });
  if (!mode || opSignal.aborted) return { cancelled: true };
  if (mode === "keep" || mode === "none") return { cancelled: false };
  if (mode === "user") {
    const userId = await promptRequiredLineInput(ctx, "Connector user ID", {
      placeholder: "user-id",
      signal: opSignal,
      id: true,
    });
    return userId ? { cancelled: false, connectorUserId: userId } : { cancelled: true };
  }
  const sa = await promptRequiredLineInput(ctx, "Connector service account name", {
    placeholder: "sa-name",
    signal: opSignal,
    id: true,
  });
  return sa ? { cancelled: false, connectorServiceAccount: sa } : { cancelled: true };
}

async function runCreateDaemonPoolFlow(
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
  defaultSpaceId?: string,
): Promise<void> {
  const displayName = await promptRequiredLineInput(ctx, "Daemon pool display name", {
    placeholder: "my-pool",
    signal: opSignal,
    displayName: true,
  });
  if (!displayName) return;
  const descRes = await promptOptionalLineInput(ctx, "Description (optional)", {
    signal: opSignal,
  });
  if (descRes.cancelled) return;
  const visChoice = await pickFromList<CosmosBaseImageVisibility>(
    ctx,
    "Visibility",
    [
      { label: "tenant", value: "tenant" },
      { label: "user", value: "user" },
    ],
    { noun: "visibility", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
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
    { noun: "policies", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!isolation || opSignal.aborted) return;
  const connector = await promptPoolConnectorXor(ctx, opSignal, "create");
  if (connector.cancelled) return;
  const spaceRes = await promptOptionalLineInput(
    ctx,
    `Space ID (optional${defaultSpaceId ? `, active: ${cleanOneLine(defaultSpaceId)}` : ""})`,
    { placeholder: defaultSpaceId ?? "", signal: opSignal },
  );
  if (spaceRes.cancelled) return;
  const spaceId = spaceRes.value ?? defaultSpaceId;
  await runUiMutation({
    spec: manageEnvironmentMutationSpec,
    input: {
      action: "create_pool",
      displayName,
      ...(descRes.value ? { description: descRes.value } : {}),
      visibility: visChoice,
      workspaceIsolationPolicy: isolation,
      ...(connector.connectorUserId ? { connectorUserId: connector.connectorUserId } : {}),
      ...(connector.connectorServiceAccount
        ? { connectorServiceAccount: connector.connectorServiceAccount }
        : {}),
      ...(spaceId ? { spaceId } : {}),
    },
    deps,
    ctx,
    transport,
    opSignal,
    notifyMessage: (res) =>
      res.kind === "pool" ? `Created daemon pool ${cleanOneLine(res.pool.id)}.` : undefined,
  });
}

async function runEditDaemonPoolAction(
  pool: CosmosDaemonPool,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  if (pool.resourceVersion === undefined) {
    ctx.ui?.notify?.("Pool is missing resourceVersion; refresh and retry.", "warning");
    return;
  }
  const nameRes = await promptOptionalLineInput(
    ctx,
    `Display name (current: ${cleanOneLine(pool.displayName, "(unnamed)", 40)})`,
    { placeholder: pool.displayName, signal: opSignal, displayName: true },
  );
  if (nameRes.cancelled) return;
  const descRes = await promptOptionalLineInput(ctx, "Description (blank to keep current)", {
    placeholder: pool.description ?? "",
    signal: opSignal,
  });
  if (descRes.cancelled) return;
  const visChoice = await pickFromList<VisibilityChoice>(
    ctx,
    `Visibility (current: ${cleanOneLine(pool.visibility, "unknown")})`,
    [
      { label: "Keep current", value: "keep" },
      { label: "tenant", value: "tenant" },
      { label: "user", value: "user" },
    ],
    { noun: "options", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!visChoice || opSignal.aborted) return;
  const isolationChoice = await pickFromList<IsolationChoice>(
    ctx,
    `Workspace isolation (current: ${cleanOneLine(pool.workspaceIsolation)})`,
    [
      { label: "Keep current", value: "keep" },
      { label: "unspecified", value: "unspecified" },
      { label: "isolated", value: "isolated" },
      { label: "shared", value: "shared" },
    ],
    { noun: "policies", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!isolationChoice || opSignal.aborted) return;
  const connector = await promptPoolConnectorXor(ctx, opSignal, "edit");
  if (connector.cancelled) return;
  const patch = buildDaemonPoolPatch(pool, {
    displayName: nameRes.value,
    description: descRes.value,
    visibility: visChoice,
    isolation: isolationChoice,
    connector,
  });
  if (!patch) {
    ctx.ui?.notify?.("No changes specified.", "info");
    return;
  }
  await runUiMutation({
    spec: manageEnvironmentMutationSpec,
    input: {
      action: "update_pool",
      poolId: pool.id,
      expectedResourceVersion: pool.resourceVersion,
      ...patch,
    },
    deps,
    ctx,
    transport,
    opSignal,
    notifyMessage: () => `Updated daemon pool ${cleanOneLine(pool.id)}.`,
  });
}

function buildDaemonPoolPatch(
  pool: CosmosDaemonPool,
  draft: {
    readonly displayName: string | undefined;
    readonly description: string | undefined;
    readonly visibility: VisibilityChoice;
    readonly isolation: IsolationChoice;
    readonly connector: {
      readonly connectorUserId?: string;
      readonly connectorServiceAccount?: string;
    };
  },
): Record<string, unknown> | undefined {
  const nextName =
    draft.displayName !== undefined && draft.displayName !== pool.displayName
      ? draft.displayName
      : undefined;
  const nextDesc =
    draft.description !== undefined && draft.description !== pool.description
      ? draft.description
      : undefined;
  const nextVis =
    draft.visibility === "keep" || draft.visibility === pool.visibility
      ? undefined
      : draft.visibility;
  const nextIso =
    draft.isolation === "keep" || draft.isolation === pool.workspaceIsolation
      ? undefined
      : draft.isolation;
  const nextConnUser =
    draft.connector.connectorUserId !== undefined &&
    (draft.connector.connectorUserId !== pool.daemonConnectorUserId ||
      pool.daemonConnectorServiceAccountName !== undefined)
      ? draft.connector.connectorUserId
      : undefined;
  const nextConnSa =
    draft.connector.connectorServiceAccount !== undefined &&
    (draft.connector.connectorServiceAccount !== pool.daemonConnectorServiceAccountName ||
      pool.daemonConnectorUserId !== undefined)
      ? draft.connector.connectorServiceAccount
      : undefined;
  if (
    nextName === undefined &&
    nextDesc === undefined &&
    nextVis === undefined &&
    nextIso === undefined &&
    nextConnUser === undefined &&
    nextConnSa === undefined
  ) {
    return undefined;
  }
  return {
    ...(nextName ? { displayName: nextName } : {}),
    ...(nextDesc ? { description: nextDesc } : {}),
    ...(nextVis !== undefined ? { visibility: nextVis } : {}),
    ...(nextIso !== undefined ? { workspaceIsolationPolicy: nextIso } : {}),
    ...(nextConnUser ? { connectorUserId: nextConnUser } : {}),
    ...(nextConnSa ? { connectorServiceAccount: nextConnSa } : {}),
  };
}

async function runDaemonPoolDetailFlow(
  poolId: string,
  summary: CosmosCloudEnvironment | undefined,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  for (;;) {
    const detail = await getEnvironment(transport, { daemonPoolId: poolId }, opSignal);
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
      const res = await listPoolDaemons(transport, pool.id, opSignal);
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
      await runEditDaemonPoolAction(pool, transport, ctx, deps, opSignal);
      continue;
    }
    const outcome = await runUiMutation({
      spec: deleteResourceMutationSpec,
      input: { params: { resourceType: "pool", id: pool.id } },
      deps,
      ctx,
      transport,
      opSignal,
      notifyMessage: () => `Deleted daemon pool ${cleanOneLine(pool.id)}.`,
    });
    if (outcome.executed) return;
  }
}

// --- Public Flow 1: /cosmos envs ---

async function runCheckOperationByIdFlow(
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const opId = await promptRequiredLineInput(ctx, "Environment Operation ID", {
    placeholder: "op-id",
    signal: opSignal,
    id: true,
  });
  if (!opId) return;
  const op = await getEnvironmentOperation(transport, opId, opSignal);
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
    await watchEnvironmentOperation(
      transport,
      ctx,
      deps,
      opSignal,
      op.operationId,
      `Op ${op.operationType}`,
    );
  } else if (opAction === "cancel") {
    await runCancelOperationFlow(transport, ctx, deps, opSignal, op.operationId);
  }
}

/**
 * Interactive browser for Cosmos cloud environments (base images, daemon pools, daemons),
 * creation flows, and operation-by-ID inspection/polling/cancellation.
 */
export async function browseEnvironments(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return;
  const spaceId = resolveUiSpaceId(settings, deps.runtime);
  let includeDeleted = false;
  for (;;) {
    const res = await listCloudEnvironments(transport, {
      spaceId,
      includeDeleted,
      signal: opSignal,
    });
    if (opSignal.aborted) return;
    if (res.unavailable) {
      ctx.ui?.notify?.("Cloud environments are unavailable on this tenant.", "info");
      return;
    }
    const items: Array<CosmosListItem<EnvMenuItem>> = [
      ...res.environments.map((env) => {
        const formatted = formatEnvironmentItem(env);
        return {
          ...formatted,
          label:
            env.kind === "base_image"
              ? `${cleanOneLine(env.displayName || env.id, env.id, 60)} [base image]`
              : formatted.label,
          value: { kind: "env" as const, env },
        };
      }),
      {
        label: "+ Create base image",
        description: "Async create with live polling",
        value: { kind: "create_image" },
      },
      {
        label: "+ Create daemon pool",
        description: "Configure connector XOR and isolation",
        value: { kind: "create_pool" },
      },
      {
        label: "Check operation by ID",
        description: "Inspect, watch, or cancel an environment operation",
        value: { kind: "check_op" },
      },
      {
        label: `Toggle include deleted (currently: ${includeDeleted ? "on" : "off"})`,
        value: { kind: "toggle_deleted" },
      },
    ];
    const picked = await pickFromList(ctx, "Cosmos Environments", items, {
      noun: "environments",
      signal: opSignal,
      filterThreshold: NO_FILTER_VALUE,
    });
    if (!picked || opSignal.aborted) return;
    if (picked.kind === "toggle_deleted") {
      includeDeleted = !includeDeleted;
      continue;
    }
    if (picked.kind === "create_image") {
      await runCreateBaseImageFlow(transport, ctx, deps, opSignal, spaceId);
      continue;
    }
    if (picked.kind === "create_pool") {
      await runCreateDaemonPoolFlow(transport, ctx, deps, opSignal, spaceId);
      continue;
    }
    if (picked.kind === "check_op") {
      await runCheckOperationByIdFlow(transport, ctx, deps, opSignal);
      continue;
    }
    const env = picked.env;
    if (env.kind === "base_image") {
      await runBaseImageDetailFlow(env.id, transport, ctx, deps, opSignal);
    } else if (env.kind === "daemon_pool") {
      await runDaemonPoolDetailFlow(env.id, env, transport, ctx, deps, opSignal);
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

async function runOpenTunnelFlow(
  agentId: string,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const rawPort = await promptRequiredLineInput(ctx, "Local port (1-65535)", {
    placeholder: "3000",
    signal: opSignal,
    id: true,
  });
  if (!rawPort) return;
  if (!/^[0-9]+$/.test(rawPort)) {
    ctx.ui?.notify?.("Invalid localPort: must be an integer between 1 and 65535.", "warning");
    return;
  }
  const localPort = Number(rawPort);
  if (!Number.isSafeInteger(localPort) || localPort < 1 || localPort > 65535) {
    ctx.ui?.notify?.("Invalid localPort: must be an integer between 1 and 65535.", "warning");
    return;
  }
  const hostRes = await promptOptionalLineInput(ctx, "VM loopback host (default: 127.0.0.1)", {
    placeholder: "127.0.0.1",
    signal: opSignal,
  });
  if (hostRes.cancelled) return;
  let localHost: string;
  try {
    localHost = validateLoopbackTunnelHost(hostRes.value ?? "127.0.0.1", TUNNEL_OPEN_ENDPOINT);
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return;
  }
  const labelRes = await promptOptionalLineInput(ctx, "Label (optional)", { signal: opSignal });
  if (labelRes.cancelled) return;
  await runUiMutation({
    spec: manageTunnelMutationSpec,
    input: {
      action: "open",
      agentId,
      localPort,
      localHost,
      ...(labelRes.value ? { label: labelRes.value } : {}),
      activate: true,
    },
    deps,
    ctx,
    transport,
    opSignal,
    presentResult: async ({ result }) => {
      if (result.kind !== "opened") return;
      const t = result.tunnel;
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
    },
  });
}

/**
 * Interactive browser for loopback tunnels attached to an agent.
 * Validates `initialAgentId` if supplied, otherwise falls back to the attached session or a prompt.
 */
export async function browseTunnels(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
  initialAgentId?: string,
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return;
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
    agentId = await promptRequiredLineInput(ctx, "Agent ID for tunnels", {
      placeholder: "agent-id",
      signal: opSignal,
      id: true,
    });
    if (!agentId) return;
  }
  for (;;) {
    const res = await listTunnels(transport, agentId, opSignal);
    if (opSignal.aborted) return;
    const items: Array<CosmosListItem<TunnelMenuItem>> = [
      ...res.tunnels.map((t) => ({
        label: `${cleanOneLine(t.label || t.tunnelId, t.tunnelId, 48)} [${cleanOneLine(t.status)}]`,
        description: `${cleanOneLine(t.localHost || "127.0.0.1")}:${String(t.localPort)} · id:${cleanOneLine(t.tunnelId)}`,
        searchText: `${t.tunnelId} ${t.label} ${t.host} ${t.status}`,
        value: { kind: "tunnel" as const, tunnel: t },
      })),
      {
        label: "+ Open tunnel",
        description: "Expose a loopback port on this session",
        value: { kind: "open" },
      },
    ];
    const picked = await pickFromList(
      ctx,
      `Tunnels: ${cleanOneLine(agentId, agentId, 40)}`,
      items,
      {
        noun: "tunnels",
        signal: opSignal,
        filterThreshold: NO_FILTER_VALUE,
      },
    );
    if (!picked || opSignal.aborted) return;
    if (picked.kind === "open") {
      await runOpenTunnelFlow(agentId, transport, ctx, deps, opSignal);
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
    const reasonRes = await promptOptionalLineInput(ctx, "Close reason (optional)", {
      signal: opSignal,
    });
    if (reasonRes.cancelled) continue;
    await runUiMutation({
      spec: manageTunnelMutationSpec,
      input: {
        action: "close",
        tunnelId: tunnel.tunnelId,
        ...(reasonRes.value ? { reason: reasonRes.value } : {}),
      },
      deps,
      ctx,
      transport,
      opSignal,
      notifyMessage: () => `Closed tunnel ${cleanOneLine(tunnel.tunnelId)}.`,
    });
  }
}

// --- Public Flow 3 & 4: Private Networks & TUI-only Install Token ---

function formatPrincipal(p: CosmosNetworkGrant): string {
  return p.principalId
    ? `${cleanOneLine(p.principalType)}:${cleanOneLine(p.principalId)}`
    : cleanOneLine(p.principalType);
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
      continue;
    }
    lines.push(`  Routes (${String(r.routes.length)}):`);
    for (const route of r.routes) {
      const parts = [cleanOneLine(route.route, "(route)")];
      if (route.egress) parts.push(`egress=${cleanOneLine(route.egress)}`);
      if (route.lastErrorReason && route.lastErrorReason.trim().length > 0) {
        parts.push(
          `lastError=${cleanOneLine(sanitizeCosmosErrorMessage(route.lastErrorReason), "", 200)}`,
        );
      }
      if (route.lastErrorAt) parts.push(`lastErrorAt=${cleanOneLine(route.lastErrorAt)}`);
      lines.push(`    - ${parts.join(" · ")}`);
    }
  }
  return clipTextToBudget(
    neutralizeUntrustedMarkers(lines.join("\n")),
    MAX_TRANSCRIPT_TOTAL_CHARS,
  ).text.split("\n");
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
    { noun: "principal types", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!principalType || opSignal.aborted) return undefined;
  let principalId = "";
  if (principalType !== "SELF" && principalType !== "TENANT") {
    const entered = await promptRequiredLineInput(ctx, `Principal ID for ${principalType}`, {
      placeholder: "principal-id",
      signal: opSignal,
      id: true,
    });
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

function validateStrictTokenId(rawTokenId: unknown): string | undefined {
  if (typeof rawTokenId !== "string" || rawTokenId.length === 0) return undefined;
  try {
    return validateRequiredId(rawTokenId, "tokenId") === rawTokenId ? rawTokenId : undefined;
  } catch {
    return undefined;
  }
}

function isInstallTokenRecordRevoked(record: unknown, expectedTokenId: string): boolean {
  if (!isPlainObject(record) || record.tokenId !== expectedTokenId) return false;
  if (record.status !== undefined) {
    return record.status === "REVOKED" || record.status === "INSTALL_TOKEN_STATUS_REVOKED";
  }
  return typeof record.revokedAt === "string" && record.revokedAt.trim().length > 0;
}

async function revokeUnviewedInstallToken(
  transport: CosmosTransport,
  tunnelId: string,
  tokenId: string,
): Promise<RevocationOutcome> {
  const cleanupSignal = AbortSignal.timeout(INSTALL_TOKEN_CLEANUP_TIMEOUT_MS);
  try {
    const ack = await revokePrivateNetworkInstallToken(transport, {
      tunnelId,
      tokenId,
      signal: cleanupSignal,
    });
    if (
      ack.recognized &&
      isPlainObject(ack.data) &&
      isInstallTokenRecordRevoked(ack.data.token, tokenId)
    ) {
      return "confirmed";
    }
  } catch {
    return "unconfirmed";
  }
  try {
    const listed = await listPrivateNetworkInstallTokens(transport, tunnelId, cleanupSignal);
    const matched = listed.tokens.find((tok) => tok.tokenId === tokenId);
    return matched && isInstallTokenRecordRevoked(matched, tokenId) ? "confirmed" : "unconfirmed";
  } catch {
    return "unconfirmed";
  }
}

async function cleanupUnviewedInstallToken(
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  tunnelId: string,
  rawTokenId: unknown,
  displayReason: string,
): Promise<void> {
  const safeTunnelId = cleanOneLine(tunnelId);
  const validTokenId = validateStrictTokenId(rawTokenId);
  if (!validTokenId) {
    ctx.ui?.notify?.(
      `Install token was issued for ${safeTunnelId} but could not be displayed (${cleanOneLine(displayReason)}). Automatic revocation was skipped because the returned token ID was missing or unusable; check /cosmos networks install tokens.`,
      "error",
    );
    return;
  }
  const outcome = await revokeUnviewedInstallToken(transport, tunnelId, validTokenId);
  const safeTokenId = cleanOneLine(validTokenId);
  const suffix =
    outcome === "confirmed"
      ? `Automatic revocation of token ${safeTokenId} is confirmed.`
      : `Automatic revocation of token ${safeTokenId} is unconfirmed; check and revoke it manually in /cosmos networks install tokens.`;
  ctx.ui?.notify?.(
    `Install token was issued for ${safeTunnelId} but could not be displayed (${cleanOneLine(displayReason)}). ${suffix}`,
    "error",
  );
}

function buildCreateInstallTokenSpec(
  validTunnelId: string,
  ctx: CosmosCommandContextLike,
  issuedRef: { secret: CosmosPrivateNetworkInstallTokenSecret | undefined; cleanupDone: boolean },
): TuiOnlyMutationSpec<void, CosmosPrivateNetworkInstallTokenMeta> {
  return {
    channel: "tui-secret",
    actionLabel: "Create One-Time Private Network Install Token (TUI-only)",
    prepare: ({ transport }) =>
      Promise.resolve(
        preparedMutation({
          prompt: {
            actionLabel: "Create One-Time Private Network Install Token (TUI-only)",
            header: NETWORK_SECURITY_WARNING,
            fields: [
              {
                label: "Warning",
                value: `${NETWORK_SECURITY_WARNING}: issues a one-time install credential for this network.`,
              },
              { label: "Tunnel ID", value: validTunnelId, exact: true },
              {
                label: "Auto-Revocation Authorization",
                value:
                  "This flow is authorized to automatically revoke the newly issued token if the token is not successfully displayed (you cancel, the session aborts, or the display fails); best-effort, without exposing the token.",
              },
            ],
          },
          ambiguousNote:
            "an install token may already have been issued; check /cosmos networks install tokens",
          dispatch: async (_freshSettings, dispatchSignal) => {
            const secretRes = await createPrivateNetworkInstallToken(
              transport,
              validTunnelId,
              dispatchSignal,
            );
            issuedRef.secret = secretRes;
            if (dispatchSignal.aborted) {
              secretRes.installToken = "";
              issuedRef.cleanupDone = true;
              await cleanupUnviewedInstallToken(
                transport,
                ctx,
                validTunnelId,
                secretRes.tokenId,
                "cancelled before display",
              );
            }
            return {
              tokenId: secretRes.tokenId ?? "",
              ...(secretRes.expiresAt ? { expiresAt: secretRes.expiresAt } : {}),
            };
          },
        }),
      ),
  };
}

/**
 * Strict TUI-only one-time private network install token flow.
 * Enforces `requireEphemeralDisplay: true`, clears `installToken` in `finally` blocks so it is never
 * persisted, and attempts automatic revocation if the ephemeral secret dialog is not shown.
 */
export async function runCreateNetworkInstallTokenFlow(
  tunnelId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<CosmosPrivateNetworkInstallTokenMeta | undefined> {
  let validTunnelId: string;
  try {
    validTunnelId = validateRequiredId(tunnelId, "tunnelId");
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return undefined;
  }
  const issuedRef: {
    secret: CosmosPrivateNetworkInstallTokenSecret | undefined;
    cleanupDone: boolean;
  } = {
    secret: undefined,
    cleanupDone: false,
  };
  const spec = buildCreateInstallTokenSpec(validTunnelId, ctx, issuedRef);
  try {
    const outcome = await runUiMutation({
      spec,
      input: undefined,
      deps,
      ctx,
      opSignal,
      requireEphemeralDisplay: true,
      presentResult: async ({ transport }) => {
        const res = issuedRef.secret;
        if (!res || issuedRef.cleanupDone) return;
        let shown: ShowEphemeralSecretOnceOutcome;
        try {
          shown = await showEphemeralSecretOnce(ctx, {
            title: "Private Network Install Token",
            label: res.tokenId
              ? `Network ${validTunnelId} · token ${res.tokenId}`
              : `Network ${validTunnelId}`,
            secret: res.installToken,
            signal: opSignal,
          });
        } finally {
          res.installToken = "";
        }
        if (!shown.shown) {
          issuedRef.cleanupDone = true;
          await cleanupUnviewedInstallToken(
            transport,
            ctx,
            validTunnelId,
            res.tokenId,
            shown.reason,
          );
        }
      },
    });
    return outcome.executed ? outcome.result : undefined;
  } finally {
    if (issuedRef.secret) issuedRef.secret.installToken = "";
    issuedRef.secret = undefined;
  }
}

function notifyNetworkResultAck(
  ctx: CosmosCommandContextLike,
  result: ManageNetworkResult,
  successMessage: string,
): void {
  if (result.kind === "ack") {
    notifyNetworkMutationAck(ctx, result.ack, successMessage);
  }
}

async function runSetDefaultGrantsAction(
  detail: GetPrivateNetworkResult,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<boolean> {
  const tunnelId = detail.network.tunnelId;
  if (detail.network.version === undefined) {
    ctx.ui?.notify?.("Network is missing version; refresh and retry.", "warning");
    return false;
  }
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
          description:
            nextPrincipals.length === 0
              ? "Proceed to approval with empty default grants list"
              : `Proceed to approval with ${nextPrincipals.length} staged principal(s)`,
          value: "done" as const,
        },
        {
          label: "Cancel",
          description: "Return to menu without changes",
          value: "cancel" as const,
        },
      ],
      { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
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
  if (!committed || opSignal.aborted) return false;
  const outcome = await runUiMutation({
    spec: manageNetworkMutationSpec,
    input: {
      action: "set_default_grants",
      tunnelId,
      expectedVersion: detail.network.version,
      principals: nextPrincipals,
    },
    deps,
    ctx,
    transport,
    opSignal,
    presentResult: ({ result }) =>
      notifyNetworkResultAck(ctx, result, `Updated default grants for ${cleanOneLine(tunnelId)}.`),
  });
  return outcome.executed;
}

async function runNetworkRoutesSubmenu(
  detail: GetPrivateNetworkResult,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const tunnelId = detail.network.tunnelId;
  for (;;) {
    const res = await listPrivateNetworkRoutes(transport, tunnelId, opSignal);
    if (opSignal.aborted) return;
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
    const picked = await pickFromList(
      ctx,
      `Routes & Grants: ${cleanOneLine(detail.network.name || tunnelId, tunnelId, 40)}`,
      items,
      { noun: "routes", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!picked || opSignal.aborted) return;
    if (picked.kind === "default_grants") {
      if (await runSetDefaultGrantsAction(detail, transport, ctx, deps, opSignal)) return;
      continue;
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
    if (route.routeGeneration === undefined) {
      ctx.ui?.notify?.("Route is missing routeGeneration; refresh and retry.", "warning");
      continue;
    }
    const granted = await promptYesNo(
      ctx,
      `Route ${cleanOneLine(route.name)}: action?`,
      "Grant access",
      "Revoke access",
      opSignal,
    );
    if (granted === undefined || opSignal.aborted) continue;
    const principal = await promptNetworkPrincipal(ctx, opSignal);
    if (!principal) continue;
    await runUiMutation({
      spec: manageNetworkMutationSpec,
      input: {
        action: "grant_route",
        tunnelId,
        route: route.name,
        principal,
        granted,
        expectedRouteGeneration: route.routeGeneration,
      },
      deps,
      ctx,
      transport,
      opSignal,
      presentResult: ({ result }) =>
        notifyNetworkResultAck(
          ctx,
          result,
          `${granted ? "Granted" : "Revoked"} route ${cleanOneLine(route.name)}.`,
        ),
    });
  }
}

async function runNetworkInstallTokensSubmenu(
  tunnelId: string,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  for (;;) {
    const res = await listPrivateNetworkInstallTokens(transport, tunnelId, opSignal);
    if (opSignal.aborted) return;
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
    const picked = await pickFromList(
      ctx,
      `Install Tokens: ${cleanOneLine(tunnelId, tunnelId, 40)}`,
      items,
      {
        noun: "install tokens",
        signal: opSignal,
        filterThreshold: NO_FILTER_VALUE,
      },
    );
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
    await runUiMutation({
      spec: manageNetworkMutationSpec,
      input: { action: "revoke_install_token", tunnelId, tokenId: tok.tokenId },
      deps,
      ctx,
      transport,
      opSignal,
      presentResult: ({ result }) =>
        notifyNetworkResultAck(ctx, result, `Revoked install token ${cleanOneLine(tok.tokenId)}.`),
    });
  }
}

async function runCaFingerprintActionFlow(opts: {
  readonly mode: CaActionMode;
  readonly tunnelId: string;
  readonly fingerprint: string;
  readonly transport: CosmosTransport;
  readonly ctx: CosmosCommandContextLike;
  readonly deps: CosmosUiFlowDeps;
  readonly opSignal: AbortSignal;
}): Promise<void> {
  const action = opts.mode === "approve" ? "approve_ca" : "revoke_ca";
  const verb = opts.mode === "approve" ? "Approved" : "Revoked";
  await runUiMutation({
    spec: manageNetworkMutationSpec,
    input: { action, tunnelId: opts.tunnelId, fingerprint: opts.fingerprint },
    deps: opts.deps,
    ctx: opts.ctx,
    transport: opts.transport,
    opSignal: opts.opSignal,
    presentResult: ({ result }) =>
      notifyNetworkResultAck(opts.ctx, result, `${verb} CA ${cleanOneLine(opts.fingerprint)}.`),
  });
}

function appendResolvedFilePath(
  fields: readonly ApprovalPromptField[],
  resolvedPath: string | undefined,
): ApprovalPromptField[] {
  return resolvedPath !== undefined
    ? [...fields, { label: "Resolved File Path", value: resolvedPath, exact: true }]
    : [...fields];
}

async function readLocalUtf8Input(
  ctx: CosmosCommandContextLike,
  promptTitle: string,
  placeholder: string,
  maxBytes: number,
  signal: AbortSignal,
): Promise<
  | { readonly ok: true; readonly text: string; readonly resolvedPath: string }
  | { readonly ok: false; readonly reason: string }
> {
  const filePath = await promptRequiredLineInput(ctx, promptTitle, {
    placeholder,
    signal,
    id: true,
  });
  if (!filePath || signal.aborted) return { ok: false, reason: "Cancelled." };
  try {
    const fileRes = await readBoundedUtf8File(filePath, maxBytes, ctx, signal);
    return { ok: true, text: fileRes.text, resolvedPath: fileRes.resolvedPath };
  } catch (err) {
    return { ok: false, reason: sanitizeCosmosErrorMessage(err) };
  }
}

async function runRegisterNetworkCaFlow(
  tunnelId: string,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const spec: CosmosMutationSpec<void, ManageNetworkResult> = {
    channel: "shared",
    actionLabel: "Register Private Network CA",
    prepare: async ({ settings, signal, onProgress }) => {
      const source = await pickFromList<FileOrEditorSource>(
        ctx,
        "CA Certificate PEM Source",
        [
          { label: "Read from local PEM file", value: "file" },
          { label: "Paste in editor", value: "editor" },
        ],
        { noun: "sources", signal, filterThreshold: NO_FILTER_VALUE },
      );
      if (!source || signal.aborted) return cancelledMutation("CA registration cancelled.");
      let pemRaw: string | undefined;
      let resolvedPath: string | undefined;
      if (source === "file") {
        const readRes = await readLocalUtf8Input(
          ctx,
          "PEM file path",
          "/path/to/ca.pem",
          MAX_NETWORK_PEM_BYTES,
          signal,
        );
        if (!readRes.ok) return cancelledMutation(readRes.reason);
        pemRaw = readRes.text;
        resolvedPath = readRes.resolvedPath;
      } else {
        pemRaw = await promptTextContent(ctx, "Certificate PEM", "", signal);
      }
      if (pemRaw === undefined || signal.aborted)
        return cancelledMutation("CA registration cancelled.");
      let certificatePem: string;
      try {
        certificatePem = validateCertificatePem(pemRaw, NETWORK_CA_ENDPOINT);
      } catch (err) {
        return cancelledMutation(sanitizeCosmosErrorMessage(err));
      }
      const prep = await manageNetworkMutationSpec.prepare({
        input: { action: "register_ca", tunnelId, certificatePem },
        transport,
        settings,
        signal,
        onProgress,
      });
      if (!prep.ok) return prep;
      return preparedMutation({
        ...prep.prepared,
        prompt: {
          ...prep.prepared.prompt,
          fields: appendResolvedFilePath(prep.prepared.prompt.fields, resolvedPath),
        },
      });
    },
  };
  await runUiMutation({
    spec,
    input: undefined,
    deps,
    ctx,
    transport,
    opSignal,
    presentResult: ({ result }) => {
      if (result.kind === "ack") {
        notifyNetworkMutationAck(
          ctx,
          result.ack,
          `CA registration submitted: ${cleanOneLine(result.ack.message, "ok")}.`,
        );
      }
    },
  });
}

async function runNetworkCasSubmenu(
  detail: GetPrivateNetworkResult,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const tunnelId = detail.network.tunnelId;
  const items: Array<CosmosListItem<CaMenuItem>> = [
    ...detail.cas.map((ca) => ({
      label: `${cleanOneLine(ca.fingerprint, "(ca)", 44)}${ca.status ? ` [${cleanOneLine(ca.status)}]` : ""}`,
      description: cleanOneLine(ca.subject, ""),
      value: { kind: "ca" as const, ca },
    })),
    { label: "+ Register CA (PEM file or editor)", value: { kind: "register" } },
    { label: "Revoke server cert (by fingerprint)", value: { kind: "revoke_server_cert" } },
  ];
  const picked = await pickFromList(
    ctx,
    `CAs & Certs: ${cleanOneLine(detail.network.name || tunnelId, tunnelId, 40)}`,
    items,
    { noun: "certificates", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!picked || opSignal.aborted) return;
  if (picked.kind === "register") {
    await runRegisterNetworkCaFlow(tunnelId, transport, ctx, deps, opSignal);
    return;
  }
  if (picked.kind === "revoke_server_cert") {
    const fingerprint = await promptRequiredLineInput(ctx, "Server certificate fingerprint", {
      placeholder: "sha256:...",
      signal: opSignal,
      id: true,
    });
    if (!fingerprint) return;
    await runUiMutation({
      spec: manageNetworkMutationSpec,
      input: { action: "revoke_server_cert", tunnelId, fingerprint },
      deps,
      ctx,
      transport,
      opSignal,
      presentResult: ({ result }) =>
        notifyNetworkResultAck(ctx, result, `Revoked server cert ${cleanOneLine(fingerprint)}.`),
    });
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
      transport,
      ctx,
      deps,
      opSignal,
    });
  }
}

async function promptFederationRuleInput(
  ctx: CosmosCommandContextLike,
  signal: AbortSignal,
): Promise<
  | {
      readonly ok: true;
      readonly issuer: string;
      readonly subject: string;
      readonly jwksJson?: string;
      readonly resolvedPath?: string;
    }
  | { readonly ok: false; readonly reason: string }
> {
  const rawIssuer = await promptRequiredLineInput(ctx, "OIDC issuer URL (https://...)", {
    placeholder: "https://issuer.example.com",
    signal,
    id: true,
  });
  if (!rawIssuer || signal.aborted)
    return { ok: false, reason: "Federation rule creation cancelled." };
  let issuer: string;
  try {
    issuer = validateOidcIssuerUrl(rawIssuer, NETWORK_FEDERATION_ENDPOINT);
  } catch (err) {
    return { ok: false, reason: sanitizeCosmosErrorMessage(err) };
  }
  const subject = await promptRequiredLineInput(ctx, "Subject", {
    placeholder: "system:serviceaccount:ns:sa",
    signal,
    id: true,
  });
  if (!subject || signal.aborted)
    return { ok: false, reason: "Federation rule creation cancelled." };
  const jwksSource = await pickFromList<JwksSource>(
    ctx,
    "JWKS JSON (optional)",
    [
      { label: "Skip (use issuer discovery)", value: "skip" },
      { label: "Read from local JSON file", value: "file" },
      { label: "Paste in editor", value: "editor" },
    ],
    { noun: "options", signal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!jwksSource || signal.aborted)
    return { ok: false, reason: "Federation rule creation cancelled." };
  let jwksJson: string | undefined;
  let resolvedPath: string | undefined;
  if (jwksSource === "file") {
    const readRes = await readLocalUtf8Input(
      ctx,
      "JWKS JSON file path",
      "/path/to/jwks.json",
      MAX_NETWORK_JWKS_BYTES,
      signal,
    );
    if (!readRes.ok) return readRes;
    jwksJson = readRes.text;
    resolvedPath = readRes.resolvedPath;
  } else if (jwksSource === "editor") {
    const edited = await promptTextContent(ctx, "JWKS JSON", "", signal);
    if (edited === undefined || signal.aborted)
      return { ok: false, reason: "Federation rule creation cancelled." };
    if (edited.trim().length > 0) jwksJson = edited;
  }
  if (jwksJson !== undefined) {
    try {
      jwksJson = validateJwksJson(jwksJson, NETWORK_FEDERATION_ENDPOINT);
    } catch (err) {
      return { ok: false, reason: sanitizeCosmosErrorMessage(err) };
    }
  }
  return { ok: true, issuer, subject, jwksJson, resolvedPath };
}

async function runCreateFederationRuleFlow(
  tunnelId: string,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const idempotencyKey = randomUUID();
  const spec: CosmosMutationSpec<void, ManageNetworkResult> = {
    channel: "shared",
    actionLabel: "Create Private Network Federation Rule",
    prepare: async ({ settings, signal, onProgress }) => {
      const collected = await promptFederationRuleInput(ctx, signal);
      if (!collected.ok) return cancelledMutation(collected.reason);
      const prep = await manageNetworkMutationSpec.prepare({
        input: {
          action: "create_federation_rule",
          tunnelId,
          issuer: collected.issuer,
          subject: collected.subject,
          ...(collected.jwksJson !== undefined ? { jwksJson: collected.jwksJson } : {}),
          idempotencyKey,
        },
        transport,
        settings,
        signal,
        onProgress,
      });
      if (!prep.ok) return prep;
      const inner = prep.prepared;
      return preparedMutation({
        ...inner,
        prompt: {
          ...inner.prompt,
          fields: appendResolvedFilePath(inner.prompt.fields, collected.resolvedPath),
        },
        dispatch:
          inner.afterApplied === undefined
            ? (freshSettings, dispatchSignal) =>
                runWithSameKeyRetry(
                  ctx,
                  "Create federation rule",
                  idempotencyKey,
                  dispatchSignal,
                  () => inner.dispatch(freshSettings, dispatchSignal),
                )
            : inner.dispatch,
      });
    },
  };
  await runUiMutation({
    spec,
    input: undefined,
    deps,
    ctx,
    transport,
    opSignal,
    presentResult: ({ result }) => {
      if (result.kind === "ack") {
        notifyNetworkMutationAck(
          ctx,
          result.ack,
          `Federation rule submitted: ${cleanOneLine(result.ack.message, "ok")}.`,
        );
      }
    },
  });
}

async function runNetworkFederationSubmenu(
  detail: GetPrivateNetworkResult,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const tunnelId = detail.network.tunnelId;
  const items: Array<CosmosListItem<FedMenuItem>> = [
    ...detail.federationRules.map((r) => ({
      label: cleanOneLine(r.ruleId, "(rule)"),
      description: `issuer:${cleanOneLine(r.issuer, "", 60)} · sub:${cleanOneLine(r.subject, "", 40)}`,
      value: { kind: "rule" as const, rule: r },
    })),
    { label: "+ Create federation rule", value: { kind: "create" } },
  ];
  const picked = await pickFromList(
    ctx,
    `Federation Rules: ${cleanOneLine(detail.network.name || tunnelId, tunnelId, 40)}`,
    items,
    { noun: "federation rules", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!picked || opSignal.aborted) return;
  if (picked.kind === "create") {
    await runCreateFederationRuleFlow(tunnelId, transport, ctx, deps, opSignal);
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
  await runUiMutation({
    spec: manageNetworkMutationSpec,
    input: { action: "delete_federation_rule", tunnelId, ruleId: rule.ruleId },
    deps,
    ctx,
    transport,
    opSignal,
    presentResult: ({ result }) =>
      notifyNetworkResultAck(ctx, result, `Deleted federation rule ${cleanOneLine(rule.ruleId)}.`),
  });
}

async function runSetNetworkSourceCidrsAction(
  detail: GetPrivateNetworkResult,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const net = detail.network;
  if (net.version === undefined) {
    ctx.ui?.notify?.("Network is missing version; refresh and retry.", "warning");
    return;
  }
  const rawCidrs = await promptTextContent(
    ctx,
    "Source CIDRs (one per line or comma-separated; /0 rejected)",
    net.sourceCidrs.join("\n"),
    opSignal,
  );
  if (rawCidrs === undefined || opSignal.aborted) return;
  const entries = rawCidrs
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (entries.length > MAX_SOURCE_CIDRS) {
    ctx.ui?.notify?.(`Too many CIDRs: max ${MAX_SOURCE_CIDRS}.`, "warning");
    return;
  }
  let sourceCidrs: string[];
  try {
    sourceCidrs = entries.map((entry) => validateSourceCidr(entry, NETWORK_CIDRS_ENDPOINT));
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return;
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
    { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (cidrChoice !== "proceed" || opSignal.aborted) return;
  await runUiMutation({
    spec: manageNetworkMutationSpec,
    input: {
      action: "set_source_cidrs",
      tunnelId: net.tunnelId,
      sourceCidrs,
      expectedVersion: net.version,
    },
    deps,
    ctx,
    transport,
    opSignal,
    notifyMessage: () => `Updated source CIDRs for ${cleanOneLine(net.tunnelId)}.`,
  });
}

async function runUpdatePrivateNetworkAction(
  detail: GetPrivateNetworkResult,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  const net = detail.network;
  if (net.version === undefined) {
    ctx.ui?.notify?.("Network is missing version; refresh and retry.", "warning");
    return;
  }
  const nameRes = await promptOptionalLineInput(
    ctx,
    `Network name (current: ${cleanOneLine(net.name, "(unnamed)", 40)})`,
    { placeholder: net.name, signal: opSignal, displayName: true },
  );
  if (nameRes.cancelled) return;
  const autoApproveChoice = await pickFromList<AutoApproveChoice>(
    ctx,
    `Auto-approve CA (current: ${net.autoApproveCa === undefined ? "unknown" : net.autoApproveCa ? "yes" : "no"})`,
    [
      { label: "Keep current", value: "keep" },
      { label: "Enable auto-approve CA", value: "on" },
      { label: "Disable auto-approve CA", value: "off" },
    ],
    { noun: "options", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!autoApproveChoice || opSignal.aborted) return;
  const nextName =
    nameRes.value !== undefined && nameRes.value !== net.name ? nameRes.value : undefined;
  const nextAutoApproveCa =
    autoApproveChoice === "keep" || (autoApproveChoice === "on") === net.autoApproveCa
      ? undefined
      : autoApproveChoice === "on";
  if (nextName === undefined && nextAutoApproveCa === undefined) {
    ctx.ui?.notify?.("No changes specified.", "info");
    return;
  }
  await runUiMutation({
    spec: manageNetworkMutationSpec,
    input: {
      action: "update",
      tunnelId: net.tunnelId,
      expectedVersion: net.version,
      ...(nextName ? { name: nextName } : {}),
      ...(nextAutoApproveCa !== undefined ? { autoApproveCa: nextAutoApproveCa } : {}),
    },
    deps,
    ctx,
    transport,
    opSignal,
    notifyMessage: () => `Updated private network ${cleanOneLine(net.tunnelId)}.`,
  });
}

async function dispatchNetworkAction(
  action: NetworkAction,
  detail: GetPrivateNetworkResult,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<"continue" | "exit"> {
  const tunnelId = detail.network.tunnelId;
  const net = detail.network;
  switch (action) {
    case "replicas": {
      const res = await listPrivateNetworkReplicas(transport, tunnelId, opSignal);
      if (opSignal.aborted) return "exit";
      await showDetailCard(ctx, {
        title: `Replicas: ${cleanOneLine(net.name || tunnelId, tunnelId, 44)}`,
        lines: formatReplicaDetailLines(res.replicas),
        backLabel: "Back",
        signal: opSignal,
      });
      return "continue";
    }
    case "activity": {
      let pageToken: string | undefined;
      for (;;) {
        const res = await listPrivateNetworkActivity(transport, {
          tunnelId,
          pageToken,
          signal: opSignal,
        });
        if (opSignal.aborted) return "exit";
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
        return "continue";
      }
    }
    case "routes":
      await runNetworkRoutesSubmenu(detail, transport, ctx, deps, opSignal);
      return "continue";
    case "tokens":
      await runNetworkInstallTokensSubmenu(tunnelId, transport, ctx, deps, opSignal);
      return "continue";
    case "cas":
      await runNetworkCasSubmenu(detail, transport, ctx, deps, opSignal);
      return "continue";
    case "federation":
      await runNetworkFederationSubmenu(detail, transport, ctx, deps, opSignal);
      return "continue";
    case "cidrs":
      await runSetNetworkSourceCidrsAction(detail, transport, ctx, deps, opSignal);
      return "continue";
    case "update":
      await runUpdatePrivateNetworkAction(detail, transport, ctx, deps, opSignal);
      return "continue";
    case "archive": {
      const outcome = await runUiMutation({
        spec: deleteResourceMutationSpec,
        input: { params: { resourceType: "network_archive", id: tunnelId } },
        deps,
        ctx,
        transport,
        opSignal,
        notifyMessage: () => `Archived private network ${cleanOneLine(tunnelId)}.`,
      });
      return outcome.executed ? "exit" : "continue";
    }
  }
}

async function runNetworkDetailFlow(
  tunnelId: string,
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  deps: CosmosUiFlowDeps,
  opSignal: AbortSignal,
): Promise<void> {
  for (;;) {
    const detail = await getPrivateNetwork(transport, tunnelId, opSignal);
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
    const action = await pickFromList<NetworkAction>(
      ctx,
      `Actions: ${cleanOneLine(net.name || net.tunnelId, net.tunnelId, 44)}`,
      [
        { label: "Inspect replicas", value: "replicas" },
        { label: "Inspect activity", value: "activity" },
        { label: "Inspect routes & grants", value: "routes" },
        { label: "Manage install tokens", value: "tokens" },
        { label: "Manage CAs & server certs", value: "cas" },
        { label: "Manage federation rules", value: "federation" },
        { label: "Set source CIDRs", value: "cidrs" },
        { label: "Update network", value: "update" },
        { label: "Archive network", value: "archive" },
      ],
      { noun: "actions", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
    );
    if (!action || opSignal.aborted) continue;
    const result = await dispatchNetworkAction(action, detail, transport, ctx, deps, opSignal);
    if (result === "exit") return;
  }
}

/**
 * Interactive browser for Cosmos private networks, connector policy viewing, network creation
 * (with same-key idempotency retry), and per-network management flows.
 */
export async function browseNetworks(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal = deps.runtime.getLifecycleSignal(),
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  if (opSignal.aborted) return;
  let includeArchived = false;
  for (;;) {
    const res = await listPrivateNetworks(transport, { includeArchived, signal: opSignal });
    if (opSignal.aborted) return;
    const items: Array<CosmosListItem<NetworkMenuItem>> = [
      ...res.networks.map((n) => ({
        label: `${cleanOneLine(n.name || n.tunnelId, n.tunnelId, 52)}${n.status ? ` [${cleanOneLine(n.status)}]` : ""}`,
        description: `id:${cleanOneLine(n.tunnelId)}${n.tunnelDomain ? ` · ${cleanOneLine(n.tunnelDomain, "", 60)}` : ""}`,
        searchText: `${n.tunnelId} ${n.name} ${n.tunnelDomain ?? ""} ${n.status ?? ""}`,
        value: { kind: "network" as const, network: n },
      })),
      { label: "+ Create private network", value: { kind: "create" } },
      { label: "View connector policy", value: { kind: "policy" } },
      {
        label: `Toggle include archived (currently: ${includeArchived ? "on" : "off"})`,
        value: { kind: "toggle_archived" },
      },
    ];
    const picked = await pickFromList(ctx, "Cosmos Private Networks", items, {
      noun: "private networks",
      signal: opSignal,
      filterThreshold: NO_FILTER_VALUE,
    });
    if (!picked || opSignal.aborted) return;
    if (picked.kind === "toggle_archived") {
      includeArchived = !includeArchived;
      continue;
    }
    if (picked.kind === "policy") {
      const policy = await getPrivateNetworkPolicy(transport, opSignal);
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
      const name = await promptRequiredLineInput(ctx, "Private network name", {
        placeholder: "corp-net",
        signal: opSignal,
        displayName: true,
      });
      if (!name) continue;
      const autoApproveCa = await promptYesNo(
        ctx,
        "Auto-approve connector CAs?",
        "Yes",
        "No",
        opSignal,
      );
      if (autoApproveCa === undefined || opSignal.aborted) continue;
      const idempotencyKey = randomUUID();
      const spec = wrapSameKeyRetrySpec(
        manageNetworkMutationSpec,
        ctx,
        "Create private network",
        idempotencyKey,
      );
      await runUiMutation({
        spec,
        input: { action: "create", name, autoApproveCa, idempotencyKey },
        deps,
        ctx,
        transport,
        opSignal,
        notifyMessage: (r) =>
          r.kind === "network"
            ? `Created private network ${cleanOneLine(r.network.tunnelId)}.`
            : undefined,
      });
      continue;
    }
    await runNetworkDetailFlow(picked.network.tunnelId, transport, ctx, deps, opSignal);
  }
}

// --- Link Inspectors ---

function formatEnvironmentSummaryDetailLines(env: EnvironmentSummaryDisplay): string[] {
  const lines = [
    `ID: ${cleanOneLine(env.id, "")}`,
    `Display Name: ${cleanOneLine(env.displayName, "(unnamed)")}`,
    `Kind: ${cleanOneLine(env.kind, "unknown")}`,
    `Visibility: ${cleanOneLine(env.visibility, "unknown")}`,
    `Status: ${cleanOneLine(env.status, "unknown")}`,
  ];
  if (env.sandboxProviderId)
    lines.push(`Sandbox Provider ID: ${cleanOneLine(env.sandboxProviderId)}`);
  if (env.currentVersion !== undefined)
    lines.push(`Current Version: ${cleanOneLine(String(env.currentVersion))}`);
  if (env.poolStatus) {
    lines.push(
      `Pool Status: daemonsOnline:${env.poolStatus.daemonsOnline ?? "?"} · slots:${env.poolStatus.slotsInUse ?? "?"}/${env.poolStatus.slotsTotal ?? "?"}`,
    );
  }
  if (env.unpooled) {
    if (env.unpooled.vmId) lines.push(`VM ID: ${cleanOneLine(env.unpooled.vmId)}`);
    if (env.unpooled.workspacePath)
      lines.push(`Workspace Path: ${cleanOneLine(env.unpooled.workspacePath, "", 200)}`);
    if (env.unpooled.currentAgentCount !== undefined || env.unpooled.maxAgents !== undefined) {
      lines.push(
        `Agents: ${env.unpooled.currentAgentCount ?? "?"}/${env.unpooled.maxAgents ?? "?"}`,
      );
    }
  }
  if (env.description) lines.push(`Description: ${cleanOneLine(env.description, "", 400)}`);
  return lines;
}

/**
 * Read-only link inspector for a Cosmos base image, daemon pool, or daemon.
 * Redacts secret leaves, renders inside untrusted card framing, and never exposes env var values.
 */
export function inspectCosmosEnvironment(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  envId: string,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos environment", async (transport) => {
    const validId = validateRequiredId(envId, "environmentId");
    const listRes = await listCloudEnvironments(transport, {
      includeDeleted: true,
      signal: opSignal,
    });
    if (opSignal.aborted) return undefined;
    if (listRes.unavailable) {
      ctx.ui?.notify?.("Cloud environments are unavailable on this tenant.", "info");
      return undefined;
    }
    const matched = listRes.environments.find(
      (env) => env.id === validId || env.unpooled?.vmId === validId,
    );
    if (!matched) {
      ctx.ui?.notify?.("Cosmos environment not found.", "info");
      return undefined;
    }
    const safeMatched = toEnvironmentSummaryDisplay(redactSecretLeaves(matched));
    let title = `Environment: ${cleanOneLine(safeMatched.displayName || safeMatched.id, safeMatched.id, 50)}`;
    let detailLines: string[] | undefined;
    if (matched.kind === "base_image" || matched.kind === "daemon_pool") {
      try {
        const res = await getEnvironment(
          transport,
          matched.kind === "base_image"
            ? { baseImageId: matched.id }
            : { daemonPoolId: matched.id },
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
            detailLines = [
              "Kind: daemon_pool",
              ...formatDaemonPoolDetailLines(safePool, safeSummary),
            ];
          } else {
            title = `Environment: ${cleanOneLine(safeSummary.displayName || safeSummary.id, safeSummary.id, 50)}`;
            detailLines = formatEnvironmentSummaryDetailLines(safeSummary);
          }
        }
      } catch (err) {
        if (opSignal.aborted) return undefined;
        const isNotFound =
          err instanceof CosmosApiError && (err.status === 404 || err.code === "NOT_FOUND");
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

function appendInspectedNetworkRoutes(lines: string[], rawRoutes: unknown): void {
  const redactedRoutes = redactSecretLeaves(rawRoutes);
  const routes = Array.isArray(redactedRoutes) ? redactedRoutes.filter(isPlainObject) : [];
  if (routes.length === 0) {
    lines.push("Routes: (none)");
    return;
  }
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
    lines.push(
      `  - ${cleanOneLine(asRawString(route.name) ?? "", "(route)", 60)} (${parts.join(" · ")})`,
    );
  }
  if (routes.length > MAX_INSPECT_ROUTES) {
    lines.push(`  … (+${routes.length - MAX_INSPECT_ROUTES} more)`);
  }
}

/**
 * Read-only link inspector for a Cosmos private network.
 * Displays allowlisted metadata and up to `MAX_INSPECT_ROUTES` routes inside untrusted card framing;
 * never exposes install tokens, `setupUrl`, PEM material, or JWKS data.
 */
export function inspectCosmosNetwork(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  networkId: string,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos private network", async (transport) => {
    const validId = validateRequiredId(networkId, "networkId");
    const detail = toPrivateNetworkDetailDisplay(
      redactSecretLeaves(await getPrivateNetwork(transport, validId, opSignal)),
    );
    if (opSignal.aborted) return undefined;
    const lines = formatPrivateNetworkDetailLines(detail);
    try {
      const routesRes = await listPrivateNetworkRoutes(transport, validId, opSignal);
      if (opSignal.aborted) return undefined;
      appendInspectedNetworkRoutes(lines, routesRes.routes);
    } catch (routeErr) {
      if (opSignal.aborted) return undefined;
      lines.push(`Routes: unavailable (${sanitizeCosmosErrorMessage(routeErr)})`);
    }
    const net = detail.network;
    return {
      title: `Network: ${cleanOneLine(net.name || net.tunnelId, net.tunnelId, 50)}`,
      lines: formatUntrustedCardLines(UNTRUSTED_NETWORK_LABEL, lines),
    };
  });
}
