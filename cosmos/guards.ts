/**
 * @module cosmos/guards
 * Tool tier registry, session-mode authorization checks, one-shot TUI approval gating,
 * and Layer 1/2 active-tool & `tool_call` enforcement for Cosmos.
 * Security invariant: mutations fail closed outside an interactive TUI main session with no `confirm()` fallback.
 */

import type {
  ExtensionAgentIdentity,
  ExtensionAPI,
  ExtensionContext,
  ExtensionUIContext,
  ToolCallEvent,
} from "@oh-my-pi/pi-coding-agent";
import { sanitizeErrorSnippet } from "./client-core.ts";
import type { CosmosSettings } from "./settings.ts";
import type { CosmosApprovalPrompt } from "./types.ts";

export type CosmosToolTier =
  | "read"
  | "standard_mutating"
  | "resident_lifecycle"
  | "destructive_session"
  | "destructive_admin"
  | "infra_network"
  | "local_file_upload";

/** Frozen map from every registered Cosmos tool name to its authorization tier. */
export const COSMOS_TOOL_TIERS: Readonly<Record<string, CosmosToolTier>> = Object.freeze({
  cosmos_list_spaces: "read",
  cosmos_list_experts: "read",
  cosmos_get_expert: "read",
  cosmos_list_expert_versions: "read",
  cosmos_list_sessions: "read",
  cosmos_get_session: "read",
  cosmos_list_residents: "read",
  cosmos_list_resident_versions: "read",
  cosmos_list_environments: "read",
  cosmos_list_skills: "read",
  cosmos_get_skill: "read",
  cosmos_list_triggers: "read",
  cosmos_list_events: "read",
  cosmos_list_workflows: "read",
  cosmos_list_webhooks: "read",
  cosmos_list_integrations: "read",
  cosmos_inspect_environment: "read",
  cosmos_list_tunnels: "read",
  cosmos_inspect_network: "read",
  cosmos_list_projects: "read",
  cosmos_list_groups: "read",
  cosmos_vfs_read: "read",
  cosmos_kb_inspect: "read",
  cosmos_run_expert: "standard_mutating",
  cosmos_send_message: "standard_mutating",
  cosmos_create_session: "standard_mutating",
  cosmos_rename_session: "standard_mutating",
  cosmos_archive_session: "standard_mutating",
  cosmos_session_ops: "standard_mutating",
  cosmos_vfs_write: "standard_mutating",
  cosmos_manage_expert: "standard_mutating",
  cosmos_manage_skills: "standard_mutating",
  cosmos_manage_triggers: "standard_mutating",
  cosmos_manage_webhook: "standard_mutating",
  cosmos_invoke_integration: "standard_mutating",
  cosmos_manage_org: "standard_mutating",
  cosmos_start_resident: "resident_lifecycle",
  cosmos_stop_resident: "resident_lifecycle",
  cosmos_manage_resident: "resident_lifecycle",
  cosmos_delete_session: "destructive_session",
  cosmos_delete_resource: "destructive_admin",
  cosmos_sync_kb: "infra_network",
  cosmos_manage_environment: "infra_network",
  cosmos_manage_tunnel: "infra_network",
  cosmos_manage_network: "infra_network",
  cosmos_upload_local_file: "local_file_upload",
});

/** Returns `true` when `toolName` is an own key in {@link COSMOS_TOOL_TIERS}. */
export function isCosmosToolName(toolName: string): boolean {
  return Object.hasOwn(COSMOS_TOOL_TIERS, toolName);
}

export type CosmosAgentIdentityLike = Partial<ExtensionAgentIdentity>;

export type CosmosExtensionUiLike = Partial<
  Pick<ExtensionUIContext, "approve" | "notify" | "setStatus" | "custom">
>;

export interface CosmosExtensionContextLike extends Partial<
  Pick<ExtensionContext, "hasUI" | "mode" | "cwd" | "modelRegistry">
> {
  agent?: CosmosAgentIdentityLike;
  ui?: CosmosExtensionUiLike;
}

export type CosmosExtensionApiLike = Pick<ExtensionAPI, "getActiveTools" | "setActiveTools">;

export type CosmosToolCallEventLike = Pick<ToolCallEvent, "toolName">;

export type CosmosGuardDecision = { ok: true } | { ok: false; reason: string };

export type CosmosApprovalOutcome = { approved: true } | { approved: false; reason: string };

export type CosmosToolCallBlockResult = { block: true; reason: string } | undefined;

export type CosmosGuardedTuiMutationResult<T> =
  | { ok: true; value: T }
  | { ok: false; reason: string }
  | { ok?: never; executed: false; cancelled: true; reason: string };

export interface CosmosGuardedMutationCancel {
  readonly cancelled: true;
  readonly reason?: string;
}

function isPreparedCancelled(value: unknown): value is CosmosGuardedMutationCancel {
  return (
    typeof value === "object" &&
    value !== null &&
    "cancelled" in value &&
    value.cancelled === true &&
    (!("reason" in value) || value.reason === undefined || typeof value.reason === "string")
  );
}

export interface RunGuardedTuiOnlyMutationOptions<T, TPrepared = undefined> {
  action: string;
  ctx: CosmosExtensionContextLike | undefined;
  getOwnerContext: () => CosmosExtensionContextLike | undefined;
  getSessionEpoch: () => number;
  signal?: AbortSignal;
  prepare?: () =>
    Promise<TPrepared | CosmosGuardedMutationCancel> | TPrepared | CosmosGuardedMutationCancel;
  buildPrompt: (prepared: TPrepared) => CosmosApprovalPrompt;
  execute: (prepared: TPrepared) => Promise<T> | T;
}

/** Returns `true` only when `ctx.agent.kind === "main"` (excludes subagents, advisors, and unknown callers). */
export function isMainSession(ctx: CosmosExtensionContextLike | undefined): boolean {
  return ctx?.agent?.kind === "main";
}

/** Strictly excludes RPC, ACP (`mode === "rpc"` even with `hasUI === true`), headless, print, missing mode, subagents, and advisors. */
export function isInteractiveTuiMainSession(ctx: CosmosExtensionContextLike | undefined): boolean {
  return ctx?.agent?.kind === "main" && ctx?.hasUI === true && ctx?.mode === "tui";
}

/** Guard wrapper around {@link isMainSession} returning a descriptive block reason on denial. */
export function assertMainSession(
  ctx: CosmosExtensionContextLike | undefined,
  action: string,
): CosmosGuardDecision {
  if (isMainSession(ctx)) {
    return { ok: true };
  }
  const kind = ctx?.agent?.kind ?? "unknown";
  return {
    ok: false,
    reason: `Blocked ${action}: Cosmos tools are restricted to the main OMP session (current agent kind: ${kind}).`,
  };
}

/** Guard wrapper around {@link isInteractiveTuiMainSession} returning agent kind, mode, and `hasUI` details on denial. */
export function assertInteractiveTuiMainSession(
  ctx: CosmosExtensionContextLike | undefined,
  action: string,
): CosmosGuardDecision {
  if (isInteractiveTuiMainSession(ctx)) {
    return { ok: true };
  }
  const kind = ctx?.agent?.kind ?? "unknown";
  const mode = ctx?.mode ?? "unknown";
  const hasUI = ctx?.hasUI === true ? "true" : "false";
  return {
    ok: false,
    reason: `Blocked ${action}: requires an interactive TUI main session (agent kind=${kind}, mode=${mode}, hasUI=${hasUI}).`,
  };
}

/** Requests strictly one-shot approval via `ctx.ui.approve`; fails closed with no `confirm()` fallback or persistent grant options. */
export async function requestOneShotApproval(
  ctx: CosmosExtensionContextLike | undefined,
  prompt: CosmosApprovalPrompt,
  signal?: AbortSignal,
): Promise<CosmosApprovalOutcome> {
  const gate = assertInteractiveTuiMainSession(ctx, "Cosmos approval prompt");
  if (!gate.ok) {
    return { approved: false, reason: gate.reason };
  }
  if (signal?.aborted) {
    return { approved: false, reason: "Approval cancelled before prompt (signal aborted)." };
  }
  const approve = ctx?.ui?.approve;
  if (typeof approve !== "function") {
    return {
      approved: false,
      reason:
        "Blocked Cosmos mutation: interactive ctx.ui.approve is unavailable (no confirm fallback).",
    };
  }
  let answer: unknown;
  try {
    answer = await approve({ full: prompt.full, compact: prompt.compact }, { signal });
  } catch (err) {
    const detail = err instanceof Error ? sanitizeErrorSnippet(err.message) : "";
    const message = signal?.aborted
      ? "Approval cancelled (signal aborted)."
      : detail.length > 0
        ? `Approval failed: ${detail}`
        : "Approval failed.";
    return { approved: false, reason: message };
  }
  if (signal?.aborted) {
    return { approved: false, reason: "Approval cancelled (signal aborted)." };
  }
  if (answer === "once") {
    return { approved: true };
  }
  return {
    approved: false,
    reason: `Cosmos mutation denied or not approved one-shot (answer: ${String(answer)}).`,
  };
}

/**
 * Independent guard for TUI-only mutations outside `ALL_COSMOS_TOOLS`.
 * Validates interactive TUI main session and session epoch before `prepare`, before approval, and after approval.
 */
export async function runGuardedTuiOnlyMutation<T, TPrepared = undefined>(
  opts: RunGuardedTuiOnlyMutationOptions<T, TPrepared>,
): Promise<CosmosGuardedTuiMutationResult<T>> {
  const initialGate = assertInteractiveTuiMainSession(opts.ctx, opts.action);
  if (!initialGate.ok) {
    return { ok: false, reason: initialGate.reason };
  }
  const initialOwnerGate = assertInteractiveTuiMainSession(opts.getOwnerContext(), opts.action);
  if (!initialOwnerGate.ok) {
    return { ok: false, reason: initialOwnerGate.reason };
  }
  if (opts.signal?.aborted) {
    return {
      executed: false,
      cancelled: true,
      reason: `Blocked ${opts.action}: cancelled before preparation (signal aborted).`,
    };
  }
  const initialEpoch = opts.getSessionEpoch();

  const preparedResult = opts.prepare ? await opts.prepare() : (undefined as TPrepared);
  if (isPreparedCancelled(preparedResult)) {
    return { executed: false, cancelled: true, reason: preparedResult.reason ?? "Cancelled." };
  }
  const prepared = preparedResult;
  if (opts.signal?.aborted) {
    return {
      executed: false,
      cancelled: true,
      reason: `Blocked ${opts.action}: cancelled before approval (signal aborted).`,
    };
  }
  const preApprovalOwnerGate = assertInteractiveTuiMainSession(opts.getOwnerContext(), opts.action);
  if (!preApprovalOwnerGate.ok) {
    return { ok: false, reason: preApprovalOwnerGate.reason };
  }
  if (opts.getSessionEpoch() !== initialEpoch) {
    return { ok: false, reason: `Blocked ${opts.action}: session changed before approval.` };
  }

  const prompt = opts.buildPrompt(prepared);
  const approval = await requestOneShotApproval(opts.ctx, prompt, opts.signal);
  // Check owner and session epoch before abort/deny so session switches always notify and never look like aborts.
  const recheckGate = assertInteractiveTuiMainSession(opts.getOwnerContext(), opts.action);
  if (!recheckGate.ok) {
    return { ok: false, reason: recheckGate.reason };
  }
  if (opts.getSessionEpoch() !== initialEpoch) {
    return { ok: false, reason: `Blocked ${opts.action}: session changed during approval.` };
  }
  if (opts.signal?.aborted) {
    return {
      executed: false,
      cancelled: true,
      reason: `Blocked ${opts.action}: cancelled (signal aborted during approval).`,
    };
  }
  if (!approval.approved) {
    return { ok: false, reason: approval.reason };
  }

  const value = await opts.execute(prepared);
  return { ok: true, value };
}

export type CosmosGuardSettings = Pick<
  CosmosSettings,
  | "enableResidentLifecycleTools"
  | "enableDestructiveSessionTools"
  | "enableDestructiveAdminTools"
  | "enableInfraNetworkTools"
  | "enableLocalFileUploadTool"
>;

const OPT_IN_TIER_SETTINGS: Readonly<Partial<Record<CosmosToolTier, keyof CosmosGuardSettings>>> = {
  resident_lifecycle: "enableResidentLifecycleTools",
  destructive_session: "enableDestructiveSessionTools",
  destructive_admin: "enableDestructiveAdminTools",
  infra_network: "enableInfraNetworkTools",
  local_file_upload: "enableLocalFileUploadTool",
};

function computeDesiredCosmosTools(
  ctx: CosmosExtensionContextLike | undefined,
  settings: CosmosGuardSettings,
): Set<string> {
  const desired = new Set<string>();
  const main = isMainSession(ctx);
  const tuiMain = isInteractiveTuiMainSession(ctx);
  for (const [name, tier] of Object.entries(COSMOS_TOOL_TIERS)) {
    if (tier === "read") {
      if (main) desired.add(name);
      continue;
    }
    if (!tuiMain) continue;
    const gateKey = OPT_IN_TIER_SETTINGS[tier];
    if (!gateKey || settings[gateKey] === true) {
      desired.add(name);
    }
  }
  return desired;
}

/** Reconciles active Cosmos tools on `pi` against session mode and opt-in settings while preserving every non-Cosmos tool verbatim. */
export async function syncCosmosActiveTools(
  pi: CosmosExtensionApiLike,
  ctx: CosmosExtensionContextLike | undefined,
  settings: CosmosGuardSettings,
): Promise<string[]> {
  const current = pi.getActiveTools();
  const desired = computeDesiredCosmosTools(ctx, settings);
  const next = current.filter((name) => !isCosmosToolName(name) || desired.delete(name));
  next.push(...desired);

  const changed = next.length !== current.length || next.some((name, idx) => name !== current[idx]);
  if (changed) {
    await pi.setActiveTools(next);
  }
  return next;
}

/** Read tools require a main session; all other tiers require an interactive TUI main session plus any opt-in setting. */
export function checkCosmosToolCall(
  toolName: string,
  ctx: CosmosExtensionContextLike | undefined,
  settings: CosmosGuardSettings,
): CosmosToolCallBlockResult {
  const tier = Object.hasOwn(COSMOS_TOOL_TIERS, toolName) ? COSMOS_TOOL_TIERS[toolName] : undefined;
  if (tier === undefined) {
    return undefined;
  }
  if (tier === "read") {
    const check = assertMainSession(ctx, toolName);
    return check.ok ? undefined : { block: true, reason: check.reason };
  }
  const check = assertInteractiveTuiMainSession(ctx, toolName);
  if (!check.ok) {
    return { block: true, reason: check.reason };
  }
  const gateKey = OPT_IN_TIER_SETTINGS[tier];
  if (gateKey && settings[gateKey] !== true) {
    return {
      block: true,
      reason: `Blocked ${toolName}: ${gateKey} is disabled in /settings -> Plugins -> omp-augment.`,
    };
  }
  return undefined;
}
