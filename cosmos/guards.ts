import type { AugmentModelRegistryLike } from "../shared/auth.ts";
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

function toolsForTier(tier: CosmosToolTier): ReadonlySet<string> {
  return new Set(
    Object.entries(COSMOS_TOOL_TIERS)
      .filter(([, entryTier]) => entryTier === tier)
      .map(([name]) => name),
  );
}

export const READ_ONLY_COSMOS_TOOLS: ReadonlySet<string> = toolsForTier("read");

export const STANDARD_MUTATING_COSMOS_TOOLS: ReadonlySet<string> = toolsForTier("standard_mutating");

export const RESIDENT_LIFECYCLE_TOOLS: ReadonlySet<string> = toolsForTier("resident_lifecycle");

export const DESTRUCTIVE_SESSION_TOOLS: ReadonlySet<string> = toolsForTier("destructive_session");

export const MUTATING_COSMOS_TOOLS: ReadonlySet<string> = new Set(
  Object.entries(COSMOS_TOOL_TIERS)
    .filter(([, entryTier]) => entryTier !== "read")
    .map(([name]) => name),
);

export const ALL_COSMOS_TOOLS: ReadonlySet<string> = new Set(Object.keys(COSMOS_TOOL_TIERS));

export function isCosmosToolName(toolName: string): boolean {
  return toolName.startsWith("cosmos_");
}

export interface CosmosAgentIdentityLike {
  kind?: "main" | "sub" | string;
  id?: string;
  name?: string;
  depth?: number;
  parentId?: string;
}

export interface CosmosApprovalDialogOptionsLike {
  signal?: AbortSignal;
}

export interface CosmosTuiLike {
  size?: () => { rows?: number };
}

export interface CosmosExtensionUiLike {
  approve?: (
    prompt: CosmosApprovalPrompt,
    dialogOptions?: CosmosApprovalDialogOptionsLike,
  ) => Promise<unknown>;
  notify?: (message: string, type?: "info" | "warning" | "error") => void;
  setStatus?: (key: string, text: string | undefined) => void;
  custom?: <T>(
    factory: (
      tui: CosmosTuiLike,
      theme: unknown,
      keybindings: unknown,
      done: (result: T) => void,
    ) => unknown,
    options?: { overlay?: boolean; signal?: AbortSignal },
  ) => Promise<T | undefined>;
}

export interface CosmosExtensionContextLike {
  agent?: CosmosAgentIdentityLike;
  hasUI?: boolean;
  mode?: string;
  cwd?: string;
  modelRegistry?: AugmentModelRegistryLike;
  ui?: CosmosExtensionUiLike;
}

export interface CosmosExtensionApiLike {
  getActiveTools: () => string[];
  setActiveTools: (toolNames: string[]) => Promise<void> | void;
}

export interface CosmosToolCallEventLike {
  toolName: string;
}

export type CosmosGuardDecision = { ok: true } | { ok: false; reason: string };

export type CosmosApprovalOutcome = { approved: true } | { approved: false; reason: string };

export type CosmosToolCallBlockResult = { block: true; reason: string } | undefined;

export type CosmosGuardedTuiMutationResult<T> =
  | { ok: true; value: T }
  | { ok: false; reason: string };

export interface RunGuardedTuiOnlyMutationOptions<T, TPrepared = undefined> {
  action: string;
  ctx: CosmosExtensionContextLike | undefined;
  getOwnerContext: () => CosmosExtensionContextLike | undefined;
  getSessionEpoch: () => number;
  signal?: AbortSignal;
  prepare?: () => Promise<TPrepared> | TPrepared;
  buildPrompt: (prepared: TPrepared) => CosmosApprovalPrompt;
  execute: (prepared: TPrepared) => Promise<T> | T;
}

export function isMainSession(ctx: CosmosExtensionContextLike | undefined): boolean {
  return ctx?.agent?.kind === "main";
}

// Strictly excludes RPC, ACP (mode === "rpc" even with hasUI === true), headless, print, missing mode, subagents, and advisors.
export function isInteractiveTuiMainSession(ctx: CosmosExtensionContextLike | undefined): boolean {
  return ctx?.agent?.kind === "main" && ctx?.hasUI === true && ctx?.mode === "tui";
}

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

// Fails closed without any confirm() fallback and omits session/grants so approval is strictly one-shot.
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
      reason: "Blocked Cosmos mutation: interactive ctx.ui.approve is unavailable (no confirm fallback).",
    };
  }
  let answer: unknown;
  try {
    answer = await approve(
      { full: prompt.full, compact: prompt.compact },
      { signal },
    );
  } catch (err) {
    const message = signal?.aborted
      ? "Approval cancelled (signal aborted)."
      : err instanceof Error
        ? `Approval failed: ${err.message}`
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

// Independent guard for TUI-only mutations outside ALL_COSMOS_TOOLS (validates before prepare and after approval).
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
    return { ok: false, reason: `Blocked ${opts.action}: cancelled before preparation (signal aborted).` };
  }
  const initialEpoch = opts.getSessionEpoch();

  const prepared = opts.prepare ? await opts.prepare() : (undefined as TPrepared);
  if (opts.signal?.aborted) {
    return { ok: false, reason: `Blocked ${opts.action}: cancelled before approval (signal aborted).` };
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
  if (!approval.approved) {
    return { ok: false, reason: approval.reason };
  }

  const recheckGate = assertInteractiveTuiMainSession(opts.getOwnerContext(), opts.action);
  if (!recheckGate.ok) {
    return { ok: false, reason: recheckGate.reason };
  }
  if (opts.getSessionEpoch() !== initialEpoch) {
    return { ok: false, reason: `Blocked ${opts.action}: session changed during approval.` };
  }
  if (opts.signal?.aborted) {
    return { ok: false, reason: `Blocked ${opts.action}: cancelled (signal aborted during approval).` };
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

const OPT_IN_TIER_SETTINGS: Readonly<
  Partial<Record<CosmosToolTier, keyof CosmosGuardSettings>>
> = {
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

// Reconciles active Cosmos tools (stripping unknown cosmos_* names) while preserving every non-Cosmos tool verbatim.
export async function syncCosmosActiveTools(
  pi: CosmosExtensionApiLike,
  ctx: CosmosExtensionContextLike | undefined,
  settings: CosmosGuardSettings,
): Promise<string[]> {
  const current = pi.getActiveTools();
  const desired = computeDesiredCosmosTools(ctx, settings);
  const next = current.filter(
    (name) => !isCosmosToolName(name) || desired.delete(name),
  );
  next.push(...desired);

  const changed = next.length !== current.length || next.some((name, idx) => name !== current[idx]);
  if (changed) {
    await pi.setActiveTools(next);
  }
  return next;
}

// Layer 2 guard for tool_call hooks: rejects unknown cosmos_* names, non-main, non-TUI, and disabled opt-in calls.
export function checkCosmosToolCall(
  toolName: string,
  ctx: CosmosExtensionContextLike | undefined,
  settings: CosmosGuardSettings,
): CosmosToolCallBlockResult {
  if (!isCosmosToolName(toolName)) {
    return undefined;
  }
  const tier = Object.hasOwn(COSMOS_TOOL_TIERS, toolName) ? COSMOS_TOOL_TIERS[toolName] : undefined;
  if (!tier) {
    return { block: true, reason: `Blocked ${toolName}: unregistered Cosmos tool name.` };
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
