// Shared mutation specification contracts, approval prompt input, error classifiers, and disclosure helpers.

import {
  CosmosApiError,
  MAX_AGENT_NAME_CHARS,
  isExplicitRejectionError,
} from "../client-core.ts";
import type { CosmosTransport } from "../client-core.ts";
import {
  buildActionApprovalPrompt,
  cleanOneLine,
  formatExpertTarget,
} from "../format.ts";
import type { ApprovalPromptField } from "../format.ts";
import type { CosmosSettings } from "../settings.ts";
import { formatErrorMessage } from "../tools-shared.ts";
import type {
  CosmosApprovalPrompt,
  CosmosExpert,
  CosmosResidentEnvironmentOverride,
  CosmosRoutingTarget,
} from "../types.ts";

export const LOOKUP_NOT_FOUND = "(not found)";
export const LOOKUP_UNAVAILABLE = "(lookup unavailable)";
export const LOOKUP_TRUNCATED = "(search truncated)";

export interface ActionApprovalPromptInput {
  readonly actionLabel: string;
  readonly fields: readonly ApprovalPromptField[];
  readonly header?: string;
  readonly maxDisplayChars?: number;
}

export function renderActionApprovalPromptInput(
  input: ActionApprovalPromptInput,
): CosmosApprovalPrompt {
  return buildActionApprovalPrompt(input.actionLabel, input.fields, {
    ...(input.header !== undefined ? { header: input.header } : {}),
    ...(input.maxDisplayChars !== undefined ? { maxDisplayChars: input.maxDisplayChars } : {}),
  });
}

export type MutationPrepareOutcome<TPrepared> =
  | { readonly ok: true; readonly prepared: TPrepared }
  | { readonly ok: false; readonly cancelled: true; readonly reason: string };

export function preparedMutation<TPrepared>(prepared: TPrepared): MutationPrepareOutcome<TPrepared> {
  return { ok: true, prepared };
}

export function cancelledMutation(reason: string): MutationPrepareOutcome<never> {
  return { ok: false, cancelled: true, reason };
}

interface PreparedMutationBase {
  readonly prompt: ActionApprovalPromptInput;
  readonly ambiguousNote: string;
}

export type MutationStep<TIn extends readonly unknown[], TOut> = (
  ...args: [...TIn, freshSettings: CosmosSettings, opSignal: AbortSignal]
) => Promise<TOut>;

// Discriminated union: omitting afterApplied is valid only when dispatch returns TResult;
// whenever TApplied !== TResult, afterApplied is required at compile time.
export type PreparedCosmosMutation<TResult, TApplied = TResult> = PreparedMutationBase & (
  | {
      readonly dispatch: MutationStep<[], TResult>;
      readonly afterApplied?: undefined;
    }
  | {
      readonly dispatch: MutationStep<[], TApplied>;
      readonly afterApplied: MutationStep<[applied: TApplied], TResult>;
    }
);

interface MutationSpecBase<TInput, TResult, TApplied = TResult> {
  readonly actionLabel: string;
  readonly prepare: (args: {
    readonly input: TInput;
    readonly transport: CosmosTransport;
    readonly settings: CosmosSettings;
    readonly signal: AbortSignal;
    readonly onProgress?: (message: string) => void;
  }) => Promise<MutationPrepareOutcome<PreparedCosmosMutation<TResult, TApplied>>>;
}

export interface CosmosMutationSpec<TInput, TResult, TApplied = TResult>
  extends MutationSpecBase<TInput, TResult, TApplied> {
  readonly channel: "shared";
}

export interface TuiOnlyMutationSpec<TInput, TResult, TApplied = TResult>
  extends MutationSpecBase<TInput, TResult, TApplied> {
  readonly channel: "tui-secret";
}

// Strict precedence:
// 1. notDispatched -> never sent
// 2. MUTATION_REJECTED at any HTTP status -> rejected (not applied)
// 3. fromServer HTTP 4xx except 408/429 -> rejected (not applied)
// 4. Everything else -> ambiguous (avoid duplicating "may already have taken effect")
export function formatMutationError(
  err: unknown,
  actionLabel: string,
  ambiguousNote: string,
): string {
  const msg = formatErrorMessage(err);
  if (err instanceof CosmosApiError && err.notDispatched === true) {
    return `${actionLabel} was not dispatched (not applied): ${msg}`;
  }
  if (isExplicitRejectionError(err)) {
    return `${actionLabel} was rejected by Cosmos (not applied): ${msg}`;
  }
  if (msg.includes("may already have taken effect")) {
    return `${actionLabel} failed: ${msg}`;
  }
  return `${actionLabel} failed (${ambiguousNote}): ${msg}`;
}

export function formatFollowUpError(err: unknown, actionLabel: string): string {
  return `${actionLabel} applied, but follow-up failed: ${formatErrorMessage(err)}`;
}

export function formatEnvVarDeletesWarning(deletes: readonly string[]): string | undefined {
  if (deletes.length === 0) return undefined;
  return `WARNING: Irreversible deletion of ${deletes.length} environment variable(s) (deleted secret values cannot be recovered).`;
}

export interface ExpertLaunchDisclosureOptions {
  readonly expertId: string;
  readonly spaceId?: string;
  readonly routingTarget?: CosmosRoutingTarget;
  readonly environmentOverride?: CosmosResidentEnvironmentOverride;
  readonly agentName?: string;
  readonly model?: string;
  readonly attach?: boolean;
  readonly asSubagent?: boolean;
  readonly wait?: boolean;
}

export function formatResidentEnvironmentOverrideTarget(
  envOverride: CosmosResidentEnvironmentOverride,
): string {
  if (envOverride.type === "pool") {
    return `pool:${cleanOneLine(envOverride.daemonPoolId)} (resident override)`;
  }
  if (envOverride.type === "daemon") {
    return `daemon:${cleanOneLine(envOverride.daemonVmId)} (resident override)`;
  }
  const cpu = envOverride.cpuCores === undefined ? "" : ` cpu=${envOverride.cpuCores}`;
  const mem = envOverride.memoryMib === undefined ? "" : ` mem=${envOverride.memoryMib}MiB`;
  return `base_image:${cleanOneLine(envOverride.baseImageId, "unknown")}${cpu}${mem} (resident override)`;
}

function formatExpertLaunchPosture(expert: CosmosExpert | undefined): {
  readonly gitCreds: string;
  readonly userSecrets: string;
  readonly allBuiltinCaps: string;
  readonly capabilityCount: string;
  readonly capabilityInstanceCount: string;
  readonly mcpCount: string;
  readonly envVars: string;
  readonly workers: string;
} {
  const cfg = expert?.config;
  if (!cfg) {
    return {
      gitCreds: "unknown",
      userSecrets: "unknown",
      allBuiltinCaps: "unknown",
      capabilityCount: "unknown",
      capabilityInstanceCount: "unknown",
      mcpCount: "unknown",
      envVars: "unknown",
      workers: "unknown",
    };
  }
  const capCount =
    cfg.capabilityNames && cfg.capabilityNames.length > 0
      ? cfg.capabilityNames.length
      : cfg.builtinCapabilities.length;
  const envNames = cfg.vmConfig?.envVarNames ?? [];
  const gitCredsVal = cfg.vmConfig?.installGitCredentials;
  const userSecretsVal = cfg.vmConfig?.installUserSecrets;
  const workers = cfg.useAllExpertsAsWorkers
    ? "ALL Experts"
    : cfg.workerExpertIds.length > 0
      ? cfg.workerExpertIds.map((id) => cleanOneLine(id)).join(", ")
      : "none";
  return {
    gitCreds: gitCredsVal === undefined ? "unknown" : gitCredsVal ? "YES" : "no",
    userSecrets: userSecretsVal === undefined ? "unknown" : userSecretsVal ? "YES" : "no",
    allBuiltinCaps: cfg.useAllBuiltinCapabilities ? "YES" : "no",
    capabilityCount: String(capCount),
    capabilityInstanceCount: String(cfg.capabilityInstanceIds.length),
    mcpCount: String(cfg.mcpConfigIdsCount),
    envVars: envNames.length > 0 ? `${envNames.length} (${envNames.map((n) => cleanOneLine(n)).join(", ")})` : "0",
    workers,
  };
}

export function buildExpertIdentityDisclosureFields(
  expert: CosmosExpert,
): ApprovalPromptField[] {
  const expName = cleanOneLine(expert.config?.name, "(unnamed)", MAX_AGENT_NAME_CHARS);
  const expSlug = cleanOneLine(expert.slug, "-");
  return [
    {
      label: "Expert",
      value: `${expName} (slug: ${expSlug}, id: ${cleanOneLine(expert.expertId)})`,
      kind: "json",
    },
    { label: "Scope", value: expert.scope },
  ];
}

export function buildExpertPostureDisclosureFields(
  expert: CosmosExpert | undefined,
): ApprovalPromptField[] {
  const posture = formatExpertLaunchPosture(expert);
  return [
    {
      label: "Credentials",
      value: `Git Credentials: ${posture.gitCreds} | User Secrets: ${posture.userSecrets}`,
    },
    {
      label: "Capabilities",
      value:
        `All Builtin: ${posture.allBuiltinCaps} | Capabilities: ${posture.capabilityCount} | ` +
        `Capability Instances: ${posture.capabilityInstanceCount} | MCP Configs: ${posture.mcpCount}`,
    },
    { label: "Env Var Names", value: posture.envVars, kind: "json" },
    { label: "Workers", value: posture.workers, kind: "json" },
  ];
}

export function buildExpertLaunchDisclosureFields(
  expert: CosmosExpert | undefined,
  opts: ExpertLaunchDisclosureOptions,
): ApprovalPromptField[] {
  const fields: ApprovalPromptField[] = [];
  if (expert) {
    fields.push(...buildExpertIdentityDisclosureFields(expert));
  } else {
    fields.push({ label: "Expert ID", value: opts.expertId, kind: "exact" });
  }

  if (opts.agentName) {
    fields.push({
      label: "Requested Session Name",
      value: cleanOneLine(opts.agentName, "(unnamed)", MAX_AGENT_NAME_CHARS),
    });
  }
  if (opts.model) {
    fields.push({
      label: "Model",
      value: cleanOneLine(opts.model, "default", MAX_AGENT_NAME_CHARS),
    });
  }

  const pinnedSpace = expert?.spaceSummary?.spaceId;
  const effectiveSpace = pinnedSpace
    ? `${cleanOneLine(pinnedSpace)} (pinned by Expert)`
    : opts.spaceId
      ? cleanOneLine(opts.spaceId)
      : "default (unpinned)";
  fields.push({ label: "Effective Space", value: effectiveSpace, kind: "json" });

  const effectiveTarget = opts.routingTarget
    ? ("poolId" in opts.routingTarget && opts.routingTarget.poolId !== undefined
        ? `pool:${cleanOneLine(opts.routingTarget.poolId)} (override)`
        : `daemon:${cleanOneLine(opts.routingTarget.daemonVmId)} (override)`)
    : opts.environmentOverride
      ? formatResidentEnvironmentOverrideTarget(opts.environmentOverride)
      : formatExpertTarget(expert);
  fields.push({ label: "Effective Target", value: effectiveTarget, kind: "json" });

  fields.push(...buildExpertPostureDisclosureFields(expert));

  const modeFlags: string[] = [];
  if (opts.attach) modeFlags.push("attach=yes");
  if (opts.asSubagent) modeFlags.push("asSubagent=yes");
  if (opts.wait !== undefined) modeFlags.push(`wait=${opts.wait ? "yes" : "no"}`);
  if (modeFlags.length > 0) {
    fields.push({ label: "Launch Options", value: modeFlags.join(" | ") });
  }
  return fields;
}
