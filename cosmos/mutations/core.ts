/**
 * @module cosmos/mutations/core
 * Shared mutation specs for core Cosmos session, Expert launch, and Resident
 * lifecycle operations.
 *
 * Layer boundary: acyclic over `client-core`, `client/*`, `format`,
 * `tools-shared`, `types`, and `./types` (no runtime import of `client.ts`,
 * `tools.ts`, `ui.ts`, `poller.ts`, `subagent.ts`, or `tools/*`).
 */

import { randomUUID } from "node:crypto";
import { CosmosApiError, type CosmosTransport } from "../client-core.ts";
import {
  archiveAgent,
  createAgentFromExpert,
  createStandaloneAgent,
  deleteAgent,
  getAgent,
  getMessages,
  pinSession,
  refreshGitCredentials,
  renameAgent,
  requestSessionMcpServer,
  sendMessage,
  unarchiveAgent,
  unpinSession,
  updateSessionConfig,
  updateSessionTag,
} from "../client/agents.ts";
import { getExpert } from "../client/experts.ts";
import { getResident, startResident, stopResident } from "../client/residents.ts";
import { cleanOneLine, type ApprovalPromptField } from "../format.ts";
import {
  MAX_AGENT_NAME_CHARS,
  MAX_METADATA_FIELD_CHARS,
  formatErrorMessage,
  validateSingleLineInput,
} from "../tools-shared.ts";
import type { CosmosAgent, CosmosExpert, CosmosResident, CosmosRoutingTarget } from "../types.ts";
import {
  buildExpertIdentityDisclosureFields,
  buildExpertLaunchDisclosureFields,
  buildExpertPostureDisclosureFields,
  formatResidentEnvironmentOverrideTarget,
  preparedMutation,
  type CosmosMutationSpec,
  type PreparedCosmosMutation,
} from "./types.ts";

const DESTRUCTIVE_DELETE_SESSION_WARNING =
  "DESTRUCTIVE — CANNOT BE UNDONE: permanently deletes the remote cloud session.";

/**
 * Input for `runExpertMutationSpec`.
 * `pollTimeoutSeconds` is in seconds. `asSubagent` cannot be combined with `attach: true` or explicit `wait: true`.
 */
export interface RunExpertMutationInput {
  readonly expertId: string;
  readonly message: string;
  readonly agentName?: string;
  readonly spaceId?: string;
  readonly routingTarget?: CosmosRoutingTarget;
  readonly wait?: boolean;
  readonly pollTimeoutSeconds: number;
  readonly attach: boolean;
  readonly asSubagent: boolean;
}

/** Created session summary, preflighted Expert, and resolved `effectiveSpaceId` (pinned space takes precedence). */
export interface RunExpertMutationResult {
  readonly created: { readonly agentId: string; readonly agentName: string };
  readonly expert: CosmosExpert;
  readonly effectiveSpaceId?: string;
}

/** Input for `createSessionMutationSpec`; `pollTimeoutSeconds` is in seconds. */
export interface CreateSessionMutationInput {
  readonly agentName: string;
  readonly model?: string;
  readonly initialMessage?: string;
  readonly tags?: string[];
  readonly wait?: boolean;
  readonly pollTimeoutSeconds: number;
  readonly attach: boolean;
}

/**
 * Input for `sendMessageMutationSpec`; `pollTimeoutSeconds` is in seconds.
 * Optional `beforeSend` gate runs immediately before dispatch; a `{ ok: false }` return aborts with `notDispatched: true`.
 */
export interface SendMessageMutationInput {
  readonly agentId: string;
  readonly message: string;
  readonly wait?: boolean;
  readonly pollTimeoutSeconds: number;
  readonly beforeSend?: () =>
    | { readonly ok: true; readonly signal: AbortSignal }
    | { readonly ok: false; readonly reason: string };
}

/** Post-send metadata including the pre-send `previousMessageIds` baseline used when polling for a reply. */
export interface SendMessageMutationResult {
  readonly agent: CosmosAgent;
  readonly shouldWait: boolean;
  readonly previousMessageIds: Set<string>;
  readonly expertName?: string;
}

/** Input for `startResidentMutationSpec`; Resident must have a bound `expertId` for preflight posture inspection. */
export interface StartResidentMutationInput {
  readonly residentId: string;
  readonly initialMessage?: string;
}

/** Input for `stopResidentMutationSpec`. */
export interface StopResidentMutationInput {
  readonly residentId: string;
}

/** Input for `renameSessionMutationSpec`. */
export interface RenameSessionMutationInput {
  readonly agentId: string;
  readonly newName: string;
}

/** Input for `archiveSessionMutationSpec` (`archive: true` archives; `false` unarchives). */
export interface ArchiveSessionMutationInput {
  readonly agentId: string;
  readonly archive: boolean;
}

/** Input for `deleteSessionMutationSpec` (permanent remote deletion). */
export interface DeleteSessionMutationInput {
  readonly agentId: string;
}

/** Discriminated input union for `sessionOpsMutationSpec`. */
export type SessionOpsMutationInput =
  | { readonly action: "pin"; readonly agentId: string }
  | { readonly action: "unpin"; readonly agentId: string }
  | { readonly action: "set_model"; readonly agentId: string; readonly model: string }
  | {
      readonly action: "set_tag";
      readonly agentId: string;
      readonly key: string;
      readonly value: string;
    }
  | { readonly action: "delete_tag"; readonly agentId: string; readonly key: string }
  | {
      readonly action: "request_mcp_server";
      readonly agentId: string;
      readonly mcpConfigId: string;
      readonly requestId?: string;
    }
  | {
      readonly action: "refresh_git_credentials";
      readonly agentId?: string;
      readonly daemonVmId?: string;
      readonly owner?: string;
      readonly skipCache?: boolean;
      readonly requestId?: string;
    };

/** Discriminated result union returned by `sessionOpsMutationSpec`. */
export type SessionOpsMutationResult =
  | { readonly action: "pin"; readonly agentId: string; readonly pinned: true }
  | { readonly action: "unpin"; readonly agentId: string; readonly pinned: false }
  | { readonly action: "set_model"; readonly agentId: string; readonly model: string }
  | {
      readonly action: "set_tag";
      readonly updated: CosmosAgent;
      readonly key: string;
      readonly value: string;
    }
  | { readonly action: "delete_tag"; readonly updated: CosmosAgent; readonly key: string }
  | {
      readonly action: "request_mcp_server";
      readonly agentId: string;
      readonly mcpConfigId: string;
      readonly response: { readonly status: string; readonly requestId: string };
    }
  | {
      readonly action: "refresh_git_credentials";
      readonly agentId?: string;
      readonly daemonVmId?: string;
      readonly owner?: string;
      readonly skipCache?: boolean;
      readonly response: { readonly ok: true; readonly requestId: string };
    };

function buildSendMessagePromptFields(
  agent: CosmosAgent,
  expert: CosmosExpert | undefined,
  message: string,
): ApprovalPromptField[] {
  const fields: ApprovalPromptField[] = [];
  if (expert) {
    fields.push(...buildExpertIdentityDisclosureFields(expert));
  } else {
    fields.push({ label: "Bound Expert", value: "none (standalone cloud session)", kind: "json" });
  }
  fields.push({ label: "Target Session ID", value: agent.agentId, kind: "exact" });
  if (agent.agentName) {
    fields.push({
      label: "Session Name",
      value: cleanOneLine(agent.agentName, "(unnamed)", MAX_AGENT_NAME_CHARS),
    });
  }
  fields.push({
    label: "Effective Space",
    value: agent.spaceId ? cleanOneLine(agent.spaceId) : "default (unpinned)",
    kind: "json",
  });
  const effectiveTarget = [
    `env=${agent.executionEnvironment ? cleanOneLine(agent.executionEnvironment) : "unknown"}`,
    `pool=${cleanOneLine(agent.daemonPoolId, "unknown")}`,
    `daemon=${cleanOneLine(agent.daemonId, "unknown")}`,
    `environmentId=${cleanOneLine(agent.environmentId, "unknown")}`,
  ].join(", ");
  fields.push({ label: "Effective Target", value: effectiveTarget, kind: "json" });
  fields.push(...buildExpertPostureDisclosureFields(expert));
  fields.push({ label: "Message", value: message, kind: "payload" });
  return fields;
}

function buildResidentLifecycleFields(
  resident: CosmosResident,
  expert: CosmosExpert | undefined,
  opts: {
    readonly expertId?: string;
    readonly expertLookupNote?: string;
    readonly message?: string;
    readonly includeMessage: boolean;
  },
): ApprovalPromptField[] {
  const fields: ApprovalPromptField[] = [];
  const resName = cleanOneLine(resident.config?.name, "(unnamed)", MAX_AGENT_NAME_CHARS);
  fields.push({
    label: "Resident",
    value: `${resName} (id: ${cleanOneLine(resident.residentId)}, scope: ${resident.scope})`,
    kind: "json",
  });
  if (resident.config?.runAsUserId) {
    fields.push({
      label: "Run-As User",
      value: cleanOneLine(resident.config.runAsUserId),
      kind: "json",
    });
  }
  if (resident.config?.overrides?.model) {
    fields.push({ label: "Model Override", value: cleanOneLine(resident.config.overrides.model) });
  }
  if (resident.config?.overrides?.reasoningEffort) {
    fields.push({
      label: "Reasoning Override",
      value: cleanOneLine(resident.config.overrides.reasoningEffort),
    });
  }
  if (resident.currentAgentId) {
    fields.push({
      label: "Current Session ID",
      value: cleanOneLine(resident.currentAgentId),
      kind: "json",
    });
  }
  const envOverride = resident.config?.overrides?.environment;
  if (expert) {
    fields.push(
      ...buildExpertLaunchDisclosureFields(expert, {
        expertId: expert.expertId,
        spaceId: resident.spaceSummary?.spaceId,
        ...(envOverride ? { environmentOverride: envOverride } : {}),
      }),
    );
  } else {
    const label = opts.expertId
      ? `${cleanOneLine(opts.expertId)}${opts.expertLookupNote ? ` — ${opts.expertLookupNote}` : ""}`
      : "none";
    fields.push({ label: "Bound Expert", value: label, kind: "json" });
    fields.push({
      label: "Effective Space",
      value: resident.spaceSummary?.spaceId
        ? cleanOneLine(resident.spaceSummary.spaceId)
        : "default (unpinned)",
      kind: "json",
    });
    if (envOverride) {
      fields.push({
        label: "Effective Target",
        value: formatResidentEnvironmentOverrideTarget(envOverride),
        kind: "json",
      });
    }
  }
  if (opts.includeMessage) {
    const effectiveMessage = opts.message || resident.config?.initialMessage;
    fields.push(
      effectiveMessage !== undefined
        ? { label: "Message", value: effectiveMessage, kind: "payload" }
        : { label: "Message", value: "(none)" },
    );
  }
  return fields;
}

/**
 * Shared mutation spec for launching a new cloud session from an Expert.
 * Preflights the Expert to disclose credentials, capabilities, env var names, and pinned space;
 * rejects combining `asSubagent` with `attach` or explicit `wait: true`.
 */
export const runExpertMutationSpec: CosmosMutationSpec<
  RunExpertMutationInput,
  RunExpertMutationResult
> = {
  channel: "shared",
  actionLabel: "Launch Cosmos Expert Session",
  prepare: async ({ input, transport, signal }) => {
    if (input.asSubagent && (input.attach || input.wait === true)) {
      throw new Error(
        "Invalid arguments: asSubagent cannot be combined with attach: true or explicit wait: true.",
      );
    }
    const expert = await getExpert(transport, input.expertId, signal);
    const effectiveSpaceId = expert.spaceSummary?.spaceId || input.spaceId;
    const fields = buildExpertLaunchDisclosureFields(expert, {
      expertId: input.expertId,
      spaceId: effectiveSpaceId,
      routingTarget: input.routingTarget,
      agentName: input.agentName,
      attach: input.attach,
      asSubagent: input.asSubagent,
      wait: input.wait,
    });
    fields.push({ label: "Message", value: input.message, kind: "payload" });
    return preparedMutation({
      prompt: { actionLabel: "Launch Cosmos Expert Session", fields },
      ambiguousNote: "remote launch may have succeeded; check cosmos_list_sessions before retrying",
      dispatch: async (_freshSettings, opSignal) => {
        const created = await createAgentFromExpert(transport, {
          expertId: input.expertId,
          agentName: input.agentName,
          initialMessage: input.message,
          idempotencyKey: randomUUID(),
          spaceId: effectiveSpaceId,
          routingTarget: input.routingTarget,
          signal: opSignal,
        });
        return { created, expert, effectiveSpaceId };
      },
    });
  },
};

/** Shared mutation spec for creating a standalone Cosmos cloud session on the default environment. */
export const createSessionMutationSpec: CosmosMutationSpec<
  CreateSessionMutationInput,
  CosmosAgent
> = {
  channel: "shared",
  actionLabel: "Create Standalone Cosmos Cloud Session",
  prepare: ({ input, transport }) => {
    const fields: ApprovalPromptField[] = [
      {
        label: "Session Name",
        value: cleanOneLine(input.agentName, "(unnamed)", MAX_AGENT_NAME_CHARS),
      },
    ];
    if (input.model) {
      fields.push({
        label: "Model",
        value: cleanOneLine(input.model, "default", MAX_AGENT_NAME_CHARS),
      });
    }
    if (input.tags && input.tags.length > 0) {
      const cleanedTags = input.tags
        .map((tag) => cleanOneLine(tag, "", MAX_AGENT_NAME_CHARS))
        .filter((tag) => tag.length > 0);
      if (cleanedTags.length > 0) {
        fields.push({ label: "Tags", value: cleanedTags.join(", "), kind: "json" });
      }
    }
    fields.push({ label: "Environment", value: "Runs on the default Cosmos environment." });
    if (input.initialMessage !== undefined) {
      fields.push({ label: "Message", value: input.initialMessage, kind: "payload" });
    }
    return Promise.resolve(
      preparedMutation({
        prompt: { actionLabel: "Create Standalone Cosmos Cloud Session", fields },
        ambiguousNote:
          "remote creation may have succeeded; check cosmos_list_sessions before retrying",
        dispatch: (_freshSettings, opSignal) =>
          createStandaloneAgent(transport, {
            agentName: input.agentName,
            model: input.model,
            initialMessage: input.initialMessage,
            tags: input.tags,
            signal: opSignal,
          }),
      }),
    );
  },
};

/**
 * Shared mutation spec for sending a follow-up message to an existing cloud session.
 * Snapshots baseline message IDs before dispatch when waiting; marks pre-send failures
 * (`beforeSend` rejection or baseline snapshot error) with `notDispatched: true`.
 */
export const sendMessageMutationSpec: CosmosMutationSpec<
  SendMessageMutationInput,
  SendMessageMutationResult
> = {
  channel: "shared",
  actionLabel: "Send Cosmos Follow-Up Message",
  prepare: async ({ input, transport, signal }) => {
    const agent = await getAgent(transport, input.agentId, signal);
    const expert =
      agent.expertId && agent.expertId.trim().length > 0
        ? await getExpert(transport, agent.expertId, signal)
        : undefined;
    const fields = buildSendMessagePromptFields(agent, expert, input.message);
    return preparedMutation({
      prompt: { actionLabel: "Send Cosmos Follow-Up Message", fields },
      ambiguousNote:
        "the message may already have been delivered; check cosmos_get_session before retrying",
      dispatch: async (freshSettings, opSignal) => {
        const shouldWait = input.wait ?? freshSettings.defaultWaitForCompletion;
        let previousMessageIds = new Set<string>();
        if (shouldWait) {
          try {
            const baseline = await getMessages(transport, {
              agentId: input.agentId,
              limit: freshSettings.defaultListLimit,
              signal: opSignal,
            });
            previousMessageIds = new Set(baseline.messages.map((msg) => msg.id));
          } catch (err) {
            throw new CosmosApiError({
              message: `Failed to snapshot session baseline before sending message: ${formatErrorMessage(err)}`,
              status: err instanceof CosmosApiError ? err.status : 0,
              code: err instanceof CosmosApiError ? err.code : "NETWORK_ERROR",
              retryable: false,
              endpoint: "/cloud-agents/agents/messages",
              notDispatched: true,
            });
          }
        }
        let sendSignal = opSignal;
        if (input.beforeSend) {
          const gate = input.beforeSend();
          if (!gate.ok) {
            throw new CosmosApiError({
              message: gate.reason,
              status: 0,
              code: "CONFLICT",
              retryable: false,
              endpoint: "/cloud-agents/agents/send-message",
              notDispatched: true,
            });
          }
          sendSignal = gate.signal;
        }
        await sendMessage(transport, {
          agentId: input.agentId,
          message: input.message,
          signal: sendSignal,
        });
        const expertName = expert?.config?.name || expert?.slug || undefined;
        return { agent, shouldWait, previousMessageIds, ...(expertName ? { expertName } : {}) };
      },
    });
  },
};

/**
 * Shared mutation spec for starting a cloud Resident.
 * Blocks launch if the Resident has no bound `expertId` so credential/capability posture is always inspected.
 */
export const startResidentMutationSpec: CosmosMutationSpec<
  StartResidentMutationInput,
  { readonly resident: CosmosResident; readonly agent?: CosmosAgent }
> = {
  channel: "shared",
  actionLabel: "Start Cosmos Resident",
  prepare: async ({ input, transport, signal }) => {
    const resident = await getResident(transport, input.residentId, signal);
    const expertId = resident.config?.expertId?.trim();
    if (!expertId) {
      throw new Error(
        `Blocked cosmos_start_resident: Resident ${input.residentId} has no bound expertId for preflight inspection.`,
      );
    }
    const expert = await getExpert(transport, expertId, signal);
    const fields = buildResidentLifecycleFields(resident, expert, {
      expertId,
      message: input.initialMessage,
      includeMessage: true,
    });
    return preparedMutation({
      prompt: { actionLabel: "Start Cosmos Resident", fields },
      ambiguousNote: "the remote action may already have taken effect",
      dispatch: (_freshSettings, opSignal) =>
        startResident(transport, {
          residentId: input.residentId,
          initialMessage: input.initialMessage,
          signal: opSignal,
        }),
    });
  },
};

/**
 * Shared mutation spec for stopping a cloud Resident.
 * Tolerates transient Expert lookup failures during preflight (except aborts) and records them in the prompt.
 */
export const stopResidentMutationSpec: CosmosMutationSpec<
  StopResidentMutationInput,
  { readonly resident: CosmosResident }
> = {
  channel: "shared",
  actionLabel: "Stop Cosmos Resident",
  prepare: async ({ input, transport, signal }) => {
    const resident = await getResident(transport, input.residentId, signal);
    const expertId = resident.config?.expertId?.trim();
    let expert: CosmosExpert | undefined;
    let expertLookupNote: string | undefined;
    if (expertId) {
      try {
        expert = await getExpert(transport, expertId, signal);
      } catch (err) {
        if (signal.aborted) throw err;
        expertLookupNote = `unavailable (${cleanOneLine(formatErrorMessage(err), "lookup failed", 160)})`;
      }
    }
    const fields = buildResidentLifecycleFields(resident, expert, {
      expertId,
      expertLookupNote,
      includeMessage: false,
    });
    return preparedMutation({
      prompt: { actionLabel: "Stop Cosmos Resident", fields },
      ambiguousNote: "the remote action may already have taken effect",
      dispatch: (_freshSettings, opSignal) => stopResident(transport, input.residentId, opSignal),
    });
  },
};

/** Shared mutation spec for renaming a Cosmos cloud session after disclosing its current name. */
export const renameSessionMutationSpec: CosmosMutationSpec<
  RenameSessionMutationInput,
  CosmosAgent
> = {
  channel: "shared",
  actionLabel: "Rename Cosmos Cloud Session",
  prepare: async ({ input, transport, signal }) => {
    const agent = await getAgent(transport, input.agentId, signal);
    const fields: ApprovalPromptField[] = [
      { label: "Target Session ID", value: agent.agentId || input.agentId, kind: "exact" },
    ];
    if (agent.agentName) {
      fields.push({
        label: "Current Name",
        value: cleanOneLine(agent.agentName, "(unnamed)", MAX_AGENT_NAME_CHARS),
      });
    }
    fields.push({
      label: "New Name",
      value: cleanOneLine(input.newName, "(unnamed)", MAX_AGENT_NAME_CHARS),
    });
    return preparedMutation({
      prompt: { actionLabel: "Rename Cosmos Cloud Session", fields },
      ambiguousNote: "the remote rename may already have taken effect",
      dispatch: (_freshSettings, opSignal) =>
        renameAgent(transport, input.agentId, input.newName, opSignal),
    });
  },
};

/** Shared mutation spec for archiving or unarchiving a Cosmos cloud session. */
export const archiveSessionMutationSpec: CosmosMutationSpec<
  ArchiveSessionMutationInput,
  { readonly agentId: string; readonly archived: boolean }
> = {
  channel: "shared",
  actionLabel: "Archive/Unarchive Cosmos Cloud Session",
  prepare: async ({ input, transport, signal }) => {
    const agent = await getAgent(transport, input.agentId, signal);
    const label = input.archive ? "Archive Cosmos Cloud Session" : "Unarchive Cosmos Cloud Session";
    const fields: ApprovalPromptField[] = [
      { label: "Target Session ID", value: agent.agentId || input.agentId, kind: "exact" },
    ];
    if (agent.agentName) {
      fields.push({
        label: "Session Name",
        value: cleanOneLine(agent.agentName, "(unnamed)", MAX_AGENT_NAME_CHARS),
      });
    }
    const mutate = input.archive ? archiveAgent : unarchiveAgent;
    return preparedMutation({
      prompt: { actionLabel: label, fields },
      ambiguousNote: "the remote action may already have taken effect",
      dispatch: async (_freshSettings, opSignal) => {
        await mutate(transport, input.agentId, opSignal);
        return { agentId: input.agentId, archived: input.archive };
      },
    });
  },
};

/** Shared destructive mutation spec for permanently deleting a remote Cosmos cloud session. */
export const deleteSessionMutationSpec: CosmosMutationSpec<
  DeleteSessionMutationInput,
  { readonly agentId: string; readonly deleted: true }
> = {
  channel: "shared",
  actionLabel: "Delete Cosmos Cloud Session",
  prepare: async ({ input, transport, signal }) => {
    const agent = await getAgent(transport, input.agentId, signal);
    const fields: ApprovalPromptField[] = [
      { label: "Target Session ID", value: agent.agentId || input.agentId, kind: "exact" },
    ];
    if (agent.agentName) {
      fields.push({
        label: "Session Name",
        value: cleanOneLine(agent.agentName, "(unnamed)", MAX_AGENT_NAME_CHARS),
      });
    }
    fields.push({ label: "Warning", value: DESTRUCTIVE_DELETE_SESSION_WARNING });
    return preparedMutation({
      prompt: { actionLabel: "Delete Cosmos Cloud Session", fields },
      ambiguousNote: "the remote session may already have been deleted",
      dispatch: async (_freshSettings, opSignal) => {
        await deleteAgent(transport, input.agentId, opSignal);
        return { agentId: input.agentId, deleted: true };
      },
    });
  },
};

async function preparePinOrUnpin(
  input: Extract<SessionOpsMutationInput, { readonly action: "pin" | "unpin" }>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedCosmosMutation<SessionOpsMutationResult>> {
  let targetName: string | undefined;
  try {
    const agent = await getAgent(transport, input.agentId, signal);
    targetName = agent.agentName || undefined;
  } catch (err) {
    if (signal.aborted) throw err;
  }
  const fields: ApprovalPromptField[] = [
    { label: "Target Session ID", value: input.agentId, kind: "exact" },
  ];
  if (targetName) fields.push({ label: "Session Name", value: targetName });
  const isPin = input.action === "pin";
  return {
    prompt: { actionLabel: isPin ? "Pin Cosmos Session" : "Unpin Cosmos Session", fields },
    ambiguousNote: "the remote state may already have changed",
    dispatch: async (_freshSettings, opSignal) => {
      if (isPin) {
        await pinSession(transport, input.agentId, opSignal);
        return { action: "pin", agentId: input.agentId, pinned: true };
      }
      await unpinSession(transport, input.agentId, opSignal);
      return { action: "unpin", agentId: input.agentId, pinned: false };
    },
  };
}

function prepareTagOp(
  input: Extract<SessionOpsMutationInput, { readonly action: "set_tag" | "delete_tag" }>,
  transport: CosmosTransport,
): PreparedCosmosMutation<SessionOpsMutationResult> {
  const key = validateSingleLineInput(input.key, "key", {
    required: true,
    maxLength: MAX_METADATA_FIELD_CHARS,
  });
  const isDelete = input.action === "delete_tag";
  const value = isDelete
    ? ""
    : validateSingleLineInput(input.value, "value", {
        required: true,
        maxLength: MAX_METADATA_FIELD_CHARS,
      });
  const fields: ApprovalPromptField[] = [
    { label: "Target Session ID", value: input.agentId, kind: "exact" },
    { label: "Tag Key", value: key, kind: "exact" },
  ];
  if (!isDelete) fields.push({ label: "Tag Value", value, kind: "exact" });
  return {
    prompt: {
      actionLabel: isDelete ? "Delete Cosmos Session Tag" : "Set Cosmos Session Tag",
      fields,
    },
    ambiguousNote: "the remote tag update may already have taken effect",
    dispatch: async (_freshSettings, opSignal) => {
      const updated = await updateSessionTag(transport, {
        agentId: input.agentId,
        key,
        value,
        delete: isDelete,
        signal: opSignal,
      });
      return isDelete
        ? { action: "delete_tag", updated, key }
        : { action: "set_tag", updated, key, value };
    },
  };
}

function prepareRefreshGitCredentials(
  input: Extract<SessionOpsMutationInput, { readonly action: "refresh_git_credentials" }>,
  transport: CosmosTransport,
): PreparedCosmosMutation<SessionOpsMutationResult> {
  const hasAgent = input.agentId !== undefined;
  const hasDaemon = input.daemonVmId !== undefined;
  if (hasAgent === hasDaemon) {
    throw new Error("Invalid target: specify exactly one of agentId or daemonVmId.");
  }
  const fields: ApprovalPromptField[] = [
    input.agentId !== undefined
      ? { label: "Target Session ID", value: input.agentId, kind: "exact" }
      : { label: "Target Daemon VM ID", value: input.daemonVmId ?? "", kind: "exact" },
    { label: "Host", value: "github.com", kind: "exact" },
  ];
  if (input.owner) fields.push({ label: "Owner", value: input.owner, kind: "exact" });
  if (input.skipCache !== undefined)
    fields.push({ label: "Skip Cache", value: String(input.skipCache) });
  if (input.requestId) fields.push({ label: "Request ID", value: input.requestId, kind: "exact" });
  return {
    prompt: { actionLabel: "Refresh Cosmos Git Credentials", fields },
    ambiguousNote: "the remote credential refresh may already have been requested",
    dispatch: async (_freshSettings, opSignal) => {
      const response = await refreshGitCredentials(transport, {
        ...(input.agentId !== undefined
          ? { agentId: input.agentId }
          : { daemonVmId: input.daemonVmId }),
        owner: input.owner,
        skipCache: input.skipCache,
        requestId: input.requestId,
        signal: opSignal,
      });
      return {
        action: "refresh_git_credentials",
        ...(input.agentId !== undefined
          ? { agentId: input.agentId }
          : { daemonVmId: input.daemonVmId }),
        owner: input.owner,
        skipCache: input.skipCache,
        response,
      };
    },
  };
}

/** Shared mutation spec for session operations (`pin`, `unpin`, `set_model`, tags, MCP server requests, git credential refresh). */
export const sessionOpsMutationSpec: CosmosMutationSpec<
  SessionOpsMutationInput,
  SessionOpsMutationResult
> = {
  channel: "shared",
  actionLabel: "Cosmos Session Operation",
  prepare: async ({ input, transport, signal }) => {
    if (input.action === "pin" || input.action === "unpin") {
      return preparedMutation(await preparePinOrUnpin(input, transport, signal));
    }
    if (input.action === "set_model") {
      return preparedMutation({
        prompt: {
          actionLabel: "Set Cosmos Session Model",
          fields: [
            { label: "Target Session ID", value: input.agentId, kind: "exact" },
            { label: "Model", value: input.model, kind: "exact" },
          ],
        },
        ambiguousNote: "the remote model change may already have taken effect",
        dispatch: async (_freshSettings, opSignal) => {
          await updateSessionConfig(transport, {
            agentId: input.agentId,
            model: input.model,
            signal: opSignal,
          });
          return { action: "set_model", agentId: input.agentId, model: input.model };
        },
      });
    }
    if (input.action === "set_tag" || input.action === "delete_tag") {
      return preparedMutation(prepareTagOp(input, transport));
    }
    if (input.action === "request_mcp_server") {
      const fields: ApprovalPromptField[] = [
        { label: "Target Session ID", value: input.agentId, kind: "exact" },
        { label: "MCP Config ID", value: input.mcpConfigId, kind: "exact" },
      ];
      if (input.requestId)
        fields.push({ label: "Request ID", value: input.requestId, kind: "exact" });
      return preparedMutation({
        prompt: { actionLabel: "Request Cosmos Session MCP Server", fields },
        ambiguousNote: "the remote request may already have been queued",
        dispatch: async (_freshSettings, opSignal) => {
          const response = await requestSessionMcpServer(transport, {
            agentId: input.agentId,
            mcpConfigId: input.mcpConfigId,
            requestId: input.requestId,
            signal: opSignal,
          });
          return {
            action: "request_mcp_server",
            agentId: input.agentId,
            mcpConfigId: input.mcpConfigId,
            response,
          };
        },
      });
    }
    return preparedMutation(prepareRefreshGitCredentials(input, transport));
  },
};
