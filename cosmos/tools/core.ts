/**
 * @module cosmos/tools/core
 * Core Cosmos LLM tool registrations (spaces, experts, sessions, residents),
 * Layer 2 `tool_call` guard factory, and Layer 3 `execute()` registration wiring.
 *
 * Layer boundary: delegates mutation prep/dispatch to `cosmos/mutations/*` and
 * binds ops/domain tool submodules; Layer 1 active-tool sync and Layer 2 hooks
 * are attached once in `cosmos/index.ts`.
 */

import { CosmosApiError, type CosmosTransport } from "../client-core.ts";
import {
  batchGetMessageCounts,
  getAgent,
  getMessages,
  listAgents,
  listWorkerSessions,
} from "../client/agents.ts";
import { getExpert, listExperts, listExpertsWithUsage } from "../client/experts.ts";
import { listSpaces } from "../client/org.ts";
import { getResident, listResidentSessions, listResidents } from "../client/residents.ts";
import {
  MAX_TRANSCRIPT_TOTAL_CHARS,
  UNTRUSTED_EXPERT_LABEL,
  UNTRUSTED_SPACE_LABEL,
  formatSessionTranscript,
} from "../format.ts";
import {
  checkCosmosToolCall,
  isCosmosToolName,
  requestOneShotApproval,
  type CosmosExtensionContextLike,
  type CosmosToolCallBlockResult,
  type CosmosToolCallEventLike,
} from "../guards.ts";
import {
  runExpertMutationSpec,
  sendMessageMutationSpec,
  startResidentMutationSpec,
  stopResidentMutationSpec,
  type RunExpertMutationInput,
  type RunExpertMutationResult,
} from "../mutations/core.ts";
import {
  formatFollowUpError,
  formatMutationError,
  renderActionApprovalPromptInput,
  type PreparedCosmosMutation,
} from "../mutations/types.ts";
import { pollAgentUntilSettled } from "../poller.ts";
import { loadCosmosSettings, type CosmosSettings } from "../settings.ts";
import { startCosmosSubagent } from "../subagent.ts";
import type { AttachedTurnLease } from "../turn-lock.ts";
import {
  ENRICHMENT_LIMITS,
  MAX_AGENT_NAME_CHARS,
  MAX_LIST_LIMIT,
  MAX_POLL_TIMEOUT_SECONDS,
  MIN_POLL_TIMEOUT_SECONDS,
  SINGLE_LINE_SCHEMA_PATTERN,
  asParamsRecord,
  budgetedFramedPayload,
  budgetedItemPayload,
  budgetedListPayload,
  capArrayByBudget,
  clampInteger,
  cleanId,
  cleanMetadata,
  cleanNextPageTokenField,
  combineSignals,
  detailExpert,
  formatErrorMessage,
  makeErrorResult,
  makeJsonResult,
  neutralizeText,
  readOptionalBoolean,
  readOptionalString,
  resolveRuntimeHelpers,
  resolveSpaceFilter,
  runBoundedConcurrency,
  singleLineIdSchema,
  summarizeExpert,
  summarizeResident,
  summarizeSession,
  summarizeSpace,
  trySaveAttachment,
  validateAgentName,
  validateOptionalId,
  validateOptionalMessage,
  validateRequiredId,
  validateRequiredMessage,
  validateRoutingTarget,
  type CosmosDefaultTransportFactory,
  type CosmosMutatingToolRegistrar,
  type CosmosMutatingToolSpec,
  type CosmosReadToolRegistrar,
  type CosmosToolDefinitionLike,
  type CosmosToolResult,
  type CosmosToolUpdatePayload,
  type CosmosToolsApiLike,
  type CosmosToolsRuntime,
  type SummarizeResidentExtra,
} from "../tools-shared.ts";
import {
  isRecord,
  type CosmosAgent,
  type CosmosAgentStatus,
  type CosmosApprovalPrompt,
  type CosmosExpert,
  type CosmosPollResult,
} from "../types.ts";
import {
  clearCosmosWorkingMessage,
  setCosmosWorkingMessage,
  type CosmosUxContextLike,
} from "../ux.ts";
import { registerCosmosAutomationTools } from "./automation.ts";
import { registerCosmosDestructiveTools } from "./destructive.ts";
import { registerCosmosEnvNetTools } from "./env-net.ts";
import { registerCosmosExpertsResidentsTools } from "./experts-residents.ts";
import { registerCosmosOpsTools, type FinishCreatedSessionInput } from "./ops.ts";
import { registerCosmosOrgTools } from "./org.ts";
import { registerCosmosVfsKbTools } from "./vfs-kb.ts";

function matchesExpertQuery(expert: CosmosExpert, normalizedQuery: string): boolean {
  if (!normalizedQuery) return true;
  const haystacks = [
    expert.expertId,
    expert.slug ?? "",
    expert.config?.name ?? "",
    expert.config?.description ?? "",
  ];
  return haystacks.some((item) => item.toLowerCase().includes(normalizedQuery));
}

/**
 * Builds a `tool_call` hook handler enforcing Layer 2 gating with freshly loaded
 * settings on every Cosmos tool invocation.
 */
export function createCosmosToolCallGuard(
  runtime: Pick<CosmosToolsRuntime, "loadSettings"> = {},
): (
  event: CosmosToolCallEventLike,
  ctx: CosmosExtensionContextLike | undefined,
) => CosmosToolCallBlockResult {
  return (event, ctx) => {
    if (!isCosmosToolName(event.toolName)) return undefined;
    const settings = (
      runtime.loadSettings ? runtime.loadSettings(ctx) : loadCosmosSettings({ cwd: ctx?.cwd })
    ).settings;
    return checkCosmosToolCall(event.toolName, ctx, settings);
  };
}

interface FinishTurnOptions {
  transport: CosmosTransport;
  agentId: string;
  initialStatus: CosmosAgentStatus;
  previousMessageIds: Set<string>;
  shouldWait: boolean;
  pollTimeoutSeconds: number;
  settings: CosmosSettings;
  pollSignal: AbortSignal | undefined;
  onUpdate: ((partial: CosmosToolUpdatePayload) => void) | undefined;
  ctx?: CosmosUxContextLike;
  extraFields?: Record<string, unknown>;
  onPollSettled?: (pollResult: CosmosPollResult) => Record<string, unknown> | void;
}

async function finishTurn(opts: FinishTurnOptions): Promise<CosmosToolResult> {
  const baseExtra = opts.extraFields ?? {};
  const displayAgentId = cleanId(opts.agentId) ?? "unknown";
  if (!opts.shouldWait) {
    return makeJsonResult({
      agentId: displayAgentId,
      ...baseExtra,
      status: opts.initialStatus,
      settled: false,
      timedOut: false,
      aborted: false,
      unknownStateCutoff: false,
      transcript: "",
      truncatedCount: 0,
      totalTruncated: false,
    });
  }
  const pollCtx = opts.ctx;
  setCosmosWorkingMessage(pollCtx, `Cosmos: polling ${displayAgentId}…`);
  try {
    const pollResult = await pollAgentUntilSettled({
      transport: opts.transport,
      agentId: opts.agentId,
      previousMessageIds: opts.previousMessageIds,
      pollIntervalMs: opts.settings.pollIntervalSeconds * 1000,
      timeoutMs: opts.pollTimeoutSeconds * 1000,
      signal: opts.pollSignal,
      messageLimit: opts.settings.defaultListLimit,
      onProgress: (event) => {
        setCosmosWorkingMessage(pollCtx, `Cosmos ${displayAgentId}: ${event.status}`);
        opts.onUpdate?.({
          content: [{ type: "text", text: `Cosmos session ${displayAgentId}: ${event.status}` }],
          details: { agentId: displayAgentId, status: event.status, ...baseExtra },
        });
      },
    });
    const settledExtra = opts.onPollSettled?.(pollResult) ?? {};
    const formatted = formatSessionTranscript(pollResult.newMessages, {
      maxMessages: opts.settings.defaultListLimit,
      maxCharsPerBlock: opts.settings.transcriptMaxCharsPerBlock,
      forceTotalTruncated: pollResult.newMessagesTruncated,
    });
    const vmStatus = cleanMetadata(pollResult.vmStatus);
    const vmErrorMessage = cleanMetadata(pollResult.vmErrorMessage);
    return makeJsonResult({
      agentId: displayAgentId,
      ...baseExtra,
      ...settledExtra,
      status: pollResult.status,
      settled: pollResult.settled,
      timedOut: pollResult.timedOut,
      aborted: pollResult.aborted,
      unknownStateCutoff: pollResult.unknownStateCutoff,
      ...(vmStatus ? { vmStatus } : {}),
      ...(vmErrorMessage ? { vmErrorMessage } : {}),
      transcript: formatted.formatted,
      truncatedCount: formatted.truncatedCount,
      totalTruncated: formatted.totalTruncated,
    });
  } catch (err) {
    return makeJsonResult({
      agentId: displayAgentId,
      ...baseExtra,
      status: "UNKNOWN",
      settled: false,
      timedOut: false,
      aborted: Boolean(opts.pollSignal?.aborted),
      unknownStateCutoff: false,
      transcript: "",
      truncatedCount: 0,
      totalTruncated: false,
      pollError: formatErrorMessage(err),
    });
  } finally {
    clearCosmosWorkingMessage(pollCtx);
  }
}

function createFinishCreatedSession<TSchema, TObject extends TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  runtime: CosmosToolsRuntime,
): (input: FinishCreatedSessionInput) => Promise<CosmosToolResult> {
  return async (input) => {
    const displayAgentId = cleanId(input.agentId) ?? "unknown";
    const displayAgentName = cleanMetadata(input.agentName) ?? "";
    input.onUpdate?.({
      content: [{ type: "text", text: `Launched Cosmos session ${displayAgentId}` }],
      details: { agentId: displayAgentId, agentName: displayAgentName },
    });
    if (input.pollSignal?.aborted) {
      return makeJsonResult({
        agentId: displayAgentId,
        agentName: displayAgentName,
        status: input.initialStatus ?? "STARTING",
        settled: false,
        timedOut: false,
        aborted: true,
        unknownStateCutoff: false,
        transcript: "",
        truncatedCount: 0,
        totalTruncated: false,
        attached: false,
      });
    }
    const baseAttachment = {
      agentId: input.agentId,
      agentName: input.agentName || undefined,
      ...(input.expertId ? { expertId: input.expertId } : {}),
      ...(input.expertName ? { expertName: input.expertName } : {}),
      ...(input.spaceId ? { spaceId: input.spaceId } : {}),
      ...(input.model ? { model: input.model } : {}),
    };
    let attached = false;
    let attachError: string | undefined;
    if (input.attach) {
      const attachRes = trySaveAttachment(
        pi,
        {
          version: 1,
          action: "attach",
          ...baseAttachment,
          lastStatus: input.initialStatus ?? "STARTING",
          updatedAt: new Date().toISOString(),
        },
        runtime.onAttachment,
      );
      attached = attachRes.saved;
      attachError = attachRes.error;
    }
    let turnLease: AttachedTurnLease | undefined;
    if (input.attach && attached && input.shouldWait) {
      turnLease =
        runtime.turnLock.tryAcquire(input.agentId, runtime.getLifecycleSignal()) ?? undefined;
      if (!turnLease) {
        return makeJsonResult({
          agentId: displayAgentId,
          agentName: displayAgentName,
          status: input.initialStatus ?? "STARTING",
          settled: false,
          timedOut: false,
          aborted: false,
          unknownStateCutoff: false,
          transcript: "",
          truncatedCount: 0,
          totalTruncated: false,
          attached: true,
          ...(attachError ? { attachError } : {}),
          pollError: "Attached session turn lock is busy; skipped polling.",
        });
      }
    }
    const pollSignal = turnLease
      ? (combineSignals(turnLease.signal, input.pollSignal) ?? turnLease.signal)
      : input.pollSignal;
    try {
      return await finishTurn({
        transport: input.transport,
        agentId: input.agentId,
        initialStatus: input.initialStatus ?? "STARTING",
        previousMessageIds: new Set<string>(),
        shouldWait: input.shouldWait,
        pollTimeoutSeconds: input.pollTimeoutSeconds,
        settings: input.settings,
        pollSignal,
        onUpdate: input.onUpdate,
        ctx: input.ctx ?? runtime.getOwnerContext?.(),
        extraFields: {
          agentName: displayAgentName,
          attached,
          ...(attachError ? { attachError } : {}),
        },
        onPollSettled: (pollResult) => {
          const isCurrent = turnLease ? turnLease.isCurrent() : true;
          if (!attached || !isCurrent || pollSignal?.aborted || pollResult.aborted)
            return undefined;
          const newestMessageId = pollResult.messages.at(-1)?.id;
          const syncRes = trySaveAttachment(
            pi,
            {
              version: 1,
              action: "sync",
              agentId: input.agentId,
              lastStatus: pollResult.status,
              ...(newestMessageId ? { lastMessageId: newestMessageId } : {}),
              updatedAt: new Date().toISOString(),
            },
            runtime.onAttachment,
          );
          return syncRes.error && !attachError ? { attachError: syncRes.error } : undefined;
        },
      });
    } finally {
      turnLease?.release();
    }
  };
}

async function executePreparedMutation<TResult, TApplied>(
  prepared: PreparedCosmosMutation<TResult, TApplied>,
  actionLabel: string,
  freshSettings: CosmosSettings,
  opSignal: AbortSignal,
): Promise<
  | { readonly ok: true; readonly result: TResult }
  | { readonly ok: false; readonly error: CosmosToolResult }
> {
  let dispatched:
    | { readonly hasFollowUp: false; readonly value: TResult }
    | {
        readonly hasFollowUp: true;
        readonly value: TApplied;
        readonly afterApplied: (
          applied: TApplied,
          settings: CosmosSettings,
          signal: AbortSignal,
        ) => Promise<TResult>;
      };
  try {
    dispatched = prepared.afterApplied
      ? {
          hasFollowUp: true,
          value: await prepared.dispatch(freshSettings, opSignal),
          afterApplied: prepared.afterApplied,
        }
      : { hasFollowUp: false, value: await prepared.dispatch(freshSettings, opSignal) };
  } catch (err) {
    return {
      ok: false,
      error: makeErrorResult(formatMutationError(err, actionLabel, prepared.ambiguousNote)),
    };
  }
  if (!dispatched.hasFollowUp) return { ok: true, result: dispatched.value };
  try {
    return {
      ok: true,
      result: await dispatched.afterApplied(dispatched.value, freshSettings, opSignal),
    };
  } catch (err) {
    return { ok: false, error: makeErrorResult(formatFollowUpError(err, actionLabel)) };
  }
}

function createReadToolRegistrar<TSchema, TObject extends TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  loadSettings: (ctx?: CosmosExtensionContextLike) => CosmosSettings,
  getTransport: (
    ctx: CosmosExtensionContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>,
  onRegistered?: (definition: CosmosToolDefinitionLike<TObject>) => void,
): CosmosReadToolRegistrar<TObject> {
  return (spec) => {
    const definition: CosmosToolDefinitionLike<TObject> = {
      name: spec.name,
      label: spec.label,
      description: spec.description,
      parameters: spec.parameters,
      approval: "read",
      defaultInactive: true,
      loadMode: "discoverable",
      execute: async (_toolCallId, rawParams, signal, _onUpdate, ctx) => {
        if (signal?.aborted) return makeErrorResult(`${spec.name} cancelled (signal aborted).`);
        try {
          const settings = loadSettings(ctx);
          const block = checkCosmosToolCall(spec.name, ctx, settings);
          if (block) return makeErrorResult(block.reason);
          const transport = await getTransport(ctx, settings);
          const result = await spec.handler({
            params: asParamsRecord(rawParams),
            signal,
            ctx,
            settings,
            transport,
          });
          return makeJsonResult(result);
        } catch (err) {
          return makeErrorResult(formatErrorMessage(err));
        }
      },
    };
    pi.registerTool(definition);
    onRegistered?.(definition);
  };
}

const ATTACHED_TURN_BUSY_MESSAGE =
  "Cannot send message to attached Cosmos session while another turn is already in flight.";

function isTargetingAttached(
  targetAgentId: string | undefined,
  runtime: CosmosToolsRuntime,
): targetAgentId is string {
  return targetAgentId !== undefined && runtime.getAttachment?.()?.agentId === targetAgentId;
}

async function executeMutatingTool<TObject, TInput, TResult, TApplied>(args: {
  tool: CosmosMutatingToolSpec<TObject, TInput, TResult, TApplied>;
  rawParams: unknown;
  signal: AbortSignal | undefined;
  onUpdate: ((partial: CosmosToolUpdatePayload) => void) | undefined;
  ctx: CosmosExtensionContextLike;
  runtime: CosmosToolsRuntime;
  loadSettings: (ctx?: CosmosExtensionContextLike) => CosmosSettings;
  getTransport: (
    ctx: CosmosExtensionContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>;
}): Promise<CosmosToolResult> {
  const { tool, rawParams, signal, onUpdate, ctx, runtime, loadSettings, getTransport } = args;
  const lifecycleSignal = runtime.getLifecycleSignal();
  const opSignal = combineSignals(signal, lifecycleSignal) ?? lifecycleSignal;
  const onProgress = onUpdate
    ? (message: string) => {
        const cleaned = neutralizeText(message);
        onUpdate({ content: [{ type: "text", text: cleaned }], details: { status: cleaned } });
      }
    : undefined;
  let turnLease: AttachedTurnLease | undefined;
  let execSignal: AbortSignal = opSignal;
  const ensureAttachedTurnLock = (agentId: string) => {
    if (!turnLease && isTargetingAttached(agentId, runtime)) {
      const acquired = runtime.turnLock.tryAcquire(agentId, lifecycleSignal);
      if (!acquired) return { ok: false as const, reason: ATTACHED_TURN_BUSY_MESSAGE };
      turnLease = acquired;
      execSignal = combineSignals(acquired.signal, signal) ?? acquired.signal;
      return { ok: true as const, signal: execSignal };
    }
    if (turnLease && !turnLease.isCurrent()) {
      return { ok: false as const, reason: "Attached session changed before dispatch." };
    }
    return { ok: true as const, signal: execSignal };
  };
  let transport: CosmosTransport;
  let input: TInput;
  let targetAgentId: string | undefined;
  let prepared: PreparedCosmosMutation<TResult, TApplied>;
  let builtPrompt: CosmosApprovalPrompt;
  try {
    const settings = loadSettings(ctx);
    const initialBlock = checkCosmosToolCall(tool.name, ctx, settings);
    if (initialBlock) return makeErrorResult(initialBlock.reason);
    if (opSignal.aborted) return makeErrorResult(`${tool.name} cancelled (signal aborted).`);
    transport = await getTransport(ctx, settings);
    input = await tool.parseInput({
      params: asParamsRecord(rawParams),
      signal: opSignal,
      onUpdate,
      ctx,
      settings,
      transport,
      ensureAttachedTurnLock,
    });
    targetAgentId = tool.attachedTurnTarget?.(input);
    if (isTargetingAttached(targetAgentId, runtime) && runtime.turnLock.isInFlight()) {
      return makeErrorResult(ATTACHED_TURN_BUSY_MESSAGE);
    }
    const outcome = await tool.spec.prepare({
      input,
      transport,
      settings,
      signal: opSignal,
      onProgress,
    });
    if (!outcome.ok) return makeErrorResult(outcome.reason);
    prepared = outcome.prepared;
    builtPrompt = renderActionApprovalPromptInput(prepared.prompt);
  } catch (err) {
    return makeErrorResult(formatErrorMessage(err));
  }
  const approval = await requestOneShotApproval(ctx, builtPrompt, opSignal);
  if (!approval.approved) return makeErrorResult(approval.reason);
  let freshSettings: CosmosSettings;
  try {
    freshSettings = loadSettings(ctx);
  } catch (err) {
    return makeErrorResult(formatErrorMessage(err));
  }
  const recheckBlock = checkCosmosToolCall(tool.name, ctx, freshSettings);
  if (recheckBlock) return makeErrorResult(recheckBlock.reason);
  if (opSignal.aborted) {
    return makeErrorResult(
      `${tool.name} cancelled (session changed or signal aborted during approval).`,
    );
  }
  try {
    if (targetAgentId) {
      const gate = ensureAttachedTurnLock(targetAgentId);
      if (!gate.ok) return makeErrorResult(gate.reason);
    }
    const executed = await executePreparedMutation(
      prepared,
      tool.spec.actionLabel,
      freshSettings,
      execSignal,
    );
    if (!executed.ok) return executed.error;
    try {
      return await tool.presentResult({
        input,
        result: executed.result,
        ctx,
        settings: freshSettings,
        transport,
        signal: execSignal,
        onUpdate,
      });
    } catch (err) {
      return makeErrorResult(formatFollowUpError(err, tool.spec.actionLabel));
    }
  } finally {
    turnLease?.release();
  }
}

function createMutatingToolRegistrar<TSchema, TObject extends TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  runtime: CosmosToolsRuntime,
  loadSettings: (ctx?: CosmosExtensionContextLike) => CosmosSettings,
  getTransport: (
    ctx: CosmosExtensionContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>,
): CosmosMutatingToolRegistrar<TObject> {
  return (tool) => {
    pi.registerTool({
      name: tool.name,
      label: tool.label,
      description: tool.description,
      parameters: tool.parameters,
      approval: "exec",
      defaultInactive: true,
      loadMode: "essential",
      execute: (_toolCallId, rawParams, signal, onUpdate, ctx) =>
        executeMutatingTool({
          tool,
          rawParams,
          signal,
          onUpdate,
          ctx,
          runtime,
          loadSettings,
          getTransport,
        }),
    });
  };
}

function registerListSpacesTool<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerReadTool: CosmosReadToolRegistrar<TObject>,
): void {
  registerReadTool({
    name: "cosmos_list_spaces",
    label: "Cosmos: List Spaces",
    description: "List available Augment Cosmos Spaces in the main session.",
    parameters: Type.Object({}, { additionalProperties: false }),
    handler: async ({ signal, transport }) => {
      const res = await listSpaces(transport, signal);
      return budgetedListPayload(
        {
          untrustedContentLabel: UNTRUSTED_SPACE_LABEL,
          ...(res.unavailable ? { unavailable: true } : {}),
        },
        "spaces",
        res.spaces,
        (space, remaining) => summarizeSpace(space, remaining),
      );
    },
  });
}

function registerListExpertsTool<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerReadTool: CosmosReadToolRegistrar<TObject>,
): void {
  registerReadTool({
    name: "cosmos_list_experts",
    label: "Cosmos: List Experts",
    description:
      "List Augment Cosmos Experts (optionally filtered by Space or search query). If omittedCount is present, rows were left out of this page to fit the output limit; nextPageToken skips them, so repeat the same page with a narrower query.",
    parameters: Type.Object(
      {
        spaceId: Type.Optional(singleLineIdSchema(Type, "Filter by Space ID.")),
        query: Type.Optional(
          Type.String({
            description:
              "Case-insensitive filter over name, slug, ID, or description (filters only the current page).",
          }),
        ),
        includeUsage: Type.Optional(
          Type.Boolean({ description: "Group Experts by usage sections." }),
        ),
        includeDeleted: Type.Optional(Type.Boolean({ description: "Include deleted Experts." })),
        pageToken: Type.Optional(
          Type.String({ description: "Pagination token from a previous response." }),
        ),
      },
      { additionalProperties: false },
    ),
    handler: async ({ params, signal, settings, transport }) => {
      const spaceId = resolveSpaceFilter(params.spaceId, settings);
      const query = (readOptionalString(params, "query") ?? "").trim().toLowerCase();
      const includeUsage = readOptionalBoolean(params, "includeUsage") === true;
      const includeDeleted = readOptionalBoolean(params, "includeDeleted");
      const pageToken = readOptionalString(params, "pageToken");
      if (includeUsage && includeDeleted === true) {
        throw new Error("Invalid arguments: includeUsage cannot be combined with includeDeleted.");
      }
      if (includeUsage && pageToken && pageToken.length > 0) {
        throw new Error("Invalid arguments: includeUsage cannot be combined with pageToken.");
      }
      if (includeUsage) {
        const usage = await listExpertsWithUsage(transport, { spaceId, signal });
        const usageItems = [
          ...usage.recentlyUsed.map((entry) => ({ entry, usageSection: "recentlyUsed" as const })),
          ...usage.popular.map((entry) => ({ entry, usageSection: "popular" as const })),
          ...usage.other.map((entry) => ({ entry, usageSection: "other" as const })),
        ].filter(({ entry }) => matchesExpertQuery(entry.expert, query));
        return budgetedListPayload(
          {},
          "experts",
          usageItems,
          ({ entry, usageSection }, remaining) =>
            summarizeExpert(entry.expert, remaining, {
              usageSection,
              lastUsedAt: entry.lastUsedAt,
              weeklyActiveUsers: entry.weeklyActiveUsers,
            }),
        );
      }
      const res = await listExperts(transport, { spaceId, includeDeleted, pageToken, signal });
      const filtered = res.experts.filter((expert) => matchesExpertQuery(expert, query));
      return budgetedListPayload(
        {
          ...cleanNextPageTokenField(res.nextPageToken),
          ...(res.totalCount !== undefined ? { totalCount: res.totalCount } : {}),
        },
        "experts",
        filtered,
        (expert, remaining) => summarizeExpert(expert, remaining),
      );
    },
  });
}

function registerGetExpertTool<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerReadTool: CosmosReadToolRegistrar<TObject>,
): void {
  registerReadTool({
    name: "cosmos_get_expert",
    label: "Cosmos: Get Expert",
    description:
      "Inspect an Augment Cosmos Expert's configuration and security posture. Omits systemPrompt unless includePrompt is true.",
    parameters: Type.Object(
      {
        expertId: singleLineIdSchema(Type, "Expert ID to inspect."),
        includePrompt: Type.Optional(
          Type.Boolean({
            description: "Include bounded, sanitized systemPrompt and userInstructions.",
          }),
        ),
      },
      { additionalProperties: false },
    ),
    handler: async ({ params, signal, settings, transport }) => {
      const expertId = validateRequiredId(params.expertId, "expertId");
      const includePrompt = readOptionalBoolean(params, "includePrompt") === true;
      const expert = await getExpert(transport, expertId, signal);
      const stub = {
        untrusted: true as const,
        untrustedContentLabel: UNTRUSTED_EXPERT_LABEL,
        expertId: neutralizeText(expert.expertId),
        truncated: true as const,
      };
      return budgetedItemPayload({}, "expert", stub, (remaining) =>
        detailExpert(expert, includePrompt, settings.transcriptMaxCharsPerBlock, remaining),
      );
    },
  });
}

function registerListSessionsTool<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerReadTool: CosmosReadToolRegistrar<TObject>,
): void {
  registerReadTool({
    name: "cosmos_list_sessions",
    label: "Cosmos: List Sessions",
    description: "List Augment Cosmos cloud sessions with optional filters and message counts.",
    parameters: Type.Object(
      {
        spaceId: Type.Optional(singleLineIdSchema(Type, "Filter by Space ID.")),
        expertId: Type.Optional(singleLineIdSchema(Type, "Filter by Expert ID.")),
        parentAgentId: Type.Optional(
          singleLineIdSchema(Type, "Filter by parent session agent ID."),
        ),
        searchQuery: Type.Optional(Type.String({ description: "Search query for session names." })),
        includeArchived: Type.Optional(Type.Boolean({ description: "Include archived sessions." })),
        includeShared: Type.Optional(Type.Boolean({ description: "Include shared sessions." })),
        limit: Type.Optional(
          Type.Number({
            minimum: 1,
            maximum: MAX_LIST_LIMIT,
            description: "Max sessions to return (1-100).",
          }),
        ),
        pageToken: Type.Optional(
          Type.String({ description: "Pagination token from a previous response." }),
        ),
        includeMessageCounts: Type.Optional(
          Type.Boolean({ description: "Fetch message counts for returned sessions." }),
        ),
      },
      { additionalProperties: false },
    ),
    handler: async ({ params, signal, settings, transport }) => {
      const spaceId = resolveSpaceFilter(params.spaceId, settings);
      const expertId = validateOptionalId(params.expertId, "expertId");
      const parentAgentId = validateOptionalId(params.parentAgentId, "parentAgentId");
      const searchQuery = readOptionalString(params, "searchQuery");
      const includeArchived = readOptionalBoolean(params, "includeArchived");
      const includeShared = readOptionalBoolean(params, "includeShared");
      const limit = clampInteger(
        params.limit,
        settings.defaultListLimit,
        1,
        MAX_LIST_LIMIT,
        "limit",
      );
      const pageToken = readOptionalString(params, "pageToken");
      const includeMessageCounts = readOptionalBoolean(params, "includeMessageCounts") === true;
      const res = await listAgents(transport, {
        spaceId,
        expertId,
        parentAgentId,
        searchQuery,
        includeArchived,
        includeShared,
        limit,
        pageToken,
        signal,
      });
      const counts =
        includeMessageCounts && res.agents.length > 0
          ? await batchGetMessageCounts(
              transport,
              res.agents.map((agent) => agent.agentId),
              signal,
            )
          : {};
      return budgetedListPayload(
        { hasMore: res.hasMore, ...cleanNextPageTokenField(res.nextPageToken) },
        "sessions",
        res.agents,
        (agent) => summarizeSession(agent, counts[agent.agentId]),
      );
    },
  });
}

function registerGetSessionTool<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerReadTool: CosmosReadToolRegistrar<TObject>,
): void {
  registerReadTool({
    name: "cosmos_get_session",
    label: "Cosmos: Get Session",
    description:
      "Read metadata and a bounded, untrusted-labeled transcript for an Augment Cosmos cloud session.",
    parameters: Type.Object(
      {
        agentId: singleLineIdSchema(Type, "Cloud session agent ID."),
        messageLimit: Type.Optional(
          Type.Number({
            minimum: 1,
            maximum: MAX_LIST_LIMIT,
            description: "Max recent messages to fetch (1-100).",
          }),
        ),
        includeThinking: Type.Optional(Type.Boolean({ description: "Include thinking blocks." })),
        includeToolBlocks: Type.Optional(
          Type.Boolean({ description: "Include tool_use/tool_result blocks (default true)." }),
        ),
        includeWorkers: Type.Optional(
          Type.Boolean({ description: "Include worker sub-sessions spawned by this session." }),
        ),
      },
      { additionalProperties: false },
    ),
    handler: async ({ params, signal, settings, transport }) => {
      const agentId = validateRequiredId(params.agentId, "agentId");
      const messageLimit = clampInteger(
        params.messageLimit,
        settings.defaultListLimit,
        1,
        MAX_LIST_LIMIT,
        "messageLimit",
      );
      const includeThinking = readOptionalBoolean(params, "includeThinking") === true;
      const includeToolBlocks = readOptionalBoolean(params, "includeToolBlocks") !== false;
      const includeWorkers = readOptionalBoolean(params, "includeWorkers") === true;
      const [agent, msgResult, workersResult] = await Promise.all([
        getAgent(transport, agentId, signal),
        getMessages(transport, { agentId, limit: messageLimit, signal }),
        includeWorkers
          ? listWorkerSessions(transport, agentId, { signal })
          : Promise.resolve(undefined),
      ]);
      const sessionSummary = summarizeSession(agent);
      const workerSummaries = workersResult?.workers.map((worker) => summarizeSession(worker));
      const workersBudget = workerSummaries
        ? Math.min(
            Math.floor(MAX_TRANSCRIPT_TOTAL_CHARS / 2),
            Math.max(0, MAX_TRANSCRIPT_TOTAL_CHARS - 2_000),
          )
        : 0;
      const cappedWorkers = workerSummaries
        ? capArrayByBudget(workerSummaries, workersBudget)
        : undefined;
      const workersFields = cappedWorkers
        ? {
            workers: cappedWorkers.items,
            workersTruncated: Boolean(workersResult?.truncated || cappedWorkers.omittedCount > 0),
            ...(cappedWorkers.omittedCount > 0
              ? { workersOmittedCount: cappedWorkers.omittedCount }
              : {}),
          }
        : {};
      const overhead = JSON.stringify({
        untrusted: true,
        session: sessionSummary,
        transcript: "",
        truncatedCount: 999999,
        totalTruncated: true,
        ...workersFields,
      }).length;
      return budgetedFramedPayload((budget) => {
        const transcriptMax = Math.max(0, Math.min(budget, MAX_TRANSCRIPT_TOTAL_CHARS - overhead));
        const formatted = formatSessionTranscript(msgResult.messages, {
          maxMessages: messageLimit,
          maxCharsPerBlock: Math.min(
            settings.transcriptMaxCharsPerBlock,
            Math.max(1, transcriptMax),
          ),
          maxTotalChars: transcriptMax,
          includeThinking,
          includeToolBlocks,
          forceTotalTruncated: msgResult.hasNext || msgResult.hasNewer,
        });
        return {
          session: sessionSummary,
          transcript: formatted.formatted,
          truncatedCount: formatted.truncatedCount,
          totalTruncated: formatted.totalTruncated,
          ...workersFields,
        };
      });
    },
  });
}

function registerListResidentsTool<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerReadTool: CosmosReadToolRegistrar<TObject>,
): void {
  registerReadTool({
    name: "cosmos_list_residents",
    label: "Cosmos: List Residents",
    description:
      "List Augment Cosmos Residents (returns unavailable: true when Residents are disabled on the tenant).",
    parameters: Type.Object(
      {
        spaceId: Type.Optional(singleLineIdSchema(Type, "Filter by Space ID.")),
        scope: Type.Optional(Type.Union([Type.Literal("TENANT"), Type.Literal("USER")])),
        includeDeleted: Type.Optional(Type.Boolean({ description: "Include deleted Residents." })),
        residentId: Type.Optional(singleLineIdSchema(Type, "Inspect a single Resident ID.")),
        includeSessions: Type.Optional(
          Type.Boolean({ description: "Include sessions for each Resident." }),
        ),
      },
      { additionalProperties: false },
    ),
    handler: async ({ params, signal, settings, transport }) => {
      const spaceId = resolveSpaceFilter(params.spaceId, settings);
      const rawScope = params.scope;
      if (rawScope !== undefined && rawScope !== "TENANT" && rawScope !== "USER") {
        throw new Error('Invalid scope: expected "TENANT" or "USER".');
      }
      const includeDeleted = readOptionalBoolean(params, "includeDeleted");
      const residentId = validateOptionalId(params.residentId, "residentId");
      const includeSessions = readOptionalBoolean(params, "includeSessions") === true;
      const listRes = residentId
        ? { residents: [await getResident(transport, residentId, signal)], unavailable: undefined }
        : await listResidents(transport, { spaceId, scope: rawScope, includeDeleted, signal });
      const extraByResidentId = new Map<string, SummarizeResidentExtra>();
      let sessionsEnrichmentOmittedCount = 0;
      if (includeSessions) {
        const enrichment = await runBoundedConcurrency(
          listRes.residents,
          ENRICHMENT_LIMITS,
          async (resident): Promise<{ residentId: string; extra: SummarizeResidentExtra }> => {
            try {
              const sessionsRes = await listResidentSessions(
                transport,
                resident.residentId,
                signal,
              );
              return {
                residentId: resident.residentId,
                extra: sessionsRes.unavailable
                  ? { sessionsUnavailable: true }
                  : { sessions: sessionsRes.sessions },
              };
            } catch (err) {
              if (!residentId && err instanceof CosmosApiError && err.status === 404) {
                return { residentId: resident.residentId, extra: { sessionsUnavailable: true } };
              }
              throw err;
            }
          },
        );
        sessionsEnrichmentOmittedCount = enrichment.omittedCount;
        for (const row of enrichment.results) {
          extraByResidentId.set(row.residentId, row.extra);
        }
      }
      return budgetedListPayload(
        {
          ...(listRes.unavailable ? { unavailable: true } : {}),
          ...(sessionsEnrichmentOmittedCount > 0
            ? { sessionsEnrichmentTruncated: true, sessionsEnrichmentOmittedCount }
            : {}),
        },
        "residents",
        listRes.residents,
        (resident, remaining) =>
          summarizeResident(
            resident,
            remaining,
            includeSessions ? extraByResidentId.get(resident.residentId) : undefined,
          ),
      );
    },
  });
}

interface RunExpertPresentArgs {
  input: RunExpertMutationInput;
  result: RunExpertMutationResult;
  ctx: CosmosExtensionContextLike;
  settings: CosmosSettings;
  transport: CosmosTransport;
  signal: AbortSignal;
  onUpdate: ((partial: CosmosToolUpdatePayload) => void) | undefined;
  runtime: CosmosToolsRuntime;
  finishCreatedSession: (input: FinishCreatedSessionInput) => Promise<CosmosToolResult>;
}

async function presentSubagentLaunchResult(
  args: RunExpertPresentArgs,
  resolvedAgentName: string,
  resolvedExpertName: string,
  resolvedModel: string | undefined,
): Promise<CosmosToolResult> {
  const {
    input,
    result,
    ctx,
    settings,
    transport,
    signal,
    onUpdate,
    runtime,
    finishCreatedSession,
  } = args;
  const agent: CosmosAgent = {
    agentId: result.created.agentId,
    agentName: resolvedAgentName,
    status: "STARTING",
    expertId: result.expert.expertId,
    spaceId: result.effectiveSpaceId,
    model: resolvedModel,
    daemonPoolId: input.routingTarget?.poolId ?? result.expert.config?.poolId,
    daemonId: input.routingTarget?.daemonVmId ?? result.expert.config?.daemonVmId,
  };
  if (signal.aborted) {
    return makeJsonResult({
      ...summarizeSession(agent),
      settled: false,
      timedOut: false,
      aborted: true,
      unknownStateCutoff: false,
      transcript: "",
      truncatedCount: 0,
      totalTruncated: false,
      attached: false,
    });
  }
  const res = await startCosmosSubagent({
    mode: "launch",
    agent,
    expertName: result.expert.config?.name,
    transport,
    settings,
    hasInitialMessage: true,
    getOwnerContext: runtime.getOwnerContext ?? (() => ctx),
    getSessionEpoch: runtime.getSessionEpoch ?? (() => 0),
    getLifecycleSignal: runtime.getLifecycleSignal,
    tracker: runtime.subagentTracker,
  });
  if (res.supported) {
    return makeJsonResult({
      ...summarizeSession(agent),
      subagentId: res.started.id,
      subagentUri: `agent://${res.started.id}`,
      jobId: res.started.jobId,
    });
  }
  if (res.sessionChanged) {
    return makeJsonResult({
      ...summarizeSession(agent),
      settled: false,
      timedOut: false,
      aborted: true,
      unknownStateCutoff: false,
      transcript: "",
      truncatedCount: 0,
      totalTruncated: false,
      attached: false,
      subagentFallback: true,
      subagentFallbackReason: res.reason,
    });
  }
  const fallbackResult = await finishCreatedSession({
    transport,
    agentId: result.created.agentId,
    agentName: resolvedAgentName,
    initialStatus: agent.status,
    expertId: result.expert.expertId,
    expertName: resolvedExpertName,
    spaceId: result.effectiveSpaceId,
    model: resolvedModel,
    attach: false,
    shouldWait: false,
    pollTimeoutSeconds: input.pollTimeoutSeconds,
    settings,
    pollSignal: signal,
    onUpdate,
    ctx,
  });
  const fallbackDetails = isRecord(fallbackResult.details) ? fallbackResult.details : {};
  return makeJsonResult({
    ...summarizeSession(agent),
    ...fallbackDetails,
    subagentFallback: true,
    subagentFallbackReason: res.reason,
  });
}

async function presentRunExpertResult(args: RunExpertPresentArgs): Promise<CosmosToolResult> {
  const { input, result, ctx, settings, transport, signal, onUpdate, finishCreatedSession } = args;
  const resolvedAgentName = result.created.agentName || input.agentName || "";
  const resolvedExpertName =
    result.expert.config?.name || result.expert.slug || result.expert.expertId;
  const resolvedModel = result.expert.config?.sessionConfig?.model || undefined;
  if (input.asSubagent) {
    return presentSubagentLaunchResult(args, resolvedAgentName, resolvedExpertName, resolvedModel);
  }
  return finishCreatedSession({
    transport,
    agentId: result.created.agentId,
    agentName: resolvedAgentName,
    expertId: result.expert.expertId,
    expertName: resolvedExpertName,
    spaceId: result.effectiveSpaceId,
    model: resolvedModel,
    attach: input.attach,
    shouldWait: input.wait ?? settings.defaultWaitForCompletion,
    pollTimeoutSeconds: input.pollTimeoutSeconds,
    settings,
    pollSignal: signal,
    onUpdate,
    ctx,
  });
}

function registerRunExpertTool<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerMutatingTool: CosmosMutatingToolRegistrar<TObject>,
  runtime: CosmosToolsRuntime,
  finishCreatedSession: (input: FinishCreatedSessionInput) => Promise<CosmosToolResult>,
): void {
  const agentNameSchema = Type.String({
    minLength: 1,
    maxLength: MAX_AGENT_NAME_CHARS,
    pattern: SINGLE_LINE_SCHEMA_PATTERN,
    description:
      "Optional display name for the new cloud session (single-line printable, max 120 chars).",
  });
  const routingTargetSchema = Type.Union([
    Type.Object(
      { poolId: singleLineIdSchema(Type, "Target daemon pool ID.") },
      { additionalProperties: false },
    ),
    Type.Object(
      { daemonVmId: singleLineIdSchema(Type, "Target daemon VM ID.") },
      { additionalProperties: false },
    ),
  ]);
  registerMutatingTool({
    name: "cosmos_run_expert",
    label: "Cosmos: Run Expert",
    description:
      "Launch a new Augment Cosmos cloud Expert session (requires interactive TUI one-shot approval).",
    parameters: Type.Object(
      {
        expertId: singleLineIdSchema(Type, "Expert ID to launch."),
        message: Type.String({
          minLength: 1,
          description: "Initial message sent to the new cloud session.",
        }),
        agentName: Type.Optional(agentNameSchema),
        spaceId: Type.Optional(
          singleLineIdSchema(Type, "Optional Space ID (Expert pinned Space takes precedence)."),
        ),
        routingTarget: Type.Optional(routingTargetSchema),
        wait: Type.Optional(
          Type.Boolean({ description: "Wait and poll until the first turn settles." }),
        ),
        pollTimeoutSeconds: Type.Optional(
          Type.Number({ minimum: MIN_POLL_TIMEOUT_SECONDS, maximum: MAX_POLL_TIMEOUT_SECONDS }),
        ),
        attach: Type.Optional(
          Type.Boolean({ description: "Attach the launched session to this OMP branch." }),
        ),
        asSubagent: Type.Optional(
          Type.Boolean({
            description:
              "Run the launched session as an OMP agent:// subagent (cannot combine with attach: true or explicit wait: true).",
          }),
        ),
      },
      { additionalProperties: false },
    ),
    spec: runExpertMutationSpec,
    parseInput: ({ params, settings }) => {
      const attach = readOptionalBoolean(params, "attach") === true;
      const asSubagent = readOptionalBoolean(params, "asSubagent") === true;
      const wait = readOptionalBoolean(params, "wait");
      if (asSubagent && (attach || wait === true)) {
        throw new Error(
          "Invalid arguments: asSubagent cannot be combined with attach: true or explicit wait: true.",
        );
      }
      return {
        expertId: validateRequiredId(params.expertId, "expertId"),
        message: validateRequiredMessage(params.message),
        agentName: validateAgentName(params.agentName),
        spaceId: resolveSpaceFilter(params.spaceId, settings),
        routingTarget: validateRoutingTarget(params.routingTarget),
        wait,
        pollTimeoutSeconds: clampInteger(
          params.pollTimeoutSeconds,
          settings.pollTimeoutSeconds,
          MIN_POLL_TIMEOUT_SECONDS,
          MAX_POLL_TIMEOUT_SECONDS,
          "pollTimeoutSeconds",
        ),
        attach,
        asSubagent,
      };
    },
    presentResult: (args) => presentRunExpertResult({ ...args, runtime, finishCreatedSession }),
  });
}

function registerSendMessageTool<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerMutatingTool: CosmosMutatingToolRegistrar<TObject>,
): void {
  registerMutatingTool({
    name: "cosmos_send_message",
    label: "Cosmos: Send Message",
    description:
      "Send a follow-up message to an existing Augment Cosmos cloud session (requires interactive TUI one-shot approval).",
    parameters: Type.Object(
      {
        agentId: singleLineIdSchema(Type, "Target cloud session agent ID."),
        message: Type.String({
          minLength: 1,
          description: "Message text to send to the cloud session.",
        }),
        wait: Type.Optional(Type.Boolean({ description: "Wait and poll until the turn settles." })),
        pollTimeoutSeconds: Type.Optional(
          Type.Number({ minimum: MIN_POLL_TIMEOUT_SECONDS, maximum: MAX_POLL_TIMEOUT_SECONDS }),
        ),
      },
      { additionalProperties: false },
    ),
    spec: sendMessageMutationSpec,
    attachedTurnTarget: (input) => input.agentId,
    parseInput: ({ params, settings, ensureAttachedTurnLock }) => {
      const agentId = validateRequiredId(params.agentId, "agentId");
      return {
        agentId,
        message: validateRequiredMessage(params.message),
        wait: readOptionalBoolean(params, "wait"),
        pollTimeoutSeconds: clampInteger(
          params.pollTimeoutSeconds,
          settings.pollTimeoutSeconds,
          MIN_POLL_TIMEOUT_SECONDS,
          MAX_POLL_TIMEOUT_SECONDS,
          "pollTimeoutSeconds",
        ),
        beforeSend: () => ensureAttachedTurnLock(agentId),
      };
    },
    presentResult: ({ input, result, ctx, settings, transport, signal, onUpdate }) =>
      finishTurn({
        transport,
        agentId: input.agentId,
        initialStatus: result.agent.status,
        previousMessageIds: result.previousMessageIds,
        shouldWait: result.shouldWait,
        pollTimeoutSeconds: input.pollTimeoutSeconds,
        settings,
        pollSignal: signal,
        onUpdate,
        ctx,
      }),
  });
}

function registerResidentLifecycleTools<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerMutatingTool: CosmosMutatingToolRegistrar<TObject>,
): void {
  registerMutatingTool({
    name: "cosmos_start_resident",
    label: "Cosmos: Start Resident",
    description:
      "Start an Augment Cosmos Resident (opt-in; requires enableResidentLifecycleTools and interactive TUI one-shot approval).",
    parameters: Type.Object(
      {
        residentId: singleLineIdSchema(Type, "Resident ID to start."),
        initialMessage: Type.Optional(
          Type.String({ description: "Optional initial message overriding the Resident default." }),
        ),
      },
      { additionalProperties: false },
    ),
    spec: startResidentMutationSpec,
    parseInput: ({ params }) => ({
      residentId: validateRequiredId(params.residentId, "residentId"),
      initialMessage: validateOptionalMessage(params.initialMessage),
    }),
    presentResult: ({ result }) =>
      makeJsonResult({
        resident: summarizeResident(result.resident),
        ...(result.agent ? { agent: summarizeSession(result.agent) } : {}),
      }),
  });

  registerMutatingTool({
    name: "cosmos_stop_resident",
    label: "Cosmos: Stop Resident",
    description:
      "Stop an Augment Cosmos Resident (opt-in; requires enableResidentLifecycleTools and interactive TUI one-shot approval).",
    parameters: Type.Object(
      { residentId: singleLineIdSchema(Type, "Resident ID to stop.") },
      { additionalProperties: false },
    ),
    spec: stopResidentMutationSpec,
    parseInput: ({ params }) => ({
      residentId: validateRequiredId(params.residentId, "residentId"),
    }),
    presentResult: ({ result }) => makeJsonResult({ resident: summarizeResident(result.resident) }),
  });
}

/**
 * Registers all read-only and mutating Cosmos tools with Layer 1
 * `defaultInactive`/`loadMode` metadata and Layer 3 `execute()` gates.
 * Layer 1 active-tool sync and Layer 2 `tool_call` hooks are bound once in `cosmos/index.ts`.
 */
export function registerCosmosToolsCore<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  runtime: CosmosToolsRuntime,
  defaultTransportFactory: CosmosDefaultTransportFactory,
): CosmosToolDefinitionLike<TObject> {
  const { Type } = pi.typebox;
  const { loadSettings, getTransport } = resolveRuntimeHelpers(runtime, defaultTransportFactory);
  const finishCreatedSession = createFinishCreatedSession(pi, runtime);
  let ownListSessionsDefinition: CosmosToolDefinitionLike<TObject> | undefined;
  const registerReadTool = createReadToolRegistrar(pi, loadSettings, getTransport, (def) => {
    if (def.name === "cosmos_list_sessions") ownListSessionsDefinition = def;
  });
  const registerMutatingTool = createMutatingToolRegistrar(pi, runtime, loadSettings, getTransport);

  registerListSpacesTool(Type, registerReadTool);
  registerListExpertsTool(Type, registerReadTool);
  registerGetExpertTool(Type, registerReadTool);
  registerListSessionsTool(Type, registerReadTool);
  registerGetSessionTool(Type, registerReadTool);
  registerListResidentsTool(Type, registerReadTool);
  registerRunExpertTool(Type, registerMutatingTool, runtime, finishCreatedSession);
  registerSendMessageTool(Type, registerMutatingTool);
  registerResidentLifecycleTools(Type, registerMutatingTool);

  const opsDeps = {
    registerReadTool,
    registerMutatingTool,
    finishCreatedSession,
    getAttachment: () => runtime.getAttachment?.() ?? null,
    onAttachment: runtime.onAttachment,
    abortAndRotateLifecycle: runtime.abortAndRotateLifecycle,
  };
  registerCosmosOpsTools(pi, opsDeps);
  registerCosmosDestructiveTools(pi, {
    registerMutatingTool,
    getSelectedSpaceId: runtime.getSelectedSpaceId,
    setSelectedSpaceId: runtime.setSelectedSpaceId,
  });
  registerCosmosVfsKbTools(pi, { registerReadTool, registerMutatingTool });
  registerCosmosExpertsResidentsTools(pi, opsDeps);
  registerCosmosAutomationTools(pi, opsDeps);
  registerCosmosEnvNetTools(pi, opsDeps);
  registerCosmosOrgTools(pi, opsDeps);
  if (!ownListSessionsDefinition) {
    throw new Error("Failed to capture cosmos_list_sessions tool definition during registration.");
  }
  return ownListSessionsDefinition;
}
