import { randomUUID } from "node:crypto";
import { CosmosApiError, type CosmosTransport } from "../client-core.ts";
import {
  batchGetMessageCounts,
  createAgentFromExpert,
  getAgent,
  getMessages,
  listAgents,
  listWorkerSessions,
  sendMessage,
} from "../client/agents.ts";
import { getExpert, listExperts, listExpertsWithUsage } from "../client/experts.ts";
import { listSpaces } from "../client/org.ts";
import { getResident, listResidentSessions, listResidents, startResident, stopResident } from "../client/residents.ts";
import {
  MAX_TRANSCRIPT_TOTAL_CHARS,
  UNTRUSTED_EXPERT_LABEL,
  UNTRUSTED_SPACE_LABEL,
  formatApprovalPrompt,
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
import { pollAgentUntilSettled } from "../poller.ts";
import { loadCosmosSettings, type CosmosSettings } from "../settings.ts";
import {
  startCosmosSubagent,
  type CosmosStartAgentContextLike,
} from "../subagent.ts";
import { registerCosmosAutomationTools } from "./automation.ts";
import { registerCosmosDestructiveTools } from "./destructive.ts";
import { registerCosmosEnvNetTools } from "./env-net.ts";
import { registerCosmosExpertsResidentsTools } from "./experts-residents.ts";
import {
  registerCosmosOpsTools,
  type CosmosMutatingPreflightResult,
  type FinishCreatedSessionInput,
} from "./ops.ts";
import { registerCosmosOrgTools } from "./org.ts";
import { registerCosmosVfsKbTools } from "./vfs-kb.ts";
import {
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
  type CosmosExpert,
  type CosmosPollResult,
} from "../types.ts";
import {
  clearCosmosWorkingMessage,
  setCosmosWorkingMessage,
  type CosmosUxContextLike,
} from "../ux.ts";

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

// Builds a tool_call hook handler enforcing Layer 2 with fresh settings checks on every Cosmos call.
export function createCosmosToolCallGuard(
  runtime: Pick<CosmosToolsRuntime, "loadSettings"> = {},
): (event: CosmosToolCallEventLike, ctx: CosmosExtensionContextLike | undefined) => CosmosToolCallBlockResult {
  return (event, ctx) => {
    if (!isCosmosToolName(event.toolName)) {
      return undefined;
    }
    const settings = (runtime.loadSettings ? runtime.loadSettings(ctx) : loadCosmosSettings({ cwd: ctx?.cwd })).settings;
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
    });
    return makeJsonResult({
      agentId: displayAgentId,
      ...baseExtra,
      ...settledExtra,
      status: pollResult.status,
      settled: pollResult.settled,
      timedOut: pollResult.timedOut,
      aborted: pollResult.aborted,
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
      transcript: "",
      truncatedCount: 0,
      totalTruncated: false,
      pollError: formatErrorMessage(err),
    });
  } finally {
    clearCosmosWorkingMessage(pollCtx);
  }
}

// Registers all read-only and mutating Cosmos tools with Layer 1 defaultInactive/loadMode metadata and Layer 3 execute() gates; Layer 1 active-tool sync and Layer 2 tool_call hooks are bound once in cosmos/index.ts.
export function registerCosmosToolsCore<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  runtime: CosmosToolsRuntime,
  defaultTransportFactory: CosmosDefaultTransportFactory,
): void {
  const { Type } = pi.typebox;
  const { loadSettings, getTransport } = resolveRuntimeHelpers(runtime, defaultTransportFactory);

  const finishCreatedSession = async (
    input: FinishCreatedSessionInput,
  ): Promise<CosmosToolResult> => {
    const displayAgentId = cleanId(input.agentId) ?? "unknown";
    input.onUpdate?.({
      content: [{ type: "text", text: `Launched Cosmos session ${displayAgentId}` }],
      details: { agentId: displayAgentId, agentName: cleanId(input.agentName) ?? "" },
    });

    if (input.pollSignal?.aborted) {
      return makeJsonResult({
        agentId: displayAgentId,
        agentName: input.agentName,
        status: input.initialStatus ?? "STARTING",
        settled: false,
        timedOut: false,
        aborted: true,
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

    return finishTurn({
      transport: input.transport,
      agentId: input.agentId,
      initialStatus: input.initialStatus ?? "STARTING",
      previousMessageIds: new Set<string>(),
      shouldWait: input.shouldWait,
      pollTimeoutSeconds: input.pollTimeoutSeconds,
      settings: input.settings,
      pollSignal: input.pollSignal,
      onUpdate: input.onUpdate,
      ctx: input.ctx ?? runtime.getOwnerContext?.(),
      extraFields: {
        agentName: input.agentName,
        attached,
        ...(attachError ? { attachError } : {}),
      },
      onPollSettled: (pollResult) => {
        if (!attached || input.pollSignal?.aborted || pollResult.aborted) return undefined;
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
        if (syncRes.error && !attachError) {
          return { attachError: syncRes.error };
        }
        return undefined;
      },
    });
  };

  const singleLineIdSchema = (description: string) =>
    Type.String({ minLength: 1, pattern: SINGLE_LINE_SCHEMA_PATTERN, description });
  const agentNameSchema = Type.String({
    minLength: 1,
    maxLength: MAX_AGENT_NAME_CHARS,
    pattern: SINGLE_LINE_SCHEMA_PATTERN,
    description: "Optional display name for the new cloud session (single-line printable, max 120 chars).",
  });
  const routingTargetSchema = Type.Union([
    Type.Object({ poolId: singleLineIdSchema("Target daemon pool ID.") }, { additionalProperties: false }),
    Type.Object({ daemonVmId: singleLineIdSchema("Target daemon VM ID.") }, { additionalProperties: false }),
  ]);


  const registerReadTool = (
    name: string,
    label: string,
    description: string,
    parameters: TObject,
    handler: (
      params: Record<string, unknown>,
      signal: AbortSignal | undefined,
      ctx: CosmosExtensionContextLike,
      settings: CosmosSettings,
      transport: CosmosTransport,
    ) => Promise<unknown>,
  ): void => {
    pi.registerTool({
      name,
      label,
      description,
      parameters,
      approval: "read",
      defaultInactive: true,
      loadMode: "discoverable",
      execute: async (_toolCallId, rawParams, signal, _onUpdate, ctx) => {
        if (signal?.aborted) return makeErrorResult(`${name} cancelled (signal aborted).`);
        try {
          const settings = loadSettings(ctx);
          const block = checkCosmosToolCall(name, ctx, settings);
          if (block) return makeErrorResult(block.reason);
          const transport = await getTransport(ctx, settings);
          const result = await handler(asParamsRecord(rawParams), signal, ctx, settings, transport);
          return makeJsonResult(result);
        } catch (err) {
          return makeErrorResult(formatErrorMessage(err));
        }
      },
    });
  };

  const registerMutatingTool = (
    name: string,
    label: string,
    description: string,
    parameters: TObject,
    preflight: (
      params: Record<string, unknown>,
      signal: AbortSignal | undefined,
      onUpdate: ((partial: CosmosToolUpdatePayload) => void) | undefined,
      ctx: CosmosExtensionContextLike,
      settings: CosmosSettings,
      transport: CosmosTransport,
    ) => Promise<CosmosMutatingPreflightResult>,
  ): void => {
    pi.registerTool({
      name,
      label,
      description,
      parameters,
      approval: "exec",
      defaultInactive: true,
      loadMode: "essential",
      execute: async (_toolCallId, rawParams, signal, onUpdate, ctx) => {
        const lifecycleSignal = runtime.getLifecycleSignal?.();
        let settings: CosmosSettings;
        let prepared: CosmosMutatingPreflightResult;
        try {
          settings = loadSettings(ctx);
          const initialBlock = checkCosmosToolCall(name, ctx, settings);
          if (initialBlock) return makeErrorResult(initialBlock.reason);
          if (signal?.aborted || lifecycleSignal?.aborted) return makeErrorResult(`${name} cancelled (signal aborted).`);
          const transport = await getTransport(ctx, settings);
          prepared = await preflight(asParamsRecord(rawParams), signal, onUpdate, ctx, settings, transport);
        } catch (err) {
          return makeErrorResult(formatErrorMessage(err));
        }
        const approval = await requestOneShotApproval(ctx, prepared.prompt, signal);
        if (!approval.approved) return makeErrorResult(approval.reason);
        let freshSettings: CosmosSettings;
        try {
          freshSettings = loadSettings(ctx);
        } catch (err) {
          return makeErrorResult(formatErrorMessage(err));
        }
        const recheckBlock = checkCosmosToolCall(name, ctx, freshSettings);
        if (recheckBlock) return makeErrorResult(recheckBlock.reason);
        if (signal?.aborted || lifecycleSignal?.aborted) {
          return makeErrorResult(`${name} cancelled (session changed or signal aborted during approval).`);
        }
        return prepared.commit(freshSettings, combineSignals(signal, lifecycleSignal));
      },
    });
  };

  registerReadTool(
    "cosmos_list_spaces",
    "Cosmos: List Spaces",
    "List available Augment Cosmos Spaces in the main session.",
    Type.Object({}, { additionalProperties: false }),
    async (_params, signal, _ctx, _settings, transport) => {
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
  );

  registerReadTool(
    "cosmos_list_experts",
    "Cosmos: List Experts",
    "List Augment Cosmos Experts (optionally filtered by Space or search query). If omittedCount is present, rows were left out of this page to fit the output limit; nextPageToken skips them, so repeat the same page with a narrower query.",
    Type.Object(
      {
        spaceId: Type.Optional(singleLineIdSchema("Filter by Space ID.")),
        query: Type.Optional(Type.String({ description: "Case-insensitive filter over name, slug, ID, or description (filters only the current page)." })),
        includeUsage: Type.Optional(Type.Boolean({ description: "Group Experts by usage sections." })),
        includeDeleted: Type.Optional(Type.Boolean({ description: "Include deleted Experts." })),
        pageToken: Type.Optional(Type.String({ description: "Pagination token from a previous response." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, transport) => {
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
  );

  registerReadTool(
    "cosmos_get_expert",
    "Cosmos: Get Expert",
    "Inspect an Augment Cosmos Expert's configuration and security posture. Omits systemPrompt unless includePrompt is true.",
    Type.Object(
      {
        expertId: singleLineIdSchema("Expert ID to inspect."),
        includePrompt: Type.Optional(Type.Boolean({ description: "Include bounded, sanitized systemPrompt and userInstructions." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, transport) => {
      const expertId = validateRequiredId(params.expertId, "expertId");
      const includePrompt = readOptionalBoolean(params, "includePrompt") === true;
      const expert = await getExpert(transport, expertId, signal);
      const stub = {
        untrusted: true as const,
        untrustedContentLabel: UNTRUSTED_EXPERT_LABEL,
        expertId: neutralizeText(expert.expertId),
        truncated: true as const,
      };
      return budgetedItemPayload(
        {},
        "expert",
        stub,
        (remaining) => detailExpert(expert, includePrompt, settings.transcriptMaxCharsPerBlock, remaining),
      );
    },
  );

  registerReadTool(
    "cosmos_list_sessions",
    "Cosmos: List Sessions",
    "List Augment Cosmos cloud sessions with optional filters and message counts.",
    Type.Object(
      {
        spaceId: Type.Optional(singleLineIdSchema("Filter by Space ID.")),
        expertId: Type.Optional(singleLineIdSchema("Filter by Expert ID.")),
        parentAgentId: Type.Optional(singleLineIdSchema("Filter by parent session agent ID.")),
        searchQuery: Type.Optional(Type.String({ description: "Search query for session names." })),
        includeArchived: Type.Optional(Type.Boolean({ description: "Include archived sessions." })),
        includeShared: Type.Optional(Type.Boolean({ description: "Include shared sessions." })),
        limit: Type.Optional(Type.Number({ minimum: 1, maximum: MAX_LIST_LIMIT, description: "Max sessions to return (1-100)." })),
        pageToken: Type.Optional(Type.String({ description: "Pagination token from a previous response." })),
        includeMessageCounts: Type.Optional(Type.Boolean({ description: "Fetch message counts for returned sessions." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, transport) => {
      const spaceId = resolveSpaceFilter(params.spaceId, settings);
      const expertId = validateOptionalId(params.expertId, "expertId");
      const parentAgentId = validateOptionalId(params.parentAgentId, "parentAgentId");
      const searchQuery = readOptionalString(params, "searchQuery");
      const includeArchived = readOptionalBoolean(params, "includeArchived");
      const includeShared = readOptionalBoolean(params, "includeShared");
      const limit = clampInteger(params.limit, settings.defaultListLimit, 1, MAX_LIST_LIMIT, "limit");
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
      const counts = includeMessageCounts && res.agents.length > 0
        ? await batchGetMessageCounts(transport, res.agents.map((agent) => agent.agentId), signal)
        : {};
      return budgetedListPayload(
        {
          hasMore: res.hasMore,
          ...cleanNextPageTokenField(res.nextPageToken),
        },
        "sessions",
        res.agents,
        (agent) => summarizeSession(agent, counts[agent.agentId]),
      );
    },
  );

  registerReadTool(
    "cosmos_get_session",
    "Cosmos: Get Session",
    "Read metadata and a bounded, untrusted-labeled transcript for an Augment Cosmos cloud session.",
    Type.Object(
      {
        agentId: singleLineIdSchema("Cloud session agent ID."),
        messageLimit: Type.Optional(Type.Number({ minimum: 1, maximum: MAX_LIST_LIMIT, description: "Max recent messages to fetch (1-100)." })),
        includeThinking: Type.Optional(Type.Boolean({ description: "Include thinking blocks." })),
        includeToolBlocks: Type.Optional(Type.Boolean({ description: "Include tool_use/tool_result blocks (default true)." })),
        includeWorkers: Type.Optional(Type.Boolean({ description: "Include worker sub-sessions spawned by this session." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, transport) => {
      const agentId = validateRequiredId(params.agentId, "agentId");
      const messageLimit = clampInteger(params.messageLimit, settings.defaultListLimit, 1, MAX_LIST_LIMIT, "messageLimit");
      const includeThinking = readOptionalBoolean(params, "includeThinking") === true;
      const includeToolBlocks = readOptionalBoolean(params, "includeToolBlocks") !== false;
      const includeWorkers = readOptionalBoolean(params, "includeWorkers") === true;
      const [agent, msgResult, workersResult] = await Promise.all([
        getAgent(transport, agentId, signal),
        getMessages(transport, { agentId, limit: messageLimit, signal }),
        includeWorkers ? listWorkerSessions(transport, agentId, { signal }) : Promise.resolve(undefined),
      ]);
      const sessionSummary = summarizeSession(agent);
      const workerSummaries = workersResult?.workers.map((worker) => summarizeSession(worker));
      const workersBudget = workerSummaries
        ? Math.min(Math.floor(MAX_TRANSCRIPT_TOTAL_CHARS / 2), Math.max(0, MAX_TRANSCRIPT_TOTAL_CHARS - 2_000))
        : 0;
      const cappedWorkers = workerSummaries ? capArrayByBudget(workerSummaries, workersBudget) : undefined;
      const workersFields = cappedWorkers
        ? {
            workers: cappedWorkers.items,
            workersTruncated: Boolean(workersResult?.truncated || cappedWorkers.omittedCount > 0),
            ...(cappedWorkers.omittedCount > 0 ? { workersOmittedCount: cappedWorkers.omittedCount } : {}),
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
          maxCharsPerBlock: Math.min(settings.transcriptMaxCharsPerBlock, Math.max(1, transcriptMax)),
          maxTotalChars: transcriptMax,
          includeThinking,
          includeToolBlocks,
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
  );

  registerReadTool(
    "cosmos_list_residents",
    "Cosmos: List Residents",
    "List Augment Cosmos Residents (returns unavailable: true when Residents are disabled on the tenant).",
    Type.Object(
      {
        spaceId: Type.Optional(singleLineIdSchema("Filter by Space ID.")),
        scope: Type.Optional(Type.Union([Type.Literal("TENANT"), Type.Literal("USER")])),
        includeDeleted: Type.Optional(Type.Boolean({ description: "Include deleted Residents." })),
        residentId: Type.Optional(singleLineIdSchema("Inspect a single Resident ID.")),
        includeSessions: Type.Optional(Type.Boolean({ description: "Include sessions for each Resident." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, transport) => {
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
      if (includeSessions) {
        for (const resident of listRes.residents) {
          try {
            const sessionsRes = await listResidentSessions(transport, resident.residentId, signal);
            extraByResidentId.set(
              resident.residentId,
              sessionsRes.unavailable ? { sessionsUnavailable: true } : { sessions: sessionsRes.sessions },
            );
          } catch (err) {
            if (!residentId && err instanceof CosmosApiError && err.status === 404) {
              extraByResidentId.set(resident.residentId, { sessionsUnavailable: true });
              continue;
            }
            throw err;
          }
        }
      }
      return budgetedListPayload(
        { ...(listRes.unavailable ? { unavailable: true } : {}) },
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
  );

  registerMutatingTool(
    "cosmos_run_expert",
    "Cosmos: Run Expert",
    "Launch a new Augment Cosmos cloud Expert session (requires interactive TUI one-shot approval).",
    Type.Object(
      {
        expertId: singleLineIdSchema("Expert ID to launch."),
        message: Type.String({ minLength: 1, description: "Initial message sent to the new cloud session." }),
        agentName: Type.Optional(agentNameSchema),
        spaceId: Type.Optional(singleLineIdSchema("Optional Space ID (Expert pinned Space takes precedence).")),
        routingTarget: Type.Optional(routingTargetSchema),
        wait: Type.Optional(Type.Boolean({ description: "Wait and poll until the first turn settles." })),
        pollTimeoutSeconds: Type.Optional(Type.Number({ minimum: MIN_POLL_TIMEOUT_SECONDS, maximum: MAX_POLL_TIMEOUT_SECONDS })),
        attach: Type.Optional(Type.Boolean({ description: "Attach the launched session to this OMP branch." })),
        asSubagent: Type.Optional(Type.Boolean({ description: "Run the launched session as an OMP agent:// subagent (cannot combine with attach: true or explicit wait: true)." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, onUpdate, ctx, settings, transport) => {
      const expertId = validateRequiredId(params.expertId, "expertId");
      const message = validateRequiredMessage(params.message);
      const agentName = validateAgentName(params.agentName);
      const resolvedSpaceId = resolveSpaceFilter(params.spaceId, settings);
      const routingTarget = validateRoutingTarget(params.routingTarget);
      const waitOpt = readOptionalBoolean(params, "wait");
      const pollTimeoutOpt = clampInteger(
        params.pollTimeoutSeconds,
        settings.pollTimeoutSeconds,
        MIN_POLL_TIMEOUT_SECONDS,
        MAX_POLL_TIMEOUT_SECONDS,
        "pollTimeoutSeconds",
      );
      const attachOpt = readOptionalBoolean(params, "attach") === true;
      const asSubagentOpt = readOptionalBoolean(params, "asSubagent") === true;
      if (asSubagentOpt && (attachOpt || waitOpt === true)) {
        throw new Error("Invalid arguments: asSubagent cannot be combined with attach: true or explicit wait: true.");
      }
      const expert = await getExpert(transport, expertId, signal);
      const effectiveSpaceId = expert.spaceSummary?.spaceId || resolvedSpaceId;
      const prompt = formatApprovalPrompt({
        action: "run_expert",
        expert,
        agentName,
        requestSpaceId: effectiveSpaceId,
        routingTarget,
        message,
      });
      return {
        prompt,
        commit: async (freshSettings, pollSignal) => {
          const idempotencyKey = randomUUID();
          let created: { agentId: string; agentName: string };
          try {
            created = await createAgentFromExpert(transport, {
              expertId,
              agentName,
              initialMessage: message,
              idempotencyKey,
              spaceId: effectiveSpaceId,
              routingTarget,
              signal,
            });
          } catch (err) {
            return makeErrorResult(
              `Cosmos create-agent did not return a confirmed response (remote launch may have succeeded; check cosmos_list_sessions before retrying). Details: ${formatErrorMessage(err)}`,
            );
          }

          const resolvedAgentName = created.agentName || agentName || "";
          const resolvedExpertName = expert.config?.name || expert.slug || expert.expertId;
          const resolvedModel = expert.config?.sessionConfig?.model || undefined;

          if (asSubagentOpt) {
            const agent: CosmosAgent = {
              agentId: created.agentId,
              agentName: resolvedAgentName,
              status: "STARTING",
              expertId: expert.expertId,
              spaceId: effectiveSpaceId,
              model: resolvedModel,
              daemonPoolId: routingTarget?.poolId ?? expert.config?.poolId,
              daemonId: routingTarget?.daemonVmId ?? expert.config?.daemonVmId,
            };
            if (pollSignal?.aborted) {
              return makeJsonResult({
                ...summarizeSession(agent),
                settled: false,
                timedOut: false,
                aborted: true,
                transcript: "",
                truncatedCount: 0,
                totalTruncated: false,
                attached: false,
              });
            }
            const res = await startCosmosSubagent({
              mode: "launch",
              agent,
              expertName: expert.config?.name,
              transport,
              settings: freshSettings,
              hasInitialMessage: true,
              getOwnerContext: runtime.getOwnerContext ?? (() => ctx as CosmosStartAgentContextLike),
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
                transcript: "",
                truncatedCount: 0,
                totalTruncated: false,
                attached: false,
                subagentFallback: true,
                subagentFallbackReason: res.reason,
              });
            }
            const fallbackResult = await finishCreatedSession(
              {
                transport,
                agentId: created.agentId,
                agentName: resolvedAgentName,
                initialStatus: agent.status,
                expertId: expert.expertId,
                expertName: resolvedExpertName,
                spaceId: effectiveSpaceId,
                model: resolvedModel,
                attach: false,
                shouldWait: false,
                pollTimeoutSeconds: pollTimeoutOpt,
                settings: freshSettings,
                pollSignal,
                onUpdate,
                ctx,
              },
            );
            const fallbackDetails = isRecord(fallbackResult.details) ? fallbackResult.details : {};
            return makeJsonResult({
              ...summarizeSession(agent),
              ...fallbackDetails,
              subagentFallback: true,
              subagentFallbackReason: res.reason,
            });
          }

          return finishCreatedSession(
            {
              transport,
              agentId: created.agentId,
              agentName: resolvedAgentName,
              expertId: expert.expertId,
              expertName: resolvedExpertName,
              spaceId: effectiveSpaceId,
              model: resolvedModel,
              attach: attachOpt,
              shouldWait: waitOpt ?? freshSettings.defaultWaitForCompletion,
              pollTimeoutSeconds: pollTimeoutOpt,
              settings: freshSettings,
              pollSignal,
              onUpdate,
              ctx,
            },
          );
        },
      };
    },
  );

  registerMutatingTool(
    "cosmos_send_message",
    "Cosmos: Send Message",
    "Send a follow-up message to an existing Augment Cosmos cloud session (requires interactive TUI one-shot approval).",
    Type.Object(
      {
        agentId: singleLineIdSchema("Target cloud session agent ID."),
        message: Type.String({ minLength: 1, description: "Message text to send to the cloud session." }),
        wait: Type.Optional(Type.Boolean({ description: "Wait and poll until the turn settles." })),
        pollTimeoutSeconds: Type.Optional(Type.Number({ minimum: MIN_POLL_TIMEOUT_SECONDS, maximum: MAX_POLL_TIMEOUT_SECONDS })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, onUpdate, ctx, settings, transport) => {
      const agentId = validateRequiredId(params.agentId, "agentId");
      const message = validateRequiredMessage(params.message);
      const waitOpt = readOptionalBoolean(params, "wait");
      const pollTimeoutOpt = clampInteger(
        params.pollTimeoutSeconds,
        settings.pollTimeoutSeconds,
        MIN_POLL_TIMEOUT_SECONDS,
        MAX_POLL_TIMEOUT_SECONDS,
        "pollTimeoutSeconds",
      );
      const agent = await getAgent(transport, agentId, signal);
      const expert = agent.expertId && agent.expertId.trim().length > 0
        ? await getExpert(transport, agent.expertId, signal)
        : undefined;
      const prompt = formatApprovalPrompt({ action: "send_message", agent, expert, message });
      return {
        prompt,
        commit: async (freshSettings, pollSignal) => {
          const shouldWait = waitOpt ?? freshSettings.defaultWaitForCompletion;
          let previousMessageIds = new Set<string>();
          if (shouldWait) {
            try {
              const baseline = await getMessages(transport, { agentId, limit: freshSettings.defaultListLimit, signal });
              previousMessageIds = new Set(baseline.messages.map((msg) => msg.id));
            } catch (err) {
              return makeErrorResult(`Failed to snapshot session baseline before sending message: ${formatErrorMessage(err)}`);
            }
          }

          try {
            await sendMessage(transport, { agentId, message, signal });
          } catch (err) {
            return makeErrorResult(
              `Cosmos send-message did not return a confirmed response (the message may already have been delivered; check cosmos_get_session before retrying). Details: ${formatErrorMessage(err)}`,
            );
          }

          return finishTurn({
            transport,
            agentId,
            initialStatus: agent.status,
            previousMessageIds,
            shouldWait,
            pollTimeoutSeconds: pollTimeoutOpt,
            settings: freshSettings,
            pollSignal,
            onUpdate,
            ctx,
          });
        },
      };
    },
  );

  const registerResidentLifecycleTool = (
    name: "cosmos_start_resident" | "cosmos_stop_resident",
    label: string,
    description: string,
    parameters: TObject,
    action: "start_resident" | "stop_resident",
  ): void => {
    registerMutatingTool(name, label, description, parameters, async (params, signal, _onUpdate, _ctx, _settings, transport) => {
      const residentId = validateRequiredId(params.residentId, "residentId");
      const initialMessage = action === "start_resident" ? validateOptionalMessage(params.initialMessage) : undefined;
      const resident = await getResident(transport, residentId, signal);
      const expertId = resident.config?.expertId?.trim();
      if (!expertId) {
        throw new Error(`Blocked ${name}: Resident ${residentId} has no bound expertId for preflight inspection.`);
      }
      const expert = await getExpert(transport, expertId, signal);
      const prompt = formatApprovalPrompt({
        action,
        resident,
        expert,
        ...(action === "start_resident" ? { message: initialMessage } : {}),
      });
      return {
        prompt,
        commit: async () => {
          try {
            if (action === "start_resident") {
              const started = await startResident(transport, { residentId, initialMessage, signal });
              return makeJsonResult({
                resident: summarizeResident(started.resident),
                ...(started.agent ? { agent: summarizeSession(started.agent) } : {}),
              });
            }
            const stopped = await stopResident(transport, residentId, signal);
            return makeJsonResult({ resident: summarizeResident(stopped.resident) });
          } catch (err) {
            return makeErrorResult(
              `Cosmos ${action} did not return a confirmed response (the remote action may already have taken effect). Details: ${formatErrorMessage(err)}`,
            );
          }
        },
      };
    });
  };

  registerResidentLifecycleTool(
    "cosmos_start_resident",
    "Cosmos: Start Resident",
    "Start an Augment Cosmos Resident (opt-in; requires enableResidentLifecycleTools and interactive TUI one-shot approval).",
    Type.Object(
      {
        residentId: singleLineIdSchema("Resident ID to start."),
        initialMessage: Type.Optional(Type.String({ description: "Optional initial message overriding the Resident default." })),
      },
      { additionalProperties: false },
    ),
    "start_resident",
  );

  registerResidentLifecycleTool(
    "cosmos_stop_resident",
    "Cosmos: Stop Resident",
    "Stop an Augment Cosmos Resident (opt-in; requires enableResidentLifecycleTools and interactive TUI one-shot approval).",
    Type.Object(
      {
        residentId: singleLineIdSchema("Resident ID to stop."),
      },
      { additionalProperties: false },
    ),
    "stop_resident",
  );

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
}
