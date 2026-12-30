/**
 * @module cosmos/tools/ops
 * Tool registrations for environments, session lifecycle, Expert versions,
 * skills, triggers, and events, plus shared dependency contracts for domain
 * tool registrars.
 *
 * Layer boundary: acyclic over `client-core`, `client/*`, `format`,
 * `mutations/core`, `settings`, `tools-shared`, and `types` (no runtime import
 * of `client.ts`, `tools.ts`, or `ui.ts`).
 */

import { requireNonNegativeSafeInt, type CosmosTransport } from "../client-core.ts";
import { listCloudEnvironments, listPoolDaemons } from "../client/env.ts";
import { getExpertVersion, listExpertVersions } from "../client/experts.ts";
import {
  getEventSource,
  getSkill,
  listEventSources,
  listEvents,
  listSkills,
} from "../client/skills-triggers.ts";
import {
  UNTRUSTED_ENVIRONMENT_LABEL,
  UNTRUSTED_EVENT_HEADER,
  UNTRUSTED_EXPERT_LABEL,
  UNTRUSTED_SKILL_HEADER,
  UNTRUSTED_TRIGGER_HEADER,
  clipTextToBudget,
  formatUntrustedEventPayload,
  formatUntrustedSkillFiles,
} from "../format.ts";
import {
  archiveSessionMutationSpec,
  createSessionMutationSpec,
  deleteSessionMutationSpec,
  renameSessionMutationSpec,
  sessionOpsMutationSpec,
  type SessionOpsMutationInput,
  type SessionOpsMutationResult,
} from "../mutations/core.ts";
import type { CosmosSettings } from "../settings.ts";
import {
  ENRICHMENT_LIMITS,
  MAX_AGENT_NAME_CHARS,
  MAX_LIST_LIMIT,
  MAX_METADATA_FIELD_CHARS,
  MAX_POLL_TIMEOUT_SECONDS,
  MAX_TAGS,
  MAX_TAG_CHARS,
  MIN_POLL_TIMEOUT_SECONDS,
  SINGLE_LINE_SCHEMA_PATTERN,
  budgetedFramedPayload,
  budgetedItemPayload,
  budgetedListPayload,
  capArrayByBudget,
  capStringArrayForOutput,
  clampInteger,
  cleanId,
  cleanMetadata,
  cleanNextPageTokenField,
  clipName,
  clipNeutralized,
  collectWithinBudget,
  formatErrorMessage,
  makeJsonResult,
  neutralizeText,
  parseOptionalLimit,
  readOptionalBoolean,
  readOptionalString,
  renderWithinBudget,
  resolveSpaceFilter,
  runBoundedConcurrency,
  singleLineIdSchema,
  summarizeEnvironment,
  summarizeEventSource,
  summarizePoolDaemon,
  summarizeSession,
  summarizeSkillForAutomation,
  syncAttachmentWithFallback,
  validateOptionalId,
  validateOptionalMessage,
  validateRequiredId,
  validateSingleLineInput,
  validateTags,
  type CosmosMutatingToolRegistrar,
  type CosmosReadToolRegistrar,
  type CosmosToolResult,
  type CosmosToolUpdatePayload,
  type CosmosToolsApiLike,
  type SummarizedEnvironment,
} from "../tools-shared.ts";
import type {
  CosmosAgentStatus,
  CosmosAttachmentEntry,
  CosmosCloudEnvironment,
  CosmosCloudEvent,
  CosmosExpertVersion,
  CosmosPoolDaemon,
  CosmosSkillDetail,
  CosmosSkillVersion,
} from "../types.ts";
import type { CosmosUxContextLike } from "../ux.ts";

const ENVIRONMENT_KIND_CODES: Readonly<Record<"base_image" | "daemon_pool" | "daemon", number[]>> =
  {
    base_image: [1],
    daemon_pool: [2],
    daemon: [3],
  };

/** Input for the post-creation session lifecycle hook (optional attachment and bounded turn polling). */
export interface FinishCreatedSessionInput {
  transport: CosmosTransport;
  agentId: string;
  agentName: string;
  initialStatus?: CosmosAgentStatus;
  expertId?: string;
  expertName?: string;
  spaceId?: string;
  model?: string;
  attach: boolean;
  shouldWait: boolean;
  pollTimeoutSeconds: number;
  settings: CosmosSettings;
  pollSignal: AbortSignal | undefined;
  onUpdate: ((partial: CosmosToolUpdatePayload) => void) | undefined;
  ctx?: CosmosUxContextLike;
}

/** Shared tool registrars and attachment callbacks injected by `tools/core` into domain tool modules. */
export interface CosmosOpsToolsDeps<TSchema = unknown, TObject extends TSchema = TSchema> {
  registerReadTool: CosmosReadToolRegistrar<TObject>;
  registerMutatingTool: CosmosMutatingToolRegistrar<TObject>;
  finishCreatedSession: (input: FinishCreatedSessionInput) => Promise<CosmosToolResult>;
  getAttachment: () => { agentId: string | null; agentName?: string } | null;
  onAttachment: ((entry: CosmosAttachmentEntry) => void) | undefined;
  abortAndRotateLifecycle?: (reason?: string) => void;
}

interface SummarizedEnvironmentEntry extends SummarizedEnvironment {
  daemons?: CosmosPoolDaemon[];
  daemonsOmittedCount?: number;
  daemonsError?: string;
}

function resolveEnvironmentKinds(rawKind: unknown): number[] {
  if (rawKind === undefined) return [1, 2, 3];
  if (rawKind === "base_image" || rawKind === "daemon_pool" || rawKind === "daemon") {
    return ENVIRONMENT_KIND_CODES[rawKind];
  }
  throw new Error('Invalid kind: expected "base_image", "daemon_pool", or "daemon".');
}

function summarizeExpertVersion(
  version: CosmosExpertVersion,
  includeInstructions: boolean,
  maxChars: number,
) {
  const cfg = version.config;
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const envCapped = capStringArrayForOutput(cfg?.vmConfig?.envVarNames);
  const envBudgeted = capArrayByBudget(envCapped.items, maxChars);
  const envOmittedCount = envCapped.omittedCount + envBudgeted.omittedCount;
  const name = cfg?.name !== undefined ? clipName(cfg.name, textCap) : undefined;
  const description =
    cfg?.description !== undefined
      ? clipTextToBudget(neutralizeText(cfg.description), textCap)
      : undefined;
  const model = cleanMetadata(cfg?.sessionConfig?.model);
  const reasoningEffort = cleanMetadata(cfg?.sessionConfig?.reasoningEffort);
  const modifiedBy = cleanMetadata(version.modifiedBy);
  const modifiedAt = cleanMetadata(version.modifiedAt);
  const changeType = cleanMetadata(version.changeType);
  const base = {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_EXPERT_LABEL,
    resourceVersion: version.resourceVersion,
    scope: version.scope,
    ...(name !== undefined
      ? { name: name.text, ...(name.truncated ? { nameTruncated: true } : {}) }
      : {}),
    ...(description !== undefined
      ? {
          description: description.text,
          ...(description.truncated ? { descriptionTruncated: true } : {}),
        }
      : {}),
    ...(model !== undefined ? { model } : {}),
    ...(reasoningEffort !== undefined ? { reasoningEffort } : {}),
    envVarNames: envBudgeted.items,
    ...(envOmittedCount > 0 ? { envVarNamesOmittedCount: envOmittedCount } : {}),
    ...(modifiedBy !== undefined ? { modifiedBy } : {}),
    ...(modifiedAt !== undefined ? { modifiedAt } : {}),
    ...(changeType !== undefined ? { changeType } : {}),
  };
  if (!includeInstructions) return base;
  const systemPrompt =
    cfg?.sessionConfig?.systemPrompt !== undefined
      ? clipTextToBudget(neutralizeText(cfg.sessionConfig.systemPrompt), maxChars)
      : undefined;
  const userInstructions =
    cfg?.userInstructions !== undefined
      ? clipTextToBudget(neutralizeText(cfg.userInstructions), maxChars)
      : undefined;
  return {
    ...base,
    ...(systemPrompt
      ? { systemPrompt: systemPrompt.text, systemPromptTruncated: systemPrompt.truncated }
      : {}),
    ...(userInstructions
      ? {
          userInstructions: userInstructions.text,
          userInstructionsTruncated: userInstructions.truncated,
        }
      : {}),
  };
}

function pickSkillVersion(
  current: CosmosSkillVersion | undefined,
  versions: readonly CosmosSkillVersion[],
): CosmosSkillVersion | undefined {
  if (current) return current;
  let latest: CosmosSkillVersion | undefined;
  for (const v of versions) {
    if (!latest || v.number > latest.number) latest = v;
  }
  return latest;
}

function summarizeEvent(ev: CosmosCloudEvent, maxPayloadChars: number) {
  return {
    eventId: cleanId(ev.eventId) ?? "",
    source: cleanMetadata(ev.source) ?? "",
    eventType: cleanMetadata(ev.eventType) ?? "",
    ...(ev.receivedAt !== undefined ? { receivedAt: cleanMetadata(ev.receivedAt) ?? "" } : {}),
    ...(ev.tenantId !== undefined ? { tenantId: cleanId(ev.tenantId) ?? "" } : {}),
    ...(ev.userId !== undefined ? { userId: cleanId(ev.userId) ?? "" } : {}),
    payload: formatUntrustedEventPayload(ev.payloadJson, maxPayloadChars),
  };
}

async function fetchPoolDaemonsBounded(
  transport: CosmosTransport,
  environments: readonly CosmosCloudEnvironment[],
  signal: AbortSignal | undefined,
): Promise<{
  daemonByPoolId: Map<string, { daemons?: CosmosPoolDaemon[]; daemonsError?: string }>;
  omittedCount: number;
}> {
  const poolEnvs = environments.filter((env) => env.kind === "daemon_pool" && Boolean(env.id));
  const daemonByPoolId = new Map<string, { daemons?: CosmosPoolDaemon[]; daemonsError?: string }>();
  if (poolEnvs.length === 0) return { daemonByPoolId, omittedCount: 0 };
  const enrichment = await runBoundedConcurrency(
    poolEnvs,
    ENRICHMENT_LIMITS,
    async (env): Promise<{ id: string; daemons?: CosmosPoolDaemon[]; daemonsError?: string }> => {
      try {
        const daemonRes = await listPoolDaemons(transport, env.id, signal);
        return { id: env.id, daemons: daemonRes.daemons.map(summarizePoolDaemon) };
      } catch (err) {
        if (signal?.aborted) throw err;
        return { id: env.id, daemonsError: clipNeutralized(formatErrorMessage(err)) };
      }
    },
  );
  for (const row of enrichment.results) {
    daemonByPoolId.set(row.id, {
      ...(row.daemons !== undefined ? { daemons: row.daemons } : {}),
      ...(row.daemonsError !== undefined ? { daemonsError: row.daemonsError } : {}),
    });
  }
  return { daemonByPoolId, omittedCount: enrichment.omittedCount };
}

function registerListEnvironmentsTool<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerReadTool: CosmosReadToolRegistrar<TObject>,
): void {
  registerReadTool({
    name: "cosmos_list_environments",
    label: "Cosmos: List Environments",
    description:
      "List available Augment Cosmos cloud environments (base images, daemon pools, and daemons).",
    parameters: Type.Object(
      {
        kind: Type.Optional(
          Type.Union([
            Type.Literal("base_image"),
            Type.Literal("daemon_pool"),
            Type.Literal("daemon"),
          ]),
        ),
        spaceId: Type.Optional(singleLineIdSchema(Type, "Filter by Space ID.")),
        searchQuery: Type.Optional(
          Type.String({ description: "Search query for environment names." }),
        ),
        includeDeleted: Type.Optional(
          Type.Boolean({ description: "Include deleted environments." }),
        ),
        ownedOnly: Type.Optional(
          Type.Boolean({ description: "Only return environments owned by the current user." }),
        ),
        includePoolDaemons: Type.Optional(
          Type.Boolean({
            description: "Fetch connected daemons for each daemon pool (default false).",
          }),
        ),
      },
      { additionalProperties: false },
    ),
    handler: async ({ params, signal, settings, transport }) => {
      const kinds = resolveEnvironmentKinds(params.kind);
      const spaceId = resolveSpaceFilter(params.spaceId, settings);
      const searchQuery = readOptionalString(params, "searchQuery");
      const includeDeleted = readOptionalBoolean(params, "includeDeleted");
      const ownedOnly = readOptionalBoolean(params, "ownedOnly");
      const includePoolDaemons = readOptionalBoolean(params, "includePoolDaemons") === true;
      const res = await listCloudEnvironments(transport, {
        kinds,
        spaceId,
        searchQuery,
        includeDeleted,
        ownedOnly,
        signal,
      });
      const daemonEnrichment = includePoolDaemons
        ? await fetchPoolDaemonsBounded(transport, res.environments, signal)
        : undefined;
      return budgetedListPayload(
        {
          untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
          ...(res.unavailable ? { unavailable: true } : {}),
          ...(daemonEnrichment && daemonEnrichment.omittedCount > 0
            ? {
                daemonsEnrichmentTruncated: true,
                daemonsEnrichmentOmittedCount: daemonEnrichment.omittedCount,
              }
            : {}),
        },
        "environments",
        res.environments,
        (env, remaining): SummarizedEnvironmentEntry =>
          renderWithinBudget(remaining, remaining, (budget) => {
            const base = summarizeEnvironment(env, budget);
            const enriched = daemonEnrichment?.daemonByPoolId.get(env.id);
            const cappedDaemons = enriched?.daemons
              ? capArrayByBudget(enriched.daemons, budget)
              : undefined;
            return {
              ...base,
              ...(cappedDaemons !== undefined ? { daemons: cappedDaemons.items } : {}),
              ...(cappedDaemons && cappedDaemons.omittedCount > 0
                ? { daemonsOmittedCount: cappedDaemons.omittedCount }
                : {}),
              ...(enriched?.daemonsError !== undefined
                ? { daemonsError: enriched.daemonsError }
                : {}),
            };
          }),
      );
    },
  });
}

function registerCreateSessionTool<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
): void {
  const singleLineNameSchema = (description: string) =>
    Type.String({
      minLength: 1,
      maxLength: MAX_AGENT_NAME_CHARS,
      pattern: SINGLE_LINE_SCHEMA_PATTERN,
      description,
    });
  deps.registerMutatingTool({
    name: "cosmos_create_session",
    label: "Cosmos: Create Session",
    description:
      "Create a standalone Augment Cosmos cloud session (requires interactive TUI one-shot approval).",
    parameters: Type.Object(
      {
        agentName: singleLineNameSchema(
          "Display name for the new cloud session (single-line printable, max 120 chars).",
        ),
        model: Type.Optional(singleLineIdSchema(Type, "Optional model identifier.")),
        initialMessage: Type.Optional(
          Type.String({ description: "Optional initial message sent to the new cloud session." }),
        ),
        tags: Type.Optional(
          Type.Array(
            Type.String({
              minLength: 1,
              maxLength: MAX_TAG_CHARS,
              pattern: SINGLE_LINE_SCHEMA_PATTERN,
              description: "Single-line printable tag (max 64 chars).",
            }),
            { maxItems: MAX_TAGS, description: "Optional tags (max 20)." },
          ),
        ),
        wait: Type.Optional(
          Type.Boolean({ description: "Wait and poll until the first turn settles." }),
        ),
        pollTimeoutSeconds: Type.Optional(
          Type.Number({ minimum: MIN_POLL_TIMEOUT_SECONDS, maximum: MAX_POLL_TIMEOUT_SECONDS }),
        ),
        attach: Type.Optional(
          Type.Boolean({ description: "Attach the created session to this OMP branch." }),
        ),
      },
      { additionalProperties: false },
    ),
    spec: createSessionMutationSpec,
    parseInput: ({ params, settings }) => ({
      agentName: validateSingleLineInput(params.agentName, "agentName", {
        required: true,
        maxLength: MAX_AGENT_NAME_CHARS,
        displayName: true,
      }),
      model: validateOptionalId(params.model, "model"),
      initialMessage: validateOptionalMessage(params.initialMessage),
      tags: validateTags(params.tags),
      wait: readOptionalBoolean(params, "wait"),
      pollTimeoutSeconds: clampInteger(
        params.pollTimeoutSeconds,
        settings.pollTimeoutSeconds,
        MIN_POLL_TIMEOUT_SECONDS,
        MAX_POLL_TIMEOUT_SECONDS,
        "pollTimeoutSeconds",
      ),
      attach: readOptionalBoolean(params, "attach") === true,
    }),
    presentResult: ({ input, result, ctx, settings, transport, signal, onUpdate }) =>
      deps.finishCreatedSession({
        transport,
        agentId: result.agentId,
        agentName: result.agentName || input.agentName,
        initialStatus: result.status === "UNKNOWN" ? "STARTING" : result.status,
        model: result.model || input.model,
        spaceId: result.spaceId,
        attach: input.attach,
        shouldWait: input.wait ?? settings.defaultWaitForCompletion,
        pollTimeoutSeconds: input.pollTimeoutSeconds,
        settings,
        pollSignal: signal,
        onUpdate,
        ctx,
      }),
  });
}

function registerRenameSessionTool<TSchema, TObject extends TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
): void {
  const { Type } = pi.typebox;
  deps.registerMutatingTool({
    name: "cosmos_rename_session",
    label: "Cosmos: Rename Session",
    description:
      "Rename an Augment Cosmos cloud session (requires interactive TUI one-shot approval).",
    parameters: Type.Object(
      {
        agentId: singleLineIdSchema(Type, "Cloud session agent ID to rename."),
        newName: Type.String({
          minLength: 1,
          maxLength: MAX_AGENT_NAME_CHARS,
          pattern: SINGLE_LINE_SCHEMA_PATTERN,
          description: "New display name (single-line printable, max 120 chars).",
        }),
      },
      { additionalProperties: false },
    ),
    spec: renameSessionMutationSpec,
    parseInput: ({ params }) => ({
      agentId: validateRequiredId(params.agentId, "agentId"),
      newName: validateSingleLineInput(params.newName, "newName", {
        required: true,
        maxLength: MAX_AGENT_NAME_CHARS,
        displayName: true,
      }),
    }),
    presentResult: ({ input, result }) => {
      const resolvedName = result.agentName || input.newName;
      let attachmentSynced = false;
      let attachError: string | undefined;
      if (deps.getAttachment()?.agentId === input.agentId) {
        const syncRes = syncAttachmentWithFallback(
          pi,
          {
            version: 1,
            action: "sync",
            agentId: input.agentId,
            agentName: resolvedName,
            updatedAt: new Date().toISOString(),
          },
          deps.onAttachment,
        );
        attachmentSynced = syncRes.saved;
        attachError = syncRes.error;
      }
      return makeJsonResult({
        ...summarizeSession({ ...result, agentName: resolvedName }),
        attachmentSynced,
        ...(attachError ? { attachError } : {}),
      });
    },
  });
}

function registerArchiveDeleteSessionTools<TSchema, TObject extends TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
): void {
  const { Type } = pi.typebox;
  deps.registerMutatingTool({
    name: "cosmos_archive_session",
    label: "Cosmos: Archive Session",
    description:
      "Archive or unarchive an Augment Cosmos cloud session (requires interactive TUI one-shot approval).",
    parameters: Type.Object(
      {
        agentId: singleLineIdSchema(Type, "Cloud session agent ID to archive or unarchive."),
        archive: Type.Optional(
          Type.Boolean({ description: "True to archive (default), false to unarchive." }),
        ),
      },
      { additionalProperties: false },
    ),
    spec: archiveSessionMutationSpec,
    parseInput: ({ params }) => ({
      agentId: validateRequiredId(params.agentId, "agentId"),
      archive: readOptionalBoolean(params, "archive") ?? true,
    }),
    presentResult: ({ result }) =>
      makeJsonResult({ agentId: result.agentId, archived: result.archived }),
  });

  deps.registerMutatingTool({
    name: "cosmos_delete_session",
    label: "Cosmos: Delete Session",
    description:
      "Permanently delete an Augment Cosmos cloud session (opt-in; requires enableDestructiveSessionTools and interactive TUI one-shot approval).",
    parameters: Type.Object(
      { agentId: singleLineIdSchema(Type, "Cloud session agent ID to permanently delete.") },
      { additionalProperties: false },
    ),
    spec: deleteSessionMutationSpec,
    parseInput: ({ params }) => ({ agentId: validateRequiredId(params.agentId, "agentId") }),
    presentResult: ({ result }) => {
      let detached = false;
      let detachError: string | undefined;
      if (deps.getAttachment()?.agentId === result.agentId) {
        deps.abortAndRotateLifecycle?.("cosmos_delete_session");
        const detachRes = syncAttachmentWithFallback(
          pi,
          { version: 1, action: "detach", agentId: null, updatedAt: new Date().toISOString() },
          deps.onAttachment,
        );
        detached = true;
        detachError = detachRes.error;
      }
      return makeJsonResult({
        agentId: result.agentId,
        deleted: true,
        detached,
        ...(detachError ? { detachError } : {}),
      });
    },
  });
}

function registerListExpertVersionsTool<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerReadTool: CosmosReadToolRegistrar<TObject>,
): void {
  registerReadTool({
    name: "cosmos_list_expert_versions",
    label: "Cosmos: List Expert Versions",
    description:
      "List version history for an Augment Cosmos expert, or inspect a single version by resourceVersion.",
    parameters: Type.Object(
      {
        expertId: singleLineIdSchema(Type, "Expert ID to inspect version history for."),
        limit: Type.Optional(
          Type.Number({
            minimum: 1,
            maximum: MAX_LIST_LIMIT,
            description: "Max versions to return (1-100).",
          }),
        ),
        resourceVersion: Type.Optional(
          Type.Number({
            minimum: 0,
            description: "Optional version number (>= 0) to inspect a single expert version.",
          }),
        ),
        includeInstructions: Type.Optional(
          Type.Boolean({
            description:
              "Include untrusted-labeled systemPrompt and userInstructions (default false).",
          }),
        ),
      },
      { additionalProperties: false },
    ),
    handler: async ({ params, signal, settings, transport }) => {
      const expertId = validateRequiredId(params.expertId, "expertId");
      const includeInstructions = readOptionalBoolean(params, "includeInstructions") === true;
      const envelope = {
        untrustedContentLabel: UNTRUSTED_EXPERT_LABEL,
        expertId: neutralizeText(expertId),
      };
      if (params.resourceVersion !== undefined) {
        const resourceVersion = requireNonNegativeSafeInt(
          params.resourceVersion,
          "resourceVersion",
          "cosmos_list_expert_versions",
        );
        const version = await getExpertVersion(transport, { expertId, resourceVersion, signal });
        const stub = {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_EXPERT_LABEL,
          resourceVersion: version.resourceVersion,
          scope: version.scope,
          truncated: true as const,
        };
        return budgetedItemPayload(envelope, "version", stub, (remaining) =>
          renderWithinBudget(
            includeInstructions
              ? Math.min(
                  settings.transcriptMaxCharsPerBlock,
                  Math.max(0, Math.floor(remaining / 2)),
                )
              : remaining,
            remaining,
            (budget) => summarizeExpertVersion(version, includeInstructions, budget),
          ),
        );
      }
      const limit = parseOptionalLimit(params.limit, "limit", MAX_LIST_LIMIT);
      const res = await listExpertVersions(transport, { expertId, limit, signal });
      return budgetedListPayload(envelope, "versions", res.versions, (v, remaining) =>
        renderWithinBudget(
          includeInstructions
            ? Math.min(settings.transcriptMaxCharsPerBlock, Math.max(0, Math.floor(remaining / 2)))
            : remaining,
          remaining,
          (budget) => summarizeExpertVersion(v, includeInstructions, budget),
        ),
      );
    },
  });
}

function renderSkillDetailPayload(
  detail: CosmosSkillDetail,
  includeFiles: boolean,
  maxCharsPerFile: number,
  totalBudget: number,
) {
  const activeVersion = pickSkillVersion(detail.current, detail.versions);
  const skillSummary = summarizeSkillForAutomation(
    detail.skill,
    Math.max(0, Math.floor(totalBudget / 2)),
  );
  const activeChangeNote =
    activeVersion?.changeNote !== undefined ? clipNeutralized(activeVersion.changeNote) : undefined;
  const baseOverhead = JSON.stringify({
    untrusted: true,
    untrustedContentLabel: UNTRUSTED_SKILL_HEADER,
    skill: skillSummary,
    ...(activeVersion
      ? {
          currentVersion: {
            number: activeVersion.number,
            state: activeVersion.state,
            ...(activeChangeNote !== undefined ? { changeNote: activeChangeNote } : {}),
            checks: [],
            checksTruncated: true,
            checksOmittedCount: activeVersion.checks.length,
            fileCount: activeVersion.fileCount,
          },
        }
      : {}),
    versions: [],
    versionsTruncated: true,
    versionsOmittedCount: detail.versions.length,
    ...(includeFiles ? { filesText: "" } : {}),
  }).length;
  const sharedBudget = Math.max(0, totalBudget - baseOverhead);
  const collectedChecks = activeVersion
    ? collectWithinBudget(
        activeVersion.checks,
        Math.max(
          0,
          Math.floor(sharedBudget / (includeFiles || detail.versions.length > 0 ? 2 : 1)),
        ),
        (c) => ({
          name: cleanMetadata(c.name) ?? "",
          status: cleanMetadata(c.status) ?? "",
          ...(c.message !== undefined ? { message: clipNeutralized(c.message) } : {}),
        }),
      )
    : undefined;
  const remainingAfterChecks = Math.max(
    0,
    sharedBudget - (collectedChecks ? JSON.stringify(collectedChecks.items).length : 0),
  );
  const collectedVersions = collectWithinBudget(
    detail.versions,
    Math.max(0, Math.floor(remainingAfterChecks / (includeFiles ? 2 : 1))),
    (v) => ({
      number: v.number,
      state: v.state,
      ...(v.changeNote !== undefined ? { changeNote: clipNeutralized(v.changeNote) } : {}),
      fileCount: v.fileCount,
    }),
  );
  const remainingForFiles = Math.max(
    0,
    remainingAfterChecks - JSON.stringify(collectedVersions.items).length,
  );
  let filesText: string | undefined;
  if (includeFiles) {
    let filesBudget = remainingForFiles;
    filesText = formatUntrustedSkillFiles(activeVersion?.files ?? [], {
      maxCharsPerFile,
      maxTotalChars: filesBudget,
    });
    // Shrink raw file budget when JSON escaping expands filesText past remainingForFiles.
    while (filesBudget > 0 && JSON.stringify(filesText).length > remainingForFiles) {
      filesBudget = Math.floor(filesBudget / 2);
      filesText = formatUntrustedSkillFiles(activeVersion?.files ?? [], {
        maxCharsPerFile,
        maxTotalChars: filesBudget,
      });
    }
  }
  return {
    untrustedContentLabel: UNTRUSTED_SKILL_HEADER,
    skill: skillSummary,
    ...(activeVersion && collectedChecks
      ? {
          currentVersion: {
            number: activeVersion.number,
            state: activeVersion.state,
            ...(activeChangeNote !== undefined ? { changeNote: activeChangeNote } : {}),
            checks: collectedChecks.items,
            ...(collectedChecks.truncated
              ? { checksTruncated: true, checksOmittedCount: collectedChecks.omittedCount }
              : {}),
            fileCount: activeVersion.fileCount,
          },
        }
      : {}),
    versions: collectedVersions.items,
    ...(collectedVersions.truncated
      ? { versionsTruncated: true, versionsOmittedCount: collectedVersions.omittedCount }
      : {}),
    ...(filesText !== undefined ? { filesText } : {}),
  };
}

function registerSkillReadTools<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerReadTool: CosmosReadToolRegistrar<TObject>,
): void {
  registerReadTool({
    name: "cosmos_list_skills",
    label: "Cosmos: List Skills",
    description: "List available Augment Cosmos cloud skills.",
    parameters: Type.Object(
      {
        query: Type.Optional(Type.String({ description: "Optional search query for skills." })),
        spaceId: Type.Optional(singleLineIdSchema(Type, "Filter by Space ID.")),
      },
      { additionalProperties: false },
    ),
    handler: async ({ params, signal, settings, transport }) => {
      const query = readOptionalString(params, "query");
      const spaceId = resolveSpaceFilter(params.spaceId, settings);
      const res = await listSkills(transport, { query, spaceId, signal });
      return budgetedListPayload(
        {
          untrustedContentLabel: UNTRUSTED_SKILL_HEADER,
          ...(res.unavailable ? { unavailable: true } : {}),
        },
        "skills",
        res.skills,
        (s, remaining) =>
          renderWithinBudget(remaining, remaining, (budget) =>
            summarizeSkillForAutomation(s, budget),
          ),
      );
    },
  });

  registerReadTool({
    name: "cosmos_get_skill",
    label: "Cosmos: Get Skill",
    description:
      "Inspect an Augment Cosmos cloud skill and optionally include its untrusted-delimited files.",
    parameters: Type.Object(
      {
        skillId: singleLineIdSchema(Type, "Cloud skill ID to inspect."),
        includeFiles: Type.Optional(
          Type.Boolean({ description: "Include untrusted-delimited skill files (default true)." }),
        ),
      },
      { additionalProperties: false },
    ),
    handler: async ({ params, signal, settings, transport }) => {
      const skillId = validateRequiredId(params.skillId, "skillId");
      const includeFiles = readOptionalBoolean(params, "includeFiles") ?? true;
      const detail = await getSkill(transport, skillId, signal);
      return budgetedFramedPayload((totalBudget) =>
        renderSkillDetailPayload(
          detail,
          includeFiles,
          settings.transcriptMaxCharsPerBlock,
          totalBudget,
        ),
      );
    },
  });
}

function registerTriggerEventReadTools<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
  registerReadTool: CosmosReadToolRegistrar<TObject>,
): void {
  registerReadTool({
    name: "cosmos_list_triggers",
    label: "Cosmos: List Triggers",
    description:
      "List Augment Cosmos event source triggers, or inspect a single trigger by eventSourceId (secret config fields redacted).",
    parameters: Type.Object(
      {
        eventSourceId: Type.Optional(
          singleLineIdSchema(Type, "Optional event source ID to inspect a single trigger."),
        ),
      },
      { additionalProperties: false },
    ),
    handler: async ({ params, signal, settings, transport }) => {
      if (params.eventSourceId !== undefined) {
        const eventSourceId = validateRequiredId(params.eventSourceId, "eventSourceId");
        const src = await getEventSource(transport, eventSourceId, signal);
        return budgetedItemPayload(
          { untrustedContentLabel: UNTRUSTED_TRIGGER_HEADER },
          "eventSource",
          { eventSourceId: cleanId(src.eventSourceId) ?? "" },
          (remaining) =>
            renderWithinBudget(
              Math.min(settings.transcriptMaxCharsPerBlock, remaining),
              remaining,
              (budget) => summarizeEventSource(src, budget),
            ),
        );
      }
      const res = await listEventSources(transport, signal);
      return budgetedListPayload(
        {
          untrustedContentLabel: UNTRUSTED_TRIGGER_HEADER,
          ...(res.unavailable ? { unavailable: true } : {}),
        },
        "eventSources",
        res.eventSources,
        (src, remaining) =>
          renderWithinBudget(settings.transcriptMaxCharsPerBlock, remaining, (budget) =>
            summarizeEventSource(src, budget),
          ),
      );
    },
  });

  registerReadTool({
    name: "cosmos_list_events",
    label: "Cosmos: List Events",
    description:
      "List recent Augment Cosmos cloud events with secret-redacted, untrusted-delimited payloads.",
    parameters: Type.Object(
      {
        limit: Type.Optional(
          Type.Number({
            minimum: 1,
            maximum: MAX_LIST_LIMIT,
            description: "Max events to return (1-100).",
          }),
        ),
        pageToken: Type.Optional(
          Type.String({ description: "Pagination token from a previous response." }),
        ),
        source: Type.Optional(Type.String({ description: "Filter by event source." })),
        eventType: Type.Optional(Type.String({ description: "Filter by event type." })),
        since: Type.Optional(
          Type.String({ description: "Filter events received at or after this ISO timestamp." }),
        ),
        until: Type.Optional(
          Type.String({ description: "Filter events received at or before this ISO timestamp." }),
        ),
        filterPayload: Type.Optional(
          Type.String({ description: "Optional payload filter query." }),
        ),
      },
      { additionalProperties: false },
    ),
    handler: async ({ params, signal, settings, transport }) => {
      const limit = parseOptionalLimit(params.limit, "limit", MAX_LIST_LIMIT);
      const res = await listEvents(transport, {
        limit,
        pageToken: readOptionalString(params, "pageToken"),
        source: readOptionalString(params, "source"),
        eventType: readOptionalString(params, "eventType"),
        since: readOptionalString(params, "since"),
        until: readOptionalString(params, "until"),
        filterPayload: readOptionalString(params, "filterPayload"),
        signal,
      });
      return budgetedListPayload(
        {
          untrustedContentLabel: UNTRUSTED_EVENT_HEADER,
          ...cleanNextPageTokenField(res.nextPageToken),
          ...(res.totalCount !== undefined ? { totalCount: res.totalCount } : {}),
          ...(res.unavailable ? { unavailable: true } : {}),
        },
        "events",
        res.events,
        (ev, remaining) =>
          renderWithinBudget(settings.transcriptMaxCharsPerBlock, remaining, (budget) =>
            summarizeEvent(ev, budget),
          ),
      );
    },
  });
}

function parseSessionOpsInput(params: Record<string, unknown>): SessionOpsMutationInput {
  const action = params.action;
  if (action === "pin" || action === "unpin") {
    return { action, agentId: validateRequiredId(params.agentId, "agentId") };
  }
  if (action === "set_model") {
    return {
      action,
      agentId: validateRequiredId(params.agentId, "agentId"),
      model: validateRequiredId(params.model, "model"),
    };
  }
  if (action === "set_tag" || action === "delete_tag") {
    const agentId = validateRequiredId(params.agentId, "agentId");
    const key = validateSingleLineInput(params.key, "key", {
      required: true,
      maxLength: MAX_METADATA_FIELD_CHARS,
    });
    if (action === "delete_tag") {
      if (params.value !== undefined && params.value !== "") {
        throw new Error("Invalid value: must be omitted or empty for delete_tag.");
      }
      return { action, agentId, key };
    }
    const value = validateSingleLineInput(params.value, "value", {
      required: true,
      maxLength: MAX_METADATA_FIELD_CHARS,
    });
    return { action, agentId, key, value };
  }
  if (action === "request_mcp_server") {
    return {
      action,
      agentId: validateRequiredId(params.agentId, "agentId"),
      mcpConfigId: validateRequiredId(params.mcpConfigId, "mcpConfigId"),
      requestId: validateOptionalId(params.requestId, "requestId"),
    };
  }
  if (action === "refresh_git_credentials") {
    const hasAgent = params.agentId !== undefined;
    const hasDaemon = params.daemonVmId !== undefined;
    if (hasAgent === hasDaemon) {
      throw new Error("Invalid target: specify exactly one of agentId or daemonVmId.");
    }
    return {
      action,
      ...(hasAgent
        ? { agentId: validateRequiredId(params.agentId, "agentId") }
        : { daemonVmId: validateRequiredId(params.daemonVmId, "daemonVmId") }),
      owner: validateOptionalId(params.owner, "owner"),
      skipCache: readOptionalBoolean(params, "skipCache"),
      requestId: validateOptionalId(params.requestId, "requestId"),
    };
  }
  throw new Error(
    "Invalid action: expected one of pin, unpin, set_model, set_tag, delete_tag, request_mcp_server, refresh_git_credentials.",
  );
}

function presentSessionOpsResult<TSchema, TObject extends TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
  result: SessionOpsMutationResult,
): CosmosToolResult {
  if (result.action === "pin" || result.action === "unpin") {
    return makeJsonResult({
      action: result.action,
      agentId: result.agentId,
      pinned: result.pinned,
    });
  }
  if (result.action === "set_model") {
    let attachmentSynced = false;
    let attachError: string | undefined;
    if (deps.getAttachment()?.agentId === result.agentId) {
      const syncRes = syncAttachmentWithFallback(
        pi,
        {
          version: 1,
          action: "sync",
          agentId: result.agentId,
          model: result.model,
          updatedAt: new Date().toISOString(),
        },
        deps.onAttachment,
      );
      attachmentSynced = syncRes.saved;
      attachError = syncRes.error;
    }
    return makeJsonResult({
      action: result.action,
      agentId: result.agentId,
      model: result.model,
      attachmentSynced,
      ...(attachError ? { attachError } : {}),
    });
  }
  if (result.action === "set_tag") {
    return makeJsonResult({
      action: result.action,
      session: summarizeSession(result.updated),
      key: result.key,
      value: result.value,
    });
  }
  if (result.action === "delete_tag") {
    return makeJsonResult({
      action: result.action,
      session: summarizeSession(result.updated),
      key: result.key,
      deleted: true,
    });
  }
  if (result.action === "request_mcp_server") {
    return makeJsonResult({
      action: result.action,
      agentId: result.agentId,
      mcpConfigId: result.mcpConfigId,
      ...result.response,
    });
  }
  return makeJsonResult({
    action: result.action,
    ...(result.agentId !== undefined
      ? { agentId: result.agentId }
      : { daemonVmId: result.daemonVmId }),
    host: "github.com",
    ...(result.owner ? { owner: result.owner } : {}),
    ...(result.skipCache !== undefined ? { skipCache: result.skipCache } : {}),
    ...result.response,
  });
}

function registerSessionOpsTool<TSchema, TObject extends TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
): void {
  const { Type } = pi.typebox;
  deps.registerMutatingTool({
    name: "cosmos_session_ops",
    label: "Cosmos: Session Ops",
    description:
      "Manage an Augment Cosmos cloud session (pin, unpin, set_model, set_tag, delete_tag, request_mcp_server, refresh_git_credentials). Requires interactive TUI one-shot approval. Use cosmos_archive_session for archive/unarchive.",
    parameters: Type.Object(
      {
        action: Type.Union(
          [
            Type.Literal("pin"),
            Type.Literal("unpin"),
            Type.Literal("set_model"),
            Type.Literal("set_tag"),
            Type.Literal("delete_tag"),
            Type.Literal("request_mcp_server"),
            Type.Literal("refresh_git_credentials"),
          ],
          { description: "Session operation to perform." },
        ),
        agentId: Type.Optional(
          singleLineIdSchema(
            Type,
            "Target cloud session agent ID (required for all actions except daemonVmId target on refresh_git_credentials).",
          ),
        ),
        daemonVmId: Type.Optional(
          singleLineIdSchema(
            Type,
            "Target daemon VM ID (refresh_git_credentials only; mutually exclusive with agentId).",
          ),
        ),
        model: Type.Optional(singleLineIdSchema(Type, "Model ID (required for set_model).")),
        key: Type.Optional(
          singleLineIdSchema(Type, "Tag key (required for set_tag and delete_tag)."),
        ),
        value: Type.Optional(
          Type.String({
            description:
              "Tag value (non-empty single-line, max 500 chars for set_tag; omitted or empty for delete_tag).",
          }),
        ),
        mcpConfigId: Type.Optional(
          singleLineIdSchema(Type, "MCP config ID (required for request_mcp_server)."),
        ),
        requestId: Type.Optional(singleLineIdSchema(Type, "Optional idempotency request ID.")),
        owner: Type.Optional(
          singleLineIdSchema(
            Type,
            "Optional GitHub owner for refresh_git_credentials (host is always github.com).",
          ),
        ),
        skipCache: Type.Optional(
          Type.Boolean({ description: "Skip cache on refresh_git_credentials." }),
        ),
      },
      { additionalProperties: false },
    ),
    spec: sessionOpsMutationSpec,
    parseInput: ({ params }) => parseSessionOpsInput(params),
    presentResult: ({ result }) => presentSessionOpsResult(pi, deps, result),
  });
}

/** Registers environment listing, session lifecycle/ops, Expert versions, and skill/trigger/event read tools. */
export function registerCosmosOpsTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
): void {
  const { Type } = pi.typebox;
  registerListEnvironmentsTool(Type, deps.registerReadTool);
  registerCreateSessionTool(Type, deps);
  registerRenameSessionTool(pi, deps);
  registerArchiveDeleteSessionTools(pi, deps);
  registerListExpertVersionsTool(Type, deps.registerReadTool);
  registerSkillReadTools(Type, deps.registerReadTool);
  registerTriggerEventReadTools(Type, deps.registerReadTool);
  registerSessionOpsTool(pi, deps);
}
