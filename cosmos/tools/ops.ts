// Acyclic Cosmos tool registrations: environments, session lifecycle, expert versions, skills, triggers, and events.
// Imports only leaf modules (no runtime import of client.ts, tools.ts, or ui.ts).

import { requireNonNegativeSafeInt } from "../client-core.ts";
import {
  UNTRUSTED_ENVIRONMENT_LABEL,
  UNTRUSTED_EVENT_HEADER,
  UNTRUSTED_EXPERT_LABEL,
  UNTRUSTED_SKILL_HEADER,
  UNTRUSTED_TRIGGER_HEADER,
  buildActionApprovalPrompt,
  cleanOneLine,
  clipTextToBudget,
  formatApprovalPrompt,
  formatUntrustedEventPayload,
  formatUntrustedSkillFiles,
  type ApprovalPromptField,
} from "../format.ts";
import type { CosmosExtensionContextLike } from "../guards.ts";
import type { CosmosSettings } from "../settings.ts";
import type { CosmosUxContextLike } from "../ux.ts";
import {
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
  makeErrorResult,
  makeJsonResult,
  neutralizeText,
  readOptionalBoolean,
  readOptionalString,
  renderWithinBudget,
  resolveSpaceFilter,
  summarizeEnvironment,
  summarizeEventSource,
  summarizePoolDaemon,
  summarizeSession,
  summarizeSkillForAutomation,
  trySaveAttachment,
  validateOptionalId,
  validateOptionalMessage,
  validateRequiredId,
  validateSingleLineInput,
  validateTags,
  type CosmosClientLike,
  type CosmosToolResult,
  type CosmosToolUpdatePayload,
  type CosmosToolsApiLike,
  type SummarizedEnvironment,
} from "../tools-shared.ts";
import type {
  CosmosAgent,
  CosmosAgentStatus,
  CosmosApprovalPrompt,
  CosmosAttachmentEntry,
  CosmosCloudEvent,
  CosmosExpertVersion,
  CosmosPoolDaemon,
  CosmosSkillVersion,
} from "../types.ts";

const ENVIRONMENT_KIND_CODES: Readonly<Record<"base_image" | "daemon_pool" | "daemon", number[]>> = {
  base_image: [1],
  daemon_pool: [2],
  daemon: [3],
};

export interface CosmosMutatingPreflightResult {
  prompt: CosmosApprovalPrompt;
  commit: (freshSettings: CosmosSettings, pollSignal: AbortSignal | undefined) => Promise<CosmosToolResult>;
}

export interface FinishCreatedSessionInput {
  client: CosmosClientLike;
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

export interface CosmosOpsToolsDeps<TSchema = unknown, TObject extends TSchema = TSchema> {
  registerReadTool: (
    name: string,
    label: string,
    description: string,
    parameters: TObject,
    handler: (
      params: Record<string, unknown>,
      signal: AbortSignal | undefined,
      ctx: CosmosExtensionContextLike,
      settings: CosmosSettings,
      client: CosmosClientLike,
    ) => Promise<unknown>,
  ) => void;
  registerMutatingTool: (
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
      client: CosmosClientLike,
    ) => Promise<CosmosMutatingPreflightResult>,
  ) => void;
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
  const description = cfg?.description !== undefined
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
    ...(name !== undefined ? { name: name.text, ...(name.truncated ? { nameTruncated: true } : {}) } : {}),
    ...(description !== undefined
      ? { description: description.text, ...(description.truncated ? { descriptionTruncated: true } : {}) }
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
  const systemPrompt = cfg?.sessionConfig?.systemPrompt !== undefined
    ? clipTextToBudget(neutralizeText(cfg.sessionConfig.systemPrompt), maxChars)
    : undefined;
  const userInstructions = cfg?.userInstructions !== undefined
    ? clipTextToBudget(neutralizeText(cfg.userInstructions), maxChars)
    : undefined;
  return {
    ...base,
    ...(systemPrompt
      ? { systemPrompt: systemPrompt.text, systemPromptTruncated: systemPrompt.truncated }
      : {}),
    ...(userInstructions
      ? { userInstructions: userInstructions.text, userInstructionsTruncated: userInstructions.truncated }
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
    source: neutralizeText(cleanOneLine(ev.source, "", MAX_METADATA_FIELD_CHARS)),
    eventType: neutralizeText(cleanOneLine(ev.eventType, "", MAX_METADATA_FIELD_CHARS)),
    ...(ev.receivedAt !== undefined ? { receivedAt: neutralizeText(cleanOneLine(ev.receivedAt, "", MAX_METADATA_FIELD_CHARS)) } : {}),
    ...(ev.tenantId !== undefined ? { tenantId: cleanId(ev.tenantId) ?? "" } : {}),
    ...(ev.userId !== undefined ? { userId: cleanId(ev.userId) ?? "" } : {}),
    payload: formatUntrustedEventPayload(ev.payloadJson, maxPayloadChars),
  };
}

export function registerCosmosOpsTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
): void {
  const { Type } = pi.typebox;
  const singleLineIdSchema = (description: string) =>
    Type.String({ minLength: 1, pattern: SINGLE_LINE_SCHEMA_PATTERN, description });
  const singleLineNameSchema = (description: string) =>
    Type.String({
      minLength: 1,
      maxLength: MAX_AGENT_NAME_CHARS,
      pattern: SINGLE_LINE_SCHEMA_PATTERN,
      description,
    });

  deps.registerReadTool(
    "cosmos_list_environments",
    "Cosmos: List Environments",
    "List available Augment Cosmos cloud environments (base images, daemon pools, and daemons).",
    Type.Object(
      {
        kind: Type.Optional(
          Type.Union([
            Type.Literal("base_image"),
            Type.Literal("daemon_pool"),
            Type.Literal("daemon"),
          ]),
        ),
        spaceId: Type.Optional(singleLineIdSchema("Filter by Space ID.")),
        searchQuery: Type.Optional(Type.String({ description: "Search query for environment names." })),
        includeDeleted: Type.Optional(Type.Boolean({ description: "Include deleted environments." })),
        ownedOnly: Type.Optional(Type.Boolean({ description: "Only return environments owned by the current user." })),
        includePoolDaemons: Type.Optional(Type.Boolean({ description: "Fetch connected daemons for each daemon pool (default false)." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, client) => {
      if (!client.listCloudEnvironments) {
        throw new Error("Cosmos client does not support listCloudEnvironments.");
      }
      const kinds = resolveEnvironmentKinds(params.kind);
      const spaceId = resolveSpaceFilter(params.spaceId, settings);
      const searchQuery = readOptionalString(params, "searchQuery");
      const includeDeleted = readOptionalBoolean(params, "includeDeleted");
      const ownedOnly = readOptionalBoolean(params, "ownedOnly");
      const includePoolDaemons = readOptionalBoolean(params, "includePoolDaemons") === true;
      const res = await client.listCloudEnvironments({
        kinds,
        spaceId,
        searchQuery,
        includeDeleted,
        ownedOnly,
        signal,
      });
      const listPoolDaemons = includePoolDaemons ? client.listPoolDaemons?.bind(client) : undefined;
      const rawEntries: Array<{
        env: typeof res.environments[number];
        daemons?: CosmosPoolDaemon[];
        daemonsError?: string;
      }> = [];
      for (const env of res.environments) {
        let daemons: CosmosPoolDaemon[] | undefined;
        let daemonsError: string | undefined;
        if (listPoolDaemons && env.kind === "daemon_pool" && env.id) {
          try {
            const daemonRes = await listPoolDaemons(env.id, signal);
            daemons = daemonRes.daemons.map(summarizePoolDaemon);
          } catch (err) {
            if (signal?.aborted) throw err;
            daemonsError = clipNeutralized(formatErrorMessage(err));
          }
        }
        rawEntries.push({ env, daemons, daemonsError });
      }
      return budgetedListPayload(
        {
          untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
          ...(res.unavailable ? { unavailable: true } : {}),
        },
        "environments",
        rawEntries,
        ({ env, daemons, daemonsError }, remaining): SummarizedEnvironmentEntry =>
          renderWithinBudget(remaining, remaining, (budget) => {
            const base = summarizeEnvironment(env, budget);
            const cappedDaemons = daemons ? capArrayByBudget(daemons, budget) : undefined;
            return {
              ...base,
              ...(cappedDaemons !== undefined ? { daemons: cappedDaemons.items } : {}),
              ...(cappedDaemons && cappedDaemons.omittedCount > 0
                ? { daemonsOmittedCount: cappedDaemons.omittedCount }
                : {}),
              ...(daemonsError !== undefined ? { daemonsError } : {}),
            };
          }),
      );
    },
  );

  deps.registerMutatingTool(
    "cosmos_create_session",
    "Cosmos: Create Session",
    "Create a standalone Augment Cosmos cloud session (requires interactive TUI one-shot approval).",
    Type.Object(
      {
        agentName: singleLineNameSchema("Display name for the new cloud session (single-line printable, max 120 chars)."),
        model: Type.Optional(singleLineIdSchema("Optional model identifier.")),
        initialMessage: Type.Optional(Type.String({ description: "Optional initial message sent to the new cloud session." })),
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
        wait: Type.Optional(Type.Boolean({ description: "Wait and poll until the first turn settles." })),
        pollTimeoutSeconds: Type.Optional(Type.Number({ minimum: MIN_POLL_TIMEOUT_SECONDS, maximum: MAX_POLL_TIMEOUT_SECONDS })),
        attach: Type.Optional(Type.Boolean({ description: "Attach the created session to this OMP branch." })),
      },
      { additionalProperties: false },
    ),
    async (params, _signal, onUpdate, ctx, settings, client) => {
      if (!client.createStandaloneAgent) {
        throw new Error("Cosmos client does not support createStandaloneAgent.");
      }
      const createStandaloneAgent = client.createStandaloneAgent.bind(client);
      const agentName = validateSingleLineInput(params.agentName, "agentName", {
        required: true,
        maxLength: MAX_AGENT_NAME_CHARS,
        displayName: true,
      }) as string;
      const model = validateOptionalId(params.model, "model");
      const initialMessage = validateOptionalMessage(params.initialMessage);
      const tags = validateTags(params.tags);
      const waitOpt = readOptionalBoolean(params, "wait");
      const pollTimeoutOpt = clampInteger(
        params.pollTimeoutSeconds,
        settings.pollTimeoutSeconds,
        MIN_POLL_TIMEOUT_SECONDS,
        MAX_POLL_TIMEOUT_SECONDS,
        "pollTimeoutSeconds",
      );
      const attachOpt = readOptionalBoolean(params, "attach") === true;
      const prompt = formatApprovalPrompt({
        action: "create_session",
        agentName,
        model,
        tags,
        message: initialMessage,
      });
      return {
        prompt,
        commit: async (freshSettings, pollSignal) => {
          let created: CosmosAgent;
          try {
            created = await createStandaloneAgent({
              agentName,
              model,
              initialMessage,
              tags,
              signal: pollSignal,
            });
          } catch (err) {
            return makeErrorResult(
              `Cosmos create-session did not return a confirmed response (remote creation may have succeeded; check cosmos_list_sessions before retrying). Details: ${formatErrorMessage(err)}`,
            );
          }
          return deps.finishCreatedSession({
            client,
            agentId: created.agentId,
            agentName: created.agentName || agentName,
            initialStatus: created.status === "UNKNOWN" ? "STARTING" : created.status,
            model: created.model || model,
            spaceId: created.spaceId,
            attach: attachOpt,
            shouldWait: waitOpt ?? freshSettings.defaultWaitForCompletion,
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

  deps.registerMutatingTool(
    "cosmos_rename_session",
    "Cosmos: Rename Session",
    "Rename an Augment Cosmos cloud session (requires interactive TUI one-shot approval).",
    Type.Object(
      {
        agentId: singleLineIdSchema("Cloud session agent ID to rename."),
        newName: singleLineNameSchema("New display name (single-line printable, max 120 chars)."),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      if (!client.renameAgent) {
        throw new Error("Cosmos client does not support renameAgent.");
      }
      const renameAgent = client.renameAgent.bind(client);
      const agentId = validateRequiredId(params.agentId, "agentId");
      const newName = validateSingleLineInput(params.newName, "newName", {
        required: true,
        maxLength: MAX_AGENT_NAME_CHARS,
        displayName: true,
      }) as string;
      const agent = await client.getAgent(agentId, signal);
      const prompt = formatApprovalPrompt({
        action: "rename_session",
        agent,
        agentId,
        newName,
      });
      return {
        prompt,
        commit: async (_freshSettings, pollSignal) => {
          let renamed: CosmosAgent;
          try {
            renamed = await renameAgent(agentId, newName, pollSignal);
          } catch (err) {
            return makeErrorResult(
              `Cosmos rename-session did not return a confirmed response (the remote rename may already have taken effect). Details: ${formatErrorMessage(err)}`,
            );
          }
          const resolvedName = renamed.agentName || newName;
          let attachmentSynced = false;
          let attachError: string | undefined;
          if (deps.getAttachment()?.agentId === agentId) {
            const syncEntry: CosmosAttachmentEntry = {
              version: 1,
              action: "sync",
              agentId,
              agentName: resolvedName,
              updatedAt: new Date().toISOString(),
            };
            const syncRes = trySaveAttachment(pi, syncEntry, deps.onAttachment);
            if (syncRes.error && !syncRes.saved) {
              deps.onAttachment?.(syncEntry);
            }
            attachmentSynced = syncRes.saved;
            attachError = syncRes.error;
          }
          return makeJsonResult({
            ...summarizeSession({ ...renamed, agentName: resolvedName }),
            attachmentSynced,
            ...(attachError ? { attachError } : {}),
          });
        },
      };
    },
  );

  deps.registerMutatingTool(
    "cosmos_archive_session",
    "Cosmos: Archive Session",
    "Archive or unarchive an Augment Cosmos cloud session (requires interactive TUI one-shot approval).",
    Type.Object(
      {
        agentId: singleLineIdSchema("Cloud session agent ID to archive or unarchive."),
        archive: Type.Optional(Type.Boolean({ description: "True to archive (default), false to unarchive." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      const agentId = validateRequiredId(params.agentId, "agentId");
      const archive = readOptionalBoolean(params, "archive") ?? true;
      const mutate = archive ? client.archiveAgent?.bind(client) : client.unarchiveAgent?.bind(client);
      if (!mutate) {
        throw new Error(`Cosmos client does not support ${archive ? "archiveAgent" : "unarchiveAgent"}.`);
      }
      const agent = await client.getAgent(agentId, signal);
      const action = archive ? "archive_session" : "unarchive_session";
      const prompt = formatApprovalPrompt({ action, agent, agentId });
      return {
        prompt,
        commit: async (_freshSettings, pollSignal) => {
          try {
            await mutate(agentId, pollSignal);
          } catch (err) {
            return makeErrorResult(
              `Cosmos ${action} did not return a confirmed response (the remote action may already have taken effect). Details: ${formatErrorMessage(err)}`,
            );
          }
          return makeJsonResult({ agentId, archived: archive });
        },
      };
    },
  );

  deps.registerMutatingTool(
    "cosmos_delete_session",
    "Cosmos: Delete Session",
    "Permanently delete an Augment Cosmos cloud session (opt-in; requires enableDestructiveSessionTools and interactive TUI one-shot approval).",
    Type.Object(
      {
        agentId: singleLineIdSchema("Cloud session agent ID to permanently delete."),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      if (!client.deleteAgent) {
        throw new Error("Cosmos client does not support deleteAgent.");
      }
      const deleteAgent = client.deleteAgent.bind(client);
      const agentId = validateRequiredId(params.agentId, "agentId");
      const agent = await client.getAgent(agentId, signal);
      const prompt = formatApprovalPrompt({
        action: "delete_session",
        agent,
        agentId,
      });
      return {
        prompt,
        commit: async (_freshSettings, pollSignal) => {
          try {
            await deleteAgent(agentId, pollSignal);
          } catch (err) {
            return makeErrorResult(
              `Cosmos delete-session did not return a confirmed response (the remote session may already have been deleted). Details: ${formatErrorMessage(err)}`,
            );
          }
          let detached = false;
          let detachError: string | undefined;
          if (deps.getAttachment()?.agentId === agentId) {
            deps.abortAndRotateLifecycle?.("cosmos_delete_session");
            const detachEntry: CosmosAttachmentEntry = {
              version: 1,
              action: "detach",
              agentId: null,
              updatedAt: new Date().toISOString(),
            };
            const detachRes = trySaveAttachment(pi, detachEntry, deps.onAttachment);
            if (detachRes.error && !detachRes.saved) {
              deps.onAttachment?.(detachEntry);
            }
            detached = true;
            detachError = detachRes.error;
          }
          return makeJsonResult({
            agentId,
            deleted: true,
            detached,
            ...(detachError ? { detachError } : {}),
          });
        },
      };
    },
  );

  deps.registerReadTool(
    "cosmos_list_expert_versions",
    "Cosmos: List Expert Versions",
    "List version history for an Augment Cosmos expert, or inspect a single version by resourceVersion.",
    Type.Object(
      {
        expertId: singleLineIdSchema("Expert ID to inspect version history for."),
        limit: Type.Optional(Type.Number({ minimum: 1, maximum: MAX_LIST_LIMIT, description: "Max versions to return (1-100)." })),
        resourceVersion: Type.Optional(Type.Number({ minimum: 0, description: "Optional version number (>= 0) to inspect a single expert version." })),
        includeInstructions: Type.Optional(Type.Boolean({ description: "Include untrusted-labeled systemPrompt and userInstructions (default false)." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, client) => {
      const expertId = validateRequiredId(params.expertId, "expertId");
      const includeInstructions = readOptionalBoolean(params, "includeInstructions") === true;
      const envelope = {
        untrustedContentLabel: UNTRUSTED_EXPERT_LABEL,
        expertId: neutralizeText(expertId),
      };
      if (params.resourceVersion !== undefined) {
        if (!client.getExpertVersion) {
          throw new Error("Cosmos client does not support getExpertVersion.");
        }
        const resourceVersion = requireNonNegativeSafeInt(
          params.resourceVersion,
          "resourceVersion",
          "cosmos_list_expert_versions",
        );
        const version = await client.getExpertVersion({ expertId, resourceVersion, signal });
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
              ? Math.min(settings.transcriptMaxCharsPerBlock, Math.max(0, Math.floor(remaining / 2)))
              : remaining,
            remaining,
            (budget) => summarizeExpertVersion(version, includeInstructions, budget),
          ),
        );
      }
      if (!client.listExpertVersions) {
        throw new Error("Cosmos client does not support listExpertVersions.");
      }
      const limit = params.limit === undefined ? undefined : clampInteger(params.limit, 20, 1, MAX_LIST_LIMIT, "limit");
      const res = await client.listExpertVersions({ expertId, limit, signal });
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
  );

  deps.registerReadTool(
    "cosmos_list_skills",
    "Cosmos: List Skills",
    "List available Augment Cosmos cloud skills.",
    Type.Object(
      {
        query: Type.Optional(Type.String({ description: "Optional search query for skills." })),
        spaceId: Type.Optional(singleLineIdSchema("Filter by Space ID.")),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, client) => {
      if (!client.listSkills) {
        throw new Error("Cosmos client does not support listSkills.");
      }
      const query = readOptionalString(params, "query");
      const spaceId = resolveSpaceFilter(params.spaceId, settings);
      const res = await client.listSkills({ query, spaceId, signal });
      return budgetedListPayload(
        {
          untrustedContentLabel: UNTRUSTED_SKILL_HEADER,
          ...(res.unavailable ? { unavailable: true } : {}),
        },
        "skills",
        res.skills,
        (s, remaining) => renderWithinBudget(remaining, remaining, (budget) => summarizeSkillForAutomation(s, budget)),
      );
    },
  );

  deps.registerReadTool(
    "cosmos_get_skill",
    "Cosmos: Get Skill",
    "Inspect an Augment Cosmos cloud skill and optionally include its untrusted-delimited files.",
    Type.Object(
      {
        skillId: singleLineIdSchema("Cloud skill ID to inspect."),
        includeFiles: Type.Optional(Type.Boolean({ description: "Include untrusted-delimited skill files (default true)." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, client) => {
      if (!client.getSkill) {
        throw new Error("Cosmos client does not support getSkill.");
      }
      const skillId = validateRequiredId(params.skillId, "skillId");
      const includeFiles = readOptionalBoolean(params, "includeFiles") ?? true;
      const detail = await client.getSkill(skillId, signal);
      const activeVersion = pickSkillVersion(detail.current, detail.versions);
      return budgetedFramedPayload((totalBudget) => {
        const skillSummary = summarizeSkillForAutomation(detail.skill, Math.max(0, Math.floor(totalBudget / 2)));
        const activeChangeNote = activeVersion?.changeNote !== undefined
          ? clipNeutralized(activeVersion.changeNote)
          : undefined;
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
              Math.max(0, Math.floor(sharedBudget / (includeFiles || detail.versions.length > 0 ? 2 : 1))),
              (c) => ({
                name: neutralizeText(cleanOneLine(c.name, "", MAX_METADATA_FIELD_CHARS)),
                status: neutralizeText(cleanOneLine(c.status, "", MAX_METADATA_FIELD_CHARS)),
                ...(c.message !== undefined ? { message: clipNeutralized(c.message) } : {}),
              }),
            )
          : undefined;
        const checksUsed = collectedChecks ? JSON.stringify(collectedChecks.items).length : 0;
        const remainingAfterChecks = Math.max(0, sharedBudget - checksUsed);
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
        const versionsUsed = JSON.stringify(collectedVersions.items).length;
        const remainingForFiles = Math.max(0, remainingAfterChecks - versionsUsed);
        let filesText: string | undefined;
        if (includeFiles) {
          let filesBudget = remainingForFiles;
          filesText = formatUntrustedSkillFiles(activeVersion?.files ?? [], {
            maxCharsPerFile: settings.transcriptMaxCharsPerBlock,
            maxTotalChars: filesBudget,
          });
          // Shrink raw file budget when JSON escaping expands filesText past remainingForFiles.
          while (filesBudget > 0 && JSON.stringify(filesText).length > remainingForFiles) {
            filesBudget = Math.floor(filesBudget / 2);
            filesText = formatUntrustedSkillFiles(activeVersion?.files ?? [], {
              maxCharsPerFile: settings.transcriptMaxCharsPerBlock,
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
      });
    },
  );

  deps.registerReadTool(
    "cosmos_list_triggers",
    "Cosmos: List Triggers",
    "List Augment Cosmos event source triggers, or inspect a single trigger by eventSourceId (secret config fields redacted).",
    Type.Object(
      {
        eventSourceId: Type.Optional(singleLineIdSchema("Optional event source ID to inspect a single trigger.")),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, client) => {
      if (params.eventSourceId !== undefined) {
        if (!client.getEventSource) {
          throw new Error("Cosmos client does not support getEventSource.");
        }
        const eventSourceId = validateRequiredId(params.eventSourceId, "eventSourceId");
        const src = await client.getEventSource(eventSourceId, signal);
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
      if (!client.listEventSources) {
        throw new Error("Cosmos client does not support listEventSources.");
      }
      const res = await client.listEventSources(signal);
      return budgetedListPayload(
        {
          untrustedContentLabel: UNTRUSTED_TRIGGER_HEADER,
          ...(res.unavailable ? { unavailable: true } : {}),
        },
        "eventSources",
        res.eventSources,
        (src, remaining) =>
          renderWithinBudget(settings.transcriptMaxCharsPerBlock, remaining, (budget) => summarizeEventSource(src, budget)),
      );
    },
  );

  deps.registerReadTool(
    "cosmos_list_events",
    "Cosmos: List Events",
    "List recent Augment Cosmos cloud events with secret-redacted, untrusted-delimited payloads.",
    Type.Object(
      {
        limit: Type.Optional(Type.Number({ minimum: 1, maximum: MAX_LIST_LIMIT, description: "Max events to return (1-100)." })),
        pageToken: Type.Optional(Type.String({ description: "Pagination token from a previous response." })),
        source: Type.Optional(Type.String({ description: "Filter by event source." })),
        eventType: Type.Optional(Type.String({ description: "Filter by event type." })),
        since: Type.Optional(Type.String({ description: "Filter events received at or after this ISO timestamp." })),
        until: Type.Optional(Type.String({ description: "Filter events received at or before this ISO timestamp." })),
        filterPayload: Type.Optional(Type.String({ description: "Optional payload filter query." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, settings, client) => {
      if (!client.listEvents) {
        throw new Error("Cosmos client does not support listEvents.");
      }
      const limit = params.limit === undefined ? undefined : clampInteger(params.limit, 20, 1, MAX_LIST_LIMIT, "limit");
      const pageToken = readOptionalString(params, "pageToken");
      const source = readOptionalString(params, "source");
      const eventType = readOptionalString(params, "eventType");
      const since = readOptionalString(params, "since");
      const until = readOptionalString(params, "until");
      const filterPayload = readOptionalString(params, "filterPayload");
      const res = await client.listEvents({
        limit,
        pageToken,
        source,
        eventType,
        since,
        until,
        filterPayload,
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
          renderWithinBudget(settings.transcriptMaxCharsPerBlock, remaining, (budget) => summarizeEvent(ev, budget)),
      );
    },
  );


  deps.registerMutatingTool(
    "cosmos_session_ops",
    "Cosmos: Session Ops",
    "Manage an Augment Cosmos cloud session (pin, unpin, set_model, set_tag, delete_tag, request_mcp_server, refresh_git_credentials). Requires interactive TUI one-shot approval. Use cosmos_archive_session for archive/unarchive.",
    Type.Object(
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
        agentId: Type.Optional(singleLineIdSchema("Target cloud session agent ID (required for all actions except daemonVmId target on refresh_git_credentials).")),
        daemonVmId: Type.Optional(singleLineIdSchema("Target daemon VM ID (refresh_git_credentials only; mutually exclusive with agentId).")),
        model: Type.Optional(singleLineIdSchema("Model ID (required for set_model).")),
        key: Type.Optional(singleLineIdSchema("Tag key (required for set_tag and delete_tag).")),
        value: Type.Optional(Type.String({ description: "Tag value (non-empty single-line for set_tag; omitted or empty for delete_tag)." })),
        mcpConfigId: Type.Optional(singleLineIdSchema("MCP config ID (required for request_mcp_server).")),
        requestId: Type.Optional(singleLineIdSchema("Optional idempotency request ID.")),
        owner: Type.Optional(singleLineIdSchema("Optional GitHub owner for refresh_git_credentials (host is always github.com).")),
        skipCache: Type.Optional(Type.Boolean({ description: "Skip cache on refresh_git_credentials." })),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      const action = params.action;
      if (action === "pin" || action === "unpin") {
        const fn = action === "pin" ? client.pinSession?.bind(client) : client.unpinSession?.bind(client);
        if (!fn) {
          throw new Error(`Cosmos client does not support ${action === "pin" ? "pinSession" : "unpinSession"}.`);
        }
        const agentId = validateRequiredId(params.agentId, "agentId");
        let targetName: string | undefined;
        try {
          const agent = await client.getAgent(agentId, signal);
          targetName = agent.agentName || undefined;
        } catch (err) {
          if (signal?.aborted) throw err;
        }
        const fields: ApprovalPromptField[] = [{ label: "Target Session ID", value: agentId, exact: true }];
        if (targetName) fields.push({ label: "Session Name", value: targetName });
        return {
          prompt: buildActionApprovalPrompt(action === "pin" ? "Pin Cosmos Session" : "Unpin Cosmos Session", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              await fn(agentId, pollSignal);
              return makeJsonResult({ action, agentId, pinned: action === "pin" });
            } catch (err) {
              return makeErrorResult(
                `Cosmos ${action} did not return a confirmed response (the remote state may already have changed). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      if (action === "set_model") {
        if (!client.updateSessionConfig) {
          throw new Error("Cosmos client does not support updateSessionConfig.");
        }
        const updateSessionConfig = client.updateSessionConfig.bind(client);
        const agentId = validateRequiredId(params.agentId, "agentId");
        const model = validateRequiredId(params.model, "model");
        return {
          prompt: buildActionApprovalPrompt("Set Cosmos Session Model", [
            { label: "Target Session ID", value: agentId, exact: true },
            { label: "Model", value: model, exact: true },
          ]),
          commit: async (_freshSettings, pollSignal) => {
            try {
              await updateSessionConfig({ agentId, model, signal: pollSignal });
            } catch (err) {
              return makeErrorResult(
                `Cosmos set_model did not return a confirmed response (the remote model change may already have taken effect). Details: ${formatErrorMessage(err)}`,
              );
            }
            let attachmentSynced = false;
            let attachError: string | undefined;
            if (deps.getAttachment()?.agentId === agentId) {
              const syncEntry: CosmosAttachmentEntry = {
                version: 1,
                action: "sync",
                agentId,
                model,
                updatedAt: new Date().toISOString(),
              };
              const syncRes = trySaveAttachment(pi, syncEntry, deps.onAttachment);
              if (syncRes.error && !syncRes.saved) {
                deps.onAttachment?.(syncEntry);
              }
              attachmentSynced = syncRes.saved;
              attachError = syncRes.error;
            }
            return makeJsonResult({
              action,
              agentId,
              model,
              attachmentSynced,
              ...(attachError ? { attachError } : {}),
            });
          },
        };
      }

      if (action === "set_tag" || action === "delete_tag") {
        if (!client.updateSessionTag) {
          throw new Error("Cosmos client does not support updateSessionTag.");
        }
        const updateSessionTag = client.updateSessionTag.bind(client);
        const agentId = validateRequiredId(params.agentId, "agentId");
        const key = validateRequiredId(params.key, "key");
        const isDelete = action === "delete_tag";
        let value = "";
        if (isDelete) {
          if (params.value !== undefined && params.value !== "") {
            throw new Error("Invalid value: must be omitted or empty for delete_tag.");
          }
        } else {
          value = validateRequiredId(params.value, "value");
        }
        const fields: ApprovalPromptField[] = [
          { label: "Target Session ID", value: agentId, exact: true },
          { label: "Tag Key", value: key, exact: true },
        ];
        if (!isDelete) fields.push({ label: "Tag Value", value, exact: true });
        return {
          prompt: buildActionApprovalPrompt(
            isDelete ? "Delete Cosmos Session Tag" : "Set Cosmos Session Tag",
            fields,
          ),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const updated = await updateSessionTag({
                agentId,
                key,
                value,
                delete: isDelete,
                signal: pollSignal,
              });
              return makeJsonResult({
                action,
                session: summarizeSession(updated),
                key,
                ...(isDelete ? { deleted: true } : { value }),
              });
            } catch (err) {
              return makeErrorResult(
                `Cosmos ${action} did not return a confirmed response (the remote tag update may already have taken effect). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      if (action === "request_mcp_server") {
        if (!client.requestSessionMcpServer) {
          throw new Error("Cosmos client does not support requestSessionMcpServer.");
        }
        const requestSessionMcpServer = client.requestSessionMcpServer.bind(client);
        const agentId = validateRequiredId(params.agentId, "agentId");
        const mcpConfigId = validateRequiredId(params.mcpConfigId, "mcpConfigId");
        const requestId = validateOptionalId(params.requestId, "requestId");
        const fields: ApprovalPromptField[] = [
          { label: "Target Session ID", value: agentId, exact: true },
          { label: "MCP Config ID", value: mcpConfigId, exact: true },
        ];
        if (requestId) fields.push({ label: "Request ID", value: requestId, exact: true });
        return {
          prompt: buildActionApprovalPrompt("Request Cosmos Session MCP Server", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const res = await requestSessionMcpServer({
                agentId,
                mcpConfigId,
                requestId,
                signal: pollSignal,
              });
              return makeJsonResult({ action, agentId, mcpConfigId, ...res });
            } catch (err) {
              return makeErrorResult(
                `Cosmos request_mcp_server did not return a confirmed response (the remote request may already have been queued). Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      if (action === "refresh_git_credentials") {
        if (!client.refreshGitCredentials) {
          throw new Error("Cosmos client does not support refreshGitCredentials.");
        }
        const refreshGitCredentials = client.refreshGitCredentials.bind(client);
        const hasAgent = params.agentId !== undefined;
        const hasDaemon = params.daemonVmId !== undefined;
        if (hasAgent === hasDaemon) {
          throw new Error("Invalid target: specify exactly one of agentId or daemonVmId.");
        }
        const agentId = hasAgent ? validateRequiredId(params.agentId, "agentId") : undefined;
        const daemonVmId = hasDaemon ? validateRequiredId(params.daemonVmId, "daemonVmId") : undefined;
        const owner = validateOptionalId(params.owner, "owner");
        const skipCache = readOptionalBoolean(params, "skipCache");
        const requestId = validateOptionalId(params.requestId, "requestId");
        const fields: ApprovalPromptField[] = [
          agentId !== undefined
            ? { label: "Target Session ID", value: agentId, exact: true }
            : { label: "Target Daemon VM ID", value: daemonVmId ?? "", exact: true },
          { label: "Host", value: "github.com", exact: true },
        ];
        if (owner) fields.push({ label: "Owner", value: owner, exact: true });
        if (skipCache !== undefined) fields.push({ label: "Skip Cache", value: String(skipCache) });
        if (requestId) fields.push({ label: "Request ID", value: requestId, exact: true });
        return {
          prompt: buildActionApprovalPrompt("Refresh Cosmos Git Credentials", fields),
          commit: async (_freshSettings, pollSignal) => {
            try {
              const res = await refreshGitCredentials({
                ...(agentId !== undefined ? { agentId } : { daemonVmId }),
                owner,
                skipCache,
                requestId,
                signal: pollSignal,
              });
              return makeJsonResult({
                action,
                ...(agentId !== undefined ? { agentId } : { daemonVmId }),
                host: "github.com",
                ...(owner ? { owner } : {}),
                ...(skipCache !== undefined ? { skipCache } : {}),
                ...res,
              });
            } catch (err) {
              return makeErrorResult(
                `Cosmos refresh_git_credentials did not return a confirmed response. Details: ${formatErrorMessage(err)}`,
              );
            }
          },
        };
      }

      throw new Error(
        `Invalid action: expected one of pin, unpin, set_model, set_tag, delete_tag, request_mcp_server, refresh_git_credentials.`,
      );
    },
  );
}
