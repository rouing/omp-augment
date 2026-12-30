/**
 * @module cosmos/tools/experts-residents
 * Tool registrations for Resident version history, Expert management, and
 * Resident management.
 *
 * Layer boundary: acyclic over `client-core`, `client/residents`, `format`,
 * `mutations/experts-residents`, `tools-shared`, and `types` (no runtime import
 * of `client.ts`, `tools.ts`, or `ui.ts`).
 */

import { MAX_ENV_VAR_NAME_CHARS, requireNonNegativeSafeInt } from "../client-core.ts";
import { getResidentVersion, listResidentVersions } from "../client/residents.ts";
import {
  APPROVAL_PAYLOAD_CAP_NOTE,
  UNTRUSTED_RESIDENT_VERSION_LABEL,
  clipTextToBudget,
} from "../format.ts";
import {
  manageExpertMutationSpec,
  manageResidentMutationSpec,
  parseExpertMutationInput,
  parseResidentMutationInput,
} from "../mutations/experts-residents.ts";
import {
  MAX_AGENT_NAME_CHARS,
  MAX_LIST_LIMIT,
  MAX_METADATA_FIELD_CHARS,
  MAX_TAGS,
  SINGLE_LINE_SCHEMA_PATTERN,
  budgetedItemPayload,
  budgetedListPayload,
  capRecordForOutput,
  cleanId,
  cleanMetadata,
  clipName,
  makeJsonResult,
  neutralizeText,
  parseOptionalLimit,
  renderWithinBudget,
  sanitizeResidentOverridesForOutput,
  sanitizeResidentPresenceForOutput,
  singleLineIdSchema,
  summarizeExpert,
  summarizeResident,
  tagMapSchema,
  validateRequiredId,
  type BudgetedReadPayload,
  type CosmosReadToolHandlerArgs,
  type CosmosToolsApiLike,
  type CosmosTypeBoxBuilderLike,
} from "../tools-shared.ts";
import type { CosmosResidentVersion } from "../types.ts";
import type { CosmosOpsToolsDeps } from "./ops.ts";

const CAPABILITY_SOURCE_VALUES = ["unspecified", "builtin_capabilities", "names"] as const;
const EXPERT_OR_RESIDENT_SCOPES = ["TENANT", "USER"] as const;

function summarizeResidentVersion(version: CosmosResidentVersion, maxTextChars: number) {
  const cfg = version.config;
  const name = cfg?.name !== undefined ? clipName(cfg.name, maxTextChars) : undefined;
  const description =
    cfg?.description !== undefined
      ? clipTextToBudget(neutralizeText(cfg.description), maxTextChars)
      : undefined;
  const initialMessage =
    cfg?.initialMessage !== undefined
      ? clipTextToBudget(neutralizeText(cfg.initialMessage), maxTextChars)
      : undefined;
  const cappedTags =
    cfg && Object.keys(cfg.tags).length > 0 ? capRecordForOutput(cfg.tags) : undefined;
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_RESIDENT_VERSION_LABEL,
    resourceVersion: version.resourceVersion,
    scope: version.scope,
    ...(version.modifiedBy !== undefined ? { modifiedBy: cleanMetadata(version.modifiedBy) } : {}),
    ...(version.modifiedAt !== undefined ? { modifiedAt: cleanMetadata(version.modifiedAt) } : {}),
    ...(version.changeType !== undefined ? { changeType: cleanMetadata(version.changeType) } : {}),
    ...(cfg
      ? {
          config: {
            ...(name !== undefined
              ? { name: name.text, ...(name.truncated ? { nameTruncated: true } : {}) }
              : {}),
            ...(cfg.expertId !== undefined ? { expertId: cleanId(cfg.expertId) ?? "" } : {}),
            ...(description !== undefined
              ? {
                  description: description.text,
                  ...(description.truncated ? { descriptionTruncated: true } : {}),
                }
              : {}),
            ...(initialMessage !== undefined
              ? {
                  initialMessage: initialMessage.text,
                  ...(initialMessage.truncated ? { initialMessageTruncated: true } : {}),
                }
              : {}),
            ...(cfg.overrides !== undefined
              ? { overrides: sanitizeResidentOverridesForOutput(cfg.overrides) }
              : {}),
            ...(cfg.presence !== undefined
              ? { presence: sanitizeResidentPresenceForOutput(cfg.presence) }
              : {}),
            ...(cappedTags !== undefined ? { tags: cappedTags.record } : {}),
            ...(cappedTags && cappedTags.omittedCount > 0
              ? { tagsOmittedCount: cappedTags.omittedCount }
              : {}),
            ...(cappedTags && cappedTags.valuesClipped ? { tagsTruncated: true } : {}),
            ...(cfg.runAsUserId !== undefined
              ? { runAsUserId: cleanId(cfg.runAsUserId) ?? "" }
              : {}),
            ...(cfg.icon !== undefined ? { icon: cleanMetadata(cfg.icon) } : {}),
          },
        }
      : {}),
  };
}

async function handleListResidentVersions({
  params,
  signal,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  const residentId = validateRequiredId(params.residentId, "residentId");
  const envelope = {
    untrustedContentLabel: UNTRUSTED_RESIDENT_VERSION_LABEL,
    residentId: neutralizeText(residentId),
  };
  if (params.resourceVersion !== undefined) {
    const resourceVersion = requireNonNegativeSafeInt(
      params.resourceVersion,
      "resourceVersion",
      "cosmos_list_resident_versions",
    );
    const version = await getResidentVersion(transport, { residentId, resourceVersion, signal });
    const stub = {
      untrusted: true as const,
      untrustedContentLabel: UNTRUSTED_RESIDENT_VERSION_LABEL,
      resourceVersion: version.resourceVersion,
      scope: version.scope,
      truncated: true as const,
    };
    return budgetedItemPayload(envelope, "version", stub, (remaining) =>
      renderWithinBudget(MAX_METADATA_FIELD_CHARS, remaining, (budget) =>
        summarizeResidentVersion(version, budget),
      ),
    );
  }
  const limit = parseOptionalLimit(params.limit, "limit", MAX_LIST_LIMIT);
  const res = await listResidentVersions(transport, { residentId, limit, signal });
  return budgetedListPayload(envelope, "versions", res.versions, (version, remaining) =>
    renderWithinBudget(MAX_METADATA_FIELD_CHARS, remaining, (budget) =>
      summarizeResidentVersion(version, budget),
    ),
  );
}

interface ExpertSchemas<TSchema, TObject extends TSchema> {
  readonly idSchema: (description: string) => TSchema;
  readonly nameSchema: (description: string) => TSchema;
  readonly scopeSchema: (description: string) => TSchema;
  readonly tagsMapSchema: TObject;
  readonly cloneReposSchema: TSchema;
  readonly skillPinsSchema: TObject;
  readonly vmConfigSchema: TObject;
  readonly routingTargetSchema: TSchema;
  readonly capabilitySourceSchema: TSchema;
}

function buildExpertSchemas<TSchema, TObject extends TSchema>(
  Type: CosmosTypeBoxBuilderLike<TSchema, TObject>,
): ExpertSchemas<TSchema, TObject> {
  const idSchema = (description: string) => singleLineIdSchema(Type, description);
  const nameSchema = (description: string) =>
    Type.String({
      minLength: 1,
      maxLength: MAX_AGENT_NAME_CHARS,
      pattern: SINGLE_LINE_SCHEMA_PATTERN,
      description,
    });
  const scopeSchema = (description: string) =>
    Type.Union(
      EXPERT_OR_RESIDENT_SCOPES.map((s) => Type.Literal(s)),
      { description },
    );
  const tagsMapSchema = tagMapSchema(
    Type,
    `Optional tag map (string keys to single-line string values; max ${MAX_TAGS} entries).`,
  );
  const cloneReposSchema = Type.Array(
    Type.Object(
      {
        owner: idSchema("Repository owner or org."),
        name: idSchema("Repository name."),
        branch: Type.Optional(idSchema("Optional branch name.")),
      },
      { additionalProperties: false },
    ),
    { description: "Repositories to clone into the VM." },
  );
  const skillPinsSchema = Type.Object(
    {
      skillIds: Type.Array(idSchema("Pinned skill ID."), { description: "Skill IDs to pin." }),
      onlyPinned: Type.Boolean({ description: "Restrict session to pinned skills only." }),
    },
    { additionalProperties: false },
  );
  const vmConfigSchema = Type.Object(
    {
      baseImage: Type.Optional(idSchema("Base image name.")),
      baseImageId: Type.Optional(idSchema("Base image ID.")),
      snapshotId: Type.Optional(idSchema("Snapshot ID.")),
      imageSource: Type.Optional(idSchema("Image source identifier.")),
      cpuCores: Type.Optional(
        Type.Number({ minimum: 1, description: "CPU cores (positive integer)." }),
      ),
      memoryMib: Type.Optional(
        Type.Number({ minimum: 1, description: "Memory in MiB (positive integer)." }),
      ),
      timeoutSeconds: Type.Optional(
        Type.Number({ minimum: 1, description: "Timeout seconds (positive integer)." }),
      ),
      idleTimeoutSeconds: Type.Optional(
        Type.Number({ minimum: 1, description: "Idle timeout seconds (positive integer)." }),
      ),
      installGitCredentials: Type.Optional(
        Type.Boolean({ description: "Install git credentials in VM." }),
      ),
      installUserSecrets: Type.Optional(
        Type.Boolean({ description: "Install user secrets in VM." }),
      ),
      cloneRepos: Type.Optional(cloneReposSchema),
    },
    {
      additionalProperties: false,
      description: "Non-secret VM config fields only (env var values forbidden).",
    },
  );
  const routingTargetSchema = Type.Union(
    [
      Type.Object({ poolId: idSchema("Target daemon pool ID.") }, { additionalProperties: false }),
      Type.Object(
        { daemonVmId: idSchema("Target daemon VM ID.") },
        { additionalProperties: false },
      ),
    ],
    { description: "Routing target (create only): exactly one of poolId or daemonVmId." },
  );
  const capabilitySourceSchema = Type.Union(
    CAPABILITY_SOURCE_VALUES.map((s) => Type.Literal(s)),
    { description: "Capability source mode." },
  );
  return {
    idSchema,
    nameSchema,
    scopeSchema,
    tagsMapSchema,
    cloneReposSchema,
    skillPinsSchema,
    vmConfigSchema,
    routingTargetSchema,
    capabilitySourceSchema,
  };
}

function buildResidentOverridesSchema<TSchema, TObject extends TSchema>(
  Type: CosmosTypeBoxBuilderLike<TSchema, TObject>,
  idSchema: (description: string) => TSchema,
) {
  return Type.Object(
    {
      model: Type.Optional(
        Type.Nullable(idSchema("Override model ID."), {
          description: "Override model ID (update only: null clears; omit to keep).",
        }),
      ),
      reasoningEffort: Type.Optional(
        Type.Nullable(Type.String({ description: "Override reasoning effort." }), {
          description: "Override reasoning effort (update only: null clears; omit to keep).",
        }),
      ),
      environment: Type.Optional(
        Type.Nullable(
          Type.Union(
            [
              Type.Object(
                {
                  type: Type.Literal("base_image"),
                  baseImageId: Type.Optional(idSchema("Base image ID.")),
                  cpuCores: Type.Optional(Type.Number({ minimum: 1, description: "CPU cores." })),
                  memoryMib: Type.Optional(Type.Number({ minimum: 1, description: "Memory MiB." })),
                },
                { additionalProperties: false },
              ),
              Type.Object(
                { type: Type.Literal("daemon"), daemonVmId: idSchema("Target daemon VM ID.") },
                { additionalProperties: false },
              ),
              Type.Object(
                { type: Type.Literal("pool"), daemonPoolId: idSchema("Target daemon pool ID.") },
                { additionalProperties: false },
              ),
            ],
            { description: "Mutually exclusive execution environment override." },
          ),
          {
            description: "Execution environment override (update only: null clears; omit to keep).",
          },
        ),
      ),
    },
    { additionalProperties: false },
  );
}

function buildResidentPresenceSchema<TSchema, TObject extends TSchema>(
  Type: CosmosTypeBoxBuilderLike<TSchema, TObject>,
  idSchema: (description: string) => TSchema,
) {
  return Type.Object(
    {
      slack: Type.Optional(
        Type.Nullable(
          Type.Object(
            {
              mentionable: Type.Optional(
                Type.Boolean({
                  description: "Whether the resident is mentionable in Slack (required on create).",
                }),
              ),
              usergroupHandle: Type.Optional(
                Type.Nullable(idSchema("Slack usergroup handle."), {
                  description: "Slack usergroup handle (update only: null clears; omit to keep).",
                }),
              ),
              homeChannelId: Type.Optional(
                Type.Nullable(idSchema("Slack home channel ID."), {
                  description: "Slack home channel ID (update only: null clears; omit to keep).",
                }),
              ),
              directMessagesEnabled: Type.Optional(
                Type.Nullable(Type.Boolean({ description: "Enable Slack direct messages." }), {
                  description:
                    "Enable Slack direct messages (update only: null clears; omit to keep).",
                }),
              ),
            },
            { additionalProperties: false },
          ),
          { description: "Slack presence settings (update only: null clears; omit to keep)." },
        ),
      ),
    },
    { additionalProperties: false },
  );
}

function buildManageExpertParameters<TSchema, TObject extends TSchema>(
  Type: CosmosTypeBoxBuilderLike<TSchema, TObject>,
  schemas: ExpertSchemas<TSchema, TObject>,
): TObject {
  return Type.Object(
    {
      action: Type.Union([Type.Literal("create"), Type.Literal("patch"), Type.Literal("restore")], {
        description: "Expert management action.",
      }),
      expertId: Type.Optional(schemas.idSchema("Expert ID (required for patch/restore).")),
      expectedResourceVersion: Type.Optional(
        Type.Number({ minimum: 0, description: "Expected resource version (required for patch)." }),
      ),
      scope: Type.Optional(schemas.scopeSchema("Expert scope (required for create).")),
      name: Type.Optional(schemas.nameSchema("Expert display name (required for create).")),
      description: Type.Optional(Type.String({ description: "Expert description." })),
      userInstructions: Type.Optional(Type.String({ description: "Expert user instructions." })),
      model: Type.Optional(schemas.idSchema("Model identifier.")),
      reasoningEffort: Type.Optional(Type.String({ description: "Reasoning effort level." })),
      desiredSlug: Type.Optional(schemas.idSchema("Desired slug (create only).")),
      spaceId: Type.Optional(schemas.idSchema("Target Space ID.")),
      capabilitySource: Type.Optional(schemas.capabilitySourceSchema),
      builtinCapabilities: Type.Optional(
        Type.Array(
          Type.Union([Type.Number({ minimum: 0 }), schemas.idSchema("Capability name.")]),
          {
            description: "Builtin capabilities (create only).",
          },
        ),
      ),
      capabilityNames: Type.Optional(
        Type.Array(schemas.idSchema("Capability name."), {
          description: "Capability names (create only).",
        }),
      ),
      mcpConfigIds: Type.Optional(
        Type.Array(schemas.idSchema("MCP config ID."), { description: "Bound MCP config IDs." }),
      ),
      cloneRepos: Type.Optional(schemas.cloneReposSchema),
      skillPins: Type.Optional(schemas.skillPinsSchema),
      tags: Type.Optional(schemas.tagsMapSchema),
      vmConfig: Type.Optional(schemas.vmConfigSchema),
      envVarDeletes: Type.Optional(
        Type.Array(
          Type.String({
            minLength: 1,
            maxLength: MAX_ENV_VAR_NAME_CHARS,
            pattern: "^[A-Za-z_][A-Za-z0-9_]*$",
            description: "Environment variable name to delete.",
          }),
          {
            description: "Environment variable names to delete (patch only; values are forbidden).",
          },
        ),
      ),
      routingTarget: Type.Optional(schemas.routingTargetSchema),
      hidden: Type.Optional(
        Type.Boolean({ description: "Whether to hide expert in picker (create only)." }),
      ),
    },
    { additionalProperties: false },
  );
}

function buildManageResidentParameters<TSchema, TObject extends TSchema>(
  Type: CosmosTypeBoxBuilderLike<TSchema, TObject>,
  schemas: ExpertSchemas<TSchema, TObject>,
): TObject {
  return Type.Object(
    {
      action: Type.Union(
        [Type.Literal("create"), Type.Literal("update"), Type.Literal("restore")],
        {
          description: "Resident management action.",
        },
      ),
      residentId: Type.Optional(schemas.idSchema("Resident ID (required for update/restore).")),
      expectedResourceVersion: Type.Optional(
        Type.Number({
          minimum: 0,
          description: "Expected resource version (required for update).",
        }),
      ),
      scope: Type.Optional(schemas.scopeSchema("Resident scope (required for create).")),
      name: Type.Optional(schemas.nameSchema("Resident display name (required for create).")),
      expertId: Type.Optional(schemas.idSchema("Bound expert ID (required for create).")),
      description: Type.Optional(Type.String({ description: "Resident description." })),
      initialMessage: Type.Optional(Type.String({ description: "Resident initial message." })),
      overrides: Type.Optional(
        Type.Nullable(buildResidentOverridesSchema(Type, schemas.idSchema), {
          description: "Resident overrides (update only: null clears; omit to keep).",
        }),
      ),
      runAsUserId: Type.Optional(
        Type.Nullable(schemas.idSchema("User ID to run resident as."), {
          description: "User ID to run resident as (update only: null clears; omit to keep).",
        }),
      ),
      presence: Type.Optional(
        Type.Nullable(buildResidentPresenceSchema(Type, schemas.idSchema), {
          description: "Resident presence configuration (update only: null clears; omit to keep).",
        }),
      ),
      icon: Type.Optional(
        Type.Nullable(schemas.idSchema("Resident icon identifier."), {
          description: "Resident icon identifier (update only: null clears; omit to keep).",
        }),
      ),
      tags: Type.Optional(schemas.tagsMapSchema),
    },
    { additionalProperties: false },
  );
}

/** Registers Resident version inspection and approval-gated Expert/Resident management tools. */
export function registerCosmosExpertsResidentsTools<
  TSchema = unknown,
  TObject extends TSchema = TSchema,
>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: Pick<CosmosOpsToolsDeps<TSchema, TObject>, "registerReadTool" | "registerMutatingTool">,
): void {
  const { Type } = pi.typebox;
  const schemas = buildExpertSchemas(Type);

  deps.registerReadTool({
    name: "cosmos_list_resident_versions",
    label: "Cosmos: List Resident Versions",
    description:
      "List version history for an Augment Cosmos cloud resident, or inspect a single version by resourceVersion.",
    parameters: Type.Object(
      {
        residentId: schemas.idSchema("Resident ID to inspect version history for."),
        resourceVersion: Type.Optional(
          Type.Number({
            minimum: 0,
            description: "Optional version number (>= 0) to inspect a single version.",
          }),
        ),
        limit: Type.Optional(
          Type.Number({
            minimum: 1,
            maximum: MAX_LIST_LIMIT,
            description: "Max versions to return (1-100).",
          }),
        ),
      },
      { additionalProperties: false },
    ),
    handler: handleListResidentVersions,
  });

  deps.registerMutatingTool({
    name: "cosmos_manage_expert",
    label: "Cosmos: Manage Expert",
    description: `Create, patch, or restore an Augment Cosmos expert (requires interactive TUI one-shot approval). Environment variable values are forbidden; use /cosmos experts in the interactive TUI for secrets. ${APPROVAL_PAYLOAD_CAP_NOTE}`,
    parameters: buildManageExpertParameters(Type, schemas),
    spec: manageExpertMutationSpec,
    parseInput: ({ params }) => parseExpertMutationInput(params),
    presentResult: ({ result }) => makeJsonResult(summarizeExpert(result)),
  });

  deps.registerMutatingTool({
    name: "cosmos_manage_resident",
    label: "Cosmos: Manage Resident",
    description: `Create, update, or restore an Augment Cosmos cloud resident (requires enableResidentLifecycleTools and interactive TUI one-shot approval). ${APPROVAL_PAYLOAD_CAP_NOTE}`,
    parameters: buildManageResidentParameters(Type, schemas),
    spec: manageResidentMutationSpec,
    parseInput: ({ params }) => parseResidentMutationInput(params),
    presentResult: ({ result }) => makeJsonResult(summarizeResident(result)),
  });
}
