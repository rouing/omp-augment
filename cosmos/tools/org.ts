/**
 * @module cosmos/tools/org
 * Tool registrations for organization spaces, projects, and groups.
 *
 * Layer boundary: acyclic over `client/org`, `format`, `mutations/org`,
 * `tools-shared`, and `types` (no runtime import of `client.ts`, `tools.ts`,
 * or `ui.ts`).
 */

import { getProject, listGroupMembers, listGroups, listProjects } from "../client/org.ts";
import {
  APPROVAL_PAYLOAD_CAP_NOTE,
  UNTRUSTED_GROUP_LABEL,
  UNTRUSTED_PROJECT_LABEL,
  UNTRUSTED_SPACE_LABEL,
} from "../format.ts";
import {
  manageOrgMutationSpec,
  validateOptionalOrgId,
  type ManageOrgResult,
} from "../mutations/org.ts";
import {
  SINGLE_LINE_SCHEMA_PATTERN,
  assertAllowedKeys,
  budgetedIdLists,
  budgetedItemPayload,
  budgetedListPayload,
  capArrayByBudget,
  cleanId,
  cleanMetadata,
  clipNeutralized,
  makeJsonResult,
  singleLineIdSchema,
  type BudgetedReadPayload,
  type CosmosReadToolHandlerArgs,
  type CosmosToolResult,
  type CosmosToolsApiLike,
} from "../tools-shared.ts";
import {
  MAX_GROUP_MEMBERS_BATCH,
  MAX_ORG_DESCRIPTION_CHARS,
  MAX_ORG_NAME_CHARS,
  type CosmosGroup,
  type CosmosSpace,
} from "../types.ts";
import {
  buildProjectDetailPayload,
  summarizeGroup,
  summarizeGroupMember,
  summarizeProject,
} from "../read-projections.ts";
import type { CosmosOpsToolsDeps } from "./ops.ts";

const LIST_PROJECTS_KEYS = new Set(["projectId"]);
const LIST_GROUPS_KEYS = new Set(["groupId"]);

async function handleListProjects({
  params,
  signal,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  assertAllowedKeys(params, LIST_PROJECTS_KEYS, "cosmos_list_projects");
  const projectId = validateOptionalOrgId(params.projectId, "projectId");
  if (projectId !== undefined) {
    return buildProjectDetailPayload(await getProject(transport, projectId, signal));
  }
  const res = await listProjects(transport, signal);
  return budgetedListPayload(
    {
      untrustedContentLabel: UNTRUSTED_PROJECT_LABEL,
      totalCount: res.projects.length,
      truncated: false,
    },
    "projects",
    res.projects,
    summarizeProject,
  );
}

async function handleListGroups({
  params,
  signal,
  transport,
}: CosmosReadToolHandlerArgs): Promise<BudgetedReadPayload> {
  assertAllowedKeys(params, LIST_GROUPS_KEYS, "cosmos_list_groups");
  const groupId = validateOptionalOrgId(params.groupId, "groupId");
  if (groupId !== undefined) {
    const res = await listGroupMembers(transport, groupId, signal);
    return budgetedListPayload(
      {
        untrustedContentLabel: UNTRUSTED_GROUP_LABEL,
        groupId: cleanId(groupId),
        truncated: res.truncated === true,
      },
      "members",
      res.members,
      summarizeGroupMember,
    );
  }
  const res = await listGroups(transport, signal);
  return budgetedListPayload(
    {
      untrustedContentLabel: UNTRUSTED_GROUP_LABEL,
      ...(res.truncated === true ? {} : { totalCount: res.groups.length }),
      truncated: res.truncated === true,
    },
    "groups",
    res.groups,
    summarizeGroup,
  );
}

function buildSpaceItemPayload(space: CosmosSpace) {
  return budgetedItemPayload(
    { untrustedContentLabel: UNTRUSTED_SPACE_LABEL },
    "space",
    {
      spaceId: cleanId(space.spaceId),
      displayName: cleanMetadata(space.displayName, 120) ?? "",
    },
    (budget) => {
      const pinned = capArrayByBudget(
        space.pinnedExpertIds.map((id) => cleanId(id)),
        Math.max(2, Math.floor(budget / 2)),
      );
      return {
        spaceId: cleanId(space.spaceId),
        displayName: cleanMetadata(space.displayName, MAX_ORG_NAME_CHARS) ?? "",
        normalizedName: cleanMetadata(space.normalizedName, MAX_ORG_NAME_CHARS) ?? "",
        slug: cleanId(space.slug),
        createdBy: cleanId(space.createdBy),
        createdAt: cleanMetadata(space.createdAt) ?? "",
        updatedAt: cleanMetadata(space.updatedAt) ?? "",
        pinnedExpertIds: pinned.items,
        ...(pinned.omittedCount > 0 ? { pinnedExpertIdsOmittedCount: pinned.omittedCount } : {}),
      };
    },
  );
}

function buildGroupItemPayload(group: CosmosGroup) {
  return budgetedItemPayload(
    { untrustedContentLabel: UNTRUSTED_GROUP_LABEL },
    "group",
    {
      groupId: cleanId(group.groupId),
      name: cleanMetadata(group.name, 120) ?? "",
    },
    (budget) => {
      const descCap = Math.min(MAX_ORG_DESCRIPTION_CHARS, Math.max(0, Math.floor(budget / 2)));
      return {
        groupId: cleanId(group.groupId),
        name: cleanMetadata(group.name, MAX_ORG_NAME_CHARS) ?? "",
        description: clipNeutralized(group.description, descCap),
        createdBy: cleanId(group.createdBy),
        createdAt: cleanMetadata(group.createdAt) ?? "",
        updatedAt: cleanMetadata(group.updatedAt) ?? "",
      };
    },
  );
}

function presentManageOrgResult(result: ManageOrgResult): CosmosToolResult {
  switch (result.action) {
    case "create_space":
    case "update_space":
      return makeJsonResult(buildSpaceItemPayload(result.space));
    case "create_project":
    case "add_project_agent":
    case "remove_project_agent":
      return makeJsonResult(buildProjectDetailPayload(result.project));
    case "create_group":
    case "update_group":
      return makeJsonResult(buildGroupItemPayload(result.group));
    case "add_group_members":
      return makeJsonResult(
        budgetedIdLists(
          {
            untrusted: true as const,
            untrustedContentLabel: UNTRUSTED_GROUP_LABEL,
            action: "add_group_members",
            groupId: cleanId(result.groupId),
          },
          {
            addedUserIds: result.result.addedUserIds,
            alreadyMemberUserIds: result.result.alreadyMemberUserIds,
          },
        ),
      );
    case "remove_group_members":
      return makeJsonResult(
        budgetedIdLists(
          {
            untrusted: true as const,
            untrustedContentLabel: UNTRUSTED_GROUP_LABEL,
            action: "remove_group_members",
            groupId: cleanId(result.groupId),
          },
          {
            removedUserIds: result.result.removedUserIds,
            notMemberUserIds: result.result.notMemberUserIds,
          },
        ),
      );
  }
}

function buildManageOrgParameters<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
): TObject {
  const id = (description: string) => singleLineIdSchema(Type, description);
  const nameSchema = (description: string) =>
    Type.String({
      description,
      minLength: 1,
      maxLength: MAX_ORG_NAME_CHARS,
      pattern: SINGLE_LINE_SCHEMA_PATTERN,
    });
  return Type.Object(
    {
      action: Type.Union([
        Type.Literal("create_space"),
        Type.Literal("update_space"),
        Type.Literal("create_project"),
        Type.Literal("add_project_agent"),
        Type.Literal("remove_project_agent"),
        Type.Literal("create_group"),
        Type.Literal("update_group"),
        Type.Literal("add_group_members"),
        Type.Literal("remove_group_members"),
      ]),
      spaceId: Type.Optional(id("Space ID (update_space).")),
      displayName: Type.Optional(nameSchema("Space display name (create_space, update_space).")),
      projectId: Type.Optional(id("Project ID (add_project_agent, remove_project_agent).")),
      agentId: Type.Optional(id("Agent ID (add_project_agent, remove_project_agent).")),
      groupId: Type.Optional(
        id("Group ID (update_group, add_group_members, remove_group_members)."),
      ),
      name: Type.Optional(nameSchema("Project or group name.")),
      description: Type.Optional(
        Type.String({
          description: `Project or group description (max ${MAX_ORG_DESCRIPTION_CHARS} chars).`,
          maxLength: MAX_ORG_DESCRIPTION_CHARS,
        }),
      ),
      members: Type.Optional(
        Type.Array(id("User/member ID."), {
          description: `Member user IDs (combined with serviceAccounts: 1..${MAX_GROUP_MEMBERS_BATCH}).`,
          maxItems: MAX_GROUP_MEMBERS_BATCH,
        }),
      ),
      serviceAccounts: Type.Optional(
        Type.Array(id("Service account selector."), {
          description: `Service account selectors (combined with members: 1..${MAX_GROUP_MEMBERS_BATCH}).`,
          maxItems: MAX_GROUP_MEMBERS_BATCH,
        }),
      ),
    },
    { additionalProperties: false },
  );
}

/** Registers organization read tools (`cosmos_list_projects`, `cosmos_list_groups`) and `cosmos_manage_org`. */
export function registerCosmosOrgTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
): void {
  const { Type } = pi.typebox;
  const id = (description: string) => singleLineIdSchema(Type, description);

  deps.registerReadTool({
    name: "cosmos_list_projects",
    label: "Cosmos: List Projects",
    description:
      "List Augment Cosmos projects or get a single project (including its agents) when projectId is supplied.",
    parameters: Type.Object(
      { projectId: Type.Optional(id("Optional project ID to fetch details and agents for.")) },
      { additionalProperties: false },
    ),
    handler: handleListProjects,
  });

  deps.registerReadTool({
    name: "cosmos_list_groups",
    label: "Cosmos: List Groups",
    description:
      "List Augment Cosmos groups or list members of a single group when groupId is supplied.",
    parameters: Type.Object(
      { groupId: Type.Optional(id("Optional group ID to list members for.")) },
      { additionalProperties: false },
    ),
    handler: handleListGroups,
  });

  deps.registerMutatingTool({
    name: "cosmos_manage_org",
    label: "Cosmos: Manage Organization",
    description: `Create or update Cosmos spaces, projects, project agents, groups, and group memberships (requires interactive TUI one-shot approval). ${APPROVAL_PAYLOAD_CAP_NOTE}`,
    parameters: buildManageOrgParameters(Type),
    spec: manageOrgMutationSpec,
    parseInput: ({ params }) => ({ params }),
    presentResult: ({ result }) => presentManageOrgResult(result),
  });
}
