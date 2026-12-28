// Acyclic Cosmos tool registrations: organization spaces, projects, and groups.
// Imports only leaf modules (no runtime import of client.ts, tools.ts, or ui.ts).

import { CosmosApiError, REDACTED_VALUE, isExplicitRejectionError } from "../client-core.ts";
import {
  UNTRUSTED_GROUP_LABEL,
  UNTRUSTED_PROJECT_LABEL,
  UNTRUSTED_SPACE_LABEL,
  buildActionApprovalPrompt,
  type ApprovalPromptField,
} from "../format.ts";
import {
  MAX_METADATA_FIELD_CHARS,
  MAX_RESOURCE_ID_CHARS,
  SINGLE_LINE_SCHEMA_PATTERN,
  assertAllowedKeys,
  budgetedIdLists,
  budgetedItemPayload,
  budgetedListPayload,
  capArrayByBudget,
  cleanId,
  cleanMetadata,
  clipNeutralized,
  formatErrorMessage,
  makeErrorResult,
  makeJsonResult,
  renderWithinBudget,
  validateSingleLineInput,
  type CosmosToolsApiLike,
} from "../tools-shared.ts";
import {
  COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG,
  MAX_GROUP_MEMBERS_BATCH,
  MAX_ORG_DESCRIPTION_CHARS,
  MAX_ORG_NAME_CHARS,
  type CosmosGroup,
  type CosmosGroupMember,
  type CosmosListSpacesResult,
  type CosmosProject,
  type CosmosSpace,
} from "../types.ts";
import type { CosmosOpsToolsDeps } from "./ops.ts";

const LIST_PROJECTS_KEYS = new Set(["projectId"]);
const LIST_GROUPS_KEYS = new Set(["groupId"]);
const CREATE_SPACE_KEYS = new Set(["action", "displayName"]);
const UPDATE_SPACE_KEYS = new Set(["action", "spaceId", "displayName"]);
const CREATE_PROJECT_KEYS = new Set(["action", "name", "description"]);
const PROJECT_AGENT_KEYS = new Set(["action", "projectId", "agentId"]);
const CREATE_GROUP_KEYS = new Set(["action", "name", "description"]);
const UPDATE_GROUP_KEYS = new Set(["action", "groupId", "name", "description"]);
const GROUP_MEMBERS_KEYS = new Set(["action", "groupId", "members", "serviceAccounts"]);

const GROUP_ACCESS_CHANGE_HEADER =
  "ACCESS CHANGE: modifies Cosmos group membership and access permissions.";

function formatOrgMutationError(action: string, note: string, err: unknown): string {
  if (err instanceof CosmosApiError && err.message === COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG) {
    return `Cosmos ${action} was rejected (not applied). ${COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG}`;
  }
  if (err instanceof CosmosApiError && err.notDispatched === true) {
    return `Cosmos ${action} failed before the mutation was sent (not applied). Refresh state before retrying. Details: ${formatErrorMessage(err)}`;
  }
  if (isExplicitRejectionError(err)) {
    return `Cosmos ${action} was rejected (not applied). Refresh state before retrying. Details: ${formatErrorMessage(err)}`;
  }
  return `Cosmos ${action} did not return a confirmed response (${note}). Refresh state before retrying. Details: ${formatErrorMessage(err)}`;
}

function rejectRedacted(value: string, fieldName: string): string {
  if (value === REDACTED_VALUE) {
    throw new Error(`Invalid ${fieldName}: refusing to use redacted placeholder.`);
  }
  return value;
}

function validateOrgId(raw: unknown, fieldName: string): string {
  return rejectRedacted(
    validateSingleLineInput(raw, fieldName, { required: true, maxLength: MAX_RESOURCE_ID_CHARS }) as string,
    fieldName,
  );
}

function validateOptionalOrgId(raw: unknown, fieldName: string): string | undefined {
  if (raw === undefined) return undefined;
  return validateOrgId(raw, fieldName);
}

function validateOrgName(raw: unknown, fieldName: string): string {
  return rejectRedacted(
    validateSingleLineInput(raw, fieldName, { required: true, maxLength: MAX_ORG_NAME_CHARS }) as string,
    fieldName,
  );
}

function validateOptionalOrgDescription(raw: unknown): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") {
    throw new Error("Invalid description: expected a string.");
  }
  if (raw.includes("\0")) {
    throw new Error("Invalid description: must not contain NUL bytes.");
  }
  if (raw.length > MAX_ORG_DESCRIPTION_CHARS) {
    throw new Error(`Invalid description: exceeds maximum length of ${MAX_ORG_DESCRIPTION_CHARS} characters.`);
  }
  return rejectRedacted(raw, "description");
}

function validatePrincipalList(raw: unknown, fieldName: string): string[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) {
    throw new Error(`Invalid ${fieldName}: expected an array of strings.`);
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < raw.length; i++) {
    const value = validateOrgId(raw[i], `${fieldName}[${i}]`);
    if (!seen.has(value)) {
      seen.add(value);
      out.push(value);
    }
  }
  return out;
}

function validateGroupMemberInput(params: Record<string, unknown>, action: string): {
  groupId: string;
  members: string[];
  serviceAccounts: string[];
} {
  const groupId = validateOrgId(params.groupId, "groupId");
  if (params.members !== undefined && !Array.isArray(params.members)) {
    throw new Error("Invalid members: expected an array of strings.");
  }
  if (params.serviceAccounts !== undefined && !Array.isArray(params.serviceAccounts)) {
    throw new Error("Invalid serviceAccounts: expected an array of strings.");
  }
  const rawTotal =
    (Array.isArray(params.members) ? params.members.length : 0) +
    (Array.isArray(params.serviceAccounts) ? params.serviceAccounts.length : 0);
  if (rawTotal === 0) {
    throw new Error(`Invalid ${action}: provide at least one member or serviceAccount.`);
  }
  if (rawTotal > MAX_GROUP_MEMBERS_BATCH) {
    throw new Error(
      `Invalid ${action}: exceeds maximum batch size of ${MAX_GROUP_MEMBERS_BATCH} entries.`,
    );
  }
  const members = validatePrincipalList(params.members, "members");
  const serviceAccounts = validatePrincipalList(params.serviceAccounts, "serviceAccounts");
  return { groupId, members, serviceAccounts };
}

function buildSpaceItemPayload(space: CosmosSpace) {
  return budgetedItemPayload(
    {
      untrusted: true as const,
      untrustedContentLabel: UNTRUSTED_SPACE_LABEL,
    },
    "space",
    {
      spaceId: cleanId(space.spaceId) ?? "",
      displayName: cleanMetadata(space.displayName, 120) ?? "",
    },
    (budget) => {
      const pinned = capArrayByBudget(
        space.pinnedExpertIds.map((id) => cleanId(id) ?? ""),
        Math.max(2, Math.floor(budget / 2)),
      );
      return {
        spaceId: cleanId(space.spaceId) ?? "",
        displayName: cleanMetadata(space.displayName, MAX_ORG_NAME_CHARS) ?? "",
        normalizedName: cleanMetadata(space.normalizedName, MAX_ORG_NAME_CHARS) ?? "",
        slug: cleanId(space.slug) ?? "",
        createdBy: cleanId(space.createdBy) ?? "",
        createdAt: cleanMetadata(space.createdAt) ?? "",
        updatedAt: cleanMetadata(space.updatedAt) ?? "",
        pinnedExpertIds: pinned.items,
        ...(pinned.omittedCount > 0 ? { pinnedExpertIdsOmittedCount: pinned.omittedCount } : {}),
      };
    },
  );
}

function summarizeProject(project: CosmosProject, remainingChars: number) {
  const maxDescChars = Math.min(200, Math.max(0, Math.floor(remainingChars / 4)));
  return renderWithinBudget(MAX_ORG_NAME_CHARS + maxDescChars + 200, remainingChars, (budget) => ({
    projectId: cleanId(project.projectId) ?? "",
    name: cleanMetadata(project.name, Math.min(MAX_ORG_NAME_CHARS, Math.max(1, budget))) ?? "",
    description: clipNeutralized(project.description, Math.min(maxDescChars, Math.max(0, budget))),
    createdBy: cleanId(project.createdBy) ?? "",
    createdAt: cleanMetadata(project.createdAt) ?? "",
    updatedAt: cleanMetadata(project.updatedAt) ?? "",
    agentCount: project.agents.length,
  }));
}

function buildProjectDetailPayload(project: CosmosProject) {
  return budgetedListPayload(
    {
      untrusted: true as const,
      untrustedContentLabel: UNTRUSTED_PROJECT_LABEL,
      projectId: cleanId(project.projectId) ?? "",
      name: cleanMetadata(project.name, MAX_ORG_NAME_CHARS) ?? "",
      description: clipNeutralized(project.description, MAX_ORG_DESCRIPTION_CHARS),
      createdBy: cleanId(project.createdBy) ?? "",
      createdAt: cleanMetadata(project.createdAt) ?? "",
      updatedAt: cleanMetadata(project.updatedAt) ?? "",
      agentCount: project.agents.length,
    },
    "agents",
    project.agents,
    (agent) => ({
      agentId: cleanId(agent.agentId) ?? "",
      addedAt: cleanMetadata(agent.addedAt) ?? "",
    }),
  );
}

function summarizeGroup(group: CosmosGroup, remainingChars: number) {
  const maxDescChars = Math.min(200, Math.max(0, Math.floor(remainingChars / 4)));
  return renderWithinBudget(MAX_ORG_NAME_CHARS + maxDescChars + 200, remainingChars, (budget) => ({
    groupId: cleanId(group.groupId) ?? "",
    name: cleanMetadata(group.name, Math.min(MAX_ORG_NAME_CHARS, Math.max(1, budget))) ?? "",
    description: clipNeutralized(group.description, Math.min(maxDescChars, Math.max(0, budget))),
    createdBy: cleanId(group.createdBy) ?? "",
    createdAt: cleanMetadata(group.createdAt) ?? "",
    updatedAt: cleanMetadata(group.updatedAt) ?? "",
  }));
}

function buildGroupItemPayload(group: CosmosGroup) {
  return budgetedItemPayload(
    {
      untrusted: true as const,
      untrustedContentLabel: UNTRUSTED_GROUP_LABEL,
    },
    "group",
    {
      groupId: cleanId(group.groupId) ?? "",
      name: cleanMetadata(group.name, 120) ?? "",
    },
    (budget) => {
      const descCap = Math.min(MAX_ORG_DESCRIPTION_CHARS, Math.max(0, Math.floor(budget / 2)));
      return {
        groupId: cleanId(group.groupId) ?? "",
        name: cleanMetadata(group.name, MAX_ORG_NAME_CHARS) ?? "",
        description: clipNeutralized(group.description, descCap),
        createdBy: cleanId(group.createdBy) ?? "",
        createdAt: cleanMetadata(group.createdAt) ?? "",
        updatedAt: cleanMetadata(group.updatedAt) ?? "",
      };
    },
  );
}

function summarizeGroupMember(member: CosmosGroupMember, remainingChars: number) {
  return renderWithinBudget(MAX_METADATA_FIELD_CHARS * 6 + 200, remainingChars, (budget) => {
    const cap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(1, budget));
    return {
      userId: cleanId(member.userId) ?? "",
      principalKind: member.principalKind,
      email: cleanMetadata(member.email, cap) ?? "",
      givenName: cleanMetadata(member.givenName, cap) ?? "",
      familyName: cleanMetadata(member.familyName, cap) ?? "",
      serviceName: cleanMetadata(member.serviceName, cap) ?? "",
      addedAt: cleanMetadata(member.addedAt) ?? "",
      addedBy: cleanId(member.addedBy) ?? "",
      addedByName: cleanMetadata(member.addedByName, cap) ?? "",
    };
  });
}

async function bestEffortListGroups(
  listGroups: ((signal?: AbortSignal) => Promise<{ groups: CosmosGroup[]; truncated?: boolean }>) | undefined,
  signal: AbortSignal | undefined,
): Promise<{ groups: CosmosGroup[]; truncated?: boolean } | undefined> {
  if (!listGroups) return undefined;
  try {
    return await listGroups(signal);
  } catch {
    if (signal?.aborted) {
      throw new Error("Operation aborted while loading current groups.");
    }
    return undefined;
  }
}

export function registerCosmosOrgTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: CosmosOpsToolsDeps<TSchema, TObject>,
): void {
  const { Type } = pi.typebox;
  const { registerReadTool, registerMutatingTool } = deps;

  const singleLineIdSchema = (description: string) =>
    Type.String({
      description,
      minLength: 1,
      maxLength: MAX_RESOURCE_ID_CHARS,
      pattern: SINGLE_LINE_SCHEMA_PATTERN,
    });

  const singleLineNameSchema = (description: string) =>
    Type.String({
      description,
      minLength: 1,
      maxLength: MAX_ORG_NAME_CHARS,
      pattern: SINGLE_LINE_SCHEMA_PATTERN,
    });

  registerReadTool(
    "cosmos_list_projects",
    "Cosmos: List Projects",
    "List Augment Cosmos projects or get a single project (including its agents) when projectId is supplied.",
    Type.Object(
      {
        projectId: Type.Optional(singleLineIdSchema("Optional project ID to fetch details and agents for.")),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, _settings, client) => {
      assertAllowedKeys(params, LIST_PROJECTS_KEYS, "cosmos_list_projects");
      const projectId = validateOptionalOrgId(params.projectId, "projectId");
      if (projectId !== undefined) {
        if (!client.getProject) {
          throw new Error("Cosmos client does not support getProject.");
        }
        const project = await client.getProject(projectId, signal);
        return buildProjectDetailPayload(project);
      }
      if (!client.listProjects) {
        throw new Error("Cosmos client does not support listProjects.");
      }
      const res = await client.listProjects(signal);
      return budgetedListPayload(
        {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_PROJECT_LABEL,
          totalCount: res.projects.length,
          truncated: false,
        },
        "projects",
        res.projects,
        (project, remaining) => summarizeProject(project, remaining),
      );
    },
  );

  registerReadTool(
    "cosmos_list_groups",
    "Cosmos: List Groups",
    "List Augment Cosmos groups or list members of a single group when groupId is supplied.",
    Type.Object(
      {
        groupId: Type.Optional(singleLineIdSchema("Optional group ID to list members for.")),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _ctx, _settings, client) => {
      assertAllowedKeys(params, LIST_GROUPS_KEYS, "cosmos_list_groups");
      const groupId = validateOptionalOrgId(params.groupId, "groupId");
      if (groupId !== undefined) {
        if (!client.listGroupMembers) {
          throw new Error("Cosmos client does not support listGroupMembers.");
        }
        const res = await client.listGroupMembers(groupId, signal);
        return budgetedListPayload(
          {
            untrusted: true as const,
            untrustedContentLabel: UNTRUSTED_GROUP_LABEL,
            groupId: cleanId(groupId) ?? "",
            truncated: res.truncated === true,
          },
          "members",
          res.members,
          (member, remaining) => summarizeGroupMember(member, remaining),
        );
      }
      if (!client.listGroups) {
        throw new Error("Cosmos client does not support listGroups.");
      }
      const res = await client.listGroups(signal);
      return budgetedListPayload(
        {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_GROUP_LABEL,
          ...(res.truncated === true ? {} : { totalCount: res.groups.length }),
          truncated: res.truncated === true,
        },
        "groups",
        res.groups,
        (group, remaining) => summarizeGroup(group, remaining),
      );
    },
  );

  registerMutatingTool(
    "cosmos_manage_org",
    "Cosmos: Manage Organization",
    "Create or update Cosmos spaces, projects, project agents, groups, and group memberships (requires interactive TUI one-shot approval).",
    Type.Object(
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
        spaceId: Type.Optional(singleLineIdSchema("Space ID (update_space).")),
        displayName: Type.Optional(singleLineNameSchema("Space display name (create_space, update_space).")),
        projectId: Type.Optional(singleLineIdSchema("Project ID (add_project_agent, remove_project_agent).")),
        agentId: Type.Optional(singleLineIdSchema("Agent ID (add_project_agent, remove_project_agent).")),
        groupId: Type.Optional(singleLineIdSchema("Group ID (update_group, add_group_members, remove_group_members).")),
        name: Type.Optional(singleLineNameSchema("Project or group name.")),
        description: Type.Optional(
          Type.String({
            description: `Project or group description (max ${MAX_ORG_DESCRIPTION_CHARS} chars).`,
            maxLength: MAX_ORG_DESCRIPTION_CHARS,
          }),
        ),
        members: Type.Optional(
          Type.Array(singleLineIdSchema("User/member ID."), {
            description: `Member user IDs (combined with serviceAccounts: 1..${MAX_GROUP_MEMBERS_BATCH}).`,
            maxItems: MAX_GROUP_MEMBERS_BATCH,
          }),
        ),
        serviceAccounts: Type.Optional(
          Type.Array(singleLineIdSchema("Service account selector."), {
            description: `Service account selectors (combined with members: 1..${MAX_GROUP_MEMBERS_BATCH}).`,
            maxItems: MAX_GROUP_MEMBERS_BATCH,
          }),
        ),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      const action = typeof params.action === "string" ? params.action : "";
      switch (action) {
        case "create_space": {
          assertAllowedKeys(params, CREATE_SPACE_KEYS, "create_space");
          if (!client.createSpace) {
            throw new Error("Cosmos client does not support createSpace.");
          }
          const createSpace = client.createSpace.bind(client);
          const displayName = validateOrgName(params.displayName, "displayName");
          return {
            prompt: buildActionApprovalPrompt("Create Cosmos Space", [
              { label: "Action", value: "create_space", exact: true },
              { label: "Display Name", value: displayName, exact: true },
            ]),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const space = await createSpace({ displayName, signal: pollSignal });
                return makeJsonResult(buildSpaceItemPayload(space));
              } catch (err) {
                return makeErrorResult(
                  formatOrgMutationError("create_space", "the space may already have been created", err),
                );
              }
            },
          };
        }

        case "update_space": {
          assertAllowedKeys(params, UPDATE_SPACE_KEYS, "update_space");
          if (!client.updateSpace) {
            throw new Error("Cosmos client does not support updateSpace.");
          }
          const updateSpace = client.updateSpace.bind(client);
          const spaceId = validateOrgId(params.spaceId, "spaceId");
          const displayName = validateOrgName(params.displayName, "displayName");
          let listRes: CosmosListSpacesResult | undefined;
          try {
            listRes = await client.listSpaces(signal);
          } catch (err) {
            if (signal?.aborted || (err instanceof Error && err.name === "AbortError")) {
              throw err;
            }
            // Best-effort preflight when listSpaces itself fails.
          }
          let currentDisplayName: string | undefined;
          if (listRes && !listRes.unavailable) {
            const current = listRes.spaces.find((s) => s.spaceId === spaceId);
            if (!current) {
              throw new Error(`Space not found: ${spaceId}`);
            }
            if (current.displayName === displayName) {
              throw new Error(
                "No changes requested: displayName already matches the current space display name.",
              );
            }
            currentDisplayName = current.displayName;
          }
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: "update_space", exact: true },
            { label: "Space ID", value: spaceId, exact: true },
            ...(currentDisplayName !== undefined
              ? [{ label: "Current Display Name", value: currentDisplayName, exact: true }]
              : [{ label: "Current Display Name", value: "(unavailable)" }]),
            { label: "New Display Name", value: displayName, exact: true },
          ];
          return {
            prompt: buildActionApprovalPrompt("Update Cosmos Space", fields),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const space = await updateSpace({ spaceId, displayName, signal: pollSignal });
                return makeJsonResult(buildSpaceItemPayload(space));
              } catch (err) {
                return makeErrorResult(
                  formatOrgMutationError("update_space", "the space may already have been updated", err),
                );
              }
            },
          };
        }

        case "create_project": {
          assertAllowedKeys(params, CREATE_PROJECT_KEYS, "create_project");
          if (!client.createProject) {
            throw new Error("Cosmos client does not support createProject.");
          }
          const createProject = client.createProject.bind(client);
          const name = validateOrgName(params.name, "name");
          const description = validateOptionalOrgDescription(params.description);
          return {
            prompt: buildActionApprovalPrompt("Create Cosmos Project", [
              { label: "Action", value: "create_project", exact: true },
              { label: "Name", value: name, exact: true },
              { label: "Description", value: description ?? "", kind: "payload" },
            ]),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const project = await createProject({
                  name,
                  ...(description !== undefined ? { description } : {}),
                  signal: pollSignal,
                });
                return makeJsonResult(buildProjectDetailPayload(project));
              } catch (err) {
                return makeErrorResult(
                  formatOrgMutationError("create_project", "the project may already have been created", err),
                );
              }
            },
          };
        }

        case "add_project_agent":
        case "remove_project_agent": {
          assertAllowedKeys(params, PROJECT_AGENT_KEYS, action);
          const mutate = action === "add_project_agent"
            ? client.addProjectAgent?.bind(client)
            : client.removeProjectAgent?.bind(client);
          if (!mutate) {
            throw new Error(
              `Cosmos client does not support ${action === "add_project_agent" ? "addProjectAgent" : "removeProjectAgent"}.`,
            );
          }
          const projectId = validateOrgId(params.projectId, "projectId");
          const agentId = validateOrgId(params.agentId, "agentId");
          const project = client.getProject ? await client.getProject(projectId, signal) : undefined;
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: action, exact: true },
            { label: "Project ID", value: projectId, exact: true },
            ...(project !== undefined ? [{ label: "Project Name", value: project.name, exact: true }] : []),
            { label: "Agent ID", value: agentId, exact: true },
          ];
          return {
            prompt: buildActionApprovalPrompt(
              action === "add_project_agent"
                ? "Add Agent to Cosmos Project"
                : "Remove Agent from Cosmos Project",
              fields,
            ),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const updated = await mutate({ projectId, agentId, signal: pollSignal });
                return makeJsonResult(buildProjectDetailPayload(updated));
              } catch (err) {
                return makeErrorResult(
                  formatOrgMutationError(action, "project agent membership may already have been updated", err),
                );
              }
            },
          };
        }

        case "create_group": {
          assertAllowedKeys(params, CREATE_GROUP_KEYS, "create_group");
          if (!client.createGroup) {
            throw new Error("Cosmos client does not support createGroup.");
          }
          const createGroup = client.createGroup.bind(client);
          const name = validateOrgName(params.name, "name");
          const description = validateOptionalOrgDescription(params.description);
          return {
            prompt: buildActionApprovalPrompt("Create Cosmos Group", [
              { label: "Action", value: "create_group", exact: true },
              { label: "Name", value: name, exact: true },
              { label: "Description", value: description ?? "", kind: "payload" },
            ]),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const group = await createGroup({
                  name,
                  ...(description !== undefined ? { description } : {}),
                  signal: pollSignal,
                });
                return makeJsonResult(buildGroupItemPayload(group));
              } catch (err) {
                return makeErrorResult(
                  formatOrgMutationError("create_group", "the group may already have been created", err),
                );
              }
            },
          };
        }

        case "update_group": {
          assertAllowedKeys(params, UPDATE_GROUP_KEYS, "update_group");
          if (!client.updateGroup) {
            throw new Error("Cosmos client does not support updateGroup.");
          }
          const updateGroup = client.updateGroup.bind(client);
          const groupId = validateOrgId(params.groupId, "groupId");
          const name = params.name !== undefined ? validateOrgName(params.name, "name") : undefined;
          const description = validateOptionalOrgDescription(params.description);
          if (name === undefined && description === undefined) {
            throw new Error("Invalid update_group: provide at least one of name or description.");
          }
          const listRes = await bestEffortListGroups(
            client.listGroups?.bind(client),
            signal,
          );
          const current = listRes?.groups.find((g) => g.groupId === groupId);
          if (listRes && !current && !listRes.truncated) {
            throw new Error(`Group not found: ${groupId}`);
          }
          if (current) {
            const nameUnchanged = name === undefined || name === current.name;
            const descUnchanged = description === undefined || description === current.description;
            if (nameUnchanged && descUnchanged) {
              throw new Error("No changes requested: provided fields already match the current group.");
            }
          }
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: "update_group", exact: true },
            { label: "Group ID", value: groupId, exact: true },
          ];
          if (name !== undefined) {
            if (current !== undefined) {
              fields.push({ label: "Current Name", value: current.name, exact: true });
            } else {
              fields.push({ label: "Current Name", value: "(unavailable)" });
            }
            fields.push({ label: "New Name", value: name, exact: true });
          }
          if (description !== undefined) {
            if (current !== undefined) {
              fields.push({ label: "Current Description", value: current.description, kind: "payload" });
            } else {
              fields.push({ label: "Current Description", value: "(unavailable)" });
            }
            fields.push({ label: "New Description", value: description, kind: "payload" });
          }
          return {
            prompt: buildActionApprovalPrompt("Update Cosmos Group", fields),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const updated = await updateGroup({
                  groupId,
                  ...(name !== undefined ? { name } : {}),
                  ...(description !== undefined ? { description } : {}),
                  signal: pollSignal,
                });
                return makeJsonResult(buildGroupItemPayload(updated));
              } catch (err) {
                return makeErrorResult(
                  formatOrgMutationError("update_group", "the group may already have been updated", err),
                );
              }
            },
          };
        }

        case "add_group_members":
        case "remove_group_members": {
          assertAllowedKeys(params, GROUP_MEMBERS_KEYS, action);
          const isAdd = action === "add_group_members";
          const addMembers = client.addGroupMembers?.bind(client);
          const removeMembers = client.removeGroupMembers?.bind(client);
          if (isAdd ? !addMembers : !removeMembers) {
            throw new Error(
              `Cosmos client does not support ${isAdd ? "addGroupMembers" : "removeGroupMembers"}.`,
            );
          }
          const { groupId, members, serviceAccounts } = validateGroupMemberInput(params, action);
          if (!client.listGroups) {
            throw new Error("Cosmos client does not support listGroups.");
          }
          const listRes = await client.listGroups(signal);
          const group = listRes.groups.find((g) => g.groupId === groupId);
          if (!group) {
            if (!listRes.truncated) {
              throw new Error(`Group not found: ${groupId}`);
            }
            throw new Error(
              `Cannot verify group ${groupId}: group list was truncated, so membership changes cannot be approved safely.`,
            );
          }
          const fields: ApprovalPromptField[] = [
            { label: "Action", value: action, exact: true },
            { label: "Group ID", value: groupId, exact: true },
            { label: "Group Name", value: group.name, exact: true },
            { label: "Members", value: "", kind: "json", json: members },
            { label: "Service Accounts", value: "", kind: "json", json: serviceAccounts },
          ];
          return {
            prompt: buildActionApprovalPrompt(
              isAdd ? "Add Members to Cosmos Group" : "Remove Members from Cosmos Group",
              fields,
              { header: GROUP_ACCESS_CHANGE_HEADER },
            ),
            commit: async (_freshSettings, pollSignal) => {
              try {
                const mutationParams = {
                  groupId,
                  ...(members.length > 0 ? { members } : {}),
                  ...(serviceAccounts.length > 0 ? { serviceAccounts } : {}),
                  signal: pollSignal,
                };
                if (isAdd && addMembers) {
                  const res = await addMembers(mutationParams);
                  return makeJsonResult(
                    budgetedIdLists(
                      {
                        untrusted: true as const,
                        untrustedContentLabel: UNTRUSTED_GROUP_LABEL,
                        action: "add_group_members",
                        groupId: cleanId(groupId) ?? "",
                      },
                      {
                        addedUserIds: res.addedUserIds,
                        alreadyMemberUserIds: res.alreadyMemberUserIds,
                      },
                    ),
                  );
                }
                if (!removeMembers) {
                  throw new Error("Cosmos client does not support removeGroupMembers.");
                }
                const res = await removeMembers(mutationParams);
                return makeJsonResult(
                  budgetedIdLists(
                    {
                      untrusted: true as const,
                      untrustedContentLabel: UNTRUSTED_GROUP_LABEL,
                      action: "remove_group_members",
                      groupId: cleanId(groupId) ?? "",
                    },
                    {
                      removedUserIds: res.removedUserIds,
                      notMemberUserIds: res.notMemberUserIds,
                    },
                  ),
                );
              } catch (err) {
                return makeErrorResult(
                  formatOrgMutationError(action, "group membership may already have been updated", err),
                );
              }
            },
          };
        }

        default:
          throw new Error(
            'Invalid action: expected "create_space", "update_space", "create_project", "add_project_agent", "remove_project_agent", "create_group", "update_group", "add_group_members", or "remove_group_members".',
          );
      }
    },
  );
}
