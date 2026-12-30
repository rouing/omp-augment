/**
 * @module cosmos/mutations/org
 * Shared mutation specification for Cosmos organization spaces, projects, and groups.
 *
 * Layer boundary: acyclic; never imports `cosmos/tools/*`, `cosmos/tools.ts`,
 * `cosmos/ui*.ts`, `cosmos/client.ts`, or `@oh-my-pi/*`.
 */

import { CosmosApiError, REDACTED_VALUE, type CosmosTransport } from "../client-core.ts";
import { getAgent } from "../client/agents.ts";
import {
  addGroupMembers,
  addProjectAgent,
  createGroup,
  createProject,
  createSpace,
  getProject,
  listGroupMembers,
  listGroups,
  listSpaces,
  removeGroupMembers,
  removeProjectAgent,
  updateGroup,
  updateSpace,
} from "../client/org.ts";
import type { ApprovalPromptField } from "../format.ts";
import {
  MAX_RESOURCE_ID_CHARS,
  assertAllowedKeys,
  cleanMetadata,
  validateSingleLineInput,
} from "../tools-shared.ts";
import {
  MAX_GROUP_MEMBERS_BATCH,
  MAX_ORG_DESCRIPTION_CHARS,
  MAX_ORG_NAME_CHARS,
  type AddGroupMembersResult,
  type CosmosAgent,
  type CosmosGroup,
  type CosmosGroupMember,
  type CosmosListSpacesResult,
  type CosmosProject,
  type CosmosSpace,
  type RemoveGroupMembersResult,
} from "../types.ts";
import {
  LOOKUP_NOT_FOUND,
  LOOKUP_TRUNCATED,
  LOOKUP_UNAVAILABLE,
  cancelledMutation,
  preparedMutation,
  type CosmosMutationSpec,
  type MutationPrepareOutcome,
  type PreparedCosmosMutation,
} from "./types.ts";

/** Raw parameter envelope validated inside `manageOrgMutationSpec.prepare`. */
export interface ManageOrgInput {
  readonly params: Record<string, unknown>;
}

/** Discriminated result union returned by `manageOrgMutationSpec`. */
export type ManageOrgResult =
  | { readonly action: "create_space" | "update_space"; readonly space: CosmosSpace }
  | {
      readonly action: "create_project" | "add_project_agent" | "remove_project_agent";
      readonly project: CosmosProject;
    }
  | { readonly action: "create_group" | "update_group"; readonly group: CosmosGroup }
  | {
      readonly action: "add_group_members";
      readonly groupId: string;
      readonly result: AddGroupMembersResult;
    }
  | {
      readonly action: "remove_group_members";
      readonly groupId: string;
      readonly result: RemoveGroupMembersResult;
    };

const CREATE_SPACE_KEYS = new Set(["action", "displayName"]);
const UPDATE_SPACE_KEYS = new Set(["action", "spaceId", "displayName"]);
const CREATE_PROJECT_KEYS = new Set(["action", "name", "description"]);
const PROJECT_AGENT_KEYS = new Set(["action", "projectId", "agentId"]);
const CREATE_GROUP_KEYS = new Set(["action", "name", "description"]);
const UPDATE_GROUP_KEYS = new Set(["action", "groupId", "name", "description"]);
const GROUP_MEMBERS_KEYS = new Set(["action", "groupId", "members", "serviceAccounts"]);

const GROUP_ACCESS_CHANGE_HEADER =
  "ACCESS CHANGE: modifies Cosmos group membership and access permissions.";

function rejectRedacted(value: string, fieldName: string): string {
  if (value === REDACTED_VALUE) {
    throw new Error(`Invalid ${fieldName}: refusing to use redacted placeholder.`);
  }
  return value;
}

/** Validates a required single-line org resource ID and rejects {@link REDACTED_VALUE} placeholders. */
export function validateOrgId(raw: unknown, fieldName: string): string {
  return rejectRedacted(
    validateSingleLineInput(raw, fieldName, { required: true, maxLength: MAX_RESOURCE_ID_CHARS }),
    fieldName,
  );
}

/** Validates an optional org resource ID via {@link validateOrgId}, returning `undefined` when absent. */
export function validateOptionalOrgId(raw: unknown, fieldName: string): string | undefined {
  if (raw === undefined) return undefined;
  return validateOrgId(raw, fieldName);
}

function validateOrgName(raw: unknown, fieldName: string): string {
  return rejectRedacted(
    validateSingleLineInput(raw, fieldName, {
      required: true,
      maxLength: MAX_ORG_NAME_CHARS,
      displayName: true,
    }),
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
    throw new Error(
      `Invalid description: exceeds maximum length of ${MAX_ORG_DESCRIPTION_CHARS} characters.`,
    );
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

function validateGroupMemberInput(
  params: Record<string, unknown>,
  action: string,
): {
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
  return {
    groupId,
    members: validatePrincipalList(params.members, "members"),
    serviceAccounts: validatePrincipalList(params.serviceAccounts, "serviceAccounts"),
  };
}

async function bestEffortListGroups(
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<{ groups: CosmosGroup[]; truncated?: boolean } | undefined> {
  try {
    return await listGroups(transport, signal);
  } catch (err) {
    if (signal.aborted) throw err;
    return undefined;
  }
}

async function bestEffortListGroupMembers(
  transport: CosmosTransport,
  groupId: string,
  signal: AbortSignal,
): Promise<{ members: CosmosGroupMember[]; truncated?: boolean } | undefined> {
  try {
    return await listGroupMembers(transport, groupId, signal);
  } catch (err) {
    if (signal.aborted) throw err;
    return undefined;
  }
}

async function bestEffortGetAgent(
  transport: CosmosTransport,
  agentId: string,
  signal: AbortSignal,
): Promise<
  { agent: CosmosAgent } | { status: typeof LOOKUP_NOT_FOUND | typeof LOOKUP_UNAVAILABLE }
> {
  try {
    return { agent: await getAgent(transport, agentId, signal) };
  } catch (err) {
    if (signal.aborted) throw err;
    return {
      status:
        err instanceof CosmosApiError && err.status === 404 ? LOOKUP_NOT_FOUND : LOOKUP_UNAVAILABLE,
    };
  }
}

function summarizeMatchedMember(member: CosmosGroupMember) {
  const fullName = [member.givenName, member.familyName]
    .filter((s) => s.length > 0)
    .join(" ")
    .trim();
  const display =
    cleanMetadata(member.serviceName || member.email || fullName, MAX_ORG_NAME_CHARS) ?? "";
  return {
    userId: member.userId,
    principalKind: member.principalKind,
    ...(display ? { display } : {}),
  };
}

function prepareCreateSpace(
  params: Record<string, unknown>,
  transport: CosmosTransport,
): MutationPrepareOutcome<PreparedCosmosMutation<ManageOrgResult>> {
  assertAllowedKeys(params, CREATE_SPACE_KEYS, "create_space");
  const displayName = validateOrgName(params.displayName, "displayName");
  return preparedMutation({
    prompt: {
      actionLabel: "Create Cosmos Space",
      fields: [
        { label: "Action", value: "create_space", exact: true },
        { label: "Display Name", value: displayName, exact: true },
      ],
    },
    ambiguousNote: "the space may already have been created",
    dispatch: async (_freshSettings, opSignal) => ({
      action: "create_space",
      space: await createSpace(transport, { displayName, signal: opSignal }),
    }),
  });
}

async function prepareUpdateSpace(
  params: Record<string, unknown>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<ManageOrgResult>>> {
  assertAllowedKeys(params, UPDATE_SPACE_KEYS, "update_space");
  const spaceId = validateOrgId(params.spaceId, "spaceId");
  const displayName = validateOrgName(params.displayName, "displayName");
  let listRes: CosmosListSpacesResult | undefined;
  try {
    listRes = await listSpaces(transport, signal);
  } catch (err) {
    if (signal.aborted || (err instanceof Error && err.name === "AbortError")) throw err;
  }
  let currentDisplayName: string | undefined;
  if (listRes && !listRes.unavailable) {
    const current = listRes.spaces.find((s) => s.spaceId === spaceId);
    if (!current) return cancelledMutation(`Space not found: ${spaceId}`);
    if (current.displayName === displayName) {
      return cancelledMutation(
        "No changes requested: displayName already matches the current space display name.",
      );
    }
    currentDisplayName = current.displayName;
  }
  return preparedMutation({
    prompt: {
      actionLabel: "Update Cosmos Space",
      fields: [
        { label: "Action", value: "update_space", exact: true },
        { label: "Space ID", value: spaceId, exact: true },
        ...(currentDisplayName !== undefined
          ? [{ label: "Current Display Name", value: currentDisplayName, exact: true }]
          : [{ label: "Current Display Name", value: "(unavailable)" }]),
        { label: "New Display Name", value: displayName, exact: true },
      ],
    },
    ambiguousNote: "the space may already have been updated",
    dispatch: async (_freshSettings, opSignal) => ({
      action: "update_space",
      space: await updateSpace(transport, { spaceId, displayName, signal: opSignal }),
    }),
  });
}

function prepareCreateProject(
  params: Record<string, unknown>,
  transport: CosmosTransport,
): MutationPrepareOutcome<PreparedCosmosMutation<ManageOrgResult>> {
  assertAllowedKeys(params, CREATE_PROJECT_KEYS, "create_project");
  const name = validateOrgName(params.name, "name");
  const description = validateOptionalOrgDescription(params.description);
  return preparedMutation({
    prompt: {
      actionLabel: "Create Cosmos Project",
      fields: [
        { label: "Action", value: "create_project", exact: true },
        { label: "Name", value: name, exact: true },
        { label: "Description", value: description ?? "", kind: "payload" },
      ],
    },
    ambiguousNote: "the project may already have been created",
    dispatch: async (_freshSettings, opSignal) => ({
      action: "create_project",
      project: await createProject(transport, {
        name,
        ...(description !== undefined ? { description } : {}),
        signal: opSignal,
      }),
    }),
  });
}

async function prepareProjectAgentMutation(
  action: "add_project_agent" | "remove_project_agent",
  params: Record<string, unknown>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<ManageOrgResult>>> {
  assertAllowedKeys(params, PROJECT_AGENT_KEYS, action);
  const projectId = validateOrgId(params.projectId, "projectId");
  const agentId = validateOrgId(params.agentId, "agentId");
  const [project, agentResult] = await Promise.all([
    getProject(transport, projectId, signal),
    bestEffortGetAgent(transport, agentId, signal),
  ]);
  const isListed = project.agents.some((entry) => entry.agentId === agentId);
  const mutate = action === "add_project_agent" ? addProjectAgent : removeProjectAgent;
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: action, exact: true },
    { label: "Project ID", value: projectId, exact: true },
    { label: "Project Name", value: project.name, exact: true },
    { label: "Current Project Agent Count", value: String(project.agents.length) },
    { label: "Agent Membership", value: isListed ? "already listed" : "not currently listed" },
    { label: "Agent ID", value: agentId, exact: true },
    ...("agent" in agentResult
      ? [
          ...(agentResult.agent.agentName.length > 0
            ? [{ label: "Agent Name", value: agentResult.agent.agentName, exact: true }]
            : []),
          { label: "Agent Status", value: agentResult.agent.status, exact: true },
        ]
      : [{ label: "Agent Lookup", value: agentResult.status }]),
  ];
  return preparedMutation({
    prompt: {
      actionLabel:
        action === "add_project_agent"
          ? "Add Agent to Cosmos Project"
          : "Remove Agent from Cosmos Project",
      fields,
    },
    ambiguousNote: "project agent membership may already have been updated",
    dispatch: async (_freshSettings, opSignal) => ({
      action,
      project: await mutate(transport, { projectId, agentId, signal: opSignal }),
    }),
  });
}

function prepareCreateGroup(
  params: Record<string, unknown>,
  transport: CosmosTransport,
): MutationPrepareOutcome<PreparedCosmosMutation<ManageOrgResult>> {
  assertAllowedKeys(params, CREATE_GROUP_KEYS, "create_group");
  const name = validateOrgName(params.name, "name");
  const description = validateOptionalOrgDescription(params.description);
  return preparedMutation({
    prompt: {
      actionLabel: "Create Cosmos Group",
      fields: [
        { label: "Action", value: "create_group", exact: true },
        { label: "Name", value: name, exact: true },
        { label: "Description", value: description ?? "", kind: "payload" },
      ],
    },
    ambiguousNote: "the group may already have been created",
    dispatch: async (_freshSettings, opSignal) => ({
      action: "create_group",
      group: await createGroup(transport, {
        name,
        ...(description !== undefined ? { description } : {}),
        signal: opSignal,
      }),
    }),
  });
}

async function prepareUpdateGroup(
  params: Record<string, unknown>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<ManageOrgResult>>> {
  assertAllowedKeys(params, UPDATE_GROUP_KEYS, "update_group");
  const groupId = validateOrgId(params.groupId, "groupId");
  const name = params.name !== undefined ? validateOrgName(params.name, "name") : undefined;
  const description = validateOptionalOrgDescription(params.description);
  if (name === undefined && description === undefined) {
    throw new Error("Invalid update_group: provide at least one of name or description.");
  }
  const listRes = await bestEffortListGroups(transport, signal);
  const current = listRes?.groups.find((g) => g.groupId === groupId);
  if (listRes && !current && !listRes.truncated) {
    return cancelledMutation(`Group not found: ${groupId}`);
  }
  if (current) {
    const nameUnchanged = name === undefined || name === current.name;
    const descUnchanged = description === undefined || description === current.description;
    if (nameUnchanged && descUnchanged) {
      return cancelledMutation(
        "No changes requested: provided fields already match the current group.",
      );
    }
  }
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: "update_group", exact: true },
    { label: "Group ID", value: groupId, exact: true },
    ...(name !== undefined
      ? [
          current !== undefined
            ? { label: "Current Name", value: current.name, exact: true }
            : { label: "Current Name", value: "(unavailable)" },
          { label: "New Name", value: name, exact: true },
        ]
      : []),
    ...(description !== undefined
      ? [
          current !== undefined
            ? {
                label: "Current Description",
                value: current.description,
                kind: "payload" as const,
                existingValue: true,
              }
            : { label: "Current Description", value: "(unavailable)" },
          { label: "New Description", value: description, kind: "payload" as const },
        ]
      : []),
  ];
  return preparedMutation({
    prompt: { actionLabel: "Update Cosmos Group", fields },
    ambiguousNote: "the group may already have been updated",
    dispatch: async (_freshSettings, opSignal) => ({
      action: "update_group",
      group: await updateGroup(transport, {
        groupId,
        ...(name !== undefined ? { name } : {}),
        ...(description !== undefined ? { description } : {}),
        signal: opSignal,
      }),
    }),
  });
}

async function prepareGroupMembersMutation(
  action: "add_group_members" | "remove_group_members",
  params: Record<string, unknown>,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<MutationPrepareOutcome<PreparedCosmosMutation<ManageOrgResult>>> {
  assertAllowedKeys(params, GROUP_MEMBERS_KEYS, action);
  const { groupId, members, serviceAccounts } = validateGroupMemberInput(params, action);
  const [listRes, membersRes] = await Promise.all([
    listGroups(transport, signal),
    bestEffortListGroupMembers(transport, groupId, signal),
  ]);
  const group = listRes.groups.find((g) => g.groupId === groupId);
  if (!group) {
    if (!listRes.truncated) return cancelledMutation(`Group not found: ${groupId}`);
    return cancelledMutation(
      `Cannot verify group ${groupId}: group list was truncated, so membership changes cannot be approved safely.`,
    );
  }
  const requestedSet = new Set([...members, ...serviceAccounts]);
  const matched = membersRes
    ? membersRes.members.filter((m) => requestedSet.has(m.userId)).map(summarizeMatchedMember)
    : [];
  const matchedIds = new Set(matched.map((m) => m.userId));
  const unmatched = membersRes ? [...requestedSet].filter((id) => !matchedIds.has(id)) : [];
  const memberCount = membersRes
    ? `${membersRes.members.length}${membersRes.truncated ? "+ (truncated)" : ""}`
    : LOOKUP_UNAVAILABLE;
  const memberLookupStatus = !membersRes
    ? LOOKUP_UNAVAILABLE
    : membersRes.truncated
      ? LOOKUP_TRUNCATED
      : undefined;
  const fields: ApprovalPromptField[] = [
    { label: "Action", value: action, exact: true },
    { label: "Group ID", value: groupId, exact: true },
    { label: "Group Name", value: group.name, exact: true },
    { label: "Current Member Count", value: memberCount },
    ...(memberLookupStatus ? [{ label: "Member Lookup", value: memberLookupStatus }] : []),
    { label: "Members", value: "", kind: "json", json: members },
    { label: "Service Accounts", value: "", kind: "json", json: serviceAccounts },
    ...(matched.length > 0
      ? [{ label: "Matched Current Members", value: "", kind: "json" as const, json: matched }]
      : []),
    ...(unmatched.length > 0
      ? [{ label: "Unmatched Requested IDs", value: "", kind: "json" as const, json: unmatched }]
      : []),
  ];
  const isAdd = action === "add_group_members";
  return preparedMutation({
    prompt: {
      actionLabel: isAdd ? "Add Members to Cosmos Group" : "Remove Members from Cosmos Group",
      fields,
      header: GROUP_ACCESS_CHANGE_HEADER,
    },
    ambiguousNote: "group membership may already have been updated",
    dispatch: async (_freshSettings, opSignal) => {
      const mutationParams = {
        groupId,
        ...(members.length > 0 ? { members } : {}),
        ...(serviceAccounts.length > 0 ? { serviceAccounts } : {}),
        signal: opSignal,
      };
      if (isAdd) {
        return {
          action: "add_group_members",
          groupId,
          result: await addGroupMembers(transport, mutationParams),
        };
      }
      return {
        action: "remove_group_members",
        groupId,
        result: await removeGroupMembers(transport, mutationParams),
      };
    },
  });
}

/**
 * Shared mutation spec for org spaces, projects, groups, and group membership.
 * Flags group membership mutations with an access-change warning header in the approval prompt.
 */
export const manageOrgMutationSpec: CosmosMutationSpec<ManageOrgInput, ManageOrgResult> = {
  channel: "shared",
  actionLabel: "Cosmos org mutation",
  prepare: async ({ input, transport, signal }) => {
    const { params } = input;
    const action = typeof params.action === "string" ? params.action : "";
    switch (action) {
      case "create_space":
        return prepareCreateSpace(params, transport);
      case "update_space":
        return prepareUpdateSpace(params, transport, signal);
      case "create_project":
        return prepareCreateProject(params, transport);
      case "add_project_agent":
      case "remove_project_agent":
        return prepareProjectAgentMutation(action, params, transport, signal);
      case "create_group":
        return prepareCreateGroup(params, transport);
      case "update_group":
        return prepareUpdateGroup(params, transport, signal);
      case "add_group_members":
      case "remove_group_members":
        return prepareGroupMembersMutation(action, params, transport, signal);
      default:
        throw new Error(
          'Invalid action: expected "create_space", "update_space", "create_project", "add_project_agent", "remove_project_agent", "create_group", "update_group", "add_group_members", or "remove_group_members".',
        );
    }
  },
};
