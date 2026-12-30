/**
 * @module cosmos/client/org
 * Transport-backed Organization operations (`/cloud-spaces/*`, `/cloud-projects/*`, `/cloud-groups/*`)
 * for Augment Cosmos. Depends on `../client-core.ts` and `../types.ts`.
 * Org routes are in `SUPPRESS_ERROR_BODY_PREFIXES`; a bounded classifier handles `/cloud-groups/` 400 responses.
 */

import {
  MAX_READ_RETRIES,
  REDACTED_VALUE,
  asRawString,
  asStringArray,
  isOptionalUnavailable,
  makeInvalidResponseError,
  makeValidationError,
  parseSpace,
  requireResponseId,
  requireSingleLineText,
  validateDisplayName,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import {
  COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG,
  MAX_GROUP_MEMBERS_BATCH,
  MAX_ORG_DESCRIPTION_CHARS,
  MAX_ORG_LIST_PAGES,
  MAX_ORG_NAME_CHARS,
  isRecord,
  type AddGroupMembersResult,
  type CosmosGroup,
  type CosmosGroupMember,
  type CosmosGroupMemberPrincipalKind,
  type CosmosListSpacesResult,
  type CosmosProject,
  type CosmosProjectAgent,
  type CosmosSpace,
  type CreateGroupParams,
  type CreateProjectParams,
  type CreateSpaceParams,
  type DeleteSpaceResult,
  type GroupMembersMutationParams,
  type ListGroupMembersResult,
  type ListGroupsResult,
  type ListProjectsResult,
  type ProjectAgentParams,
  type RemoveGroupMembersResult,
  type UpdateGroupParams,
  type UpdateSpaceParams,
} from "../types.ts";

const MAX_ORG_ID_CHARS = 2_048;
const MEMBERS_REQUIRED_RE = /\bmembers is required\b/i;

function rejectRedacted(value: string, field: string, endpoint: string): string {
  if (value === REDACTED_VALUE) {
    throw makeValidationError(`Refusing to send redacted placeholder as ${field}.`, endpoint);
  }
  return value;
}

function requireOrgId(raw: unknown, field: string, endpoint: string): string {
  const value = requireSingleLineText(raw, field, endpoint, MAX_ORG_ID_CHARS);
  if (value !== raw) {
    throw makeValidationError(
      `Invalid ${field}: must not have leading or trailing whitespace.`,
      endpoint,
    );
  }
  return rejectRedacted(value, field, endpoint);
}

function requireOrgName(raw: unknown, field: string, endpoint: string): string {
  return rejectRedacted(
    validateDisplayName(raw, field, endpoint, MAX_ORG_NAME_CHARS),
    field,
    endpoint,
  );
}

function validateDescription(raw: unknown, endpoint: string): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") {
    throw makeValidationError("Invalid description: expected a string.", endpoint);
  }
  if (raw.includes("\0")) {
    throw makeValidationError("Invalid description: must not contain NUL bytes.", endpoint);
  }
  if (raw.length > MAX_ORG_DESCRIPTION_CHARS) {
    throw makeValidationError(
      `Invalid description: exceeds maximum length of ${MAX_ORG_DESCRIPTION_CHARS} characters.`,
      endpoint,
    );
  }
  return rejectRedacted(raw, "description", endpoint);
}

function validateGroupMemberList(raw: unknown, field: string, endpoint: string): string[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) {
    throw makeValidationError(`Invalid ${field}: expected an array of strings.`, endpoint);
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    const value = requireOrgId(item, field, endpoint);
    if (!seen.has(value)) {
      seen.add(value);
      out.push(value);
    }
  }
  return out;
}

function validateGroupMemberMutation(
  params: GroupMembersMutationParams,
  endpoint: string,
): { groupId: string; members: string[]; serviceAccounts: string[] } {
  const groupId = requireOrgId(params.groupId, "groupId", endpoint);
  if (params.members !== undefined && !Array.isArray(params.members)) {
    throw makeValidationError("Invalid members: expected an array of strings.", endpoint);
  }
  if (params.serviceAccounts !== undefined && !Array.isArray(params.serviceAccounts)) {
    throw makeValidationError("Invalid serviceAccounts: expected an array of strings.", endpoint);
  }
  const rawTotal = (params.members?.length ?? 0) + (params.serviceAccounts?.length ?? 0);
  if (rawTotal === 0) {
    throw makeValidationError("Provide at least one member or serviceAccount.", endpoint);
  }
  if (rawTotal > MAX_GROUP_MEMBERS_BATCH) {
    throw makeValidationError(
      `Group member mutation exceeds maximum batch size of ${MAX_GROUP_MEMBERS_BATCH} entries.`,
      endpoint,
    );
  }
  const members = validateGroupMemberList(params.members, "members", endpoint);
  const serviceAccounts = validateGroupMemberList(
    params.serviceAccounts,
    "serviceAccounts",
    endpoint,
  );
  return { groupId, members, serviceAccounts };
}

function requireRecordField(data: JsonRecord, field: string, endpoint: string): JsonRecord {
  const value = data[field];
  if (!isRecord(value)) {
    throw makeInvalidResponseError(
      `Cosmos response was missing a valid ${field} object (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return value;
}

function parseProjectAgent(raw: unknown, endpoint: string): CosmosProjectAgent {
  if (!isRecord(raw)) {
    throw makeInvalidResponseError(
      `Cosmos project response contained an invalid agent entry (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return {
    agentId: asRawString(raw.agent_id) ?? "",
    addedAt: asRawString(raw.added_at) ?? "",
  };
}

function parseProject(raw: unknown, endpoint: string): CosmosProject {
  if (!isRecord(raw)) {
    throw makeInvalidResponseError(
      `Cosmos project response was not an object (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const projectId = requireResponseId(raw.project_id, undefined, "project", endpoint);
  if (raw.agents !== undefined && !Array.isArray(raw.agents)) {
    throw makeInvalidResponseError(
      `Cosmos project response contained a non-array agents field (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const agents = Array.isArray(raw.agents)
    ? raw.agents.map((item) => parseProjectAgent(item, endpoint))
    : [];
  return {
    projectId,
    name: asRawString(raw.name) ?? "",
    description: asRawString(raw.description) ?? "",
    createdAt: asRawString(raw.created_at) ?? "",
    updatedAt: asRawString(raw.updated_at) ?? "",
    createdBy: asRawString(raw.created_by) ?? "",
    agents,
  };
}

function parseGroup(raw: unknown, endpoint: string): CosmosGroup {
  if (!isRecord(raw)) {
    throw makeInvalidResponseError(
      `Cosmos group response was not an object (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const groupId = requireResponseId(raw.group_id, undefined, "group", endpoint);
  return {
    groupId,
    name: asRawString(raw.name) ?? "",
    description: asRawString(raw.description) ?? "",
    createdBy: asRawString(raw.created_by) ?? "",
    createdAt: asRawString(raw.created_at) ?? "",
    updatedAt: asRawString(raw.updated_at) ?? "",
  };
}

function normalizeGroupMemberPrincipalKind(raw: unknown): CosmosGroupMemberPrincipalKind {
  if (raw === 1 || raw === "CLOUD_GROUP_MEMBER_KIND_HUMAN") return "human";
  if (raw === 2 || raw === "CLOUD_GROUP_MEMBER_KIND_SERVICE_ACCOUNT") return "service_account";
  return "unspecified";
}

function parseGroupMember(raw: unknown, endpoint: string): CosmosGroupMember {
  if (!isRecord(raw)) {
    throw makeInvalidResponseError(
      `Cosmos group member entry was not an object (${endpoint}).`,
      502,
      endpoint,
    );
  }
  return {
    userId: asRawString(raw.user_id) ?? "",
    addedAt: asRawString(raw.added_at) ?? "",
    addedBy: asRawString(raw.added_by) ?? "",
    email: asRawString(raw.email) ?? "",
    givenName: asRawString(raw.given_name) ?? "",
    familyName: asRawString(raw.family_name) ?? "",
    addedByName: asRawString(raw.added_by_name) ?? "",
    principalKind: normalizeGroupMemberPrincipalKind(raw.principal_kind),
    serviceName: asRawString(raw.service_name) ?? "",
  };
}

interface CollectOrgPagesOptions<T> {
  readonly endpoint: string;
  readonly baseBody: JsonRecord;
  readonly listKey: string;
  readonly parseItem: (raw: unknown, endpoint: string) => T;
  readonly signal?: AbortSignal;
}

async function collectOrgPages<T>(
  transport: CosmosTransport,
  opts: CollectOrgPagesOptions<T>,
): Promise<{ items: T[]; truncated?: true }> {
  const { endpoint, baseBody, listKey, parseItem, signal } = opts;
  const items: T[] = [];
  const seenTokens = new Set<string>([""]);
  let pageToken = "";
  let pages = 0;
  let truncated = false;

  while (true) {
    const data = await transport.postJson(
      endpoint,
      { ...baseBody, page_token: pageToken },
      { maxRetries: MAX_READ_RETRIES, signal },
    );
    pages += 1;

    const rawList = data[listKey];
    if (rawList !== undefined && !Array.isArray(rawList)) {
      throw makeInvalidResponseError(
        `Cosmos response contained a non-array ${listKey} field (${endpoint}).`,
        502,
        endpoint,
      );
    }
    if (Array.isArray(rawList)) {
      for (const item of rawList) items.push(parseItem(item, endpoint));
    }

    const rawNextToken = data.next_page_token;
    if (rawNextToken !== undefined && rawNextToken !== null && typeof rawNextToken !== "string") {
      throw makeInvalidResponseError(
        `Cosmos response contained a non-string next_page_token field (${endpoint}).`,
        502,
        endpoint,
      );
    }
    const nextToken = asRawString(rawNextToken) ?? "";
    if (nextToken.length === 0) break;
    // Stop cleanly on repeated pagination tokens or after hitting the page cap.
    if (seenTokens.has(nextToken) || pages >= MAX_ORG_LIST_PAGES) {
      truncated = true;
      break;
    }
    seenTokens.add(nextToken);
    pageToken = nextToken;
  }

  return truncated ? { items, truncated: true } : { items };
}

export interface GroupMemberMutationPayload {
  group_id: string;
  members?: string[];
  selectors?: Array<{ member: string } | { service_account: string }>;
}

/**
 * Encodes group membership mutations: uses legacy `members` when no `serviceAccounts` are supplied,
 * or typed `selectors` otherwise (which triggers the unsupported-selector 400 rewrite if rejected).
 */
export function encodeGroupMemberMutationPayload(
  groupId: string,
  members: readonly string[] = [],
  serviceAccounts: readonly string[] = [],
): GroupMemberMutationPayload {
  if (serviceAccounts.length === 0) {
    return { group_id: groupId, members: [...members] };
  }
  return {
    group_id: groupId,
    selectors: [
      ...members.map((member) => ({ member })),
      ...serviceAccounts.map((service_account) => ({ service_account })),
    ],
  };
}

async function mutateGroupMembers(
  transport: CosmosTransport,
  endpoint: string,
  params: GroupMembersMutationParams,
): Promise<JsonRecord> {
  const { groupId, members, serviceAccounts } = validateGroupMemberMutation(params, endpoint);
  const payload = encodeGroupMemberMutationPayload(groupId, members, serviceAccounts);
  return transport.postJson(
    endpoint,
    { ...payload },
    {
      maxRetries: 0,
      signal: params.signal,
      ...(payload.selectors
        ? {
            errorRewrite: {
              status: 400,
              pattern: MEMBERS_REQUIRED_RE,
              message: COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG,
            },
          }
        : {}),
    },
  );
}

/** Lists org spaces; returns `{ spaces: [], unavailable: true }` when the endpoint is unsupported. */
export async function listSpaces(
  transport: CosmosTransport,
  signal?: AbortSignal,
): Promise<CosmosListSpacesResult> {
  try {
    const data = await transport.postJson(
      "/cloud-spaces/spaces/list",
      {},
      { maxRetries: MAX_READ_RETRIES, signal },
    );
    return { spaces: Array.isArray(data.spaces) ? data.spaces.map(parseSpace) : [] };
  } catch (err) {
    if (isOptionalUnavailable(err)) return { spaces: [], unavailable: true };
    throw err;
  }
}

/** Creates an org space and verifies a non-empty `spaceId` in the response; zero automatic retries. */
export async function createSpace(
  transport: CosmosTransport,
  params: CreateSpaceParams,
): Promise<CosmosSpace> {
  const endpoint = "/cloud-spaces/spaces/create";
  const displayName = requireOrgName(params.displayName, "displayName", endpoint);
  const data = await transport.postJson(
    endpoint,
    { display_name: displayName },
    { maxRetries: 0, signal: params.signal },
  );
  const space = parseSpace(requireRecordField(data, "space", endpoint));
  requireResponseId(space.spaceId, undefined, "space", endpoint);
  return space;
}

/** Renames an org space and verifies returned `spaceId`; zero automatic retries. */
export async function updateSpace(
  transport: CosmosTransport,
  params: UpdateSpaceParams,
): Promise<CosmosSpace> {
  const endpoint = "/cloud-spaces/spaces/update";
  const spaceId = requireOrgId(params.spaceId, "spaceId", endpoint);
  const displayName = requireOrgName(params.displayName, "displayName", endpoint);
  const data = await transport.postJson(
    endpoint,
    { space_id: spaceId, display_name: displayName },
    { maxRetries: 0, signal: params.signal },
  );
  const space = parseSpace(requireRecordField(data, "space", endpoint));
  requireResponseId(space.spaceId, spaceId, "space", endpoint);
  return space;
}

/** Deletes a space with fail-closed outcome (`"deleted"`, `"absent"`, or `"unknown"`); zero automatic retries. */
export async function deleteSpace(
  transport: CosmosTransport,
  spaceId: string,
  signal?: AbortSignal,
): Promise<DeleteSpaceResult> {
  const endpoint = "/cloud-spaces/spaces/delete";
  const validatedSpaceId = requireOrgId(spaceId, "spaceId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { space_id: validatedSpaceId },
    { maxRetries: 0, allowEmptyBody: true, signal },
  );
  if (data.success === true) return { outcome: "deleted" };
  if (data.success === false) return { outcome: "absent" };
  return { outcome: "unknown" };
}

/** Lists org projects with read retries. */
export async function listProjects(
  transport: CosmosTransport,
  signal?: AbortSignal,
): Promise<ListProjectsResult> {
  const endpoint = "/cloud-projects/projects/list";
  const data = await transport.postJson(endpoint, {}, { maxRetries: MAX_READ_RETRIES, signal });
  if (data.projects !== undefined && !Array.isArray(data.projects)) {
    throw makeInvalidResponseError(
      `Cosmos response contained a non-array projects field (${endpoint}).`,
      502,
      endpoint,
    );
  }
  const projects = Array.isArray(data.projects)
    ? data.projects.map((item) => parseProject(item, endpoint))
    : [];
  return { projects };
}

/** Fetches an org project, verifying returned `projectId` matches `projectId`. */
export async function getProject(
  transport: CosmosTransport,
  projectId: string,
  signal?: AbortSignal,
): Promise<CosmosProject> {
  const endpoint = "/cloud-projects/projects/get";
  const validatedProjectId = requireOrgId(projectId, "projectId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { project_id: validatedProjectId },
    { maxRetries: MAX_READ_RETRIES, signal },
  );
  const project = parseProject(requireRecordField(data, "project", endpoint), endpoint);
  requireResponseId(project.projectId, validatedProjectId, "project", endpoint);
  return project;
}

/** Creates an org project (validates name and description caps/NUL bytes); zero automatic retries. */
export async function createProject(
  transport: CosmosTransport,
  params: CreateProjectParams,
): Promise<CosmosProject> {
  const endpoint = "/cloud-projects/projects/create";
  const name = requireOrgName(params.name, "name", endpoint);
  const description = validateDescription(params.description, endpoint);
  const data = await transport.postJson(
    endpoint,
    { name, description: description ?? "" },
    { maxRetries: 0, signal: params.signal },
  );
  return parseProject(requireRecordField(data, "project", endpoint), endpoint);
}

/** Deletes an org project; zero automatic retries. */
export async function deleteProject(
  transport: CosmosTransport,
  projectId: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/cloud-projects/projects/delete";
  const validatedProjectId = requireOrgId(projectId, "projectId", endpoint);
  await transport.postJson(
    endpoint,
    { project_id: validatedProjectId },
    { maxRetries: 0, allowEmptyBody: true, signal },
  );
}

async function mutateProjectAgent(
  transport: CosmosTransport,
  endpoint: string,
  params: ProjectAgentParams,
): Promise<CosmosProject> {
  const projectId = requireOrgId(params.projectId, "projectId", endpoint);
  const agentId = requireOrgId(params.agentId, "agentId", endpoint);
  const data = await transport.postJson(
    endpoint,
    { project_id: projectId, agent_id: agentId },
    { maxRetries: 0, signal: params.signal },
  );
  const project = parseProject(requireRecordField(data, "project", endpoint), endpoint);
  requireResponseId(project.projectId, projectId, "project", endpoint);
  return project;
}

/** Adds an agent to a project and verifies returned `projectId`; zero automatic retries. */
export function addProjectAgent(
  transport: CosmosTransport,
  params: ProjectAgentParams,
): Promise<CosmosProject> {
  return mutateProjectAgent(transport, "/cloud-projects/projects/add-agent", params);
}

/** Removes an agent from a project and verifies returned `projectId`; zero automatic retries. */
export function removeProjectAgent(
  transport: CosmosTransport,
  params: ProjectAgentParams,
): Promise<CosmosProject> {
  return mutateProjectAgent(transport, "/cloud-projects/projects/remove-agent", params);
}

/** Lists all org groups up to `MAX_ORG_LIST_PAGES`, setting `truncated: true` on page cap or repeated token. */
export async function listGroups(
  transport: CosmosTransport,
  signal?: AbortSignal,
): Promise<ListGroupsResult> {
  const { items, truncated } = await collectOrgPages(transport, {
    endpoint: "/cloud-groups/list",
    baseBody: {},
    listKey: "groups",
    parseItem: parseGroup,
    signal,
  });
  return truncated ? { groups: items, truncated: true } : { groups: items };
}

/** Creates an org group (validates name and description caps/NUL bytes); zero automatic retries. */
export async function createGroup(
  transport: CosmosTransport,
  params: CreateGroupParams,
): Promise<CosmosGroup> {
  const endpoint = "/cloud-groups/create";
  const name = requireOrgName(params.name, "name", endpoint);
  const description = validateDescription(params.description, endpoint);
  const data = await transport.postJson(
    endpoint,
    { name, description: description ?? "" },
    { maxRetries: 0, signal: params.signal },
  );
  return parseGroup(requireRecordField(data, "group", endpoint), endpoint);
}

/** Updates a group's `name` and/or `description` (at least one required) and verifies returned `groupId`; zero retries. */
export async function updateGroup(
  transport: CosmosTransport,
  params: UpdateGroupParams,
): Promise<CosmosGroup> {
  const endpoint = "/cloud-groups/update";
  const groupId = requireOrgId(params.groupId, "groupId", endpoint);
  const name =
    params.name !== undefined ? requireOrgName(params.name, "name", endpoint) : undefined;
  const description = validateDescription(params.description, endpoint);
  if (name === undefined && description === undefined) {
    throw makeValidationError("At least one of name or description must be provided.", endpoint);
  }
  const body: JsonRecord = {
    group_id: groupId,
    ...(name !== undefined ? { name } : {}),
    ...(description !== undefined ? { description } : {}),
  };
  const data = await transport.postJson(endpoint, body, { maxRetries: 0, signal: params.signal });
  const group = parseGroup(requireRecordField(data, "group", endpoint), endpoint);
  requireResponseId(group.groupId, groupId, "group", endpoint);
  return group;
}

/** Deletes an org group; zero automatic retries. */
export async function deleteGroup(
  transport: CosmosTransport,
  groupId: string,
  signal?: AbortSignal,
): Promise<void> {
  const endpoint = "/cloud-groups/delete";
  const validatedGroupId = requireOrgId(groupId, "groupId", endpoint);
  await transport.postJson(
    endpoint,
    { group_id: validatedGroupId },
    { maxRetries: 0, allowEmptyBody: true, signal },
  );
}

/** Lists members of `groupId` up to `MAX_ORG_LIST_PAGES`, setting `truncated: true` on page cap or repeated token. */
export async function listGroupMembers(
  transport: CosmosTransport,
  groupId: string,
  signal?: AbortSignal,
): Promise<ListGroupMembersResult> {
  const endpoint = "/cloud-groups/members/list";
  const validatedGroupId = requireOrgId(groupId, "groupId", endpoint);
  const { items, truncated } = await collectOrgPages(transport, {
    endpoint,
    baseBody: { group_id: validatedGroupId },
    listKey: "members",
    parseItem: parseGroupMember,
    signal,
  });
  return truncated ? { members: items, truncated: true } : { members: items };
}

/** Adds up to `MAX_GROUP_MEMBERS_BATCH` members/service-accounts to a group; zero automatic retries. */
export async function addGroupMembers(
  transport: CosmosTransport,
  params: GroupMembersMutationParams,
): Promise<AddGroupMembersResult> {
  const data = await mutateGroupMembers(transport, "/cloud-groups/members/add", params);
  return {
    addedUserIds: asStringArray(data.added_user_ids),
    alreadyMemberUserIds: asStringArray(data.already_member_user_ids),
  };
}

/** Removes up to `MAX_GROUP_MEMBERS_BATCH` members/service-accounts from a group; zero automatic retries. */
export async function removeGroupMembers(
  transport: CosmosTransport,
  params: GroupMembersMutationParams,
): Promise<RemoveGroupMembersResult> {
  const data = await mutateGroupMembers(transport, "/cloud-groups/members/remove", params);
  return {
    removedUserIds: asStringArray(data.removed_user_ids),
    notMemberUserIds: asStringArray(data.not_member_user_ids),
  };
}
