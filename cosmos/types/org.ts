/**
 * @module cosmos/types/org
 * Domain types and limits for Organization resources: Spaces, Projects, and Groups.
 * Acyclic base module with no internal imports (never imports client, tools, or UI modules).
 */

/** Hard pagination ceiling for org list endpoints before results are marked truncated. */
export const MAX_ORG_LIST_PAGES = 50;
/** Maximum member IDs accepted per group membership add/remove batch request. */
export const MAX_GROUP_MEMBERS_BATCH = 100;
/** Maximum display-name length in UTF-16 code units for org resources. */
export const MAX_ORG_NAME_CHARS = 200;
/** Maximum description length in UTF-16 code units for org resources. */
export const MAX_ORG_DESCRIPTION_CHARS = 2_000;
/** User-facing error when a deployment rejects `serviceAccounts` group selectors. */
export const COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG =
  "This deployment does not support service-account selectors yet. Pass the service account's user id as a member instead.";

// --- Spaces ---

export interface CreateSpaceParams {
  displayName: string;
  signal?: AbortSignal;
}

export interface UpdateSpaceParams {
  spaceId: string;
  displayName: string;
  signal?: AbortSignal;
}

/** Fail-closed deletion outcome: `"unknown"` when upstream response cannot confirm deletion or absence. */
export type DeleteSpaceOutcome = "deleted" | "absent" | "unknown";

export interface DeleteSpaceResult {
  readonly outcome: DeleteSpaceOutcome;
}

// --- Projects ---

export interface CosmosProjectAgent {
  agentId: string;
  addedAt: string;
}

export interface CosmosProject {
  projectId: string;
  name: string;
  description: string;
  createdAt: string;
  updatedAt: string;
  createdBy: string;
  agents: CosmosProjectAgent[];
}

export interface ListProjectsResult {
  projects: CosmosProject[];
}

export interface CreateProjectParams {
  name: string;
  description?: string;
  signal?: AbortSignal;
}

export interface ProjectAgentParams {
  projectId: string;
  agentId: string;
  signal?: AbortSignal;
}

// --- Groups ---

export interface CosmosGroup {
  groupId: string;
  name: string;
  description: string;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export type CosmosGroupMemberPrincipalKind = "human" | "service_account" | "unspecified";

export interface CosmosGroupMember {
  userId: string;
  addedAt: string;
  addedBy: string;
  email: string;
  givenName: string;
  familyName: string;
  addedByName: string;
  principalKind: CosmosGroupMemberPrincipalKind;
  serviceName: string;
}

export interface ListGroupsResult {
  groups: CosmosGroup[];
  truncated?: boolean;
}

export interface CreateGroupParams {
  name: string;
  description?: string;
  signal?: AbortSignal;
}

export interface UpdateGroupParams {
  groupId: string;
  name?: string;
  description?: string;
  signal?: AbortSignal;
}

export interface ListGroupMembersResult {
  members: CosmosGroupMember[];
  truncated?: boolean;
}

export interface GroupMembersMutationParams {
  groupId: string;
  members?: string[];
  /** Rejected with `COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG` on unsupported deployments. */
  serviceAccounts?: string[];
  signal?: AbortSignal;
}

export interface AddGroupMembersResult {
  addedUserIds: string[];
  alreadyMemberUserIds: string[];
}

export interface RemoveGroupMembersResult {
  removedUserIds: string[];
  notMemberUserIds: string[];
}
