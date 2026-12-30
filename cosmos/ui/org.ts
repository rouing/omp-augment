/**
 * @module cosmos/ui/org
 * Interactive UI flows and read-only link inspectors for Cosmos Organization resources
 * (Spaces, Projects, and Groups). Acyclic over `client-core`, `format`, `mutations`,
 * `tools-shared`, `types`, and `ui-core`.
 */

import {
  asRawString,
  isPlainObject,
  redactSecretLeaves,
  sanitizeCosmosErrorMessage,
  type CosmosTransport,
} from "../client-core.ts";
import {
  getProject,
  listGroupMembers,
  listGroups,
  listProjects,
  listSpaces,
} from "../client/org.ts";
import {
  UNTRUSTED_GROUP_LABEL,
  UNTRUSTED_PROJECT_LABEL,
  cleanOneLine,
  formatUntrustedCardLines,
} from "../format.ts";
import { deleteResourceMutationSpec } from "../mutations/destructive.ts";
import { manageOrgMutationSpec, type ManageOrgResult } from "../mutations/org.ts";
import { validateRequiredId, validateSingleLineInput } from "../tools-shared.ts";
import {
  MAX_GROUP_MEMBERS_BATCH,
  MAX_ORG_DESCRIPTION_CHARS,
  MAX_ORG_NAME_CHARS,
  type CosmosGroup,
  type CosmosGroupMember,
  type CosmosProject,
  type CosmosSpace,
} from "../types.ts";
import {
  MAX_LABEL_CHARS,
  NO_FILTER_VALUE,
  pickFromList,
  promptOptionalLineInput,
  promptRequiredLineInput,
  promptTextContent,
  runLinkInspection,
  runUiMutation,
  showDetailCard,
  type CosmosCommandContextLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
  type CosmosUiFlowDeps,
} from "../ui-core.ts";

const MAX_ORG_ID_CHARS = 2_048;
const MAX_INSPECT_GROUP_MEMBERS = 20;
const MANUAL_AGENT_SENTINEL = "__manual__";

type SpaceMenuChoice =
  | { readonly kind: "space"; readonly space: CosmosSpace }
  | { readonly kind: "create" }
  | { readonly kind: "clear_filter" };

type ProjectMenuChoice =
  { readonly kind: "project"; readonly project: CosmosProject } | { readonly kind: "create" };

type GroupMenuChoice =
  { readonly kind: "group"; readonly group: CosmosGroup } | { readonly kind: "create" };

type OrgValidationResult<T> =
  { readonly cancelled: true } | { readonly cancelled: false; readonly value: T };

interface PrincipalBatch {
  readonly members: string[];
  readonly serviceAccounts: string[];
}

type PrincipalBatchVerb = "add" | "remove";
type ProjectAgentAction = "add_project_agent" | "remove_project_agent";
type GroupMemberAction = "add_group_members" | "remove_group_members";
type RemoveSelectionMode = "pick" | "manual";

async function promptValidatedDescription(
  ctx: CosmosCommandContextLike,
  title: string,
  prefill: string,
  opSignal: AbortSignal,
  opts: { readonly inputPlaceholder: string; readonly blankKeepsPrefill: boolean },
): Promise<OrgValidationResult<string>> {
  const raw = await promptTextContent(ctx, title, prefill, opSignal, opts);
  if (raw === undefined || opSignal.aborted) return { cancelled: true };
  if (raw.includes("\0")) {
    ctx.ui?.notify?.("Invalid description: must not contain NUL bytes.", "warning");
    return { cancelled: true };
  }
  if (raw.length > MAX_ORG_DESCRIPTION_CHARS) {
    ctx.ui?.notify?.(
      `Invalid description: exceeds maximum length of ${MAX_ORG_DESCRIPTION_CHARS} characters.`,
      "warning",
    );
    return { cancelled: true };
  }
  return { cancelled: false, value: raw };
}

function parsePrincipalList(
  raw: string,
  fieldName: string,
):
  | { readonly ok: true; readonly values: string[] }
  | { readonly ok: false; readonly error: string } {
  const seen = new Set<string>();
  const values: string[] = [];
  for (const part of raw.split(/[,\r\n]+/)) {
    const trimmed = part.trim();
    if (trimmed.length === 0) continue;
    try {
      const validated = validateSingleLineInput(trimmed, fieldName, {
        required: true,
        maxLength: MAX_ORG_ID_CHARS,
      });
      if (!seen.has(validated)) {
        seen.add(validated);
        values.push(validated);
      }
    } catch (err) {
      return { ok: false, error: sanitizeCosmosErrorMessage(err) };
    }
  }
  return { ok: true, values };
}

async function promptGroupPrincipalBatch(
  ctx: CosmosCommandContextLike,
  verb: PrincipalBatchVerb,
  opSignal: AbortSignal,
): Promise<PrincipalBatch | undefined> {
  const rawMembers = await promptTextContent(
    ctx,
    `Member user IDs to ${verb} (comma or newline separated; blank for none)`,
    "",
    opSignal,
    { inputPlaceholder: "user-id-1, user-id-2" },
  );
  if (rawMembers === undefined || opSignal.aborted) return undefined;
  const membersRes = parsePrincipalList(rawMembers, "members");
  if (!membersRes.ok) {
    ctx.ui?.notify?.(membersRes.error, "warning");
    return undefined;
  }
  const rawSa = await promptTextContent(
    ctx,
    `Service account names to ${verb} (comma or newline separated; optional)`,
    "",
    opSignal,
    { inputPlaceholder: "svc-name-1, svc-name-2" },
  );
  if (rawSa === undefined || opSignal.aborted) return undefined;
  const saRes = parsePrincipalList(rawSa, "serviceAccounts");
  if (!saRes.ok) {
    ctx.ui?.notify?.(saRes.error, "warning");
    return undefined;
  }
  const total = membersRes.values.length + saRes.values.length;
  if (total === 0) {
    ctx.ui?.notify?.("Provide at least one member user ID or service account name.", "warning");
    return undefined;
  }
  if (total > MAX_GROUP_MEMBERS_BATCH) {
    ctx.ui?.notify?.(
      `Batch exceeds maximum size of ${MAX_GROUP_MEMBERS_BATCH} entries (${total} provided).`,
      "warning",
    );
    return undefined;
  }
  return { members: membersRes.values, serviceAccounts: saRes.values };
}

async function runOrgAction(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
  params: Record<string, unknown>,
): Promise<ManageOrgResult | undefined> {
  const outcome = await runUiMutation({
    spec: manageOrgMutationSpec,
    input: { params },
    deps,
    ctx,
    transport,
    opSignal,
  });
  return outcome.executed ? outcome.result : undefined;
}

// --- Spaces ---

async function createSpaceFlow(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
): Promise<void> {
  const name = await promptRequiredLineInput(ctx, "New space display name", {
    fieldName: "displayName",
    maxLength: MAX_ORG_NAME_CHARS,
    signal: opSignal,
    placeholder: "Display name…",
    displayName: true,
  });
  if (name === undefined) return;
  const res = await runOrgAction(deps, ctx, transport, opSignal, {
    action: "create_space",
    displayName: name,
  });
  if (res?.action === "create_space") {
    ctx.ui?.notify?.(
      `Created Cosmos space ${cleanOneLine(res.space.spaceId)} ("${cleanOneLine(res.space.displayName, "", 80)}").`,
      "info",
    );
  }
}

async function handleSpaceAction(
  space: CosmosSpace,
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
): Promise<void> {
  const action = await showDetailCard(ctx, {
    title: cleanOneLine(
      space.displayName || space.slug || space.spaceId,
      space.spaceId,
      MAX_LABEL_CHARS,
    ),
    lines: [
      `ID: ${cleanOneLine(space.spaceId)}`,
      `Display Name: ${cleanOneLine(space.displayName, "(unnamed)")}`,
      `Slug: ${cleanOneLine(space.slug, "(none)")}`,
      `Normalized Name: ${cleanOneLine(space.normalizedName, "(none)")}`,
      `Pinned Experts: ${space.pinnedExpertIds.length}`,
      `Created By: ${cleanOneLine(space.createdBy, "(unknown)")}`,
      `Created At: ${cleanOneLine(space.createdAt, "(unknown)")}`,
      `Updated At: ${cleanOneLine(space.updatedAt, "(unknown)")}`,
    ],
    extraActions: [
      { label: "Set as active Space filter", value: "set_filter" },
      { label: "Rename space", value: "rename" },
      { label: "Delete space", value: "delete" },
    ],
    signal: opSignal,
  });
  if (opSignal.aborted || action === "back") return;

  if (action === "set_filter") {
    deps.runtime.setSelectedSpaceId?.(space.spaceId);
    ctx.ui?.notify?.(`Active Cosmos Space filter set to ${cleanOneLine(space.spaceId)}.`, "info");
    return;
  }

  if (action === "rename") {
    const nextName = await promptRequiredLineInput(
      ctx,
      `Rename space (current: ${cleanOneLine(space.displayName, "(unnamed)", 40)})`,
      {
        fieldName: "displayName",
        maxLength: MAX_ORG_NAME_CHARS,
        signal: opSignal,
        placeholder: space.displayName,
        displayName: true,
      },
    );
    if (nextName === undefined) return;
    if (nextName === space.displayName) {
      ctx.ui?.notify?.("No changes specified.", "info");
      return;
    }
    const res = await runOrgAction(deps, ctx, transport, opSignal, {
      action: "update_space",
      spaceId: space.spaceId,
      displayName: nextName,
    });
    if (res?.action === "update_space") {
      ctx.ui?.notify?.(
        `Renamed Cosmos space ${cleanOneLine(res.space.spaceId)} to "${cleanOneLine(res.space.displayName, "", 80)}".`,
        "info",
      );
    }
    return;
  }

  if (action === "delete") {
    await deleteSpaceAction(space, deps, ctx, transport, opSignal);
  }
}

async function deleteSpaceAction(
  space: CosmosSpace,
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
): Promise<void> {
  const outcome = await runUiMutation({
    spec: deleteResourceMutationSpec,
    input: {
      params: { resourceType: "space", id: space.spaceId },
      spaceFilterState: deps.runtime,
    },
    deps,
    ctx,
    transport,
    opSignal,
  });
  if (!outcome.executed) return;
  const payload = outcome.result.payload;
  if (payload.outcome === "deleted") {
    ctx.ui?.notify?.(`Deleted Cosmos space ${cleanOneLine(space.spaceId)}.`, "info");
  } else if (payload.outcome === "absent") {
    ctx.ui?.notify?.(`Space ${cleanOneLine(space.spaceId)} was already absent.`, "info");
  } else {
    ctx.ui?.notify?.(
      `Delete request sent for Cosmos space ${cleanOneLine(space.spaceId)}, but server returned an unconfirmed outcome.`,
      "warning",
    );
  }
  if (payload.spaceFilterReset === true) {
    ctx.ui?.notify?.("Active Cosmos Space filter reset to all spaces.", "info");
  }
}

/**
 * Interactive picker for Cosmos Spaces (set/clear active Space filter, create, rename, delete).
 * Notifies and exits cleanly if Spaces are unavailable on the tenant or `opSignal` aborts.
 */
export async function browseSpaces(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const transport = await deps.getTransport(ctx, settings);
  const res = await listSpaces(transport, opSignal);
  if (opSignal.aborted) return;
  if (res.unavailable) {
    ctx.ui?.notify?.("Cosmos Spaces are unavailable on this tenant.", "info");
    return;
  }
  const items: Array<CosmosListItem<SpaceMenuChoice>> = [
    ...res.spaces.map((space): CosmosListItem<SpaceMenuChoice> => ({
      label: cleanOneLine(
        space.displayName || space.slug || space.spaceId,
        space.spaceId,
        MAX_LABEL_CHARS,
      ),
      description: `slug:${cleanOneLine(space.slug, "none")} · id:${cleanOneLine(space.spaceId)} · pinned:${space.pinnedExpertIds.length}`,
      searchText: `${space.displayName} ${space.slug} ${space.spaceId}`,
      value: { kind: "space", space },
    })),
    {
      label: "+ Create space",
      description: "Create a new Cosmos Space",
      value: { kind: "create" },
    },
    {
      label: "All spaces (clear filter)",
      description: "Show Experts, Sessions, and Residents across all Spaces",
      value: { kind: "clear_filter" },
    },
  ];
  const choice = await pickFromList(ctx, "Cosmos Spaces", items, {
    noun: "spaces",
    signal: opSignal,
  });
  if (!choice || opSignal.aborted) return;
  if (choice.kind === "clear_filter") {
    deps.runtime.setSelectedSpaceId?.("all");
    ctx.ui?.notify?.("Active Cosmos Space filter set to all spaces.", "info");
    return;
  }
  if (choice.kind === "create") {
    await createSpaceFlow(deps, ctx, transport, opSignal);
    return;
  }
  await handleSpaceAction(choice.space, deps, ctx, transport, opSignal);
}

// --- Projects ---

function formatProjectAgents(agents: readonly { readonly agentId: string }[]): string {
  if (agents.length === 0) return "(none)";
  const ids = agents.map((agent) => cleanOneLine(agent.agentId, "(unknown)"));
  return ids.length <= 20
    ? ids.join(", ")
    : `${ids.slice(0, 20).join(", ")} … (+${ids.length - 20} more)`;
}

async function createProjectFlow(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
): Promise<void> {
  const name = await promptRequiredLineInput(ctx, "New project name", {
    fieldName: "name",
    maxLength: MAX_ORG_NAME_CHARS,
    signal: opSignal,
    placeholder: "Project name…",
    displayName: true,
  });
  if (name === undefined) return;
  const descRes = await promptValidatedDescription(
    ctx,
    "Project description (optional)",
    "",
    opSignal,
    {
      inputPlaceholder: "Optional description…",
      blankKeepsPrefill: false,
    },
  );
  if (descRes.cancelled) return;
  const res = await runOrgAction(deps, ctx, transport, opSignal, {
    action: "create_project",
    name,
    ...(descRes.value.length > 0 ? { description: descRes.value } : {}),
  });
  if (res?.action === "create_project") {
    ctx.ui?.notify?.(
      `Created Cosmos project ${cleanOneLine(res.project.projectId)} ("${cleanOneLine(res.project.name, "", 80)}").`,
      "info",
    );
  }
}

async function promptProjectAgentId(
  project: CosmosProject,
  action: ProjectAgentAction,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<string | undefined> {
  if (action === "remove_project_agent" && project.agents.length > 0) {
    const picked = await pickFromList(
      ctx,
      "Select agent to remove",
      [
        ...project.agents.map((agent) => ({
          label: cleanOneLine(agent.agentId, "(unknown)", MAX_LABEL_CHARS),
          description: agent.addedAt ? `addedAt:${cleanOneLine(agent.addedAt)}` : undefined,
          value: agent.agentId,
        })),
        { label: "Enter agent ID manually", value: MANUAL_AGENT_SENTINEL },
      ],
      { noun: "agents", signal: opSignal },
    );
    if (!picked || opSignal.aborted) return undefined;
    if (picked !== MANUAL_AGENT_SENTINEL) return picked;
  }
  const title =
    action === "add_project_agent"
      ? "Agent ID to add to project"
      : "Agent ID to remove from project";
  return promptRequiredLineInput(ctx, title, {
    fieldName: "agentId",
    maxLength: MAX_ORG_ID_CHARS,
    signal: opSignal,
    placeholder: "agentId…",
  });
}

async function handleProjectAction(
  project: CosmosProject,
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
): Promise<void> {
  const action = await showDetailCard(ctx, {
    title: cleanOneLine(project.name || project.projectId, project.projectId, MAX_LABEL_CHARS),
    lines: [
      `ID: ${cleanOneLine(project.projectId)}`,
      `Name: ${cleanOneLine(project.name, "(unnamed)")}`,
      `Description: ${cleanOneLine(project.description, "(none)", 240)}`,
      `Created By: ${cleanOneLine(project.createdBy, "(unknown)")}`,
      `Created At: ${cleanOneLine(project.createdAt, "(unknown)")}`,
      `Updated At: ${cleanOneLine(project.updatedAt, "(unknown)")}`,
      `Agents (${project.agents.length}): ${formatProjectAgents(project.agents)}`,
    ],
    extraActions: [
      { label: "Add agent", value: "add_agent" },
      { label: "Remove agent", value: "remove_agent" },
      { label: "Delete project", value: "delete" },
    ],
    signal: opSignal,
  });
  if (opSignal.aborted || action === "back") return;

  if (action === "add_agent" || action === "remove_agent") {
    const orgAction: ProjectAgentAction =
      action === "add_agent" ? "add_project_agent" : "remove_project_agent";
    const agentId = await promptProjectAgentId(project, orgAction, ctx, opSignal);
    if (!agentId || opSignal.aborted) return;
    const res = await runOrgAction(deps, ctx, transport, opSignal, {
      action: orgAction,
      projectId: project.projectId,
      agentId,
    });
    if (res) {
      const verb = orgAction === "add_project_agent" ? "Added" : "Removed";
      const prep = orgAction === "add_project_agent" ? "to" : "from";
      ctx.ui?.notify?.(
        `${verb} agent ${cleanOneLine(agentId)} ${prep} Cosmos project ${cleanOneLine(project.projectId)}.`,
        "info",
      );
    }
    return;
  }

  if (action === "delete") {
    await runUiMutation({
      spec: deleteResourceMutationSpec,
      input: { params: { resourceType: "project", id: project.projectId } },
      deps,
      ctx,
      transport,
      opSignal,
      notifyMessage: () => `Deleted Cosmos project ${cleanOneLine(project.projectId)}.`,
    });
  }
}

/**
 * Interactive picker for Cosmos Projects (create, inspect, update, link/unlink agents, delete).
 */
export async function browseProjects(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  const transport = await deps.getTransport(ctx, deps.loadSettings(ctx));
  const res = await listProjects(transport, opSignal);
  if (opSignal.aborted) return;
  const items: Array<CosmosListItem<ProjectMenuChoice>> = [
    ...res.projects.map((project): CosmosListItem<ProjectMenuChoice> => ({
      label: cleanOneLine(project.name || project.projectId, project.projectId, MAX_LABEL_CHARS),
      description: `id:${cleanOneLine(project.projectId)} · agents:${project.agents.length}`,
      searchText: `${project.name} ${project.projectId} ${project.description}`,
      value: { kind: "project", project },
    })),
    {
      label: "+ Create project",
      description: "Create a new Cosmos Project",
      value: { kind: "create" },
    },
  ];
  const choice = await pickFromList(ctx, "Cosmos Projects", items, {
    noun: "projects",
    signal: opSignal,
  });
  if (!choice || opSignal.aborted) return;
  if (choice.kind === "create") {
    await createProjectFlow(deps, ctx, transport, opSignal);
    return;
  }
  const project = await getProject(transport, choice.project.projectId, opSignal);
  if (opSignal.aborted) return;
  await handleProjectAction(project, deps, ctx, transport, opSignal);
}

// --- Groups ---

function formatGroupMemberItem(member: CosmosGroupMember): CosmosListItem<CosmosGroupMember> {
  const id = member.serviceName || member.email || member.userId;
  const parts = [`kind:${cleanOneLine(member.principalKind)}`];
  if (id && id !== member.userId) parts.push(cleanOneLine(id, "", 60));
  if (member.addedByName) parts.push(`addedBy:${cleanOneLine(member.addedByName, "", 40)}`);
  return {
    label: cleanOneLine(member.userId, "(unknown)", MAX_LABEL_CHARS),
    description: parts.join(" · "),
    searchText: `${member.userId} ${member.principalKind} ${member.email} ${member.serviceName} ${member.addedByName}`,
    value: member,
  };
}

async function loadGroupMembers(
  transport: CosmosTransport,
  ctx: CosmosCommandContextLike,
  groupId: string,
  opSignal: AbortSignal,
): Promise<CosmosGroupMember[] | undefined> {
  const membersRes = await listGroupMembers(transport, groupId, opSignal);
  if (opSignal.aborted) return undefined;
  if (membersRes.truncated) {
    ctx.ui?.notify?.(
      "Warning: group member list is incomplete/truncated; some members may not be shown.",
      "warning",
    );
  }
  if (membersRes.members.length === 0) {
    ctx.ui?.notify?.(`No members found in group ${cleanOneLine(groupId)}.`, "info");
    return undefined;
  }
  return membersRes.members;
}

async function createGroupFlow(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
): Promise<void> {
  const name = await promptRequiredLineInput(ctx, "New group name", {
    fieldName: "name",
    maxLength: MAX_ORG_NAME_CHARS,
    signal: opSignal,
    placeholder: "Group name…",
    displayName: true,
  });
  if (name === undefined) return;
  const descRes = await promptValidatedDescription(
    ctx,
    "Group description (optional)",
    "",
    opSignal,
    {
      inputPlaceholder: "Optional description…",
      blankKeepsPrefill: false,
    },
  );
  if (descRes.cancelled) return;
  const res = await runOrgAction(deps, ctx, transport, opSignal, {
    action: "create_group",
    name,
    ...(descRes.value.length > 0 ? { description: descRes.value } : {}),
  });
  if (res?.action === "create_group") {
    ctx.ui?.notify?.(
      `Created Cosmos group ${cleanOneLine(res.group.groupId)} ("${cleanOneLine(res.group.name, "", 80)}").`,
      "info",
    );
  }
}

async function inspectGroupMembersFlow(
  group: CosmosGroup,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
): Promise<void> {
  const members = await loadGroupMembers(transport, ctx, group.groupId, opSignal);
  if (!members || opSignal.aborted) return;
  const member = await pickFromList(
    ctx,
    `Members of ${cleanOneLine(group.name || group.groupId, group.groupId, 40)}`,
    members.map(formatGroupMemberItem),
    { noun: "members", signal: opSignal },
  );
  if (!member || opSignal.aborted) return;
  await showDetailCard(ctx, {
    title: cleanOneLine(member.userId, "Group Member", MAX_LABEL_CHARS),
    lines: [
      `User ID: ${cleanOneLine(member.userId)}`,
      `Principal Kind: ${cleanOneLine(member.principalKind)}`,
      `Email: ${cleanOneLine(member.email, "(none)")}`,
      `Service Name: ${cleanOneLine(member.serviceName, "(none)")}`,
      `Name: ${cleanOneLine(`${member.givenName} ${member.familyName}`.trim(), "(none)")}`,
      `Added By: ${cleanOneLine(member.addedByName || member.addedBy, "(unknown)")}`,
      `Added At: ${cleanOneLine(member.addedAt, "(unknown)")}`,
    ],
    signal: opSignal,
  });
}

async function collectGroupMemberBatch(
  group: CosmosGroup,
  orgAction: GroupMemberAction,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
): Promise<PrincipalBatch | undefined> {
  if (orgAction === "add_group_members") {
    return promptGroupPrincipalBatch(ctx, "add", opSignal);
  }
  const mode = await pickFromList<RemoveSelectionMode>(
    ctx,
    "How would you like to select principals to remove?",
    [
      { label: "Pick from loaded members", value: "pick" },
      { label: "Enter member IDs / service accounts", value: "manual" },
    ],
    { noun: "options", signal: opSignal, filterThreshold: NO_FILTER_VALUE },
  );
  if (!mode || opSignal.aborted) return undefined;
  if (mode === "manual") return promptGroupPrincipalBatch(ctx, "remove", opSignal);
  const members = await loadGroupMembers(transport, ctx, group.groupId, opSignal);
  if (!members || opSignal.aborted) return undefined;
  const picked = await pickFromList(
    ctx,
    "Select member to remove",
    members.map(formatGroupMemberItem),
    {
      noun: "members",
      signal: opSignal,
    },
  );
  if (!picked || opSignal.aborted) return undefined;
  return { members: [picked.userId], serviceAccounts: [] };
}

async function mutateGroupMembersFlow(
  group: CosmosGroup,
  orgAction: GroupMemberAction,
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
): Promise<void> {
  const batch = await collectGroupMemberBatch(group, orgAction, ctx, transport, opSignal);
  if (!batch || opSignal.aborted) return;
  const res = await runOrgAction(deps, ctx, transport, opSignal, {
    action: orgAction,
    groupId: group.groupId,
    ...(batch.members.length > 0 ? { members: batch.members } : {}),
    ...(batch.serviceAccounts.length > 0 ? { serviceAccounts: batch.serviceAccounts } : {}),
  });
  if (!res) return;
  if (res.action === "add_group_members") {
    ctx.ui?.notify?.(
      `Updated group ${cleanOneLine(group.groupId)}: added ${res.result.addedUserIds.length}, already member ${res.result.alreadyMemberUserIds.length}.`,
      "info",
    );
    return;
  }
  if (res.action === "remove_group_members") {
    ctx.ui?.notify?.(
      `Updated group ${cleanOneLine(group.groupId)}: removed ${res.result.removedUserIds.length}, not member ${res.result.notMemberUserIds.length}.`,
      "info",
    );
  }
}

async function editGroupFlow(
  group: CosmosGroup,
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
): Promise<void> {
  const nameRes = await promptOptionalLineInput(
    ctx,
    `New group name (blank keeps "${cleanOneLine(group.name, "(unnamed)", 40)}")`,
    {
      fieldName: "name",
      maxLength: MAX_ORG_NAME_CHARS,
      signal: opSignal,
      placeholder: group.name,
      displayName: true,
    },
  );
  if (nameRes.cancelled) return;
  const descRes = await promptValidatedDescription(
    ctx,
    "Group description",
    group.description,
    opSignal,
    {
      inputPlaceholder: "Leave blank to keep current…",
      blankKeepsPrefill: true,
    },
  );
  if (descRes.cancelled) return;
  const nextName =
    nameRes.value !== undefined && nameRes.value !== group.name ? nameRes.value : undefined;
  const nextDescription = descRes.value !== group.description ? descRes.value : undefined;
  if (nextName === undefined && nextDescription === undefined) {
    ctx.ui?.notify?.("No changes specified.", "info");
    return;
  }
  const res = await runOrgAction(deps, ctx, transport, opSignal, {
    action: "update_group",
    groupId: group.groupId,
    ...(nextName !== undefined ? { name: nextName } : {}),
    ...(nextDescription !== undefined ? { description: nextDescription } : {}),
  });
  if (res?.action === "update_group") {
    ctx.ui?.notify?.(
      `Updated Cosmos group ${cleanOneLine(res.group.groupId)} ("${cleanOneLine(res.group.name, "", 80)}").`,
      "info",
    );
  }
}

async function handleGroupAction(
  group: CosmosGroup,
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  transport: CosmosTransport,
  opSignal: AbortSignal,
): Promise<void> {
  const action = await showDetailCard(ctx, {
    title: cleanOneLine(group.name || group.groupId, group.groupId, MAX_LABEL_CHARS),
    lines: [
      `ID: ${cleanOneLine(group.groupId)}`,
      `Name: ${cleanOneLine(group.name, "(unnamed)")}`,
      `Description: ${cleanOneLine(group.description, "(none)", 240)}`,
      `Created By: ${cleanOneLine(group.createdBy, "(unknown)")}`,
      `Created At: ${cleanOneLine(group.createdAt, "(unknown)")}`,
      `Updated At: ${cleanOneLine(group.updatedAt, "(unknown)")}`,
    ],
    extraActions: [
      { label: "Inspect members", value: "inspect_members" },
      { label: "Add members / service accounts", value: "add_members" },
      { label: "Remove members / service accounts", value: "remove_members" },
      { label: "Edit group", value: "edit" },
      { label: "Delete group", value: "delete" },
    ],
    signal: opSignal,
  });
  if (opSignal.aborted || action === "back") return;
  if (action === "inspect_members") {
    await inspectGroupMembersFlow(group, ctx, transport, opSignal);
    return;
  }
  if (action === "add_members" || action === "remove_members") {
    await mutateGroupMembersFlow(
      group,
      action === "add_members" ? "add_group_members" : "remove_group_members",
      deps,
      ctx,
      transport,
      opSignal,
    );
    return;
  }
  if (action === "edit") {
    await editGroupFlow(group, deps, ctx, transport, opSignal);
    return;
  }
  if (action === "delete") {
    await runUiMutation({
      spec: deleteResourceMutationSpec,
      input: { params: { resourceType: "group", id: group.groupId } },
      deps,
      ctx,
      transport,
      opSignal,
      notifyMessage: () => `Deleted Cosmos group ${cleanOneLine(group.groupId)}.`,
    });
  }
}

/**
 * Interactive picker for Cosmos Groups (create, inspect, manage members/service accounts, delete).
 * Warns the user when the backend reports a truncated group list.
 */
export async function browseGroups(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  const transport = await deps.getTransport(ctx, deps.loadSettings(ctx));
  const res = await listGroups(transport, opSignal);
  if (opSignal.aborted) return;
  if (res.truncated) {
    ctx.ui?.notify?.(
      "Warning: group list is incomplete/truncated; some groups may not be shown.",
      "warning",
    );
  }
  const items: Array<CosmosListItem<GroupMenuChoice>> = [
    ...res.groups.map((group): CosmosListItem<GroupMenuChoice> => {
      const desc = cleanOneLine(group.description, "", 80);
      return {
        label: cleanOneLine(group.name || group.groupId, group.groupId, MAX_LABEL_CHARS),
        description:
          desc.length > 0
            ? `id:${cleanOneLine(group.groupId)} · ${desc}`
            : `id:${cleanOneLine(group.groupId)}`,
        searchText: `${group.name} ${group.groupId} ${group.description}`,
        value: { kind: "group", group },
      };
    }),
    {
      label: "+ Create group",
      description: "Create a new Cosmos Group",
      value: { kind: "create" },
    },
  ];
  const choice = await pickFromList(ctx, "Cosmos Groups", items, {
    noun: "groups",
    signal: opSignal,
  });
  if (!choice || opSignal.aborted) return;
  if (choice.kind === "create") {
    await createGroupFlow(deps, ctx, transport, opSignal);
    return;
  }
  await handleGroupAction(choice.group, deps, ctx, transport, opSignal);
}

// --- Link Inspectors ---

/**
 * Read-only link inspector for a Cosmos Project.
 * Redacts secret leaves and renders metadata and a bounded agent list inside untrusted card framing.
 */
export function inspectCosmosProject(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  projectId: string,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos project", async (transport) => {
    const validId = validateRequiredId(projectId, "projectId");
    const rawProject = await getProject(transport, validId, opSignal);
    if (opSignal.aborted) return undefined;
    const redactedProject = redactSecretLeaves(rawProject);
    const project = isPlainObject(redactedProject) ? redactedProject : {};
    const projectIdValue = asRawString(project.projectId) ?? validId;
    const projectName = asRawString(project.name) ?? "";
    const projectAgents = Array.isArray(project.agents)
      ? project.agents
          .filter(isPlainObject)
          .map((agent) => ({ agentId: asRawString(agent.agentId) ?? "" }))
      : [];
    const rawLines = [
      `ID: ${cleanOneLine(projectIdValue)}`,
      `Name: ${cleanOneLine(projectName, "(unnamed)")}`,
      `Description: ${cleanOneLine(asRawString(project.description) ?? "", "(none)", 240)}`,
      `Created By: ${cleanOneLine(asRawString(project.createdBy) ?? "", "(unknown)")}`,
      `Created At: ${cleanOneLine(asRawString(project.createdAt) ?? "", "(unknown)")}`,
      `Updated At: ${cleanOneLine(asRawString(project.updatedAt) ?? "", "(unknown)")}`,
      `Agents (${projectAgents.length}): ${formatProjectAgents(projectAgents)}`,
    ];
    return {
      title: `Project: ${cleanOneLine(projectName || projectIdValue, projectIdValue, 50)}`,
      lines: formatUntrustedCardLines(UNTRUSTED_PROJECT_LABEL, rawLines),
    };
  });
}

function appendInspectedGroupMembers(rawLines: string[], rawMembersRes: unknown): void {
  const redactedMembers = redactSecretLeaves(rawMembersRes);
  const membersRes = isPlainObject(redactedMembers) ? redactedMembers : {};
  const members = Array.isArray(membersRes.members) ? membersRes.members.filter(isPlainObject) : [];
  const countLabel =
    membersRes.truncated === true
      ? `at least ${members.length}; list truncated`
      : String(members.length);
  rawLines.push("", `Members (${countLabel}):`);
  if (members.length === 0) {
    rawLines.push("  (none)");
    return;
  }
  for (const member of members.slice(0, MAX_INSPECT_GROUP_MEMBERS)) {
    const userId = asRawString(member.userId) ?? "";
    const alias = asRawString(member.serviceName) || asRawString(member.email);
    const aliasPart = alias && alias !== userId ? ` · ${cleanOneLine(alias, "", 60)}` : "";
    rawLines.push(
      `  - ${cleanOneLine(userId, "(unknown)", 80)} [${cleanOneLine(asRawString(member.principalKind) ?? "", "unspecified", 24)}]${aliasPart}`,
    );
  }
  if (members.length > MAX_INSPECT_GROUP_MEMBERS) {
    rawLines.push(`  … (+${members.length - MAX_INSPECT_GROUP_MEMBERS} more)`);
  }
}

/**
 * Read-only link inspector for a Cosmos Group.
 * Resolves the group via `listGroups` (warning if the list was truncated) and renders redacted
 * metadata plus up to `MAX_INSPECT_GROUP_MEMBERS` members inside untrusted card framing.
 */
export function inspectCosmosGroup(
  deps: CosmosLinkInspectorDeps,
  ctx: CosmosCommandContextLike,
  groupId: string,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos group", async (transport) => {
    const validId = validateRequiredId(groupId, "groupId");
    const res = await listGroups(transport, opSignal);
    if (opSignal.aborted) return undefined;
    const rawGroup = res.groups.find((entry) => entry.groupId === validId);
    if (!rawGroup) {
      ctx.ui?.notify?.(
        res.truncated
          ? "Cosmos group could not be found (group list was incomplete)."
          : "Cosmos group not found.",
        res.truncated ? "warning" : "info",
      );
      return undefined;
    }
    const redactedGroup = redactSecretLeaves(rawGroup);
    const group = isPlainObject(redactedGroup) ? redactedGroup : {};
    const groupIdValue = asRawString(group.groupId) ?? validId;
    const groupName = asRawString(group.name) ?? "";
    const rawLines = [
      `ID: ${cleanOneLine(groupIdValue)}`,
      `Name: ${cleanOneLine(groupName, "(unnamed)")}`,
      `Description: ${cleanOneLine(asRawString(group.description) ?? "", "(none)", 240)}`,
      `Created By: ${cleanOneLine(asRawString(group.createdBy) ?? "", "(unknown)")}`,
      `Created At: ${cleanOneLine(asRawString(group.createdAt) ?? "", "(unknown)")}`,
      `Updated At: ${cleanOneLine(asRawString(group.updatedAt) ?? "", "(unknown)")}`,
    ];
    try {
      const rawMembersRes = await listGroupMembers(transport, validId, opSignal);
      if (opSignal.aborted) return undefined;
      appendInspectedGroupMembers(rawLines, rawMembersRes);
    } catch (memberErr) {
      if (opSignal.aborted) return undefined;
      rawLines.push("", `Members: unavailable (${sanitizeCosmosErrorMessage(memberErr)})`);
    }
    return {
      title: `Group: ${cleanOneLine(groupName || groupIdValue, groupIdValue, 50)}`,
      lines: formatUntrustedCardLines(UNTRUSTED_GROUP_LABEL, rawLines),
    };
  });
}
