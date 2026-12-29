// Interactive UI flows for Cosmos Organization: Spaces, Projects, and Groups.
// Acyclic leaf over client-core/format/guards/tools-shared/types/ui-core/ui/env-net.

import {
  CosmosApiError,
  asRawString,
  isExplicitRejectionError,
  isPlainObject,
  redactSecretLeaves,
  sanitizeCosmosErrorMessage,
} from "../client-core.ts";
import {
  UNTRUSTED_GROUP_LABEL,
  UNTRUSTED_PROJECT_LABEL,
  buildActionApprovalPrompt,
  cleanOneLine,
  formatUntrustedCardLines,
  type ApprovalPromptField,
} from "../format.ts";
import { runGuardedTuiOnlyMutation } from "../guards.ts";
import {
  resetSpaceFilterIfActive,
  validateRequiredId,
  validateSingleLineInput,
  type CosmosClientLike,
} from "../tools-shared.ts";
import {
  COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG,
  MAX_GROUP_MEMBERS_BATCH,
  MAX_ORG_DESCRIPTION_CHARS,
  MAX_ORG_NAME_CHARS,
  type AddGroupMembersResult,
  type CosmosApprovalPrompt,
  type CosmosGroup,
  type CosmosGroupMember,
  type CosmosProject,
  type CosmosSpace,
  type DeleteSpaceResult,
  type RemoveGroupMembersResult,
} from "../types.ts";
import {
  MAX_LABEL_CHARS,
  pickFromList,
  runLinkInspection,
  showDetailCard,
  type CosmosCommandContextLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
} from "../ui-core.ts";
import { promptTextContent, type CosmosUiFlowDeps } from "./env-net.ts";

const NO_FILTER = Number.POSITIVE_INFINITY;
const MAX_ORG_ID_CHARS = 2_048;

const DESTRUCTIVE_SPACE_HEADER = "DESTRUCTIVE — CANNOT BE UNDONE: permanently deletes this Cosmos space.";
const DESTRUCTIVE_PROJECT_HEADER = "DESTRUCTIVE — CANNOT BE UNDONE: permanently deletes this Cosmos project.";
const ACCESS_CHANGE_ADD_MEMBERS_HEADER =
  "ACCESS CHANGE: adds principals to a Cosmos group, granting group-based access.";
const ACCESS_CHANGE_REMOVE_MEMBERS_HEADER =
  "ACCESS CHANGE: removes principals from a Cosmos group, revoking group-based access.";
const DESTRUCTIVE_GROUP_HEADER =
  "DESTRUCTIVE — CANNOT BE UNDONE — ACCESS CHANGE: permanently deletes this Cosmos group and revokes group-based access.";

function notifyUnsupported(ctx: CosmosCommandContextLike, capability: string): undefined {
  ctx.ui?.notify?.(`Cosmos client does not support ${capability}.`, "warning");
  return undefined;
}

async function runOrgMutation<T>(opts: {
  action: string;
  deps: CosmosUiFlowDeps;
  ctx: CosmosCommandContextLike;
  opSignal: AbortSignal;
  prompt: CosmosApprovalPrompt;
  execute: () => Promise<T>;
}): Promise<{ value: T } | undefined> {
  try {
    const outcome = await runGuardedTuiOnlyMutation<T>({
      action: opts.action,
      ctx: opts.ctx,
      getOwnerContext: opts.deps.runtime.getOwnerContext,
      getSessionEpoch: opts.deps.runtime.getSessionEpoch,
      signal: opts.opSignal,
      buildPrompt: () => opts.prompt,
      execute: opts.execute,
    });
    if (!outcome.ok) {
      if (!opts.opSignal.aborted) opts.ctx.ui?.notify?.(outcome.reason, "info");
      return undefined;
    }
    return { value: outcome.value };
  } catch (err) {
    if (opts.opSignal.aborted) return undefined;
    if (err instanceof CosmosApiError && err.status === 400 && err.message === COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG) {
      opts.ctx.ui?.notify?.(COSMOS_SERVICE_ACCOUNT_SELECTOR_UNSUPPORTED_MSG, "warning");
      return undefined;
    }
    const details = sanitizeCosmosErrorMessage(err);
    const msg = isExplicitRejectionError(err)
      ? `${opts.action} was rejected (not applied). Details: ${details}`
      : `${opts.action} outcome could not be confirmed (may have taken effect). Refresh before retrying. Details: ${details}`;
    opts.ctx.ui?.notify?.(msg, "error");
    return undefined;
  }
}

async function promptLine(
  ctx: CosmosCommandContextLike,
  title: string,
  fieldName: string,
  maxLength: number,
  opSignal: AbortSignal,
  placeholder?: string,
  optional = false,
  displayName = false,
): Promise<{ cancelled: true } | { cancelled: false; value: string | undefined }> {
  if (typeof ctx.ui?.input !== "function") {
    ctx.ui?.notify?.("This action requires interactive input support.", "warning");
    return { cancelled: true };
  }
  const raw = await ctx.ui.input(title, placeholder, { signal: opSignal });
  if (raw === undefined || opSignal.aborted) return { cancelled: true };
  if (optional && raw.trim().length === 0) return { cancelled: false, value: undefined };
  try {
    return {
      cancelled: false,
      value: validateSingleLineInput(raw, fieldName, {
        required: true,
        maxLength,
        ...(displayName ? { displayName: true } : {}),
      }),
    };
  } catch (err) {
    ctx.ui?.notify?.(sanitizeCosmosErrorMessage(err), "warning");
    return { cancelled: true };
  }
}


async function promptDescription(
  ctx: CosmosCommandContextLike,
  title: string,
  prefill: string,
  opSignal: AbortSignal,
  blankKeepsPrefill: boolean,
): Promise<{ cancelled: true } | { cancelled: false; value: string }> {
  const raw = await promptTextContent(ctx, title, prefill, opSignal, {
    inputPlaceholder: blankKeepsPrefill ? "Leave blank to keep current…" : "Optional description…",
    blankKeepsPrefill,
  });
  if (raw === undefined || opSignal.aborted) return { cancelled: true };
  if (raw.includes("\0")) {
    ctx.ui?.notify?.("Invalid description: must not contain NUL bytes.", "warning");
    return { cancelled: true };
  }
  if (raw.length > MAX_ORG_DESCRIPTION_CHARS) {
    ctx.ui?.notify?.(`Invalid description: exceeds maximum length of ${MAX_ORG_DESCRIPTION_CHARS} characters.`, "warning");
    return { cancelled: true };
  }
  return { cancelled: false, value: raw };
}

function parsePrincipalList(raw: string, fieldName: string): { ok: true; values: string[] } | { ok: false; error: string } {
  const seen = new Set<string>();
  const values: string[] = [];
  for (const part of raw.split(/[,\r\n]+/)) {
    const trimmed = part.trim();
    if (trimmed.length === 0) continue;
    try {
      const validated = validateSingleLineInput(trimmed, fieldName, { required: true, maxLength: MAX_ORG_ID_CHARS });
      if (validated !== undefined && !seen.has(validated)) {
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
  verb: "add" | "remove",
  opSignal: AbortSignal,
): Promise<{ members: string[]; serviceAccounts: string[] } | undefined> {
  const rawMembers = await promptTextContent(ctx, `Member user IDs to ${verb} (comma or newline separated; blank for none)`, "", opSignal, { inputPlaceholder: "user-id-1, user-id-2" });
  if (rawMembers === undefined || opSignal.aborted) return undefined;
  const membersRes = parsePrincipalList(rawMembers, "members");
  if (!membersRes.ok) {
    ctx.ui?.notify?.(membersRes.error, "warning");
    return undefined;
  }
  const rawSa = await promptTextContent(ctx, `Service account names to ${verb} (comma or newline separated; optional)`, "", opSignal, { inputPlaceholder: "svc-name-1, svc-name-2" });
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
    ctx.ui?.notify?.(`Batch exceeds maximum size of ${MAX_GROUP_MEMBERS_BATCH} entries (${total} provided).`, "warning");
    return undefined;
  }
  return { members: membersRes.values, serviceAccounts: saRes.values };
}

function createFields(label: string, name: string, description: string): ApprovalPromptField[] {
  return [
    { label, value: name, exact: true },
    ...(description.length > 0 ? [{ label: "Description", value: description, kind: "payload" as const }] : []),
  ];
}

// --- Spaces ---

export async function browseSpaces(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  const settings = deps.loadSettings(ctx);
  const client = await deps.getClient(ctx, settings);
  const res = await client.listSpaces(opSignal);
  if (opSignal.aborted) return;
  if (res.unavailable) {
    ctx.ui?.notify?.("Cosmos Spaces are unavailable on this tenant.", "info");
    return;
  }
  type Choice = { kind: "space"; space: CosmosSpace } | { kind: "create" } | { kind: "clear_filter" };
  const items: Array<CosmosListItem<Choice>> = [
    ...res.spaces.map((space): CosmosListItem<Choice> => ({
      label: cleanOneLine(space.displayName || space.slug || space.spaceId, space.spaceId, MAX_LABEL_CHARS),
      description: `slug:${cleanOneLine(space.slug, "none")} · id:${cleanOneLine(space.spaceId)} · pinned:${space.pinnedExpertIds.length}`,
      searchText: `${space.displayName} ${space.slug} ${space.spaceId}`,
      value: { kind: "space", space },
    })),
    { label: "+ Create space", description: "Create a new Cosmos Space", value: { kind: "create" } },
    { label: "All spaces (clear filter)", description: "Show Experts, Sessions, and Residents across all Spaces", value: { kind: "clear_filter" } },
  ];
  const choice = await pickFromList(ctx, "Cosmos Spaces", items, { noun: "spaces", signal: opSignal });
  if (!choice || opSignal.aborted) return;

  if (choice.kind === "clear_filter") {
    deps.runtime.setSelectedSpaceId?.("all");
    ctx.ui?.notify?.("Active Cosmos Space filter set to all spaces.", "info");
    return;
  }

  if (choice.kind === "create") {
    const createSpace = client.createSpace;
    if (typeof createSpace !== "function") return notifyUnsupported(ctx, "creating spaces");
    const nameRes = await promptLine(ctx, "New space display name", "displayName", MAX_ORG_NAME_CHARS, opSignal, "Display name…", false, true);
    if (nameRes.cancelled || !nameRes.value) return;
    const displayName = nameRes.value;
    const out = await runOrgMutation<CosmosSpace>({
      action: "create Cosmos space",
      deps, ctx, opSignal,
      prompt: buildActionApprovalPrompt("Create Cosmos space", [{ label: "Display Name", value: displayName, exact: true }]),
      execute: () => createSpace.call(client, { displayName, signal: opSignal }),
    });
    if (out) ctx.ui?.notify?.(`Created Cosmos space ${cleanOneLine(out.value.spaceId)} ("${cleanOneLine(out.value.displayName, "", 80)}").`, "info");
    return;
  }

  const { space } = choice;
  const action = await showDetailCard(ctx, {
    title: cleanOneLine(space.displayName || space.slug || space.spaceId, space.spaceId, MAX_LABEL_CHARS),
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
    const updateSpace = client.updateSpace;
    if (typeof updateSpace !== "function") return notifyUnsupported(ctx, "renaming spaces");
    const nameRes = await promptLine(ctx, `Rename space (current: ${cleanOneLine(space.displayName, "(unnamed)", 40)})`, "displayName", MAX_ORG_NAME_CHARS, opSignal, space.displayName, false, true);
    if (nameRes.cancelled || !nameRes.value) return;
    const nextName = nameRes.value;
    if (nextName === space.displayName) {
      ctx.ui?.notify?.("No changes specified.", "info");
      return;
    }
    const out = await runOrgMutation<CosmosSpace>({
      action: "rename Cosmos space",
      deps, ctx, opSignal,
      prompt: buildActionApprovalPrompt("Rename Cosmos space", [
        { label: "Space ID", value: space.spaceId, exact: true },
        { label: "Current Display Name", value: space.displayName, exact: true },
        { label: "New Display Name", value: nextName, exact: true },
      ]),
      execute: () => updateSpace.call(client, { spaceId: space.spaceId, displayName: nextName, signal: opSignal }),
    });
    if (out) ctx.ui?.notify?.(`Renamed Cosmos space ${cleanOneLine(out.value.spaceId)} to "${cleanOneLine(out.value.displayName, "", 80)}".`, "info");
    return;
  }

  if (action === "delete") {
    const deleteSpace = client.deleteSpace;
    if (typeof deleteSpace !== "function") return notifyUnsupported(ctx, "deleting spaces");
    const out = await runOrgMutation<DeleteSpaceResult>({
      action: "delete Cosmos space",
      deps, ctx, opSignal,
      prompt: buildActionApprovalPrompt("Delete Cosmos space", [
        { label: "Space ID", value: space.spaceId, exact: true },
        { label: "Display Name", value: space.displayName, exact: true },
        { label: "Slug", value: space.slug, exact: true },
        { label: "Pinned Experts", value: String(space.pinnedExpertIds.length) },
      ], { header: DESTRUCTIVE_SPACE_HEADER }),
      execute: () => deleteSpace.call(client, space.spaceId, opSignal),
    });
    if (!out) return;
    if (out.value.success === true) ctx.ui?.notify?.(`Deleted Cosmos space ${cleanOneLine(space.spaceId)}.`, "info");
    else ctx.ui?.notify?.(`Space ${cleanOneLine(space.spaceId)} was already absent.`, "info");
    if (resetSpaceFilterIfActive(deps.runtime, settings, space.spaceId)) {
      ctx.ui?.notify?.("Active Cosmos Space filter reset to all spaces.", "info");
    }
  }
}

// --- Projects ---

function formatProjectAgents(agents: readonly { readonly agentId: string }[]): string {
  if (agents.length === 0) return "(none)";
  const ids = agents.map((agent) => cleanOneLine(agent.agentId, "(unknown)"));
  return ids.length <= 20 ? ids.join(", ") : `${ids.slice(0, 20).join(", ")} … (+${ids.length - 20} more)`;
}

export async function browseProjects(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  const client = await deps.getClient(ctx, deps.loadSettings(ctx));
  if (typeof client.listProjects !== "function") return notifyUnsupported(ctx, "listing projects");
  const res = await client.listProjects(opSignal);
  if (opSignal.aborted) return;

  type Choice = { kind: "project"; project: CosmosProject } | { kind: "create" };
  const items: Array<CosmosListItem<Choice>> = [
    ...res.projects.map((project): CosmosListItem<Choice> => ({
      label: cleanOneLine(project.name || project.projectId, project.projectId, MAX_LABEL_CHARS),
      description: `id:${cleanOneLine(project.projectId)} · agents:${project.agents.length}`,
      searchText: `${project.name} ${project.projectId} ${project.description}`,
      value: { kind: "project", project },
    })),
    { label: "+ Create project", description: "Create a new Cosmos Project", value: { kind: "create" } },
  ];
  const choice = await pickFromList(ctx, "Cosmos Projects", items, { noun: "projects", signal: opSignal });
  if (!choice || opSignal.aborted) return;

  if (choice.kind === "create") {
    const createProject = client.createProject;
    if (typeof createProject !== "function") return notifyUnsupported(ctx, "creating projects");
    const nameRes = await promptLine(ctx, "New project name", "name", MAX_ORG_NAME_CHARS, opSignal, "Project name…", false, true);
    if (nameRes.cancelled || !nameRes.value) return;
    const name = nameRes.value;
    const descRes = await promptDescription(ctx, "Project description (optional)", "", opSignal, false);
    if (descRes.cancelled) return;
    const out = await runOrgMutation<CosmosProject>({
      action: "create Cosmos project",
      deps, ctx, opSignal,
      prompt: buildActionApprovalPrompt("Create Cosmos project", createFields("Project Name", name, descRes.value)),
      execute: () => createProject.call(client, { name, description: descRes.value, signal: opSignal }),
    });
    if (out) ctx.ui?.notify?.(`Created Cosmos project ${cleanOneLine(out.value.projectId)} ("${cleanOneLine(out.value.name, "", 80)}").`, "info");
    return;
  }

  const project = typeof client.getProject === "function"
    ? await client.getProject(choice.project.projectId, opSignal)
    : choice.project;
  if (opSignal.aborted) return;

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
    extraActions: [{ label: "Add agent", value: "add_agent" }, { label: "Remove agent", value: "remove_agent" }, { label: "Delete project", value: "delete" }],
    signal: opSignal,
  });
  if (opSignal.aborted || action === "back") return;

  if (action === "add_agent" || action === "remove_agent") {
    const isAdd = action === "add_agent";
    const mutateFn = isAdd ? client.addProjectAgent : client.removeProjectAgent;
    if (typeof mutateFn !== "function") {
      return notifyUnsupported(ctx, isAdd ? "adding agents to projects" : "removing agents from projects");
    }
    let agentId: string | undefined;
    if (!isAdd && project.agents.length > 0) {
      const picked = await pickFromList(ctx, "Select agent to remove", [
        ...project.agents.map((agent) => ({
          label: cleanOneLine(agent.agentId, "(unknown)", MAX_LABEL_CHARS),
          description: agent.addedAt ? `addedAt:${cleanOneLine(agent.addedAt)}` : undefined,
          value: agent.agentId,
        })),
        { label: "Enter agent ID manually", value: "__manual__" },
      ], { noun: "agents", signal: opSignal });
      if (!picked || opSignal.aborted) return;
      if (picked === "__manual__") {
        const resId = await promptLine(ctx, "Agent ID to remove from project", "agentId", MAX_ORG_ID_CHARS, opSignal, "agentId…");
        agentId = resId.cancelled ? undefined : resId.value;
      } else {
        agentId = picked;
      }
    } else {
      const resId = await promptLine(ctx, isAdd ? "Agent ID to add to project" : "Agent ID to remove from project", "agentId", MAX_ORG_ID_CHARS, opSignal, "agentId…");
      agentId = resId.cancelled ? undefined : resId.value;
    }
    if (!agentId || opSignal.aborted) return;
    const label = isAdd ? "Add agent to Cosmos project" : "Remove agent from Cosmos project";
    const out = await runOrgMutation<CosmosProject>({
      action: label.toLowerCase(),
      deps, ctx, opSignal,
      prompt: buildActionApprovalPrompt(label, [
        { label: "Project ID", value: project.projectId, exact: true },
        { label: "Project Name", value: project.name, exact: true },
        { label: "Agent ID", value: agentId, exact: true },
      ]),
      execute: () => mutateFn.call(client, { projectId: project.projectId, agentId, signal: opSignal }),
    });
    if (out) ctx.ui?.notify?.(`${isAdd ? "Added" : "Removed"} agent ${cleanOneLine(agentId)} ${isAdd ? "to" : "from"} Cosmos project ${cleanOneLine(project.projectId)}.`, "info");
    return;
  }

  if (action === "delete") {
    const deleteProject = client.deleteProject;
    if (typeof deleteProject !== "function") return notifyUnsupported(ctx, "deleting projects");
    const out = await runOrgMutation<void>({
      action: "delete Cosmos project",
      deps, ctx, opSignal,
      prompt: buildActionApprovalPrompt("Delete Cosmos project", [
        { label: "Project ID", value: project.projectId, exact: true },
        { label: "Project Name", value: project.name, exact: true },
        { label: "Agent Count", value: String(project.agents.length) },
      ], { header: DESTRUCTIVE_PROJECT_HEADER }),
      execute: () => deleteProject.call(client, project.projectId, opSignal),
    });
    if (out) ctx.ui?.notify?.(`Deleted Cosmos project ${cleanOneLine(project.projectId)}.`, "info");
  }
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
  client: CosmosClientLike,
  ctx: CosmosCommandContextLike,
  groupId: string,
  opSignal: AbortSignal,
): Promise<CosmosGroupMember[] | undefined> {
  if (typeof client.listGroupMembers !== "function") return notifyUnsupported(ctx, "listing group members");
  const membersRes = await client.listGroupMembers(groupId, opSignal);
  if (opSignal.aborted) return undefined;
  if (membersRes.truncated) {
    ctx.ui?.notify?.("Warning: group member list is incomplete/truncated; some members may not be shown.", "warning");
  }
  if (membersRes.members.length === 0) {
    ctx.ui?.notify?.(`No members found in group ${cleanOneLine(groupId)}.`, "info");
    return undefined;
  }
  return membersRes.members;
}

export async function browseGroups(
  deps: CosmosUiFlowDeps,
  ctx: CosmosCommandContextLike,
  opSignal: AbortSignal,
): Promise<void> {
  const client = await deps.getClient(ctx, deps.loadSettings(ctx));
  if (typeof client.listGroups !== "function") return notifyUnsupported(ctx, "listing groups");
  const res = await client.listGroups(opSignal);
  if (opSignal.aborted) return;
  if (res.truncated) {
    ctx.ui?.notify?.("Warning: group list is incomplete/truncated; some groups may not be shown.", "warning");
  }

  type Choice = { kind: "group"; group: CosmosGroup } | { kind: "create" };
  const items: Array<CosmosListItem<Choice>> = [
    ...res.groups.map((group): CosmosListItem<Choice> => {
      const desc = cleanOneLine(group.description, "", 80);
      return {
        label: cleanOneLine(group.name || group.groupId, group.groupId, MAX_LABEL_CHARS),
        description: desc.length > 0 ? `id:${cleanOneLine(group.groupId)} · ${desc}` : `id:${cleanOneLine(group.groupId)}`,
        searchText: `${group.name} ${group.groupId} ${group.description}`,
        value: { kind: "group", group },
      };
    }),
    { label: "+ Create group", description: "Create a new Cosmos Group", value: { kind: "create" } },
  ];
  const choice = await pickFromList(ctx, "Cosmos Groups", items, { noun: "groups", signal: opSignal });
  if (!choice || opSignal.aborted) return;

  if (choice.kind === "create") {
    const createGroup = client.createGroup;
    if (typeof createGroup !== "function") return notifyUnsupported(ctx, "creating groups");
    const nameRes = await promptLine(ctx, "New group name", "name", MAX_ORG_NAME_CHARS, opSignal, "Group name…", false, true);
    if (nameRes.cancelled || !nameRes.value) return;
    const name = nameRes.value;
    const descRes = await promptDescription(ctx, "Group description (optional)", "", opSignal, false);
    if (descRes.cancelled) return;
    const out = await runOrgMutation<CosmosGroup>({
      action: "create Cosmos group",
      deps, ctx, opSignal,
      prompt: buildActionApprovalPrompt("Create Cosmos group", createFields("Group Name", name, descRes.value)),
      execute: () => createGroup.call(client, { name, description: descRes.value, signal: opSignal }),
    });
    if (out) ctx.ui?.notify?.(`Created Cosmos group ${cleanOneLine(out.value.groupId)} ("${cleanOneLine(out.value.name, "", 80)}").`, "info");
    return;
  }

  const { group } = choice;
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
      { label: "Edit group", value: "edit" }, { label: "Delete group", value: "delete" },
    ],
    signal: opSignal,
  });
  if (opSignal.aborted || action === "back") return;

  if (action === "inspect_members") {
    const members = await loadGroupMembers(client, ctx, group.groupId, opSignal);
    if (!members || opSignal.aborted) return;
    const member = await pickFromList(ctx, `Members of ${cleanOneLine(group.name || group.groupId, group.groupId, 40)}`, members.map(formatGroupMemberItem), {
      noun: "members",
      signal: opSignal,
    });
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
    return;
  }

  if (action === "add_members" || action === "remove_members") {
    const isAdd = action === "add_members";
    const addFn = client.addGroupMembers;
    const removeFn = client.removeGroupMembers;
    if (isAdd ? typeof addFn !== "function" : typeof removeFn !== "function") {
      return notifyUnsupported(ctx, isAdd ? "adding group members" : "removing group members");
    }
    let batch: { members: string[]; serviceAccounts: string[] } | undefined;
    if (!isAdd && typeof client.listGroupMembers === "function") {
      const mode = await pickFromList(ctx, "How would you like to select principals to remove?", [
        { label: "Pick from loaded members", value: "pick" as const },
        { label: "Enter member IDs / service accounts", value: "manual" as const },
      ], { noun: "options", signal: opSignal, filterThreshold: NO_FILTER });
      if (!mode || opSignal.aborted) return;
      if (mode === "pick") {
        const members = await loadGroupMembers(client, ctx, group.groupId, opSignal);
        if (!members || opSignal.aborted) return;
        const picked = await pickFromList(ctx, "Select member to remove", members.map(formatGroupMemberItem), {
          noun: "members",
          signal: opSignal,
        });
        if (!picked || opSignal.aborted) return;
        batch = { members: [picked.userId], serviceAccounts: [] };
      } else {
        batch = await promptGroupPrincipalBatch(ctx, "remove", opSignal);
      }
    } else {
      batch = await promptGroupPrincipalBatch(ctx, isAdd ? "add" : "remove", opSignal);
    }
    if (!batch || opSignal.aborted) return;
    const { members, serviceAccounts } = batch;
    const prompt = buildActionApprovalPrompt(
      isAdd ? "Add principals to Cosmos group" : "Remove principals from Cosmos group",
      [
        { label: "Group ID", value: group.groupId, exact: true },
        { label: "Group Name", value: group.name, exact: true },
        { label: "Members", value: "", kind: "json", json: members },
        { label: "Service Accounts", value: "", kind: "json", json: serviceAccounts },
      ],
      { header: isAdd ? ACCESS_CHANGE_ADD_MEMBERS_HEADER : ACCESS_CHANGE_REMOVE_MEMBERS_HEADER },
    );
    const params = {
      groupId: group.groupId,
      ...(members.length > 0 ? { members } : {}),
      ...(serviceAccounts.length > 0 ? { serviceAccounts } : {}),
      signal: opSignal,
    };
    if (isAdd && typeof addFn === "function") {
      const out = await runOrgMutation<AddGroupMembersResult>({
        action: "add Cosmos group members",
        deps, ctx, opSignal, prompt,
        execute: () => addFn.call(client, params),
      });
      if (out) ctx.ui?.notify?.(`Updated group ${cleanOneLine(group.groupId)}: added ${out.value.addedUserIds.length}, already member ${out.value.alreadyMemberUserIds.length}.`, "info");
      return;
    }
    if (typeof removeFn === "function") {
      const out = await runOrgMutation<RemoveGroupMembersResult>({
        action: "remove Cosmos group members",
        deps, ctx, opSignal, prompt,
        execute: () => removeFn.call(client, params),
      });
      if (out) ctx.ui?.notify?.(`Updated group ${cleanOneLine(group.groupId)}: removed ${out.value.removedUserIds.length}, not member ${out.value.notMemberUserIds.length}.`, "info");
    }
    return;
  }

  if (action === "edit") {
    const updateGroup = client.updateGroup;
    if (typeof updateGroup !== "function") return notifyUnsupported(ctx, "editing groups");
    const nameRes = await promptLine(ctx, `New group name (blank keeps "${cleanOneLine(group.name, "(unnamed)", 40)}")`, "name", MAX_ORG_NAME_CHARS, opSignal, group.name, true, true);
    if (nameRes.cancelled) return;
    const descRes = await promptDescription(ctx, "Group description", group.description, opSignal, true);
    if (descRes.cancelled) return;
    const nextName = nameRes.value !== undefined && nameRes.value !== group.name ? nameRes.value : undefined;
    const nextDescription = descRes.value !== group.description ? descRes.value : undefined;
    if (nextName === undefined && nextDescription === undefined) {
      ctx.ui?.notify?.("No changes specified.", "info");
      return;
    }
    const fields: ApprovalPromptField[] = [
      { label: "Group ID", value: group.groupId, exact: true },
      ...(nextName !== undefined ? [{ label: "Current Name", value: group.name, exact: true }, { label: "New Name", value: nextName, exact: true }] : []),
      ...(nextDescription !== undefined
        ? [
            { label: "Current Description", value: group.description, kind: "payload" as const, existingValue: true },
            { label: "New Description", value: nextDescription, kind: "payload" as const },
          ]
        : []),
    ];
    const out = await runOrgMutation<CosmosGroup>({
      action: "edit Cosmos group",
      deps, ctx, opSignal,
      prompt: buildActionApprovalPrompt("Edit Cosmos group", fields),
      execute: () => updateGroup.call(client, {
        groupId: group.groupId,
        ...(nextName !== undefined ? { name: nextName } : {}),
        ...(nextDescription !== undefined ? { description: nextDescription } : {}),
        signal: opSignal,
      }),
    });
    if (out) ctx.ui?.notify?.(`Updated Cosmos group ${cleanOneLine(out.value.groupId)} ("${cleanOneLine(out.value.name, "", 80)}").`, "info");
    return;
  }

  if (action === "delete") {
    const deleteGroup = client.deleteGroup;
    if (typeof deleteGroup !== "function") return notifyUnsupported(ctx, "deleting groups");
    const out = await runOrgMutation<void>({
      action: "delete Cosmos group",
      deps, ctx, opSignal,
      prompt: buildActionApprovalPrompt("Delete Cosmos group", [
        { label: "Group ID", value: group.groupId, exact: true },
        { label: "Group Name", value: group.name, exact: true },
        ...(group.description.length > 0 ? [{ label: "Description", value: group.description, kind: "payload" as const, existingValue: true }] : []),
      ], { header: DESTRUCTIVE_GROUP_HEADER }),
      execute: () => deleteGroup.call(client, group.groupId, opSignal),
    });
    if (out) ctx.ui?.notify?.(`Deleted Cosmos group ${cleanOneLine(group.groupId)}.`, "info");
  }
}

const MAX_INSPECT_GROUP_MEMBERS = 20;

// Strictly read-only: displays Cosmos project metadata and bounded sanitized agent list.
export function inspectCosmosProject(
  projectId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosLinkInspectorDeps,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos project", async (client) => {
    const validId = validateRequiredId(projectId, "projectId");
    if (typeof client.getProject !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support inspecting projects.", "warning");
      return undefined;
    }
    const rawProject = await client.getProject(validId, opSignal);
    if (opSignal.aborted) return undefined;
    const redactedProject = redactSecretLeaves(rawProject);
    const project = isPlainObject(redactedProject) ? redactedProject : {};
    const projectIdValue = asRawString(project.projectId) ?? validId;
    const projectName = asRawString(project.name) ?? "";
    const projectAgents = Array.isArray(project.agents)
      ? project.agents.filter(isPlainObject).map((agent) => ({ agentId: asRawString(agent.agentId) ?? "" }))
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

// Strictly read-only: displays Cosmos group metadata and bounded sanitized member summary.
export function inspectCosmosGroup(
  groupId: string,
  ctx: CosmosCommandContextLike,
  deps: CosmosLinkInspectorDeps,
  opSignal: AbortSignal,
): Promise<void> {
  return runLinkInspection(ctx, deps, opSignal, "a Cosmos group", async (client) => {
    const validId = validateRequiredId(groupId, "groupId");
    if (typeof client.listGroups !== "function") {
      ctx.ui?.notify?.("Cosmos client does not support inspecting groups.", "warning");
      return undefined;
    }
    const res = await client.listGroups(opSignal);
    if (opSignal.aborted) return undefined;
    const rawGroup = res.groups.find((entry) => entry.groupId === validId);
    if (!rawGroup) {
      if (res.truncated) {
        ctx.ui?.notify?.("Cosmos group could not be found (group list was incomplete).", "warning");
      } else {
        ctx.ui?.notify?.("Cosmos group not found.", "info");
      }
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

    if (typeof client.listGroupMembers === "function") {
      try {
        const rawMembersRes = await client.listGroupMembers(validId, opSignal);
        if (opSignal.aborted) return undefined;
        const redactedMembers = redactSecretLeaves(rawMembersRes);
        const membersRes = isPlainObject(redactedMembers) ? redactedMembers : {};
        const members = Array.isArray(membersRes.members) ? membersRes.members.filter(isPlainObject) : [];
        const countLabel = membersRes.truncated === true
          ? `at least ${members.length}; list truncated`
          : String(members.length);
        rawLines.push("", `Members (${countLabel}):`);
        if (members.length === 0) {
          rawLines.push("  (none)");
        } else {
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
      } catch (memberErr) {
        if (opSignal.aborted) return undefined;
        rawLines.push("", `Members: unavailable (${sanitizeCosmosErrorMessage(memberErr)})`);
      }
    } else {
      rawLines.push("", "Members: (client does not support listing group members)");
    }

    return {
      title: `Group: ${cleanOneLine(groupName || groupIdValue, groupIdValue, 50)}`,
      lines: formatUntrustedCardLines(UNTRUSTED_GROUP_LABEL, rawLines),
    };
  });
}
