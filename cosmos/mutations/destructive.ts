/**
 * @module cosmos/mutations/destructive
 * Shared destructive-admin mutation specification: single owner of
 * `deleteResourceMutationSpec` and per-resource parameter allowlists.
 *
 * Layer boundary: acyclic over `client-core`, `client/*`, `format`,
 * `tools-shared`, `types`, and `./types`.
 */

import { CosmosApiError, type CosmosTransport } from "../client-core.ts";
import {
  deleteWebhooks,
  deleteWorkflows,
  findAdvertisedIntegrationAction,
  getWebhook,
  getWorkflow,
  invokeIntegrationAction,
  listIntegrations,
} from "../client/automation.ts";
import { deleteBaseImage, deletePool, getEnvironment, listPoolDaemons } from "../client/env.ts";
import { deleteExperts, getExpert } from "../client/experts.ts";
import { archivePrivateNetwork, getPrivateNetwork } from "../client/networks.ts";
import {
  deleteGroup,
  deleteProject,
  deleteSpace,
  getProject,
  listGroupMembers,
  listGroups,
  listSpaces,
} from "../client/org.ts";
import { deleteResidents, getResident } from "../client/residents.ts";
import { deleteEventSources, getEventSource } from "../client/skills-triggers.ts";
import {
  appendVfsComment,
  deleteVfsFile,
  fetchVfsChanges,
  formatVfsScopeLabel,
  listVfsComments,
  resolveVfsFileIdentity,
  resolveVfsTarget,
  validateVfsPath,
  validateVfsScope,
} from "../client/vfs-kb.ts";
import {
  COSMOS_SOFT_DELETE_WARNING,
  UNTRUSTED_ENVIRONMENT_LABEL,
  UNTRUSTED_EXPERT_LABEL,
  UNTRUSTED_GROUP_LABEL,
  UNTRUSTED_INTEGRATION_LABEL,
  UNTRUSTED_NETWORK_LABEL,
  UNTRUSTED_PROJECT_LABEL,
  UNTRUSTED_RESIDENT_LABEL,
  UNTRUSTED_SPACE_LABEL,
  UNTRUSTED_TRIGGER_HEADER,
  UNTRUSTED_VFS_COMMENTS_HEADER,
  UNTRUSTED_WEBHOOK_LABEL,
  UNTRUSTED_WORKFLOW_LABEL,
  cleanOneLine,
  type ApprovalPromptField,
} from "../format.ts";
import {
  MAX_METADATA_FIELD_CHARS,
  MAX_RESOURCE_ID_CHARS,
  boundedUrl,
  budgetedIdLists,
  cleanId,
  cleanMetadata,
  clipNeutralized,
  readOptionalBoolean,
  readOptionalString,
  reconcileDeletion,
  resetSpaceFilterIfActive,
  validateOptionalId,
  validateRequiredId,
  validateSingleLineInput,
  type CosmosSpaceFilterState,
} from "../tools-shared.ts";
import { VFS_COMMENT_KIND, type CosmosVfsCommentEvent, type ResolvedVfsTarget } from "../types.ts";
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

/** Supported resource types accepted by `cosmos_delete_resource` (strict per-type param allowlists). */
export const COSMOS_DESTRUCTIVE_RESOURCE_TYPES = [
  "vfs_file",
  "vfs_comment",
  "integration_disconnect",
  "expert",
  "resident",
  "event_source",
  "workflow",
  "webhook",
  "space",
  "project",
  "group",
  "base_image",
  "pool",
  "network_archive",
] as const;

/** Union of supported destructive/archival resource types from {@link COSMOS_DESTRUCTIVE_RESOURCE_TYPES}. */
export type CosmosDestructiveResourceType = (typeof COSMOS_DESTRUCTIVE_RESOURCE_TYPES)[number];

/** Per-resource-type allowlist of accepted parameter keys; any unexpected key fails validation before lookup. */
export const DESTRUCTIVE_ALLOWED_PARAMS: Readonly<
  Record<CosmosDestructiveResourceType, ReadonlySet<string>>
> = {
  vfs_file: new Set(["resourceType", "id", "filesystemId", "spaceId", "baseSeq"]),
  vfs_comment: new Set(["resourceType", "id", "filesystemId", "spaceId", "fileId", "vfsPath"]),
  integration_disconnect: new Set(["resourceType", "id"]),
  expert: new Set(["resourceType", "id"]),
  resident: new Set(["resourceType", "id", "hardDelete"]),
  event_source: new Set(["resourceType", "id"]),
  workflow: new Set(["resourceType", "id"]),
  webhook: new Set(["resourceType", "id"]),
  space: new Set(["resourceType", "id"]),
  project: new Set(["resourceType", "id"]),
  group: new Set(["resourceType", "id"]),
  base_image: new Set(["resourceType", "id", "spaceId"]),
  pool: new Set(["resourceType", "id", "spaceId"]),
  network_archive: new Set(["resourceType", "id"]),
};

const DESTRUCTIVE_WARNING =
  "DESTRUCTIVE — CANNOT BE UNDONE: permanently deletes or archives the selected Cosmos resource.";
const HARD_DELETE_RESIDENT_WARNING =
  "DESTRUCTIVE ACTION — PERMANENT HARD DELETE — CANNOT BE RESTORED";
const GROUP_DELETE_WARNING =
  "DESTRUCTIVE — CANNOT BE UNDONE — ACCESS CHANGE: permanently deletes this Cosmos group and revokes group-based access.";
const COMMENT_CONTEXT_SNIPPET_CHARS = 240;
const MAX_COMMENT_LOOKUP_PAGES = 20;
const DESTRUCTIVE_RESOURCE_TYPE_SET: ReadonlySet<string> = new Set(
  COSMOS_DESTRUCTIVE_RESOURCE_TYPES,
);

/**
 * Input for `deleteResourceMutationSpec`.
 * `spaceFilterState` is inspected when deleting a `space` so active space filters are reset afterward.
 */
export interface DeleteResourceInput {
  readonly params: Readonly<Record<string, unknown>>;
  readonly spaceFilterState?: CosmosSpaceFilterState;
}

interface ParsedDeleteResourceInput {
  readonly resourceType: CosmosDestructiveResourceType;
  readonly id: string;
  readonly spaceId?: string;
  readonly filesystemId?: string;
  readonly fileId?: string;
  readonly vfsPath?: string;
  readonly baseSeq?: number;
  readonly hardDelete?: boolean;
}

/**
 * Outcome of a destructive mutation dispatch.
 * When `errorMessage` is set (e.g. unconfirmed batch deletion), callers surface an error result
 * and attach `payload` as details only if `includeErrorDetails` is true.
 */
export interface DeleteResourceResult {
  readonly payload: Record<string, unknown>;
  readonly errorMessage?: string;
  readonly includeErrorDetails?: boolean;
}

type PreparedDeleteOutcome = MutationPrepareOutcome<PreparedCosmosMutation<DeleteResourceResult>>;

function isNotFoundError(err: unknown): boolean {
  return err instanceof CosmosApiError && err.status === 404;
}

function parseResourceType(raw: unknown): CosmosDestructiveResourceType {
  if (typeof raw !== "string" || !DESTRUCTIVE_RESOURCE_TYPE_SET.has(raw)) {
    throw new Error(
      `Invalid resourceType: expected one of ${COSMOS_DESTRUCTIVE_RESOURCE_TYPES.join(", ")}.`,
    );
  }
  return raw as CosmosDestructiveResourceType;
}

function parseDeleteResourceInput(
  params: Readonly<Record<string, unknown>>,
): ParsedDeleteResourceInput {
  const resourceType = parseResourceType(params.resourceType);
  const allowed = DESTRUCTIVE_ALLOWED_PARAMS[resourceType];
  const unexpected = Object.keys(params).filter((key) => !allowed.has(key));
  if (unexpected.length > 0) {
    throw new Error(
      `Unexpected parameter(s) for resourceType "${resourceType}": ${unexpected.join(", ")}.`,
    );
  }
  const id = validateSingleLineInput(params.id, "id", {
    required: true,
    maxLength: MAX_RESOURCE_ID_CHARS,
  });
  const spaceId = validateOptionalId(params.spaceId, "spaceId");
  const filesystemId = validateOptionalId(params.filesystemId, "filesystemId");
  const fileId = validateOptionalId(params.fileId, "fileId");
  const vfsPath = readOptionalString(params, "vfsPath");
  const hardDelete = readOptionalBoolean(params, "hardDelete");
  let baseSeq: number | undefined;
  if (params.baseSeq !== undefined) {
    if (typeof params.baseSeq !== "number" || !Number.isSafeInteger(params.baseSeq)) {
      throw new Error("Invalid baseSeq: expected a safe integer.");
    }
    baseSeq = params.baseSeq;
  }
  return { resourceType, id, spaceId, filesystemId, fileId, vfsPath, baseSeq, hardDelete };
}

function buildDeletePrompt(
  fields: readonly ApprovalPromptField[],
  opts: {
    readonly actionLabel?: string;
    readonly header?: string;
  } = {},
) {
  return {
    actionLabel: opts.actionLabel ?? "Delete Cosmos Resource",
    header: opts.header ?? DESTRUCTIVE_WARNING,
    fields,
  };
}

function checkFetchedSpaceMatch(
  resourceLabel: string,
  suppliedSpaceId: string | undefined,
  fetchedSpaceId: string | undefined,
): PreparedDeleteOutcome | undefined {
  if (suppliedSpaceId === undefined) return undefined;
  if (fetchedSpaceId === undefined || suppliedSpaceId !== fetchedSpaceId) {
    return cancelledMutation(
      `Space ID mismatch for ${resourceLabel}: caller supplied "${cleanId(suppliedSpaceId)}" ` +
        `but fetched resource has "${fetchedSpaceId ? cleanId(fetchedSpaceId) : "(none)"}"; aborting.`,
    );
  }
  return undefined;
}

interface ReconciledBatchDeleteConfig {
  readonly resourceType: "expert" | "resident" | "event_source" | "webhook";
  readonly untrustedContentLabel: string;
  readonly header: string;
  readonly ambiguousNote: string;
  readonly extraPayload?: Readonly<Record<string, unknown>>;
  readonly includeErrorDetails?: boolean;
  readonly labelNoun: string;
  readonly execute: (
    transport: CosmosTransport,
    id: string,
    signal: AbortSignal,
  ) => Promise<{
    readonly ok?: boolean;
    readonly deletedIds: readonly string[];
    readonly failedIds: readonly string[];
    readonly lists: Readonly<Record<string, readonly string[]>>;
  }>;
}

function makeReconciledBatchMutation(
  id: string,
  fields: readonly ApprovalPromptField[],
  transport: CosmosTransport,
  config: ReconciledBatchDeleteConfig,
): PreparedDeleteOutcome {
  return preparedMutation({
    prompt: buildDeletePrompt(fields, { header: config.header }),
    ambiguousNote: config.ambiguousNote,
    dispatch: async (_freshSettings, opSignal) => {
      const res = await config.execute(transport, id, opSignal);
      const outcome =
        res.ok === false ? "failed" : reconcileDeletion(id, res.deletedIds, res.failedIds);
      const payload = budgetedIdLists(
        {
          untrusted: true as const,
          untrustedContentLabel: config.untrustedContentLabel,
          resourceType: config.resourceType,
          id: cleanId(id),
          ...config.extraPayload,
          outcome,
        },
        res.lists,
      );
      if (outcome !== "confirmed") {
        const suffix = outcome === "failed" ? "failed" : "was not confirmed";
        return {
          payload,
          errorMessage: `Cosmos ${config.labelNoun} deletion ${suffix}. Details: ${JSON.stringify(payload)}`,
          ...(config.includeErrorDetails ? { includeErrorDetails: true } : {}),
        };
      }
      return { payload };
    },
  });
}

async function resolveCommentContextFields(
  transport: CosmosTransport,
  target: ResolvedVfsTarget,
  commentId: string,
  signal: AbortSignal,
): Promise<ApprovalPromptField[]> {
  const fields: ApprovalPromptField[] = [];
  if (target.mode === "file_id" && target.fileId) {
    try {
      const identity = await resolveVfsFileIdentity(transport, { fileId: target.fileId, signal });
      fields.push({
        label: "Resolved Path",
        value: identity.currentPath || LOOKUP_NOT_FOUND,
        ...(identity.currentPath ? { exact: true } : {}),
      });
    } catch (err) {
      if (signal.aborted) throw err;
      fields.push({
        label: "Resolved Path",
        value: isNotFoundError(err) ? LOOKUP_NOT_FOUND : LOOKUP_UNAVAILABLE,
      });
    }
  }
  let pageToken: string | undefined;
  const seenTokens = new Set<string>([""]);
  let matched: CosmosVfsCommentEvent | undefined;
  let truncated = false;
  let failed = false;
  try {
    for (let page = 0; page < MAX_COMMENT_LOOKUP_PAGES; page++) {
      const listed = await listVfsComments(transport, {
        ...(target.mode === "file_id"
          ? { fileId: target.fileId }
          : { filesystemId: target.filesystemId, spaceId: target.spaceId, path: target.path }),
        ...(pageToken ? { pageToken } : {}),
        signal,
      });
      matched = findLatestCommentSnapshot(listed.events, commentId, matched);
      const next = listed.nextPageToken;
      if (!next) break;
      if (seenTokens.has(next) || page === MAX_COMMENT_LOOKUP_PAGES - 1) {
        truncated = true;
        break;
      }
      seenTokens.add(next);
      pageToken = next;
    }
  } catch (err) {
    if (signal.aborted) throw err;
    failed = true;
  }
  if (failed) {
    fields.push({ label: "Comment Lookup", value: LOOKUP_UNAVAILABLE });
  } else if (matched) {
    const author = matched.authorDisplayName ?? matched.authorId ?? matched.agentId;
    fields.push({
      label: "Comment Author",
      value: author ? cleanOneLine(author, "(unknown)", 120) : "(unknown)",
    });
    const bodyText = matched.body;
    const hasBody = bodyText !== undefined && bodyText.length > 0;
    fields.push({
      label: "Comment Body",
      value: hasBody ? clipNeutralized(bodyText, COMMENT_CONTEXT_SNIPPET_CHARS) : "(empty)",
      ...(hasBody ? { kind: "payload" as const, existingValue: true } : {}),
    });
    if (truncated) fields.push({ label: "Comment Lookup", value: LOOKUP_TRUNCATED });
  } else {
    fields.push({
      label: "Comment Lookup",
      value: truncated ? LOOKUP_TRUNCATED : LOOKUP_NOT_FOUND,
    });
  }
  return fields;
}

function findLatestCommentSnapshot(
  events: readonly CosmosVfsCommentEvent[],
  commentId: string,
  current?: CosmosVfsCommentEvent,
): CosmosVfsCommentEvent | undefined {
  let latest = current;
  for (const event of events) {
    if (event.commentId !== commentId) continue;
    if (event.kind === VFS_COMMENT_KIND.CREATED || event.kind === VFS_COMMENT_KIND.EDITED) {
      latest = event;
    }
  }
  return latest;
}

async function prepareVfsFileDelete(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const scope = validateVfsScope({
    filesystemId: validateRequiredId(input.filesystemId, "filesystemId"),
    spaceId: input.spaceId,
  });
  const path = validateVfsPath(input.id);
  let baseSeq: number;
  if (input.baseSeq !== undefined) {
    if (!Number.isSafeInteger(input.baseSeq) || input.baseSeq <= 0) {
      throw new Error("Invalid baseSeq: expected a positive safe integer.");
    }
    baseSeq = input.baseSeq;
  } else {
    const fetched = await fetchVfsChanges(transport, {
      filesystemId: scope.filesystemId,
      spaceId: scope.spaceId,
      afterSeq: 0,
      pathPrefix: path,
      signal,
    });
    const entry = fetched.changes.find((c) => c.path === path);
    if (!entry || entry.deleted === true) {
      throw new Error(`VFS file "${path}" not found or already deleted.`);
    }
    if (!Number.isSafeInteger(entry.seq) || entry.seq <= 0) {
      throw new Error(`VFS file "${path}" has invalid sequence number.`);
    }
    baseSeq = entry.seq;
  }
  const scopeLabel = formatVfsScopeLabel(scope);
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "vfs_file", exact: true },
    { label: "Scope", value: scopeLabel, exact: true },
    { label: "Path", value: path, exact: true },
    { label: "Base Seq", value: String(baseSeq) },
    ...(scope.spaceId ? [{ label: "Space ID", value: scope.spaceId, exact: true }] : []),
  ];
  return preparedMutation({
    prompt: buildDeletePrompt(fields),
    ambiguousNote: "the VFS file may already have been deleted",
    dispatch: async (_freshSettings, opSignal) => {
      const res = await deleteVfsFile(transport, {
        filesystemId: scope.filesystemId,
        spaceId: scope.spaceId,
        path,
        baseSeq,
        modifiedBy: "user",
        signal: opSignal,
      });
      return {
        payload: {
          resourceType: "vfs_file",
          scope: scopeLabel,
          path,
          baseSeq,
          deleted: true,
          ...(res.newSeq !== undefined ? { newSeq: res.newSeq } : {}),
        },
      };
    },
  });
}

async function prepareVfsCommentDelete(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const target = resolveVfsTarget({
    fileId: input.fileId,
    filesystemId: input.filesystemId,
    spaceId: input.spaceId,
    path: input.vfsPath,
  });
  const commentId = validateRequiredId(input.id, "id");
  const contextFields = await resolveCommentContextFields(transport, target, commentId, signal);
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "vfs_comment", exact: true },
    { label: "Scope", value: target.scopeLabel, exact: true },
    { label: "Comment ID", value: commentId, exact: true },
    ...(target.path ? [{ label: "Path", value: target.path, exact: true }] : []),
    ...(target.fileId ? [{ label: "File ID", value: target.fileId, exact: true }] : []),
    { label: "Kind", value: `${VFS_COMMENT_KIND.DELETED} (DELETED)` },
    ...(target.spaceId ? [{ label: "Space ID", value: target.spaceId, exact: true }] : []),
    ...contextFields,
  ];
  return preparedMutation({
    prompt: buildDeletePrompt(fields),
    ambiguousNote: "the VFS comment deletion may already have been appended",
    dispatch: async (_freshSettings, opSignal) => {
      const res = await appendVfsComment(transport, {
        ...(target.mode === "file_id"
          ? { fileId: target.fileId }
          : { filesystemId: target.filesystemId, spaceId: target.spaceId, path: target.path }),
        event: { kind: VFS_COMMENT_KIND.DELETED, commentId },
        signal: opSignal,
      });
      const ack: Record<string, unknown> = {
        untrusted: true as const,
        untrustedContentLabel: UNTRUSTED_VFS_COMMENTS_HEADER,
        resourceType: "vfs_comment",
        scope: cleanOneLine(target.scopeLabel, "", 120),
        commentId: cleanOneLine(commentId, "", 120),
      };
      const eventId = cleanMetadata(res.event.eventId, 120);
      if (eventId) ack.eventId = eventId;
      const createdAt = cleanMetadata(res.event.createdAt, 120);
      if (createdAt) ack.createdAt = createdAt;
      return { payload: ack };
    },
  });
}

async function prepareExpertDelete(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const expert = await getExpert(transport, input.id, signal);
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "expert", exact: true },
    { label: "Expert ID", value: expert.expertId, exact: true },
    { label: "Slug", value: expert.slug ?? "(none)", exact: true },
    { label: "Name", value: expert.config?.name ?? "(unnamed)", exact: true },
    { label: "Scope", value: expert.scope, exact: true },
    { label: "Space", value: expert.spaceSummary?.spaceId ?? "(none)", exact: true },
  ];
  return makeReconciledBatchMutation(input.id, fields, transport, {
    resourceType: "expert",
    untrustedContentLabel: UNTRUSTED_EXPERT_LABEL,
    header: COSMOS_SOFT_DELETE_WARNING,
    ambiguousNote: "the expert may already have been soft-deleted",
    labelNoun: "expert",
    execute: async (t, id, opSignal) => {
      const res = await deleteExperts(t, { expertIds: [id], signal: opSignal });
      return {
        deletedIds: res.deletedExpertIds,
        failedIds: res.failedExpertIds,
        lists: { deletedExpertIds: res.deletedExpertIds, failedExpertIds: res.failedExpertIds },
      };
    },
  });
}

async function prepareResidentDelete(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const resident = await getResident(transport, input.id, signal);
  const isHardDelete = input.hardDelete === true;
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "resident", exact: true },
    {
      label: "Mode",
      value: isHardDelete
        ? "PERMANENT HARD DELETE (cannot be restored)"
        : "Soft delete (restorable)",
    },
    { label: "Resident ID", value: resident.residentId, exact: true },
    { label: "Name", value: resident.config?.name ?? "(unnamed)", exact: true },
    { label: "Scope", value: resident.scope, exact: true },
    { label: "Bound Expert", value: resident.config?.expertId ?? "(none)", exact: true },
    { label: "Active Session", value: resident.currentAgentId ?? "(none)", exact: true },
  ];
  return makeReconciledBatchMutation(input.id, fields, transport, {
    resourceType: "resident",
    untrustedContentLabel: UNTRUSTED_RESIDENT_LABEL,
    header: isHardDelete ? HARD_DELETE_RESIDENT_WARNING : COSMOS_SOFT_DELETE_WARNING,
    ambiguousNote: isHardDelete
      ? "the resident may already have been permanently deleted"
      : "the resident may already have been soft-deleted",
    labelNoun: "resident",
    extraPayload: { hardDelete: isHardDelete },
    execute: async (t, id, opSignal) => {
      const res = await deleteResidents(t, {
        residentIds: [id],
        hardDelete: isHardDelete ? true : undefined,
        signal: opSignal,
      });
      return {
        deletedIds: res.deletedResidentIds,
        failedIds: res.failedResidentIds,
        lists: {
          deletedResidentIds: res.deletedResidentIds,
          failedResidentIds: res.failedResidentIds,
        },
      };
    },
  });
}

async function prepareEventSourceDelete(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const src = await getEventSource(transport, input.id, signal);
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "event_source", exact: true },
    { label: "Event Source ID", value: src.eventSourceId, exact: true },
    { label: "Name", value: src.name, exact: true },
    { label: "Type", value: src.eventSourceType, exact: true },
    { label: "Active", value: String(src.active ?? "unknown") },
    { label: "Slug", value: src.slug ?? "(none)", exact: true },
  ];
  return makeReconciledBatchMutation(input.id, fields, transport, {
    resourceType: "event_source",
    untrustedContentLabel: UNTRUSTED_TRIGGER_HEADER,
    header: DESTRUCTIVE_WARNING,
    ambiguousNote: "the event source may already have been deleted",
    labelNoun: "event source",
    includeErrorDetails: true,
    execute: async (t, id, opSignal) => {
      const res = await deleteEventSources(t, [id], opSignal);
      return {
        ok: res.success,
        deletedIds: res.deletedIds,
        failedIds: res.failedIds,
        lists: { deletedIds: res.deletedIds, failedIds: res.failedIds },
      };
    },
  });
}

async function prepareWorkflowDelete(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const workflow = await getWorkflow(transport, input.id, signal);
  if (
    workflow.resourceVersion === undefined ||
    !Number.isSafeInteger(workflow.resourceVersion) ||
    workflow.resourceVersion < 0
  ) {
    throw new Error(`Cannot delete workflow ${input.id}: missing or invalid resourceVersion.`);
  }
  const expectedResourceVersion = workflow.resourceVersion;
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "workflow", exact: true },
    { label: "Workflow ID", value: workflow.workflowId, exact: true },
    { label: "Name", value: workflow.name, exact: true },
    { label: "Slug", value: workflow.slug ?? "(none)", exact: true },
    { label: "Event Source ID", value: workflow.eventSourceId, exact: true },
    { label: "Expert ID", value: workflow.expertId, exact: true },
    { label: "Expected Resource Version", value: String(expectedResourceVersion) },
  ];
  return preparedMutation({
    prompt: buildDeletePrompt(fields),
    ambiguousNote: "the workflow may already have been deleted",
    dispatch: async (_freshSettings, opSignal) => {
      const res = await deleteWorkflows(transport, {
        workflows: [{ workflowId: input.id, expectedResourceVersion }],
        signal: opSignal,
      });
      const outcome: "deleted" | "failed" | "not_found" | "unconfirmed" =
        res.failedWorkflowIds.includes(input.id)
          ? "failed"
          : res.notFoundWorkflowIds.includes(input.id)
            ? "not_found"
            : res.deletedWorkflowIds.includes(input.id)
              ? "deleted"
              : "unconfirmed";
      const payload = budgetedIdLists(
        {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_WORKFLOW_LABEL,
          resourceType: "workflow",
          id: cleanId(input.id),
          outcome,
        },
        {
          deletedWorkflowIds: res.deletedWorkflowIds,
          failedWorkflowIds: res.failedWorkflowIds,
          notFoundWorkflowIds: res.notFoundWorkflowIds,
        },
      );
      if (outcome !== "deleted") {
        return {
          payload,
          errorMessage: `Cosmos workflow deletion did not succeed (${outcome}). Details: ${JSON.stringify(payload)}`,
        };
      }
      return { payload };
    },
  });
}

async function prepareWebhookDelete(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const webhook = await getWebhook(transport, input.id, signal);
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "webhook", exact: true },
    { label: "Webhook ID", value: webhook.webhookId, exact: true },
    { label: "Type", value: webhook.type, exact: true },
    {
      label: "Description",
      value: webhook.description ?? "(none)",
      kind: "payload",
      existingValue: true,
    },
    { label: "URL", value: webhook.url ?? "(none)", exact: true },
  ];
  return makeReconciledBatchMutation(input.id, fields, transport, {
    resourceType: "webhook",
    untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL,
    header: DESTRUCTIVE_WARNING,
    ambiguousNote: "the webhook may already have been deleted",
    labelNoun: "webhook",
    execute: async (t, id, opSignal) => {
      const res = await deleteWebhooks(t, { webhookIds: [id], signal: opSignal });
      return {
        deletedIds: res.deletedWebhookIds,
        failedIds: res.failedWebhookIds,
        lists: { deletedWebhookIds: res.deletedWebhookIds, failedWebhookIds: res.failedWebhookIds },
      };
    },
  });
}

async function prepareIntegrationDisconnect(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const res = await listIntegrations(transport, signal);
  const { integration } = findAdvertisedIntegrationAction(res.integrations, input.id, "disconnect");
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "integration_disconnect", exact: true },
    { label: "Integration ID", value: integration.id, exact: true },
    { label: "Label", value: integration.label, exact: true },
    {
      label: "Status",
      value:
        integration.statusLabel ||
        integration.statusKind ||
        (integration.connected ? "connected" : "disconnected"),
      exact: true,
    },
    { label: "Action", value: "disconnect", exact: true },
  ];
  return preparedMutation({
    prompt: buildDeletePrompt(fields),
    ambiguousNote: "the integration may already have been disconnected",
    dispatch: async (_freshSettings, opSignal) => {
      const invoked = await invokeIntegrationAction(transport, {
        integrationId: input.id,
        kind: "disconnect",
        signal: opSignal,
      });
      return {
        payload: {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_INTEGRATION_LABEL,
          resourceType: "integration_disconnect",
          id: cleanId(input.id),
          message: clipNeutralized(invoked.message, MAX_METADATA_FIELD_CHARS),
          urlToOpen: boundedUrl(invoked.urlToOpen),
        },
      };
    },
  });
}

async function prepareBaseImageDelete(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const imageId = validateRequiredId(input.id, "id");
  const env = await getEnvironment(transport, { baseImageId: imageId }, signal).catch(
    (err: unknown) => {
      if (isNotFoundError(err)) {
        throw new Error(`Base image ${cleanId(imageId)} was not found.`);
      }
      throw err;
    },
  );
  const baseImage = env?.baseImage;
  if ((env && env.summary.id !== imageId) || (baseImage && baseImage.imageId !== imageId)) {
    throw new Error(
      `Preflight base image ID mismatch for requested ID ${cleanId(imageId)}; aborting.`,
    );
  }
  const spaceMismatch = checkFetchedSpaceMatch("base_image", input.spaceId, baseImage?.spaceId);
  if (spaceMismatch) return spaceMismatch;
  const currentVersion = baseImage?.currentVersion ?? env?.summary.currentVersion;
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "base_image", exact: true },
    { label: "Image ID", value: imageId, exact: true },
    {
      label: "Display Name",
      value: baseImage?.displayName ?? env?.summary.displayName ?? "(unknown)",
      exact: true,
    },
    {
      label: "Current Version",
      value: currentVersion !== undefined ? String(currentVersion) : "(unknown)",
    },
    {
      label: "Resource Version",
      value:
        baseImage?.resourceVersion !== undefined ? String(baseImage.resourceVersion) : "(unknown)",
    },
    {
      label: "Status",
      value: baseImage?.status ?? env?.summary.status ?? "(unknown)",
      exact: true,
    },
    { label: "Space ID", value: baseImage?.spaceId ?? "(none)", exact: true },
  ];
  return preparedMutation({
    prompt: buildDeletePrompt(fields),
    ambiguousNote: "the base image may already have been deleted",
    dispatch: async (_freshSettings, opSignal) => {
      await deleteBaseImage(transport, imageId, opSignal);
      return {
        payload: {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
          resourceType: "base_image",
          id: cleanId(imageId),
          deleted: true,
        },
      };
    },
  });
}

async function preparePoolDelete(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const poolId = validateRequiredId(input.id, "id");
  const env = await getEnvironment(transport, { daemonPoolId: poolId }, signal).catch(
    (err: unknown) => {
      if (isNotFoundError(err)) {
        throw new Error(`Daemon pool ${cleanId(poolId)} was not found.`);
      }
      throw err;
    },
  );
  const pool = env?.pool;
  if ((env && env.summary.id !== poolId) || (pool && pool.id !== poolId)) {
    throw new Error(`Preflight pool ID mismatch for requested ID ${cleanId(poolId)}; aborting.`);
  }
  const spaceMismatch = checkFetchedSpaceMatch("pool", input.spaceId, pool?.spaceId);
  if (spaceMismatch) return spaceMismatch;
  let onlineDaemonCount: number | undefined = env?.summary.poolStatus?.daemonsOnline;
  try {
    const res = await listPoolDaemons(transport, poolId, signal);
    onlineDaemonCount = res.daemons.length;
  } catch (err) {
    if (signal.aborted) throw err;
    // Keep summary.poolStatus.daemonsOnline fallback if available.
  }
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "pool", exact: true },
    { label: "Pool ID", value: poolId, exact: true },
    {
      label: "Display Name",
      value: pool?.displayName ?? env?.summary.displayName ?? "(unknown)",
      exact: true,
    },
    { label: "Workspace Isolation", value: pool?.workspaceIsolation ?? "(unknown)", exact: true },
    {
      label: "Online Daemons",
      value: onlineDaemonCount !== undefined ? String(onlineDaemonCount) : "(unknown)",
    },
    { label: "Space ID", value: pool?.spaceId ?? "(none)", exact: true },
  ];
  return preparedMutation({
    prompt: buildDeletePrompt(fields),
    ambiguousNote: "the daemon pool may already have been deleted",
    dispatch: async (_freshSettings, opSignal) => {
      await deletePool(transport, poolId, opSignal);
      return {
        payload: {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
          resourceType: "pool",
          id: cleanId(poolId),
          deleted: true,
        },
      };
    },
  });
}

async function prepareSpaceDelete(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
  spaceFilterState?: CosmosSpaceFilterState,
): Promise<PreparedDeleteOutcome> {
  const spaceId = validateRequiredId(input.id, "id");
  const listed = await listSpaces(transport, signal);
  const space =
    listed?.unavailable !== true
      ? listed?.spaces.find((item) => item.spaceId === spaceId)
      : undefined;
  if (listed && listed.unavailable !== true && !space) {
    throw new Error(`Space ${cleanId(spaceId)} was not found.`);
  }
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "space", exact: true },
    { label: "Space ID", value: spaceId, exact: true },
    { label: "Display Name", value: space?.displayName || "(unknown)", exact: true },
    { label: "Slug", value: space?.slug || "(unknown)", exact: true },
  ];
  return preparedMutation({
    prompt: buildDeletePrompt(fields),
    ambiguousNote: "the space may already have been deleted",
    dispatch: async (_freshSettings, opSignal) => {
      const res = await deleteSpace(transport, spaceId, opSignal);
      const outcomeFields =
        res.outcome === "deleted"
          ? { deleted: true }
          : res.outcome === "absent"
            ? { deleted: false, alreadyAbsent: true }
            : {
                note: "Server did not return a boolean success field; deletion outcome is unconfirmed.",
              };
      return {
        payload: {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_SPACE_LABEL,
          resourceType: "space",
          id: cleanId(spaceId),
          outcome: res.outcome,
          ...outcomeFields,
        },
      };
    },
    afterApplied: (applied, freshSettings) => {
      const spaceFilterReset = spaceFilterState
        ? resetSpaceFilterIfActive(spaceFilterState, freshSettings, spaceId)
        : false;
      return Promise.resolve(
        spaceFilterReset
          ? { ...applied, payload: { ...applied.payload, spaceFilterReset: true } }
          : applied,
      );
    },
  });
}

async function prepareProjectDelete(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const projectId = validateRequiredId(input.id, "id");
  const project = await getProject(transport, projectId, signal).catch((err: unknown) => {
    if (isNotFoundError(err)) {
      throw new Error(`Project ${cleanId(projectId)} was not found.`);
    }
    throw err;
  });
  if (project && project.projectId !== projectId) {
    throw new Error(
      `Preflight project ID mismatch for requested ID ${cleanId(projectId)}; aborting.`,
    );
  }
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "project", exact: true },
    { label: "Project ID", value: projectId, exact: true },
    { label: "Name", value: project?.name || "(unknown)", exact: true },
    { label: "Agent Count", value: project ? String(project.agents.length) : "(unknown)" },
  ];
  return preparedMutation({
    prompt: buildDeletePrompt(fields),
    ambiguousNote: "the project may already have been deleted",
    dispatch: async (_freshSettings, opSignal) => {
      await deleteProject(transport, projectId, opSignal);
      return {
        payload: {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_PROJECT_LABEL,
          resourceType: "project",
          id: cleanId(projectId),
          deleted: true,
        },
      };
    },
  });
}

async function prepareGroupDelete(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const groupId = validateRequiredId(input.id, "id");
  const listed = await listGroups(transport, signal);
  const group = listed.groups.find((item) => item.groupId === groupId);
  if (!listed.truncated && !group) {
    throw new Error(`Group ${cleanId(groupId)} was not found.`);
  }
  let memberCountLabel = "(unknown)";
  try {
    const membersRes = await listGroupMembers(transport, groupId, signal);
    memberCountLabel = membersRes.truncated
      ? `${membersRes.members.length} listed (list incomplete; total unknown)`
      : String(membersRes.members.length);
  } catch (err) {
    if (signal.aborted) throw err;
    // Best-effort member count disclosure only.
  }
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "group", exact: true },
    { label: "Group ID", value: groupId, exact: true },
    { label: "Name", value: group?.name || "(unknown)", exact: true },
    { label: "Member Count", value: memberCountLabel },
  ];
  return preparedMutation({
    prompt: buildDeletePrompt(fields, { header: GROUP_DELETE_WARNING }),
    ambiguousNote: "the group may already have been deleted",
    dispatch: async (_freshSettings, opSignal) => {
      await deleteGroup(transport, groupId, opSignal);
      return {
        payload: {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_GROUP_LABEL,
          resourceType: "group",
          id: cleanId(groupId),
          deleted: true,
        },
      };
    },
  });
}

async function prepareNetworkArchive(
  input: ParsedDeleteResourceInput,
  transport: CosmosTransport,
  signal: AbortSignal,
): Promise<PreparedDeleteOutcome> {
  const networkId = validateRequiredId(input.id, "id");
  const fetched = await getPrivateNetwork(transport, networkId, signal).catch((err: unknown) => {
    if (isNotFoundError(err)) {
      throw new Error(`Private network ${cleanId(networkId)} was not found.`);
    }
    throw err;
  });
  // Intentionally never read fetched.setupUrl; archive prompts/results must never expose it.
  const network = fetched?.network;
  if (network && network.tunnelId !== networkId) {
    throw new Error(
      `Preflight network ID mismatch for requested ID ${cleanId(networkId)}; aborting.`,
    );
  }
  const activeCaCount = fetched
    ? fetched.cas.filter((ca) => (ca.status ?? "").toUpperCase() === "ACTIVE").length
    : undefined;
  const fields: ApprovalPromptField[] = [
    { label: "Resource Type", value: "network_archive", exact: true },
    { label: "Network ID", value: networkId, exact: true },
    { label: "Name", value: network?.name ?? "(unknown)", exact: true },
    { label: "Status", value: network?.status ?? "(unknown)", exact: true },
    {
      label: "Version",
      value: network?.version !== undefined ? String(network.version) : "(unknown)",
    },
    { label: "Source CIDRs", value: network ? String(network.sourceCidrs.length) : "(unknown)" },
    {
      label: "Active CAs",
      value: activeCaCount !== undefined ? String(activeCaCount) : "(unknown)",
    },
  ];
  return preparedMutation({
    prompt: buildDeletePrompt(fields, { actionLabel: "Archive Private Network" }),
    ambiguousNote: "the private network may already have been archived",
    dispatch: async (_freshSettings, opSignal) => {
      const archived = await archivePrivateNetwork(transport, networkId, opSignal);
      return {
        payload: {
          untrusted: true as const,
          untrustedContentLabel: UNTRUSTED_NETWORK_LABEL,
          resourceType: "network_archive",
          id: cleanId(archived.network.tunnelId),
          name: cleanMetadata(archived.network.name, MAX_METADATA_FIELD_CHARS),
          status: cleanMetadata(archived.network.status, MAX_METADATA_FIELD_CHARS) ?? "ARCHIVED",
          version: archived.network.version,
          archived: true,
        },
      };
    },
  });
}

const DESTRUCTIVE_PREPARE_HANDLERS: Readonly<
  Record<
    Exclude<CosmosDestructiveResourceType, "space">,
    (
      input: ParsedDeleteResourceInput,
      transport: CosmosTransport,
      signal: AbortSignal,
    ) => Promise<PreparedDeleteOutcome>
  >
> = {
  vfs_file: prepareVfsFileDelete,
  vfs_comment: prepareVfsCommentDelete,
  integration_disconnect: prepareIntegrationDisconnect,
  expert: prepareExpertDelete,
  resident: prepareResidentDelete,
  event_source: prepareEventSourceDelete,
  workflow: prepareWorkflowDelete,
  webhook: prepareWebhookDelete,
  project: prepareProjectDelete,
  group: prepareGroupDelete,
  base_image: prepareBaseImageDelete,
  pool: preparePoolDelete,
  network_archive: prepareNetworkArchive,
};

/**
 * Shared mutation spec for approval-gated deletion or archival across all
 * {@link COSMOS_DESTRUCTIVE_RESOURCE_TYPES}.
 * Discloses irreversible vs soft-delete posture, access changes (groups), and
 * reconciles batch delete IDs against confirmed/failed lists.
 */
export const deleteResourceMutationSpec: CosmosMutationSpec<
  DeleteResourceInput,
  DeleteResourceResult
> = {
  channel: "shared",
  actionLabel: "Delete Cosmos Resource",
  prepare: async ({ input, transport, signal }) => {
    const parsed = parseDeleteResourceInput(input.params);
    if (parsed.resourceType === "space") {
      return prepareSpaceDelete(parsed, transport, signal, input.spaceFilterState);
    }
    return DESTRUCTIVE_PREPARE_HANDLERS[parsed.resourceType](parsed, transport, signal);
  },
};
