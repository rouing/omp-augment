// Acyclic destructive-admin tool module: single owner of approval-gated cosmos_delete_resource.

import { CosmosApiError } from "../client-core.ts";
import { findAdvertisedIntegrationAction } from "../client/automation.ts";
import {
  formatVfsScopeLabel,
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
  buildActionApprovalPrompt,
  cleanOneLine,
  type ApprovalPromptField,
} from "../format.ts";
import {
  MAX_METADATA_FIELD_CHARS,
  MAX_RESOURCE_ID_CHARS,
  SINGLE_LINE_SCHEMA_PATTERN,
  boundedUrl,
  budgetedIdLists,
  cleanId,
  cleanMetadata,
  clipNeutralized,
  formatErrorMessage,
  makeErrorResult,
  makeJsonResult,
  readOptionalBoolean,
  readOptionalString,
  reconcileDeletion,
  resetSpaceFilterIfActive,
  validateOptionalId,
  validateRequiredId,
  validateSingleLineInput,
  type CosmosClientLike,
  type CosmosSpaceFilterState,
  type CosmosToolsApiLike,
} from "../tools-shared.ts";
import { VFS_COMMENT_KIND } from "../types/vfs-kb.ts";
import type { CosmosMutatingPreflightResult, CosmosOpsToolsDeps } from "./ops.ts";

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

export type CosmosDestructiveResourceType = (typeof COSMOS_DESTRUCTIVE_RESOURCE_TYPES)[number];

const DESTRUCTIVE_RESOURCE_TYPE_SET: ReadonlySet<string> = new Set(COSMOS_DESTRUCTIVE_RESOURCE_TYPES);

const DESTRUCTIVE_ADMIN_TOOL_NAME = "cosmos_delete_resource";
const DESTRUCTIVE_WARNING =
  "DESTRUCTIVE — CANNOT BE UNDONE: permanently deletes or archives the selected Cosmos resource.";
const HARD_DELETE_RESIDENT_WARNING =
  "DESTRUCTIVE ACTION — PERMANENT HARD DELETE — CANNOT BE RESTORED";
const GROUP_DELETE_WARNING =
  "DESTRUCTIVE — CANNOT BE UNDONE — ACCESS CHANGE: permanently deletes this Cosmos group and revokes group-based access.";

export interface CosmosDestructiveResourceParams {
  resourceType: CosmosDestructiveResourceType;
  id: string;
  spaceId?: string;
  filesystemId?: string;
  fileId?: string;
  vfsPath?: string;
  baseSeq?: number;
  commentId?: string;
  hardDelete?: boolean;
}

export type CosmosDestructiveResourceHandler = (
  params: CosmosDestructiveResourceParams,
  client: CosmosClientLike,
  signal: AbortSignal | undefined,
  spaceFilterState: CosmosSpaceFilterState,
) => Promise<CosmosMutatingPreflightResult>;

function isNotFoundError(err: unknown): boolean {
  return err instanceof CosmosApiError && err.status === 404;
}

function rejectUnexpectedParams(
  params: CosmosDestructiveResourceParams,
  options?: { allowSpaceId?: boolean },
): void {
  const disallowed: string[] = [];
  if (!options?.allowSpaceId && params.spaceId !== undefined) disallowed.push("spaceId");
  if (params.filesystemId !== undefined) disallowed.push("filesystemId");
  if (params.fileId !== undefined) disallowed.push("fileId");
  if (params.vfsPath !== undefined) disallowed.push("vfsPath");
  if (params.baseSeq !== undefined) disallowed.push("baseSeq");
  if (params.commentId !== undefined) disallowed.push("commentId");
  if (params.hardDelete !== undefined) disallowed.push("hardDelete");
  if (disallowed.length > 0) {
    throw new Error(
      `Unexpected parameter(s) for resourceType "${params.resourceType}": ${disallowed.join(", ")}.`,
    );
  }
}

const DESTRUCTIVE_RESOURCE_HANDLERS: Record<
  CosmosDestructiveResourceType,
  CosmosDestructiveResourceHandler
> = {
  vfs_file: async (params, client, signal) => {
    if (!client.commitVfsChanges) {
      throw new Error("Cosmos client does not support commitVfsChanges.");
    }
    const commitVfsChanges = client.commitVfsChanges.bind(client);
    const scope = validateVfsScope({
      filesystemId: validateRequiredId(params.filesystemId, "filesystemId"),
      spaceId: params.spaceId,
    });
    const path = validateVfsPath(params.vfsPath ?? params.id);
    let baseSeq: number;
    if (params.baseSeq !== undefined) {
      if (typeof params.baseSeq !== "number" || !Number.isSafeInteger(params.baseSeq) || params.baseSeq <= 0) {
        throw new Error("Invalid baseSeq: expected a positive safe integer.");
      }
      baseSeq = params.baseSeq;
    } else {
      if (!client.fetchVfsChanges) {
        throw new Error("Cosmos client does not support fetchVfsChanges (provide explicit baseSeq > 0).");
      }
      const fetched = await client.fetchVfsChanges({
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
      if (typeof entry.seq !== "number" || !Number.isSafeInteger(entry.seq) || entry.seq <= 0) {
        throw new Error(`VFS file "${path}" has invalid sequence number.`);
      }
      baseSeq = entry.seq;
    }
    const scopeLabel = formatVfsScopeLabel(scope);
    const compactFields: ApprovalPromptField[] = [
      { label: "Resource Type", value: "vfs_file", exact: true },
      { label: "Scope", value: scopeLabel, exact: true },
      { label: "Path", value: path, exact: true },
      { label: "Base Seq", value: String(baseSeq) },
    ];
    const fields: ApprovalPromptField[] = [
      ...compactFields,
      ...(scope.spaceId ? [{ label: "Space ID", value: scope.spaceId, exact: true }] : []),
    ];
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: DESTRUCTIVE_WARNING,
        compactFields,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          const res = await commitVfsChanges({
            filesystemId: scope.filesystemId,
            spaceId: scope.spaceId,
            fileChanges: [{ path, deleted: true, baseSeq }],
            modifiedBy: "user",
            signal: pollSignal,
          });
          return makeJsonResult({
            resourceType: "vfs_file",
            scope: scopeLabel,
            path,
            baseSeq,
            deleted: true,
            ...(res.newSeq !== undefined ? { newSeq: res.newSeq } : {}),
          });
        } catch (err) {
          return makeErrorResult(`Cosmos VFS file deletion failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  vfs_comment: async (params, client) => {
    if (!client.appendVfsComment) {
      throw new Error("Cosmos client does not support appendVfsComment.");
    }
    const appendVfsComment = client.appendVfsComment.bind(client);
    const target = resolveVfsTarget({
      fileId: params.fileId,
      filesystemId: params.filesystemId,
      spaceId: params.spaceId,
      path: params.vfsPath,
    });
    const commentId = validateRequiredId(params.commentId ?? params.id, "commentId");
    const compactFields: ApprovalPromptField[] = [
      { label: "Resource Type", value: "vfs_comment", exact: true },
      { label: "Scope", value: target.scopeLabel, exact: true },
      { label: "Comment ID", value: commentId, exact: true },
      ...(target.path ? [{ label: "Path", value: target.path, exact: true }] : []),
      ...(target.fileId ? [{ label: "File ID", value: target.fileId, exact: true }] : []),
    ];
    const fields: ApprovalPromptField[] = [
      ...compactFields,
      { label: "Kind", value: "4 (DELETED)" },
      ...(target.spaceId ? [{ label: "Space ID", value: target.spaceId, exact: true }] : []),
    ];
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: DESTRUCTIVE_WARNING,
        compactFields,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          const res = await appendVfsComment({
            ...(target.mode === "file_id"
              ? { fileId: target.fileId }
              : { filesystemId: target.filesystemId, spaceId: target.spaceId, path: target.path }),
            event: {
              kind: VFS_COMMENT_KIND.DELETED,
              commentId,
            },
            signal: pollSignal,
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
          return makeJsonResult(ack);
        } catch (err) {
          return makeErrorResult(`Cosmos VFS comment deletion failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  expert: async (params, client, signal) => {
    if (!client.deleteExperts) {
      throw new Error("Cosmos client does not support deleteExperts.");
    }
    const deleteExperts = client.deleteExperts.bind(client);
    const expert = await client.getExpert(params.id, signal);
    const spaceLabel = expert.spaceSummary?.spaceId ?? "(none)";
    const fields: ApprovalPromptField[] = [
      { label: "Resource Type", value: "expert", exact: true },
      { label: "Expert ID", value: expert.expertId, exact: true },
      { label: "Slug", value: expert.slug ?? "(none)", exact: true },
      { label: "Name", value: expert.config?.name ?? "(unnamed)", exact: true },
      { label: "Scope", value: expert.scope, exact: true },
      { label: "Space", value: spaceLabel, exact: true },
    ];
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: COSMOS_SOFT_DELETE_WARNING,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          const res = await deleteExperts({ expertIds: [params.id], signal: pollSignal });
          const outcome = reconcileDeletion(params.id, res.deletedExpertIds, res.failedExpertIds);
          const payload = budgetedIdLists(
            {
              untrusted: true as const,
              untrustedContentLabel: UNTRUSTED_EXPERT_LABEL,
              resourceType: "expert",
              id: cleanId(params.id) ?? params.id,
              outcome,
            },
            {
              deletedExpertIds: res.deletedExpertIds,
              failedExpertIds: res.failedExpertIds,
            },
          );
          if (outcome !== "confirmed") {
            return makeErrorResult(
              `Cosmos expert deletion ${outcome === "failed" ? "failed" : "was not confirmed"}. Details: ${JSON.stringify(payload)}`,
            );
          }
          return makeJsonResult(payload);
        } catch (err) {
          return makeErrorResult(`Cosmos expert deletion failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  resident: async (params, client, signal) => {
    if (!client.deleteResidents) {
      throw new Error("Cosmos client does not support deleteResidents.");
    }
    const deleteResidents = client.deleteResidents.bind(client);
    const resident = await client.getResident(params.id, signal);
    const isHardDelete = params.hardDelete === true;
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
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: isHardDelete ? HARD_DELETE_RESIDENT_WARNING : COSMOS_SOFT_DELETE_WARNING,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          const res = await deleteResidents({
            residentIds: [params.id],
            hardDelete: isHardDelete ? true : undefined,
            signal: pollSignal,
          });
          const outcome = reconcileDeletion(params.id, res.deletedResidentIds, res.failedResidentIds);
          const payload = budgetedIdLists(
            {
              untrusted: true as const,
              untrustedContentLabel: UNTRUSTED_RESIDENT_LABEL,
              resourceType: "resident",
              id: cleanId(params.id) ?? params.id,
              hardDelete: isHardDelete,
              outcome,
            },
            {
              deletedResidentIds: res.deletedResidentIds,
              failedResidentIds: res.failedResidentIds,
            },
          );
          if (outcome !== "confirmed") {
            return makeErrorResult(
              `Cosmos resident deletion ${outcome === "failed" ? "failed" : "was not confirmed"}. Details: ${JSON.stringify(payload)}`,
            );
          }
          return makeJsonResult(payload);
        } catch (err) {
          return makeErrorResult(`Cosmos resident deletion failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  event_source: async (params, client, signal) => {
    if (!client.getEventSource || !client.deleteEventSources) {
      throw new Error("Cosmos client does not support getEventSource/deleteEventSources.");
    }
    const deleteEventSources = client.deleteEventSources.bind(client);
    const src = await client.getEventSource(params.id, signal);
    const fields: ApprovalPromptField[] = [
      { label: "Resource Type", value: "event_source", exact: true },
      { label: "Event Source ID", value: src.eventSourceId, exact: true },
      { label: "Name", value: src.name, exact: true },
      { label: "Type", value: src.eventSourceType, exact: true },
      { label: "Active", value: String(src.active) },
      { label: "Slug", value: src.slug ?? "(none)", exact: true },
    ];
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: DESTRUCTIVE_WARNING,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          const res = await deleteEventSources([params.id], pollSignal);
          const outcome = res.success
            ? reconcileDeletion(params.id, res.deletedIds, res.failedIds)
            : "failed";
          const payload = budgetedIdLists(
            {
              untrusted: true as const,
              untrustedContentLabel: UNTRUSTED_TRIGGER_HEADER,
              resourceType: "event_source",
              id: cleanId(params.id) ?? params.id,
              outcome,
            },
            {
              deletedIds: res.deletedIds,
              failedIds: res.failedIds,
            },
          );
          if (outcome !== "confirmed") {
            return {
              ...makeErrorResult(
                `Cosmos event source deletion ${outcome === "failed" ? "failed" : "was not confirmed"}. Details: ${JSON.stringify(payload)}`,
              ),
              details: payload,
            };
          }
          return makeJsonResult(payload);
        } catch (err) {
          return makeErrorResult(`Cosmos event source deletion failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  workflow: async (params, client, signal) => {
    if (!client.getWorkflow || !client.deleteWorkflows) {
      throw new Error("Cosmos client does not support getWorkflow/deleteWorkflows.");
    }
    const deleteWorkflows = client.deleteWorkflows.bind(client);
    const workflow = await client.getWorkflow(params.id, signal);
    if (
      workflow.resourceVersion === undefined ||
      !Number.isSafeInteger(workflow.resourceVersion) ||
      workflow.resourceVersion < 0
    ) {
      throw new Error(`Cannot delete workflow ${params.id}: missing or invalid resourceVersion.`);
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
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: DESTRUCTIVE_WARNING,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          const res = await deleteWorkflows({
            workflows: [{ workflowId: params.id, expectedResourceVersion }],
            signal: pollSignal,
          });
          const outcome: "deleted" | "failed" | "not_found" | "unconfirmed" = res.failedWorkflowIds.includes(params.id)
            ? "failed"
            : res.notFoundWorkflowIds.includes(params.id)
              ? "not_found"
              : res.deletedWorkflowIds.includes(params.id)
                ? "deleted"
                : "unconfirmed";
          const payload = budgetedIdLists(
            {
              untrusted: true as const,
              untrustedContentLabel: UNTRUSTED_WORKFLOW_LABEL,
              resourceType: "workflow",
              id: cleanId(params.id) ?? params.id,
              outcome,
            },
            {
              deletedWorkflowIds: res.deletedWorkflowIds,
              failedWorkflowIds: res.failedWorkflowIds,
              notFoundWorkflowIds: res.notFoundWorkflowIds,
            },
          );
          if (outcome !== "deleted") {
            return makeErrorResult(
              `Cosmos workflow deletion did not succeed (${outcome}). Details: ${JSON.stringify(payload)}`,
            );
          }
          return makeJsonResult(payload);
        } catch (err) {
          return makeErrorResult(`Cosmos workflow deletion failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  webhook: async (params, client, signal) => {
    if (!client.getWebhook || !client.deleteWebhooks) {
      throw new Error("Cosmos client does not support getWebhook/deleteWebhooks.");
    }
    const deleteWebhooks = client.deleteWebhooks.bind(client);
    const webhook = await client.getWebhook(params.id, signal);
    const fields: ApprovalPromptField[] = [
      { label: "Resource Type", value: "webhook", exact: true },
      { label: "Webhook ID", value: webhook.webhookId, exact: true },
      { label: "Type", value: webhook.type, exact: true },
      { label: "Description", value: webhook.description ?? "(none)", kind: "payload", existingValue: true },
      { label: "URL", value: webhook.url ?? "(none)", exact: true },
    ];
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: DESTRUCTIVE_WARNING,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          const res = await deleteWebhooks({ webhookIds: [params.id], signal: pollSignal });
          const outcome = reconcileDeletion(params.id, res.deletedWebhookIds, res.failedWebhookIds);
          const payload = budgetedIdLists(
            {
              untrusted: true as const,
              untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL,
              resourceType: "webhook",
              id: cleanId(params.id) ?? params.id,
              outcome,
            },
            {
              deletedWebhookIds: res.deletedWebhookIds,
              failedWebhookIds: res.failedWebhookIds,
            },
          );
          if (outcome !== "confirmed") {
            return makeErrorResult(
              `Cosmos webhook deletion ${outcome === "failed" ? "failed" : "was not confirmed"}. Details: ${JSON.stringify(payload)}`,
            );
          }
          return makeJsonResult(payload);
        } catch (err) {
          return makeErrorResult(`Cosmos webhook deletion failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  integration_disconnect: async (params, client, signal) => {
    if (!client.listIntegrations || !client.invokeIntegrationAction) {
      throw new Error("Cosmos client does not support listIntegrations/invokeIntegrationAction.");
    }
    const invokeIntegrationAction = client.invokeIntegrationAction.bind(client);
    const res = await client.listIntegrations(signal);
    const { integration } = findAdvertisedIntegrationAction(res.integrations, params.id, "disconnect");
    const fields: ApprovalPromptField[] = [
      { label: "Resource Type", value: "integration_disconnect", exact: true },
      { label: "Integration ID", value: integration.id, exact: true },
      { label: "Label", value: integration.label, exact: true },
      {
        label: "Status",
        value: integration.statusLabel || integration.statusKind || (integration.connected ? "connected" : "disconnected"),
        exact: true,
      },
      { label: "Action", value: "disconnect", exact: true },
    ];
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: DESTRUCTIVE_WARNING,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          const invoked = await invokeIntegrationAction({
            integrationId: params.id,
            kind: "disconnect",
            signal: pollSignal,
          });
          return makeJsonResult({
            untrusted: true as const,
            untrustedContentLabel: UNTRUSTED_INTEGRATION_LABEL,
            resourceType: "integration_disconnect",
            id: cleanId(params.id) ?? params.id,
            message: clipNeutralized(invoked.message, MAX_METADATA_FIELD_CHARS),
            urlToOpen: boundedUrl(invoked.urlToOpen),
          });
        } catch (err) {
          return makeErrorResult(`Cosmos integration disconnect failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  base_image: async (params, client, signal) => {
    if (!client.deleteBaseImage) {
      throw new Error("Cosmos client does not support deleteBaseImage.");
    }
    rejectUnexpectedParams(params, { allowSpaceId: true });
    const imageId = validateRequiredId(params.id, "id");
    const deleteBaseImage = client.deleteBaseImage.bind(client);
    const env = client.getEnvironment
      ? await client.getEnvironment({ baseImageId: imageId }, signal).catch((err: unknown) => {
          if (isNotFoundError(err)) {
            throw new Error(`Base image ${cleanId(imageId) ?? imageId} was not found.`);
          }
          throw err;
        })
      : undefined;
    const baseImage = env?.baseImage;
    if (
      (env && env.summary.id !== imageId) ||
      (baseImage && baseImage.imageId !== imageId)
    ) {
      throw new Error(
        `Preflight base image ID mismatch for requested ID ${cleanId(imageId) ?? imageId}; aborting.`,
      );
    }
    const currentVersion = baseImage?.currentVersion ?? env?.summary.currentVersion;
    const fields: ApprovalPromptField[] = [
      { label: "Resource Type", value: "base_image", exact: true },
      { label: "Image ID", value: imageId, exact: true },
      { label: "Display Name", value: baseImage?.displayName ?? env?.summary.displayName ?? "(unknown)", exact: true },
      {
        label: "Current Version",
        value: currentVersion !== undefined ? String(currentVersion) : "(unknown)",
      },
      {
        label: "Resource Version",
        value: baseImage?.resourceVersion !== undefined ? String(baseImage.resourceVersion) : "(unknown)",
      },
      { label: "Status", value: baseImage?.status ?? env?.summary.status ?? "(unknown)", exact: true },
      { label: "Space ID", value: baseImage?.spaceId ?? params.spaceId ?? "(none)", exact: true },
    ];
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: DESTRUCTIVE_WARNING,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          await deleteBaseImage(imageId, pollSignal);
          return makeJsonResult({
            untrusted: true as const,
            untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
            resourceType: "base_image",
            id: cleanId(imageId) ?? imageId,
            deleted: true,
          });
        } catch (err) {
          return makeErrorResult(`Cosmos base image deletion failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  pool: async (params, client, signal) => {
    if (!client.deletePool) {
      throw new Error("Cosmos client does not support deletePool.");
    }
    rejectUnexpectedParams(params, { allowSpaceId: true });
    const poolId = validateRequiredId(params.id, "id");
    const deletePool = client.deletePool.bind(client);
    const env = client.getEnvironment
      ? await client.getEnvironment({ daemonPoolId: poolId }, signal).catch((err: unknown) => {
          if (isNotFoundError(err)) {
            throw new Error(`Daemon pool ${cleanId(poolId) ?? poolId} was not found.`);
          }
          throw err;
        })
      : undefined;
    let onlineDaemonCount: number | undefined = env?.summary.poolStatus?.daemonsOnline;
    if (client.listPoolDaemons) {
      try {
        const res = await client.listPoolDaemons(poolId, signal);
        onlineDaemonCount = res.daemons.length;
      } catch {
        // Keep summary.poolStatus.daemonsOnline fallback if available.
      }
    }
    const pool = env?.pool;
    if (
      (env && env.summary.id !== poolId) ||
      (pool && pool.id !== poolId)
    ) {
      throw new Error(
        `Preflight pool ID mismatch for requested ID ${cleanId(poolId) ?? poolId}; aborting.`,
      );
    }
    const fields: ApprovalPromptField[] = [
      { label: "Resource Type", value: "pool", exact: true },
      { label: "Pool ID", value: poolId, exact: true },
      { label: "Display Name", value: pool?.displayName ?? env?.summary.displayName ?? "(unknown)", exact: true },
      { label: "Workspace Isolation", value: pool?.workspaceIsolation ?? "(unknown)", exact: true },
      {
        label: "Online Daemons",
        value: onlineDaemonCount !== undefined ? String(onlineDaemonCount) : "(unknown)",
      },
      { label: "Space ID", value: pool?.spaceId ?? params.spaceId ?? "(none)", exact: true },
    ];
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: DESTRUCTIVE_WARNING,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          await deletePool(poolId, pollSignal);
          return makeJsonResult({
            untrusted: true as const,
            untrustedContentLabel: UNTRUSTED_ENVIRONMENT_LABEL,
            resourceType: "pool",
            id: cleanId(poolId) ?? poolId,
            deleted: true,
          });
        } catch (err) {
          return makeErrorResult(`Cosmos pool deletion failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  space: async (params, client, signal, spaceFilterState) => {
    if (!client.deleteSpace) {
      throw new Error("Cosmos client does not support deleteSpace.");
    }
    rejectUnexpectedParams(params);
    const spaceId = validateRequiredId(params.id, "id");
    const deleteSpace = client.deleteSpace.bind(client);
    const listed = client.listSpaces ? await client.listSpaces(signal) : undefined;
    const space = listed?.unavailable !== true
      ? listed?.spaces.find((item) => item.spaceId === spaceId)
      : undefined;
    if (listed && listed.unavailable !== true && !space) {
      throw new Error(`Space ${cleanId(spaceId) ?? spaceId} was not found.`);
    }
    const fields: ApprovalPromptField[] = [
      { label: "Resource Type", value: "space", exact: true },
      { label: "Space ID", value: spaceId, exact: true },
      { label: "Display Name", value: space?.displayName || "(unknown)", exact: true },
      { label: "Slug", value: space?.slug || "(unknown)", exact: true },
    ];
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: DESTRUCTIVE_WARNING,
      }),
      commit: async (freshSettings, pollSignal) => {
        try {
          const res = await deleteSpace(spaceId, pollSignal);
          const spaceFilterReset = resetSpaceFilterIfActive(spaceFilterState, freshSettings, spaceId);
          return makeJsonResult({
            untrusted: true as const,
            untrustedContentLabel: UNTRUSTED_SPACE_LABEL,
            resourceType: "space",
            id: cleanId(spaceId) ?? spaceId,
            deleted: res.success,
            ...(res.success ? {} : { alreadyAbsent: true }),
            ...(spaceFilterReset ? { spaceFilterReset: true } : {}),
          });
        } catch (err) {
          return makeErrorResult(`Cosmos space deletion failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  project: async (params, client, signal) => {
    if (!client.deleteProject) {
      throw new Error("Cosmos client does not support deleteProject.");
    }
    rejectUnexpectedParams(params);
    const projectId = validateRequiredId(params.id, "id");
    const deleteProject = client.deleteProject.bind(client);
    const project = client.getProject
      ? await client.getProject(projectId, signal).catch((err: unknown) => {
          if (isNotFoundError(err)) {
            throw new Error(`Project ${cleanId(projectId) ?? projectId} was not found.`);
          }
          throw err;
        })
      : undefined;
    if (project && project.projectId !== projectId) {
      throw new Error(
        `Preflight project ID mismatch for requested ID ${cleanId(projectId) ?? projectId}; aborting.`,
      );
    }
    const fields: ApprovalPromptField[] = [
      { label: "Resource Type", value: "project", exact: true },
      { label: "Project ID", value: projectId, exact: true },
      { label: "Name", value: project?.name || "(unknown)", exact: true },
      { label: "Agent Count", value: project ? String(project.agents.length) : "(unknown)" },
    ];
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: DESTRUCTIVE_WARNING,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          await deleteProject(projectId, pollSignal);
          return makeJsonResult({
            untrusted: true as const,
            untrustedContentLabel: UNTRUSTED_PROJECT_LABEL,
            resourceType: "project",
            id: cleanId(projectId) ?? projectId,
            deleted: true,
          });
        } catch (err) {
          return makeErrorResult(`Cosmos project deletion failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  group: async (params, client, signal) => {
    if (!client.deleteGroup) {
      throw new Error("Cosmos client does not support deleteGroup.");
    }
    rejectUnexpectedParams(params);
    const groupId = validateRequiredId(params.id, "id");
    const deleteGroup = client.deleteGroup.bind(client);
    const listed = client.listGroups ? await client.listGroups(signal) : undefined;
    const group = listed?.groups.find((item) => item.groupId === groupId);
    if (listed && !listed.truncated && !group) {
      throw new Error(`Group ${cleanId(groupId) ?? groupId} was not found.`);
    }
    let memberCountLabel = "(unknown)";
    if (client.listGroupMembers) {
      try {
        const membersRes = await client.listGroupMembers(groupId, signal);
        memberCountLabel = membersRes.truncated
          ? `${membersRes.members.length} listed (list incomplete; total unknown)`
          : String(membersRes.members.length);
      } catch {
        // Best-effort member count disclosure only.
      }
    }
    const fields: ApprovalPromptField[] = [
      { label: "Resource Type", value: "group", exact: true },
      { label: "Group ID", value: groupId, exact: true },
      { label: "Name", value: group?.name || "(unknown)", exact: true },
      { label: "Member Count", value: memberCountLabel },
    ];
    return {
      prompt: buildActionApprovalPrompt("Delete Cosmos Resource", fields, {
        header: GROUP_DELETE_WARNING,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          await deleteGroup(groupId, pollSignal);
          return makeJsonResult({
            untrusted: true as const,
            untrustedContentLabel: UNTRUSTED_GROUP_LABEL,
            resourceType: "group",
            id: cleanId(groupId) ?? groupId,
            deleted: true,
          });
        } catch (err) {
          return makeErrorResult(`Cosmos group deletion failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
  network_archive: async (params, client, signal) => {
    if (!client.archivePrivateNetwork) {
      throw new Error("Cosmos client does not support archivePrivateNetwork.");
    }
    rejectUnexpectedParams(params);
    const networkId = validateRequiredId(params.id, "id");
    const archivePrivateNetwork = client.archivePrivateNetwork.bind(client);
    const fetched = client.getPrivateNetwork
      ? await client.getPrivateNetwork(networkId, signal).catch((err: unknown) => {
          if (isNotFoundError(err)) {
            throw new Error(`Private network ${cleanId(networkId) ?? networkId} was not found.`);
          }
          throw err;
        })
      : undefined;
    // Intentionally never read fetched.setupUrl; archive prompts/results must never expose it.
    const network = fetched?.network;
    if (network && network.tunnelId !== networkId) {
      throw new Error(
        `Preflight network ID mismatch for requested ID ${cleanId(networkId) ?? networkId}; aborting.`,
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
      {
        label: "Source CIDRs",
        value: network ? String(network.sourceCidrs.length) : "(unknown)",
      },
      {
        label: "Active CAs",
        value: activeCaCount !== undefined ? String(activeCaCount) : "(unknown)",
      },
    ];
    return {
      prompt: buildActionApprovalPrompt("Archive Private Network", fields, {
        header: DESTRUCTIVE_WARNING,
      }),
      commit: async (_freshSettings, pollSignal) => {
        try {
          const archived = await archivePrivateNetwork(networkId, pollSignal);
          return makeJsonResult({
            untrusted: true as const,
            untrustedContentLabel: UNTRUSTED_NETWORK_LABEL,
            resourceType: "network_archive",
            id: cleanId(archived.network.tunnelId) ?? networkId,
            name: cleanMetadata(archived.network.name, MAX_METADATA_FIELD_CHARS),
            status: cleanMetadata(archived.network.status, MAX_METADATA_FIELD_CHARS) ?? "ARCHIVED",
            version: archived.network.version,
            archived: true,
          });
        } catch (err) {
          return makeErrorResult(`Cosmos private network archive failed. Details: ${formatErrorMessage(err)}`);
        }
      },
    };
  },
};

function parseResourceType(raw: unknown): CosmosDestructiveResourceType {
  if (typeof raw !== "string" || !DESTRUCTIVE_RESOURCE_TYPE_SET.has(raw)) {
    throw new Error(
      `Invalid resourceType: expected one of ${COSMOS_DESTRUCTIVE_RESOURCE_TYPES.join(", ")}.`,
    );
  }
  return raw as CosmosDestructiveResourceType;
}

export function registerCosmosDestructiveTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: Pick<CosmosOpsToolsDeps<TSchema, TObject>, "registerMutatingTool"> & CosmosSpaceFilterState,
): void {
  const { Type } = pi.typebox;
  const singleLineIdSchema = (description: string) =>
    Type.String({ minLength: 1, pattern: SINGLE_LINE_SCHEMA_PATTERN, description });

  deps.registerMutatingTool(
    DESTRUCTIVE_ADMIN_TOOL_NAME,
    "Cosmos: Delete Resource",
    "Delete or archive a Cosmos resource (opt-in; requires enableDestructiveAdminTools and interactive TUI one-shot approval). Experts and residents (without hardDelete: true) perform restorable soft-delete; resident with hardDelete: true and other resource types are permanent/irreversible. Supports: vfs_file, vfs_comment, integration_disconnect, expert, resident, event_source, workflow, webhook, space, project, group, base_image, pool, network_archive.",
    Type.Object(
      {
        resourceType: Type.Union(
          COSMOS_DESTRUCTIVE_RESOURCE_TYPES.map((t) => Type.Literal(t)),
          {
            description:
              "Type of Cosmos resource to delete or archive (expert and resident soft-delete unless hardDelete: true for resident; other types are permanent/irreversible).",
          },
        ),
        id: singleLineIdSchema("Target resource ID (or path/commentId fallback for VFS deletions)."),
        spaceId: Type.Optional(
          singleLineIdSchema("Optional Space ID scope for the target resource."),
        ),
        filesystemId: Type.Optional(
          singleLineIdSchema('VFS filesystem ID ("user", "org", or "space") for vfs_file / vfs_comment.'),
        ),
        fileId: Type.Optional(
          singleLineIdSchema("Opaque VFS file ID for vfs_comment deletion."),
        ),
        vfsPath: Type.Optional(
          singleLineIdSchema("POSIX relative VFS path for vfs_file / vfs_comment."),
        ),
        baseSeq: Type.Optional(
          Type.Number({ minimum: 1, description: "Optional explicit baseSeq (> 0) for vfs_file deletion." }),
        ),
        commentId: Type.Optional(
          singleLineIdSchema("Target VFS comment ID for vfs_comment deletion."),
        ),
        hardDelete: Type.Optional(
          Type.Boolean({ description: "Permanent non-restorable deletion (resident only)." }),
        ),
      },
      { additionalProperties: false },
    ),
    async (params, signal, _onUpdate, _ctx, _settings, client) => {
      const resourceType = parseResourceType(params.resourceType);
      const id = validateSingleLineInput(params.id, "id", {
        required: true,
        maxLength: MAX_RESOURCE_ID_CHARS,
      }) as string;
      const spaceId = validateOptionalId(params.spaceId, "spaceId");
      const filesystemId = validateOptionalId(params.filesystemId, "filesystemId");
      const fileId = validateOptionalId(params.fileId, "fileId");
      const vfsPath = readOptionalString(params, "vfsPath");
      const commentId = validateOptionalId(params.commentId, "commentId");
      const hardDelete = readOptionalBoolean(params, "hardDelete");
      if (hardDelete === true && resourceType !== "resident") {
        throw new Error('Invalid hardDelete: only supported when resourceType is "resident".');
      }
      let baseSeq: number | undefined;
      if (params.baseSeq !== undefined) {
        if (typeof params.baseSeq !== "number" || !Number.isSafeInteger(params.baseSeq)) {
          throw new Error("Invalid baseSeq: expected a safe integer.");
        }
        baseSeq = params.baseSeq;
      }

      const preflight = DESTRUCTIVE_RESOURCE_HANDLERS[resourceType];
      return preflight(
        { resourceType, id, spaceId, filesystemId, fileId, vfsPath, baseSeq, commentId, hardDelete },
        client,
        signal,
        deps,
      );
    },
  );
}
