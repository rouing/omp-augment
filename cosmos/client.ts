import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  AUGMENT_USER_AGENT,
  resolveAugmentCredentials,
  validateTenantUrl,
  type AugmentCredentials,
  type AugmentModelRegistryLike,
} from "../shared/auth.ts";
import { parseModelRegistry } from "../provider/models.ts";
import {
  DEFAULT_MAX_ERROR_BODY_BYTES,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_REQUEST_TIMEOUT_MS,
  DEFAULT_RETRY_BASE_DELAY_MS,
  MAX_READ_RETRIES,
  SINGLE_LINE_DISALLOWED_RE,
  CosmosApiError,
  asNumber,
  asString,
  classifyHttpStatus,
  isOptionalUnavailable,
  makeAbortedError,
  makeInputError,
  makeInvalidResponseError,
  normalizeAgentStatus,
  normalizeExecutionEnvironment,
  normalizeScope,
  parseAgent,
  parseExpert,
  parseMessage,
  parseModelInfo,
  parseResident,
  parseResidentSession,
  parseSpace,
  parseUsageSection,
  readResponseBytesCapped,
  requireEntityRecord,
  sanitizeCosmosErrorMessage,
  sanitizeErrorSnippet,
  serializeRoutingTarget,
  shouldSuppressErrorBody,
  stripControlChars,
  type CosmosApiErrorInit,
  type CosmosPostOptions,
  type CosmosPostRawOptions,
  type CosmosRawResponse,
  type CosmosTransport,
  type JsonRecord,
} from "./client-core.ts";
import {
  archiveAgent as archiveAgentOp,
  createArtifactUpload as createArtifactUploadOp,
  createStandaloneAgent as createStandaloneAgentOp,
  deleteAgent as deleteAgentOp,
  deleteHostedArtifact as deleteHostedArtifactOp,
  finalizeHostedArtifact as finalizeHostedArtifactOp,
  getPinnedSessions as getPinnedSessionsOp,
  listWorkerSessions as listWorkerSessionsOp,
  pinSession as pinSessionOp,
  refreshGitCredentials as refreshGitCredentialsOp,
  renameAgent as renameAgentOp,
  requestSessionMcpServer as requestSessionMcpServerOp,
  unarchiveAgent as unarchiveAgentOp,
  unpinSession as unpinSessionOp,
  updateSessionTag as updateSessionTagOp,
  type CreateArtifactUploadParams,
  type FinalizeHostedArtifactParams,
  type ListWorkerSessionsOptions,
  type RefreshGitCredentialsParams,
  type RequestSessionMcpServerParams,
  type UpdateSessionTagParams,
} from "./client/agents.ts";
import {
  createWebhook as createWebhookOp,
  createWorkflow as createWorkflowOp,
  deleteWebhooks as deleteWebhooksOp,
  deleteWorkflows as deleteWorkflowsOp,
  getWebhook as getWebhookOp,
  getWebhookSetupInstructions as getWebhookSetupInstructionsOp,
  getWebhookWithSetup as getWebhookWithSetupOp,
  getWorkflow as getWorkflowOp,
  invokeIntegrationAction as invokeIntegrationActionOp,
  listIntegrations as listIntegrationsOp,
  listSlackChannels as listSlackChannelsOp,
  listWebhooks as listWebhooksOp,
  listWorkflows as listWorkflowsOp,
  setWebhookSecret as setWebhookSecretOp,
  updateWebhook as updateWebhookOp,
  updateWorkflow as updateWorkflowOp,
} from "./client/automation.ts";
import {
  cancelEnvironmentOperation as cancelEnvironmentOperationOp,
  closeTunnel as closeTunnelOp,
  createBaseImage as createBaseImageOp,
  createPool as createPoolOp,
  deleteBaseImage as deleteBaseImageOp,
  deletePool as deletePoolOp,
  duplicateBaseImage as duplicateBaseImageOp,
  getActiveEnvironmentOperation as getActiveEnvironmentOperationOp,
  getBaseImageVersion as getBaseImageVersionOp,
  getEnvironment as getEnvironmentOp,
  getEnvironmentOperation as getEnvironmentOperationOp,
  listBaseImageBuilds as listBaseImageBuildsOp,
  listBaseImageVersions as listBaseImageVersionsOp,
  listCloudEnvironments as listCloudEnvironmentsOp,
  listPoolDaemons as listPoolDaemonsOp,
  listTunnels as listTunnelsOp,
  openTunnel as openTunnelOp,
  rebuildBaseImage as rebuildBaseImageOp,
  refreshBaseImage as refreshBaseImageOp,
  restoreBaseImage as restoreBaseImageOp,
  startCreateBaseImage as startCreateBaseImageOp,
  startRebuildBaseImage as startRebuildBaseImageOp,
  startReconcileBaseImageRepositories as startReconcileBaseImageRepositoriesOp,
  startRefreshBaseImage as startRefreshBaseImageOp,
  startUpdateEnvironmentSnapshot as startUpdateEnvironmentSnapshotOp,
  updateBaseImage as updateBaseImageOp,
  updateEnvironmentSnapshot as updateEnvironmentSnapshotOp,
  updatePool as updatePoolOp,
  type CosmosEnvironmentRef,
  type GetEnvironmentResult,
  type ListCloudEnvironmentsParams,
} from "./client/env.ts";
import {
  approvePrivateNetworkCa as approvePrivateNetworkCaOp,
  archivePrivateNetwork as archivePrivateNetworkOp,
  createPrivateNetwork as createPrivateNetworkOp,
  createPrivateNetworkFederationRule as createPrivateNetworkFederationRuleOp,
  createPrivateNetworkInstallToken as createPrivateNetworkInstallTokenOp,
  deletePrivateNetworkFederationRule as deletePrivateNetworkFederationRuleOp,
  getPrivateNetwork as getPrivateNetworkOp,
  getPrivateNetworkPolicy as getPrivateNetworkPolicyOp,
  grantPrivateNetworkRoute as grantPrivateNetworkRouteOp,
  listPrivateNetworkActivity as listPrivateNetworkActivityOp,
  listPrivateNetworkInstallTokens as listPrivateNetworkInstallTokensOp,
  listPrivateNetworkReplicas as listPrivateNetworkReplicasOp,
  listPrivateNetworkRoutes as listPrivateNetworkRoutesOp,
  listPrivateNetworks as listPrivateNetworksOp,
  registerPrivateNetworkCa as registerPrivateNetworkCaOp,
  revokePrivateNetworkCa as revokePrivateNetworkCaOp,
  revokePrivateNetworkInstallToken as revokePrivateNetworkInstallTokenOp,
  revokePrivateNetworkServerCert as revokePrivateNetworkServerCertOp,
  setPrivateNetworkDefaultGrants as setPrivateNetworkDefaultGrantsOp,
  setPrivateNetworkSourceCidrs as setPrivateNetworkSourceCidrsOp,
  updatePrivateNetwork as updatePrivateNetworkOp,
} from "./client/networks.ts";
import {
  addGroupMembers as addGroupMembersOp,
  addProjectAgent as addProjectAgentOp,
  createGroup as createGroupOp,
  createProject as createProjectOp,
  createSpace as createSpaceOp,
  deleteGroup as deleteGroupOp,
  deleteProject as deleteProjectOp,
  deleteSpace as deleteSpaceOp,
  getProject as getProjectOp,
  listGroupMembers as listGroupMembersOp,
  listGroups as listGroupsOp,
  listProjects as listProjectsOp,
  removeGroupMembers as removeGroupMembersOp,
  removeProjectAgent as removeProjectAgentOp,
  updateGroup as updateGroupOp,
  updateSpace as updateSpaceOp,
} from "./client/org.ts";
import {
  createExpert as createExpertOp,
  deleteExperts as deleteExpertsOp,
  getExpertVersion as getExpertVersionOp,
  listExpertVersions as listExpertVersionsOp,
  patchExpert as patchExpertOp,
  restoreExpert as restoreExpertOp,
  type DeleteExpertsParams,
  type GetExpertVersionParams,
  type ListExpertVersionsParams,
} from "./client/experts.ts";
import {
  createResident as createResidentOp,
  deleteResidents as deleteResidentsOp,
  getResident as getResidentOp,
  getResidentVersion as getResidentVersionOp,
  listResidentSessions as listResidentSessionsOp,
  listResidentVersions as listResidentVersionsOp,
  listResidents as listResidentsOp,
  restoreResident as restoreResidentOp,
  startResident as startResidentOp,
  stopResident as stopResidentOp,
  updateResident as updateResidentOp,
  type GetResidentVersionParams,
  type ListResidentVersionsParams,
  type ListResidentsParams,
  type StartResidentParams,
} from "./client/residents.ts";
import {
  createEventSource as createEventSourceOp,
  createSkill as createSkillOp,
  deleteEventSources as deleteEventSourcesOp,
  getEventSource as getEventSourceOp,
  getSkill as getSkillOp,
  importSkills as importSkillsOp,
  listEventSources as listEventSourcesOp,
  listEvents as listEventsOp,
  listSkills as listSkillsOp,
  patchEventSource as patchEventSourceOp,
  previewSkillImport as previewSkillImportOp,
  proposeSkillVersion as proposeSkillVersionOp,
  type CreateEventSourceParams,
  type CreateSkillParams,
  type ImportSkillsParams,
  type ListEventsParams,
  type ListSkillsParams,
  type ProposeSkillVersionParams,
} from "./client/skills-triggers.ts";
import {
  appendVfsComment as appendVfsCommentOp,
  commitVfsChanges as commitVfsChangesOp,
  downloadVfsFiles as downloadVfsFilesOp,
  ensureVfsFileIdentity as ensureVfsFileIdentityOp,
  fetchKbSyncSnapshot as fetchKbSyncSnapshotOp,
  fetchVfsChanges as fetchVfsChangesOp,
  fetchVfsContent as fetchVfsContentOp,
  getKbManifest as getKbManifestOp,
  listVfsComments as listVfsCommentsOp,
  listVfsFileVersions as listVfsFileVersionsOp,
  listVfsVersionedFiles as listVfsVersionedFilesOp,
  readVfsFileVersion as readVfsFileVersionOp,
  resolveVfsFileIdentity as resolveVfsFileIdentityOp,
  uploadVfsFile as uploadVfsFileOp,
} from "./client/vfs-kb.ts";
import {
  isRecord,
  type CosmosAgent,
  type CosmosAgentsListResult,
  type CosmosArtifactUploadInit,
  type CosmosCloudEnvironment,
  type CosmosCreateExpertParams,
  type CosmosCreateResidentParams,
  type CosmosDeleteExpertsResult,
  type CosmosDeleteResidentsParams,
  type CosmosDeleteResidentsResult,
  type CosmosEventSource,
  type CosmosEventSourcePatch,
  type CosmosExpert,
  type CosmosExpertPatch,
  type CosmosExpertVersion,
  type CosmosExpertsListResult,
  type CosmosExpertsWithUsageResult,
  type CosmosGetMessagesResult,
  type CosmosHostedArtifact,
  type CosmosKbManifest,
  type CosmosKbSnapshot,
  type CosmosListEventsResult,
  type CosmosListModelsResult,
  type CosmosListResidentSessionsResult,
  type CosmosListResidentsResult,
  type CosmosListSpacesResult,
  type CosmosModelInfo,
  type CosmosPinnedSession,
  type CosmosPoolDaemon,
  type CosmosResident,
  type CosmosResidentVersion,
  type CosmosRoutingTarget,
  type CosmosSkill,
  type CosmosSkillDetail,
  type CosmosSkillImportPreview,
  type CosmosSkillImportResult,
  type CosmosSkillVersion,
  type CosmosSpace,
  type CosmosStandaloneAgentParams,
  type CosmosStartResidentResult,
  type CosmosStopResidentResult,
  type CosmosUpdateResidentParams,
  type CosmosVfsCommentEvent,
  type CosmosVfsCommitResult,
  type CosmosVfsDownloadedFile,
  type CosmosVfsFetchChangesResult,
  type CosmosVfsFileContent,
  type CosmosVfsFileIdentity,
  type CosmosVfsFileVersion,
  type CosmosVfsReadVersionResult,
  type CosmosVfsResolvedIdentity,
  type CosmosVfsUploadResult,
  type CosmosVfsVersionedFile,
  type CosmosWebhook,
  type CosmosWebhookSetupInstructions,
  type CosmosWorkflow,
  type CreateWebhookParams,
  type CreateWebhookResult,
  type CreateWorkflowParams,
  type DeleteWebhooksParams,
  type DeleteWebhooksResult,
  type DeleteWorkflowsParams,
  type DeleteWorkflowsResult,
  type GetWebhookSetupInstructionsParams,
  type InvokeIntegrationActionParams,
  type InvokeIntegrationActionResult,
  type ListIntegrationsResult,
  type ListSlackChannelsParams,
  type ListSlackChannelsResult,
  type ListWebhooksResult,
  type ListWorkflowsParams,
  type ListWorkflowsResult,
  type SetWebhookSecretParams,
  type CloseTunnelParams,
  type CosmosBaseImage,
  type CosmosBaseImageBuild,
  type CosmosBaseImageVersion,
  type CosmosDaemonPool,
  type CosmosEnvironmentOperation,
  type CosmosPrivateNetwork,
  type CosmosPrivateNetworkInstallTokenMeta,
  type CosmosPrivateNetworkInstallTokenSecret,
  type CosmosPrivateNetworkMutationAck,
  type CosmosPrivateNetworkPolicy,
  type CosmosPrivateNetworkReplica,
  type CosmosPrivateNetworkRoute,
  type CosmosTunnel,
  type CreateBaseImageParams,
  type CreatePoolParams,
  type CreatePrivateNetworkFederationRuleParams,
  type CreatePrivateNetworkFederationRuleResult,
  type CreatePrivateNetworkParams,
  type CreatePrivateNetworkResult,
  type DeletePrivateNetworkFederationRuleParams,
  type DuplicateBaseImageParams,
  type GetBaseImageVersionParams,
  type GetPrivateNetworkResult,
  type GrantPrivateNetworkRouteParams,
  type ListBaseImageBuildsParams,
  type ListBaseImageVersionsParams,
  type ListPrivateNetworkActivityParams,
  type ListPrivateNetworkActivityResult,
  type ListPrivateNetworksParams,
  type OpenTunnelParams,
  type PrivateNetworkCertFingerprintParams,
  type RebuildBaseImageParams,
  type RebuildBaseImageResult,
  type RegisterPrivateNetworkCaParams,
  type RevokePrivateNetworkInstallTokenParams,
  type SetPrivateNetworkDefaultGrantsParams,
  type SetPrivateNetworkSourceCidrsParams,
  type StartCreateBaseImageParams,
  type StartCreateBaseImageResult,
  type StartEnvironmentOperationResult,
  type StartRebuildBaseImageParams,
  type StartReconcileBaseImageRepositoriesParams,
  type StartRefreshBaseImageParams,
  type StartUpdateEnvironmentSnapshotParams,
  type UpdateBaseImageParams,
  type UpdateEnvironmentSnapshotParams,
  type UpdateEnvironmentSnapshotResult,
  type UpdatePoolParams,
  type UpdatePrivateNetworkParams,
  type UpdateWebhookParams,
  type UpdateWorkflowParams,
  type AddGroupMembersResult,
  type CosmosGroup,
  type CosmosProject,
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
} from "./types.ts";

export {
  CosmosApiError,
  normalizeAgentStatus,
  normalizeExecutionEnvironment,
  normalizeScope,
  parseAgent,
  parseExpert,
  parseMessage,
  parseModelInfo,
  parseResident,
  parseResidentSession,
  parseSpace,
  sanitizeCosmosErrorMessage,
  sanitizeErrorSnippet,
  shouldSuppressErrorBody,
  stripControlChars,
  type CosmosApiErrorInit,
  type CosmosPostOptions,
  type CosmosPostRawOptions,
  type CosmosRawResponse,
  type CosmosTransport,
};

export interface CosmosClientOptions {
  credentials: AugmentCredentials;
  fetchImpl?: typeof globalThis.fetch;
  requestTimeoutMs?: number;
  userAgent?: string;
  sessionId?: string;
  retryBaseDelayMs?: number;
}

export interface ListExpertsParams {
  includeDeleted?: boolean;
  spaceId?: string;
  pageToken?: string;
  signal?: AbortSignal;
}

export interface ListExpertsWithUsageParams {
  maxPerSection?: number;
  spaceId?: string;
  signal?: AbortSignal;
}

export interface CreateAgentFromExpertParams {
  expertId: string;
  agentName?: string;
  initialMessage?: string;
  idempotencyKey?: string;
  spaceId?: string;
  routingTarget?: CosmosRoutingTarget;
  signal?: AbortSignal;
}

export interface ListAgentsParams {
  limit?: number;
  parentAgentId?: string;
  includeOlacShared?: boolean;
  spaceId?: string;
  searchQuery?: string;
  includeArchived?: boolean;
  expertId?: string;
  createdAfter?: string;
  createdBefore?: string;
  includeShared?: boolean;
  pageToken?: string;
  signal?: AbortSignal;
}

export interface GetMessagesParams {
  agentId: string;
  limit?: number;
  signal?: AbortSignal;
}

export interface SendMessageParams {
  agentId: string;
  message: string;
  signal?: AbortSignal;
}

export interface UpdateSessionConfigParams {
  agentId: string;
  model: string;
  signal?: AbortSignal;
}

export type FetchVfsChangesParams = Parameters<typeof fetchVfsChangesOp>[1];
export type FetchVfsContentParams = Parameters<typeof fetchVfsContentOp>[1];
export type ListVfsVersionedFilesParams = Parameters<typeof listVfsVersionedFilesOp>[1];
export type ListVfsFileVersionsParams = Parameters<typeof listVfsFileVersionsOp>[1];
export type ReadVfsFileVersionParams = Parameters<typeof readVfsFileVersionOp>[1];
export type CommitVfsChangesParams = Parameters<typeof commitVfsChangesOp>[1];
export type EnsureVfsFileIdentityParams = Parameters<typeof ensureVfsFileIdentityOp>[1];
export type ResolveVfsFileIdentityParams = Parameters<typeof resolveVfsFileIdentityOp>[1];
export type ListVfsCommentsParams = Parameters<typeof listVfsCommentsOp>[1];
export type AppendVfsCommentParams = Parameters<typeof appendVfsCommentOp>[1];
export type DownloadVfsFilesParams = Parameters<typeof downloadVfsFilesOp>[1];
export type UploadVfsFileParams = Parameters<typeof uploadVfsFileOp>[1];
export type KbRequestOptions = Parameters<typeof getKbManifestOp>[1];

export type {
  CosmosEnvironmentRef,
  CosmosKbManifest,
  CosmosKbSnapshot,
  CosmosVfsCommentEvent,
  CosmosVfsCommitResult,
  CosmosVfsDownloadedFile,
  CosmosVfsFetchChangesResult,
  CosmosVfsFileContent,
  CosmosVfsFileIdentity,
  CosmosVfsFileVersion,
  CosmosVfsReadVersionResult,
  CosmosVfsResolvedIdentity,
  CosmosVfsUploadResult,
  CosmosVfsVersionedFile,
  CreateArtifactUploadParams,
  CreateEventSourceParams,
  CreateSkillParams,
  DeleteExpertsParams,
  FinalizeHostedArtifactParams,
  GetExpertVersionParams,
  GetResidentVersionParams,
  ImportSkillsParams,
  ListCloudEnvironmentsParams,
  ListEventsParams,
  ListExpertVersionsParams,
  ListResidentVersionsParams,
  ListResidentsParams,
  ListSkillsParams,
  ListWorkerSessionsOptions,
  ProposeSkillVersionParams,
  RefreshGitCredentialsParams,
  RequestSessionMcpServerParams,
  StartResidentParams,
  UpdateSessionTagParams,
};

const utf8Decoder = new TextDecoder();

export class CosmosClient {
  private readonly credentials: AugmentCredentials;
  private readonly tenantOrigin: string;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly requestTimeoutMs: number;
  private readonly userAgent: string;
  private readonly sessionId: string;
  private readonly retryBaseDelayMs: number;

  constructor(options: CosmosClientOptions) {
    this.tenantOrigin = validateTenantUrl(options.credentials.tenantURL);
    this.credentials = options.credentials;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    this.userAgent = options.userAgent ?? AUGMENT_USER_AGENT;
    this.sessionId = options.sessionId ?? randomUUID();
    this.retryBaseDelayMs = options.retryBaseDelayMs ?? DEFAULT_RETRY_BASE_DELAY_MS;
  }

  // Package-internal transport delegate for cosmos/client/*.ts without exposing credentials.
  getTransport(): CosmosTransport {
    return {
      postJson: (endpoint, body, opts) => this.post(endpoint, body, opts),
      postUnknown: (endpoint, body, opts) => this.postUnknown(endpoint, body, opts),
      postRaw: (endpoint, body, opts) => this.postRaw(endpoint, body, opts),
    };
  }

  private async postRaw(
    endpoint: string,
    body: string | Uint8Array | ReadableStream<Uint8Array>,
    opts: CosmosPostRawOptions,
  ): Promise<CosmosRawResponse> {
    if (body instanceof ReadableStream && opts.maxRetries > 0) {
      throw makeInputError("Cosmos request blocked: ReadableStream body cannot be retried.", endpoint);
    }
    const origin = validateTenantUrl(this.credentials.tenantURL);
    if (origin !== this.tenantOrigin) {
      throw new CosmosApiError({
        message: "Cosmos request blocked: tenant origin changed.",
        status: 0,
        code: "INVALID_ORIGIN",
        retryable: false,
        endpoint,
        notDispatched: true,
      });
    }
    let parsedUrl: URL | undefined;
    if (endpoint.startsWith("/")) {
      try {
        parsedUrl = new URL(endpoint, origin);
      } catch {
        parsedUrl = undefined;
      }
    }
    if (!parsedUrl || parsedUrl.origin !== origin || parsedUrl.pathname !== endpoint || parsedUrl.search || parsedUrl.hash) {
      throw new CosmosApiError({
        message: "Cosmos request blocked: invalid request endpoint.",
        status: 0,
        code: "INVALID_ORIGIN",
        retryable: false,
        endpoint,
        notDispatched: true,
      });
    }
    const url = parsedUrl.toString();
    const effectiveTimeoutMs = opts.timeoutMs ?? this.requestTimeoutMs;
    const suppressErrorBody = shouldSuppressErrorBody(endpoint);
    const maxResponseBytes = opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    const requestBody: BodyInit =
      body instanceof Uint8Array
        ? new Uint8Array(body)
        : body;

    for (let attempt = 0; ; attempt++) {
      if (opts.signal?.aborted) throw makeAbortedError(endpoint);
      if (attempt > 0) {
        try {
          await delay(this.retryBaseDelayMs * 2 ** (attempt - 1), undefined, { signal: opts.signal });
        } catch {
          throw makeAbortedError(endpoint);
        }
      }
      const timeoutSignal = AbortSignal.timeout(effectiveTimeoutMs);
      const signal = opts.signal ? AbortSignal.any([opts.signal, timeoutSignal]) : timeoutSignal;
      const headers: Record<string, string> = {
        Authorization: `Bearer ${this.credentials.accessToken}`,
        "Content-Type": opts.contentType ?? "application/json",
        "User-Agent": this.userAgent,
        "x-request-id": randomUUID(),
        "x-request-session-id": this.sessionId,
      };
      if (opts.accept) headers.Accept = opts.accept;
      const init: RequestInit & { duplex?: "half" } = {
        method: "POST",
        redirect: "error",
        signal,
        headers,
        body: requestBody,
      };
      if (opts.duplex) init.duplex = opts.duplex;

      let response: Response;
      let rawErrorText = "";
      let responseBytes: Uint8Array = new Uint8Array(0);
      try {
        response = await this.fetchImpl(url, init);
        if (!response.ok && !suppressErrorBody) {
          // Preserve the actual HTTP status if the error body fails to read or exceeds cap (unless caller aborted).
          const errorBytes = await readResponseBytesCapped(
            response,
            DEFAULT_MAX_ERROR_BODY_BYTES,
            endpoint,
            opts.signal,
          ).catch(() => {
            if (opts.signal?.aborted) throw makeAbortedError(endpoint);
            return new Uint8Array(0);
          });
          rawErrorText = errorBytes.byteLength > 0 ? utf8Decoder.decode(errorBytes) : "";
        }
        if (!response.ok && suppressErrorBody) {
          // Error bodies may echo capability URLs, env-var values, or trigger/event secrets; discard without logging.
          void response.body?.cancel().catch(() => {});
        }
        if (response.ok) {
          if (opts.discardResponseBody) {
            void response.body?.cancel().catch(() => {});
          } else {
            responseBytes = await readResponseBytesCapped(response, maxResponseBytes, endpoint, opts.signal);
          }
        }
      } catch (err) {
        if (err instanceof CosmosApiError) throw err;
        if (opts.signal?.aborted) throw makeAbortedError(endpoint);
        const detail = err instanceof Error ? sanitizeErrorSnippet(err.message, this.credentials.accessToken) : "network error";
        const isTimeout = timeoutSignal.aborted;
        const transportErr = new CosmosApiError({
          message: isTimeout
            ? `Cosmos request timed out after ${effectiveTimeoutMs}ms (${endpoint}).`
            : `Cosmos network error (${endpoint}): ${detail}`,
          status: 0,
          code: isTimeout ? "TIMEOUT" : "NETWORK_ERROR",
          retryable: true,
          endpoint,
        });
        if (attempt < opts.maxRetries) continue;
        throw transportErr;
      }

      if (!response.ok) {
        const info = classifyHttpStatus(response.status);
        const rewrite = opts.errorRewrite;
        let message: string;
        let remoteDetail: string | undefined;
        if (rewrite && response.status === rewrite.status && rewrite.pattern.test(rawErrorText)) {
          message = rewrite.message;
        } else {
          const snippet = suppressErrorBody
            ? ""
            : sanitizeErrorSnippet(rawErrorText, this.credentials.accessToken);
          message = `Cosmos HTTP ${response.status} (${endpoint}): ${info.hint}`;
          remoteDetail = snippet || undefined;
        }
        const httpErr = new CosmosApiError({
          message,
          remoteDetail,
          status: response.status,
          code: info.code,
          retryable: info.retryable,
          endpoint,
          fromServer: true,
        });
        if (info.retryable && attempt < opts.maxRetries) continue;
        throw httpErr;
      }

      const contentType = response.headers.get("content-type") ?? "";
      return { status: response.status, contentType, bytes: responseBytes };
    }
  }

  private async postUnknownWithStatus(
    endpoint: string,
    body: JsonRecord,
    opts: CosmosPostOptions = { maxRetries: 0 },
  ): Promise<{ status: number; value: unknown }> {
    const raw = await this.postRaw(endpoint, JSON.stringify(body), {
      maxRetries: opts.maxRetries,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
      maxResponseBytes: opts.maxResponseBytes,
      errorRewrite: opts.errorRewrite,
    });
    const rawText = utf8Decoder.decode(raw.bytes);
    if (rawText.trim().length === 0) {
      if (opts.allowEmptyBody) return { status: raw.status, value: {} };
      throw makeInvalidResponseError(`Cosmos returned an empty response (${endpoint}).`, raw.status, endpoint);
    }
    try {
      return { status: raw.status, value: JSON.parse(rawText) as unknown };
    } catch {
      throw new CosmosApiError({
        message: `Cosmos returned invalid JSON (${endpoint}).`,
        status: raw.status,
        code: "INVALID_JSON",
        retryable: false,
        endpoint,
      });
    }
  }

  private async postUnknown(
    endpoint: string,
    body: JsonRecord,
    opts: CosmosPostOptions = { maxRetries: 0 },
  ): Promise<unknown> {
    return (await this.postUnknownWithStatus(endpoint, body, opts)).value;
  }

  private async post(
    endpoint: string,
    body: JsonRecord,
    opts: CosmosPostOptions,
  ): Promise<JsonRecord> {
    const { status, value } = await this.postUnknownWithStatus(endpoint, body, opts);
    if (!isRecord(value)) {
      throw makeInvalidResponseError(
        `Cosmos returned a non-object JSON response (${endpoint}).`,
        status,
        endpoint,
      );
    }
    return value;
  }

  async listSpaces(signal?: AbortSignal): Promise<CosmosListSpacesResult> {
    try {
      const data = await this.post("/cloud-spaces/spaces/list", {}, { maxRetries: MAX_READ_RETRIES, signal });
      return { spaces: Array.isArray(data.spaces) ? data.spaces.map(parseSpace) : [] };
    } catch (err) {
      if (isOptionalUnavailable(err)) return { spaces: [], unavailable: true };
      throw err;
    }
  }

  async getSpace(spaceId: string, signal?: AbortSignal): Promise<CosmosSpace> {
    const endpoint = "/cloud-spaces/spaces/get";
    const data = await this.post(endpoint, { space_id: spaceId }, { maxRetries: MAX_READ_RETRIES, signal });
    return parseSpace(requireEntityRecord(data.space, "space_id", spaceId, "space", endpoint));
  }

  async listExperts(params: ListExpertsParams = {}): Promise<CosmosExpertsListResult> {
    const body: JsonRecord = {};
    if (params.includeDeleted !== undefined) body.include_deleted = params.includeDeleted;
    if (params.spaceId) body.space_id = params.spaceId;
    if (params.pageToken) body.page_token = params.pageToken;
    const data = await this.post("/cloud-experts/experts/list", body, { maxRetries: MAX_READ_RETRIES, signal: params.signal });
    return {
      experts: Array.isArray(data.experts) ? data.experts.map(parseExpert) : [],
      nextPageToken: asString(data.next_page_token),
      totalCount: asNumber(data.total_count),
    };
  }

  async listExpertsWithUsage(params: ListExpertsWithUsageParams = {}): Promise<CosmosExpertsWithUsageResult> {
    const body: JsonRecord = {};
    if (params.maxPerSection !== undefined) body.max_per_section = params.maxPerSection;
    if (params.spaceId) body.space_id = params.spaceId;
    const data = await this.post("/cloud-experts/experts/list-with-usage", body, {
      maxRetries: MAX_READ_RETRIES,
      signal: params.signal,
    });
    return {
      recentlyUsed: parseUsageSection(data.recently_used),
      popular: parseUsageSection(data.popular),
      other: parseUsageSection(data.other),
    };
  }

  async getExpert(expertId: string, signal?: AbortSignal): Promise<CosmosExpert> {
    const endpoint = "/cloud-experts/experts/get";
    const data = await this.post(endpoint, { expert_id: expertId }, { maxRetries: MAX_READ_RETRIES, signal });
    return parseExpert(requireEntityRecord(data.expert, "expert_id", expertId, "expert", endpoint));
  }

  // Always sends send_initial_messages: false and reuses the same idempotency_key across retries.
  async createAgentFromExpert(params: CreateAgentFromExpertParams): Promise<{ agentId: string; agentName: string }> {
    const body: JsonRecord = {
      expert_id: params.expertId,
      idempotency_key: params.idempotencyKey ?? randomUUID(),
      send_initial_messages: false,
    };
    if (params.agentName) body.agent_name = params.agentName;
    if (params.initialMessage) body.initial_message = params.initialMessage;
    if (params.spaceId) body.space_id = params.spaceId;
    if (params.routingTarget) body.routing_target = serializeRoutingTarget(params.routingTarget);
    const data = await this.post("/cloud-experts/experts/create-agent", body, {
      maxRetries: MAX_READ_RETRIES,
      signal: params.signal,
    });
    const agent = isRecord(data.agent) ? data.agent : undefined;
    const agentId = agent ? asString(agent.agent_id) : undefined;
    if (!agentId) {
      throw makeInvalidResponseError(
        "Cosmos create-agent response omitted agent_id.",
        502,
        "/cloud-experts/experts/create-agent",
      );
    }
    return {
      agentId,
      agentName: asString(agent?.agent_name) ?? "",
    };
  }

  async listAgents(params: ListAgentsParams = {}): Promise<CosmosAgentsListResult> {
    const body: JsonRecord = {};
    if (params.limit !== undefined) body.limit = params.limit;
    if (params.parentAgentId) body.parent_agent_id = params.parentAgentId;
    if (params.includeOlacShared !== undefined) body.include_olac_shared = params.includeOlacShared;
    if (params.spaceId) body.space_id = params.spaceId;
    if (params.searchQuery) body.search_query = params.searchQuery;
    if (params.includeArchived !== undefined) body.include_archived = params.includeArchived;
    if (params.expertId) body.expert_id = params.expertId;
    if (params.createdAfter) body.created_after = params.createdAfter;
    if (params.createdBefore) body.created_before = params.createdBefore;
    if (params.includeShared !== undefined) body.include_shared = params.includeShared;
    if (params.pageToken) body.page_token = params.pageToken;
    const data = await this.post("/cloud-agents/agents/list", body, { maxRetries: MAX_READ_RETRIES, signal: params.signal });
    return {
      agents: Array.isArray(data.agents) ? data.agents.map(parseAgent) : [],
      hasMore: data.has_more === true,
      nextPageToken: asString(data.next_page_token),
    };
  }

  async getAgent(agentId: string, signal?: AbortSignal): Promise<CosmosAgent> {
    const endpoint = "/cloud-agents/agents/get";
    const data = await this.post(endpoint, { agent_id: agentId }, { maxRetries: MAX_READ_RETRIES, signal });
    return parseAgent(requireEntityRecord(data.agent, "agent_id", agentId, "agent", endpoint));
  }

  async getMessages(params: GetMessagesParams): Promise<CosmosGetMessagesResult> {
    const body: JsonRecord = {
      agent_id: params.agentId,
      include_replay_fidelity: true,
    };
    if (params.limit !== undefined) body.limit = params.limit;
    const data = await this.post("/cloud-agents/agents/get-messages", body, {
      maxRetries: MAX_READ_RETRIES,
      signal: params.signal,
    });
    return {
      messages: Array.isArray(data.messages) ? data.messages.map(parseMessage) : [],
      hasNext: data.has_next === true,
      hasNewer: data.has_newer === true,
      firstMessageId: asString(data.first_message_id),
      lastMessageId: asString(data.last_message_id),
      agentStatus: data.agent_status === undefined ? undefined : normalizeAgentStatus(data.agent_status),
      queuePaused: typeof data.queue_paused === "boolean" ? data.queue_paused : undefined,
      oldestTimestamp: asString(data.oldest_timestamp),
      newestTimestamp: asString(data.newest_timestamp),
    };
  }

  async batchGetMessageCounts(agentIds: readonly string[], signal?: AbortSignal): Promise<Record<string, number>> {
    if (agentIds.length === 0) return {};
    const data = await this.post(
      "/cloud-agents/agents/batch-get-message-counts",
      { agent_ids: [...agentIds] },
      { maxRetries: MAX_READ_RETRIES, signal },
    );
    const out: Record<string, number> = {};
    if (!isRecord(data.counts_by_agent_id)) return out;
    for (const [key, value] of Object.entries(data.counts_by_agent_id)) {
      if (typeof value === "number" && Number.isFinite(value)) out[key] = value;
    }
    return out;
  }

  // Non-idempotent mutation: zero automatic retries.
  async sendMessage(params: SendMessageParams): Promise<void> {
    await this.post(
      "/cloud-agents/agents/send-message",
      { agent_id: params.agentId, message: params.message },
      { maxRetries: 0, signal: params.signal, allowEmptyBody: true },
    );
  }

  async getModels(signal?: AbortSignal): Promise<CosmosListModelsResult> {
    const data = await this.post("/get-models", {}, { maxRetries: MAX_READ_RETRIES, signal });
    const defaultModel = asString(data.default_model) ?? "";
    const byId = new Map<string, CosmosModelInfo>();

    const featureFlags = isRecord(data.feature_flags) ? data.feature_flags : undefined;
    const rawRegistry = featureFlags?.model_info_registry ?? featureFlags?.modelInfoRegistry;
    let parsedRegistry: Record<string, unknown> | undefined;
    if (typeof rawRegistry === "string" && rawRegistry.trim().length > 0) {
      try {
        const candidate: unknown = JSON.parse(rawRegistry);
        if (isRecord(candidate)) parsedRegistry = candidate;
      } catch {
        parsedRegistry = undefined;
      }
    }
    if (isRecord(rawRegistry)) {
      parsedRegistry = rawRegistry;
    }
    if (parsedRegistry) {
      try {
        const parsed = parseModelRegistry(parsedRegistry, this.tenantOrigin);
        for (const model of parsed.models) {
          const rawEntry = parsedRegistry[model.id];
          const shortName = isRecord(rawEntry) ? asString(rawEntry.shortName) : undefined;
          const effortLevels = model.thinking ? [...model.thinking.efforts] : undefined;
          const defaultEffortLevel = model.thinking?.defaultLevel;
          byId.set(model.id, {
            id: model.id,
            displayName: model.name,
            ...(shortName ? { shortName } : {}),
            ...(effortLevels && effortLevels.length > 0 ? { effortLevels } : {}),
            ...(defaultEffortLevel ? { defaultEffortLevel } : {}),
          });
        }
      } catch {
        // Fall through to data.models[] when registry metadata cannot be parsed.
      }
    }

    if (Array.isArray(data.models)) {
      for (const item of data.models) {
        const info = parseModelInfo(item);
        if (!info || byId.has(info.id)) continue;
        byId.set(info.id, info);
      }
    }

    return { defaultModel, models: [...byId.values()] };
  }

  // Non-idempotent mutation: zero automatic retries.
  async updateSessionConfig(params: UpdateSessionConfigParams): Promise<void> {
    const endpoint = "/cloud-agents/agents/update-session-config";
    const rawAgentId = typeof params.agentId === "string" ? params.agentId : "";
    const agentId = rawAgentId.trim();
    if (agentId.length === 0 || SINGLE_LINE_DISALLOWED_RE.test(rawAgentId)) {
      throw makeInputError("Invalid agentId: must be non-empty single-line text.", endpoint);
    }
    const rawModel = typeof params.model === "string" ? params.model : "";
    const model = rawModel.trim();
    if (model.length === 0 || SINGLE_LINE_DISALLOWED_RE.test(rawModel)) {
      throw makeInputError("Invalid model: must be non-empty single-line text.", endpoint);
    }
    await this.post(
      endpoint,
      { agent_id: agentId, session_config: { model } },
      { maxRetries: 0, signal: params.signal, allowEmptyBody: true },
    );
  }

  listResidents(params: ListResidentsParams = {}): Promise<CosmosListResidentsResult> {
    return listResidentsOp(this.getTransport(), params);
  }

  getResident(residentId: string, signal?: AbortSignal): Promise<CosmosResident> {
    return getResidentOp(this.getTransport(), residentId, signal);
  }

  listResidentSessions(residentId: string, signal?: AbortSignal): Promise<CosmosListResidentSessionsResult> {
    return listResidentSessionsOp(this.getTransport(), residentId, signal);
  }

  startResident(params: StartResidentParams): Promise<CosmosStartResidentResult> {
    return startResidentOp(this.getTransport(), params);
  }

  stopResident(residentId: string, signal?: AbortSignal): Promise<CosmosStopResidentResult> {
    return stopResidentOp(this.getTransport(), residentId, signal);
  }

  createResident(params: CosmosCreateResidentParams): Promise<CosmosResident> {
    return createResidentOp(this.getTransport(), params);
  }

  updateResident(params: CosmosUpdateResidentParams): Promise<CosmosResident> {
    return updateResidentOp(this.getTransport(), params);
  }

  deleteResidents(params: CosmosDeleteResidentsParams): Promise<CosmosDeleteResidentsResult> {
    return deleteResidentsOp(this.getTransport(), params);
  }

  restoreResident(residentId: string, signal?: AbortSignal): Promise<CosmosResident> {
    return restoreResidentOp(this.getTransport(), residentId, signal);
  }

  listResidentVersions(params: ListResidentVersionsParams): Promise<{ versions: CosmosResidentVersion[] }> {
    return listResidentVersionsOp(this.getTransport(), params);
  }

  getResidentVersion(params: GetResidentVersionParams): Promise<CosmosResidentVersion> {
    return getResidentVersionOp(this.getTransport(), params);
  }

  listWorkerSessions(
    parentAgentId: string,
    opts?: ListWorkerSessionsOptions,
  ): Promise<{ workers: CosmosAgent[]; truncated: boolean }> {
    return listWorkerSessionsOp(this.getTransport(), parentAgentId, opts);
  }

  renameAgent(agentId: string, newName: string, signal?: AbortSignal): Promise<CosmosAgent> {
    return renameAgentOp(this.getTransport(), agentId, newName, signal);
  }

  archiveAgent(agentId: string, signal?: AbortSignal): Promise<void> {
    return archiveAgentOp(this.getTransport(), agentId, signal);
  }

  unarchiveAgent(agentId: string, signal?: AbortSignal): Promise<void> {
    return unarchiveAgentOp(this.getTransport(), agentId, signal);
  }

  deleteAgent(agentId: string, signal?: AbortSignal): Promise<void> {
    return deleteAgentOp(this.getTransport(), agentId, signal);
  }

  pinSession(sessionId: string, signal?: AbortSignal): Promise<void> {
    return pinSessionOp(this.getTransport(), sessionId, signal);
  }

  unpinSession(sessionId: string, signal?: AbortSignal): Promise<void> {
    return unpinSessionOp(this.getTransport(), sessionId, signal);
  }

  getPinnedSessions(signal?: AbortSignal): Promise<{ pinned: CosmosPinnedSession[]; unavailable?: boolean }> {
    return getPinnedSessionsOp(this.getTransport(), signal);
  }

  listCloudEnvironments(
    params?: ListCloudEnvironmentsParams,
  ): Promise<{ environments: CosmosCloudEnvironment[]; unavailable?: boolean }> {
    return listCloudEnvironmentsOp(this.getTransport(), params);
  }

  getEnvironment(
    ref: CosmosEnvironmentRef,
    signal?: AbortSignal,
  ): Promise<GetEnvironmentResult> {
    return getEnvironmentOp(this.getTransport(), ref, signal);
  }

  listPoolDaemons(poolId: string, signal?: AbortSignal): Promise<{ daemons: CosmosPoolDaemon[] }> {
    return listPoolDaemonsOp(this.getTransport(), poolId, signal);
  }

  createStandaloneAgent(params: CosmosStandaloneAgentParams): Promise<CosmosAgent> {
    return createStandaloneAgentOp(this.getTransport(), params);
  }

  createArtifactUpload(params: CreateArtifactUploadParams): Promise<CosmosArtifactUploadInit> {
    return createArtifactUploadOp(this.getTransport(), params);
  }

  finalizeHostedArtifact(params: FinalizeHostedArtifactParams): Promise<CosmosHostedArtifact> {
    return finalizeHostedArtifactOp(this.getTransport(), params);
  }

  deleteHostedArtifact(idOrCanonicalUrl: string, signal?: AbortSignal): Promise<void> {
    return deleteHostedArtifactOp(this.getTransport(), idOrCanonicalUrl, signal);
  }

  createExpert(params: CosmosCreateExpertParams): Promise<CosmosExpert> {
    return createExpertOp(this.getTransport(), params);
  }

  deleteExperts(params: DeleteExpertsParams): Promise<CosmosDeleteExpertsResult> {
    return deleteExpertsOp(this.getTransport(), params);
  }

  restoreExpert(expertId: string, signal?: AbortSignal): Promise<CosmosExpert> {
    return restoreExpertOp(this.getTransport(), expertId, signal);
  }

  patchExpert(params: CosmosExpertPatch): Promise<CosmosExpert> {
    return patchExpertOp(this.getTransport(), params);
  }

  listExpertVersions(params: ListExpertVersionsParams): Promise<{ versions: CosmosExpertVersion[] }> {
    return listExpertVersionsOp(this.getTransport(), params);
  }

  getExpertVersion(params: GetExpertVersionParams): Promise<CosmosExpertVersion> {
    return getExpertVersionOp(this.getTransport(), params);
  }

  listSkills(params?: ListSkillsParams): Promise<{ skills: CosmosSkill[]; unavailable?: boolean }> {
    return listSkillsOp(this.getTransport(), params);
  }

  getSkill(skillId: string, signal?: AbortSignal): Promise<CosmosSkillDetail> {
    return getSkillOp(this.getTransport(), skillId, signal);
  }

  createSkill(params: CreateSkillParams): Promise<{ skill: CosmosSkill; version?: CosmosSkillVersion }> {
    return createSkillOp(this.getTransport(), params);
  }

  previewSkillImport(source: string, signal?: AbortSignal): Promise<CosmosSkillImportPreview> {
    return previewSkillImportOp(this.getTransport(), source, signal);
  }

  importSkills(params: ImportSkillsParams): Promise<CosmosSkillImportResult> {
    return importSkillsOp(this.getTransport(), params);
  }

  proposeSkillVersion(
    params: ProposeSkillVersionParams,
  ): Promise<{ skill: CosmosSkill; version?: CosmosSkillVersion }> {
    return proposeSkillVersionOp(this.getTransport(), params);
  }

  listEventSources(signal?: AbortSignal): Promise<{ eventSources: CosmosEventSource[]; unavailable?: boolean }> {
    return listEventSourcesOp(this.getTransport(), signal);
  }

  getEventSource(eventSourceId: string, signal?: AbortSignal): Promise<CosmosEventSource> {
    return getEventSourceOp(this.getTransport(), eventSourceId, signal);
  }

  createEventSource(params: CreateEventSourceParams): Promise<CosmosEventSource> {
    return createEventSourceOp(this.getTransport(), params);
  }

  patchEventSource(params: CosmosEventSourcePatch): Promise<CosmosEventSource> {
    return patchEventSourceOp(this.getTransport(), params);
  }

  deleteEventSources(
    eventSourceIds: readonly string[],
    signal?: AbortSignal,
  ): Promise<{ success: boolean; deletedIds: string[]; failedIds: string[] }> {
    return deleteEventSourcesOp(this.getTransport(), eventSourceIds, signal);
  }

  listEvents(params?: ListEventsParams): Promise<CosmosListEventsResult> {
    return listEventsOp(this.getTransport(), params);
  }

  updateSessionTag(params: UpdateSessionTagParams): Promise<CosmosAgent> {
    return updateSessionTagOp(this.getTransport(), params);
  }

  requestSessionMcpServer(params: RequestSessionMcpServerParams): Promise<{ status: string; requestId: string }> {
    return requestSessionMcpServerOp(this.getTransport(), params);
  }

  refreshGitCredentials(params: RefreshGitCredentialsParams): Promise<{ ok: true; requestId: string }> {
    return refreshGitCredentialsOp(this.getTransport(), params);
  }

  fetchVfsChanges(params: FetchVfsChangesParams): Promise<CosmosVfsFetchChangesResult> {
    return fetchVfsChangesOp(this.getTransport(), params);
  }

  fetchVfsContent(params: FetchVfsContentParams): Promise<{ files: CosmosVfsFileContent[] }> {
    return fetchVfsContentOp(this.getTransport(), params);
  }

  listVfsVersionedFiles(
    params: ListVfsVersionedFilesParams,
  ): Promise<{ files: CosmosVfsVersionedFile[]; nextPageToken?: string }> {
    return listVfsVersionedFilesOp(this.getTransport(), params);
  }

  listVfsFileVersions(
    params: ListVfsFileVersionsParams,
  ): Promise<{ versions: CosmosVfsFileVersion[]; nextPageToken?: string }> {
    return listVfsFileVersionsOp(this.getTransport(), params);
  }

  readVfsFileVersion(params: ReadVfsFileVersionParams): Promise<CosmosVfsReadVersionResult> {
    return readVfsFileVersionOp(this.getTransport(), params);
  }

  commitVfsChanges(params: CommitVfsChangesParams): Promise<CosmosVfsCommitResult> {
    return commitVfsChangesOp(this.getTransport(), params);
  }

  ensureVfsFileIdentity(params: EnsureVfsFileIdentityParams): Promise<CosmosVfsFileIdentity> {
    return ensureVfsFileIdentityOp(this.getTransport(), params);
  }

  resolveVfsFileIdentity(params: ResolveVfsFileIdentityParams): Promise<CosmosVfsResolvedIdentity> {
    return resolveVfsFileIdentityOp(this.getTransport(), params);
  }

  listVfsComments(
    params: ListVfsCommentsParams,
  ): Promise<{ events: CosmosVfsCommentEvent[]; nextPageToken?: string }> {
    return listVfsCommentsOp(this.getTransport(), params);
  }

  appendVfsComment(params: AppendVfsCommentParams): Promise<{ event: CosmosVfsCommentEvent }> {
    return appendVfsCommentOp(this.getTransport(), params);
  }

  downloadVfsFiles(params: DownloadVfsFilesParams): Promise<CosmosVfsDownloadedFile[]> {
    return downloadVfsFilesOp(this.getTransport(), params);
  }

  uploadVfsFile(params: UploadVfsFileParams): Promise<CosmosVfsUploadResult> {
    return uploadVfsFileOp(this.getTransport(), params);
  }

  getKbManifest(opts?: KbRequestOptions): Promise<CosmosKbManifest> {
    return getKbManifestOp(this.getTransport(), opts);
  }

  fetchKbSyncSnapshot(opts?: KbRequestOptions): Promise<CosmosKbSnapshot> {
    return fetchKbSyncSnapshotOp(this.getTransport(), opts);
  }

  listWorkflows(params?: ListWorkflowsParams): Promise<ListWorkflowsResult> {
    return listWorkflowsOp(this.getTransport(), params);
  }

  getWorkflow(workflowId: string, signal?: AbortSignal): Promise<CosmosWorkflow> {
    return getWorkflowOp(this.getTransport(), workflowId, signal);
  }

  createWorkflow(params: CreateWorkflowParams): Promise<CosmosWorkflow> {
    return createWorkflowOp(this.getTransport(), params);
  }

  updateWorkflow(params: UpdateWorkflowParams): Promise<CosmosWorkflow> {
    return updateWorkflowOp(this.getTransport(), params);
  }

  deleteWorkflows(params: DeleteWorkflowsParams): Promise<DeleteWorkflowsResult> {
    return deleteWorkflowsOp(this.getTransport(), params);
  }

  listWebhooks(signal?: AbortSignal): Promise<ListWebhooksResult> {
    return listWebhooksOp(this.getTransport(), signal);
  }

  getWebhook(webhookId: string, signal?: AbortSignal): Promise<CosmosWebhook> {
    return getWebhookOp(this.getTransport(), webhookId, signal);
  }

  getWebhookWithSetup(
    webhookId: string,
    signal?: AbortSignal,
  ): Promise<{ webhook: CosmosWebhook; setupInstructions: CosmosWebhookSetupInstructions }> {
    return getWebhookWithSetupOp(this.getTransport(), webhookId, signal);
  }

  createWebhook(params: CreateWebhookParams): Promise<CreateWebhookResult> {
    return createWebhookOp(this.getTransport(), params);
  }

  updateWebhook(params: UpdateWebhookParams): Promise<{ webhook: CosmosWebhook }> {
    return updateWebhookOp(this.getTransport(), params);
  }

  deleteWebhooks(params: DeleteWebhooksParams): Promise<DeleteWebhooksResult> {
    return deleteWebhooksOp(this.getTransport(), params);
  }

  setWebhookSecret(params: SetWebhookSecretParams): Promise<{ webhook: CosmosWebhook }> {
    return setWebhookSecretOp(this.getTransport(), params);
  }

  getWebhookSetupInstructions(params: GetWebhookSetupInstructionsParams): Promise<CosmosWebhookSetupInstructions> {
    return getWebhookSetupInstructionsOp(this.getTransport(), params);
  }

  listIntegrations(signal?: AbortSignal): Promise<ListIntegrationsResult> {
    return listIntegrationsOp(this.getTransport(), signal);
  }

  invokeIntegrationAction(params: InvokeIntegrationActionParams): Promise<InvokeIntegrationActionResult> {
    return invokeIntegrationActionOp(this.getTransport(), params);
  }

  listSlackChannels(params?: ListSlackChannelsParams): Promise<ListSlackChannelsResult> {
    return listSlackChannelsOp(this.getTransport(), params);
  }

  // --- Wave 5: Base Images, Pools, Operations, Tunnels & Private Networks ---

  createBaseImage(params: CreateBaseImageParams): Promise<CosmosBaseImage> {
    return createBaseImageOp(this.getTransport(), params);
  }

  startCreateBaseImage(params: StartCreateBaseImageParams): Promise<StartCreateBaseImageResult> {
    return startCreateBaseImageOp(this.getTransport(), params);
  }

  updateBaseImage(params: UpdateBaseImageParams): Promise<CosmosBaseImage> {
    return updateBaseImageOp(this.getTransport(), params);
  }

  deleteBaseImage(imageId: string, signal?: AbortSignal): Promise<void> {
    return deleteBaseImageOp(this.getTransport(), imageId, signal);
  }

  duplicateBaseImage(params: DuplicateBaseImageParams): Promise<CosmosBaseImage> {
    return duplicateBaseImageOp(this.getTransport(), params);
  }

  restoreBaseImage(imageId: string, signal?: AbortSignal): Promise<CosmosBaseImage> {
    return restoreBaseImageOp(this.getTransport(), imageId, signal);
  }

  rebuildBaseImage(params: RebuildBaseImageParams): Promise<RebuildBaseImageResult> {
    return rebuildBaseImageOp(this.getTransport(), params);
  }

  startRebuildBaseImage(params: StartRebuildBaseImageParams): Promise<StartEnvironmentOperationResult> {
    return startRebuildBaseImageOp(this.getTransport(), params);
  }

  refreshBaseImage(imageId: string, signal?: AbortSignal): Promise<void> {
    return refreshBaseImageOp(this.getTransport(), imageId, signal);
  }

  startRefreshBaseImage(params: StartRefreshBaseImageParams): Promise<StartEnvironmentOperationResult> {
    return startRefreshBaseImageOp(this.getTransport(), params);
  }

  updateEnvironmentSnapshot(
    params: UpdateEnvironmentSnapshotParams,
  ): Promise<UpdateEnvironmentSnapshotResult> {
    return updateEnvironmentSnapshotOp(this.getTransport(), params);
  }

  startUpdateEnvironmentSnapshot(
    params: StartUpdateEnvironmentSnapshotParams,
  ): Promise<StartEnvironmentOperationResult> {
    return startUpdateEnvironmentSnapshotOp(this.getTransport(), params);
  }

  startReconcileBaseImageRepositories(
    params: StartReconcileBaseImageRepositoriesParams,
  ): Promise<StartEnvironmentOperationResult> {
    return startReconcileBaseImageRepositoriesOp(this.getTransport(), params);
  }

  listBaseImageBuilds(params: ListBaseImageBuildsParams): Promise<{ builds: CosmosBaseImageBuild[] }> {
    return listBaseImageBuildsOp(this.getTransport(), params);
  }

  listBaseImageVersions(params: ListBaseImageVersionsParams): Promise<{ versions: CosmosBaseImageVersion[] }> {
    return listBaseImageVersionsOp(this.getTransport(), params);
  }

  getBaseImageVersion(params: GetBaseImageVersionParams): Promise<CosmosBaseImageVersion> {
    return getBaseImageVersionOp(this.getTransport(), params);
  }

  createPool(params: CreatePoolParams): Promise<CosmosDaemonPool> {
    return createPoolOp(this.getTransport(), params);
  }

  updatePool(params: UpdatePoolParams): Promise<CosmosDaemonPool> {
    return updatePoolOp(this.getTransport(), params);
  }

  deletePool(poolId: string, signal?: AbortSignal): Promise<void> {
    return deletePoolOp(this.getTransport(), poolId, signal);
  }

  getEnvironmentOperation(operationId: string, signal?: AbortSignal): Promise<CosmosEnvironmentOperation> {
    return getEnvironmentOperationOp(this.getTransport(), operationId, signal);
  }

  getActiveEnvironmentOperation(
    environmentId: string,
    signal?: AbortSignal,
  ): Promise<CosmosEnvironmentOperation | undefined> {
    return getActiveEnvironmentOperationOp(this.getTransport(), environmentId, signal);
  }

  cancelEnvironmentOperation(operationId: string, signal?: AbortSignal): Promise<CosmosEnvironmentOperation> {
    return cancelEnvironmentOperationOp(this.getTransport(), operationId, signal);
  }

  openTunnel(params: OpenTunnelParams): Promise<CosmosTunnel> {
    return openTunnelOp(this.getTransport(), params);
  }

  closeTunnel(params: CloseTunnelParams): Promise<{ tunnel?: CosmosTunnel }> {
    return closeTunnelOp(this.getTransport(), params);
  }

  listTunnels(agentId: string, signal?: AbortSignal): Promise<{ tunnels: CosmosTunnel[] }> {
    return listTunnelsOp(this.getTransport(), agentId, signal);
  }

  listPrivateNetworks(params?: ListPrivateNetworksParams): Promise<{ networks: CosmosPrivateNetwork[] }> {
    return listPrivateNetworksOp(this.getTransport(), params);
  }

  getPrivateNetwork(tunnelId: string, signal?: AbortSignal): Promise<GetPrivateNetworkResult> {
    return getPrivateNetworkOp(this.getTransport(), tunnelId, signal);
  }

  getPrivateNetworkPolicy(signal?: AbortSignal): Promise<CosmosPrivateNetworkPolicy> {
    return getPrivateNetworkPolicyOp(this.getTransport(), signal);
  }

  listPrivateNetworkReplicas(
    tunnelId: string,
    signal?: AbortSignal,
  ): Promise<{ replicas: CosmosPrivateNetworkReplica[] }> {
    return listPrivateNetworkReplicasOp(this.getTransport(), tunnelId, signal);
  }

  listPrivateNetworkActivity(
    params: ListPrivateNetworkActivityParams,
  ): Promise<ListPrivateNetworkActivityResult> {
    return listPrivateNetworkActivityOp(this.getTransport(), params);
  }

  listPrivateNetworkInstallTokens(
    tunnelId: string,
    signal?: AbortSignal,
  ): Promise<{ tokens: CosmosPrivateNetworkInstallTokenMeta[] }> {
    return listPrivateNetworkInstallTokensOp(this.getTransport(), tunnelId, signal);
  }

  listPrivateNetworkRoutes(
    tunnelId: string,
    signal?: AbortSignal,
  ): Promise<{ routes: CosmosPrivateNetworkRoute[] }> {
    return listPrivateNetworkRoutesOp(this.getTransport(), tunnelId, signal);
  }

  createPrivateNetwork(params: CreatePrivateNetworkParams): Promise<CreatePrivateNetworkResult> {
    return createPrivateNetworkOp(this.getTransport(), params);
  }

  updatePrivateNetwork(params: UpdatePrivateNetworkParams): Promise<{ network: CosmosPrivateNetwork }> {
    return updatePrivateNetworkOp(this.getTransport(), params);
  }

  archivePrivateNetwork(tunnelId: string, signal?: AbortSignal): Promise<{ network: CosmosPrivateNetwork }> {
    return archivePrivateNetworkOp(this.getTransport(), tunnelId, signal);
  }

  setPrivateNetworkSourceCidrs(
    params: SetPrivateNetworkSourceCidrsParams,
  ): Promise<{ network: CosmosPrivateNetwork }> {
    return setPrivateNetworkSourceCidrsOp(this.getTransport(), params);
  }

  revokePrivateNetworkInstallToken(
    params: RevokePrivateNetworkInstallTokenParams,
  ): Promise<CosmosPrivateNetworkMutationAck> {
    return revokePrivateNetworkInstallTokenOp(this.getTransport(), params);
  }

  registerPrivateNetworkCa(params: RegisterPrivateNetworkCaParams): Promise<CosmosPrivateNetworkMutationAck> {
    return registerPrivateNetworkCaOp(this.getTransport(), params);
  }

  approvePrivateNetworkCa(params: PrivateNetworkCertFingerprintParams): Promise<CosmosPrivateNetworkMutationAck> {
    return approvePrivateNetworkCaOp(this.getTransport(), params);
  }

  revokePrivateNetworkCa(params: PrivateNetworkCertFingerprintParams): Promise<CosmosPrivateNetworkMutationAck> {
    return revokePrivateNetworkCaOp(this.getTransport(), params);
  }

  revokePrivateNetworkServerCert(
    params: PrivateNetworkCertFingerprintParams,
  ): Promise<CosmosPrivateNetworkMutationAck> {
    return revokePrivateNetworkServerCertOp(this.getTransport(), params);
  }

  createPrivateNetworkFederationRule(
    params: CreatePrivateNetworkFederationRuleParams,
  ): Promise<CreatePrivateNetworkFederationRuleResult> {
    return createPrivateNetworkFederationRuleOp(this.getTransport(), params);
  }

  deletePrivateNetworkFederationRule(
    params: DeletePrivateNetworkFederationRuleParams,
  ): Promise<CosmosPrivateNetworkMutationAck> {
    return deletePrivateNetworkFederationRuleOp(this.getTransport(), params);
  }

  grantPrivateNetworkRoute(params: GrantPrivateNetworkRouteParams): Promise<CosmosPrivateNetworkMutationAck> {
    return grantPrivateNetworkRouteOp(this.getTransport(), params);
  }

  setPrivateNetworkDefaultGrants(
    params: SetPrivateNetworkDefaultGrantsParams,
  ): Promise<CosmosPrivateNetworkMutationAck> {
    return setPrivateNetworkDefaultGrantsOp(this.getTransport(), params);
  }

  createPrivateNetworkInstallToken(
    tunnelId: string,
    signal?: AbortSignal,
  ): Promise<CosmosPrivateNetworkInstallTokenSecret> {
    return createPrivateNetworkInstallTokenOp(this.getTransport(), tunnelId, signal);
  }

  createSpace(params: CreateSpaceParams): Promise<CosmosSpace> {
    return createSpaceOp(this.getTransport(), params);
  }

  updateSpace(params: UpdateSpaceParams): Promise<CosmosSpace> {
    return updateSpaceOp(this.getTransport(), params);
  }

  deleteSpace(spaceId: string, signal?: AbortSignal): Promise<DeleteSpaceResult> {
    return deleteSpaceOp(this.getTransport(), spaceId, signal);
  }

  listProjects(signal?: AbortSignal): Promise<ListProjectsResult> {
    return listProjectsOp(this.getTransport(), signal);
  }

  getProject(projectId: string, signal?: AbortSignal): Promise<CosmosProject> {
    return getProjectOp(this.getTransport(), projectId, signal);
  }

  createProject(params: CreateProjectParams): Promise<CosmosProject> {
    return createProjectOp(this.getTransport(), params);
  }

  deleteProject(projectId: string, signal?: AbortSignal): Promise<void> {
    return deleteProjectOp(this.getTransport(), projectId, signal);
  }

  addProjectAgent(params: ProjectAgentParams): Promise<CosmosProject> {
    return addProjectAgentOp(this.getTransport(), params);
  }

  removeProjectAgent(params: ProjectAgentParams): Promise<CosmosProject> {
    return removeProjectAgentOp(this.getTransport(), params);
  }

  listGroups(signal?: AbortSignal): Promise<ListGroupsResult> {
    return listGroupsOp(this.getTransport(), signal);
  }

  createGroup(params: CreateGroupParams): Promise<CosmosGroup> {
    return createGroupOp(this.getTransport(), params);
  }

  updateGroup(params: UpdateGroupParams): Promise<CosmosGroup> {
    return updateGroupOp(this.getTransport(), params);
  }

  deleteGroup(groupId: string, signal?: AbortSignal): Promise<void> {
    return deleteGroupOp(this.getTransport(), groupId, signal);
  }

  listGroupMembers(groupId: string, signal?: AbortSignal): Promise<ListGroupMembersResult> {
    return listGroupMembersOp(this.getTransport(), groupId, signal);
  }

  addGroupMembers(params: GroupMembersMutationParams): Promise<AddGroupMembersResult> {
    return addGroupMembersOp(this.getTransport(), params);
  }

  removeGroupMembers(params: GroupMembersMutationParams): Promise<RemoveGroupMembersResult> {
    return removeGroupMembersOp(this.getTransport(), params);
  }
}

export async function defaultCosmosClientFactory(
  ctx: { modelRegistry?: AugmentModelRegistryLike },
  settings: { requestTimeoutMs: number },
  sessionId: string,
): Promise<CosmosClient> {
  const credentials = await resolveAugmentCredentials(ctx.modelRegistry);
  return new CosmosClient({
    credentials,
    requestTimeoutMs: settings.requestTimeoutMs,
    sessionId,
  });
}
