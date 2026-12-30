/**
 * @module cosmos/types/env-net
 * Domain types and limits for Cloud Environments (Base Images, Pools, Operations),
 * Cloud Tunnels, and Private Networks.
 * Depends only on `./core.ts` (never imports client, tools, or UI modules).
 */

import type { CosmosCloneRepo, CosmosEnvVarUpsert, CosmosResourceVersion } from "./core.ts";

/** Default timeout in milliseconds for private-network control-plane requests. */
export const COSMOS_NETWORK_REQUEST_TIMEOUT_MS = 15_000;
/** Overall timeout in milliseconds for base-image build and snapshot operations (10 min). */
export const COSMOS_IMAGE_BUILD_TIMEOUT_MS = 600_000;
/** Maximum versions returned per base-image version list request. */
export const MAX_ENVIRONMENT_VERSIONS_LIMIT = 200;
/** Maximum build entries returned per base-image build list request. */
export const MAX_ENVIRONMENT_BUILDS = 200;
/** Maximum clone repositories configured on a base image. */
export const MAX_ENVIRONMENT_REPOS = 100;
/** Maximum tag key/value entries configured on a base image. */
export const MAX_ENVIRONMENT_TAGS = 64;
/** Maximum source CIDR entries configured on a private network. */
export const MAX_SOURCE_CIDRS = 128;
/** Maximum principal entries accepted in a private-network grant list. */
export const MAX_NETWORK_PRINCIPALS = 128;
/** Maximum CA certificate PEM payload size in bytes (64 KiB). */
export const MAX_NETWORK_PEM_BYTES = 64 * 1024;
/** Maximum JWKS JSON payload size in bytes (64 KiB). */
export const MAX_NETWORK_JWKS_BYTES = 64 * 1024;
/** Printable ASCII idempotency key (`!`-`~`, 1–128 chars, no whitespace). */
export const IDEMPOTENCY_KEY_RE = /^[!-~]{1,128}$/;

export type CosmosBaseImageVisibility = "tenant" | "user";

export interface CosmosBaseImageRepo extends CosmosCloneRepo {
  host?: string;
  project?: string;
}

export interface CosmosSandboxProvider {
  id: string;
  slug: string;
  displayName: string;
  description?: string;
  type: "system-managed" | "user-managed";
  enabled: boolean;
  createdByUserId?: string;
  createdAt?: string;
  updatedAt?: string;
  resourceVersion: string;
  deletedAt?: string;
  spaceIds: string[];
  allSpaces: boolean;
}

// Strict names-only projection: envVarNames ONLY, never values, never raw wire objects.
interface CosmosBaseImageMetadata {
  sandboxProviderId?: string;
  displayName: string;
  description?: string;
  visibility?: string;
  baseImage?: string;
  refreshEnabled?: boolean;
  envVarNames: string[];
  spaceId?: string;
  tags: Record<string, string>;
}

export interface CosmosBaseImageConfig extends CosmosBaseImageMetadata {
  repos: CosmosBaseImageRepo[];
}

export interface CosmosBaseImage extends CosmosBaseImageMetadata {
  imageId: string;
  sandboxProvider?: CosmosSandboxProvider;
  currentVersion?: string | number;
  status?: string;
  modalImageId?: string;
  resourceVersion?: string | number;
  repos?: CosmosBaseImageRepo[];
  createdAt?: string;
  updatedAt?: string;
  createdByUserName?: string;
}

export interface CosmosBaseImageBuild {
  imageId: string;
  version: string;
  gcpImageUrl?: string;
  upstreamDigest?: string;
  createdAt?: string;
  status?: string;
  errorMessage?: string;
  modalImageId?: string;
  updateScript?: string;
  hasUpdateScript: boolean;
}

export interface CosmosBaseImageVersion
  extends Omit<CosmosResourceVersion<CosmosBaseImageConfig, string | number>, "modifiedBy" | "changeType"> {
  modifiedBy: string;
  changeType: string;
}

export type CosmosEnvironmentOperationType = "build" | "refresh" | "reconcile" | "update" | "unknown";

export type CosmosEnvironmentOperationState =
  | "pending"
  | "running"
  | "cancel_requested"
  | "succeeded"
  | "failed"
  | "canceled"
  | "unknown";

export type CosmosEnvironmentOperationPhase =
  | "queued"
  | "preparing"
  | "building"
  | "promoting"
  | "unknown";

export interface CosmosEnvironmentOperationResult {
  modalImageId: string;
  version: string;
  resourceVersion: number;
}

export interface CosmosEnvironmentOperationError {
  code: number;
  message: string;
  retryable: boolean;
}

export interface CosmosEnvironmentOperation {
  operationId: string;
  environmentId: string;
  operationType: CosmosEnvironmentOperationType;
  state: CosmosEnvironmentOperationState;
  phase: CosmosEnvironmentOperationPhase;
  result?: CosmosEnvironmentOperationResult;
  error?: CosmosEnvironmentOperationError;
  createdAt?: string;
  updatedAt?: string;
}

export type CosmosPoolWorkspaceIsolation = "unspecified" | "isolated" | "shared";

export interface CosmosDaemonPool {
  id: string;
  displayName: string;
  description?: string;
  visibility?: string;
  daemonConnectorUserId?: string;
  daemonConnectorServiceAccountName?: string;
  spaceId?: string;
  workspaceIsolation: CosmosPoolWorkspaceIsolation;
  createdByUserId?: string;
  createdByUserName?: string;
  createdAt?: string;
  updatedAt?: string;
  resourceVersion?: string | number;
}

export interface BaseImageMutationFields {
  sandboxProviderId?: string;
  displayName?: string;
  description?: string;
  visibility?: CosmosBaseImageVisibility | number;
  baseImage?: string;
  refreshEnabled?: boolean;
  repos?: CosmosBaseImageRepo[];
  /** TUI-only secret env-var values; LLM tools must never supply this field. */
  envVarUpserts?: CosmosEnvVarUpsert[];
  /** Names-only deletion supported by both TUI and LLM via raw read-modify-write. */
  envVarDeletes?: string[];
  tags?: Record<string, string>;
  spaceId?: string;
  signal?: AbortSignal;
}

export interface CreateBaseImageParams extends Omit<BaseImageMutationFields, "displayName" | "envVarDeletes"> {
  displayName: string;
  timeoutMs?: number;
}

export interface StartCreateBaseImageParams extends CreateBaseImageParams {
  idempotencyKey?: string;
  registryCredentialName?: string;
}

export interface StartCreateBaseImageResult {
  environment: CosmosBaseImage;
  operation: CosmosEnvironmentOperation;
  idempotencyKey: string;
}

export interface UpdateBaseImageParams extends BaseImageMutationFields {
  imageId: string;
  expectedResourceVersion: string | number;
}

export interface DuplicateBaseImageParams {
  sourceImageId: string;
  newDisplayName: string;
  visibility?: CosmosBaseImageVisibility | number;
  signal?: AbortSignal;
}

export interface RebuildBaseImageParams {
  imageId: string;
  provisionScript?: string;
  vmStartupScript?: string;
  baseImageRef?: string;
  useDefaultScripts?: boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface RebuildBaseImageResult {
  modalImageId?: string;
  updatedAt?: string;
}

export interface StartRebuildBaseImageParams {
  environmentId: string;
  idempotencyKey?: string;
  provisionScript?: string;
  vmStartupScript?: string;
  baseImageRef?: string;
  registryCredentialName?: string;
  signal?: AbortSignal;
}

export interface StartRefreshBaseImageParams {
  environmentId: string;
  idempotencyKey?: string;
  signal?: AbortSignal;
}

export interface UpdateEnvironmentSnapshotParams {
  environmentId: string;
  script: string;
  expectedCurrentVersion: string;
  idempotencyKey?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface UpdateEnvironmentSnapshotResult {
  modalImageId?: string;
  version?: string;
  idempotencyKey: string;
}

export type StartUpdateEnvironmentSnapshotParams = Omit<UpdateEnvironmentSnapshotParams, "timeoutMs">;

export interface StartReconcileBaseImageRepositoriesParams extends BaseImageMutationFields {
  environmentId: string;
  expectedResourceVersion?: string | number;
  expectedCurrentVersion?: string;
  idempotencyKey?: string;
}

export interface StartEnvironmentOperationResult {
  operation: CosmosEnvironmentOperation;
  idempotencyKey: string;
}

export interface ListBaseImageBuildsParams {
  imageId: string;
  includeUpdateScripts?: boolean;
  signal?: AbortSignal;
}

export interface ListBaseImageVersionsParams {
  imageId: string;
  limit?: number;
  signal?: AbortSignal;
}

export interface GetBaseImageVersionParams {
  imageId: string;
  resourceVersion: string | number;
  signal?: AbortSignal;
}

export interface CreatePoolParams {
  displayName: string;
  description?: string;
  visibility?: CosmosBaseImageVisibility | number;
  connectorUserId?: string;
  connectorServiceAccount?: string;
  workspaceIsolationPolicy?: CosmosPoolWorkspaceIsolation;
  spaceId?: string;
  signal?: AbortSignal;
}

export interface UpdatePoolParams {
  poolId: string;
  expectedResourceVersion: string | number;
  displayName?: string;
  description?: string;
  visibility?: CosmosBaseImageVisibility | number;
  connectorUserId?: string;
  connectorServiceAccount?: string;
  workspaceIsolationPolicy?: CosmosPoolWorkspaceIsolation;
  spaceId?: string;
  signal?: AbortSignal;
}

// --- Cloud Tunnels (Poseidon) ---

/** Tunnel lifecycle statuses; index order matches wire status codes `0..7`. */
export const COSMOS_TUNNEL_STATUSES = [
  "unspecified",
  "pending",
  "active",
  "disconnected",
  "revoked",
  "expired",
  "closed",
  "error",
] as const;

export type CosmosTunnelStatus = (typeof COSMOS_TUNNEL_STATUSES)[number];

/** Maps wire tunnel status codes (`0..7`) to normalized `CosmosTunnelStatus` labels. */
export const COSMOS_TUNNEL_STATUS_BY_CODE: Readonly<Record<number, CosmosTunnelStatus>> = Object.freeze(
  Object.fromEntries(COSMOS_TUNNEL_STATUSES.map((status, code) => [code, status])),
);

export interface CosmosTunnel {
  tunnelId: string;
  agentId: string;
  vmId: string;
  localHost: string;
  localPort: number;
  label: string;
  mode: number;
  status: CosmosTunnelStatus;
  host: string;
  createdAt: string;
  expiresAt: string;
}

export interface OpenTunnelParams {
  agentId: string;
  localPort: number;
  localHost?: string;
  label?: string;
  activate?: boolean;
  signal?: AbortSignal;
}

export interface CloseTunnelParams {
  tunnelId: string;
  reason?: string;
  signal?: AbortSignal;
}

// --- Private Networks (/cloud-networks/*) ---

/** Allowed ACL principal kinds for private-network route and default grants (`SELF` and `TENANT` take an empty `principalId`). */
export const COSMOS_NETWORK_PRINCIPAL_TYPES = [
  "SELF",
  "USER",
  "GROUP",
  "SERVICE_ACCOUNT",
  "TENANT",
] as const;

export type CosmosNetworkPrincipalType = (typeof COSMOS_NETWORK_PRINCIPAL_TYPES)[number];

export interface CosmosNetworkPrincipal {
  principalType: CosmosNetworkPrincipalType;
  principalId: string;
}

export interface CosmosNetworkGrant {
  principalType: string;
  principalId: string;
}

export interface CosmosPrivateNetworkHealth {
  status?: string;
  reasons: string[];
}

export interface CosmosPrivateNetwork {
  tunnelId: string;
  name: string;
  status?: string;
  version?: number;
  tunnelDomain?: string;
  autoApproveCa?: boolean;
  sourceCidrs: string[];
  health?: CosmosPrivateNetworkHealth;
  createdAt?: string;
  updatedAt?: string;
  archivedAt?: string;
}

export interface CosmosPrivateNetworkCa {
  fingerprint: string;
  status?: string;
  subject?: string;
  issuer?: string;
  notBefore?: string;
  notAfter?: string;
  createdAt?: string;
}

export interface CosmosPrivateNetworkFederationRule {
  ruleId: string;
  issuer: string;
  subject: string;
  hasJwks: boolean;
  createdAt?: string;
}

export interface CosmosPrivateNetworkPolicy {
  connectorChart?: string;
  latestConnectorVersion?: string;
  connectorImage?: string;
  connectorBinary?: string;
}

export interface CosmosPrivateNetworkReplicaRoute {
  route: string;
  egress?: string;
  lastErrorReason?: string;
  lastErrorAt?: string;
}

export interface CosmosPrivateNetworkReplica {
  replicaId?: string;
  attached: boolean;
  connectorVersion?: string;
  configHash?: string;
  connectedAt?: string;
  lastHeartbeatAt?: string;
  statusReportedAt?: string;
  status?: string;
  routes: CosmosPrivateNetworkReplicaRoute[];
}

export interface CosmosPrivateNetworkActivityItem {
  id?: string;
  eventType?: string;
  actor?: string;
  timestamp?: string;
  summary?: string;
  details?: Record<string, unknown>;
}

export interface CosmosPrivateNetworkInstallTokenMeta {
  tokenId: string;
  createdAt?: string;
  expiresAt?: string;
  revokedAt?: string;
  usedAt?: string;
  createdBy?: string;
  status?: string;
}

/** TUI-only secret result from `/cloud-networks/install-tokens/create`; NEVER returned to LLM tools. */
export interface CosmosPrivateNetworkInstallTokenSecret {
  installToken: string;
  tokenId?: string;
  expiresAt?: string;
}

export interface CosmosPrivateNetworkRoute {
  name: string;
  routeGeneration?: number;
  upstream?: string;
  status?: string;
  grants: CosmosNetworkGrant[];
}

export interface CosmosPrivateNetworkMutationAck {
  recognized: boolean;
  message: string;
  data?: Record<string, unknown>;
}

export interface ListPrivateNetworksParams {
  includeArchived?: boolean;
  signal?: AbortSignal;
}

export interface GetPrivateNetworkResult {
  network: CosmosPrivateNetwork;
  cas: CosmosPrivateNetworkCa[];
  federationRules: CosmosPrivateNetworkFederationRule[];
  defaultGrants: CosmosNetworkGrant[];
}

export interface ListPrivateNetworkActivityParams {
  tunnelId: string;
  pageSize?: number;
  pageToken?: string;
  signal?: AbortSignal;
}

export interface ListPrivateNetworkActivityResult {
  events: CosmosPrivateNetworkActivityItem[];
  nextPageToken?: string;
}

export interface CreatePrivateNetworkParams {
  name: string;
  autoApproveCa?: boolean;
  idempotencyKey?: string;
  signal?: AbortSignal;
}

export interface CreatePrivateNetworkResult {
  network: CosmosPrivateNetwork;
  idempotencyKey: string;
}

export interface UpdatePrivateNetworkParams {
  tunnelId: string;
  /** Optimistic concurrency guard; update fails if network version has moved. */
  expectedVersion: number;
  name?: string;
  autoApproveCa?: boolean;
  signal?: AbortSignal;
}

export interface SetPrivateNetworkSourceCidrsParams {
  tunnelId: string;
  sourceCidrs: string[];
  /** Optimistic concurrency guard; update fails if network version has moved. */
  expectedVersion: number;
  signal?: AbortSignal;
}

export interface RevokePrivateNetworkInstallTokenParams {
  tunnelId: string;
  tokenId: string;
  signal?: AbortSignal;
}

export interface RegisterPrivateNetworkCaParams {
  tunnelId: string;
  certificatePem: string;
  signal?: AbortSignal;
}

export interface PrivateNetworkCertFingerprintParams {
  tunnelId: string;
  fingerprint: string;
  signal?: AbortSignal;
}

export interface CreatePrivateNetworkFederationRuleParams {
  tunnelId: string;
  issuer: string;
  subject: string;
  jwksJson?: string;
  idempotencyKey?: string;
  signal?: AbortSignal;
}

export interface CreatePrivateNetworkFederationRuleResult extends CosmosPrivateNetworkMutationAck {
  idempotencyKey: string;
}

export interface DeletePrivateNetworkFederationRuleParams {
  tunnelId: string;
  ruleId: string;
  signal?: AbortSignal;
}

export interface GrantPrivateNetworkRouteParams {
  tunnelId: string;
  route: string;
  principal: CosmosNetworkPrincipal;
  granted: boolean;
  /** Optimistic concurrency guard for the route ACL generation. */
  expectedRouteGeneration: number;
  signal?: AbortSignal;
}

export interface SetPrivateNetworkDefaultGrantsParams {
  tunnelId: string;
  /** Optimistic concurrency guard; update fails if network version has moved. */
  expectedVersion: number;
  principals: CosmosNetworkPrincipal[];
  signal?: AbortSignal;
}
