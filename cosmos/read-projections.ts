/**
 * @module cosmos/read-projections
 * Pure read-projection helpers shared between `cosmos/tools/*` and the
 * `cosmos://` protocol renderer. Converts Cosmos API records into sanitized,
 * budgeted summary and detail payloads without performing I/O or mutations.
 *
 * Layer boundary: acyclic over `client-core`, `format`, `tools-shared`, and
 * `types` (never imports `cosmos/tools/*`, `client.ts`, `tools.ts`, or `ui.ts`).
 */

import { PROTOTYPE_KEYS, REDACTED_VALUE, canonicalizeKey } from "./client-core.ts";
import {
  MAX_TRANSCRIPT_TOTAL_CHARS,
  UNTRUSTED_EXPERT_LABEL,
  UNTRUSTED_INTEGRATION_LABEL,
  UNTRUSTED_PROJECT_LABEL,
  UNTRUSTED_RESIDENT_VERSION_LABEL,
  UNTRUSTED_SKILL_HEADER,
  UNTRUSTED_WEBHOOK_LABEL,
  UNTRUSTED_WORKFLOW_LABEL,
  canonicalizeForDisplay,
  clipTextToBudget,
  formatUntrustedEventPayload,
  formatUntrustedSkillFiles,
} from "./format.ts";
import {
  MAX_METADATA_FIELD_CHARS,
  boundedUrl,
  budgetedFramedPayload,
  budgetedListPayload,
  capArrayByBudget,
  capRecordForOutput,
  capStringArrayForOutput,
  cleanId,
  cleanMetadata,
  clipName,
  clipNeutralized,
  collectWithinBudget,
  neutralizeText,
  renderWithinBudget,
  sanitizeResidentOverridesForOutput,
  sanitizeResidentPresenceForOutput,
  summarizeSkillForAutomation,
} from "./tools-shared.ts";
import type { BudgetedReadPayload } from "./tools-shared.ts";
import { MAX_ENVIRONMENT_TAGS, MAX_ORG_DESCRIPTION_CHARS, MAX_ORG_NAME_CHARS } from "./types.ts";
import type {
  CosmosBaseImage,
  CosmosBaseImageBuild,
  CosmosBaseImageConfig,
  CosmosBaseImageRepo,
  CosmosBaseImageVersion,
  CosmosCloudEvent,
  CosmosDaemonPool,
  CosmosEnvironmentOperation,
  CosmosExpertVersion,
  CosmosGroup,
  CosmosGroupMember,
  CosmosIntegration,
  CosmosNetworkGrant,
  CosmosPrivateNetwork,
  CosmosPrivateNetworkActivityItem,
  CosmosPrivateNetworkCa,
  CosmosPrivateNetworkFederationRule,
  CosmosPrivateNetworkInstallTokenMeta,
  CosmosPrivateNetworkPolicy,
  CosmosPrivateNetworkReplica,
  CosmosPrivateNetworkReplicaRoute,
  CosmosPrivateNetworkRoute,
  CosmosProject,
  CosmosResidentVersion,
  CosmosSkillDetail,
  CosmosSkillVersion,
  CosmosSlackChannel,
  CosmosTunnel,
  CosmosWebhook,
  CosmosWebhookSetupInstructions,
  CosmosWorkflow,
  ListIntegrationsResult,
  ListSlackChannelsResult,
} from "./types.ts";

// --- Environments & Networks (moved verbatim from cosmos/tools/env-net.ts) ---

/** Recursively neutralizes strings and strips prototype/`setupUrl` keys from unknown values. */
export function sanitizeUnknownValue(
  value: unknown,
  state: { truncated: boolean; omittedCount: number },
  seen = new WeakSet<object>(),
): unknown {
  if (typeof value === "string") return neutralizeText(value);
  if (typeof value !== "object" || value === null) return value;
  if (seen.has(value)) return undefined;
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeUnknownValue(item, state, seen));
  }
  const out: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (PROTOTYPE_KEYS.has(key) || canonicalizeKey(key) === "setupurl") continue;
    if (neutralizeText(key) !== key) {
      state.truncated = true;
      state.omittedCount++;
      continue;
    }
    out[key] = sanitizeUnknownValue(entry, state, seen);
  }
  return out;
}

/** Sanitizes and caps an arbitrary record to a serialized JSON character budget. */
export function capUnknownRecordForOutput(
  record: Readonly<Record<string, unknown>>,
  maxJsonChars: number,
): { record: Record<string, unknown>; truncated: boolean; omittedCount: number } {
  const budget = Math.max(2, maxJsonChars);
  const out: Record<string, unknown> = {};
  let used = 2;
  const state = { truncated: false, omittedCount: 0 };
  let count = 0;
  for (const [key, rawVal] of Object.entries(record)) {
    if (PROTOTYPE_KEYS.has(key) || canonicalizeKey(key) === "setupurl") continue;
    if (neutralizeText(key) !== key) {
      state.truncated = true;
      state.omittedCount++;
      continue;
    }
    const cleaned = sanitizeUnknownValue(rawVal, state);
    const entryLen = JSON.stringify({ [key]: cleaned }).length - 2 + (count > 0 ? 1 : 0);
    if (used + entryLen > budget) {
      state.truncated = true;
      state.omittedCount++;
      continue;
    }
    out[key] = cleaned;
    used += entryLen;
    count++;
  }
  return { record: out, truncated: state.truncated, omittedCount: state.omittedCount };
}

/** Projects base-image repository metadata within a character budget. */
export function summarizeRepos(
  repos: readonly CosmosBaseImageRepo[] | undefined,
  maxChars: number,
) {
  if (!repos || repos.length === 0) return { items: [], omittedCount: 0 };
  const mapped = repos.map((repo) => ({
    owner: cleanMetadata(repo.owner, MAX_METADATA_FIELD_CHARS) ?? "",
    name: cleanMetadata(repo.name, MAX_METADATA_FIELD_CHARS) ?? "",
    ...(repo.branch !== undefined
      ? { branch: cleanMetadata(repo.branch, MAX_METADATA_FIELD_CHARS) ?? "" }
      : {}),
    ...(repo.host !== undefined
      ? { host: cleanMetadata(repo.host, MAX_METADATA_FIELD_CHARS) ?? "" }
      : {}),
    ...(repo.project !== undefined
      ? { project: cleanMetadata(repo.project, MAX_METADATA_FIELD_CHARS) ?? "" }
      : {}),
  }));
  return capArrayByBudget(mapped, maxChars);
}

/** Projects a Cosmos base image record into a sanitized summary object. */
export function summarizeBaseImage(img: CosmosBaseImage, maxChars: number) {
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const displayName = clipName(img.displayName, textCap);
  const description =
    img.description !== undefined
      ? clipTextToBudget(neutralizeText(img.description), textCap)
      : undefined;
  const envCapped = capStringArrayForOutput(img.envVarNames);
  const envBudgeted = capArrayByBudget(envCapped.items, Math.max(0, Math.floor(maxChars / 4)));
  const envOmittedCount = envCapped.omittedCount + envBudgeted.omittedCount;
  const repos = summarizeRepos(img.repos, Math.max(0, Math.floor(maxChars / 3)));
  const tags = capRecordForOutput(
    img.tags,
    Math.min(MAX_ENVIRONMENT_TAGS, Math.max(0, Math.floor(maxChars / 40))),
    textCap,
  );
  const provider = img.sandboxProvider
    ? {
        id: cleanId(img.sandboxProvider.id),
        slug: cleanMetadata(img.sandboxProvider.slug) ?? "",
        displayName: cleanMetadata(img.sandboxProvider.displayName) ?? "",
        type: img.sandboxProvider.type,
        enabled: img.sandboxProvider.enabled,
      }
    : undefined;
  return {
    imageId: cleanId(img.imageId),
    displayName: displayName.text,
    ...(displayName.truncated ? { displayNameTruncated: true } : {}),
    ...(description !== undefined
      ? {
          description: description.text,
          ...(description.truncated ? { descriptionTruncated: true } : {}),
        }
      : {}),
    ...(img.visibility !== undefined ? { visibility: cleanMetadata(img.visibility) } : {}),
    ...(img.sandboxProviderId !== undefined
      ? { sandboxProviderId: cleanId(img.sandboxProviderId) }
      : {}),
    ...(provider ? { sandboxProvider: provider } : {}),
    ...(img.currentVersion !== undefined ? { currentVersion: img.currentVersion } : {}),
    ...(img.status !== undefined ? { status: cleanMetadata(img.status) } : {}),
    ...(img.modalImageId !== undefined ? { modalImageId: cleanId(img.modalImageId) } : {}),
    ...(img.resourceVersion !== undefined ? { resourceVersion: img.resourceVersion } : {}),
    ...(img.baseImage !== undefined ? { baseImage: cleanMetadata(img.baseImage) } : {}),
    ...(img.refreshEnabled !== undefined ? { refreshEnabled: img.refreshEnabled } : {}),
    ...(img.repos !== undefined
      ? {
          repos: repos.items,
          ...(repos.omittedCount > 0 ? { reposOmittedCount: repos.omittedCount } : {}),
        }
      : {}),
    envVarNames: envBudgeted.items,
    ...(envOmittedCount > 0 ? { envVarNamesOmittedCount: envOmittedCount } : {}),
    ...(img.createdAt !== undefined ? { createdAt: cleanMetadata(img.createdAt) } : {}),
    ...(img.updatedAt !== undefined ? { updatedAt: cleanMetadata(img.updatedAt) } : {}),
    ...(img.createdByUserName !== undefined
      ? { createdByUserName: cleanMetadata(img.createdByUserName) }
      : {}),
    ...(img.spaceId !== undefined ? { spaceId: cleanId(img.spaceId) } : {}),
    tags: tags.record,
    ...(tags.omittedCount > 0 || tags.valuesClipped ? { tagsTruncated: true } : {}),
  };
}

/** Projects a Cosmos base image configuration record into a sanitized summary object. */
export function summarizeBaseImageConfig(cfg: CosmosBaseImageConfig, maxChars: number) {
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const displayName = clipName(cfg.displayName, textCap);
  const description =
    cfg.description !== undefined
      ? clipTextToBudget(neutralizeText(cfg.description), textCap)
      : undefined;
  const envCapped = capStringArrayForOutput(cfg.envVarNames);
  const envBudgeted = capArrayByBudget(envCapped.items, Math.max(0, Math.floor(maxChars / 4)));
  const envOmittedCount = envCapped.omittedCount + envBudgeted.omittedCount;
  const repos = summarizeRepos(cfg.repos, Math.max(0, Math.floor(maxChars / 3)));
  const tags = capRecordForOutput(
    cfg.tags,
    Math.min(MAX_ENVIRONMENT_TAGS, Math.max(0, Math.floor(maxChars / 40))),
    textCap,
  );
  return {
    ...(cfg.sandboxProviderId !== undefined
      ? { sandboxProviderId: cleanId(cfg.sandboxProviderId) }
      : {}),
    displayName: displayName.text,
    ...(displayName.truncated ? { displayNameTruncated: true } : {}),
    ...(description !== undefined
      ? {
          description: description.text,
          ...(description.truncated ? { descriptionTruncated: true } : {}),
        }
      : {}),
    ...(cfg.visibility !== undefined ? { visibility: cleanMetadata(cfg.visibility) } : {}),
    ...(cfg.baseImage !== undefined ? { baseImage: cleanMetadata(cfg.baseImage) } : {}),
    ...(cfg.refreshEnabled !== undefined ? { refreshEnabled: cfg.refreshEnabled } : {}),
    repos: repos.items,
    ...(repos.omittedCount > 0 ? { reposOmittedCount: repos.omittedCount } : {}),
    envVarNames: envBudgeted.items,
    ...(envOmittedCount > 0 ? { envVarNamesOmittedCount: envOmittedCount } : {}),
    ...(cfg.spaceId !== undefined ? { spaceId: cleanId(cfg.spaceId) } : {}),
    tags: tags.record,
    ...(tags.omittedCount > 0 || tags.valuesClipped ? { tagsTruncated: true } : {}),
  };
}

/** Projects a Cosmos base image version record into a sanitized summary object. */
export function summarizeBaseImageVersion(ver: CosmosBaseImageVersion, maxChars: number) {
  return {
    resourceVersion: ver.resourceVersion,
    modifiedBy: cleanMetadata(ver.modifiedBy) ?? "",
    ...(ver.modifiedAt !== undefined ? { modifiedAt: cleanMetadata(ver.modifiedAt) } : {}),
    changeType: cleanMetadata(ver.changeType) ?? "",
    ...(ver.config ? { config: summarizeBaseImageConfig(ver.config, maxChars) } : {}),
  };
}

/** Projects a Cosmos base image build record, optionally including a budgeted update script. */
export function summarizeBaseImageBuild(
  build: CosmosBaseImageBuild,
  includeScripts: boolean,
  maxChars: number,
) {
  const errorMessage =
    build.errorMessage !== undefined
      ? clipTextToBudget(
          neutralizeText(build.errorMessage),
          Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars)),
        )
      : undefined;
  const scriptCap =
    includeScripts && build.updateScript !== undefined
      ? clipTextToBudget(neutralizeText(build.updateScript), Math.max(0, Math.floor(maxChars / 2)))
      : undefined;
  return {
    imageId: cleanId(build.imageId),
    version: cleanMetadata(build.version) ?? "",
    ...(build.gcpImageUrl !== undefined ? { gcpImageUrl: cleanMetadata(build.gcpImageUrl) } : {}),
    ...(build.upstreamDigest !== undefined
      ? { upstreamDigest: cleanMetadata(build.upstreamDigest) }
      : {}),
    ...(build.createdAt !== undefined ? { createdAt: cleanMetadata(build.createdAt) } : {}),
    ...(build.status !== undefined ? { status: cleanMetadata(build.status) } : {}),
    ...(errorMessage !== undefined
      ? {
          errorMessage: errorMessage.text,
          ...(errorMessage.truncated ? { errorMessageTruncated: true } : {}),
        }
      : {}),
    ...(build.modalImageId !== undefined ? { modalImageId: cleanId(build.modalImageId) } : {}),
    hasUpdateScript: build.hasUpdateScript,
    ...(scriptCap !== undefined
      ? {
          updateScript: scriptCap.text,
          ...(scriptCap.truncated ? { updateScriptTruncated: true } : {}),
        }
      : {}),
  };
}

/** Projects a Cosmos environment operation record into a sanitized summary object. */
export function summarizeOperation(op: CosmosEnvironmentOperation, maxChars: number) {
  const errMsg = op.error
    ? clipTextToBudget(
        neutralizeText(op.error.message),
        Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars)),
      )
    : undefined;
  return {
    operationId: cleanId(op.operationId),
    environmentId: cleanId(op.environmentId),
    operationType: op.operationType,
    state: op.state,
    phase: op.phase,
    ...(op.result
      ? {
          result: {
            modalImageId: cleanId(op.result.modalImageId),
            version: cleanMetadata(op.result.version) ?? "",
            resourceVersion: op.result.resourceVersion,
          },
        }
      : {}),
    ...(op.error && errMsg !== undefined
      ? {
          error: {
            code: op.error.code,
            message: errMsg.text,
            ...(errMsg.truncated ? { messageTruncated: true } : {}),
            retryable: op.error.retryable,
          },
        }
      : {}),
    ...(op.createdAt !== undefined ? { createdAt: cleanMetadata(op.createdAt) } : {}),
    ...(op.updatedAt !== undefined ? { updatedAt: cleanMetadata(op.updatedAt) } : {}),
  };
}

/** Projects a Cosmos daemon pool record into a sanitized summary object. */
export function summarizeDaemonPool(pool: CosmosDaemonPool, maxChars: number) {
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const displayName = clipName(pool.displayName, textCap);
  const description =
    pool.description !== undefined
      ? clipTextToBudget(neutralizeText(pool.description), textCap)
      : undefined;
  return {
    id: cleanId(pool.id),
    displayName: displayName.text,
    ...(displayName.truncated ? { displayNameTruncated: true } : {}),
    ...(description !== undefined
      ? {
          description: description.text,
          ...(description.truncated ? { descriptionTruncated: true } : {}),
        }
      : {}),
    ...(pool.visibility !== undefined ? { visibility: cleanMetadata(pool.visibility) } : {}),
    ...(pool.daemonConnectorUserId !== undefined
      ? { daemonConnectorUserId: cleanId(pool.daemonConnectorUserId) }
      : {}),
    ...(pool.daemonConnectorServiceAccountName !== undefined
      ? { daemonConnectorServiceAccountName: cleanMetadata(pool.daemonConnectorServiceAccountName) }
      : {}),
    ...(pool.spaceId !== undefined ? { spaceId: cleanId(pool.spaceId) } : {}),
    workspaceIsolation: pool.workspaceIsolation,
    ...(pool.createdByUserId !== undefined
      ? { createdByUserId: cleanId(pool.createdByUserId) }
      : {}),
    ...(pool.createdByUserName !== undefined
      ? { createdByUserName: cleanMetadata(pool.createdByUserName) }
      : {}),
    ...(pool.createdAt !== undefined ? { createdAt: cleanMetadata(pool.createdAt) } : {}),
    ...(pool.updatedAt !== undefined ? { updatedAt: cleanMetadata(pool.updatedAt) } : {}),
    ...(pool.resourceVersion !== undefined ? { resourceVersion: pool.resourceVersion } : {}),
  };
}

/** Projects a Cosmos loopback tunnel record into a sanitized summary object. */
export function summarizeTunnel(tunnel: CosmosTunnel, maxChars: number) {
  const labelCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const label = clipTextToBudget(neutralizeText(tunnel.label), labelCap);
  return {
    tunnelId: cleanId(tunnel.tunnelId),
    agentId: cleanId(tunnel.agentId),
    vmId: cleanId(tunnel.vmId),
    localHost: cleanMetadata(tunnel.localHost) ?? "",
    localPort: tunnel.localPort,
    label: label.text,
    ...(label.truncated ? { labelTruncated: true } : {}),
    mode: tunnel.mode,
    status: tunnel.status,
    host: cleanMetadata(tunnel.host) ?? "",
    createdAt: cleanMetadata(tunnel.createdAt) ?? "",
    expiresAt: cleanMetadata(tunnel.expiresAt) ?? "",
  };
}

/** Projects a Cosmos private-network principal grant into a sanitized object. */
export function summarizePrincipal(principal: CosmosNetworkGrant): CosmosNetworkGrant {
  return {
    principalType: cleanMetadata(principal.principalType) ?? "",
    principalId: cleanId(principal.principalId),
  };
}

/** Projects a Cosmos private network record into a sanitized summary object. */
export function summarizePrivateNetwork(network: CosmosPrivateNetwork, maxChars: number) {
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const name = clipName(network.name, textCap);
  const cidrs = capArrayByBudget(
    network.sourceCidrs.map((c) => cleanMetadata(c) ?? ""),
    Math.max(0, Math.floor(maxChars / 2)),
  );
  const healthReasons = network.health
    ? capArrayByBudget(
        network.health.reasons.map((r) => cleanMetadata(r) ?? ""),
        Math.max(0, Math.floor(maxChars / 4)),
      )
    : undefined;
  return {
    tunnelId: cleanId(network.tunnelId),
    name: name.text,
    ...(name.truncated ? { nameTruncated: true } : {}),
    ...(network.status !== undefined ? { status: cleanMetadata(network.status) } : {}),
    ...(network.version !== undefined ? { version: network.version } : {}),
    ...(network.tunnelDomain !== undefined
      ? { tunnelDomain: cleanMetadata(network.tunnelDomain) }
      : {}),
    ...(network.autoApproveCa !== undefined ? { autoApproveCa: network.autoApproveCa } : {}),
    sourceCidrs: cidrs.items,
    ...(cidrs.omittedCount > 0 ? { sourceCidrsOmittedCount: cidrs.omittedCount } : {}),
    ...(network.health && healthReasons
      ? {
          health: {
            ...(network.health.status !== undefined
              ? { status: cleanMetadata(network.health.status) }
              : {}),
            reasons: healthReasons.items,
            ...(healthReasons.omittedCount > 0
              ? { reasonsOmittedCount: healthReasons.omittedCount }
              : {}),
          },
        }
      : {}),
    ...(network.createdAt !== undefined ? { createdAt: cleanMetadata(network.createdAt) } : {}),
    ...(network.updatedAt !== undefined ? { updatedAt: cleanMetadata(network.updatedAt) } : {}),
    ...(network.archivedAt !== undefined ? { archivedAt: cleanMetadata(network.archivedAt) } : {}),
  };
}

/** Projects a private-network CA metadata record into a sanitized summary object. */
export function summarizeNetworkCa(ca: CosmosPrivateNetworkCa) {
  return {
    fingerprint: cleanId(ca.fingerprint),
    ...(ca.status !== undefined ? { status: cleanMetadata(ca.status) } : {}),
    ...(ca.subject !== undefined ? { subject: cleanMetadata(ca.subject) } : {}),
    ...(ca.issuer !== undefined ? { issuer: cleanMetadata(ca.issuer) } : {}),
    ...(ca.notBefore !== undefined ? { notBefore: cleanMetadata(ca.notBefore) } : {}),
    ...(ca.notAfter !== undefined ? { notAfter: cleanMetadata(ca.notAfter) } : {}),
    ...(ca.createdAt !== undefined ? { createdAt: cleanMetadata(ca.createdAt) } : {}),
  };
}

/** Projects a private-network federation rule into a sanitized summary object. */
export function summarizeFederationRule(rule: CosmosPrivateNetworkFederationRule) {
  return {
    ruleId: cleanId(rule.ruleId),
    issuer: cleanMetadata(rule.issuer) ?? "",
    subject: cleanMetadata(rule.subject) ?? "",
    hasJwks: rule.hasJwks,
    ...(rule.createdAt !== undefined ? { createdAt: cleanMetadata(rule.createdAt) } : {}),
  };
}

/** Projects a private-network connector policy record into a sanitized summary object. */
export function summarizeNetworkPolicy(policy: CosmosPrivateNetworkPolicy) {
  return {
    ...(policy.connectorChart !== undefined
      ? { connectorChart: cleanMetadata(policy.connectorChart) }
      : {}),
    ...(policy.latestConnectorVersion !== undefined
      ? { latestConnectorVersion: cleanMetadata(policy.latestConnectorVersion) }
      : {}),
    ...(policy.connectorImage !== undefined
      ? { connectorImage: cleanMetadata(policy.connectorImage) }
      : {}),
    ...(policy.connectorBinary !== undefined
      ? { connectorBinary: cleanMetadata(policy.connectorBinary) }
      : {}),
  };
}

/** Projects a private-network replica route status entry into a sanitized summary object. */
export function summarizeNetworkReplicaRoute(
  route: CosmosPrivateNetworkReplicaRoute,
  maxChars: number,
) {
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  return {
    route: cleanMetadata(route.route, textCap) ?? "",
    ...(route.egress !== undefined ? { egress: cleanMetadata(route.egress, textCap) } : {}),
    ...(route.lastErrorReason !== undefined
      ? { lastErrorReason: cleanMetadata(route.lastErrorReason, textCap) }
      : {}),
    ...(route.lastErrorAt !== undefined
      ? { lastErrorAt: cleanMetadata(route.lastErrorAt, textCap) }
      : {}),
  };
}

/** Projects a private-network replica status record into a sanitized summary object. */
export function summarizeNetworkReplica(replica: CosmosPrivateNetworkReplica, maxChars: number) {
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const routes = capArrayByBudget(
    replica.routes.map((r) => summarizeNetworkReplicaRoute(r, textCap)),
    Math.max(0, Math.floor(maxChars / 2)),
  );
  return {
    ...(replica.replicaId !== undefined ? { replicaId: cleanId(replica.replicaId) } : {}),
    attached: replica.attached,
    ...(replica.connectorVersion !== undefined
      ? { connectorVersion: cleanMetadata(replica.connectorVersion) }
      : {}),
    ...(replica.configHash !== undefined ? { configHash: cleanMetadata(replica.configHash) } : {}),
    ...(replica.connectedAt !== undefined
      ? { connectedAt: cleanMetadata(replica.connectedAt) }
      : {}),
    ...(replica.lastHeartbeatAt !== undefined
      ? { lastHeartbeatAt: cleanMetadata(replica.lastHeartbeatAt) }
      : {}),
    ...(replica.statusReportedAt !== undefined
      ? { statusReportedAt: cleanMetadata(replica.statusReportedAt) }
      : {}),
    ...(replica.status !== undefined ? { status: cleanMetadata(replica.status) } : {}),
    routes: routes.items,
    ...(routes.omittedCount > 0 ? { routesOmittedCount: routes.omittedCount } : {}),
  };
}

/** Projects a private-network activity item into a sanitized summary object. */
export function summarizeNetworkActivity(item: CosmosPrivateNetworkActivityItem, maxChars: number) {
  const summary =
    item.summary !== undefined
      ? clipTextToBudget(
          neutralizeText(item.summary),
          Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars)),
        )
      : undefined;
  const detailsCap = item.details
    ? capUnknownRecordForOutput(item.details, Math.max(0, Math.floor(maxChars / 2)))
    : undefined;
  return {
    ...(item.id !== undefined ? { id: cleanId(item.id) } : {}),
    ...(item.eventType !== undefined ? { eventType: cleanMetadata(item.eventType) } : {}),
    ...(item.actor !== undefined ? { actor: cleanMetadata(item.actor) } : {}),
    ...(item.timestamp !== undefined ? { timestamp: cleanMetadata(item.timestamp) } : {}),
    ...(summary !== undefined
      ? { summary: summary.text, ...(summary.truncated ? { summaryTruncated: true } : {}) }
      : {}),
    ...(detailsCap
      ? {
          details: detailsCap.record,
          ...(detailsCap.truncated ? { detailsTruncated: true } : {}),
          ...(detailsCap.omittedCount > 0 ? { detailsOmittedCount: detailsCap.omittedCount } : {}),
        }
      : {}),
  };
}

/** Projects private-network install-token metadata (never secret material). */
export function summarizeInstallTokenMeta(meta: CosmosPrivateNetworkInstallTokenMeta) {
  return {
    tokenId: cleanId(meta.tokenId),
    ...(meta.createdAt !== undefined ? { createdAt: cleanMetadata(meta.createdAt) } : {}),
    ...(meta.expiresAt !== undefined ? { expiresAt: cleanMetadata(meta.expiresAt) } : {}),
    ...(meta.revokedAt !== undefined ? { revokedAt: cleanMetadata(meta.revokedAt) } : {}),
    ...(meta.usedAt !== undefined ? { usedAt: cleanMetadata(meta.usedAt) } : {}),
    ...(meta.createdBy !== undefined ? { createdBy: cleanMetadata(meta.createdBy) } : {}),
    ...(meta.status !== undefined ? { status: cleanMetadata(meta.status) } : {}),
  };
}

/** Projects a private-network route record and its grants into a sanitized summary object. */
export function summarizeNetworkRoute(route: CosmosPrivateNetworkRoute, maxChars: number) {
  const grants = capArrayByBudget(
    route.grants.map(summarizePrincipal),
    Math.max(0, Math.floor(maxChars / 2)),
  );
  return {
    name: cleanMetadata(route.name) ?? "",
    ...(route.routeGeneration !== undefined ? { routeGeneration: route.routeGeneration } : {}),
    ...(route.upstream !== undefined ? { upstream: cleanMetadata(route.upstream) } : {}),
    ...(route.status !== undefined ? { status: cleanMetadata(route.status) } : {}),
    grants: grants.items,
    ...(grants.omittedCount > 0 ? { grantsOmittedCount: grants.omittedCount } : {}),
  };
}

// --- Automation (moved verbatim from cosmos/tools/automation.ts) ---

/** Projects a Cosmos workflow record into an untrusted budgeted summary object. */
export function summarizeWorkflow(wf: CosmosWorkflow, budget: number) {
  const name = clipName(wf.name, MAX_METADATA_FIELD_CHARS);
  const slug = cleanId(wf.slug);
  const actorUserId = cleanId(wf.actorUserId);
  const createdAt = cleanMetadata(wf.createdAt);
  const updatedAt = cleanMetadata(wf.updatedAt);
  const description =
    wf.description !== undefined
      ? clipTextToBudget(neutralizeText(wf.description), budget)
      : undefined;
  const initialInstructions =
    wf.initialInstructions !== undefined
      ? clipTextToBudget(neutralizeText(wf.initialInstructions), budget)
      : undefined;
  const rawFilter =
    wf.eventFilter !== undefined
      ? neutralizeText(JSON.stringify(canonicalizeForDisplay(wf.eventFilter)) ?? "{}")
      : undefined;
  const eventFilter = rawFilter !== undefined ? clipTextToBudget(rawFilter, budget) : undefined;
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_WORKFLOW_LABEL,
    workflowId: cleanId(wf.workflowId),
    ...(slug !== undefined ? { slug } : {}),
    eventSourceId: cleanId(wf.eventSourceId),
    name: name.text,
    ...(name.truncated ? { nameTruncated: true } : {}),
    enabled: wf.enabled,
    expertId: cleanId(wf.expertId),
    ...(actorUserId !== undefined ? { actorUserId } : {}),
    ...(wf.overrideAutoCleanupOnIdle !== undefined
      ? { overrideAutoCleanupOnIdle: wf.overrideAutoCleanupOnIdle }
      : {}),
    ...(wf.perMinuteCreateAgentLimit !== undefined
      ? { perMinuteCreateAgentLimit: wf.perMinuteCreateAgentLimit }
      : {}),
    ...(wf.resourceVersion !== undefined ? { resourceVersion: wf.resourceVersion } : {}),
    ...(createdAt !== undefined ? { createdAt } : {}),
    ...(updatedAt !== undefined ? { updatedAt } : {}),
    ...(description !== undefined
      ? {
          description: description.text,
          ...(description.truncated ? { descriptionTruncated: true } : {}),
        }
      : {}),
    ...(initialInstructions !== undefined
      ? {
          initialInstructions: initialInstructions.text,
          ...(initialInstructions.truncated ? { initialInstructionsTruncated: true } : {}),
        }
      : {}),
    ...(eventFilter !== undefined
      ? {
          eventFilter: eventFilter.text,
          ...(eventFilter.truncated ? { eventFilterTruncated: true } : {}),
        }
      : {}),
  };
}

/** Projects a Cosmos webhook record into a strict allowlisted untrusted summary object. */
export function summarizeWebhook(webhook: CosmosWebhook, budget: number) {
  const description =
    webhook.description !== undefined
      ? clipTextToBudget(neutralizeText(webhook.description), budget)
      : undefined;
  const url = webhook.url !== undefined ? boundedUrl(webhook.url) : undefined;
  const userId = cleanId(webhook.userId);
  const tenantId = cleanId(webhook.tenantId);
  const createdAt = cleanMetadata(webhook.createdAt);
  const headers = capArrayByBudget(
    webhook.capturedHeaders.map((h) => cleanMetadata(h) ?? ""),
    budget,
  );
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_WEBHOOK_LABEL,
    webhookId: cleanId(webhook.webhookId),
    type: webhook.type,
    active: webhook.active,
    ...(url !== undefined ? { url } : {}),
    ...(description !== undefined
      ? {
          description: description.text,
          ...(description.truncated ? { descriptionTruncated: true } : {}),
        }
      : {}),
    ...(userId !== undefined ? { userId } : {}),
    ...(tenantId !== undefined ? { tenantId } : {}),
    ...(createdAt !== undefined ? { createdAt } : {}),
    capturedHeaders: headers.items,
    ...(headers.omittedCount > 0 ? { capturedHeadersOmittedCount: headers.omittedCount } : {}),
  };
}

/** Projects webhook setup instructions while defensively redacting secret-marked fields. */
export function summarizeSetupInstructions(
  instructions: CosmosWebhookSetupInstructions,
  budget: number,
) {
  const steps = collectWithinBudget(instructions.steps, Math.max(2, budget), (step, rem) => {
    const title = cleanMetadata(step.title) ?? "";
    const body = clipTextToBudget(neutralizeText(step.bodyMarkdown), Math.max(0, rem));
    return { title, bodyMarkdown: body.text, ...(body.truncated ? { bodyTruncated: true } : {}) };
  });
  const fields = collectWithinBudget(instructions.fields, Math.max(2, budget), (field, rem) => {
    const label = cleanMetadata(field.label) ?? "";
    if (field.secret || field.valueKind === "secret") {
      return {
        label,
        value: REDACTED_VALUE,
        valueKind: field.valueKind,
        literalValue: REDACTED_VALUE,
        secret: true,
      };
    }
    const value = clipTextToBudget(neutralizeText(field.value), Math.max(0, rem));
    const literalValue = clipTextToBudget(neutralizeText(field.literalValue), Math.max(0, rem));
    return {
      label,
      value: value.text,
      valueKind: field.valueKind,
      literalValue: literalValue.text,
      secret: false,
      ...(value.truncated || literalValue.truncated ? { valueTruncated: true } : {}),
    };
  });
  return {
    secretSource: instructions.secretSource,
    webhookUrl: boundedUrl(instructions.webhookUrl),
    steps: steps.items,
    ...(steps.omittedCount > 0 ? { stepsOmittedCount: steps.omittedCount } : {}),
    fields: fields.items,
    ...(fields.omittedCount > 0 ? { fieldsOmittedCount: fields.omittedCount } : {}),
  };
}

/** Projects a Cosmos integration record into an untrusted budgeted summary object. */
export function summarizeIntegration(integration: CosmosIntegration, budget: number) {
  const label = clipName(integration.label, MAX_METADATA_FIELD_CHARS);
  const description = clipTextToBudget(neutralizeText(integration.description), budget);
  const details = collectWithinBudget(integration.details, Math.max(2, budget), (detail, rem) => ({
    key: cleanMetadata(detail.key) ?? "",
    label: cleanMetadata(detail.label) ?? "",
    value: clipTextToBudget(neutralizeText(detail.value), Math.max(0, rem)).text,
  }));
  const actions = collectWithinBudget(integration.actions, Math.max(2, budget), (action) => ({
    kind: cleanMetadata(action.kind) ?? "",
    label: cleanMetadata(action.label) ?? "",
    url: boundedUrl(action.url),
  }));
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_INTEGRATION_LABEL,
    id: cleanId(integration.id),
    label: label.text,
    ...(label.truncated ? { labelTruncated: true } : {}),
    description: description.text,
    ...(description.truncated ? { descriptionTruncated: true } : {}),
    connected: integration.connected,
    statusKind: cleanMetadata(integration.statusKind) ?? "",
    statusLabel: cleanMetadata(integration.statusLabel) ?? "",
    details: details.items,
    ...(details.omittedCount > 0 ? { detailsOmittedCount: details.omittedCount } : {}),
    actions: actions.items,
    ...(actions.omittedCount > 0 ? { actionsOmittedCount: actions.omittedCount } : {}),
    ...(integration.rejectedActionCount > 0
      ? { rejectedActionCount: integration.rejectedActionCount }
      : {}),
  };
}

/** Projects a Cosmos Slack channel record into a sanitized summary object. */
export function summarizeSlackChannel(channel: CosmosSlackChannel) {
  const name = clipName(channel.name, MAX_METADATA_FIELD_CHARS);
  return {
    id: cleanId(channel.id),
    name: name.text,
    ...(name.truncated ? { nameTruncated: true } : {}),
    isPrivate: channel.isPrivate,
    isMember: channel.isMember,
  };
}

/** Builds a budgeted framed payload combining integrations and Slack channel listings. */
export function buildIntegrationsWithSlackPayload(
  res: ListIntegrationsResult,
  slackRes: ListSlackChannelsResult,
  maxPerBlock: number,
): BudgetedReadPayload {
  const nextCursor = cleanId(slackRes.nextCursor);
  const slackError = clipNeutralized(slackRes.error, MAX_METADATA_FIELD_CHARS);
  return budgetedFramedPayload((maxChars) => {
    const envelope = {
      untrustedContentLabel: UNTRUSTED_INTEGRATION_LABEL,
      ...(res.unavailable ? { unavailable: true } : {}),
    };
    const probe = {
      untrusted: true as const,
      ...envelope,
      integrations: [],
      ...(res.integrations.length > 0
        ? { truncated: true as const, omittedCount: res.integrations.length }
        : {}),
      slackChannels: {
        channels: [],
        nextCursor,
        error: slackError,
        ...(slackRes.channels.length > 0
          ? { truncated: true as const, omittedCount: slackRes.channels.length }
          : {}),
      },
    };
    const overhead = JSON.stringify(probe).length;
    if (overhead > maxChars) {
      return {
        ...envelope,
        integrations: [],
        ...(res.integrations.length > 0
          ? { truncated: true as const, omittedCount: res.integrations.length }
          : {}),
        slackChannels: {
          channels: [],
          nextCursor: "",
          error: "",
          ...(slackRes.channels.length > 0
            ? { truncated: true as const, omittedCount: slackRes.channels.length }
            : {}),
        },
      };
    }
    const sharedBudget = maxChars - overhead + 4;
    const integrationsCollected = collectWithinBudget(
      res.integrations,
      Math.max(2, Math.floor(sharedBudget / 2)),
      (integration, remaining) =>
        renderWithinBudget(maxPerBlock, remaining, (budget) =>
          summarizeIntegration(integration, budget),
        ),
    );
    const slackBudget = Math.max(
      2,
      sharedBudget - JSON.stringify(integrationsCollected.items).length,
    );
    const slackCollected = collectWithinBudget(
      slackRes.channels,
      slackBudget,
      summarizeSlackChannel,
    );
    return {
      ...envelope,
      integrations: integrationsCollected.items,
      ...(integrationsCollected.omittedCount > 0
        ? { truncated: true as const, omittedCount: integrationsCollected.omittedCount }
        : {}),
      slackChannels: {
        channels: slackCollected.items,
        nextCursor,
        error: slackError,
        ...(slackCollected.omittedCount > 0
          ? { truncated: true as const, omittedCount: slackCollected.omittedCount }
          : {}),
      },
    };
  }, MAX_TRANSCRIPT_TOTAL_CHARS);
}

// --- Ops: Expert Versions, Skills & Events (moved verbatim from cosmos/tools/ops.ts) ---

/** Projects a Cosmos Expert version record into an untrusted budgeted summary object. */
export function summarizeExpertVersion(
  version: CosmosExpertVersion,
  includeInstructions: boolean,
  maxChars: number,
) {
  const cfg = version.config;
  const textCap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(0, maxChars));
  const envCapped = capStringArrayForOutput(cfg?.vmConfig?.envVarNames);
  const envBudgeted = capArrayByBudget(envCapped.items, maxChars);
  const envOmittedCount = envCapped.omittedCount + envBudgeted.omittedCount;
  const name = cfg?.name !== undefined ? clipName(cfg.name, textCap) : undefined;
  const description =
    cfg?.description !== undefined
      ? clipTextToBudget(neutralizeText(cfg.description), textCap)
      : undefined;
  const model = cleanMetadata(cfg?.sessionConfig?.model);
  const reasoningEffort = cleanMetadata(cfg?.sessionConfig?.reasoningEffort);
  const modifiedBy = cleanMetadata(version.modifiedBy);
  const modifiedAt = cleanMetadata(version.modifiedAt);
  const changeType = cleanMetadata(version.changeType);
  const base = {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_EXPERT_LABEL,
    resourceVersion: version.resourceVersion,
    scope: version.scope,
    ...(name !== undefined
      ? { name: name.text, ...(name.truncated ? { nameTruncated: true } : {}) }
      : {}),
    ...(description !== undefined
      ? {
          description: description.text,
          ...(description.truncated ? { descriptionTruncated: true } : {}),
        }
      : {}),
    ...(model !== undefined ? { model } : {}),
    ...(reasoningEffort !== undefined ? { reasoningEffort } : {}),
    envVarNames: envBudgeted.items,
    ...(envOmittedCount > 0 ? { envVarNamesOmittedCount: envOmittedCount } : {}),
    ...(modifiedBy !== undefined ? { modifiedBy } : {}),
    ...(modifiedAt !== undefined ? { modifiedAt } : {}),
    ...(changeType !== undefined ? { changeType } : {}),
  };
  if (!includeInstructions) return base;
  const systemPrompt =
    cfg?.sessionConfig?.systemPrompt !== undefined
      ? clipTextToBudget(neutralizeText(cfg.sessionConfig.systemPrompt), maxChars)
      : undefined;
  const userInstructions =
    cfg?.userInstructions !== undefined
      ? clipTextToBudget(neutralizeText(cfg.userInstructions), maxChars)
      : undefined;
  return {
    ...base,
    ...(systemPrompt
      ? { systemPrompt: systemPrompt.text, systemPromptTruncated: systemPrompt.truncated }
      : {}),
    ...(userInstructions
      ? {
          userInstructions: userInstructions.text,
          userInstructionsTruncated: userInstructions.truncated,
        }
      : {}),
  };
}

/** Selects the explicit current skill version, or the highest-numbered version if absent. */
export function pickSkillVersion(
  current: CosmosSkillVersion | undefined,
  versions: readonly CosmosSkillVersion[],
): CosmosSkillVersion | undefined {
  if (current) return current;
  let latest: CosmosSkillVersion | undefined;
  for (const v of versions) {
    if (!latest || v.number > latest.number) latest = v;
  }
  return latest;
}

/** Projects a Cosmos cloud event record with a framed untrusted payload excerpt. */
export function summarizeEvent(ev: CosmosCloudEvent, maxPayloadChars: number) {
  return {
    eventId: cleanId(ev.eventId) ?? "",
    source: cleanMetadata(ev.source) ?? "",
    eventType: cleanMetadata(ev.eventType) ?? "",
    ...(ev.receivedAt !== undefined ? { receivedAt: cleanMetadata(ev.receivedAt) ?? "" } : {}),
    ...(ev.tenantId !== undefined ? { tenantId: cleanId(ev.tenantId) ?? "" } : {}),
    ...(ev.userId !== undefined ? { userId: cleanId(ev.userId) ?? "" } : {}),
    payload: formatUntrustedEventPayload(ev.payloadJson, maxPayloadChars),
  };
}

/** Renders a budgeted skill detail payload with checks, version summaries, and optional files. */
export function renderSkillDetailPayload(
  detail: CosmosSkillDetail,
  includeFiles: boolean,
  maxCharsPerFile: number,
  totalBudget: number,
) {
  const activeVersion = pickSkillVersion(detail.current, detail.versions);
  const skillSummary = summarizeSkillForAutomation(
    detail.skill,
    Math.max(0, Math.floor(totalBudget / 2)),
  );
  const activeChangeNote =
    activeVersion?.changeNote !== undefined ? clipNeutralized(activeVersion.changeNote) : undefined;
  const baseOverhead = JSON.stringify({
    untrusted: true,
    untrustedContentLabel: UNTRUSTED_SKILL_HEADER,
    skill: skillSummary,
    ...(activeVersion
      ? {
          currentVersion: {
            number: activeVersion.number,
            state: activeVersion.state,
            ...(activeChangeNote !== undefined ? { changeNote: activeChangeNote } : {}),
            checks: [],
            checksTruncated: true,
            checksOmittedCount: activeVersion.checks.length,
            fileCount: activeVersion.fileCount,
          },
        }
      : {}),
    versions: [],
    versionsTruncated: true,
    versionsOmittedCount: detail.versions.length,
    ...(includeFiles ? { filesText: "" } : {}),
  }).length;
  const sharedBudget = Math.max(0, totalBudget - baseOverhead);
  const collectedChecks = activeVersion
    ? collectWithinBudget(
        activeVersion.checks,
        Math.max(
          0,
          Math.floor(sharedBudget / (includeFiles || detail.versions.length > 0 ? 2 : 1)),
        ),
        (c) => ({
          name: cleanMetadata(c.name) ?? "",
          status: cleanMetadata(c.status) ?? "",
          ...(c.message !== undefined ? { message: clipNeutralized(c.message) } : {}),
        }),
      )
    : undefined;
  const remainingAfterChecks = Math.max(
    0,
    sharedBudget - (collectedChecks ? JSON.stringify(collectedChecks.items).length : 0),
  );
  const collectedVersions = collectWithinBudget(
    detail.versions,
    Math.max(0, Math.floor(remainingAfterChecks / (includeFiles ? 2 : 1))),
    (v) => ({
      number: v.number,
      state: v.state,
      ...(v.changeNote !== undefined ? { changeNote: clipNeutralized(v.changeNote) } : {}),
      fileCount: v.fileCount,
    }),
  );
  const remainingForFiles = Math.max(
    0,
    remainingAfterChecks - JSON.stringify(collectedVersions.items).length,
  );
  let filesText: string | undefined;
  if (includeFiles) {
    let filesBudget = remainingForFiles;
    filesText = formatUntrustedSkillFiles(activeVersion?.files ?? [], {
      maxCharsPerFile,
      maxTotalChars: filesBudget,
    });
    // Shrink raw file budget when JSON escaping expands filesText past remainingForFiles.
    while (filesBudget > 0 && JSON.stringify(filesText).length > remainingForFiles) {
      filesBudget = Math.floor(filesBudget / 2);
      filesText = formatUntrustedSkillFiles(activeVersion?.files ?? [], {
        maxCharsPerFile,
        maxTotalChars: filesBudget,
      });
    }
  }
  return {
    untrustedContentLabel: UNTRUSTED_SKILL_HEADER,
    skill: skillSummary,
    ...(activeVersion && collectedChecks
      ? {
          currentVersion: {
            number: activeVersion.number,
            state: activeVersion.state,
            ...(activeChangeNote !== undefined ? { changeNote: activeChangeNote } : {}),
            checks: collectedChecks.items,
            ...(collectedChecks.truncated
              ? { checksTruncated: true, checksOmittedCount: collectedChecks.omittedCount }
              : {}),
            fileCount: activeVersion.fileCount,
          },
        }
      : {}),
    versions: collectedVersions.items,
    ...(collectedVersions.truncated
      ? { versionsTruncated: true, versionsOmittedCount: collectedVersions.omittedCount }
      : {}),
    ...(filesText !== undefined ? { filesText } : {}),
  };
}

// --- Organization (moved verbatim from cosmos/tools/org.ts) ---

/** Projects a Cosmos project record into a budgeted summary object. */
export function summarizeProject(project: CosmosProject, remainingChars: number) {
  const maxDescChars = Math.min(200, Math.max(0, Math.floor(remainingChars / 4)));
  return renderWithinBudget(MAX_ORG_NAME_CHARS + maxDescChars + 200, remainingChars, (budget) => ({
    projectId: cleanId(project.projectId),
    name: cleanMetadata(project.name, Math.min(MAX_ORG_NAME_CHARS, Math.max(1, budget))) ?? "",
    description: clipNeutralized(project.description, Math.min(maxDescChars, Math.max(0, budget))),
    createdBy: cleanId(project.createdBy),
    createdAt: cleanMetadata(project.createdAt) ?? "",
    updatedAt: cleanMetadata(project.updatedAt) ?? "",
    agentCount: project.agents.length,
  }));
}

/** Builds a budgeted detail payload for a single Cosmos project including its agent entries. */
export function buildProjectDetailPayload(project: CosmosProject) {
  return budgetedListPayload(
    {
      untrustedContentLabel: UNTRUSTED_PROJECT_LABEL,
      projectId: cleanId(project.projectId),
      name: cleanMetadata(project.name, MAX_ORG_NAME_CHARS) ?? "",
      description: clipNeutralized(project.description, MAX_ORG_DESCRIPTION_CHARS),
      createdBy: cleanId(project.createdBy),
      createdAt: cleanMetadata(project.createdAt) ?? "",
      updatedAt: cleanMetadata(project.updatedAt) ?? "",
      agentCount: project.agents.length,
    },
    "agents",
    project.agents,
    (agent) => ({
      agentId: cleanId(agent.agentId),
      addedAt: cleanMetadata(agent.addedAt) ?? "",
    }),
  );
}

/** Projects a Cosmos group record into a budgeted summary object. */
export function summarizeGroup(group: CosmosGroup, remainingChars: number) {
  const maxDescChars = Math.min(200, Math.max(0, Math.floor(remainingChars / 4)));
  return renderWithinBudget(MAX_ORG_NAME_CHARS + maxDescChars + 200, remainingChars, (budget) => ({
    groupId: cleanId(group.groupId),
    name: cleanMetadata(group.name, Math.min(MAX_ORG_NAME_CHARS, Math.max(1, budget))) ?? "",
    description: clipNeutralized(group.description, Math.min(maxDescChars, Math.max(0, budget))),
    createdBy: cleanId(group.createdBy),
    createdAt: cleanMetadata(group.createdAt) ?? "",
    updatedAt: cleanMetadata(group.updatedAt) ?? "",
  }));
}

/** Projects a Cosmos group member record into a budgeted summary object. */
export function summarizeGroupMember(member: CosmosGroupMember, remainingChars: number) {
  return renderWithinBudget(MAX_METADATA_FIELD_CHARS * 6 + 200, remainingChars, (budget) => {
    const cap = Math.min(MAX_METADATA_FIELD_CHARS, Math.max(1, budget));
    return {
      userId: cleanId(member.userId),
      principalKind: member.principalKind,
      email: cleanMetadata(member.email, cap) ?? "",
      givenName: cleanMetadata(member.givenName, cap) ?? "",
      familyName: cleanMetadata(member.familyName, cap) ?? "",
      serviceName: cleanMetadata(member.serviceName, cap) ?? "",
      addedAt: cleanMetadata(member.addedAt) ?? "",
      addedBy: cleanId(member.addedBy),
      addedByName: cleanMetadata(member.addedByName, cap) ?? "",
    };
  });
}

// --- Residents (moved verbatim from cosmos/tools/experts-residents.ts) ---

/** Projects a Cosmos Resident version record into an untrusted summary object. */
export function summarizeResidentVersion(version: CosmosResidentVersion, maxTextChars: number) {
  const cfg = version.config;
  const name = cfg?.name !== undefined ? clipName(cfg.name, maxTextChars) : undefined;
  const description =
    cfg?.description !== undefined
      ? clipTextToBudget(neutralizeText(cfg.description), maxTextChars)
      : undefined;
  const initialMessage =
    cfg?.initialMessage !== undefined
      ? clipTextToBudget(neutralizeText(cfg.initialMessage), maxTextChars)
      : undefined;
  const cappedTags =
    cfg && Object.keys(cfg.tags).length > 0 ? capRecordForOutput(cfg.tags) : undefined;
  return {
    untrusted: true as const,
    untrustedContentLabel: UNTRUSTED_RESIDENT_VERSION_LABEL,
    resourceVersion: version.resourceVersion,
    scope: version.scope,
    ...(version.modifiedBy !== undefined ? { modifiedBy: cleanMetadata(version.modifiedBy) } : {}),
    ...(version.modifiedAt !== undefined ? { modifiedAt: cleanMetadata(version.modifiedAt) } : {}),
    ...(version.changeType !== undefined ? { changeType: cleanMetadata(version.changeType) } : {}),
    ...(cfg
      ? {
          config: {
            ...(name !== undefined
              ? { name: name.text, ...(name.truncated ? { nameTruncated: true } : {}) }
              : {}),
            ...(cfg.expertId !== undefined ? { expertId: cleanId(cfg.expertId) ?? "" } : {}),
            ...(description !== undefined
              ? {
                  description: description.text,
                  ...(description.truncated ? { descriptionTruncated: true } : {}),
                }
              : {}),
            ...(initialMessage !== undefined
              ? {
                  initialMessage: initialMessage.text,
                  ...(initialMessage.truncated ? { initialMessageTruncated: true } : {}),
                }
              : {}),
            ...(cfg.overrides !== undefined
              ? { overrides: sanitizeResidentOverridesForOutput(cfg.overrides) }
              : {}),
            ...(cfg.presence !== undefined
              ? { presence: sanitizeResidentPresenceForOutput(cfg.presence) }
              : {}),
            ...(cappedTags !== undefined ? { tags: cappedTags.record } : {}),
            ...(cappedTags && cappedTags.omittedCount > 0
              ? { tagsOmittedCount: cappedTags.omittedCount }
              : {}),
            ...(cappedTags && cappedTags.valuesClipped ? { tagsTruncated: true } : {}),
            ...(cfg.runAsUserId !== undefined
              ? { runAsUserId: cleanId(cfg.runAsUserId) ?? "" }
              : {}),
            ...(cfg.icon !== undefined ? { icon: cleanMetadata(cfg.icon) } : {}),
          },
        }
      : {}),
  };
}
