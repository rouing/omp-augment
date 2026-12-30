/**
 * @module cosmos/client/networks
 * Transport-backed Private Networks operations (`/cloud-networks/*`) for Augment Cosmos.
 * Depends on `../client-core.ts` and `../types.ts`.
 * Security invariant: NEVER echoes remote values, tokens, PEMs, or JWKS in errors.
 */

import { isIP } from "node:net";
import {
  MAX_READ_RETRIES,
  MAX_REDACT_DEPTH,
  PROTOTYPE_KEYS,
  SINGLE_LINE_DISALLOWED_RE,
  asRawString,
  asString,
  asStringArray,
  canonicalizeSecurityKey,
  isPlainObject,
  isRedactedOutputKey,
  isValidHttpsUrl,
  makeInvalidResponseError,
  makeValidationError,
  parseProtoInt64,
  redactCosmosSecretObject,
  requirePositiveSafeInt,
  requireResponseId,
  requireSingleLineText,
  validateDisplayName,
  validateIdempotencyKey,
  CosmosApiError,
  type CosmosTransport,
  type JsonRecord,
} from "../client-core.ts";
import {
  COSMOS_NETWORK_PRINCIPAL_TYPES,
  COSMOS_NETWORK_REQUEST_TIMEOUT_MS,
  MAX_NETWORK_JWKS_BYTES,
  MAX_NETWORK_PEM_BYTES,
  MAX_NETWORK_PRINCIPALS,
  MAX_SOURCE_CIDRS,
  isRecord,
  type CosmosNetworkGrant,
  type CosmosNetworkPrincipal,
  type CosmosNetworkPrincipalType,
  type CosmosPrivateNetwork,
  type CosmosPrivateNetworkActivityItem,
  type CosmosPrivateNetworkCa,
  type CosmosPrivateNetworkFederationRule,
  type CosmosPrivateNetworkHealth,
  type CosmosPrivateNetworkInstallTokenMeta,
  type CosmosPrivateNetworkInstallTokenSecret,
  type CosmosPrivateNetworkMutationAck,
  type CosmosPrivateNetworkPolicy,
  type CosmosPrivateNetworkReplica,
  type CosmosPrivateNetworkReplicaRoute,
  type CosmosPrivateNetworkRoute,
  type CreatePrivateNetworkFederationRuleParams,
  type CreatePrivateNetworkFederationRuleResult,
  type CreatePrivateNetworkParams,
  type CreatePrivateNetworkResult,
  type DeletePrivateNetworkFederationRuleParams,
  type GetPrivateNetworkResult,
  type GrantPrivateNetworkRouteParams,
  type ListPrivateNetworkActivityParams,
  type ListPrivateNetworkActivityResult,
  type ListPrivateNetworksParams,
  type PrivateNetworkCertFingerprintParams,
  type RegisterPrivateNetworkCaParams,
  type RevokePrivateNetworkInstallTokenParams,
  type SetPrivateNetworkDefaultGrantsParams,
  type SetPrivateNetworkSourceCidrsParams,
  type UpdatePrivateNetworkParams,
} from "../types.ts";

const CERT_PEM_BEGIN = "-----BEGIN CERTIFICATE-----";
const CERT_PEM_END = "-----END CERTIFICATE-----";
const PRIVATE_KEY_PEM_RE = /PRIVATE[ \t]+KEY/i;
const JWK_PRIVATE_KEY_PARAMS = ["d", "p", "q", "dp", "dq", "qi", "k", "oth", "priv"] as const;
const CIDR_PREFIX_RE = /^(?:0|[1-9][0-9]{0,2})$/;
const IPV4_OCTET_RE = /^(?:0|[1-9][0-9]{0,2})$/;
const IPV4_MAPPED_IPV6_HOST_RE = /^\[::ffff:[0-9a-f]{1,4}:[0-9a-f]{1,4}\]$/i;
const MAX_ACTIVITY_PAGE_SIZE = 200;

const KNOWN_POLICY_KEYS = [
  "connector_chart",
  "latest_connector_version",
  "connector_image",
  "connector_binary",
] as const;

const RECOGNIZED_ACK_OBJECT_KEYS = ["tunnel", "rule", "ca", "route"] as const;
const RECOGNIZED_ACK_STRING_KEYS = ["status", "message"] as const;

const PRINCIPAL_TYPE_SET: ReadonlySet<string> = new Set(COSMOS_NETWORK_PRINCIPAL_TYPES);

/** Redaction key predicate that treats `setupurl` as secret while preserving `tokenid` metadata. */
export function isNetworkRedactedKey(key: string): boolean {
  const canonical = canonicalizeSecurityKey(key);
  if (canonical === "tokenid") return false;
  return canonical === "setupurl" || isRedactedOutputKey(key);
}

function hasPrototypeKeyRecursive(root: unknown): boolean {
  const stack: unknown[] = [root];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === null || typeof current !== "object") continue;
    if (Array.isArray(current)) {
      for (const item of current) stack.push(item);
      continue;
    }
    for (const key of Object.keys(current)) {
      if (PROTOTYPE_KEYS.has(key)) return true;
      stack.push((current as Record<string, unknown>)[key]);
    }
  }
  return false;
}

function postNetworkRead(
  transport: CosmosTransport,
  endpoint: string,
  body: JsonRecord,
  signal?: AbortSignal,
): Promise<JsonRecord> {
  return transport.postJson(endpoint, body, {
    maxRetries: MAX_READ_RETRIES,
    timeoutMs: COSMOS_NETWORK_REQUEST_TIMEOUT_MS,
    signal,
  });
}

function postNetworkMutation(
  transport: CosmosTransport,
  endpoint: string,
  body: JsonRecord,
  signal?: AbortSignal,
): Promise<JsonRecord> {
  return transport.postJson(endpoint, body, {
    maxRetries: 0,
    timeoutMs: COSMOS_NETWORK_REQUEST_TIMEOUT_MS,
    signal,
  });
}

function postNetworkAckMutation(
  transport: CosmosTransport,
  endpoint: string,
  body: JsonRecord,
  signal?: AbortSignal,
): Promise<unknown> {
  return transport.postUnknown(endpoint, body, {
    timeoutMs: COSMOS_NETWORK_REQUEST_TIMEOUT_MS,
    maxRetries: 0,
    allowEmptyBody: true,
    signal,
  });
}

/** Validates a network ACL principal; `SELF` and `TENANT` must have an empty `principalId`. */
export function validateNetworkPrincipal(raw: unknown, endpoint: string): CosmosNetworkPrincipal {
  if (!isRecord(raw)) {
    throw makeValidationError("Invalid principal: expected an object.", endpoint);
  }
  const principalType = raw.principalType;
  if (typeof principalType !== "string" || !PRINCIPAL_TYPE_SET.has(principalType)) {
    throw makeValidationError(
      `Invalid principalType: expected one of ${COSMOS_NETWORK_PRINCIPAL_TYPES.join(", ")}.`,
      endpoint,
    );
  }
  const typed = principalType as CosmosNetworkPrincipalType;
  if (typed === "SELF" || typed === "TENANT") {
    if (raw.principalId !== undefined && raw.principalId !== "") {
      throw makeValidationError(`Invalid principalId: must be empty for ${typed}.`, endpoint);
    }
    return { principalType: typed, principalId: "" };
  }
  return {
    principalType: typed,
    principalId: requireSingleLineText(raw.principalId, "principalId", endpoint),
  };
}

/**
 * Validates a canonical IPv4 (`/8..32`) or IPv6 (`/16..128`) source CIDR.
 * Rejects `/0`, zone IDs, leading IPv4 octet zeros, and IPv4-mapped IPv6 addresses.
 */
export function validateSourceCidr(cidr: unknown, endpoint: string): string {
  if (typeof cidr !== "string" || SINGLE_LINE_DISALLOWED_RE.test(cidr)) {
    throw makeValidationError(
      "Invalid source CIDR: must be a single-line string without control characters.",
      endpoint,
    );
  }
  const trimmed = cidr.trim();
  if (trimmed.length === 0 || /\s/.test(trimmed) || trimmed.includes("%")) {
    throw makeValidationError(
      "Invalid source CIDR: must not be empty or contain whitespace or zone IDs.",
      endpoint,
    );
  }
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx === -1 || trimmed.indexOf("/", slashIdx + 1) !== -1) {
    throw makeValidationError("Invalid source CIDR: must contain exactly one '/'.", endpoint);
  }
  const addr = trimmed.slice(0, slashIdx);
  const prefixStr = trimmed.slice(slashIdx + 1);
  if (!CIDR_PREFIX_RE.test(prefixStr)) {
    throw makeValidationError("Invalid source CIDR: invalid prefix length.", endpoint);
  }
  const prefix = Number(prefixStr);
  const family = isIP(addr);
  if (family === 4) {
    if (!addr.split(".").every((octet) => IPV4_OCTET_RE.test(octet))) {
      throw makeValidationError(
        "Invalid source CIDR: non-canonical leading zeros in IPv4 address.",
        endpoint,
      );
    }
    if (prefix === 0) {
      throw makeValidationError("Invalid source CIDR: /0 is not allowed.", endpoint);
    }
    if (prefix < 8 || prefix > 32) {
      throw makeValidationError(
        "Invalid source CIDR: IPv4 prefix length must be between 8 and 32.",
        endpoint,
      );
    }
    return trimmed;
  }
  if (family === 6) {
    const canonicalHost = new URL(`http://[${addr}]/`).hostname;
    if (IPV4_MAPPED_IPV6_HOST_RE.test(canonicalHost)) {
      throw makeValidationError(
        "Invalid source CIDR: IPv4-mapped IPv6 CIDRs are not allowed; use a native IPv4 CIDR instead.",
        endpoint,
      );
    }
    if (prefix === 0) {
      throw makeValidationError("Invalid source CIDR: /0 is not allowed.", endpoint);
    }
    if (prefix < 16 || prefix > 128) {
      throw makeValidationError(
        "Invalid source CIDR: IPv6 prefix length must be between 16 and 128.",
        endpoint,
      );
    }
    return trimmed;
  }
  throw makeValidationError("Invalid source CIDR: expected a valid IPv4 or IPv6 CIDR.", endpoint);
}

/** Validates a single X.509 certificate PEM block (<= `MAX_NETWORK_PEM_BYTES`), rejecting NUL bytes and private keys. */
export function validateCertificatePem(pem: unknown, endpoint: string): string {
  if (typeof pem !== "string" || pem.trim().length === 0) {
    throw makeValidationError("Invalid certificatePem: must be a non-empty string.", endpoint);
  }
  if (pem.includes("\0")) {
    throw makeValidationError("Invalid certificatePem: must not contain NUL bytes.", endpoint);
  }
  if (Buffer.byteLength(pem, "utf8") > MAX_NETWORK_PEM_BYTES) {
    throw makeValidationError(
      `Invalid certificatePem: exceeds ${MAX_NETWORK_PEM_BYTES} UTF-8 bytes.`,
      endpoint,
    );
  }
  if (PRIVATE_KEY_PEM_RE.test(pem)) {
    throw makeValidationError(
      "Invalid certificatePem: private keys are not allowed in certificate uploads.",
      endpoint,
    );
  }
  const trimmed = pem.trim();
  const body = trimmed.slice(CERT_PEM_BEGIN.length, -CERT_PEM_END.length);
  if (
    !trimmed.startsWith(CERT_PEM_BEGIN) ||
    !trimmed.endsWith(CERT_PEM_END) ||
    body.trim().length === 0 ||
    body.includes("-----")
  ) {
    throw makeValidationError(
      "Invalid certificatePem: must contain exactly one BEGIN CERTIFICATE / END CERTIFICATE block and nothing else.",
      endpoint,
    );
  }
  return pem;
}

/** Validates a public-only JWKS JSON object (<= `MAX_NETWORK_JWKS_BYTES`), rejecting prototype keys and private JWK parameters. */
export function validateJwksJson(jwksJson: unknown, endpoint: string): string {
  if (typeof jwksJson !== "string" || jwksJson.trim().length === 0) {
    throw makeValidationError("Invalid jwksJson: must be a non-empty JSON string.", endpoint);
  }
  if (Buffer.byteLength(jwksJson, "utf8") > MAX_NETWORK_JWKS_BYTES) {
    throw makeValidationError(
      `Invalid jwksJson: exceeds ${MAX_NETWORK_JWKS_BYTES} UTF-8 bytes.`,
      endpoint,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(jwksJson);
  } catch {
    throw makeValidationError("Invalid jwksJson: must be valid JSON.", endpoint);
  }
  if (!isPlainObject(parsed)) {
    throw makeValidationError("Invalid jwksJson: must parse to a plain JSON object.", endpoint);
  }
  if (hasPrototypeKeyRecursive(parsed)) {
    throw makeValidationError("Invalid jwksJson: disallowed prototype property name.", endpoint);
  }
  for (const param of JWK_PRIVATE_KEY_PARAMS) {
    if (Object.hasOwn(parsed, param)) {
      throw makeValidationError(
        "Invalid jwksJson: private key material is not allowed in JWKS.",
        endpoint,
      );
    }
  }
  if (!Array.isArray(parsed.keys)) {
    throw makeValidationError("Invalid jwksJson: must contain a keys array.", endpoint);
  }
  for (const key of parsed.keys) {
    if (!isPlainObject(key)) {
      throw makeValidationError(
        "Invalid jwksJson: every entry in keys must be a plain JSON object.",
        endpoint,
      );
    }
    for (const param of JWK_PRIVATE_KEY_PARAMS) {
      if (Object.hasOwn(key, param)) {
        throw makeValidationError(
          "Invalid jwksJson: private key material is not allowed in JWKS.",
          endpoint,
        );
      }
    }
  }
  return JSON.stringify(parsed);
}

/** Validates a single-line HTTPS OIDC issuer URL without whitespace or userinfo. */
export function validateOidcIssuerUrl(issuer: unknown, endpoint: string): string {
  const trimmed = requireSingleLineText(issuer, "issuer", endpoint);
  if (!isValidHttpsUrl(trimmed)) {
    throw makeValidationError(
      "Invalid issuer: must be an https:// URL without whitespace or userinfo.",
      endpoint,
    );
  }
  return trimmed;
}

function parseNetworkHealth(raw: unknown): CosmosPrivateNetworkHealth | undefined {
  if (!isRecord(raw)) return undefined;
  return {
    status: asString(raw.status),
    reasons: asStringArray(raw.reasons),
  };
}

function parsePrivateNetwork(raw: JsonRecord): CosmosPrivateNetwork {
  return {
    tunnelId: asString(raw.tunnel_id) ?? "",
    name: asString(raw.name) ?? "",
    status: asString(raw.status),
    version: parseProtoInt64(raw.version),
    tunnelDomain: asString(raw.tunnel_domain),
    autoApproveCa: typeof raw.auto_approve_ca === "boolean" ? raw.auto_approve_ca : undefined,
    sourceCidrs: asStringArray(raw.source_cidrs),
    health: parseNetworkHealth(raw.health),
    createdAt: asString(raw.created_at),
    updatedAt: asString(raw.updated_at),
    archivedAt: asString(raw.archived_at),
  };
}

function requireTunnelObject(data: JsonRecord, endpoint: string): CosmosPrivateNetwork {
  if (!isRecord(data.tunnel)) {
    throw makeInvalidResponseError(
      "Cosmos private network response was missing tunnel object.",
      502,
      endpoint,
    );
  }
  return parsePrivateNetwork(data.tunnel);
}

function parseNetworkGrant(raw: unknown, field: string, endpoint: string): CosmosNetworkGrant {
  if (!isPlainObject(raw)) {
    throw makeInvalidResponseError(
      `Cosmos private network response had invalid ${field} entry.`,
      502,
      endpoint,
    );
  }
  const principalType = raw.principal_type;
  if (typeof principalType !== "string" || principalType.trim().length === 0) {
    throw makeInvalidResponseError(
      `Cosmos private network response had ${field} entry missing principal_type.`,
      502,
      endpoint,
    );
  }
  return {
    principalType,
    principalId: asRawString(raw.principal_id) ?? "",
  };
}

function parseNetworkGrants(raw: unknown, field: string, endpoint: string): CosmosNetworkGrant[] {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) {
    throw makeInvalidResponseError(
      `Cosmos private network response had invalid ${field} array.`,
      502,
      endpoint,
    );
  }
  return raw.map((item) => parseNetworkGrant(item, field, endpoint));
}

function parseNetworkCa(raw: unknown): CosmosPrivateNetworkCa | undefined {
  if (!isRecord(raw)) return undefined;
  return {
    fingerprint: asString(raw.fingerprint) ?? "",
    status: asString(raw.status),
    subject: asString(raw.subject),
    issuer: asString(raw.issuer),
    notBefore: asString(raw.not_before),
    notAfter: asString(raw.not_after),
    createdAt: asString(raw.created_at),
  };
}

function parseFederationRule(raw: unknown): CosmosPrivateNetworkFederationRule | undefined {
  if (!isRecord(raw)) return undefined;
  return {
    ruleId: asString(raw.rule_id) ?? "",
    issuer: asString(raw.issuer) ?? "",
    subject: asString(raw.subject) ?? "",
    hasJwks: Boolean(raw.has_jwks || raw.jwks_json),
    createdAt: asString(raw.created_at),
  };
}

function parseNetworkReplicaRoutes(raw: unknown): CosmosPrivateNetworkReplicaRoute[] {
  if (!Array.isArray(raw)) return [];
  const out: CosmosPrivateNetworkReplicaRoute[] = [];
  for (const item of raw) {
    if (typeof item === "string") {
      if (item.length > 0) out.push({ route: item });
      continue;
    }
    if (!isPlainObject(item)) continue;
    const route = asString(item.route) ?? asString(item.name);
    if (!route) continue;
    const egress = asString(item.egress);
    const rawLastErrorReason = asString(item.last_error_reason);
    const redactedLastErrorReason =
      rawLastErrorReason !== undefined ? redactCosmosSecretObject(rawLastErrorReason) : undefined;
    const lastErrorReason =
      typeof redactedLastErrorReason === "string" ? redactedLastErrorReason : rawLastErrorReason;
    const lastErrorAt = asString(item.last_error_at);
    out.push({
      route,
      ...(egress !== undefined ? { egress } : {}),
      ...(lastErrorReason !== undefined ? { lastErrorReason } : {}),
      ...(lastErrorAt !== undefined ? { lastErrorAt } : {}),
    });
  }
  return out;
}

function parseNetworkReplica(raw: unknown): CosmosPrivateNetworkReplica | undefined {
  if (!isRecord(raw)) return undefined;
  return {
    replicaId: asString(raw.replica_id),
    attached: raw.attached === true,
    connectorVersion: asString(raw.connector_version),
    configHash: asString(raw.config_hash),
    connectedAt: asString(raw.connected_at),
    lastHeartbeatAt: asString(raw.last_heartbeat_at),
    statusReportedAt: asString(raw.status_reported_at ?? raw.statusReportedAt),
    status: asString(raw.status),
    routes: parseNetworkReplicaRoutes(raw.routes),
  };
}

function parseActivityItem(raw: unknown): CosmosPrivateNetworkActivityItem | undefined {
  if (!isRecord(raw)) return undefined;
  const rawSummary = asString(raw.summary) ?? asString(raw.message);
  const redactedSummary =
    rawSummary !== undefined
      ? redactCosmosSecretObject(rawSummary, MAX_REDACT_DEPTH, isNetworkRedactedKey)
      : undefined;
  const summary = typeof redactedSummary === "string" ? redactedSummary : undefined;
  const redactedDetails = isPlainObject(raw.details)
    ? redactCosmosSecretObject(raw.details, MAX_REDACT_DEPTH, isNetworkRedactedKey)
    : undefined;
  const details = isRecord(redactedDetails) ? redactedDetails : undefined;
  return {
    id: asString(raw.id) ?? asString(raw.event_id),
    eventType: asString(raw.event_type) ?? asString(raw.type),
    actor: asString(raw.actor) ?? asString(raw.created_by),
    timestamp: asString(raw.timestamp) ?? asString(raw.created_at),
    summary,
    details,
  };
}

function parseInstallTokenMeta(raw: unknown): CosmosPrivateNetworkInstallTokenMeta | undefined {
  if (!isRecord(raw)) return undefined;
  return {
    tokenId: asString(raw.token_id) ?? "",
    createdAt: asString(raw.created_at),
    expiresAt: asString(raw.expires_at),
    revokedAt: asString(raw.revoked_at),
    usedAt: asString(raw.used_at),
    createdBy: asString(raw.created_by),
    status:
      raw.status === undefined
        ? undefined
        : typeof raw.status === "string" && raw.status.length > 0
          ? raw.status
          : "UNRECOGNIZED",
  };
}

function parseNetworkRoute(raw: unknown, endpoint: string): CosmosPrivateNetworkRoute | undefined {
  if (!isRecord(raw)) return undefined;
  return {
    name: asString(raw.name) ?? "",
    routeGeneration: parseProtoInt64(raw.route_generation),
    upstream: asString(raw.upstream),
    status: asString(raw.status),
    grants: parseNetworkGrants(raw.grants, "route.grants", endpoint),
  };
}

function parseUnverifiedNetworkMutationAck(
  raw: unknown,
  endpoint: string,
): CosmosPrivateNetworkMutationAck {
  if (isRecord(raw) && !Array.isArray(raw) && raw.success === false) {
    throw new CosmosApiError({
      message: "Cosmos private network mutation reported failure.",
      status: 502,
      code: "MUTATION_REJECTED",
      retryable: false,
      endpoint,
    });
  }
  if (!isPlainObject(raw)) {
    return { recognized: false, message: "succeeded, response shape unrecognized" };
  }
  if (Object.keys(raw).length === 0) {
    return { recognized: true, message: "succeeded" };
  }
  const summary: JsonRecord = {};
  if (raw.success === true) summary.success = true;
  for (const key of RECOGNIZED_ACK_OBJECT_KEYS) {
    if (isPlainObject(raw[key])) summary[key] = raw[key];
  }
  for (const key of RECOGNIZED_ACK_STRING_KEYS) {
    if (typeof raw[key] === "string") summary[key] = raw[key];
  }
  const tokenMeta = isPlainObject(raw.token)
    ? parseInstallTokenMeta(raw.token)
    : typeof raw.token_id === "string"
      ? parseInstallTokenMeta(raw)
      : undefined;
  if (Object.keys(summary).length === 0 && tokenMeta === undefined) {
    return { recognized: false, message: "succeeded, response shape unrecognized" };
  }
  const redactedSummary = redactCosmosSecretObject(summary, MAX_REDACT_DEPTH, isNetworkRedactedKey);
  const data: JsonRecord = isRecord(redactedSummary) ? { ...redactedSummary } : {};
  if (tokenMeta !== undefined) {
    // Allowlist-parsed via parseInstallTokenMeta after top-level redaction so the "token" key does not blank tokenId/status.
    data.token = redactCosmosSecretObject(tokenMeta, MAX_REDACT_DEPTH, isNetworkRedactedKey);
  }
  return {
    recognized: true,
    message: "succeeded",
    data,
  };
}

function serializePrincipal(principal: CosmosNetworkPrincipal): JsonRecord {
  return {
    principal_type: principal.principalType,
    principal_id: principal.principalId,
  };
}

async function postCertFingerprintAction(
  transport: CosmosTransport,
  endpoint: string,
  params: PrivateNetworkCertFingerprintParams,
): Promise<CosmosPrivateNetworkMutationAck> {
  const tunnelId = requireSingleLineText(params.tunnelId, "tunnelId", endpoint);
  const fingerprint = requireSingleLineText(params.fingerprint, "fingerprint", endpoint);
  const data = await postNetworkAckMutation(
    transport,
    endpoint,
    { tunnel_id: tunnelId, fingerprint },
    params.signal,
  );
  return parseUnverifiedNetworkMutationAck(data, endpoint);
}

/** Lists private networks (15 s timeout, read retries enabled). */
export async function listPrivateNetworks(
  transport: CosmosTransport,
  params?: ListPrivateNetworksParams,
): Promise<{ networks: CosmosPrivateNetwork[] }> {
  const endpoint = "/cloud-networks/networks/list";
  const body: JsonRecord = {};
  if (params?.includeArchived !== undefined) {
    if (typeof params.includeArchived !== "boolean") {
      throw makeValidationError("Invalid includeArchived: expected a boolean.", endpoint);
    }
    body.include_archived = params.includeArchived;
  }
  const data = await postNetworkRead(transport, endpoint, body, params?.signal);
  if (!Array.isArray(data.tunnels)) {
    throw makeInvalidResponseError(
      "Cosmos private networks response was missing tunnels array.",
      502,
      endpoint,
    );
  }
  const networks: CosmosPrivateNetwork[] = [];
  for (const item of data.tunnels) {
    if (isRecord(item)) networks.push(parsePrivateNetwork(item));
  }
  return { networks };
}

/** Fetches a private network along with its CAs, federation rules, and default grants, verifying returned `tunnelId`. */
export async function getPrivateNetwork(
  transport: CosmosTransport,
  tunnelId: string,
  signal?: AbortSignal,
): Promise<GetPrivateNetworkResult> {
  const endpoint = "/cloud-networks/networks/get";
  const validId = requireSingleLineText(tunnelId, "tunnelId", endpoint);
  const data = await postNetworkRead(transport, endpoint, { tunnel_id: validId }, signal);
  const network = requireTunnelObject(data, endpoint);
  requireResponseId(network.tunnelId, validId, "private network", endpoint);

  if (data.cas !== undefined && data.cas !== null && !Array.isArray(data.cas)) {
    throw makeInvalidResponseError(
      "Cosmos private network response had invalid cas array.",
      502,
      endpoint,
    );
  }
  const cas: CosmosPrivateNetworkCa[] = [];
  if (Array.isArray(data.cas)) {
    for (const item of data.cas) {
      const parsed = parseNetworkCa(item);
      if (parsed) cas.push(parsed);
    }
  }

  if (
    data.federation_rules !== undefined &&
    data.federation_rules !== null &&
    !Array.isArray(data.federation_rules)
  ) {
    throw makeInvalidResponseError(
      "Cosmos private network response had invalid federation_rules array.",
      502,
      endpoint,
    );
  }
  const federationRules: CosmosPrivateNetworkFederationRule[] = [];
  if (Array.isArray(data.federation_rules)) {
    for (const item of data.federation_rules) {
      const parsed = parseFederationRule(item);
      if (parsed) federationRules.push(parsed);
    }
  }

  const defaultGrants = parseNetworkGrants(data.default_grants, "default_grants", endpoint);

  return {
    network,
    cas,
    federationRules,
    defaultGrants,
  };
}

/** Fetches the private-network connector policy (15 s timeout), rejecting unrecognized non-empty response shapes. */
export async function getPrivateNetworkPolicy(
  transport: CosmosTransport,
  signal?: AbortSignal,
): Promise<CosmosPrivateNetworkPolicy> {
  const endpoint = "/cloud-networks/networks/policy";
  const data = await postNetworkRead(transport, endpoint, {}, signal);
  if (!isRecord(data)) {
    throw makeInvalidResponseError(
      "Cosmos private network policy response was not an object.",
      502,
      endpoint,
    );
  }
  if (Object.keys(data).length > 0 && !KNOWN_POLICY_KEYS.some((key) => key in data)) {
    throw makeInvalidResponseError(
      "Unrecognized private network policy response shape.",
      502,
      endpoint,
    );
  }
  return {
    connectorChart: asString(data.connector_chart),
    latestConnectorVersion: asString(data.latest_connector_version),
    connectorImage: asString(data.connector_image),
    connectorBinary: asString(data.connector_binary),
  };
}

/** Lists connector replicas for `tunnelId` (15 s timeout), redacting route `lastErrorReason`. */
export async function listPrivateNetworkReplicas(
  transport: CosmosTransport,
  tunnelId: string,
  signal?: AbortSignal,
): Promise<{ replicas: CosmosPrivateNetworkReplica[] }> {
  const endpoint = "/cloud-networks/networks/replicas";
  const validId = requireSingleLineText(tunnelId, "tunnelId", endpoint);
  const data = await postNetworkRead(transport, endpoint, { tunnel_id: validId }, signal);
  if (!Array.isArray(data.replicas)) {
    throw makeInvalidResponseError(
      "Cosmos private network replicas response was missing replicas array.",
      502,
      endpoint,
    );
  }
  const replicas: CosmosPrivateNetworkReplica[] = [];
  for (const item of data.replicas) {
    const parsed = parseNetworkReplica(item);
    if (parsed) replicas.push(parsed);
  }
  return { replicas };
}

/** Lists paginated activity items for `tunnelId` (`pageSize` in `1..200`, 15 s timeout) with secret redaction. */
export async function listPrivateNetworkActivity(
  transport: CosmosTransport,
  params: ListPrivateNetworkActivityParams,
): Promise<ListPrivateNetworkActivityResult> {
  const endpoint = "/cloud-networks/networks/activity";
  const tunnelId = requireSingleLineText(params.tunnelId, "tunnelId", endpoint);
  const body: JsonRecord = { tunnel_id: tunnelId };
  if (params.pageSize !== undefined) {
    if (
      typeof params.pageSize !== "number" ||
      !Number.isSafeInteger(params.pageSize) ||
      params.pageSize < 1 ||
      params.pageSize > MAX_ACTIVITY_PAGE_SIZE
    ) {
      throw makeValidationError(
        `Invalid pageSize: must be an integer between 1 and ${MAX_ACTIVITY_PAGE_SIZE}.`,
        endpoint,
      );
    }
    body.page_size = params.pageSize;
  }
  if (params.pageToken !== undefined) {
    body.page_token = requireSingleLineText(params.pageToken, "pageToken", endpoint);
  }
  const data = await postNetworkRead(transport, endpoint, body, params.signal);
  const rawList = Array.isArray(data.events)
    ? data.events
    : Array.isArray(data.activity)
      ? data.activity
      : Array.isArray(data.items)
        ? data.items
        : undefined;
  if (rawList === undefined) {
    throw makeInvalidResponseError(
      "Unrecognized private network activity response shape.",
      502,
      endpoint,
    );
  }
  const events: CosmosPrivateNetworkActivityItem[] = [];
  for (const item of rawList) {
    const parsed = parseActivityItem(item);
    if (parsed) events.push(parsed);
  }
  const nextPageToken = asString(data.next_page_token) ?? asString(data.nextPageToken);
  return {
    events,
    ...(nextPageToken !== undefined ? { nextPageToken } : {}),
  };
}

/** Lists install-token metadata (never raw secrets) for `tunnelId` (15 s timeout). */
export async function listPrivateNetworkInstallTokens(
  transport: CosmosTransport,
  tunnelId: string,
  signal?: AbortSignal,
): Promise<{ tokens: CosmosPrivateNetworkInstallTokenMeta[] }> {
  const endpoint = "/cloud-networks/install-tokens/list";
  const validId = requireSingleLineText(tunnelId, "tunnelId", endpoint);
  const data = await postNetworkRead(transport, endpoint, { tunnel_id: validId }, signal);
  if (!Array.isArray(data.tokens)) {
    throw makeInvalidResponseError(
      "Cosmos install tokens response was missing tokens array.",
      502,
      endpoint,
    );
  }
  const tokens: CosmosPrivateNetworkInstallTokenMeta[] = [];
  for (const item of data.tokens) {
    const parsed = parseInstallTokenMeta(item);
    if (parsed) tokens.push(parsed);
  }
  return { tokens };
}

/** Lists routes and ACL grants for `tunnelId` (15 s timeout). */
export async function listPrivateNetworkRoutes(
  transport: CosmosTransport,
  tunnelId: string,
  signal?: AbortSignal,
): Promise<{ routes: CosmosPrivateNetworkRoute[] }> {
  const endpoint = "/cloud-networks/routes/list";
  const validId = requireSingleLineText(tunnelId, "tunnelId", endpoint);
  const data = await postNetworkRead(transport, endpoint, { tunnel_id: validId }, signal);
  if (!Array.isArray(data.routes)) {
    throw makeInvalidResponseError(
      "Cosmos private network routes response was missing routes array.",
      502,
      endpoint,
    );
  }
  const routes: CosmosPrivateNetworkRoute[] = [];
  for (const item of data.routes) {
    const parsed = parseNetworkRoute(item, endpoint);
    if (parsed) routes.push(parsed);
  }
  return { routes };
}

/** Creates a private network with `idempotencyKey` (15 s timeout, zero retries). */
export async function createPrivateNetwork(
  transport: CosmosTransport,
  params: CreatePrivateNetworkParams,
): Promise<CreatePrivateNetworkResult> {
  const endpoint = "/cloud-networks/networks/create";
  const name = validateDisplayName(params.name, "name", endpoint);
  const idempotencyKey = validateIdempotencyKey(params.idempotencyKey, endpoint);
  const body: JsonRecord = { idempotency_key: idempotencyKey, name };
  if (params.autoApproveCa !== undefined) {
    if (typeof params.autoApproveCa !== "boolean") {
      throw makeValidationError("Invalid autoApproveCa: expected a boolean.", endpoint);
    }
    body.auto_approve_ca = params.autoApproveCa;
  }
  const data = await postNetworkMutation(transport, endpoint, body, params.signal);
  const network = requireTunnelObject(data, endpoint);
  requireResponseId(network.tunnelId, undefined, "private network", endpoint);
  return { network, idempotencyKey };
}

/** Updates a private network's `name` and/or `autoApproveCa` with `expectedVersion` optimistic lock; zero retries. */
export async function updatePrivateNetwork(
  transport: CosmosTransport,
  params: UpdatePrivateNetworkParams,
): Promise<{ network: CosmosPrivateNetwork }> {
  const endpoint = "/cloud-networks/networks/update";
  const tunnelId = requireSingleLineText(params.tunnelId, "tunnelId", endpoint);
  const expectedVersion = requirePositiveSafeInt(
    params.expectedVersion,
    "expectedVersion",
    endpoint,
  );
  if (params.name === undefined && params.autoApproveCa === undefined) {
    throw makeValidationError(
      "Invalid update: at least one of name or autoApproveCa must be provided.",
      endpoint,
    );
  }
  const body: JsonRecord = { tunnel_id: tunnelId, expected_version: expectedVersion };
  if (params.name !== undefined) {
    body.name = validateDisplayName(params.name, "name", endpoint);
  }
  if (params.autoApproveCa !== undefined) {
    if (typeof params.autoApproveCa !== "boolean") {
      throw makeValidationError("Invalid autoApproveCa: expected a boolean.", endpoint);
    }
    body.auto_approve_ca = params.autoApproveCa;
  }
  const data = await postNetworkMutation(transport, endpoint, body, params.signal);
  const network = requireTunnelObject(data, endpoint);
  requireResponseId(network.tunnelId, tunnelId, "private network", endpoint);
  return { network };
}

/** Archives a private network and verifies returned `tunnelId`; zero automatic retries. */
export async function archivePrivateNetwork(
  transport: CosmosTransport,
  tunnelId: string,
  signal?: AbortSignal,
): Promise<{ network: CosmosPrivateNetwork }> {
  const endpoint = "/cloud-networks/networks/archive";
  const validId = requireSingleLineText(tunnelId, "tunnelId", endpoint);
  const data = await postNetworkMutation(transport, endpoint, { tunnel_id: validId }, signal);
  const network = requireTunnelObject(data, endpoint);
  requireResponseId(network.tunnelId, validId, "private network", endpoint);
  return { network };
}

/** Replaces source CIDRs (<= `MAX_SOURCE_CIDRS`) with `expectedVersion` optimistic lock; zero retries. */
export async function setPrivateNetworkSourceCidrs(
  transport: CosmosTransport,
  params: SetPrivateNetworkSourceCidrsParams,
): Promise<{ network: CosmosPrivateNetwork }> {
  const endpoint = "/cloud-networks/networks/set-source-cidrs";
  const tunnelId = requireSingleLineText(params.tunnelId, "tunnelId", endpoint);
  const expectedVersion = requirePositiveSafeInt(
    params.expectedVersion,
    "expectedVersion",
    endpoint,
  );
  if (!Array.isArray(params.sourceCidrs)) {
    throw makeValidationError("Invalid sourceCidrs: expected an array.", endpoint);
  }
  if (params.sourceCidrs.length > MAX_SOURCE_CIDRS) {
    throw makeValidationError(
      `Invalid sourceCidrs: exceeds maximum of ${MAX_SOURCE_CIDRS} entries.`,
      endpoint,
    );
  }
  const sourceCidrs = params.sourceCidrs.map((cidr) => validateSourceCidr(cidr, endpoint));
  const data = await postNetworkMutation(
    transport,
    endpoint,
    { tunnel_id: tunnelId, source_cidrs: sourceCidrs, expected_version: expectedVersion },
    params.signal,
  );
  const network = requireTunnelObject(data, endpoint);
  requireResponseId(network.tunnelId, tunnelId, "private network", endpoint);
  return { network };
}

/** Revokes an install token and returns a recognized/unrecognized ack; zero automatic retries. */
export async function revokePrivateNetworkInstallToken(
  transport: CosmosTransport,
  params: RevokePrivateNetworkInstallTokenParams,
): Promise<CosmosPrivateNetworkMutationAck> {
  const endpoint = "/cloud-networks/install-tokens/revoke";
  const tunnelId = requireSingleLineText(params.tunnelId, "tunnelId", endpoint);
  const tokenId = requireSingleLineText(params.tokenId, "tokenId", endpoint);
  const data = await postNetworkAckMutation(
    transport,
    endpoint,
    { tunnel_id: tunnelId, token_id: tokenId },
    params.signal,
  );
  return parseUnverifiedNetworkMutationAck(data, endpoint);
}

/** Registers a validated public X.509 CA PEM (<= `MAX_NETWORK_PEM_BYTES`); zero automatic retries. */
export async function registerPrivateNetworkCa(
  transport: CosmosTransport,
  params: RegisterPrivateNetworkCaParams,
): Promise<CosmosPrivateNetworkMutationAck> {
  const endpoint = "/cloud-networks/cas/register";
  const tunnelId = requireSingleLineText(params.tunnelId, "tunnelId", endpoint);
  const certificatePem = validateCertificatePem(params.certificatePem, endpoint);
  const data = await postNetworkAckMutation(
    transport,
    endpoint,
    { tunnel_id: tunnelId, certificate_pem: certificatePem },
    params.signal,
  );
  return parseUnverifiedNetworkMutationAck(data, endpoint);
}

/** Approves a CA certificate by fingerprint; zero automatic retries. */
export function approvePrivateNetworkCa(
  transport: CosmosTransport,
  params: PrivateNetworkCertFingerprintParams,
): Promise<CosmosPrivateNetworkMutationAck> {
  return postCertFingerprintAction(transport, "/cloud-networks/cas/approve", params);
}

/** Revokes a CA certificate by fingerprint; zero automatic retries. */
export function revokePrivateNetworkCa(
  transport: CosmosTransport,
  params: PrivateNetworkCertFingerprintParams,
): Promise<CosmosPrivateNetworkMutationAck> {
  return postCertFingerprintAction(transport, "/cloud-networks/cas/revoke", params);
}

/** Revokes a server certificate by fingerprint; zero automatic retries. */
export function revokePrivateNetworkServerCert(
  transport: CosmosTransport,
  params: PrivateNetworkCertFingerprintParams,
): Promise<CosmosPrivateNetworkMutationAck> {
  return postCertFingerprintAction(transport, "/cloud-networks/server-certs/revoke", params);
}

/** Creates an OIDC federation rule with validated HTTPS issuer, optional public-only JWKS, and `idempotencyKey`; zero retries. */
export async function createPrivateNetworkFederationRule(
  transport: CosmosTransport,
  params: CreatePrivateNetworkFederationRuleParams,
): Promise<CreatePrivateNetworkFederationRuleResult> {
  const endpoint = "/cloud-networks/federation-rules/create";
  const tunnelId = requireSingleLineText(params.tunnelId, "tunnelId", endpoint);
  const idempotencyKey = validateIdempotencyKey(params.idempotencyKey, endpoint);
  const issuer = validateOidcIssuerUrl(params.issuer, endpoint);
  const subject = requireSingleLineText(params.subject, "subject", endpoint);
  const body: JsonRecord = {
    tunnel_id: tunnelId,
    idempotency_key: idempotencyKey,
    issuer,
    subject,
  };
  if (params.jwksJson !== undefined) {
    body.jwks_json = validateJwksJson(params.jwksJson, endpoint);
  }
  const data = await postNetworkAckMutation(transport, endpoint, body, params.signal);
  return { ...parseUnverifiedNetworkMutationAck(data, endpoint), idempotencyKey };
}

/** Deletes a federation rule by ID; zero automatic retries. */
export async function deletePrivateNetworkFederationRule(
  transport: CosmosTransport,
  params: DeletePrivateNetworkFederationRuleParams,
): Promise<CosmosPrivateNetworkMutationAck> {
  const endpoint = "/cloud-networks/federation-rules/delete";
  const tunnelId = requireSingleLineText(params.tunnelId, "tunnelId", endpoint);
  const ruleId = requireSingleLineText(params.ruleId, "ruleId", endpoint);
  const data = await postNetworkAckMutation(
    transport,
    endpoint,
    { tunnel_id: tunnelId, rule_id: ruleId },
    params.signal,
  );
  return parseUnverifiedNetworkMutationAck(data, endpoint);
}

/** Grants or revokes a route ACL principal guarded by `expectedRouteGeneration`; zero automatic retries. */
export async function grantPrivateNetworkRoute(
  transport: CosmosTransport,
  params: GrantPrivateNetworkRouteParams,
): Promise<CosmosPrivateNetworkMutationAck> {
  const endpoint = "/cloud-networks/routes/grant";
  const tunnelId = requireSingleLineText(params.tunnelId, "tunnelId", endpoint);
  const route = requireSingleLineText(params.route, "route", endpoint);
  const principal = validateNetworkPrincipal(params.principal, endpoint);
  if (typeof params.granted !== "boolean") {
    throw makeValidationError("Invalid granted: expected a boolean.", endpoint);
  }
  const expectedRouteGeneration = requirePositiveSafeInt(
    params.expectedRouteGeneration,
    "expectedRouteGeneration",
    endpoint,
  );
  const data = await postNetworkAckMutation(
    transport,
    endpoint,
    {
      tunnel_id: tunnelId,
      route,
      principal: serializePrincipal(principal),
      granted: params.granted,
      expected_route_generation: expectedRouteGeneration,
    },
    params.signal,
  );
  return parseUnverifiedNetworkMutationAck(data, endpoint);
}

/** Replaces default route ACL grants (<= `MAX_NETWORK_PRINCIPALS`) guarded by `expectedVersion`; zero retries. */
export async function setPrivateNetworkDefaultGrants(
  transport: CosmosTransport,
  params: SetPrivateNetworkDefaultGrantsParams,
): Promise<CosmosPrivateNetworkMutationAck> {
  const endpoint = "/cloud-networks/routes/default-grant";
  const tunnelId = requireSingleLineText(params.tunnelId, "tunnelId", endpoint);
  const expectedVersion = requirePositiveSafeInt(
    params.expectedVersion,
    "expectedVersion",
    endpoint,
  );
  if (!Array.isArray(params.principals)) {
    throw makeValidationError("Invalid principals: expected an array.", endpoint);
  }
  if (params.principals.length > MAX_NETWORK_PRINCIPALS) {
    throw makeValidationError(
      `Invalid principals: exceeds maximum of ${MAX_NETWORK_PRINCIPALS} entries.`,
      endpoint,
    );
  }
  const principals = params.principals.map((principal) =>
    serializePrincipal(validateNetworkPrincipal(principal, endpoint)),
  );
  const data = await postNetworkAckMutation(
    transport,
    endpoint,
    { tunnel_id: tunnelId, expected_version: expectedVersion, principals },
    params.signal,
  );
  return parseUnverifiedNetworkMutationAck(data, endpoint);
}

/** TUI-only secret mutation: mints a new connector install token (never returned to LLM tools); zero automatic retries. */
export async function createPrivateNetworkInstallToken(
  transport: CosmosTransport,
  tunnelId: string,
  signal?: AbortSignal,
): Promise<CosmosPrivateNetworkInstallTokenSecret> {
  const endpoint = "/cloud-networks/install-tokens/create";
  const validId = requireSingleLineText(tunnelId, "tunnelId", endpoint);
  const data = await postNetworkMutation(transport, endpoint, { tunnel_id: validId }, signal);
  const installToken = asString(data.install_token);
  if (!installToken) {
    throw makeInvalidResponseError(
      "Cosmos install token response was missing install_token.",
      502,
      endpoint,
    );
  }
  const tokenId = asString(data.token_id);
  const expiresAt = asString(data.expires_at);
  return {
    installToken,
    ...(tokenId !== undefined ? { tokenId } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
  };
}
