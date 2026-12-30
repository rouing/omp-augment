/**
 * @module cosmos/uploads
 * SSRF-guarded signed PUT artifact uploads, image/file validation, markdown link formatting,
 * secret-file denylist checks, and best-effort artifact cleanup.
 * Depends on `client-core`, `client/agents`, and `types`.
 */

import { createHash } from "node:crypto";
import type { LookupAddress } from "node:dns";
import { lookup as dnsLookup } from "node:dns/promises";
import { constants as fsConstants } from "node:fs";
import { open as openFile, realpath, stat, type FileHandle } from "node:fs/promises";
import type { ClientRequest, IncomingMessage } from "node:http";
import { request as httpsRequest, type RequestOptions } from "node:https";
import { BlockList, isIP } from "node:net";
import { basename, extname, relative, resolve, sep } from "node:path";

import {
  CONTROL_CHAR_RE,
  SINGLE_LINE_DISALLOWED_RE,
  stripControlChars,
  type CosmosTransport,
} from "./client-core.ts";
import {
  createArtifactUpload,
  deleteHostedArtifact,
  finalizeHostedArtifact,
} from "./client/agents.ts";
import type { CosmosHostedArtifact } from "./types.ts";

/** Image MIME types accepted by {@link decodeAndValidateImageAttachment}. */
export const ALLOWED_IMAGE_MIME_TYPES: ReadonlySet<string> = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
]);
/** Maximum number of images uploaded in a single turn. */
export const MAX_IMAGES_PER_TURN = 5;
/** Maximum decoded byte size per image attachment (10 MiB). */
export const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
/** Maximum byte size for a local file upload (25 MiB). */
export const MAX_UPLOAD_FILE_BYTES = 25 * 1024 * 1024;
/** Per-artifact `deleteHostedArtifact` POST cleanup timeout in milliseconds during failure cleanup. */
export const CLEANUP_DELETE_TIMEOUT_MS = 5_000;
/** Default signed PUT upload timeout in milliseconds. */
export const DEFAULT_UPLOAD_PUT_TIMEOUT_MS = 120_000;

export const LLM_UPLOAD_SECRET_DENYLIST_NOTE =
  "Secret/credential files and directories (.git, .ssh, .aws, .gnupg, .omp, .augment, .kube, .docker, .config/gh, .azure/accessTokens.json, .env*, *.env, *.key, *.pem, rotated *.key.*/*.pem.* backups, *.p12, *.pfx, *.jks, *.keystore, *.ppk, *.tfstate, *.tfvars, *.kdbx, id_rsa*, id_ed25519*, id_ecdsa*, id_dsa*, secrets.ya?ml, service-account*.json, token.json, .vault-token, kubeconfig, .htpasswd, auth.json, agent-secrets.json, mcp.json, agent.db*, config.json, keystore.properties, google-services.json, play-publisher.json, credentials*, .netrc, .npmrc, .git-credentials, .pgpass, .pypirc, and *.bak/*.old/*.orig/*.backup copies of blocked secret filenames) are blocked.";

const DENIED_DIR_SEGMENTS: Readonly<Record<string, true>> = {
  ".git": true,
  ".ssh": true,
  ".aws": true,
  ".gnupg": true,
  ".omp": true,
  ".augment": true,
  ".kube": true,
  ".docker": true,
};

const DENIED_EXACT_NAMES: Readonly<Record<string, true>> = {
  "auth.json": true,
  "agent-secrets.json": true,
  "mcp.json": true,
  "config.json": true,
  "keystore.properties": true,
  "google-services.json": true,
  "play-publisher.json": true,
  "secrets.yaml": true,
  "secrets.yml": true,
  "token.json": true,
  ".vault-token": true,
  kubeconfig: true,
  ".htpasswd": true,
  ".netrc": true,
  ".npmrc": true,
  ".git-credentials": true,
  ".pgpass": true,
  ".pypirc": true,
};

const DENIED_SUFFIXES: readonly string[] = [
  ".env",
  ".key",
  ".pem",
  ".p12",
  ".pfx",
  ".jks",
  ".keystore",
  ".ppk",
  ".tfstate",
  ".tfvars",
  ".kdbx",
];

const DENIED_PREFIXES: readonly string[] = [
  ".env",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
  "id_dsa",
  "agent.db",
  "credentials",
];

const BACKUP_SUFFIXES: readonly string[] = [".bak", ".old", ".orig", ".backup"];
const ROTATED_KEY_WORD_RE =
  /^(?:bak|old|orig|backup|prev|save|sav|tmp|rot|rotated|new|copy|disabled|enc)$/;
const DIGITS_ONLY_RE = /^\d+$/;

function isRotatedKeySegment(part: string): boolean {
  if (ROTATED_KEY_WORD_RE.test(part)) return true;
  return part.split(/[-_]/).every((sub) => DIGITS_ONLY_RE.test(sub));
}

function isRotatedKeyFilename(seg: string): boolean {
  const keyIdx = seg.lastIndexOf(".key.");
  const pemIdx = seg.lastIndexOf(".pem.");
  const idx = Math.max(keyIdx, pemIdx);
  if (idx === -1) return false;
  const tail = seg.slice(idx + 5);
  if (tail.length === 0) return false;
  return tail.split(".").every(isRotatedKeySegment);
}

function matchDeniedFileSegment(seg: string): string | undefined {
  if (Object.hasOwn(DENIED_EXACT_NAMES, seg)) {
    return `denied filename "${seg}"`;
  }
  if (seg.startsWith("service-account") && seg.endsWith(".json")) {
    return 'denied file pattern "service-account*.json"';
  }
  for (const prefix of DENIED_PREFIXES) {
    if (seg.startsWith(prefix)) {
      return `denied file pattern "${prefix}*"`;
    }
  }
  for (const suffix of DENIED_SUFFIXES) {
    if (seg.endsWith(suffix)) {
      return `denied file pattern "*${suffix}"`;
    }
  }
  if (isRotatedKeyFilename(seg)) {
    return 'denied rotated key file pattern "*.key.*/*.pem.*"';
  }
  return undefined;
}

function toLowerPathSegments(filePath: string): string[] {
  return filePath
    .split(/[\\/]+/)
    .filter((seg) => seg.length > 0)
    .map((seg) => seg.toLowerCase());
}

function stripBackupSuffixes(seg: string): { base: string; stripped: boolean } {
  let base = seg;
  let stripped = false;
  while (true) {
    const suf = BACKUP_SUFFIXES.find((s) => base.endsWith(s));
    if (!suf) break;
    base = base.slice(0, -suf.length);
    stripped = true;
  }
  return { base, stripped };
}

function findDeniedSecretDir(segments: readonly string[]): string | undefined {
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i] ?? "";
    const next = segments[i + 1] ?? "";
    if (Object.hasOwn(DENIED_DIR_SEGMENTS, seg)) {
      return `denied directory segment "${seg}"`;
    }
    if (seg === ".config" && next === "gh") {
      return 'denied directory path ".config/gh"';
    }
    if (seg === ".azure" && stripBackupSuffixes(next).base === "accesstokens.json") {
      return 'denied credential path ".azure/accessTokens.json"';
    }
  }
  return undefined;
}

/**
 * Checks whether a candidate LLM upload path matches any denied credential directory,
 * secret filename, or backup copy (`.bak`/`.old`/`.orig`/`.backup`).
 * Returns a human-readable denial reason, or `undefined` when permitted.
 */
export function isDeniedLlmUploadPath(filePath: string): string | undefined {
  const segments = toLowerPathSegments(filePath);
  const dirMatch = findDeniedSecretDir(segments);
  if (dirMatch) return dirMatch;
  for (const seg of segments) {
    const direct = matchDeniedFileSegment(seg);
    if (direct) return direct;
    const { base, stripped } = stripBackupSuffixes(seg);
    if (stripped && base.length > 0) {
      const bakMatch = matchDeniedFileSegment(base);
      if (bakMatch) {
        return `denied backup copy of ${bakMatch}`;
      }
    }
  }
  return undefined;
}

const MAX_MARKDOWN_FILENAME_CHARS = 120;
const MAX_IMAGE_BASE64_CHARS = Math.ceil(MAX_IMAGE_BYTES / 3) * 4;
const READ_CHUNK_BYTES = 64 * 1024;
const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9a-z]+$/;
const MARKDOWN_URL_FORBIDDEN_RE = /[\s()[\]\\]/;
const MARKDOWN_NAME_FORBIDDEN_RE = /[[\]()\\]/g;
const STRICT_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const SAFE_ERROR_CODE_RE = /^[A-Za-z0-9_-]{1,40}$/;
const CLEANUP_FAILURE_WARNING =
  "Cleanup of uploaded artifact(s) failed; link(s) may still be live.";

const FORBIDDEN_AUTH_HEADERS: Readonly<Record<string, true>> = {
  authorization: true,
  cookie: true,
  "x-api-key": true,
  "x-auth-token": true,
  "proxy-authorization": true,
};

const ALLOWED_EXACT_PUT_HEADERS: Readonly<Record<string, true>> = {
  "content-type": true,
  "content-md5": true,
  "cache-control": true,
  "content-disposition": true,
};

const IMAGE_EXT_BY_MIME: Readonly<Record<string, string>> = {
  "image/png": "png",
  "image/jpeg": "jpg",
  "image/webp": "webp",
  "image/gif": "gif",
};

const MIME_BY_EXT: Readonly<Record<string, string>> = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".txt": "text/plain",
  ".md": "text/markdown",
  ".markdown": "text/markdown",
  ".json": "application/json",
  ".csv": "text/csv",
  ".log": "text/plain",
  ".xml": "application/xml",
  ".yaml": "application/yaml",
  ".yml": "application/yaml",
  ".pdf": "application/pdf",
  ".zip": "application/zip",
  ".gz": "application/gzip",
  ".tar": "application/x-tar",
  ".html": "text/html",
  ".htm": "text/html",
  ".svg": "image/svg+xml",
};

// Keep IPv4 and IPv6 lists separate: Node's BlockList matches ::ffff:0:0/96 against plain IPv4 checks.
const BLOCKED_IPV4_LIST = buildBlockedIpv4List();
const GLOBAL_UNICAST_IPV6_LIST = buildGlobalUnicastIpv6List();
const BLOCKED_GLOBAL_IPV6_LIST = buildBlockedGlobalIpv6List();

function buildBlockedIpv4List(): BlockList {
  const list = new BlockList();
  list.addSubnet("0.0.0.0", 8, "ipv4");
  list.addSubnet("10.0.0.0", 8, "ipv4");
  list.addSubnet("100.64.0.0", 10, "ipv4");
  list.addSubnet("127.0.0.0", 8, "ipv4");
  list.addSubnet("169.254.0.0", 16, "ipv4");
  list.addSubnet("172.16.0.0", 12, "ipv4");
  list.addSubnet("192.0.0.0", 24, "ipv4");
  list.addSubnet("192.0.2.0", 24, "ipv4");
  list.addSubnet("192.88.99.0", 24, "ipv4");
  list.addSubnet("192.168.0.0", 16, "ipv4");
  list.addSubnet("198.18.0.0", 15, "ipv4");
  list.addSubnet("198.51.100.0", 24, "ipv4");
  list.addSubnet("203.0.113.0", 24, "ipv4");
  list.addSubnet("224.0.0.0", 4, "ipv4");
  list.addSubnet("240.0.0.0", 4, "ipv4");
  return list;
}

function buildGlobalUnicastIpv6List(): BlockList {
  const list = new BlockList();
  list.addSubnet("2000::", 3, "ipv6");
  return list;
}

function buildBlockedGlobalIpv6List(): BlockList {
  const list = new BlockList();
  list.addSubnet("2001::", 23, "ipv6");
  list.addSubnet("2001:db8::", 32, "ipv6");
  list.addSubnet("2002::", 16, "ipv6");
  list.addSubnet("3fff::", 20, "ipv6");
  return list;
}

/**
 * Returns `true` for invalid, scoped/zone-bearing, loopback, private, link-local,
 * non-global-unicast, or otherwise SSRF-blocked IPv4/IPv6 addresses.
 */
export function isBlockedIpAddress(rawAddress: string): boolean {
  const unbracketed =
    rawAddress.startsWith("[") && rawAddress.endsWith("]") ? rawAddress.slice(1, -1) : rawAddress;
  if (unbracketed.length === 0 || unbracketed.includes("%")) return true;
  const addr = unbracketed.toLowerCase();
  const family = isIP(addr);
  if (family === 0) return true;
  if (family === 4) return BLOCKED_IPV4_LIST.check(addr, "ipv4");
  if (!GLOBAL_UNICAST_IPV6_LIST.check(addr, "ipv6")) return true;
  return BLOCKED_GLOBAL_IPV6_LIST.check(addr, "ipv6");
}

/** Injectable DNS lookup returning all resolved addresses in verbatim order for SSRF validation. */
export type DnsLookupAll = (
  hostname: string,
  options: { all: true; verbatim: true },
) => Promise<LookupAddress[]>;

/** Validated HTTPS signed PUT URL paired with the pinned IP address/family to prevent DNS rebinding. */
export interface ValidatedUploadUrl {
  url: URL;
  hostname: string;
  pinnedAddress: string;
  pinnedFamily: number;
}

function isForbiddenHostname(host: string): boolean {
  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal"
  );
}

/**
 * Validates that a signed PUT URL uses HTTPS on port 443 with no credentials, no forbidden
 * hostname, and resolves exclusively to non-blocked IP addresses.
 * Returns the pinned address/family to prevent DNS rebinding during the PUT request.
 */
export async function validateSignedUploadUrl(
  rawUrl: string,
  lookupImpl?: DnsLookupAll,
): Promise<ValidatedUploadUrl> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error("Invalid artifact upload URL.");
  }
  if (url.protocol !== "https:") {
    throw new Error("Artifact upload URL must use https.");
  }
  if (url.username.length > 0 || url.password.length > 0) {
    throw new Error("Artifact upload URL must not include credentials.");
  }
  if (url.port !== "" && url.port !== "443") {
    throw new Error("Artifact upload URL must use port 443.");
  }
  const lowered = url.hostname.toLowerCase();
  const unbracketed =
    lowered.startsWith("[") && lowered.endsWith("]") ? lowered.slice(1, -1) : lowered;
  const host = unbracketed.replace(/\.+$/, "");
  if (host.length === 0 || host.includes("%")) {
    throw new Error("Artifact upload URL has an invalid host.");
  }
  if (isForbiddenHostname(host)) {
    throw new Error("Artifact upload URL host is forbidden.");
  }
  const literalFamily = isIP(host);
  if (literalFamily !== 0) {
    if (isBlockedIpAddress(host)) {
      throw new Error("Artifact upload URL resolves to a blocked IP address.");
    }
    return { url, hostname: host, pinnedAddress: host, pinnedFamily: literalFamily };
  }
  let lookupResult: LookupAddress[] | LookupAddress;
  try {
    lookupResult = await (lookupImpl ?? dnsLookup)(host, { all: true, verbatim: true });
  } catch {
    throw new Error("Artifact upload host resolution failed.");
  }
  if (!Array.isArray(lookupResult) || lookupResult.length === 0) {
    throw new Error("Artifact upload host resolved to no addresses.");
  }
  for (const entry of lookupResult) {
    if (!entry || typeof entry.address !== "string" || isBlockedIpAddress(entry.address)) {
      throw new Error("Artifact upload URL resolves to a blocked IP address.");
    }
  }
  const first = lookupResult[0];
  const pinnedFamily = first ? isIP(first.address) : 0;
  if (!first || (pinnedFamily !== 4 && pinnedFamily !== 6)) {
    throw new Error("Artifact upload URL resolves to a blocked IP address.");
  }
  return { url, hostname: host, pinnedAddress: first.address, pinnedFamily };
}

/** Validates server-supplied signed PUT headers against CRLF/control chars, expected host, and exact `byteLength`. */
export function validateRequiredPutHeaders(
  rawHeaders: Readonly<Record<string, string>>,
  urlHost: string,
  byteLength: number,
): Record<string, string> {
  const out: Record<string, string> = {};
  const expectedLength = String(byteLength);
  const expectedHost = urlHost.toLowerCase();
  for (const [rawKey, value] of Object.entries(rawHeaders)) {
    if (typeof value !== "string") {
      throw new Error("Artifact upload header value must be a string.");
    }
    if (
      rawKey.length === 0 ||
      rawKey !== rawKey.trim() ||
      CONTROL_CHAR_RE.test(rawKey) ||
      CONTROL_CHAR_RE.test(value)
    ) {
      throw new Error("Artifact upload header contains disallowed control characters.");
    }
    const key = rawKey.toLowerCase();
    if (!HTTP_HEADER_NAME_RE.test(key)) {
      throw new Error("Artifact upload header name is invalid.");
    }
    if (Object.hasOwn(FORBIDDEN_AUTH_HEADERS, key)) {
      throw new Error("Artifact upload header is forbidden.");
    }
    if (Object.hasOwn(out, key)) {
      throw new Error("Duplicate artifact upload header.");
    }
    if (key === "host") {
      if (value.toLowerCase() !== expectedHost) {
        throw new Error("Artifact upload host header does not match target URL host.");
      }
      out[key] = value;
      continue;
    }
    if (key === "content-length") {
      if (value !== expectedLength) {
        throw new Error("Artifact upload content-length header does not match payload size.");
      }
      out[key] = value;
      continue;
    }
    const allowed =
      Object.hasOwn(ALLOWED_EXACT_PUT_HEADERS, key) ||
      key.startsWith("x-goog-") ||
      key.startsWith("x-amz-");
    if (!allowed) {
      throw new Error("Artifact upload header is not allowed.");
    }
    out[key] = value;
  }
  out["content-length"] = expectedLength;
  return out;
}

/** Injectable `node:https` request factory for testing signed PUT uploads. */
export type HttpsRequestFn = (
  options: RequestOptions,
  callback: (res: IncomingMessage) => void,
) => ClientRequest;

/** Parameters for {@link putSignedArtifactBytes}; `timeoutMs` defaults to {@link DEFAULT_UPLOAD_PUT_TIMEOUT_MS}. */
export interface PutSignedArtifactBytesParams {
  signedPutUrl: string;
  bytes: Buffer;
  requiredHeaders: Readonly<Record<string, string>>;
  signal?: AbortSignal;
  timeoutMs?: number;
  lookupImpl?: DnsLookupAll;
  requestImpl?: HttpsRequestFn;
}

function extractSafeErrorCode(err: unknown): string {
  if (err && typeof err === "object" && "code" in err && typeof err.code === "string") {
    if (SAFE_ERROR_CODE_RE.test(err.code)) return err.code;
  }
  return "NETWORK_ERROR";
}

function makePinnedLookup(validated: ValidatedUploadUrl): NonNullable<RequestOptions["lookup"]> {
  return (hostname, options, callback) => {
    void hostname;
    if (options.all) {
      callback(null, [{ address: validated.pinnedAddress, family: validated.pinnedFamily }]);
      return;
    }
    callback(null, validated.pinnedAddress, validated.pinnedFamily);
  };
}

/**
 * Uploads `bytes` via HTTPS PUT using a DNS-pinned lookup derived from {@link validateSignedUploadUrl}.
 * Rejects immediately if `signal` is already aborted; defaults timeout to {@link DEFAULT_UPLOAD_PUT_TIMEOUT_MS}.
 */
export async function putSignedArtifactBytes(params: PutSignedArtifactBytesParams): Promise<void> {
  if (params.signal?.aborted) {
    throw new Error("Artifact upload aborted.");
  }
  const validated = await validateSignedUploadUrl(params.signedPutUrl, params.lookupImpl);
  if (params.signal?.aborted) {
    throw new Error("Artifact upload aborted.");
  }
  const headers = validateRequiredPutHeaders(
    params.requiredHeaders,
    validated.hostname,
    params.bytes.length,
  );
  const effectiveTimeoutMs =
    params.timeoutMs !== undefined && Number.isFinite(params.timeoutMs) && params.timeoutMs > 0
      ? params.timeoutMs
      : DEFAULT_UPLOAD_PUT_TIMEOUT_MS;
  const timeoutSignal = AbortSignal.timeout(effectiveTimeoutMs);
  const combinedSignal = params.signal
    ? AbortSignal.any([params.signal, timeoutSignal])
    : timeoutSignal;
  const doRequest: HttpsRequestFn = params.requestImpl ?? httpsRequest;
  const reqOptions: RequestOptions = {
    method: "PUT",
    hostname: validated.hostname,
    port: 443,
    path: `${validated.url.pathname}${validated.url.search}`,
    headers,
    ...(isIP(validated.hostname) === 0 ? { servername: validated.hostname } : {}),
    signal: combinedSignal,
    lookup: makePinnedLookup(validated),
  };

  const { promise, resolve, reject } = Promise.withResolvers<void>();
  let settled = false;
  let req: ClientRequest | undefined;
  const finishError = (err: Error): void => {
    if (settled) return;
    settled = true;
    combinedSignal.removeEventListener("abort", onCombinedAbort);
    reject(err);
  };
  const finishOk = (): void => {
    if (settled) return;
    settled = true;
    combinedSignal.removeEventListener("abort", onCombinedAbort);
    resolve();
  };
  const onCombinedAbort = (): void => {
    const isTimeout = timeoutSignal.aborted && !params.signal?.aborted;
    finishError(new Error(isTimeout ? "Artifact upload timed out." : "Artifact upload aborted."));
    req?.destroy?.();
  };
  const handleNetworkError = (err: unknown): void => {
    if (timeoutSignal.aborted && !params.signal?.aborted) {
      finishError(new Error("Artifact upload timed out."));
      return;
    }
    const code = extractSafeErrorCode(err);
    if (params.signal?.aborted || code === "ABORT_ERR") {
      finishError(new Error("Artifact upload aborted."));
      return;
    }
    finishError(new Error(`Artifact upload network error (${code}).`));
  };
  combinedSignal.addEventListener("abort", onCombinedAbort, { once: true });
  try {
    req = doRequest(reqOptions, (res) => {
      const statusCode = res.statusCode ?? 0;
      if (statusCode < 200 || statusCode >= 300) {
        res.on("error", () => {});
        res.destroy();
        finishError(new Error(`Artifact upload failed (HTTP ${statusCode}).`));
        return;
      }
      res.resume();
      finishOk();
    });
    req.on("error", handleNetworkError);
    req.end(params.bytes);
  } catch (err) {
    handleNetworkError(err);
  }
  await promise;
}

/**
 * Validates that `canonicalUrl` is credential-free HTTPS free of markdown/control chars,
 * and sanitizes `filename` to a safe bounded display label (falling back to `"attachment"`).
 */
export function sanitizeMarkdownLinkParts(
  filename: string,
  canonicalUrl: string,
): { filename: string; url: string } {
  let parsed: URL;
  try {
    parsed = new URL(canonicalUrl);
  } catch {
    throw new Error("Invalid artifact canonical URL.");
  }
  if (parsed.protocol !== "https:") {
    throw new Error("Artifact canonical URL must use https.");
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new Error("Artifact canonical URL must not include credentials.");
  }
  if (
    MARKDOWN_URL_FORBIDDEN_RE.test(canonicalUrl) ||
    SINGLE_LINE_DISALLOWED_RE.test(canonicalUrl)
  ) {
    throw new Error("Artifact canonical URL contains disallowed characters.");
  }
  const cleanedName = stripControlChars(filename)
    .replace(/\p{Cf}/gu, "")
    .replace(MARKDOWN_NAME_FORBIDDEN_RE, "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_MARKDOWN_FILENAME_CHARS)
    .trim();
  return {
    filename: cleanedName.length > 0 ? cleanedName : "attachment",
    url: canonicalUrl,
  };
}

/** Formats a sanitized markdown link (`[name](url)`) or image embed (`![name](url)`). */
export function formatMarkdownArtifactLink(
  filename: string,
  canonicalUrl: string,
  asImage: boolean,
): string {
  const safe = sanitizeMarkdownLinkParts(filename, canonicalUrl);
  return asImage ? `![${safe.filename}](${safe.url})` : `[${safe.filename}](${safe.url})`;
}

/** Raw base64-encoded image attachment submitted by the host UI. */
export interface AttachedImageInput {
  data: string;
  mimeType: string;
}

/** Validated upload buffer with inferred MIME type, byte length, and lowercase SHA-256 hex digest. */
export interface PreparedUploadPayload {
  filename: string;
  mediaType: string;
  bytes: Buffer;
  sizeBytes: number;
  sha256Hex: string;
}

/** Validates MIME type and strict base64 encoding, decodes bytes, and enforces `1..MAX_IMAGE_BYTES` bounds. */
export function decodeAndValidateImageAttachment(
  raw: AttachedImageInput,
  index: number,
): PreparedUploadPayload {
  const mediaType = raw.mimeType.trim().toLowerCase();
  if (!ALLOWED_IMAGE_MIME_TYPES.has(mediaType)) {
    throw new Error(`Unsupported image MIME type: ${mediaType || "empty"}.`);
  }
  if (typeof raw.data !== "string" || raw.data.length === 0 || raw.data.length % 4 !== 0) {
    throw new Error(`Image attachment ${index + 1} is not valid base64.`);
  }
  if (raw.data.length > MAX_IMAGE_BASE64_CHARS) {
    throw new Error(
      `Image attachment ${index + 1} exceeds ${MAX_IMAGE_BYTES} byte limit or is empty.`,
    );
  }
  if (!STRICT_BASE64_RE.test(raw.data)) {
    throw new Error(`Image attachment ${index + 1} is not valid base64.`);
  }
  const padding = raw.data.endsWith("==") ? 2 : raw.data.endsWith("=") ? 1 : 0;
  const estimatedBytes = (raw.data.length / 4) * 3 - padding;
  if (estimatedBytes <= 0 || estimatedBytes > MAX_IMAGE_BYTES) {
    throw new Error(
      `Image attachment ${index + 1} exceeds ${MAX_IMAGE_BYTES} byte limit or is empty.`,
    );
  }
  const bytes = Buffer.from(raw.data, "base64");
  if (bytes.length === 0 || bytes.length > MAX_IMAGE_BYTES) {
    throw new Error(
      `Image attachment ${index + 1} exceeds ${MAX_IMAGE_BYTES} byte limit or is empty.`,
    );
  }
  const sha256Hex = createHash("sha256").update(bytes).digest("hex");
  const ext = IMAGE_EXT_BY_MIME[mediaType] ?? "bin";
  return {
    filename: `image-${index + 1}.${ext}`,
    mediaType,
    bytes,
    sizeBytes: bytes.length,
    sha256Hex,
  };
}

async function readHandleBytesCapped(handle: FileHandle, maxBytes: number): Promise<Buffer> {
  const maxRead = maxBytes + 1;
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  while (totalBytes < maxRead) {
    const chunkSize = Math.min(READ_CHUNK_BYTES, maxRead - totalBytes);
    const buf = Buffer.alloc(chunkSize);
    const { bytesRead } = await handle.read(buf, 0, chunkSize, null);
    if (bytesRead === 0) break;
    chunks.push(bytesRead === chunkSize ? buf : buf.subarray(0, bytesRead));
    totalBytes += bytesRead;
  }
  if (totalBytes > maxBytes) {
    throw new Error(`Upload file exceeds ${maxBytes} byte limit.`);
  }
  if (chunks.length === 0) return Buffer.alloc(0);
  return chunks.length === 1 ? (chunks[0] ?? Buffer.alloc(0)) : Buffer.concat(chunks, totalBytes);
}

/** Returns `true` when `target` is strictly nested under `root` using platform path separators. */
export function isStrictlyInsideDir(target: string, root: string): boolean {
  const prefix = root.endsWith(sep) ? root : `${root}${sep}`;
  return target.startsWith(prefix);
}

/**
 * Opens `filePath` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, verifies it is a non-empty regular
 * file within {@link MAX_UPLOAD_FILE_BYTES}, and returns its bytes, inferred MIME type, and SHA-256 hex.
 */
export async function readLocalFileForUpload(filePath: string): Promise<PreparedUploadPayload> {
  const flags = fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK;
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- opened with O_RDONLY | O_NOFOLLOW | O_NONBLOCK and verified as a bounded regular file
  const handle = await openFile(filePath, flags);
  let bytes: Buffer;
  try {
    const st = await handle.stat();
    if (!st.isFile()) {
      throw new Error("Upload path must be a regular file.");
    }
    if (st.size <= 0 || st.size > MAX_UPLOAD_FILE_BYTES) {
      throw new Error(`Upload file must be between 1 and ${MAX_UPLOAD_FILE_BYTES} bytes.`);
    }
    bytes = await readHandleBytesCapped(handle, MAX_UPLOAD_FILE_BYTES);
    if (bytes.length === 0) {
      throw new Error("Upload file is empty.");
    }
  } finally {
    await handle.close();
  }
  const filename = basename(filePath);
  const mediaType = MIME_BY_EXT[extname(filename).toLowerCase()] ?? "application/octet-stream";
  const sha256Hex = createHash("sha256").update(bytes).digest("hex");
  return {
    filename,
    mediaType,
    bytes,
    sizeBytes: bytes.length,
    sha256Hex,
  };
}

/** Workspace-relative file payload returned by {@link readLocalFileForLlmUpload}. */
export interface LlmLocalFileUploadData {
  bytes: Uint8Array;
  filename: string;
  relativePath: string;
  mediaType: string;
  sizeBytes: number;
  sha256Hex: string;
}

/**
 * Reads a workspace-contained local file for LLM upload up to `maxBytes` (default {@link MAX_UPLOAD_FILE_BYTES}).
 * Rejects missing `cwd`, control characters, non-positive `maxBytes`, symlinks, and secret-denylisted paths.
 */
export async function readLocalFileForLlmUpload(
  filePath: string,
  cwd: string | undefined,
  maxBytes = MAX_UPLOAD_FILE_BYTES,
): Promise<LlmLocalFileUploadData> {
  if (typeof cwd !== "string" || cwd.trim().length === 0) {
    throw new Error("Blocked local file upload: working directory (cwd) is unavailable.");
  }
  if (
    typeof filePath !== "string" ||
    filePath.trim().length === 0 ||
    SINGLE_LINE_DISALLOWED_RE.test(filePath)
  ) {
    throw new Error(
      "Blocked local file upload: file path must be non-empty and free of control characters.",
    );
  }
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    throw new Error("Blocked local file upload: maxBytes must be a positive safe integer.");
  }
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- canonicalizing caller-supplied cwd before containment checks
  const cwdReal = await realpath(cwd);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- verifying canonicalized cwdReal is a directory
  const cwdStat = await stat(cwdReal);
  if (!cwdStat.isDirectory()) {
    throw new Error("Blocked local file upload: working directory (cwd) is not a directory.");
  }
  const candidatePath = resolve(cwdReal, filePath);
  if (!isStrictlyInsideDir(candidatePath, cwdReal)) {
    throw new Error("Blocked local file upload: path escapes the working directory.");
  }
  const candidateDenied = isDeniedLlmUploadPath(relative(cwdReal, candidatePath));
  if (candidateDenied) {
    throw new Error(`Blocked local file upload (${candidateDenied}).`);
  }
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- candidatePath is inside cwdReal and opened with O_NOFOLLOW | O_NONBLOCK
  const fh = await openFile(
    candidatePath,
    fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK,
  );
  try {
    const st = await fh.stat();
    if (!st.isFile()) {
      throw new Error("Blocked local file upload: target must be a regular file.");
    }
    if (st.nlink > 1) {
      throw new Error("Blocked local file upload: hard-linked files are not allowed.");
    }
    if (st.size > maxBytes) {
      throw new Error(`Blocked local file upload: file exceeds ${maxBytes} byte limit.`);
    }
    const fdReal =
      process.platform === "linux"
        ? // eslint-disable-next-line security/detect-non-literal-fs-filename -- resolving open file descriptor via /proc/self/fd
          await realpath(`/proc/self/fd/${fh.fd}`)
        : // eslint-disable-next-line security/detect-non-literal-fs-filename -- candidatePath verified inside cwdReal above
          await realpath(candidatePath);
    if (!isStrictlyInsideDir(fdReal, cwdReal)) {
      throw new Error(
        "Blocked local file upload: resolved file path escapes the working directory.",
      );
    }
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- fdReal verified inside cwdReal and compared against open handle dev/ino
    const realSt = await stat(fdReal);
    if (st.dev !== realSt.dev || st.ino !== realSt.ino) {
      throw new Error("Blocked local file upload: file identity changed while opening.");
    }
    const relReal = relative(cwdReal, fdReal);
    const absSegments = toLowerPathSegments(fdReal);
    const resolvedDenied = findDeniedSecretDir(absSegments) ?? isDeniedLlmUploadPath(relReal);
    if (resolvedDenied) {
      throw new Error(`Blocked local file upload (${resolvedDenied}).`);
    }
    const bytes = await readHandleBytesCapped(fh, maxBytes);
    const filename = basename(fdReal);
    const mediaType = MIME_BY_EXT[extname(filename).toLowerCase()] ?? "application/octet-stream";
    const sha256Hex = createHash("sha256").update(bytes).digest("hex");
    return {
      bytes,
      filename,
      relativePath: relReal.split(sep).join("/"),
      mediaType,
      sizeBytes: bytes.byteLength,
      sha256Hex,
    };
  } finally {
    await fh.close().catch(() => {});
  }
}

/** Best-effort `deleteHostedArtifact` POST cleanup for each non-empty artifact ID (5s timeout each); returns IDs that failed cleanup. */
export async function cleanupUploadedArtifacts(
  transport: CosmosTransport,
  artifactIds: readonly string[],
): Promise<string[]> {
  const ids = artifactIds.filter((id) => id.length > 0);
  if (ids.length === 0) return [];
  const failedIds: string[] = [];
  for (const id of ids) {
    try {
      await deleteHostedArtifact(transport, id, AbortSignal.timeout(CLEANUP_DELETE_TIMEOUT_MS));
    } catch {
      failedIds.push(id);
    }
  }
  return failedIds;
}

function appendCleanupFailure(err: unknown, failedIds: readonly string[]): Error {
  const base = err instanceof Error ? err : new Error(String(err));
  if (failedIds.length === 0) return base;
  const wrapped = new Error(`${CLEANUP_FAILURE_WARNING} ${base.message}`, { cause: base });
  Object.assign(wrapped, { cleanupFailedIds: [...failedIds] });
  return wrapped;
}

/** Parameters for {@link uploadHostedBytes}; computes SHA-256 when `sha256Hex` is omitted. */
export interface UploadHostedBytesParams {
  transport: CosmosTransport;
  bytes: Buffer;
  mediaType: string;
  filename: string;
  sha256Hex?: string;
  label?: string;
  signal?: AbortSignal;
  timeoutMs?: number;
  lookupImpl?: DnsLookupAll;
  requestImpl?: HttpsRequestFn;
}

async function uploadSingleArtifact(
  params: UploadHostedBytesParams,
  onCreated: (hostedArtifactId: string) => void,
): Promise<CosmosHostedArtifact> {
  const sha256Hex = params.sha256Hex ?? createHash("sha256").update(params.bytes).digest("hex");
  const init = await createArtifactUpload(params.transport, {
    mediaType: params.mediaType,
    sizeBytes: params.bytes.length,
    sha256Hex,
    label: params.label,
    filename: params.filename,
    signal: params.signal,
  });
  onCreated(init.hostedArtifactId);
  await putSignedArtifactBytes({
    signedPutUrl: init.signedPutUrl,
    bytes: params.bytes,
    requiredHeaders: init.requiredHeaders,
    signal: params.signal,
    timeoutMs: params.timeoutMs,
    lookupImpl: params.lookupImpl,
    requestImpl: params.requestImpl,
  });
  return finalizeHostedArtifact(params.transport, {
    hostedArtifactId: init.hostedArtifactId,
    filename: params.filename,
    signal: params.signal,
  });
}

/**
 * Runs init -> signed PUT -> finalize for a single buffer, attempting best-effort cleanup of any
 * created artifact ID on failure (attaching `cleanupFailedIds` to the thrown error if cleanup fails).
 */
export async function uploadHostedBytes(
  params: UploadHostedBytesParams,
): Promise<CosmosHostedArtifact> {
  const createdIds: string[] = [];
  try {
    return await uploadSingleArtifact(params, (id) => {
      createdIds.push(id);
    });
  } catch (err) {
    const failedIds = await cleanupUploadedArtifacts(params.transport, createdIds);
    throw appendCleanupFailure(err, failedIds);
  }
}

/** Uploaded artifact paired with its sanitized filename. */
export interface UploadedArtifactResult {
  filename: string;
  artifact: CosmosHostedArtifact;
}

/** Parameters for {@link uploadAttachedImages}; supplies either raw `images` or pre-validated `prepared` payloads. */
export interface UploadAttachedImagesParams {
  transport: CosmosTransport;
  images?: readonly AttachedImageInput[];
  prepared?: readonly PreparedUploadPayload[];
  beforeItem?: () => void | Promise<void>;
  signal?: AbortSignal;
  timeoutMs?: number;
  lookupImpl?: DnsLookupAll;
  requestImpl?: HttpsRequestFn;
}

/**
 * Uploads 1 to {@link MAX_IMAGES_PER_TURN} image attachments sequentially with best-effort cleanup
 * of all created artifact IDs if any item fails.
 */
export async function uploadAttachedImages(
  params: UploadAttachedImagesParams,
): Promise<UploadedArtifactResult[]> {
  const prepared = params.prepared
    ? [...params.prepared]
    : params.images
      ? params.images.map((img, index) => decodeAndValidateImageAttachment(img, index))
      : [];
  if (prepared.length === 0 || prepared.length > MAX_IMAGES_PER_TURN) {
    throw new Error(`Expected between 1 and ${MAX_IMAGES_PER_TURN} image attachments.`);
  }
  const createdIds: string[] = [];
  const results: UploadedArtifactResult[] = [];
  try {
    for (const item of prepared) {
      if (params.beforeItem) await params.beforeItem();
      const artifact = await uploadSingleArtifact(
        {
          transport: params.transport,
          bytes: item.bytes,
          mediaType: item.mediaType,
          filename: item.filename,
          sha256Hex: item.sha256Hex,
          signal: params.signal,
          timeoutMs: params.timeoutMs,
          lookupImpl: params.lookupImpl,
          requestImpl: params.requestImpl,
        },
        (id) => {
          createdIds.push(id);
        },
      );
      results.push({ filename: item.filename, artifact });
    }
    return results;
  } catch (err) {
    const failedIds = await cleanupUploadedArtifacts(params.transport, createdIds);
    throw appendCleanupFailure(err, failedIds);
  }
}
