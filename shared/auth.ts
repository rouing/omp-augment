/**
 * @module shared/auth
 * Shared Augment OAuth login (loopback & paste modes), PKCE helpers, tenant URL validation,
 * and credential resolution for `provider/` and `cosmos/`.
 * Invariant: never reads credential files from disk; callers resolve via OMP `AuthStorage` or env.
 */

import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { arch, platform, release } from "node:os";
import { isPlainObject } from "./utils.ts";

const AUGMENT_CLI_VERSION = "1.3.0";
const UA_TOKEN_RE = /^[\x21-\x7e]+$/;
const UA_DISALLOWED_RE = /[();]/;
const SEMVER_CORE_RE = /^\d+\.\d+\.\d+$/;
const SEMVER_IDENT_RE = /^[0-9A-Za-z-]+$/;

// Linear-time SemVer check (X.Y.Z[-pre][+build]) avoiding nested regex quantifiers.
function isValidNodeSemver(value: string): boolean {
  if (value.length === 0) return false;
  const plusIdx = value.indexOf("+");
  const withoutBuild = plusIdx === -1 ? value : value.slice(0, plusIdx);
  if (plusIdx !== -1) {
    const build = value.slice(plusIdx + 1);
    if (build.length === 0 || !build.split(".").every((part) => SEMVER_IDENT_RE.test(part))) {
      return false;
    }
  }
  const dashIdx = withoutBuild.indexOf("-");
  const core = dashIdx === -1 ? withoutBuild : withoutBuild.slice(0, dashIdx);
  if (!SEMVER_CORE_RE.test(core)) return false;
  if (dashIdx !== -1) {
    const prerelease = withoutBuild.slice(dashIdx + 1);
    if (
      prerelease.length === 0 ||
      !prerelease.split(".").every((part) => SEMVER_IDENT_RE.test(part))
    ) {
      return false;
    }
  }
  return true;
}

/**
 * Builds the Auggie CLI HTTP `User-Agent` matching
 * `augment.cli/<ver>/cli (<platform>; <arch>; <release>; node <ver>)`, falling back to the bare
 * base token if platform/arch/release or Node SemVer fails validation.
 */
export function buildAugmentUserAgent(): string {
  const base = `augment.cli/${AUGMENT_CLI_VERSION}/cli`;
  const parts = [platform(), arch(), release()];
  const nodeVersion = process.versions.node ?? "";
  const validParts = parts.every((p) => UA_TOKEN_RE.test(p) && !UA_DISALLOWED_RE.test(p));
  if (!validParts || !isValidNodeSemver(nodeVersion)) return base;
  return `${base} (${parts[0]}; ${parts[1]}; ${parts[2]}; node ${nodeVersion})`;
}

/** Default process-level Auggie CLI `User-Agent` computed at module load. */
export const AUGMENT_USER_AGENT = buildAugmentUserAgent();
/** Augment OAuth authorization endpoint URL. */
export const AUGMENT_AUTHORIZE_URL = "https://auth.augmentcode.com/authorize";
/** OAuth client ID used for local loopback redirect login. */
export const AUGMENT_LOOPBACK_CLIENT_ID = "auggie-cli";
/** OAuth client ID used for manual JSON-paste login in SSH/headless environments. */
export const AUGMENT_PASTE_CLIENT_ID = "auggie-cli-json-paste";
/** Hard UTF-8 byte cap enforced on pasted OAuth payloads before URL or JSON parsing. */
export const MAX_PASTE_BYTES = 65_536;

const TENANT_SUFFIX = ".augmentcode.com";
const DEFAULT_CALLBACK_TIMEOUT_MS = 600_000;
const SUCCESS_HTML =
  "<!doctype html><html><body><h1>Augment sign-in complete</h1><p>You can close this tab.</p></body></html>";
const ERROR_HTML =
  "<!doctype html><html><body><h1>Augment sign-in failed</h1><p>Return to your terminal for details.</p></body></html>";

export interface AugmentCredentials {
  accessToken: string;
  tenantURL: string;
}

export interface AugmentOAuthCallbacks {
  onAuth: (info: { url: string; instructions?: string }) => void;
  onPrompt: (prompt: {
    message: string;
    placeholder?: string;
    allowEmpty?: boolean;
  }) => Promise<string>;
  onManualCodeInput?: (signal?: AbortSignal) => Promise<string>;
  onProgress?: (message: string) => void;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}

export interface CreateAuthUrlOptions {
  codeChallenge: string;
  clientId: string;
  state: string;
  redirectUri?: string;
}

export interface ExchangeCodeOptions {
  tenantURL: string;
  clientId: string;
  codeVerifier: string;
  redirectUri: string;
  code: string;
  userAgent?: string;
  fetchImpl?: typeof globalThis.fetch;
  signal?: AbortSignal;
}

export interface RunOAuthLoginOptions {
  mode?: "auto" | "loopback" | "paste";
  userAgent?: string;
  fetchImpl?: typeof globalThis.fetch;
  env?: Record<string, string | undefined>;
  platform?: NodeJS.Platform;
  callbackTimeoutMs?: number;
}

interface CallbackPayload {
  code: string;
  state: string;
  tenantURL: string;
}

/**
 * Validates that `raw` is a bare HTTPS origin under `*.augmentcode.com` with no userinfo,
 * non-default port, path, query, or fragment, and returns `url.origin`.
 * Throws an `Error` describing the first violated constraint.
 */
export function validateTenantUrl(raw: string): string {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new Error("Invalid Augment tenant URL: value is empty");
  }
  const trimmed = raw.trim();
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new Error("Invalid Augment tenant URL: malformed URL");
  }
  if (url.protocol !== "https:") {
    throw new Error("Invalid Augment tenant URL: https protocol is required");
  }
  if (url.username || url.password) {
    throw new Error("Invalid Augment tenant URL: userinfo is not allowed");
  }
  if (url.search || trimmed.includes("?")) {
    throw new Error("Invalid Augment tenant URL: query string is not allowed");
  }
  if (url.hash || trimmed.includes("#")) {
    throw new Error("Invalid Augment tenant URL: fragment is not allowed");
  }
  if (url.pathname !== "/") {
    throw new Error("Invalid Augment tenant URL: path must be empty or /");
  }
  if (url.port) {
    throw new Error("Invalid Augment tenant URL: non-default port is not allowed");
  }
  if (!url.hostname.endsWith(TENANT_SUFFIX) || url.hostname.length <= TENANT_SUFFIX.length) {
    throw new Error("Invalid Augment tenant URL: hostname must be a subdomain of augmentcode.com");
  }
  return url.origin;
}

/** Parses packed credential JSON (accepting the `tenantUrl` alias), returning `null` if missing or invalid. */
export function parseAugmentAuth(raw: string | undefined): AugmentCredentials | null {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!isPlainObject(parsed)) {
    return null;
  }
  const record = parsed;
  const accessToken = typeof record.accessToken === "string" ? record.accessToken.trim() : "";
  if (accessToken.length === 0) {
    return null;
  }
  const rawTenant =
    typeof record.tenantURL === "string"
      ? record.tenantURL
      : typeof record.tenantUrl === "string"
        ? record.tenantUrl
        : "";
  try {
    const tenantURL = validateTenantUrl(rawTenant);
    return { accessToken, tenantURL };
  } catch {
    return null;
  }
}

/** Validates and serializes credentials into canonical packed JSON for `AuthStorage`. Throws if empty or invalid. */
export function serializeAugmentAuth(creds: AugmentCredentials): string {
  const accessToken = typeof creds.accessToken === "string" ? creds.accessToken.trim() : "";
  if (accessToken.length === 0) {
    throw new Error("Cannot serialize Augment credentials: accessToken is empty");
  }
  const tenantURL = validateTenantUrl(creds.tenantURL);
  return JSON.stringify({ accessToken, tenantURL });
}

/** Computes an RFC 7636 base64url S256 code challenge for a PKCE verifier. */
export function computeCodeChallenge(codeVerifier: string): string {
  return createHash("sha256").update(codeVerifier).digest("base64url");
}

/** Generates a 32-byte cryptographically random base64url PKCE verifier and matching S256 challenge. */
export function generatePkcePair(): { codeVerifier: string; codeChallenge: string } {
  const codeVerifier = randomBytes(32).toString("base64url");
  return { codeVerifier, codeChallenge: computeCodeChallenge(codeVerifier) };
}

/** Builds the Augment OAuth authorize URL with PKCE, `state`, and `prompt=login`. */
export function createAuthorizationUrl(opts: CreateAuthUrlOptions): string {
  const url = new URL(AUGMENT_AUTHORIZE_URL);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("code_challenge", opts.codeChallenge);
  url.searchParams.set("client_id", opts.clientId);
  url.searchParams.set("state", opts.state);
  url.searchParams.set("prompt", "login");
  if (opts.redirectUri) {
    url.searchParams.set("redirect_uri", opts.redirectUri);
  }
  return url.toString();
}

/**
 * Exchanges an authorization code at `<tenantURL>/token` for a non-refreshable access token.
 * Enforces `redirect: "error"` and a 30s timeout combined with `opts.signal`. Throws on non-2xx or invalid JSON.
 */
export async function exchangeAuthorizationCode(opts: ExchangeCodeOptions): Promise<string> {
  const origin = validateTenantUrl(opts.tenantURL);
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutSignal = AbortSignal.timeout(30_000);
  const signal = opts.signal ? AbortSignal.any([opts.signal, timeoutSignal]) : timeoutSignal;
  const response = await fetchImpl(`${origin}/token`, {
    method: "POST",
    redirect: "error",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": opts.userAgent ?? AUGMENT_USER_AGENT,
      "x-request-id": randomUUID(),
    },
    body: JSON.stringify({
      grant_type: "authorization_code",
      client_id: opts.clientId,
      code_verifier: opts.codeVerifier,
      redirect_uri: opts.redirectUri,
      code: opts.code,
    }),
    signal,
  });
  if (!response.ok) {
    throw new Error(`Augment token exchange failed with HTTP ${response.status}`);
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch (err) {
    if (err instanceof SyntaxError) {
      throw new Error("Augment /token returned invalid JSON", { cause: err });
    }
    throw err;
  }
  const token = isPlainObject(body) ? body.access_token : undefined;
  if (typeof token !== "string" || token.trim().length === 0) {
    throw new Error("Augment token exchange response did not include access_token");
  }
  return token.trim();
}

// Compares OAuth state strings in constant time after verifying equal UTF-8 byte lengths.
function verifyState(expected: string, received: string): boolean {
  const expectedBytes = Buffer.from(expected, "utf8");
  const receivedBytes = Buffer.from(received, "utf8");
  if (expectedBytes.byteLength !== receivedBytes.byteLength) {
    return false;
  }
  return timingSafeEqual(expectedBytes, receivedBytes);
}

// Extracts an optional trimmed string property from a record.
function readStringField(record: Record<string, unknown>, key: string): string {
  const value = record[key];
  return typeof value === "string" ? value.trim() : "";
}

// Converts query params or pasted JSON fields into a validated CallbackPayload.
function validatePayloadFields(
  fields: Record<string, unknown>,
  expectedState: string,
): CallbackPayload {
  const errorCode = readStringField(fields, "error");
  if (errorCode) {
    const description = readStringField(fields, "error_description");
    throw new Error(
      description
        ? `Augment OAuth error: ${errorCode}: ${description}`
        : `Augment OAuth error: ${errorCode}`,
    );
  }
  const code = readStringField(fields, "code");
  const state = readStringField(fields, "state");
  const rawTenant = readStringField(fields, "tenant_url") || readStringField(fields, "tenantUrl");
  if (!code || !state || !rawTenant) {
    throw new Error("Augment OAuth callback payload is missing code, state, or tenant_url");
  }
  if (!verifyState(expectedState, state)) {
    throw new Error("Augment OAuth state mismatch");
  }
  const tenantURL = validateTenantUrl(rawTenant);
  return { code, state, tenantURL };
}

// Parses pasted JSON or a pasted callback URL while enforcing MAX_PASTE_BYTES before parsing.
function parsePastedPayload(raw: string, expectedState: string): CallbackPayload {
  if (typeof raw !== "string") {
    throw new Error("Augment OAuth paste input must be a string");
  }
  if (Buffer.byteLength(raw, "utf8") > MAX_PASTE_BYTES) {
    throw new Error(`Augment OAuth paste input exceeds ${MAX_PASTE_BYTES} bytes`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new Error("Augment OAuth paste input is empty");
  }
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://") || trimmed.startsWith("?")) {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(
        trimmed.startsWith("?") ? `http://127.0.0.1/callback${trimmed}` : trimmed,
      );
    } catch {
      throw new Error("Augment OAuth paste input is not a valid callback URL");
    }
    const params: Record<string, unknown> = Object.fromEntries(parsedUrl.searchParams.entries());
    return validatePayloadFields(params, expectedState);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error("Augment OAuth paste input is not valid JSON");
  }
  if (!isPlainObject(parsed)) {
    throw new Error("Augment OAuth paste input must be a JSON object");
  }
  return validatePayloadFields(parsed, expectedState);
}

// Chooses loopback vs paste mode from explicit options or remote/headless environment signals.
function resolveOAuthMode(opts?: RunOAuthLoginOptions): "loopback" | "paste" {
  if (opts?.mode === "paste" || opts?.mode === "loopback") {
    return opts.mode;
  }
  const env = opts?.env ?? process.env;
  if (env.AUGMENT_OAUTH_MODE === "paste" || env.AUGMENT_OAUTH_MODE === "loopback") {
    return env.AUGMENT_OAUTH_MODE;
  }
  if (env.SSH_CLIENT || env.SSH_TTY || env.SSH_CONNECTION) {
    return "paste";
  }
  const platform = opts?.platform ?? process.platform;
  if (platform === "linux" && !env.DISPLAY && !env.WAYLAND_DISPLAY) {
    return "paste";
  }
  return "loopback";
}

// Writes a fixed HTML response for the loopback OAuth callback.
function writeHtml(res: ServerResponse, statusCode: number, html: string): void {
  res.writeHead(statusCode, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(html);
}

// Runs the JSON-paste OAuth flow for SSH and headless environments.
async function runPasteLogin(
  callbacks: AugmentOAuthCallbacks,
  opts?: RunOAuthLoginOptions,
): Promise<string> {
  const { codeVerifier, codeChallenge } = generatePkcePair();
  const state = randomBytes(8).toString("base64url");
  const authUrl = createAuthorizationUrl({
    codeChallenge,
    clientId: AUGMENT_PASTE_CLIENT_ID,
    state,
  });
  callbacks.onAuth({
    url: authUrl,
    instructions:
      "Open this URL in a browser, complete sign-in, and paste the returned JSON payload.",
  });
  const rawPaste = callbacks.onManualCodeInput
    ? await callbacks.onManualCodeInput(callbacks.signal)
    : await callbacks.onPrompt({
        message: "Paste the Augment OAuth JSON payload",
        placeholder: '{"code":"...","state":"...","tenant_url":"https://...augmentcode.com"}',
      });
  const payload = parsePastedPayload(rawPaste, state);
  callbacks.onProgress?.("Exchanging Augment authorization code...");
  const accessToken = await exchangeAuthorizationCode({
    tenantURL: payload.tenantURL,
    clientId: AUGMENT_PASTE_CLIENT_ID,
    codeVerifier,
    redirectUri: "",
    code: payload.code,
    userAgent: opts?.userAgent,
    fetchImpl: opts?.fetchImpl ?? callbacks.fetch,
    signal: callbacks.signal,
  });
  return serializeAugmentAuth({ accessToken, tenantURL: payload.tenantURL });
}

// Runs the ephemeral 127.0.0.1 loopback OAuth flow with clean teardown.
async function runLoopbackLogin(
  callbacks: AugmentOAuthCallbacks,
  opts?: RunOAuthLoginOptions,
): Promise<string> {
  const { codeVerifier, codeChallenge } = generatePkcePair();
  const state = randomBytes(8).toString("base64url");
  const timeoutMs = opts?.callbackTimeoutMs ?? DEFAULT_CALLBACK_TIMEOUT_MS;
  const deferred = Promise.withResolvers<CallbackPayload>();

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let reqUrl: URL;
    try {
      reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    } catch {
      writeHtml(res, 400, ERROR_HTML);
      return;
    }
    if (reqUrl.pathname !== "/callback") {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not found");
      return;
    }
    const params: Record<string, unknown> = Object.fromEntries(reqUrl.searchParams.entries());
    const receivedState = readStringField(params, "state");
    if (!receivedState || !verifyState(state, receivedState)) {
      writeHtml(res, 400, ERROR_HTML);
      return;
    }
    try {
      const payload = validatePayloadFields(params, state);
      writeHtml(res, 200, SUCCESS_HTML);
      deferred.resolve(payload);
    } catch (err) {
      writeHtml(res, 400, ERROR_HTML);
      deferred.reject(err instanceof Error ? err : new Error("Augment OAuth callback failed"));
    }
  });

  const onAbort = () => deferred.reject(new Error("Augment OAuth login aborted"));
  let timer: NodeJS.Timeout | undefined;
  try {
    const listening = Promise.withResolvers<void>();
    server.once("error", listening.reject);
    server.listen(0, "127.0.0.1", () => listening.resolve());
    await listening.promise;
    const address = server.address();
    if (!address || typeof address === "string") {
      throw new Error("Failed to bind local Augment OAuth callback server");
    }
    const redirectUri = `http://127.0.0.1:${address.port}/callback`;
    const authUrl = createAuthorizationUrl({
      codeChallenge,
      clientId: AUGMENT_LOOPBACK_CLIENT_ID,
      state,
      redirectUri,
    });
    if (callbacks.signal?.aborted) {
      throw new Error("Augment OAuth login aborted");
    }
    callbacks.signal?.addEventListener("abort", onAbort, { once: true });
    timer = setTimeout(
      () => deferred.reject(new Error("Augment OAuth login timed out")),
      timeoutMs,
    );
    timer.unref?.();

    callbacks.onAuth({
      url: authUrl,
      instructions: "Complete sign-in in your browser to finish Augment login.",
    });

    const payload = await deferred.promise;
    callbacks.onProgress?.("Exchanging Augment authorization code...");
    const accessToken = await exchangeAuthorizationCode({
      tenantURL: payload.tenantURL,
      clientId: AUGMENT_LOOPBACK_CLIENT_ID,
      codeVerifier,
      redirectUri,
      code: payload.code,
      userAgent: opts?.userAgent,
      fetchImpl: opts?.fetchImpl ?? callbacks.fetch,
      signal: callbacks.signal,
    });
    return serializeAugmentAuth({ accessToken, tenantURL: payload.tenantURL });
  } finally {
    clearTimeout(timer);
    callbacks.signal?.removeEventListener("abort", onAbort);
    server.closeAllConnections?.();
    if (server.listening) {
      const closed = Promise.withResolvers<void>();
      server.close(() => closed.resolve());
      await closed.promise;
    }
  }
}

/**
 * Runs Augment OAuth login in `loopback`, `paste`, or `auto`-detected mode (SSH or headless Linux selects `paste`).
 * Returns canonical packed credential JSON from {@link serializeAugmentAuth}.
 */
export async function runAugmentOAuthLogin(
  callbacks: AugmentOAuthCallbacks,
  opts?: RunOAuthLoginOptions,
): Promise<string> {
  const mode = resolveOAuthMode(opts);
  if (mode === "paste") {
    return runPasteLogin(callbacks, opts);
  }
  return runLoopbackLogin(callbacks, opts);
}

export interface AugmentModelRegistryLike {
  authStorage?: {
    keys?: {
      get?: (provider: string) => Promise<string | undefined> | string | undefined;
    };
  };
}

/**
 * Resolves Augment credentials from OMP `AuthStorage` first, falling back to `env.AUGMENT_SESSION_AUTH`.
 * Never reads disk. Throws with re-auth guidance when missing or invalid.
 */
export async function resolveAugmentCredentials(
  modelRegistry: AugmentModelRegistryLike | undefined,
  env: NodeJS.ProcessEnv = process.env,
): Promise<AugmentCredentials> {
  const storedRaw = await modelRegistry?.authStorage?.keys?.get?.("augment");
  const raw =
    typeof storedRaw === "string" && storedRaw.trim().length > 0
      ? storedRaw
      : env?.AUGMENT_SESSION_AUTH;
  const creds = parseAugmentAuth(raw);
  if (!creds) {
    throw new Error(
      "Augment credentials not found or invalid. Run 'omp login augment' (or set AUGMENT_SESSION_AUTH) and retry.",
    );
  }
  return creds;
}
