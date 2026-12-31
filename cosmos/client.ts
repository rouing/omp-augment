/**
 * @module cosmos/client
 * HTTP transport implementation for Augment Cosmos endpoints.
 * Enforces tenant-origin pinning, no redirects, capped response/error reads, secret-safe error
 * body suppression, and bounded `Retry-After` handling on HTTP 429 responses.
 */

import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  AUGMENT_USER_AGENT,
  resolveAugmentCredentials,
  validateTenantUrl,
  type AugmentCredentials,
  type AugmentModelRegistryLike,
} from "../shared/auth.ts";
import { MAX_RETRY_AFTER_MS, nonEmptyString, parseRetryAfterMs } from "../shared/utils.ts";
import {
  DEFAULT_MAX_ERROR_BODY_BYTES,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_REQUEST_TIMEOUT_MS,
  DEFAULT_RETRY_BASE_DELAY_MS,
  CosmosApiError,
  classifyHttpStatus,
  makeAbortedError,
  makeInputError,
  makeInvalidResponseError,
  readResponseBytesCapped,
  sanitizeErrorSnippet,
  shouldSuppressErrorBody,
  type CosmosPostOptions,
  type CosmosPostRawOptions,
  type CosmosRawResponse,
  type CosmosTransport,
  type JsonRecord,
} from "./client-core.ts";
import { isRecord } from "./types.ts";

/** Configuration for {@link createCosmosTransport}. */
export interface CosmosTransportOptions {
  credentials: AugmentCredentials;
  fetchImpl?: typeof globalThis.fetch;
  /** Per-attempt HTTP timeout in milliseconds; defaults to `DEFAULT_REQUEST_TIMEOUT_MS`. */
  requestTimeoutMs?: number;
  userAgent?: string;
  sessionId?: string;
  /** Base exponential backoff delay in milliseconds between retries; defaults to `DEFAULT_RETRY_BASE_DELAY_MS`. */
  retryBaseDelayMs?: number;
  /** Optional per-HTTP-attempt concurrency/budget gate; resolves to an idempotent release function. */
  acquireAttempt?: (signal?: AbortSignal) => Promise<() => void>;
}

const SUPPRESSED_CLASSIFIER_MAX_BYTES = 4_096;
const utf8Decoder = new TextDecoder();

async function cancelBody(response: Response): Promise<void> {
  await response.body?.cancel().catch(() => {});
}

async function readErrorText(
  response: Response,
  endpoint: string,
  suppressErrorBody: boolean,
  rewrite: CosmosPostRawOptions["errorRewrite"],
  callerSignal?: AbortSignal,
): Promise<string> {
  if (suppressErrorBody) {
    const canClassifyGroup400 = Boolean(
      rewrite &&
      response.status === 400 &&
      rewrite.status === 400 &&
      endpoint.startsWith("/cloud-groups/"),
    );
    if (!canClassifyGroup400) {
      // Error bodies may echo capability URLs, env-var values, or trigger/event secrets; discard unread.
      await cancelBody(response);
      return "";
    }
    const prefixBytes = await readResponseBytesCapped(
      response,
      SUPPRESSED_CLASSIFIER_MAX_BYTES,
      endpoint,
      callerSignal,
      "truncate",
    ).catch(async () => {
      await cancelBody(response);
      if (callerSignal?.aborted) throw makeAbortedError(endpoint);
      return new Uint8Array(0);
    });
    return prefixBytes.byteLength > 0 ? utf8Decoder.decode(prefixBytes) : "";
  }
  // Preserve the actual HTTP status if the error body fails to read or exceeds cap (unless caller aborted).
  const errorBytes = await readResponseBytesCapped(
    response,
    DEFAULT_MAX_ERROR_BODY_BYTES,
    endpoint,
    callerSignal,
  ).catch(async () => {
    await cancelBody(response);
    if (callerSignal?.aborted) throw makeAbortedError(endpoint);
    return new Uint8Array(0);
  });
  return errorBytes.byteLength > 0 ? utf8Decoder.decode(errorBytes) : "";
}

/**
 * Creates a frozen {@link CosmosTransport} pinned to the validated `credentials.tenantURL` origin.
 * Throws synchronously if `credentials.tenantURL` fails {@link validateTenantUrl}.
 * `postRaw` rejects non-root-relative, cross-origin, query/hash-bearing endpoints and retryable `ReadableStream` bodies.
 */
export function createCosmosTransport(options: CosmosTransportOptions): CosmosTransport {
  const tenantOrigin = validateTenantUrl(options.credentials.tenantURL);
  const accessToken = options.credentials.accessToken;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const userAgent = options.userAgent ?? AUGMENT_USER_AGENT;
  const sessionId = options.sessionId ?? randomUUID();
  const retryBaseDelayMs = options.retryBaseDelayMs ?? DEFAULT_RETRY_BASE_DELAY_MS;
  const acquireAttempt = options.acquireAttempt;

  const postRaw = async (
    endpoint: string,
    body: string | ReadableStream<Uint8Array>,
    opts: CosmosPostRawOptions,
  ): Promise<CosmosRawResponse> => {
    const maxRetries = opts.maxRetries;
    const callerSignal = opts.signal;
    if (body instanceof ReadableStream && maxRetries > 0) {
      throw makeInputError(
        "Cosmos request blocked: ReadableStream body cannot be retried.",
        endpoint,
      );
    }
    let parsedUrl: URL | undefined;
    if (endpoint.startsWith("/")) {
      try {
        parsedUrl = new URL(endpoint, tenantOrigin);
      } catch {
        parsedUrl = undefined;
      }
    }
    if (
      !parsedUrl ||
      parsedUrl.origin !== tenantOrigin ||
      parsedUrl.pathname !== endpoint ||
      parsedUrl.search ||
      parsedUrl.hash
    ) {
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
    const effectiveTimeoutMs = opts.timeoutMs ?? requestTimeoutMs;
    const suppressErrorBody = shouldSuppressErrorBody(endpoint);
    const maxResponseBytes = opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    const rewrite = opts.errorRewrite;

    let pendingRetryDelayMs: number | undefined;
    for (let attempt = 0; ; attempt++) {
      if (callerSignal?.aborted) throw makeAbortedError(endpoint);
      if (attempt > 0) {
        const sleepMs = pendingRetryDelayMs ?? retryBaseDelayMs * 2 ** (attempt - 1);
        pendingRetryDelayMs = undefined;
        if (sleepMs > 0) {
          try {
            await delay(sleepMs, undefined, { signal: callerSignal });
          } catch {
            throw makeAbortedError(endpoint);
          }
        }
      }
      const releaseAttempt = acquireAttempt ? await acquireAttempt(callerSignal) : undefined;
      let timeoutSignal: AbortSignal | undefined;
      let fetchStarted = false;
      let response: Response;
      let rawErrorText = "";
      let responseBytes: Uint8Array = new Uint8Array(0);
      try {
        timeoutSignal = AbortSignal.timeout(effectiveTimeoutMs);
        const signal = callerSignal
          ? AbortSignal.any([callerSignal, timeoutSignal])
          : timeoutSignal;
        const headers: Record<string, string> = {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": opts.contentType ?? "application/json",
          "User-Agent": userAgent,
          "x-request-id": randomUUID(),
          "x-request-session-id": sessionId,
        };
        if (opts.accept) headers.Accept = opts.accept;
        const init: RequestInit & { duplex?: "half" } = {
          method: "POST",
          redirect: "error",
          signal,
          headers,
          body,
        };
        if (opts.duplex) init.duplex = opts.duplex;
        fetchStarted = true;
        response = await fetchImpl(url, init);
        if (!response.ok) {
          const retryAfter =
            response.status === 429
              ? nonEmptyString(response.headers.get("retry-after"))
              : undefined;
          const retryAfterMs =
            retryAfter !== undefined ? parseRetryAfterMs(retryAfter, Date.now()) : undefined;
          if (
            retryAfter !== undefined &&
            (retryAfterMs === undefined || retryAfterMs > MAX_RETRY_AFTER_MS)
          ) {
            await cancelBody(response);
            const reason =
              retryAfterMs === undefined
                ? "invalid Retry-After header"
                : `Retry-After exceeds ${MAX_RETRY_AFTER_MS}ms cap`;
            throw new CosmosApiError({
              message: `Cosmos HTTP 429 (${endpoint}): ${reason}.`,
              status: 429,
              code: "RATE_LIMITED",
              retryable: false, // stops outer pollers from retrying sooner than the server asked
              endpoint,
              fromServer: true,
            });
          }
          if (attempt < maxRetries && classifyHttpStatus(response.status).retryable) {
            await cancelBody(response);
            pendingRetryDelayMs = retryAfterMs;
            continue;
          }
          rawErrorText = await readErrorText(
            response,
            endpoint,
            suppressErrorBody,
            rewrite,
            callerSignal,
          );
        } else if (opts.discardResponseBody) {
          await cancelBody(response);
        } else {
          responseBytes = await readResponseBytesCapped(
            response,
            maxResponseBytes,
            endpoint,
            callerSignal,
          );
        }
      } catch (err) {
        if (!fetchStarted) throw err;
        if (err instanceof CosmosApiError) throw err;
        if (callerSignal?.aborted) throw makeAbortedError(endpoint);
        const detail =
          err instanceof Error ? sanitizeErrorSnippet(err.message, accessToken) : "network error";
        const isTimeout = timeoutSignal?.aborted === true;
        const transportErr = new CosmosApiError({
          message: isTimeout
            ? `Cosmos request timed out after ${effectiveTimeoutMs}ms (${endpoint}).`
            : `Cosmos network error (${endpoint}): ${detail}`,
          status: 0,
          code: isTimeout ? "TIMEOUT" : "NETWORK_ERROR",
          retryable: true,
          endpoint,
        });
        if (attempt < maxRetries) continue;
        throw transportErr;
      } finally {
        releaseAttempt?.();
      }

      if (!response.ok) {
        const info = classifyHttpStatus(response.status);
        let message: string;
        let remoteDetail: string | undefined;
        if (rewrite && response.status === rewrite.status && rewrite.pattern.test(rawErrorText)) {
          message = rewrite.message;
        } else {
          const snippet = suppressErrorBody ? "" : sanitizeErrorSnippet(rawErrorText, accessToken);
          message = `Cosmos HTTP ${response.status} (${endpoint}): ${info.hint}`;
          remoteDetail = snippet || undefined;
        }
        throw new CosmosApiError({
          message,
          remoteDetail,
          status: response.status,
          code: info.code,
          retryable: info.retryable,
          endpoint,
          fromServer: true,
        });
      }

      const contentType = response.headers.get("content-type") ?? "";
      return { status: response.status, contentType, bytes: responseBytes };
    }
  };

  const postUnknownWithStatus = async (
    endpoint: string,
    body: JsonRecord,
    opts: CosmosPostOptions = { maxRetries: 0 },
  ): Promise<{ status: number; value: unknown }> => {
    const raw = await postRaw(endpoint, JSON.stringify(body), {
      maxRetries: opts.maxRetries,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs,
      maxResponseBytes: opts.maxResponseBytes,
      errorRewrite: opts.errorRewrite,
    });
    const rawText = utf8Decoder.decode(raw.bytes);
    if (rawText.trim().length === 0) {
      if (opts.allowEmptyBody) return { status: raw.status, value: {} };
      throw makeInvalidResponseError(
        `Cosmos returned an empty response (${endpoint}).`,
        raw.status,
        endpoint,
      );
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
  };

  const postUnknown = async (
    endpoint: string,
    body: JsonRecord,
    opts: CosmosPostOptions = { maxRetries: 0 },
  ): Promise<unknown> => {
    return (await postUnknownWithStatus(endpoint, body, opts)).value;
  };

  const postJson = async (
    endpoint: string,
    body: JsonRecord,
    opts: CosmosPostOptions,
  ): Promise<JsonRecord> => {
    const { status, value } = await postUnknownWithStatus(endpoint, body, opts);
    if (!isRecord(value)) {
      throw makeInvalidResponseError(
        `Cosmos returned a non-object JSON response (${endpoint}).`,
        status,
        endpoint,
      );
    }
    return value;
  };

  return Object.freeze({
    tenantOrigin,
    postJson,
    postUnknown,
    postRaw,
  });
}

/** Resolves Augment credentials from the optional model registry and returns a configured {@link CosmosTransport}. */
export async function defaultCosmosTransportFactory(
  ctx: { modelRegistry?: AugmentModelRegistryLike },
  settings: { requestTimeoutMs: number },
  sessionId: string,
): Promise<CosmosTransport> {
  const credentials = await resolveAugmentCredentials(ctx.modelRegistry);
  return createCosmosTransport({
    credentials,
    requestTimeoutMs: settings.requestTimeoutMs,
    sessionId,
  });
}
