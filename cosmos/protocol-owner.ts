/**
 * @module cosmos/protocol-owner
 * Per-owner runtime state for the read-only `cosmos://` protocol:
 * fail-closed 8-step caller gate, idempotent disposal hooked to `session_shutdown` and
 * `ToolSession.registerDisposeCallback`, ticket-ordered `prepareRemoteCall()` with
 * `authGeneration` rotation, attempt scheduler (4 concurrent slots, 200 attempts / 60 s),
 * and bounded epoch/auth-scoped LRU caches with waiter-count single-flight cancellation.
 * Must never runtime-import `cosmos/client.ts` or `@oh-my-pi/*`.
 */

import type { ResolveContext } from "@oh-my-pi/pi-coding-agent/internal-urls";
import type { AugmentCredentials } from "../shared/auth.ts";
import type { CosmosTransport } from "./client-core.ts";
import { isMainSession } from "./guards.ts";
import { CosmosProtocolError } from "./protocol-contract.ts";
import type {
  CosmosProtocolOwnerLease,
  InternalUrlRouterBinding,
} from "./protocol-router-adapter.ts";
import type { CosmosSettings } from "./settings.ts";
import { isRecord } from "./types/core.ts";
import type { CosmosCommandContextLike } from "./ui-core.ts";

/** Maximum concurrent in-flight HTTP attempts per owner. */
export const MAX_PROTOCOL_CONCURRENCY = 4;
/** Maximum HTTP attempts permitted per owner within {@link PROTOCOL_HTTP_WINDOW_MS}. */
export const MAX_PROTOCOL_HTTP_REQUESTS_PER_WINDOW = 200;
/** Rolling rate-limit window duration in milliseconds (60 s). */
export const PROTOCOL_HTTP_WINDOW_MS = 60_000;
/** Maximum time a single credential lookup may take before failing with `EIO` (15 s). */
export const CREDENTIAL_LOOKUP_TIMEOUT_MS = 15_000;
/** Maximum cached scope entries in the VFS/KB index cache. */
export const MAX_PROTOCOL_INDEX_CACHE_ENTRIES = 16;
/** Maximum cached entries in the rendered-resource cache. */
export const MAX_PROTOCOL_RENDERED_CACHE_ENTRIES = 64;
/** Default TTL for cached index and rendered-resource entries (5 s). */
export const PROTOCOL_CACHE_TTL_MS = 5_000;

/** Snapshot returned by {@link CosmosProtocolOwner.prepareRemoteCall} for one remote read. */
export interface CosmosProtocolAuthSnapshot {
  readonly transport: CosmosTransport;
  readonly sessionEpoch: number;
  readonly authGeneration: number;
  readonly signal: AbortSignal;
}

/** Arguments passed to the injected transport builder (decouples owner from `cosmos/client.ts`). */
export interface CosmosProtocolTransportFactoryOptions {
  readonly credentials: AugmentCredentials;
  readonly acquireAttempt: (signal?: AbortSignal) => Promise<() => void>;
}

/** Bounded LRU cache with waiter-count single-flight deduplication keyed by epoch & authGeneration. */
export interface CosmosProtocolScopedCache<T = unknown> {
  get(key: string, sessionEpoch: number, authGeneration: number): T | undefined;
  set(key: string, value: T, sessionEpoch: number, authGeneration: number): void;
  getOrLoad(
    key: string,
    loader: (signal: AbortSignal, expired: T | undefined) => Promise<T>,
    snapshot: Pick<CosmosProtocolAuthSnapshot, "sessionEpoch" | "authGeneration" | "signal">,
    callerSignal?: AbortSignal,
    options?: { readonly shouldCache?: (value: T) => boolean },
  ): Promise<T>;
  clear(): void;
  size(): number;
}

/** Options for {@link createCosmosProtocolOwner}. */
export interface CosmosProtocolOwnerOptions {
  readonly binding: InternalUrlRouterBinding;
  readonly getOwnerContext: () => CosmosCommandContextLike | undefined;
  readonly getSessionEpoch: () => number;
  readonly loadSettings: (ctx: CosmosCommandContextLike | undefined) => {
    settings: Pick<CosmosSettings, "enableCosmosProtocol">;
  };
  /** Exact `cosmos_list_sessions` definition object registered by this runtime instance. */
  readonly ownListSessionsDefinition: object;
  /** Injected credential resolver (`resolveAugmentCredentials` in production). */
  readonly resolveCredentials: () => Promise<AugmentCredentials>;
  /** Injected transport factory (`createCosmosTransport` in production). */
  readonly createTransport: (options: CosmosProtocolTransportFactoryOptions) => CosmosTransport;
  /** Protocol dispatch closures invoked when the shared router routes to this owner's lease. */
  readonly handlers: CosmosProtocolOwnerLease;
}

/** Owner lifecycle controller and per-session resource coordinator for `cosmos://`. */
export interface CosmosProtocolOwner {
  readonly indexCache: CosmosProtocolScopedCache<unknown>;
  readonly renderedCache: CosmosProtocolScopedCache<unknown>;
  /** Executes all 8 fail-closed caller checks in order; registers the session dispose hook once on first pass. */
  authorizeCosmosProtocolCaller(context?: ResolveContext): void;
  /** Cheap local gate used by `complete()` (zero network I/O). */
  isCompletionAllowed(context?: ResolveContext): boolean;
  /** Starts an independent ticket-ordered credential lookup and returns one snapshot for the call. */
  prepareRemoteCall(signal?: AbortSignal): Promise<CosmosProtocolAuthSnapshot>;
  /** Enforces 4 concurrent slots and 200 attempts per rolling 60 s window; resolves to an idempotent release fn. */
  acquireAttempt(signal?: AbortSignal): Promise<() => void>;
  /** Current session epoch from the injected getter. */
  getSessionEpoch(): number;
  /** Monotonic auth generation bumped whenever credentials, lifecycle, or epoch invalidate `current`. */
  getAuthGeneration(): number;
  /** Current lifecycle abort signal. */
  getLifecycleSignal(): AbortSignal;
  /** Whether {@link disposeOwner} has already run. */
  isDisposed(): boolean;
  /** Refreshes or removes this owner's lease on session lifecycle events. */
  refreshLease(ctx: CosmosCommandContextLike | undefined, opts?: { transition?: boolean }): boolean;
  /** Rotates the lifecycle signal (aborting in-flight work) and invalidates auth/caches without disposing the owner. */
  rotateLifecycle(): void;
  /** Idempotently disposes this owner, its auth state, caches, dispose hook, lease, and router binding. */
  disposeOwner(): void;
}

interface SessionIdSource {
  getSessionId(): unknown;
}

interface RegisteredToolsSource {
  getAllRegisteredTools(): unknown;
}

type NullaryFn = () => unknown;
type UnaryGetter = (arg: string) => unknown;
type DisposeRegisterFn = (callback: () => void) => unknown;

interface CurrentAuthRecord {
  readonly lifecycleSignal: AbortSignal;
  readonly accessToken: string;
  readonly tenantURL: string;
  readonly controller: AbortController;
  readonly snapshot: CosmosProtocolAuthSnapshot;
}

interface AttemptWaiter {
  readonly signal: AbortSignal | undefined;
  readonly resolve: (release: () => void) => void;
  readonly reject: (err: unknown) => void;
  readonly cleanup: () => void;
}

type LookupOutcome =
  { readonly ok: true; readonly credentials: AugmentCredentials } | { readonly ok: false };

type WaitResult =
  | { readonly kind: "settled"; readonly outcome: LookupOutcome }
  | { readonly kind: "aborted" }
  | { readonly kind: "timed-out" };

interface CacheEntry<T> {
  readonly value: T;
  readonly expiresAt: number;
}

interface InFlightEntry<T> {
  readonly controller: AbortController;
  readonly promise: Promise<T>;
  waiters: number;
}

interface VerifiedSessionHooks {
  readonly session: Record<string, unknown>;
  readonly sessionId: string;
  readonly agentId: string;
  readonly agentSession: object | string | number | boolean | bigint | symbol;
  readonly registerDisposeFn: DisposeRegisterFn;
}

function hasSessionIdGetter(value: unknown): value is SessionIdSource {
  return isRecord(value) && typeof value.getSessionId === "function";
}

function hasRegisteredTools(value: unknown): value is RegisteredToolsSource {
  return isRecord(value) && typeof value.getAllRegisteredTools === "function";
}

function isNullaryFn(value: unknown): value is NullaryFn {
  return typeof value === "function";
}

function isUnaryGetter(value: unknown): value is UnaryGetter {
  return typeof value === "function";
}

function isDisposeRegisterFn(value: unknown): value is DisposeRegisterFn {
  return typeof value === "function";
}

function makeAbortError(signal?: AbortSignal): Error {
  const reason: unknown = signal?.reason;
  if (reason instanceof Error && reason.name === "AbortError") {
    return reason;
  }
  return new DOMException("The operation was aborted.", "AbortError");
}

function deny(reason: string): CosmosProtocolError {
  return new CosmosProtocolError("EACCES", `Access to cosmos:// is not allowed: ${reason}.`);
}

function makeSessionChangedError(): CosmosProtocolError {
  return new CosmosProtocolError("EIO", "Cosmos session changed during the read; retry.");
}

function makeCredentialsUnavailableError(): CosmosProtocolError {
  return new CosmosProtocolError(
    "EIO",
    "Augment credentials unavailable; run /login to re-authenticate.",
  );
}

/** Extracts a trimmed non-empty session-manager ID from `ctx`, or `undefined`. */
export function resolveOmpSessionId(ctx: CosmosCommandContextLike | undefined): string | undefined {
  const manager: unknown = ctx?.sessionManager;
  if (!hasSessionIdGetter(manager)) return undefined;
  const raw: unknown = manager.getSessionId();
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * Checks exact tool-definition identity in the caller session's active extension runner.
 * Fails closed (`false`) on any missing or malformed runner, method, or tool list.
 */
export function runnerOwnsToolDefinition(agentSession: unknown, ownDefinition: object): boolean {
  if (!isRecord(agentSession)) return false;
  const runner: unknown = agentSession.extensionRunner;
  if (!hasRegisteredTools(runner)) return false;
  const tools: unknown = runner.getAllRegisteredTools();
  return (
    Array.isArray(tools) &&
    tools.some((tool: unknown) => isRecord(tool) && tool.definition === ownDefinition)
  );
}

/** Runs steps 1–7 of the caller gate, returning verified hooks for step 8. */
function verifyCallerIdentitySteps1To7(context: ResolveContext | undefined): VerifiedSessionHooks {
  // Step 1: Context & ToolSession presence
  if (context === undefined || !isRecord(context.session)) {
    throw deny("missing tool session");
  }
  const session: Record<string, unknown> = context.session;
  // Step 2: Advisor exclusion
  if (session.advisor === true) {
    throw deny("advisor sessions cannot read cosmos://");
  }
  // Step 3: Explicit main depth proof
  if (
    typeof session.taskDepth !== "number" ||
    !Number.isFinite(session.taskDepth) ||
    session.taskDepth !== 0
  ) {
    throw deny("caller is not a main-depth session");
  }
  // Step 4: Fork / worker exclusion
  if (session.tanFork === true || session.workPoolWorker === true) {
    throw deny("fork or worker sessions cannot read cosmos://");
  }
  // Step 5: Unconditional non-disposed & dispose-hook proof
  const isDisposedFn: unknown = session.isDisposed;
  const registerDisposeFn: unknown = session.registerDisposeCallback;
  if (!isNullaryFn(isDisposedFn) || !isDisposeRegisterFn(registerDisposeFn)) {
    throw deny("missing session lifecycle hooks");
  }
  if (isDisposedFn() !== false) {
    throw deny("calling session is disposed");
  }
  // Step 6: Unconditional session-ID proof
  const sessionId = context.sessionId;
  const getSessionIdFn: unknown = session.getSessionId;
  if (typeof sessionId !== "string" || sessionId.length === 0) {
    throw deny("missing session identifier");
  }
  if (!isNullaryFn(getSessionIdFn) || getSessionIdFn() !== sessionId) {
    throw deny("session identifier mismatch");
  }
  // Step 7: Unconditional AgentRegistry main-kind & session-ref proof
  const getAgentIdFn: unknown = session.getAgentId;
  const getAgentSessionFn: unknown = session.getAgentSession;
  if (!isNullaryFn(getAgentIdFn)) {
    throw deny("missing agent identity hook");
  }
  const agentId: unknown = getAgentIdFn();
  if (typeof agentId !== "string" || agentId.length === 0) {
    throw deny("missing agent identifier");
  }
  const registry: unknown = context.agentRegistry ?? session.agentRegistry;
  if (!isRecord(registry) || !isUnaryGetter(registry.get)) {
    throw deny("missing agent registry");
  }
  const ref: unknown = registry.get(agentId);
  if (!isRecord(ref) || ref.kind !== "main") {
    throw deny("caller is not registered as main agent");
  }
  if (!isNullaryFn(getAgentSessionFn)) {
    throw deny("missing agent session hook");
  }
  const agentSession: unknown = getAgentSessionFn();
  if (agentSession === null || agentSession === undefined || ref.session !== agentSession) {
    throw deny("agent session identity mismatch");
  }
  return { session, sessionId, agentId, agentSession, registerDisposeFn };
}

function buildScopedKey(key: string, sessionEpoch: number, authGeneration: number): string {
  return `${sessionEpoch}\0${authGeneration}\0${key}`;
}

function waitForLookup(
  settledLookup: Promise<LookupOutcome>,
  callerSignal: AbortSignal | undefined,
  lifecycleSignal: AbortSignal,
  timeoutMs: number,
): Promise<WaitResult> {
  const { promise, resolve } = Promise.withResolvers<WaitResult>();
  let done = false;
  let timer: NodeJS.Timeout | undefined;

  const cleanup = (): void => {
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
    callerSignal?.removeEventListener("abort", onAbort);
    lifecycleSignal.removeEventListener("abort", onAbort);
  };

  const finish = (result: WaitResult): void => {
    if (done) return;
    done = true;
    cleanup();
    resolve(result);
  };

  const onAbort = (): void => finish({ kind: "aborted" });

  callerSignal?.addEventListener("abort", onAbort, { once: true });
  lifecycleSignal.addEventListener("abort", onAbort, { once: true });
  timer = setTimeout(() => finish({ kind: "timed-out" }), timeoutMs);

  void settledLookup.then((outcome) => finish({ kind: "settled", outcome }));
  return promise;
}

function createScopedCache<T>(params: {
  readonly maxEntries: number;
  readonly ttlMs: number;
  readonly getEpoch: () => number;
  readonly getAuthGen: () => number;
}): CosmosProtocolScopedCache<T> {
  const entries = new Map<string, CacheEntry<T>>();
  const inFlight = new Map<string, InFlightEntry<T>>();

  const getFresh = (fullKey: string): T | undefined => {
    const entry = entries.get(fullKey);
    if (!entry || Date.now() >= entry.expiresAt) return undefined;
    entries.delete(fullKey);
    entries.set(fullKey, entry);
    return entry.value;
  };

  const setFresh = (fullKey: string, value: T): void => {
    entries.delete(fullKey);
    entries.set(fullKey, { value, expiresAt: Date.now() + params.ttlMs });
    while (entries.size > params.maxEntries) {
      const oldest = entries.keys().next();
      if (oldest.done) break;
      entries.delete(oldest.value);
    }
  };

  const startShared = (
    fullKey: string,
    loader: (signal: AbortSignal, expired: T | undefined) => Promise<T>,
    snapshot: Pick<CosmosProtocolAuthSnapshot, "sessionEpoch" | "authGeneration" | "signal">,
    shouldCache?: (value: T) => boolean,
  ): InFlightEntry<T> => {
    const controller = new AbortController();
    const sharedSignal = AbortSignal.any([snapshot.signal, controller.signal]);
    const expired = entries.get(fullKey)?.value;
    let rawPromise: Promise<T>;
    try {
      rawPromise = loader(sharedSignal, expired);
    } catch (err) {
      rawPromise = Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
    const evict = (): void => {
      if (inFlight.get(fullKey) === created) inFlight.delete(fullKey);
    };
    const wrapped = rawPromise.then(
      (value) => {
        evict();
        const canStore =
          !controller.signal.aborted &&
          !snapshot.signal.aborted &&
          snapshot.sessionEpoch === params.getEpoch() &&
          snapshot.authGeneration === params.getAuthGen() &&
          (!shouldCache || shouldCache(value));
        if (canStore) setFresh(fullKey, value);
        return value;
      },
      (err: unknown) => {
        evict();
        throw err;
      },
    );
    // Observe rejections so waiter-less aborted fetches never emit unhandledRejection.
    wrapped.catch(() => {});
    const created: InFlightEntry<T> = { controller, promise: wrapped, waiters: 0 };
    inFlight.set(fullKey, created);
    return created;
  };

  const getOrLoad: CosmosProtocolScopedCache<T>["getOrLoad"] = (
    key,
    loader,
    snapshot,
    callerSignal,
    options,
  ) => {
    const isInvalidated = (): boolean =>
      snapshot.signal.aborted ||
      snapshot.sessionEpoch !== params.getEpoch() ||
      snapshot.authGeneration !== params.getAuthGen();

    if (callerSignal?.aborted) return Promise.reject(makeAbortError(callerSignal));
    if (isInvalidated()) return Promise.reject(makeSessionChangedError());
    const fullKey = buildScopedKey(key, snapshot.sessionEpoch, snapshot.authGeneration);
    const cached = getFresh(fullKey);
    if (cached !== undefined) return Promise.resolve(cached);

    const entry =
      inFlight.get(fullKey) ?? startShared(fullKey, loader, snapshot, options?.shouldCache);
    entry.waiters += 1;

    const { promise, resolve, reject } = Promise.withResolvers<T>();
    const onAbort = (): void => {
      entry.waiters -= 1;
      if (entry.waiters === 0 && inFlight.get(fullKey) === entry) {
        inFlight.delete(fullKey);
        entry.controller.abort();
      }
      reject(makeAbortError(callerSignal));
    };

    const settle = (finish: () => void): void => {
      callerSignal?.removeEventListener("abort", onAbort);
      if (callerSignal?.aborted) {
        reject(makeAbortError(callerSignal));
        return;
      }
      if (isInvalidated()) {
        reject(makeSessionChangedError());
        return;
      }
      finish();
    };

    callerSignal?.addEventListener("abort", onAbort, { once: true });

    entry.promise.then(
      (value) => settle(() => resolve(value)),
      (err: unknown) => settle(() => reject(err instanceof Error ? err : new Error(String(err)))),
    );
    return promise;
  };

  return {
    get: (key, epoch, authGen) => getFresh(buildScopedKey(key, epoch, authGen)),
    set(key, value, epoch, authGen) {
      if (epoch !== params.getEpoch() || authGen !== params.getAuthGen()) return;
      setFresh(buildScopedKey(key, epoch, authGen), value);
    },
    getOrLoad,
    clear(): void {
      entries.clear();
      const pending = [...inFlight.values()];
      inFlight.clear();
      for (const entry of pending) {
        entry.controller.abort();
      }
    },
    size: () => entries.size,
  };
}

function isValidCredentials(value: AugmentCredentials): boolean {
  return (
    typeof value.accessToken === "string" &&
    value.accessToken.length > 0 &&
    typeof value.tenantURL === "string" &&
    value.tenantURL.length > 0
  );
}

/**
 * Creates a per-runtime `cosmos://` protocol owner coordinating authorization, disposal,
 * credential generation tracking, HTTP attempt scheduling, and bounded caches.
 */
export function createCosmosProtocolOwner(
  options: CosmosProtocolOwnerOptions,
): CosmosProtocolOwner {
  const {
    binding,
    getOwnerContext,
    getSessionEpoch,
    loadSettings,
    ownListSessionsDefinition,
    resolveCredentials,
    createTransport,
    handlers: lease,
  } = options;

  let disposed = false;
  let lifecycleController = new AbortController();
  let registeredSessionId: string | undefined;
  let disposeCallbackCleanup: (() => unknown) | undefined;
  let disposeHookRegistered = false;

  let lookupsStarted = 0;
  let lastApplied = 0;
  let authGeneration = 0;
  let current: CurrentAuthRecord | undefined;

  let inFlightAttempts = 0;
  const attemptTimestamps: number[] = [];
  const attemptWaiters: AttemptWaiter[] = [];

  const indexCache = createScopedCache<unknown>({
    maxEntries: MAX_PROTOCOL_INDEX_CACHE_ENTRIES,
    ttlMs: PROTOCOL_CACHE_TTL_MS,
    getEpoch: getSessionEpoch,
    getAuthGen: () => authGeneration,
  });
  const renderedCache = createScopedCache<unknown>({
    maxEntries: MAX_PROTOCOL_RENDERED_CACHE_ENTRIES,
    ttlMs: PROTOCOL_CACHE_TTL_MS,
    getEpoch: getSessionEpoch,
    getAuthGen: () => authGeneration,
  });

  const invalidateCurrent = (): void => {
    authGeneration += 1;
    if (current !== undefined) {
      current.controller.abort();
      current = undefined;
    }
    indexCache.clear();
    renderedCache.clear();
  };

  const pruneAttemptWindow = (now: number): void => {
    const cutoff = now - PROTOCOL_HTTP_WINDOW_MS;
    while (attemptTimestamps.length > 0 && (attemptTimestamps[0] ?? 0) <= cutoff) {
      attemptTimestamps.shift();
    }
  };

  const makeBudgetError = (): CosmosProtocolError =>
    new CosmosProtocolError(
      "EIO",
      `Cosmos protocol HTTP budget exceeded (${MAX_PROTOCOL_HTTP_REQUESTS_PER_WINDOW} attempts per ${PROTOCOL_HTTP_WINDOW_MS / 1000}s).`,
    );

  const makeReleaseAttempt = (): (() => void) => {
    let released = false;
    return (): void => {
      if (released) return;
      released = true;
      inFlightAttempts -= 1;
      drainAttemptWaiters();
    };
  };

  const admitAttempt = (): (() => void) | undefined => {
    const now = Date.now();
    pruneAttemptWindow(now);
    if (attemptTimestamps.length >= MAX_PROTOCOL_HTTP_REQUESTS_PER_WINDOW) {
      return undefined;
    }
    attemptTimestamps.push(now);
    inFlightAttempts += 1;
    return makeReleaseAttempt();
  };

  const drainAttemptWaiters = (): void => {
    while (inFlightAttempts < MAX_PROTOCOL_CONCURRENCY && attemptWaiters.length > 0) {
      const waiter = attemptWaiters.shift();
      if (!waiter) break;
      waiter.cleanup();
      if (waiter.signal?.aborted) {
        waiter.reject(makeAbortError(waiter.signal));
        continue;
      }
      if (disposed) {
        waiter.reject(makeSessionChangedError());
        continue;
      }
      const release = admitAttempt();
      if (!release) {
        waiter.reject(makeBudgetError());
        continue;
      }
      waiter.resolve(release);
    }
  };

  const acquireAttempt = (signal?: AbortSignal): Promise<() => void> => {
    if (signal?.aborted) return Promise.reject(makeAbortError(signal));
    if (disposed) return Promise.reject(makeSessionChangedError());
    if (inFlightAttempts < MAX_PROTOCOL_CONCURRENCY) {
      const release = admitAttempt();
      return release ? Promise.resolve(release) : Promise.reject(makeBudgetError());
    }
    const { promise, resolve, reject } = Promise.withResolvers<() => void>();
    const onAbort = (): void => {
      const idx = attemptWaiters.indexOf(waiter);
      if (idx !== -1) attemptWaiters.splice(idx, 1);
      cleanup();
      reject(makeAbortError(signal));
    };
    const cleanup = (): void => signal?.removeEventListener("abort", onAbort);
    const waiter: AttemptWaiter = { signal, resolve, reject, cleanup };
    signal?.addEventListener("abort", onAbort, { once: true });
    attemptWaiters.push(waiter);
    return promise;
  };

  const unregisterCurrentLease = (): void => {
    if (registeredSessionId !== undefined) {
      binding.removeOwner(registeredSessionId, lease);
    }
    registeredSessionId = undefined;
  };

  const rotateLifecycle = (): void => {
    if (disposed) return;
    lifecycleController.abort();
    lifecycleController = new AbortController();
    invalidateCurrent();
  };

  const disposeOwner = (): void => {
    if (disposed) return;
    disposed = true;
    lifecycleController.abort();
    invalidateCurrent();
    while (attemptWaiters.length > 0) {
      const waiter = attemptWaiters.shift();
      if (!waiter) break;
      waiter.cleanup();
      waiter.reject(makeSessionChangedError());
    }
    disposeCallbackCleanup?.();
    disposeCallbackCleanup = undefined;
    unregisterCurrentLease();
    binding.detach();
  };

  const authorizeCosmosProtocolCaller = (context?: ResolveContext): void => {
    const verified = verifyCallerIdentitySteps1To7(context);
    // Step 8: Active extension main-session owner, agent-ID & tool-definition identity proof
    if (binding.getOwner(verified.sessionId) !== lease) {
      throw deny("session has no active Cosmos owner lease");
    }
    const ownerCtx = getOwnerContext();
    if (!isMainSession(ownerCtx)) {
      throw deny("owner context is not a main session");
    }
    if (
      verified.session.sessionManager === undefined ||
      ownerCtx?.sessionManager === undefined ||
      verified.session.sessionManager !== ownerCtx.sessionManager
    ) {
      throw deny("session manager identity mismatch");
    }
    if (
      typeof ownerCtx.agent?.id !== "string" ||
      ownerCtx.agent.id.length === 0 ||
      ownerCtx.agent.id !== verified.agentId
    ) {
      throw deny("owner agent identity mismatch");
    }
    if (!runnerOwnsToolDefinition(verified.agentSession, ownListSessionsDefinition)) {
      throw deny("extension is suspended or tool definition is not owned");
    }
    if (loadSettings(ownerCtx).settings.enableCosmosProtocol !== true) {
      throw deny("enableCosmosProtocol setting is disabled");
    }
    if (disposed || lifecycleController.signal.aborted) {
      throw deny("Cosmos protocol owner is disposed");
    }
    if (!disposeHookRegistered) {
      const unsubscribe: unknown = verified.registerDisposeFn(disposeOwner);
      disposeHookRegistered = true;
      if (isNullaryFn(unsubscribe)) disposeCallbackCleanup = unsubscribe;
    }
  };

  const isCompletionAllowed = (context?: ResolveContext): boolean => {
    if (disposed || lifecycleController.signal.aborted) return false;
    const sessionId = context?.sessionId;
    if (typeof sessionId !== "string" || sessionId.length === 0) return false;
    if (binding.getOwner(sessionId) !== lease) return false;
    const ownerCtx = getOwnerContext();
    if (!isMainSession(ownerCtx)) return false;
    return loadSettings(ownerCtx).settings.enableCosmosProtocol === true;
  };

  const applyLookupOutcome = (
    ticket: number,
    outcome: LookupOutcome,
    capturedLifecycleSignal: AbortSignal,
    capturedEpoch: number,
  ): void => {
    if (ticket < lastApplied) return;
    lastApplied = ticket;
    if (!outcome.ok || !isValidCredentials(outcome.credentials)) {
      if (current !== undefined) invalidateCurrent();
      return;
    }
    const { accessToken, tenantURL } = outcome.credentials;
    const matches =
      current !== undefined &&
      current.lifecycleSignal === capturedLifecycleSignal &&
      current.snapshot.sessionEpoch === capturedEpoch &&
      current.accessToken === accessToken &&
      current.tenantURL === tenantURL;
    if (matches) return;
    invalidateCurrent();
    const controller = new AbortController();
    const signal = AbortSignal.any([capturedLifecycleSignal, controller.signal]);
    let transport: CosmosTransport;
    try {
      transport = createTransport({ credentials: { accessToken, tenantURL }, acquireAttempt });
    } catch {
      throw makeCredentialsUnavailableError();
    }
    current = {
      lifecycleSignal: capturedLifecycleSignal,
      accessToken,
      tenantURL,
      controller,
      snapshot: { transport, sessionEpoch: capturedEpoch, authGeneration, signal },
    };
  };

  const prepareRemoteCall = async (
    callerSignal?: AbortSignal,
  ): Promise<CosmosProtocolAuthSnapshot> => {
    const capturedLifecycleSignal = lifecycleController.signal;
    const capturedEpoch = getSessionEpoch();
    if (callerSignal?.aborted) throw makeAbortError(callerSignal);
    if (disposed || capturedLifecycleSignal.aborted) throw makeSessionChangedError();

    const ticket = ++lookupsStarted;
    let rawLookup: Promise<AugmentCredentials>;
    try {
      rawLookup = resolveCredentials();
    } catch {
      rawLookup = Promise.reject(new Error("Credential lookup failed."));
    }
    const settledLookup: Promise<LookupOutcome> = rawLookup.then(
      (credentials): LookupOutcome => ({ ok: true, credentials }),
      (): LookupOutcome => ({ ok: false }),
    );

    const waitResult = await waitForLookup(
      settledLookup,
      callerSignal,
      capturedLifecycleSignal,
      CREDENTIAL_LOOKUP_TIMEOUT_MS,
    );
    if (callerSignal?.aborted) throw makeAbortError(callerSignal);
    if (disposed || capturedLifecycleSignal.aborted || getSessionEpoch() !== capturedEpoch) {
      throw makeSessionChangedError();
    }
    if (waitResult.kind !== "settled") {
      throw new CosmosProtocolError("EIO", "Augment credential lookup timed out; retry.");
    }
    applyLookupOutcome(ticket, waitResult.outcome, capturedLifecycleSignal, capturedEpoch);
    if (current === undefined) throw makeCredentialsUnavailableError();
    return current.snapshot;
  };

  const refreshLease = (
    ctx: CosmosCommandContextLike | undefined,
    opts?: { transition?: boolean },
  ): boolean => {
    if (disposed) return false;
    const nextSessionId = resolveOmpSessionId(ctx);
    const main = isMainSession(ctx);
    const sessionChanged =
      registeredSessionId !== undefined && (!main || nextSessionId !== registeredSessionId);
    if (sessionChanged) unregisterCurrentLease();
    if (sessionChanged || opts?.transition) rotateLifecycle();
    if (!main || nextSessionId === undefined || !binding.setOwner(nextSessionId, lease)) {
      return false;
    }
    registeredSessionId = nextSessionId;
    return true;
  };

  return {
    indexCache,
    renderedCache,
    authorizeCosmosProtocolCaller,
    isCompletionAllowed,
    prepareRemoteCall,
    acquireAttempt,
    getSessionEpoch,
    getAuthGeneration: () => authGeneration,
    getLifecycleSignal: () => lifecycleController.signal,
    isDisposed: () => disposed,
    refreshLease,
    rotateLifecycle,
    disposeOwner,
  };
}
