/**
 * @module cosmos/protocol-router-adapter
 * Defensive adapter around OMP's internal URL router. This is the sole file in `cosmos/` allowed
 * to contain the literal dynamic `import("@oh-my-pi/pi-coding-agent/internal-urls")`.
 * Stores the shared owner map and active binding set on the registered handler itself under
 * {@link COSMOS_PROTOCOL_HANDLER_BRAND} so `?mtime=` extension reloads coordinate without leaking
 * globals or clobbering foreign/built-in handlers.
 */

import type {
  InternalResource,
  InternalUrl,
  ResolveContext,
  SchemeHost,
  UrlCompletion,
} from "@oh-my-pi/pi-coding-agent/internal-urls";
import {
  COSMOS_PROTOCOL_SCHEME,
  COSMOS_PROTOCOL_SPEC,
  CosmosProtocolError,
  type CosmosDirEntry,
  type CosmosLocalProtocolHandler,
} from "./protocol-contract.ts";
import { isRecord } from "./types/core.ts";

/** Process-shared symbol branding the coordinated `cosmos://` handler across `?mtime=` reloads. */
export const COSMOS_PROTOCOL_HANDLER_BRAND = Symbol.for("omp-augment.cosmos-protocol/v1");

/** Per-session owner dispatch closures stored inside the branded handler's owner map. */
export interface CosmosProtocolOwnerLease {
  resolve(url: InternalUrl, context?: ResolveContext): Promise<InternalResource<string | Buffer>>;
  readDirectory(url: InternalUrl, context?: ResolveContext): Promise<CosmosDirEntry[]>;
  complete(query?: string, context?: ResolveContext): Promise<UrlCompletion[]>;
}

/** Optional static prompt documentation hooks supplied by an active binding (never reads leases). */
export interface CosmosProtocolStaticDocs {
  promptDoc?(host: SchemeHost): string | undefined;
  promptReference?(): string | undefined;
}

/** Structural subset of OMP's `InternalUrlRouter` validated at runtime from `unknown`. */
export interface InternalUrlRouterLike {
  register(handler: CosmosLocalProtocolHandler): void;
  unregister(scheme: string): boolean;
  isBuiltin(scheme: string): boolean;
  getHandler(scheme: string): unknown;
}

/** Coordinator state attached directly to the registered shared handler via symbol brand. */
export interface BrandedCosmosCoordinatorState {
  readonly owners: Map<string, CosmosProtocolOwnerLease>;
  readonly bindings: Map<object, CosmosProtocolStaticDocs | undefined>;
}

/** Shared `cosmos://` handler carrying {@link COSMOS_PROTOCOL_HANDLER_BRAND}. */
export interface BrandedCosmosProtocolHandler extends CosmosLocalProtocolHandler {
  readonly [COSMOS_PROTOCOL_HANDLER_BRAND]: BrandedCosmosCoordinatorState;
}

/** Reason why the router adapter entered a non-throwing degraded state. */
export type CosmosRouterDegradedReason =
  "missing" | "invalid" | "builtin" | "foreign" | "disposed" | "error";

/** Result returned by {@link InternalUrlRouterBinding.attach} (never rejects). */
export type CosmosRouterAttachResult =
  | { readonly status: "registered" }
  | { readonly status: "joined" }
  | { readonly status: "degraded"; readonly reason: CosmosRouterDegradedReason };

/** Options for {@link createInternalUrlRouterBinding}. */
export interface InternalUrlRouterBindingOptions {
  /** Injectable module loader for deterministic tests; defaults to OMP's `internal-urls` subpath. */
  loader?: () => Promise<unknown>;
  /** Static `promptDoc`/`promptReference` callbacks for system-prompt rendering. */
  staticDocs?: CosmosProtocolStaticDocs;
}

/** Lifecycle handle tying one extension runtime instance to the shared `cosmos://` handler. */
export interface InternalUrlRouterBinding {
  /** Attaches to or joins the branded shared handler; resolves to degraded state on any failure. */
  attach(): Promise<CosmosRouterAttachResult>;
  /** Whether this binding is currently attached to a branded shared handler. */
  isAttached(): boolean;
  /** Looks up the active owner lease registered for `sessionId` on the shared handler. */
  getOwner(sessionId: string): CosmosProtocolOwnerLease | undefined;
  /** Stores `lease` for `sessionId` on the shared handler; no-op while detached or degraded. */
  setOwner(sessionId: string, lease: CosmosProtocolOwnerLease): boolean;
  /** Removes `sessionId` only when its current entry matches `lease` by object identity. */
  removeOwner(sessionId: string, lease: CosmosProtocolOwnerLease): boolean;
  /** Idempotently removes this binding and its leases; unregisters only at zero bindings while ours. */
  detach(): void;
}

interface InternalUrlRouterCtorLike {
  instance(): unknown;
}

function hasStaticInstance(value: unknown): value is InternalUrlRouterCtorLike {
  if (typeof value !== "function" && !isRecord(value)) return false;
  return typeof Reflect.get(value, "instance") === "function";
}

function isInternalUrlRouterLike(value: unknown): value is InternalUrlRouterLike {
  return (
    isRecord(value) &&
    typeof value.register === "function" &&
    typeof value.unregister === "function" &&
    typeof value.isBuiltin === "function" &&
    typeof value.getHandler === "function"
  );
}

function isBrandedCosmosHandler(value: unknown): value is BrandedCosmosProtocolHandler {
  if (!isRecord(value)) return false;
  const rawState: unknown = Reflect.get(value, COSMOS_PROTOCOL_HANDLER_BRAND);
  if (!isRecord(rawState)) return false;
  return rawState.owners instanceof Map && rawState.bindings instanceof Map;
}

function makeNoOwnerError(): CosmosProtocolError {
  return new CosmosProtocolError(
    "EACCES",
    "Access to cosmos:// is not allowed: no active Cosmos main-session owner.",
  );
}

function createSharedHandler(): BrandedCosmosProtocolHandler {
  const state: BrandedCosmosCoordinatorState = {
    owners: new Map<string, CosmosProtocolOwnerLease>(),
    bindings: new Map<object, CosmosProtocolStaticDocs | undefined>(),
  };

  const lookupLease = (context?: ResolveContext): CosmosProtocolOwnerLease | undefined => {
    const sessionId = context?.sessionId;
    if (typeof sessionId !== "string" || sessionId.length === 0) return undefined;
    return state.owners.get(sessionId);
  };

  return {
    scheme: COSMOS_PROTOCOL_SCHEME,
    spec: COSMOS_PROTOCOL_SPEC,
    [COSMOS_PROTOCOL_HANDLER_BRAND]: state,
    async resolve(url, context) {
      const lease = lookupLease(context);
      if (!lease) throw makeNoOwnerError();
      return lease.resolve(url, context);
    },
    async readDirectory(url, context) {
      const lease = lookupLease(context);
      if (!lease) throw makeNoOwnerError();
      return lease.readDirectory(url, context);
    },
    async complete(query, context) {
      const lease = lookupLease(context);
      if (!lease) return [];
      return lease.complete(query, context);
    },
    promptDoc(host) {
      for (const docs of state.bindings.values()) {
        if (typeof docs?.promptDoc === "function") {
          return docs.promptDoc(host);
        }
      }
      return undefined;
    },
    promptReference() {
      for (const docs of state.bindings.values()) {
        if (typeof docs?.promptReference === "function") {
          return docs.promptReference();
        }
      }
      return undefined;
    },
  };
}

async function defaultLoadInternalUrls(): Promise<unknown> {
  return import("@oh-my-pi/pi-coding-agent/internal-urls");
}

function resolveRouterFromModule(mod: unknown): InternalUrlRouterLike | undefined {
  if (!isRecord(mod)) return undefined;
  const ctor: unknown = mod.InternalUrlRouter;
  if (!hasStaticInstance(ctor)) return undefined;
  const instance: unknown = ctor.instance();
  return isInternalUrlRouterLike(instance) ? instance : undefined;
}

/**
 * Creates a binding between one extension runtime instance and OMP's process-global
 * `InternalUrlRouter`. Handles `?mtime=` reloads, refuses built-in or foreign `cosmos` handlers,
 * and degrades cleanly when the internal-urls subpath is absent or incompatible.
 */
export function createInternalUrlRouterBinding(
  options: InternalUrlRouterBindingOptions = {},
): InternalUrlRouterBinding {
  const loader = options.loader ?? defaultLoadInternalUrls;
  const staticDocs = options.staticDocs;
  const bindingToken = {};
  const ownedLeases = new Map<string, CosmosProtocolOwnerLease>();

  let disposed = false;
  let attachPromise: Promise<CosmosRouterAttachResult> | undefined;
  let router: InternalUrlRouterLike | undefined;
  let sharedHandler: BrandedCosmosProtocolHandler | undefined;

  const runAttach = async (): Promise<CosmosRouterAttachResult> => {
    let mod: unknown;
    try {
      mod = await loader();
    } catch {
      return { status: "degraded", reason: "missing" };
    }

    let resolvedRouter: InternalUrlRouterLike | undefined;
    try {
      resolvedRouter = resolveRouterFromModule(mod);
    } catch {
      return { status: "degraded", reason: "error" };
    }
    if (!resolvedRouter) {
      return { status: "degraded", reason: "invalid" };
    }
    if (disposed) {
      return { status: "degraded", reason: "disposed" };
    }

    try {
      if (resolvedRouter.isBuiltin(COSMOS_PROTOCOL_SCHEME)) {
        return { status: "degraded", reason: "builtin" };
      }
      const existing: unknown = resolvedRouter.getHandler(COSMOS_PROTOCOL_SCHEME);
      if (existing !== undefined) {
        if (!isBrandedCosmosHandler(existing)) {
          return { status: "degraded", reason: "foreign" };
        }
        existing[COSMOS_PROTOCOL_HANDLER_BRAND].bindings.set(bindingToken, staticDocs);
        router = resolvedRouter;
        sharedHandler = existing;
        return { status: "joined" };
      }
      const created = createSharedHandler();
      created[COSMOS_PROTOCOL_HANDLER_BRAND].bindings.set(bindingToken, staticDocs);
      resolvedRouter.register(created);
      router = resolvedRouter;
      sharedHandler = created;
      return { status: "registered" };
    } catch {
      return { status: "degraded", reason: "error" };
    }
  };

  return {
    attach(): Promise<CosmosRouterAttachResult> {
      attachPromise ??= disposed
        ? Promise.resolve({ status: "degraded", reason: "disposed" })
        : runAttach();
      return attachPromise;
    },
    isAttached(): boolean {
      return !disposed && sharedHandler !== undefined;
    },
    getOwner(sessionId: string): CosmosProtocolOwnerLease | undefined {
      if (!sharedHandler || sessionId.length === 0) return undefined;
      return sharedHandler[COSMOS_PROTOCOL_HANDLER_BRAND].owners.get(sessionId);
    },
    setOwner(sessionId: string, lease: CosmosProtocolOwnerLease): boolean {
      if (disposed || !sharedHandler || sessionId.length === 0) return false;
      ownedLeases.set(sessionId, lease);
      sharedHandler[COSMOS_PROTOCOL_HANDLER_BRAND].owners.set(sessionId, lease);
      return true;
    },
    removeOwner(sessionId: string, lease: CosmosProtocolOwnerLease): boolean {
      if (ownedLeases.get(sessionId) === lease) {
        ownedLeases.delete(sessionId);
      }
      if (!sharedHandler) return false;
      const owners = sharedHandler[COSMOS_PROTOCOL_HANDLER_BRAND].owners;
      if (owners.get(sessionId) !== lease) return false;
      owners.delete(sessionId);
      return true;
    },
    detach(): void {
      if (disposed) return;
      disposed = true;
      if (!sharedHandler || !router) {
        ownedLeases.clear();
        return;
      }
      const state = sharedHandler[COSMOS_PROTOCOL_HANDLER_BRAND];
      for (const [sessionId, lease] of ownedLeases) {
        if (state.owners.get(sessionId) === lease) {
          state.owners.delete(sessionId);
        }
      }
      ownedLeases.clear();
      state.bindings.delete(bindingToken);
      try {
        if (
          state.bindings.size === 0 &&
          router.getHandler(COSMOS_PROTOCOL_SCHEME) === sharedHandler
        ) {
          router.unregister(COSMOS_PROTOCOL_SCHEME);
        }
      } catch {
        // Best-effort cleanup during shutdown.
      }
      sharedHandler = undefined;
      router = undefined;
    },
  };
}
