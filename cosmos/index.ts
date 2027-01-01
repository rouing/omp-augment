/**
 * @module cosmos/index
 * Entrypoint for the Augment Cosmos OMP extension: wires tools, `/cosmos` command, message renderers,
 * hub shortcut, link inspectors, active-tool syncing, and branch/lifecycle cancellation per instance.
 */

import { randomUUID } from "node:crypto";
import type { ExtensionAPI, ExtensionContext } from "@oh-my-pi/pi-coding-agent";
import { resolveAugmentCredentials } from "../shared/auth.ts";
import type { AugmentCredentials } from "../shared/auth.ts";
import { createCosmosTransport } from "./client.ts";
import type { CosmosTransport } from "./client-core.ts";
import { reconstructAttachmentState } from "./format.ts";
import {
  isInteractiveTuiMainSession,
  syncCosmosActiveTools,
  type CosmosExtensionContextLike,
} from "./guards.ts";
import { createCosmosProtocolOwner } from "./protocol-owner.ts";
import type {
  CosmosProtocolOwner,
  CosmosProtocolTransportFactoryOptions,
} from "./protocol-owner.ts";
import { createInternalUrlRouterBinding } from "./protocol-router-adapter.ts";
import { CosmosProtocolHandler } from "./protocol.ts";
import { loadCosmosSettings, type CosmosSettingSource, type CosmosSettings } from "./settings.ts";
import { CosmosSubagentTracker } from "./subagent.ts";
import { AttachedTurnLock } from "./turn-lock.ts";
import { createCosmosToolCallGuard, registerCosmosTools } from "./tools.ts";
import type { CosmosAttachmentEntry } from "./types.ts";
import {
  createCosmosCommandHandler,
  createCosmosInputHandler,
  createCosmosLinkInspectors,
  formatCosmosFooterStatus,
  getCosmosCommandCompletions,
  registerCosmosMessageRenderers,
  syncOmpSessionName,
  type CosmosAttachmentState,
  type CosmosCommandContextLike,
  type CosmosUiRuntime,
} from "./ui.ts";
import {
  COSMOS_LINK_SCHEME,
  checkCosmosShortcutConflict,
  createCosmosAttachedComposerShape,
  createCosmosLinkActivateHandler,
  registerCosmosHubShortcut,
  syncAttachedComposerCue,
  type CosmosComposerCueState,
} from "./ux.ts";

export interface CosmosExtensionRuntimeOverrides {
  sessionId?: string;
  loadSettings?: (ctx?: CosmosExtensionContextLike) => {
    settings: CosmosSettings;
    sources: Record<keyof CosmosSettings, CosmosSettingSource>;
  };
  transportFactory?: (
    ctx: CosmosExtensionContextLike,
    settings: CosmosSettings,
  ) => Promise<CosmosTransport>;
  checkAuth?: (ctx: CosmosExtensionContextLike) => Promise<boolean>;
  protocolRouterLoader?: () => Promise<unknown>;
  resolveCredentials?: () => Promise<AugmentCredentials>;
  createProtocolTransport?: (options: CosmosProtocolTransportFactoryOptions) => CosmosTransport;
}

interface CosmosProtocolWiringParams {
  readonly sessionId: string;
  readonly overrides: CosmosExtensionRuntimeOverrides;
  readonly ownListSessionsDefinition: object;
  readonly getOwnerContext: () => CosmosCommandContextLike | undefined;
  readonly getSessionEpoch: () => number;
  readonly loadSettings: (ctx?: CosmosExtensionContextLike) => { settings: CosmosSettings };
}

function attachCosmosProtocol(params: CosmosProtocolWiringParams): {
  owner: CosmosProtocolOwner;
  protocolReady: Promise<void>;
} {
  const {
    sessionId,
    overrides,
    ownListSessionsDefinition,
    getOwnerContext,
    getSessionEpoch,
    loadSettings,
  } = params;
  const binding = createInternalUrlRouterBinding({
    loader: overrides.protocolRouterLoader,
    staticDocs: {
      promptDoc: (host) => protocolHandler.promptDoc(host),
      promptReference: () => protocolHandler.promptReference(),
    },
  });
  const resolveCredentials = (): Promise<AugmentCredentials> =>
    overrides.resolveCredentials
      ? overrides.resolveCredentials()
      : resolveAugmentCredentials(getOwnerContext()?.modelRegistry);
  const createTransport =
    overrides.createProtocolTransport ??
    (({ credentials, acquireAttempt }: CosmosProtocolTransportFactoryOptions): CosmosTransport =>
      createCosmosTransport({
        credentials,
        requestTimeoutMs: loadSettings(getOwnerContext()).settings.requestTimeoutMs,
        sessionId,
        acquireAttempt,
      }));
  const owner = createCosmosProtocolOwner({
    binding,
    getOwnerContext,
    getSessionEpoch,
    loadSettings,
    ownListSessionsDefinition,
    resolveCredentials,
    createTransport,
    handlers: {
      resolve: (url, context) => protocolHandler.resolve(url, context),
      readDirectory: (url, context) => protocolHandler.readDirectory(url, context),
      complete: (query, context) => protocolHandler.complete(query, context),
    },
  });
  const protocolHandler: CosmosProtocolHandler = new CosmosProtocolHandler({
    owner,
    loadSettings: (context) => loadSettings(context ? { cwd: context.cwd } : undefined),
  });
  // protocolReady must never reject; attach() resolves degraded state on any router error.
  const protocolReady = binding.attach().then(
    () => undefined,
    () => undefined,
  );
  return { owner, protocolReady };
}

/**
 * Creates isolated per-instance Cosmos runtime wiring on `pi` (tools, `/cosmos` command,
 * `cosmos://` protocol handler, lifecycle hooks, turn lock, and attachment state) and returns
 * lifecycle inspection/rotation handles plus never-rejecting `protocolReady`.
 */
export function createCosmosExtensionRuntime(
  pi: ExtensionAPI,
  overrides: CosmosExtensionRuntimeOverrides = {},
): {
  getLifecycleSignal: () => AbortSignal;
  getAttachment: () => CosmosAttachmentState | null;
  abortAndRotateLifecycle: () => void;
  protocolReady: Promise<void>;
} {
  const sessionId = overrides.sessionId ?? randomUUID();
  let attachedSession: CosmosAttachmentState | null = null;
  let selectedSpaceId: string | undefined;
  let lastCtx: CosmosCommandContextLike | undefined;
  let ownerCtx: CosmosCommandContextLike | undefined;
  let sessionEpoch = 0;
  const subagentTracker = new CosmosSubagentTracker();
  const composerCueState: CosmosComposerCueState = { shapeActive: false };
  let shortcutConflictWarned = false;
  let queuedPromptDrainer: ((agentId: string) => void) | undefined;
  const turnLock = new AttachedTurnLock({
    getAttachedAgentId: () => attachedSession?.agentId ?? null,
    onReleased: (agentId) => queuedPromptDrainer?.(agentId),
  });
  const registerQueuedPromptDrainer = (drain: (agentId: string) => void): void => {
    queuedPromptDrainer = drain;
  };

  const loadSettingsWithSources = (ctx?: CosmosExtensionContextLike) =>
    overrides.loadSettings ? overrides.loadSettings(ctx) : loadCosmosSettings({ cwd: ctx?.cwd });

  const syncFooterStatus = (
    ctx?: CosmosExtensionContextLike,
    preloadedSettings?: CosmosSettings,
  ): void => {
    const showStatusBar = (preloadedSettings ?? loadSettingsWithSources(ctx).settings)
      .showStatusBar;
    const text = showStatusBar ? formatCosmosFooterStatus(attachedSession) : undefined;
    ctx?.ui?.setStatus?.("cosmos", text);
  };

  const abortAndRotateLifecycle = (): void => {
    protocolOwner.rotateLifecycle();
  };

  const rehydrateFromBranch = (
    ctx?: CosmosCommandContextLike,
    preloadedSettings?: CosmosSettings,
  ): void => {
    const settings = preloadedSettings ?? loadSettingsWithSources(ctx).settings;
    const branch =
      typeof ctx?.sessionManager?.getBranch === "function" ? ctx.sessionManager.getBranch() : [];
    attachedSession = reconstructAttachmentState(branch);
    syncFooterStatus(ctx, settings);
    syncAttachedComposerCue(ctx, attachedSession, composerCueState);
    syncOmpSessionName(pi, attachedSession);
  };

  const syncActive = async (
    ctx?: CosmosExtensionContextLike,
    preloadedSettings?: CosmosSettings,
  ): Promise<void> => {
    await syncCosmosActiveTools(
      pi,
      ctx,
      preloadedSettings ?? loadSettingsWithSources(ctx).settings,
    );
  };

  const handleBranchTransition = async (reason: string, ctx: ExtensionContext): Promise<void> => {
    sessionEpoch += 1;
    ownerCtx = undefined;
    void subagentTracker.closeAll();
    turnLock.abortCurrent(reason);
    turnLock.clearQueuedPrompt();
    attachedSession = null;
    ctx.ui?.setStatus?.("cosmos", undefined);
    syncAttachedComposerCue(ctx, null, composerCueState);
    lastCtx = ctx;
    ownerCtx = ctx;
    protocolOwner.refreshLease(ctx, { transition: true });
    const settings = loadSettingsWithSources(ctx).settings;
    rehydrateFromBranch(ctx, settings);
    await syncActive(ctx, settings);
  };

  const applyAttachmentUpdate = (entry: CosmosAttachmentEntry): void => {
    const prevAgentId = attachedSession?.agentId ?? null;
    if (entry.action === "sync") {
      if (!attachedSession) return;
      attachedSession = reconstructAttachmentState([
        { customType: "cosmos-attachment", data: attachedSession },
        { customType: "cosmos-attachment", data: entry },
      ]);
    } else {
      attachedSession = reconstructAttachmentState([
        { customType: "cosmos-attachment", data: entry },
      ]);
    }
    const nextAgentId = entry.action === "detach" ? null : (attachedSession?.agentId ?? null);
    if (nextAgentId !== prevAgentId) {
      turnLock.abortIfAgentMismatch(nextAgentId);
      turnLock.clearQueuedPrompt();
    }
    syncFooterStatus(lastCtx);
    syncAttachedComposerCue(lastCtx, attachedSession, composerCueState);
    syncOmpSessionName(pi, attachedSession);
  };

  const getLifecycleSignal = (): AbortSignal => protocolOwner.getLifecycleSignal();
  const getOwnerContext = (): CosmosCommandContextLike | undefined => ownerCtx;
  const getSessionEpoch = (): number => sessionEpoch;
  const getSelectedSpaceId = (): string | undefined => selectedSpaceId;
  const setSelectedSpaceId = (spaceId: string | undefined): void => {
    selectedSpaceId = spaceId;
  };

  const ownListSessionsDefinition = registerCosmosTools(pi, {
    sessionId,
    loadSettings: loadSettingsWithSources,
    transportFactory: overrides.transportFactory,
    getAttachment: () => attachedSession,
    getSelectedSpaceId,
    setSelectedSpaceId,
    getLifecycleSignal,
    abortAndRotateLifecycle,
    onAttachment: applyAttachmentUpdate,
    getOwnerContext,
    getSessionEpoch,
    subagentTracker,
    turnLock,
  });
  const protocol = attachCosmosProtocol({
    sessionId,
    overrides,
    ownListSessionsDefinition,
    getOwnerContext,
    getSessionEpoch,
    loadSettings: loadSettingsWithSources,
  });
  const protocolOwner: CosmosProtocolOwner = protocol.owner;

  const uiRuntime: CosmosUiRuntime = {
    sessionId,
    loadSettings: loadSettingsWithSources,
    transportFactory: overrides.transportFactory,
    checkAuth: overrides.checkAuth,
    getAttachment: () => attachedSession,
    onAttachment: applyAttachmentUpdate,
    getSelectedSpaceId,
    setSelectedSpaceId,
    getLifecycleSignal,
    abortAndRotateLifecycle,
    getOwnerContext,
    getSessionEpoch,
    subagentTracker,
    turnLock,
    registerQueuedPromptDrainer,
  };
  registerCosmosMessageRenderers(pi);
  const commandHandler = createCosmosCommandHandler(pi, uiRuntime);
  const inputHandler = createCosmosInputHandler(pi, uiRuntime);

  pi.registerComposerShape?.(createCosmosAttachedComposerShape(() => attachedSession));
  try {
    pi.registerLinkScheme?.(COSMOS_LINK_SCHEME);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    console.warn(`omp-augment: unable to register ${COSMOS_LINK_SCHEME}: link scheme (${detail})`);
  }
  pi.on("link_activate", createCosmosLinkActivateHandler(createCosmosLinkInspectors(uiRuntime)));
  const registeredShortcut = registerCosmosHubShortcut(
    pi,
    loadSettingsWithSources().settings,
    async (ctx) => {
      lastCtx = ctx;
      ownerCtx = ctx;
      await commandHandler("", ctx);
    },
  );
  uiRuntime.registeredShortcut = registeredShortcut;

  pi.registerCommand("cosmos", {
    description:
      "Manage Augment Cosmos Sessions, VFS, KB, Experts, Residents, Automation, Environments, Tunnels, Networks, and Org",
    getArgumentCompletions: getCosmosCommandCompletions,
    handler: async (args, ctx) => {
      lastCtx = ctx;
      ownerCtx = ctx;
      await commandHandler(args, ctx);
    },
  });

  pi.on("session_start", async (_ev, ctx) => {
    await handleBranchTransition("session_start", ctx);
    if (!shortcutConflictWarned && isInteractiveTuiMainSession(ctx)) {
      const conflictResult = checkCosmosShortcutConflict(pi, { hubShortcut: registeredShortcut });
      if (conflictResult.warning) {
        shortcutConflictWarned = true;
        ctx.ui?.notify?.(conflictResult.warning, "warning");
      }
    }
  });

  pi.on("session_switch", async (_ev, ctx) => {
    await handleBranchTransition("session_switch", ctx);
  });

  pi.on("session_branch", async (_ev, ctx) => {
    await handleBranchTransition("session_branch", ctx);
  });

  pi.on("session_tree", async (_ev, ctx) => {
    await handleBranchTransition("session_tree", ctx);
  });

  pi.on("before_agent_start", async (_ev, ctx) => {
    lastCtx = ctx;
    ownerCtx = ctx;
    protocolOwner.refreshLease(ctx);
    const settings = loadSettingsWithSources(ctx).settings;
    syncFooterStatus(ctx, settings);
    syncAttachedComposerCue(ctx, attachedSession, composerCueState);
    await syncActive(ctx, settings);
  });

  pi.on("tool_call", createCosmosToolCallGuard({ loadSettings: loadSettingsWithSources }));

  pi.on("input", (ev, ctx) => {
    lastCtx = ctx;
    ownerCtx = ctx;
    return inputHandler(ev, ctx);
  });

  pi.on("session_shutdown", (_ev, ctx) => {
    sessionEpoch += 1;
    ownerCtx = undefined;
    void subagentTracker.closeAll();
    turnLock.abortCurrent("session_shutdown");
    turnLock.clearQueuedPrompt();
    protocolOwner.disposeOwner();
    attachedSession = null;
    selectedSpaceId = undefined;
    syncAttachedComposerCue(ctx ?? lastCtx, null, composerCueState);
    (ctx ?? lastCtx)?.ui?.setStatus?.("cosmos", undefined);
    lastCtx = undefined;
  });

  return {
    getLifecycleSignal,
    getAttachment: () => attachedSession,
    abortAndRotateLifecycle,
    protocolReady: protocol.protocolReady,
  };
}

/** Registers the `"Augment Cosmos"` extension on `pi` with default runtime bindings. */
export default async function augmentCosmosExtension(pi: ExtensionAPI): Promise<void> {
  pi.setLabel("Augment Cosmos");
  await createCosmosExtensionRuntime(pi).protocolReady;
}
