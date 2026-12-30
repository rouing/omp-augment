/**
 * @module cosmos/index
 * Entrypoint for the Augment Cosmos OMP extension: wires tools, `/cosmos` command, message renderers,
 * hub shortcut, link inspectors, active-tool syncing, and branch/lifecycle cancellation per instance.
 */

import { randomUUID } from "node:crypto";
import type { ExtensionAPI, ExtensionContext } from "@oh-my-pi/pi-coding-agent";
import { reconstructAttachmentState } from "./format.ts";
import {
  isInteractiveTuiMainSession,
  syncCosmosActiveTools,
  type CosmosExtensionContextLike,
} from "./guards.ts";
import { loadCosmosSettings, type CosmosSettingSource, type CosmosSettings } from "./settings.ts";
import { CosmosSubagentTracker } from "./subagent.ts";
import { AttachedTurnLock } from "./turn-lock.ts";
import type { CosmosTransport } from "./client-core.ts";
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
}

/**
 * Creates isolated per-instance Cosmos runtime wiring on `pi` (tools, `/cosmos` command,
 * lifecycle hooks, turn lock, and attachment state) and returns lifecycle inspection/rotation handles.
 */
export function createCosmosExtensionRuntime(
  pi: ExtensionAPI,
  overrides: CosmosExtensionRuntimeOverrides = {},
): {
  getLifecycleSignal: () => AbortSignal;
  getAttachment: () => CosmosAttachmentState | null;
  abortAndRotateLifecycle: (reason?: string) => void;
} {
  const sessionId = overrides.sessionId ?? randomUUID();
  let lifecycleController = new AbortController();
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

  const abortAndRotateLifecycle = (reason?: string): void => {
    lifecycleController.abort(reason);
    lifecycleController = new AbortController();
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
    abortAndRotateLifecycle(reason);
    attachedSession = null;
    ctx.ui?.setStatus?.("cosmos", undefined);
    syncAttachedComposerCue(ctx, null, composerCueState);
    lastCtx = ctx;
    ownerCtx = ctx;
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

  const getLifecycleSignal = (): AbortSignal => lifecycleController.signal;
  const getOwnerContext = (): CosmosCommandContextLike | undefined => ownerCtx;
  const getSessionEpoch = (): number => sessionEpoch;
  const getSelectedSpaceId = (): string | undefined => selectedSpaceId;
  const setSelectedSpaceId = (spaceId: string | undefined): void => {
    selectedSpaceId = spaceId;
  };

  registerCosmosTools(pi, {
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
  pi.registerLinkScheme?.(COSMOS_LINK_SCHEME);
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
    lifecycleController.abort("session_shutdown");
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
  };
}

/** Registers the `"Augment Cosmos"` extension on `pi` with default runtime bindings. */
export default function augmentCosmosExtension(pi: ExtensionAPI): void {
  pi.setLabel("Augment Cosmos");
  createCosmosExtensionRuntime(pi);
}
