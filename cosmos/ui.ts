/**
 * @module cosmos/ui
 * Facade for Cosmos interactive UI: wires {@link defaultCosmosTransportFactory} and exposes
 * entrypoints consumed by `cosmos/index.ts`.
 */

import { defaultCosmosTransportFactory } from "./client.ts";
import {
  formatCosmosFooterStatus,
  syncOmpSessionName,
  type CosmosAttachmentState,
  type CosmosCommandApiLike,
  type CosmosCommandContextLike,
  type CosmosInputEventLike,
  type CosmosInputResultLike,
  type CosmosUiRuntime,
} from "./ui-core.ts";
import {
  createCosmosCommandHandlerCore,
  createCosmosLinkInspectorsCore,
  getCosmosCommandCompletions,
  registerCosmosMessageRenderers,
} from "./ui/hub.ts";
import { createCosmosInputHandlerCore } from "./ui/sessions.ts";
import type { CosmosLinkInspectors } from "./ux.ts";

export {
  formatCosmosFooterStatus,
  getCosmosCommandCompletions,
  registerCosmosMessageRenderers,
  syncOmpSessionName,
  type CosmosAttachmentState,
  type CosmosCommandContextLike,
  type CosmosUiRuntime,
};

/** Creates the OMP input event handler bound to {@link defaultCosmosTransportFactory}. */
export function createCosmosInputHandler(
  pi: CosmosCommandApiLike,
  runtime: CosmosUiRuntime,
): (event: CosmosInputEventLike, ctx: CosmosCommandContextLike) => CosmosInputResultLike {
  return createCosmosInputHandlerCore(pi, runtime, defaultCosmosTransportFactory);
}

/** Creates `cosmos:` link inspectors bound to {@link defaultCosmosTransportFactory}. */
export function createCosmosLinkInspectors(
  runtime: CosmosUiRuntime,
): CosmosLinkInspectors {
  return createCosmosLinkInspectorsCore(runtime, defaultCosmosTransportFactory);
}

/** Creates the `/cosmos` command handler bound to {@link defaultCosmosTransportFactory}. */
export function createCosmosCommandHandler(
  pi: CosmosCommandApiLike,
  runtime: CosmosUiRuntime,
): (rawArgs: string, ctx: CosmosCommandContextLike) => Promise<void> {
  return createCosmosCommandHandlerCore(pi, runtime, defaultCosmosTransportFactory);
}
