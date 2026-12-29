// Facade for Cosmos interactive UI: wires defaultCosmosTransportFactory and re-exports all v1/v2/v3 symbols.

import { defaultCosmosTransportFactory } from "./client.ts";
import { sanitizeCosmosErrorMessage } from "./client-core.ts";
import {
  disambiguateLabels,
  formatCosmosFooterStatus,
  formatCosmosPollingStatus,
  formatCosmosStatusLines,
  formatExpertDetailLines,
  formatResidentDetailLines,
  pickFromList,
  resolveCosmosAdvisorLabel,
  resolveUiSpaceId,
  syncOmpSessionName,
  type BrowseSessionsOptions,
  type CosmosAttachmentState,
  type CosmosAutocompleteItemLike,
  type CosmosCommandApiLike,
  type CosmosCommandContextLike,
  type CosmosCustomMessageLike,
  type CosmosDialogOptionsLike,
  type CosmosInputEventLike,
  type CosmosInputResultLike,
  type CosmosInteractiveUiLike,
  type CosmosLinkInspectorDeps,
  type CosmosListItem,
  type CosmosMessageRendererLike,
  type CosmosMessageThemeLike,
  type CosmosRenderedMessageLike,
  type CosmosSearchItemLike,
  type CosmosSearchPageLike,
  type CosmosSearchSourceLike,
  type CosmosSelectOptionLike,
  type CosmosSessionManagerLike,
  type CosmosStatusFormatOptions,
  type CosmosUiRuntime,
  type DetailCardOptions,
  type PickFromListOptions,
} from "./ui-core.ts";
import {
  browseEvents,
  browseSkills,
  browseTriggers,
  inspectCosmosEventSource,
  inspectCosmosSkill,
  inspectCosmosWebhook,
  inspectCosmosWorkflow,
} from "./ui/automation.ts";
import {
  browseEnvironments,
  browseNetworks,
  browseTunnels,
  inspectCosmosEnvironment,
  inspectCosmosNetwork,
  pickExecutionTarget,
  runCreateNetworkInstallTokenFlow,
  type CosmosUiFlowDeps,
} from "./ui/env-net.ts";
import {
  inspectCosmosExpert,
  runEditExpert,
  runExpertVersionHistory,
  runLaunchExpertAsSubagent,
  type LaunchExpertAsSubagentOptions,
  type LaunchExpertAsSubagentResult,
} from "./ui/experts-residents.ts";
import {
  COSMOS_COMMAND_USAGE,
  createCosmosCommandHandlerCore,
  createCosmosLinkInspectorsCore,
  getCosmosCommandCompletions,
  parseCosmosCommandArgs,
  registerCosmosMessageRenderers,
  type ParsedCosmosCommand,
} from "./ui/hub.ts";
import {
  browseGroups,
  browseProjects,
  browseSpaces,
  inspectCosmosGroup,
  inspectCosmosProject,
} from "./ui/org.ts";
import {
  createCosmosInputHandlerCore,
  formatCosmosReplyForChat,
  inspectCosmosSession,
  runOpenAsSubagent,
  type OpenAsSubagentOptions,
  type OpenAsSubagentResult,
} from "./ui/sessions.ts";
import {
  createVfsKbFlows,
  inspectCosmosVfsFile,
  type VfsKbFlowsDeps,
} from "./ui/vfs-kb.ts";
import type { CosmosLinkInspectors } from "./ux.ts";

export {
  COSMOS_COMMAND_USAGE,
  browseEnvironments,
  browseEvents,
  browseGroups,
  browseNetworks,
  browseProjects,
  browseSkills,
  browseSpaces,
  browseTriggers,
  browseTunnels,
  createVfsKbFlows,
  disambiguateLabels,
  formatCosmosFooterStatus,
  formatCosmosPollingStatus,
  formatCosmosReplyForChat,
  formatCosmosStatusLines,
  formatExpertDetailLines,
  formatResidentDetailLines,
  getCosmosCommandCompletions,
  inspectCosmosEnvironment,
  inspectCosmosEventSource,
  inspectCosmosExpert,
  inspectCosmosGroup,
  inspectCosmosNetwork,
  inspectCosmosProject,
  inspectCosmosSession,
  inspectCosmosSkill,
  inspectCosmosVfsFile,
  inspectCosmosWebhook,
  inspectCosmosWorkflow,
  parseCosmosCommandArgs,
  pickExecutionTarget,
  pickFromList,
  registerCosmosMessageRenderers,
  resolveCosmosAdvisorLabel,
  resolveUiSpaceId,
  runCreateNetworkInstallTokenFlow,
  runEditExpert,
  runExpertVersionHistory,
  runLaunchExpertAsSubagent,
  runOpenAsSubagent,
  sanitizeCosmosErrorMessage,
  syncOmpSessionName,
  type BrowseSessionsOptions,
  type CosmosAttachmentState,
  type CosmosAutocompleteItemLike,
  type CosmosCommandApiLike,
  type CosmosCommandContextLike,
  type CosmosCustomMessageLike,
  type CosmosDialogOptionsLike,
  type CosmosInputEventLike,
  type CosmosInputResultLike,
  type CosmosInteractiveUiLike,
  type CosmosLinkInspectorDeps,
  type CosmosLinkInspectors,
  type CosmosListItem,
  type CosmosMessageRendererLike,
  type CosmosMessageThemeLike,
  type CosmosRenderedMessageLike,
  type CosmosSearchItemLike,
  type CosmosSearchPageLike,
  type CosmosSearchSourceLike,
  type CosmosSelectOptionLike,
  type CosmosSessionManagerLike,
  type CosmosStatusFormatOptions,
  type CosmosUiFlowDeps,
  type CosmosUiRuntime,
  type DetailCardOptions,
  type LaunchExpertAsSubagentOptions,
  type LaunchExpertAsSubagentResult,
  type OpenAsSubagentOptions,
  type OpenAsSubagentResult,
  type ParsedCosmosCommand,
  type PickFromListOptions,
  type VfsKbFlowsDeps,
};

export function createCosmosInputHandler(
  pi: CosmosCommandApiLike,
  runtime: CosmosUiRuntime,
): (event: CosmosInputEventLike, ctx: CosmosCommandContextLike) => CosmosInputResultLike {
  return createCosmosInputHandlerCore(pi, runtime, defaultCosmosTransportFactory);
}

export function createCosmosLinkInspectors(
  runtime: CosmosUiRuntime,
): CosmosLinkInspectors {
  return createCosmosLinkInspectorsCore(runtime, defaultCosmosTransportFactory);
}

export function createCosmosCommandHandler(
  pi: CosmosCommandApiLike,
  runtime: CosmosUiRuntime,
): (rawArgs: string, ctx: CosmosCommandContextLike) => Promise<void> {
  return createCosmosCommandHandlerCore(pi, runtime, defaultCosmosTransportFactory);
}
