// Facade for Cosmos agent tools: wires defaultCosmosClientFactory and re-exports all v1/v2/v3 symbols.

import { defaultCosmosClientFactory } from "./client.ts";
import { createCosmosToolCallGuard, registerCosmosToolsCore } from "./tools/core.ts";
import {
  MAX_AGENT_NAME_CHARS,
  resolveRuntimeHelpers,
  trySaveAttachment,
  validateAgentName,
  validateOptionalId,
  validateRequiredId,
  validateRoutingTarget,
  validateSingleLineInput,
  type CosmosClientLike,
  type CosmosDefaultClientFactory,
  type CosmosToolDefinitionLike,
  type CosmosToolResult,
  type CosmosToolUpdatePayload,
  type CosmosToolsApiLike,
  type CosmosToolsRuntime,
  type CosmosTypeBoxBuilderLike,
  type SingleLineValidationOptions,
} from "./tools-shared.ts";

export {
  MAX_AGENT_NAME_CHARS,
  createCosmosToolCallGuard,
  resolveRuntimeHelpers,
  trySaveAttachment,
  validateAgentName,
  validateOptionalId,
  validateRequiredId,
  validateRoutingTarget,
  validateSingleLineInput,
  type CosmosClientLike,
  type CosmosDefaultClientFactory,
  type CosmosToolDefinitionLike,
  type CosmosToolResult,
  type CosmosToolUpdatePayload,
  type CosmosToolsApiLike,
  type CosmosToolsRuntime,
  type CosmosTypeBoxBuilderLike,
  type SingleLineValidationOptions,
};

// Registers all read-only and mutating Cosmos tools with Layer 1 defaultInactive/loadMode metadata and Layer 3 execute() gates; Layer 1 active-tool sync and Layer 2 tool_call hooks are bound once in cosmos/index.ts.
export function registerCosmosTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  runtime: CosmosToolsRuntime = {},
): void {
  registerCosmosToolsCore(pi, runtime, defaultCosmosClientFactory);
}
