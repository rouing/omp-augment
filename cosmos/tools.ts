/**
 * @module cosmos/tools
 * Facade for Cosmos agent tools: wires {@link defaultCosmosTransportFactory} and re-exports
 * shared validator, schema, and runtime symbols from `cosmos/tools-shared.ts` and `cosmos/tools/core.ts`.
 */

import { defaultCosmosTransportFactory } from "./client.ts";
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
  type CosmosDefaultTransportFactory,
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
  type CosmosDefaultTransportFactory,
  type CosmosToolDefinitionLike,
  type CosmosToolResult,
  type CosmosToolUpdatePayload,
  type CosmosToolsApiLike,
  type CosmosToolsRuntime,
  type CosmosTypeBoxBuilderLike,
  type SingleLineValidationOptions,
};

/**
 * Registers all read-only and mutating Cosmos tools with Layer 1 `defaultInactive`/`loadMode`
 * metadata and Layer 3 `execute()` gates using {@link defaultCosmosTransportFactory}.
 * Layer 1 active-tool sync and Layer 2 `tool_call` hooks are bound once in `cosmos/index.ts`.
 */
export function registerCosmosTools<TSchema = unknown, TObject extends TSchema = TSchema>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  runtime: CosmosToolsRuntime,
): CosmosToolDefinitionLike<TObject> {
  return registerCosmosToolsCore(pi, runtime, defaultCosmosTransportFactory);
}
