/**
 * @module provider/index
 * Entrypoint for the native direct-HTTP Augment provider (`"augment"`), wiring OAuth login,
 * dynamic `/get-models` discovery, and `/chat-stream` execution into OMP's `ExtensionAPI`.
 */

import { randomUUID } from "node:crypto";
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import { createAssistantMessageEventStream, toolWireSchema } from "@oh-my-pi/pi-ai";
import { Flag, create } from "@oh-my-pi/pi-ai/error";
import { parseAugmentAuth, runAugmentOAuthLogin } from "../shared/auth.ts";
import { emptyUsage } from "../shared/utils.ts";
import { fetchAugmentModels } from "./models.ts";
import {
  AugmentRequestError,
  OMP_ERROR_FLAG,
  buildChatStreamRequest,
  createErrorId,
  type BuiltChatStreamPayload,
} from "./history.ts";
import { streamAugmentChat } from "./stream.ts";

const requestSessionId = randomUUID();

// Fails loudly on extension load if an OMP upgrade drifts error flag bitmasks.
function assertErrorFlagParity(): void {
  const flagMap: Record<string, unknown> = Flag;
  for (const [key, expected] of Object.entries(OMP_ERROR_FLAG)) {
    const actual = flagMap[key];
    if (actual !== expected) {
      throw new Error(
        `Augment provider OMP_ERROR_FLAG.${key} drift: expected ${String(expected)}, got ${String(actual)}.`,
      );
    }
  }
  const expectedCompound = createErrorId(OMP_ERROR_FLAG.Transient, OMP_ERROR_FLAG.RetriesExhausted);
  const actualCompound = create(Flag.Transient, Flag.RetriesExhausted);
  if (expectedCompound !== actualCompound) {
    throw new Error(
      `Augment provider createErrorId(Transient, RetriesExhausted) drift: expected ${expectedCompound}, got ${actualCompound}.`,
    );
  }
  const expectedBase = createErrorId();
  const actualBase = create();
  if (expectedBase !== actualBase) {
    throw new Error(
      `Augment provider createErrorId() drift: expected ${expectedBase}, got ${actualBase}.`,
    );
  }
}

function makeErrorMessage(modelId: string, message: string, errorId: number, errorStatus?: number) {
  return {
    role: "assistant" as const,
    content: [],
    api: "augment-chat-stream" as const,
    provider: "augment",
    model: modelId,
    usage: emptyUsage(),
    stopReason: "error" as const,
    errorMessage: message,
    errorId,
    ...(errorStatus !== undefined ? { errorStatus } : {}),
    timestamp: Date.now(),
    duration: 0,
  };
}

/**
 * Registers the `"augment"` provider extension on `pi`.
 * Throws immediately on load if local `OMP_ERROR_FLAG` bitmasks drift from `@oh-my-pi/pi-ai/error`.
 */
export default function augmentProviderExtension(pi: ExtensionAPI): void {
  assertErrorFlagParity();
  pi.setLabel("Augment Code");
  const hasEnvAuth = Boolean(process.env.AUGMENT_SESSION_AUTH?.trim());

  pi.registerProvider("augment", {
    api: "augment-chat-stream",
    ...(hasEnvAuth ? { apiKey: "AUGMENT_SESSION_AUTH" } : {}),
    oauth: {
      name: "Augment Code",
      login: (callbacks) => runAugmentOAuthLogin(callbacks),
    },
    fetchDynamicModels: async (apiKey) => {
      const rawAuth = apiKey ?? process.env.AUGMENT_SESSION_AUTH;
      if (!rawAuth || !rawAuth.trim()) {
        return [];
      }
      const creds = parseAugmentAuth(rawAuth);
      if (!creds) {
        throw new Error(
          "Invalid Augment credential format. Run `omp login augment` or fix AUGMENT_SESSION_AUTH.",
        );
      }
      const { models } = await fetchAugmentModels(creds, { requestSessionId });
      return models;
    },
    streamSimple: (model, context, options) => {
      const stream = createAssistantMessageEventStream();
      const emitImmediateError = (message: string, errorId: number, errorStatus?: number) => {
        const partial = makeErrorMessage(model.id, message, errorId, errorStatus);
        stream.push({ type: "start", partial });
        stream.push({ type: "error", reason: "error", error: partial });
        stream.end();
        return stream;
      };

      const rawAuth =
        (typeof options?.apiKey === "string" ? options.apiKey : undefined) ??
        process.env.AUGMENT_SESSION_AUTH;
      const creds = rawAuth ? parseAugmentAuth(rawAuth) : null;
      if (!creds) {
        return emitImmediateError(
          "Missing or invalid Augment credentials. Run `omp login augment` or set AUGMENT_SESSION_AUTH.",
          createErrorId(OMP_ERROR_FLAG.AuthFailed),
          401,
        );
      }

      let payload: BuiltChatStreamPayload;
      try {
        payload = buildChatStreamRequest(model, context, options, {
          toolSchemaConverter: (tool) => toolWireSchema(tool),
        });
      } catch (err) {
        if (err instanceof AugmentRequestError) {
          return emitImmediateError(err.message, err.errorId, err.errorStatus);
        }
        return emitImmediateError(
          err instanceof Error ? err.message : String(err),
          createErrorId(),
        );
      }

      void streamAugmentChat({
        creds,
        modelId: model.id,
        payload,
        sink: stream,
        requestSessionId,
        signal: options?.signal,
      }).catch((err) => {
        // Safety net only if streamAugmentChat itself throws unexpectedly before ending the sink
        const msg = err instanceof Error ? err.message : String(err);
        const partial = makeErrorMessage(model.id, msg, createErrorId());
        stream.push({ type: "error", reason: "error", error: partial });
        stream.end();
      });
      return stream;
    },
  });
}
