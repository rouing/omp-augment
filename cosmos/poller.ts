import { setTimeout as delay } from "node:timers/promises";
import { CosmosApiError } from "./client-core.ts";
import type { GetMessagesParams } from "./client.ts";
import type {
  CosmosAgent,
  CosmosAgentStatus,
  CosmosEnvironmentOperation,
  CosmosGetMessagesResult,
  CosmosMessage,
  CosmosPollResult,
} from "./types.ts";

const TERMINATED_FINAL_FETCH_TIMEOUT_MS = 5_000;
const DEFAULT_SETTLED_GRACE_POLLS = 2;
const DEFAULT_MAX_CONSECUTIVE_UNKNOWN_STATES = 3;
const MAX_RETRY_BACKOFF_MS = 30_000;
const RETRYABLE_NETWORK_CODES: Readonly<Partial<Record<string, true>>> = {
  ECONNRESET: true,
  ETIMEDOUT: true,
  EAI_AGAIN: true,
  ENOTFOUND: true,
  EPIPE: true,
  ECONNREFUSED: true,
  UND_ERR_CONNECT_TIMEOUT: true,
  UND_ERR_SOCKET: true,
  UND_ERR_HEADERS_TIMEOUT: true,
  UND_ERR_BODY_TIMEOUT: true,
};
const SETTLED_STATUS_MAP: Partial<Record<CosmosAgentStatus, true>> = {
  IDLE: true,
  COMPLETED: true,
  WAITING_FOR_INPUT: true,
};

function hasRetryableNetworkCode(err: unknown, depth = 0): boolean {
  if (depth > 3 || typeof err !== "object" || err === null) return false;
  if ("code" in err && typeof err.code === "string" && RETRYABLE_NETWORK_CODES[err.code]) return true;
  if ("cause" in err && err.cause !== err) return hasRetryableNetworkCode(err.cause, depth + 1);
  return false;
}

function isRetryablePollError(err: unknown): boolean {
  if (err instanceof CosmosApiError) return err.retryable;
  if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) return true;
  if (err instanceof TypeError) return true;
  return hasRetryableNetworkCode(err);
}

export interface CosmosPollerClient {
  getAgent: (agentId: string, signal?: AbortSignal) => Promise<CosmosAgent>;
  getMessages: (params: GetMessagesParams) => Promise<CosmosGetMessagesResult>;
}

export interface PollProgressEvent {
  agentId: string;
  status: CosmosAgentStatus;
  messages: CosmosMessage[];
  newMessages: CosmosMessage[];
  sawProgress: boolean;
}

export interface PollAgentOptions {
  client: CosmosPollerClient;
  agentId: string;
  previousMessageIds: ReadonlySet<string>;
  pollIntervalMs: number;
  timeoutMs: number;
  settledGracePolls?: number;
  maxConsecutiveRetryableErrors?: number;
  maxIdleWithoutProgressPolls?: number;
  signal?: AbortSignal;
  onProgress?: (event: PollProgressEvent) => void;
  messageLimit?: number;
}

// Returns messages strictly after the last baseline ID in the ascending window.
export function computeNewMessages(
  messages: CosmosMessage[],
  previousMessageIds: ReadonlySet<string>,
): CosmosMessage[] {
  if (previousMessageIds.size === 0) return messages;
  let lastBaselineIdx = -1;
  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i];
    if (msg && previousMessageIds.has(msg.id)) {
      lastBaselineIdx = i;
      break;
    }
  }
  return lastBaselineIdx === -1 ? messages : messages.slice(lastBaselineIdx + 1);
}

// Polls until TERMINATED, or until IDLE/COMPLETED/WAITING_FOR_INPUT after PROCESSING or a new assistant reply.
// STARTING/UNKNOWN never establish turn progress; PROCESSING->IDLE without an assistant reply waits settledGracePolls.
export async function pollAgentUntilSettled(opts: PollAgentOptions): Promise<CosmosPollResult> {
  const intervalMs = Math.max(1, opts.pollIntervalMs);
  const deadline = Date.now() + Math.max(0, opts.timeoutMs);
  const settledGracePolls = opts.settledGracePolls !== undefined && Number.isFinite(opts.settledGracePolls)
    ? Math.max(1, Math.floor(opts.settledGracePolls))
    : DEFAULT_SETTLED_GRACE_POLLS;
  const maxRetryable =
    opts.maxConsecutiveRetryableErrors !== undefined && Number.isFinite(opts.maxConsecutiveRetryableErrors)
      ? Math.max(0, Math.floor(opts.maxConsecutiveRetryableErrors))
      : 0;
  const maxIdleWithoutProgress =
    opts.maxIdleWithoutProgressPolls !== undefined &&
    Number.isFinite(opts.maxIdleWithoutProgressPolls) &&
    opts.maxIdleWithoutProgressPolls >= 1
      ? Math.floor(opts.maxIdleWithoutProgressPolls)
      : undefined;
  let sawProcessing = false;
  let idleWithoutAssistantPolls = 0;
  let idleWithoutProgressPolls = 0;
  let consecutiveRetryableErrors = 0;
  let lastStatus: CosmosAgentStatus = "UNKNOWN";
  let messages: CosmosMessage[] = [];
  let newMessages: CosmosMessage[] = [];

  const makeResult = (outcome: "settled" | "aborted" | "timedOut"): CosmosPollResult => {
    const effective = opts.signal?.aborted ? "aborted" : outcome;
    return {
      agentId: opts.agentId,
      status: lastStatus,
      settled: effective === "settled",
      aborted: effective === "aborted",
      timedOut: effective === "timedOut",
      messages,
      newMessages,
    };
  };

  // Link caller abort with poll deadline so slow requests cancel at timeout instead of overshooting.
  const pollController = new AbortController();
  let deadlineHit = false;
  const onCallerAbort = (): void => {
    pollController.abort(opts.signal?.reason);
  };
  if (opts.signal?.aborted) {
    pollController.abort(opts.signal.reason);
  }
  opts.signal?.addEventListener("abort", onCallerAbort, { once: true });
  const deadlineTimer = setTimeout(() => {
    deadlineHit = true;
    pollController.abort(new Error("Cosmos poll timed out"));
  }, Math.max(0, deadline - Date.now()));

  try {
    for (;;) {
      if (opts.signal?.aborted) return makeResult("aborted");
      if (deadlineHit || Date.now() >= deadline) return makeResult("timedOut");

      let agent: CosmosAgent;
      let msgResult: CosmosGetMessagesResult;
      try {
        agent = await opts.client.getAgent(opts.agentId, pollController.signal);
        lastStatus = agent.status;

        // One short best-effort fetch on TERMINATED preserves the final reply without blocking exit.
        if (lastStatus === "TERMINATED") {
          try {
            const finalSignal = AbortSignal.any([
              pollController.signal,
              AbortSignal.timeout(TERMINATED_FINAL_FETCH_TIMEOUT_MS),
            ]);
            const finalRes = await opts.client.getMessages({
              agentId: opts.agentId,
              limit: opts.messageLimit,
              signal: finalSignal,
            });
            messages = finalRes.messages;
            newMessages = computeNewMessages(messages, opts.previousMessageIds);
          } catch {
            if (opts.signal?.aborted) return makeResult("aborted");
          }
          opts.onProgress?.({
            agentId: opts.agentId,
            status: lastStatus,
            messages,
            newMessages,
            sawProgress: sawProcessing || newMessages.some((msg) => msg.role.toLowerCase() === "assistant"),
          });
          return makeResult("settled");
        }

        msgResult = await opts.client.getMessages({
          agentId: opts.agentId,
          limit: opts.messageLimit,
          signal: pollController.signal,
        });
      } catch (err) {
        if (opts.signal?.aborted) return makeResult("aborted");
        if (deadlineHit || Date.now() >= deadline) return makeResult("timedOut");
        if (maxRetryable > 0 && isRetryablePollError(err) && consecutiveRetryableErrors < maxRetryable) {
          consecutiveRetryableErrors++;
          const remainingMs = deadline - Date.now();
          if (remainingMs <= 0 || deadlineHit) return makeResult("timedOut");
          const backoffMs = Math.min(
            intervalMs * 2 ** (consecutiveRetryableErrors - 1),
            MAX_RETRY_BACKOFF_MS,
            remainingMs,
          );
          try {
            await delay(backoffMs, undefined, { signal: pollController.signal });
          } catch {
            return makeResult("timedOut");
          }
          continue;
        }
        throw err;
      }

      consecutiveRetryableErrors = 0;
      messages = msgResult.messages;
      newMessages = computeNewMessages(messages, opts.previousMessageIds);

      const hasNewAssistantMessage = newMessages.some((msg) => msg.role.toLowerCase() === "assistant");
      const agentStatus = lastStatus;
      if (msgResult.agentStatus && msgResult.agentStatus !== "UNKNOWN") {
        lastStatus = msgResult.agentStatus;
      }
      if (agentStatus === "PROCESSING" || lastStatus === "PROCESSING") {
        sawProcessing = true;
        idleWithoutAssistantPolls = 0;
        idleWithoutProgressPolls = 0;
      }
      if (lastStatus === "STARTING") {
        idleWithoutAssistantPolls = 0;
        idleWithoutProgressPolls = 0;
      }
      const sawProgress = sawProcessing || hasNewAssistantMessage;

      opts.onProgress?.({
        agentId: opts.agentId,
        status: lastStatus,
        messages,
        newMessages,
        sawProgress,
      });

      if (lastStatus === "TERMINATED") return makeResult("settled");
      if (hasNewAssistantMessage && SETTLED_STATUS_MAP[lastStatus]) return makeResult("settled");
      if (sawProcessing && SETTLED_STATUS_MAP[lastStatus]) {
        idleWithoutAssistantPolls++;
        if (idleWithoutAssistantPolls >= settledGracePolls) return makeResult("settled");
      }
      if (maxIdleWithoutProgress !== undefined && SETTLED_STATUS_MAP[lastStatus] && !sawProgress) {
        idleWithoutProgressPolls++;
        if (idleWithoutProgressPolls >= maxIdleWithoutProgress) return makeResult("settled");
      }

      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0 || deadlineHit) return makeResult("timedOut");

      try {
        await delay(Math.min(intervalMs, remainingMs), undefined, { signal: pollController.signal });
      } catch {
        return makeResult("timedOut");
      }
    }
  } finally {
    clearTimeout(deadlineTimer);
    opts.signal?.removeEventListener("abort", onCallerAbort);
  }
}

export interface CosmosEnvironmentOpPollerClient {
  getEnvironmentOperation: (operationId: string, signal?: AbortSignal) => Promise<CosmosEnvironmentOperation>;
}

export type PollEnvironmentOperationOutcome =
  | "succeeded"
  | "failed"
  | "canceled"
  | "aborted"
  | "timedOut"
  | "unknownStateLimit";

export interface PollEnvironmentOperationOptions {
  client: CosmosEnvironmentOpPollerClient;
  operationId: string;
  pollIntervalMs: number;
  timeoutMs: number;
  maxConsecutiveUnknownStates?: number;
  maxConsecutiveRetryableErrors?: number;
  signal?: AbortSignal;
  onProgress?: (operation: CosmosEnvironmentOperation) => void;
}

export interface PollEnvironmentOperationResult {
  operationId: string;
  outcome: PollEnvironmentOperationOutcome;
  operation?: CosmosEnvironmentOperation;
  consecutiveUnknownStates: number;
}

// Polls an environment operation until terminal state, caller abort, timeout, or unknown-state limit.
export async function pollEnvironmentOperation(
  opts: PollEnvironmentOperationOptions,
): Promise<PollEnvironmentOperationResult> {
  const intervalMs = Math.max(1, opts.pollIntervalMs);
  const deadline = Date.now() + Math.max(0, opts.timeoutMs);
  const maxUnknown =
    opts.maxConsecutiveUnknownStates !== undefined && Number.isFinite(opts.maxConsecutiveUnknownStates)
      ? Math.max(1, Math.floor(opts.maxConsecutiveUnknownStates))
      : DEFAULT_MAX_CONSECUTIVE_UNKNOWN_STATES;
  const maxRetryable =
    opts.maxConsecutiveRetryableErrors !== undefined && Number.isFinite(opts.maxConsecutiveRetryableErrors)
      ? Math.max(0, Math.floor(opts.maxConsecutiveRetryableErrors))
      : 0;

  let consecutiveUnknownStates = 0;
  let consecutiveRetryableErrors = 0;
  let lastOperation: CosmosEnvironmentOperation | undefined;

  const makeResult = (outcome: PollEnvironmentOperationOutcome): PollEnvironmentOperationResult => ({
    operationId: opts.operationId,
    outcome: opts.signal?.aborted ? "aborted" : outcome,
    ...(lastOperation ? { operation: lastOperation } : {}),
    consecutiveUnknownStates,
  });

  const pollController = new AbortController();
  let deadlineHit = false;
  const onCallerAbort = (): void => {
    pollController.abort(opts.signal?.reason);
  };
  if (opts.signal?.aborted) {
    pollController.abort(opts.signal.reason);
  }
  opts.signal?.addEventListener("abort", onCallerAbort, { once: true });
  const deadlineTimer = setTimeout(() => {
    deadlineHit = true;
    pollController.abort(new Error("Cosmos environment operation poll timed out"));
  }, Math.max(0, deadline - Date.now()));

  try {
    for (;;) {
      if (opts.signal?.aborted) return makeResult("aborted");
      if (deadlineHit || Date.now() >= deadline) return makeResult("timedOut");

      let operation: CosmosEnvironmentOperation;
      try {
        operation = await opts.client.getEnvironmentOperation(opts.operationId, pollController.signal);
      } catch (err) {
        if (opts.signal?.aborted) return makeResult("aborted");
        if (deadlineHit || Date.now() >= deadline) return makeResult("timedOut");
        if (maxRetryable > 0 && isRetryablePollError(err) && consecutiveRetryableErrors < maxRetryable) {
          consecutiveRetryableErrors++;
          const remainingMs = deadline - Date.now();
          if (remainingMs <= 0 || deadlineHit) return makeResult("timedOut");
          const backoffMs = Math.min(
            intervalMs * 2 ** (consecutiveRetryableErrors - 1),
            MAX_RETRY_BACKOFF_MS,
            remainingMs,
          );
          try {
            await delay(backoffMs, undefined, { signal: pollController.signal });
          } catch {
            return makeResult(opts.signal?.aborted ? "aborted" : "timedOut");
          }
          continue;
        }
        throw err;
      }

      consecutiveRetryableErrors = 0;
      lastOperation = operation;
      opts.onProgress?.(operation);

      if (operation.state === "succeeded" || operation.state === "failed" || operation.state === "canceled") {
        return makeResult(operation.state);
      }
      if (operation.state === "unknown") {
        consecutiveUnknownStates++;
        if (consecutiveUnknownStates >= maxUnknown) return makeResult("unknownStateLimit");
      } else {
        consecutiveUnknownStates = 0;
      }

      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0 || deadlineHit) return makeResult("timedOut");
      try {
        await delay(Math.min(intervalMs, remainingMs), undefined, { signal: pollController.signal });
      } catch {
        return makeResult(opts.signal?.aborted ? "aborted" : "timedOut");
      }
    }
  } finally {
    clearTimeout(deadlineTimer);
    opts.signal?.removeEventListener("abort", onCallerAbort);
  }
}
