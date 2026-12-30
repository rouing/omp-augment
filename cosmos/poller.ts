/**
 * @module cosmos/poller
 * Deadline-bounded polling loops for Cosmos agents and environment operations.
 * Depends on `client-core`, `client/agents`, and `client/env`; retries wrap only snapshot fetches
 * and never extend past the caller abort signal or finite deadline.
 */

import { setTimeout as delay } from "node:timers/promises";
import { CosmosApiError, scrubSecretStrings, type CosmosTransport } from "./client-core.ts";
import { getAgent, getMessages } from "./client/agents.ts";
import { getEnvironmentOperation } from "./client/env.ts";
import type {
  CosmosAgentStatus,
  CosmosEnvironmentOperation,
  CosmosGetMessagesResult,
  CosmosMessage,
  CosmosPollResult,
} from "./types.ts";

const TERMINATED_FINAL_FETCH_TIMEOUT_MS = 5_000;
const DEFAULT_SETTLED_GRACE_POLLS = 2;
/** Default consecutive `UNKNOWN`/`unknown` polls allowed before terminating with a cutoff/limit outcome. */
export const DEFAULT_MAX_CONSECUTIVE_UNKNOWN_STATES = 3;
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
  if ("code" in err && typeof err.code === "string" && RETRYABLE_NETWORK_CODES[err.code])
    return true;
  if ("cause" in err && err.cause !== err) return hasRetryableNetworkCode(err.cause, depth + 1);
  return false;
}

function isRetryablePollError(err: unknown): boolean {
  if (err instanceof CosmosApiError) return err.retryable;
  if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError"))
    return true;
  if (err instanceof TypeError) return true;
  return hasRetryableNetworkCode(err);
}

function normalizeFiniteInt(value: number | undefined, fallback: number, min: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;
  return Math.max(min, Math.floor(value));
}

function computeRetryBackoffMs(
  intervalMs: number,
  consecutiveErrors: number,
  remainingMs: number | undefined,
): number {
  const backoff = Math.min(intervalMs * 2 ** (consecutiveErrors - 1), MAX_RETRY_BACKOFF_MS);
  return remainingMs === undefined ? backoff : Math.min(backoff, remainingMs);
}

async function sleepPollInterval(delayMs: number, signal: AbortSignal): Promise<boolean> {
  try {
    await delay(delayMs, undefined, { signal });
    return true;
  } catch {
    return false;
  }
}

type PollStepResult<T> = { done: true; value: T } | { done: false };

interface DeadlinePollLoopOptions<S, T> {
  pollIntervalMs: number;
  timeoutMs?: number;
  maxConsecutiveRetryableErrors?: number;
  timeoutErrorMessage: string;
  signal?: AbortSignal;
  makeAbortResult: () => T;
  makeTimeoutResult: () => T;
  fetchSnapshot: (signal: AbortSignal) => Promise<S>;
  consumeSnapshot: (snapshot: S) => PollStepResult<T>;
}

// Runs a polling loop with optional finite deadline timer; retries wrap only fetchSnapshot.
async function runDeadlinePollLoop<S, T>(opts: DeadlinePollLoopOptions<S, T>): Promise<T> {
  const intervalMs = Math.max(1, opts.pollIntervalMs);
  const deadline =
    opts.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs)
      ? Date.now() + Math.max(0, opts.timeoutMs)
      : undefined;
  const maxRetryable = normalizeFiniteInt(opts.maxConsecutiveRetryableErrors, 0, 0);

  const pollController = new AbortController();
  let deadlineHit = false;
  const onCallerAbort = (): void => {
    pollController.abort(opts.signal?.reason);
  };
  if (opts.signal?.aborted) {
    pollController.abort(opts.signal.reason);
  }
  opts.signal?.addEventListener("abort", onCallerAbort, { once: true });

  // Skip allocating a deadline timer in explicit unbounded-deadline mode (undefined / Infinity).
  let deadlineTimer: NodeJS.Timeout | undefined;
  if (deadline !== undefined) {
    deadlineTimer = setTimeout(
      () => {
        deadlineHit = true;
        pollController.abort(new Error(opts.timeoutErrorMessage));
      },
      Math.max(0, deadline - Date.now()),
    );
    deadlineTimer.unref?.();
  }

  const isTimedOut = (): boolean =>
    deadlineHit || (deadline !== undefined && Date.now() >= deadline);
  const remainingMs = (): number | undefined =>
    deadline === undefined ? undefined : deadline - Date.now();
  let consecutiveRetryableErrors = 0;

  const waitOrStop = async (delayMs: number): Promise<T | undefined> => {
    const slept = await sleepPollInterval(delayMs, pollController.signal);
    if (slept) return undefined;
    return opts.signal?.aborted ? opts.makeAbortResult() : opts.makeTimeoutResult();
  };

  try {
    for (;;) {
      if (opts.signal?.aborted) return opts.makeAbortResult();
      if (isTimedOut()) return opts.makeTimeoutResult();

      let snapshot: S;
      try {
        snapshot = await opts.fetchSnapshot(pollController.signal);
      } catch (err) {
        if (opts.signal?.aborted) return opts.makeAbortResult();
        if (isTimedOut()) return opts.makeTimeoutResult();
        if (
          maxRetryable === 0 ||
          !isRetryablePollError(err) ||
          consecutiveRetryableErrors >= maxRetryable
        ) {
          throw err;
        }
        consecutiveRetryableErrors++;
        const rem = remainingMs();
        if (rem !== undefined && rem <= 0) return opts.makeTimeoutResult();
        const stopped = await waitOrStop(
          computeRetryBackoffMs(intervalMs, consecutiveRetryableErrors, rem),
        );
        if (stopped !== undefined) return stopped;
        continue;
      }

      consecutiveRetryableErrors = 0;
      const stepResult = opts.consumeSnapshot(snapshot);
      if (stepResult.done) return stepResult.value;

      const rem = remainingMs();
      if (rem !== undefined && rem <= 0) return opts.makeTimeoutResult();
      const stopped = await waitOrStop(rem === undefined ? intervalMs : Math.min(intervalMs, rem));
      if (stopped !== undefined) return stopped;
    }
  } finally {
    clearTimeout(deadlineTimer);
    opts.signal?.removeEventListener("abort", onCallerAbort);
  }
}

/** Progress snapshot emitted after each non-aborted agent poll step. */
export interface PollProgressEvent {
  agentId: string;
  status: CosmosAgentStatus;
  messages: CosmosMessage[];
  newMessages: CosmosMessage[];
  sawProgress: boolean;
}

/** Options for {@link pollAgentUntilSettled}. Intervals and timeouts are in milliseconds. */
export interface PollAgentOptions {
  transport: CosmosTransport;
  agentId: string;
  previousMessageIds: ReadonlySet<string>;
  /** Minimum delay between polls in milliseconds (clamped to >= 1ms). */
  pollIntervalMs: number;
  /** Optional finite deadline in milliseconds; `undefined` or `Infinity` polls without a deadline timer. */
  timeoutMs?: number;
  /** Consecutive settled polls to wait after `PROCESSING` without a new assistant reply (default 2, min 1). */
  settledGracePolls?: number;
  /** Consecutive retryable fetch errors allowed before rethrowing (default 0). */
  maxConsecutiveRetryableErrors?: number;
  /** Consecutive `UNKNOWN` status polls before returning `unknownStateCutoff` (default 3, min 1). */
  maxConsecutiveUnknownStates?: number;
  /** Optional cap on idle polls when neither `PROCESSING` nor an assistant reply has been observed. */
  maxIdleWithoutProgressPolls?: number;
  signal?: AbortSignal;
  onProgress?: (event: PollProgressEvent) => void;
  messageLimit?: number;
}

/** Result of diffing an ascending message window against previously seen baseline IDs. */
export interface NewMessagesDiff {
  messages: CosmosMessage[];
  /** `true` when `previousMessageIds` was non-empty but none appeared in the fetched window. */
  baselineLost: boolean;
}

/**
 * Returns messages strictly after the last baseline ID in the ascending window,
 * plus whether the baseline fell out of range.
 */
export function computeNewMessages(
  messages: CosmosMessage[],
  previousMessageIds: ReadonlySet<string>,
): NewMessagesDiff {
  if (previousMessageIds.size === 0) return { messages, baselineLost: false };
  let lastBaselineIdx = -1;
  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i];
    if (msg && previousMessageIds.has(msg.id)) {
      lastBaselineIdx = i;
      break;
    }
  }
  return lastBaselineIdx === -1
    ? { messages, baselineLost: true }
    : { messages: messages.slice(lastBaselineIdx + 1), baselineLost: false };
}

function computeTruncationFlags(
  msgRes: CosmosGetMessagesResult,
  baselineLost: boolean,
  previousMessageIdsSize: number,
): { messagesTruncated: boolean; newMessagesTruncated: boolean } {
  return {
    messagesTruncated: Boolean(msgRes.hasNext || msgRes.hasNewer || baselineLost),
    newMessagesTruncated: Boolean(
      msgRes.hasNewer || baselineLost || (previousMessageIdsSize === 0 && msgRes.hasNext),
    ),
  };
}

type AgentPollSnapshot =
  | { kind: "terminated"; msgResult: CosmosGetMessagesResult | undefined; aborted: boolean }
  | { kind: "messages"; agentStatus: CosmosAgentStatus; msgResult: CosmosGetMessagesResult };

// One short best-effort fetch on TERMINATED preserves the final reply without blocking exit.
async function fetchTerminatedMessages(
  opts: PollAgentOptions,
  signal: AbortSignal,
): Promise<{ msgResult: CosmosGetMessagesResult | undefined; aborted: boolean }> {
  try {
    const finalSignal = AbortSignal.any([
      signal,
      AbortSignal.timeout(TERMINATED_FINAL_FETCH_TIMEOUT_MS),
    ]);
    const msgResult = await getMessages(opts.transport, {
      agentId: opts.agentId,
      limit: opts.messageLimit,
      signal: finalSignal,
    });
    return { msgResult, aborted: false };
  } catch {
    return { msgResult: undefined, aborted: Boolean(opts.signal?.aborted) };
  }
}

type PollOutcomeKind = "settled" | "aborted" | "timedOut" | "unknownStateCutoff";

interface AgentPollCounters {
  sawProcessing: boolean;
  idleWithoutAssistantPolls: number;
  idleWithoutProgressPolls: number;
  consecutiveUnknownStates: number;
}

interface AgentPollThresholds {
  settledGracePolls: number;
  maxUnknown: number;
  maxIdleWithoutProgress: number | undefined;
}

function buildAgentPollResult(
  agentId: string,
  outcome: PollOutcomeKind,
  aborted: boolean,
  state: {
    lastStatus: CosmosAgentStatus;
    messagesTruncated: boolean;
    newMessagesTruncated: boolean;
    vmStatus: string | undefined;
    vmErrorMessage: string | undefined;
    messages: CosmosMessage[];
    newMessages: CosmosMessage[];
  },
): CosmosPollResult {
  const effective: PollOutcomeKind = aborted ? "aborted" : outcome;
  return {
    agentId,
    status: state.lastStatus,
    settled: effective === "settled",
    aborted: effective === "aborted",
    timedOut: effective === "timedOut",
    unknownStateCutoff: effective === "unknownStateCutoff",
    messagesTruncated: state.messagesTruncated,
    newMessagesTruncated: state.newMessagesTruncated,
    ...(state.vmStatus !== undefined ? { vmStatus: state.vmStatus } : {}),
    ...(state.vmErrorMessage !== undefined ? { vmErrorMessage: state.vmErrorMessage } : {}),
    messages: state.messages,
    newMessages: state.newMessages,
  };
}

// Updates status/progress/grace counters and returns a terminal outcome if the poll should exit.
function evaluateAgentPollTransition(
  counters: AgentPollCounters,
  thresholds: AgentPollThresholds,
  agentStatus: CosmosAgentStatus,
  msgAgentStatus: CosmosAgentStatus | undefined,
  hasNewAssistantMessage: boolean,
): { status: CosmosAgentStatus; sawProgress: boolean; outcome: PollOutcomeKind | undefined } {
  const status = msgAgentStatus && msgAgentStatus !== "UNKNOWN" ? msgAgentStatus : agentStatus;
  counters.consecutiveUnknownStates =
    status === "UNKNOWN" ? counters.consecutiveUnknownStates + 1 : 0;

  if (agentStatus === "PROCESSING" || status === "PROCESSING") {
    counters.sawProcessing = true;
    counters.idleWithoutAssistantPolls = 0;
    counters.idleWithoutProgressPolls = 0;
  } else if (status === "STARTING") {
    counters.idleWithoutAssistantPolls = 0;
    counters.idleWithoutProgressPolls = 0;
  }
  const sawProgress = counters.sawProcessing || hasNewAssistantMessage;

  let outcome: PollOutcomeKind | undefined;
  if (status === "TERMINATED") {
    outcome = "settled";
  } else if (counters.consecutiveUnknownStates >= thresholds.maxUnknown) {
    outcome = "unknownStateCutoff";
  } else if (hasNewAssistantMessage && SETTLED_STATUS_MAP[status]) {
    outcome = "settled";
  } else if (counters.sawProcessing && SETTLED_STATUS_MAP[status]) {
    counters.idleWithoutAssistantPolls++;
    if (counters.idleWithoutAssistantPolls >= thresholds.settledGracePolls) outcome = "settled";
  } else if (
    thresholds.maxIdleWithoutProgress !== undefined &&
    SETTLED_STATUS_MAP[status] &&
    !sawProgress
  ) {
    counters.idleWithoutProgressPolls++;
    if (counters.idleWithoutProgressPolls >= thresholds.maxIdleWithoutProgress) outcome = "settled";
  }
  return { status, sawProgress, outcome };
}

/**
 * Polls an agent until `TERMINATED`, unknown-state cutoff, or `IDLE`/`COMPLETED`/`WAITING_FOR_INPUT`
 * after `PROCESSING` or a new assistant reply.
 * `STARTING`/`UNKNOWN` never establish turn progress; `PROCESSING` -> idle without an assistant
 * reply waits `settledGracePolls`. Scrubs `vmStatus` and `vmErrorMessage` before returning.
 */
export async function pollAgentUntilSettled(opts: PollAgentOptions): Promise<CosmosPollResult> {
  const maxIdle = opts.maxIdleWithoutProgressPolls;
  const thresholds: AgentPollThresholds = {
    settledGracePolls: normalizeFiniteInt(opts.settledGracePolls, DEFAULT_SETTLED_GRACE_POLLS, 1),
    maxUnknown: normalizeFiniteInt(
      opts.maxConsecutiveUnknownStates,
      DEFAULT_MAX_CONSECUTIVE_UNKNOWN_STATES,
      1,
    ),
    maxIdleWithoutProgress:
      maxIdle !== undefined && Number.isFinite(maxIdle) && maxIdle >= 1
        ? Math.floor(maxIdle)
        : undefined,
  };
  const counters: AgentPollCounters = {
    sawProcessing: false,
    idleWithoutAssistantPolls: 0,
    idleWithoutProgressPolls: 0,
    consecutiveUnknownStates: 0,
  };
  const state = {
    lastStatus: "UNKNOWN" as CosmosAgentStatus,
    vmStatus: undefined as string | undefined,
    vmErrorMessage: undefined as string | undefined,
    messages: [] as CosmosMessage[],
    newMessages: [] as CosmosMessage[],
    messagesTruncated: false,
    newMessagesTruncated: false,
  };

  const makeResult = (outcome: PollOutcomeKind): CosmosPollResult =>
    buildAgentPollResult(opts.agentId, outcome, Boolean(opts.signal?.aborted), state);
  const applyMessageResult = (msgResult: CosmosGetMessagesResult): void => {
    const diff = computeNewMessages(msgResult.messages, opts.previousMessageIds);
    const trunc = computeTruncationFlags(
      msgResult,
      diff.baselineLost,
      opts.previousMessageIds.size,
    );
    state.messages = msgResult.messages;
    state.newMessages = diff.messages;
    state.messagesTruncated = trunc.messagesTruncated;
    state.newMessagesTruncated = trunc.newMessagesTruncated;
  };
  const emitProgress = (sawProgress: boolean): void => {
    opts.onProgress?.({
      agentId: opts.agentId,
      status: state.lastStatus,
      messages: state.messages,
      newMessages: state.newMessages,
      sawProgress,
    });
  };

  return runDeadlinePollLoop<AgentPollSnapshot, CosmosPollResult>({
    pollIntervalMs: opts.pollIntervalMs,
    timeoutMs: opts.timeoutMs,
    maxConsecutiveRetryableErrors: opts.maxConsecutiveRetryableErrors,
    timeoutErrorMessage: "Cosmos poll timed out",
    signal: opts.signal,
    makeAbortResult: () => makeResult("aborted"),
    makeTimeoutResult: () => makeResult("timedOut"),
    fetchSnapshot: async (signal) => {
      const agent = await getAgent(opts.transport, opts.agentId, signal);
      state.lastStatus = agent.status;
      state.vmStatus =
        agent.vmStatus !== undefined ? scrubSecretStrings(agent.vmStatus) : undefined;
      state.vmErrorMessage =
        agent.vmErrorMessage !== undefined ? scrubSecretStrings(agent.vmErrorMessage) : undefined;
      if (agent.status === "TERMINATED") {
        const fin = await fetchTerminatedMessages(opts, signal);
        return { kind: "terminated", msgResult: fin.msgResult, aborted: fin.aborted };
      }
      const msgResult = await getMessages(opts.transport, {
        agentId: opts.agentId,
        limit: opts.messageLimit,
        signal,
      });
      return { kind: "messages", agentStatus: agent.status, msgResult };
    },
    consumeSnapshot: (snapshot) => {
      if (snapshot.kind === "terminated") {
        if (snapshot.msgResult !== undefined) applyMessageResult(snapshot.msgResult);
        if (snapshot.aborted) return { done: true, value: makeResult("aborted") };
        emitProgress(
          counters.sawProcessing ||
            state.newMessages.some((msg) => msg.role.toLowerCase() === "assistant"),
        );
        return { done: true, value: makeResult("settled") };
      }

      applyMessageResult(snapshot.msgResult);
      const hasNewAssistantMessage = state.newMessages.some(
        (msg) => msg.role.toLowerCase() === "assistant",
      );
      const next = evaluateAgentPollTransition(
        counters,
        thresholds,
        snapshot.agentStatus,
        snapshot.msgResult.agentStatus,
        hasNewAssistantMessage,
      );
      state.lastStatus = next.status;
      emitProgress(next.sawProgress);
      return next.outcome === undefined
        ? { done: false }
        : { done: true, value: makeResult(next.outcome) };
    },
  });
}

/** Terminal outcome of {@link pollEnvironmentOperation}. */
export type PollEnvironmentOperationOutcome =
  "succeeded" | "failed" | "canceled" | "aborted" | "timedOut" | "unknownStateLimit";

/** Options for {@link pollEnvironmentOperation}. Intervals and timeouts are in milliseconds. */
export interface PollEnvironmentOperationOptions {
  transport: CosmosTransport;
  operationId: string;
  /** Minimum delay between polls in milliseconds (clamped to >= 1ms). */
  pollIntervalMs: number;
  /** Optional finite deadline in milliseconds; `undefined` or `Infinity` polls without a deadline timer. */
  timeoutMs?: number;
  maxConsecutiveUnknownStates?: number;
  maxConsecutiveRetryableErrors?: number;
  signal?: AbortSignal;
  onProgress?: (operation: CosmosEnvironmentOperation) => void;
}

/** Final snapshot and outcome returned by {@link pollEnvironmentOperation}. */
export interface PollEnvironmentOperationResult {
  operationId: string;
  outcome: PollEnvironmentOperationOutcome;
  operation?: CosmosEnvironmentOperation;
  consecutiveUnknownStates: number;
}

/** Polls an environment operation until terminal state, caller abort, timeout, or unknown-state limit. */
export async function pollEnvironmentOperation(
  opts: PollEnvironmentOperationOptions,
): Promise<PollEnvironmentOperationResult> {
  const maxUnknown = normalizeFiniteInt(
    opts.maxConsecutiveUnknownStates,
    DEFAULT_MAX_CONSECUTIVE_UNKNOWN_STATES,
    1,
  );
  let consecutiveUnknownStates = 0;
  let lastOperation: CosmosEnvironmentOperation | undefined;

  const makeResult = (
    outcome: PollEnvironmentOperationOutcome,
  ): PollEnvironmentOperationResult => ({
    operationId: opts.operationId,
    outcome: opts.signal?.aborted ? "aborted" : outcome,
    ...(lastOperation ? { operation: lastOperation } : {}),
    consecutiveUnknownStates,
  });

  return runDeadlinePollLoop<CosmosEnvironmentOperation, PollEnvironmentOperationResult>({
    pollIntervalMs: opts.pollIntervalMs,
    timeoutMs: opts.timeoutMs,
    maxConsecutiveRetryableErrors: opts.maxConsecutiveRetryableErrors,
    timeoutErrorMessage: "Cosmos environment operation poll timed out",
    signal: opts.signal,
    makeAbortResult: () => makeResult("aborted"),
    makeTimeoutResult: () => makeResult("timedOut"),
    fetchSnapshot: (signal) => getEnvironmentOperation(opts.transport, opts.operationId, signal),
    consumeSnapshot: (operation) => {
      lastOperation = operation;
      opts.onProgress?.(operation);

      if (
        operation.state === "succeeded" ||
        operation.state === "failed" ||
        operation.state === "canceled"
      ) {
        return { done: true, value: makeResult(operation.state) };
      }
      if (operation.state === "unknown") {
        consecutiveUnknownStates++;
        if (consecutiveUnknownStates >= maxUnknown)
          return { done: true, value: makeResult("unknownStateLimit") };
      } else {
        consecutiveUnknownStates = 0;
      }
      return { done: false };
    },
  });
}
