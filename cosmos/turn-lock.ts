/**
 * @module cosmos/turn-lock
 * Single-flight turn lease and single-slot prompt queue for attached Cosmos sessions.
 * Invariant: at most one live turn per lock instance, vacated synchronously on abort or release.
 */

export interface QueuedAttachedPrompt {
  readonly agentId: string;
  readonly text: string;
  readonly images?: readonly unknown[];
}

export interface AttachedTurnLease {
  readonly token: symbol;
  readonly agentId: string;
  readonly signal: AbortSignal;
  readonly isCurrent: () => boolean;
  readonly release: () => void;
}

export interface AttachedTurnLockOptions {
  readonly getAttachedAgentId: () => string | null;
  readonly onReleased?: (agentId: string) => void;
}

interface ActiveTurn {
  readonly agentId: string;
  readonly controller: AbortController;
  readonly lifecycleSignal: AbortSignal;
}

/**
 * Coordinates exclusive turn execution for the currently attached Cosmos agent and stores
 * at most one queued follow-up prompt until the active lease releases.
 */
export class AttachedTurnLock {
  readonly #getAttachedAgentId: () => string | null;
  readonly #onReleased?: (agentId: string) => void;
  #active: ActiveTurn | null = null;
  #queued: QueuedAttachedPrompt | undefined = undefined;

  constructor(options: AttachedTurnLockOptions) {
    this.#getAttachedAgentId = options.getAttachedAgentId;
    this.#onReleased = options.onReleased;
  }

  #liveTurn(): ActiveTurn | null {
    return this.#active !== null && !this.#active.lifecycleSignal.aborted ? this.#active : null;
  }

  /** Acquires a turn lease when no live turn exists, `lifecycleSignal` is active, and `agentId` is still attached; else returns `null`. */
  tryAcquire(agentId: string, lifecycleSignal: AbortSignal): AttachedTurnLease | null {
    if (
      this.#liveTurn() !== null ||
      lifecycleSignal.aborted ||
      this.#getAttachedAgentId() !== agentId
    ) {
      return null;
    }

    const token = Symbol("cosmos-attached-turn");
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, lifecycleSignal]);
    const active: ActiveTurn = { agentId, controller, lifecycleSignal };
    this.#active = active;

    return {
      token,
      agentId,
      signal,
      isCurrent: () =>
        this.#liveTurn() === active && this.#getAttachedAgentId() === agentId && !signal.aborted,
      release: () => {
        if (this.#active !== active) {
          return;
        }
        this.#active = null;
        if (!lifecycleSignal.aborted) {
          this.#onReleased?.(agentId);
        }
      },
    };
  }

  /** Synchronously vacates the active turn slot and aborts its controller so immediate re-acquire never races with listeners. */
  abortCurrent(reason?: string): void {
    const current = this.#active;
    if (!current) {
      return;
    }
    // Vacate synchronously before abort listeners run so immediate re-acquire never races.
    this.#active = null;
    current.controller.abort(reason ?? "Cosmos attached turn aborted.");
  }

  /** Aborts the active turn if its agent ID differs from `nextAgentId`. */
  abortIfAgentMismatch(nextAgentId: string | null): void {
    if (this.#active !== null && this.#active.agentId !== nextAgentId) {
      this.abortCurrent("Cosmos attached session changed.");
    }
  }

  /** Returns `true` while an acquired turn's lifecycle signal remains un-aborted and unreleased. */
  isInFlight(): boolean {
    return this.#liveTurn() !== null;
  }

  /** Returns the agent ID holding the currently live turn lease, or `null` when idle. */
  activeAgentId(): string | null {
    return this.#liveTurn()?.agentId ?? null;
  }

  /** Stores a shallow copy of `prompt` in the single queue slot; returns `false` if a prompt is already queued. */
  queuePrompt(prompt: QueuedAttachedPrompt): boolean {
    if (this.#queued !== undefined) {
      return false;
    }
    this.#queued = {
      agentId: prompt.agentId,
      text: prompt.text,
      ...(prompt.images !== undefined ? { images: [...prompt.images] } : {}),
    };
    return true;
  }

  /** Consumes and returns the queued prompt only if it targets `agentId`; otherwise leaves it queued. */
  takeQueuedPrompt(agentId: string): QueuedAttachedPrompt | undefined {
    if (this.#queued?.agentId !== agentId) {
      return undefined;
    }
    const prompt = this.#queued;
    this.#queued = undefined;
    return prompt;
  }

  /** Discards any queued follow-up prompt without affecting an in-flight turn. */
  clearQueuedPrompt(): void {
    this.#queued = undefined;
  }
}
