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

  tryAcquire(agentId: string, lifecycleSignal: AbortSignal): AttachedTurnLease | null {
    if (this.#liveTurn() !== null || lifecycleSignal.aborted || this.#getAttachedAgentId() !== agentId) {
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
        this.#liveTurn() === active &&
        this.#getAttachedAgentId() === agentId &&
        !signal.aborted,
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

  abortCurrent(reason?: string): void {
    const current = this.#active;
    if (!current) {
      return;
    }
    // Vacate synchronously before abort listeners run so immediate re-acquire never races.
    this.#active = null;
    current.controller.abort(reason ?? "Cosmos attached turn aborted.");
  }

  abortIfAgentMismatch(nextAgentId: string | null): void {
    if (this.#active !== null && this.#active.agentId !== nextAgentId) {
      this.abortCurrent("Cosmos attached session changed.");
    }
  }

  isInFlight(): boolean {
    return this.#liveTurn() !== null;
  }

  activeAgentId(): string | null {
    return this.#liveTurn()?.agentId ?? null;
  }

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

  takeQueuedPrompt(agentId: string): QueuedAttachedPrompt | undefined {
    if (this.#queued?.agentId !== agentId) {
      return undefined;
    }
    const prompt = this.#queued;
    this.#queued = undefined;
    return prompt;
  }

  clearQueuedPrompt(): void {
    this.#queued = undefined;
  }
}
