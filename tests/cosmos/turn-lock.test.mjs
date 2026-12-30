import assert from "node:assert/strict";
import test from "node:test";
import { AttachedTurnLock } from "../../cosmos/turn-lock.ts";

test("AttachedTurnLock rejects concurrent acquire and allows re-acquire after release", () => {
  const released = [];
  const attachedAgentId = "agent-a";
  const lock = new AttachedTurnLock({
    getAttachedAgentId: () => attachedAgentId,
    onReleased: (agentId) => released.push(agentId),
  });
  const lifecycle = new AbortController();

  const lease1 = lock.tryAcquire("agent-a", lifecycle.signal);
  assert.ok(lease1);
  assert.equal(lock.isInFlight(), true);
  assert.equal(lock.activeAgentId(), "agent-a");
  assert.equal(lease1.isCurrent(), true);

  assert.equal(lock.tryAcquire("agent-a", lifecycle.signal), null);
  assert.equal(lock.tryAcquire("agent-b", lifecycle.signal), null);

  lease1.release();
  assert.equal(lock.isInFlight(), false);
  assert.equal(lock.activeAgentId(), null);
  assert.equal(lease1.isCurrent(), false);
  assert.deepEqual(released, ["agent-a"]);

  const lease2 = lock.tryAcquire("agent-a", lifecycle.signal);
  assert.ok(lease2);
  assert.notEqual(lease2.token, lease1.token);
  lease2.release();
  assert.deepEqual(released, ["agent-a", "agent-a"]);
});

test("AttachedTurnLock rejects acquire when lifecycleSignal is aborted or attached agent mismatches", () => {
  let attachedAgentId = "agent-a";
  const lock = new AttachedTurnLock({
    getAttachedAgentId: () => attachedAgentId,
  });

  const aborted = new AbortController();
  aborted.abort("shutdown");
  assert.equal(lock.tryAcquire("agent-a", aborted.signal), null);
  assert.equal(lock.isInFlight(), false);

  const live = new AbortController();
  assert.equal(lock.tryAcquire("agent-b", live.signal), null);
  attachedAgentId = null;
  assert.equal(lock.tryAcquire("agent-a", live.signal), null);
  assert.equal(lock.isInFlight(), false);
});

test("AttachedTurnLock abortCurrent vacates slot synchronously before abort listeners run and skips onReleased", () => {
  const released = [];
  let attachedAgentId = "agent-a";
  const lock = new AttachedTurnLock({
    getAttachedAgentId: () => attachedAgentId,
    onReleased: (agentId) => released.push(agentId),
  });
  const lifecycle = new AbortController();

  const leaseA = lock.tryAcquire("agent-a", lifecycle.signal);
  assert.ok(leaseA);

  let leaseInsideListener = null;
  leaseA.signal.addEventListener("abort", () => {
    assert.equal(lock.isInFlight(), false);
    assert.equal(lock.activeAgentId(), null);
    assert.equal(leaseA.isCurrent(), false);
    attachedAgentId = "agent-b";
    leaseInsideListener = lock.tryAcquire("agent-b", lifecycle.signal);
  });

  lock.abortCurrent("switched");
  assert.equal(leaseA.signal.aborted, true);
  assert.equal(leaseA.signal.reason, "switched");
  assert.ok(leaseInsideListener);
  assert.equal(lock.activeAgentId(), "agent-b");
  assert.deepEqual(released, []);

  // Re-acquiring immediately after abortCurrent also works when slot is free.
  lock.abortCurrent();
  assert.equal(leaseInsideListener.signal.aborted, true);
  assert.equal(leaseInsideListener.signal.reason, "Cosmos attached turn aborted.");
  const leaseImmediate = lock.tryAcquire("agent-b", lifecycle.signal);
  assert.ok(leaseImmediate);
  assert.equal(lock.activeAgentId(), "agent-b");
  assert.deepEqual(released, []);
});

test("AttachedTurnLock stale or repeated release is an idempotent no-op", () => {
  const released = [];
  let attachedAgentId = "agent-a";
  const lock = new AttachedTurnLock({
    getAttachedAgentId: () => attachedAgentId,
    onReleased: (agentId) => released.push(agentId),
  });
  const lifecycle = new AbortController();

  const leaseA = lock.tryAcquire("agent-a", lifecycle.signal);
  assert.ok(leaseA);
  lock.abortCurrent("superseded");

  attachedAgentId = "agent-b";
  const leaseB = lock.tryAcquire("agent-b", lifecycle.signal);
  assert.ok(leaseB);

  leaseA.release();
  assert.equal(lock.isInFlight(), true);
  assert.equal(lock.activeAgentId(), "agent-b");
  assert.equal(leaseB.isCurrent(), true);
  assert.deepEqual(released, []);

  leaseB.release();
  leaseB.release();
  assert.equal(lock.isInFlight(), false);
  assert.deepEqual(released, ["agent-b"]);
});

test("AttachedTurnLock abortIfAgentMismatch aborts only when nextAgentId differs", () => {
  const lock = new AttachedTurnLock({
    getAttachedAgentId: () => "agent-a",
  });
  const lifecycle = new AbortController();

  const lease = lock.tryAcquire("agent-a", lifecycle.signal);
  assert.ok(lease);

  lock.abortIfAgentMismatch("agent-a");
  assert.equal(lease.signal.aborted, false);
  assert.equal(lock.isInFlight(), true);

  lock.abortIfAgentMismatch("agent-b");
  assert.equal(lease.signal.aborted, true);
  assert.equal(lock.isInFlight(), false);

  const lease2 = lock.tryAcquire("agent-a", lifecycle.signal);
  assert.ok(lease2);
  lock.abortIfAgentMismatch(null);
  assert.equal(lease2.signal.aborted, true);
  assert.equal(lock.isInFlight(), false);
});

test("AttachedTurnLock isCurrent becomes false on release, abortCurrent, lifecycle abort, or attachment change", () => {
  let attachedAgentId = "agent-a";
  const lock = new AttachedTurnLock({
    getAttachedAgentId: () => attachedAgentId,
  });

  const lc1 = new AbortController();
  const lease1 = lock.tryAcquire("agent-a", lc1.signal);
  assert.ok(lease1);
  assert.equal(lease1.isCurrent(), true);
  attachedAgentId = "agent-b";
  assert.equal(lease1.isCurrent(), false);
  attachedAgentId = "agent-a";
  assert.equal(lease1.isCurrent(), true);
  lc1.abort("branch");
  assert.equal(lease1.signal.aborted, true);
  assert.equal(lease1.isCurrent(), false);
  lease1.release();

  const lc2 = new AbortController();
  const lease2 = lock.tryAcquire("agent-a", lc2.signal);
  assert.ok(lease2);
  lock.abortCurrent();
  assert.equal(lease2.isCurrent(), false);

  const lease3 = lock.tryAcquire("agent-a", lc2.signal);
  assert.ok(lease3);
  lease3.release();
  assert.equal(lease3.isCurrent(), false);
});

test("AttachedTurnLock 1-slot prompt queue accepts one prompt, drains only matching agent, and clears cleanly", () => {
  const lock = new AttachedTurnLock({
    getAttachedAgentId: () => "agent-a",
  });

  const first = { agentId: "agent-a", text: "hello" };
  const second = { agentId: "agent-a", text: "world" };

  assert.equal(lock.queuePrompt(first), true);
  assert.equal(lock.queuePrompt(second), false);

  // Mutating original does not affect queued copy.
  first.text = "mutated";

  assert.equal(lock.takeQueuedPrompt("agent-b"), undefined);
  assert.deepEqual(lock.takeQueuedPrompt("agent-a"), {
    agentId: "agent-a",
    text: "hello",
  });
  assert.equal(lock.takeQueuedPrompt("agent-a"), undefined);

  assert.equal(lock.queuePrompt({ agentId: "agent-a", text: "clear me" }), true);
  lock.clearQueuedPrompt();
  assert.equal(lock.takeQueuedPrompt("agent-a"), undefined);
  assert.equal(lock.queuePrompt({ agentId: "agent-b", text: "fresh" }), true);
});

test("AttachedTurnLock prompt queue preserves images copy and clears atomically", () => {
  const lock = new AttachedTurnLock({
    getAttachedAgentId: () => "agent-a",
  });

  const images = [{ type: "image", data: "aGVsbG8=" }];
  assert.equal(lock.queuePrompt({ agentId: "agent-a", text: "look", images }), true);
  images.push({ type: "image", data: "ZXh0cmE=" });

  const taken = lock.takeQueuedPrompt("agent-a");
  assert.deepEqual(taken, {
    agentId: "agent-a",
    text: "look",
    images: [{ type: "image", data: "aGVsbG8=" }],
  });
  assert.equal(lock.takeQueuedPrompt("agent-a"), undefined);

  assert.equal(
    lock.queuePrompt({
      agentId: "agent-a",
      text: "discard",
      images: [{ type: "image", data: "eA==" }],
    }),
    true,
  );
  lock.clearQueuedPrompt();
  assert.equal(lock.takeQueuedPrompt("agent-a"), undefined);
});

test("AttachedTurnLock vacates slot and suppresses onReleased on lifecycle abort (with and without re-acquire)", () => {
  const released = [];
  let attachedAgentId = "agent-a";
  const lock = new AttachedTurnLock({
    getAttachedAgentId: () => attachedAgentId,
    onReleased: (agentId) => released.push(agentId),
  });

  // Case 1: re-acquire with fresh lifecycleSignal before aborted lease releases.
  const lc1 = new AbortController();
  const lease1 = lock.tryAcquire("agent-a", lc1.signal);
  assert.ok(lease1);

  lc1.abort("branch");
  assert.equal(lock.isInFlight(), false);
  assert.equal(lock.activeAgentId(), null);
  assert.equal(lease1.isCurrent(), false);

  attachedAgentId = "agent-b";
  const lc2 = new AbortController();
  const lease2 = lock.tryAcquire("agent-b", lc2.signal);
  assert.ok(lease2);
  assert.equal(lock.isInFlight(), true);
  assert.equal(lock.activeAgentId(), "agent-b");

  lease1.release();
  assert.equal(lock.isInFlight(), true);
  assert.equal(lock.activeAgentId(), "agent-b");
  assert.equal(lease2.isCurrent(), true);
  assert.deepEqual(released, []);

  // Case 2: lifecycle abort + release with no re-acquire also suppresses onReleased.
  lc2.abort("shutdown");
  assert.equal(lock.isInFlight(), false);
  assert.equal(lock.activeAgentId(), null);
  assert.equal(lease2.isCurrent(), false);
  lease2.release();
  assert.equal(lock.isInFlight(), false);
  assert.equal(lock.activeAgentId(), null);
  assert.deepEqual(released, []);
});
