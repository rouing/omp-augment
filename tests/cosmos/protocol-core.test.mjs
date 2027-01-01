import assert from "node:assert/strict";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import path from "node:path";
import { createCosmosTransport } from "../../cosmos/client.ts";
import { CosmosProtocolError } from "../../cosmos/protocol-contract.ts";
import {
  COSMOS_PROTOCOL_HANDLER_BRAND,
  createInternalUrlRouterBinding,
} from "../../cosmos/protocol-router-adapter.ts";
import {
  CREDENTIAL_LOOKUP_TIMEOUT_MS,
  MAX_PROTOCOL_CONCURRENCY,
  MAX_PROTOCOL_HTTP_REQUESTS_PER_WINDOW,
  MAX_PROTOCOL_INDEX_CACHE_ENTRIES,
  MAX_PROTOCOL_RENDERED_CACHE_ENTRIES,
  PROTOCOL_CACHE_TTL_MS,
  PROTOCOL_HTTP_WINDOW_MS,
  createCosmosProtocolOwner,
  resolveOmpSessionId,
  runnerOwnsToolDefinition,
} from "../../cosmos/protocol-owner.ts";

const SYNTH_CREDS_A = Object.freeze({
  accessToken: "synth-token-account-a",
  tenantURL: "https://synth-a.augmentcode.com",
});
const SYNTH_CREDS_B = Object.freeze({
  accessToken: "synth-token-account-b",
  tenantURL: "https://synth-b.augmentcode.com",
});

function createFakeRouter({ builtin = false, initialHandler = undefined } = {}) {
  let handler = initialHandler;
  let registerCalls = 0;
  let unregisterCalls = 0;
  return {
    InternalUrlRouter: {
      instance() {
        return {
          register(next) {
            registerCalls += 1;
            handler = next;
          },
          unregister(scheme) {
            if (scheme !== "cosmos") return false;
            unregisterCalls += 1;
            if (handler === undefined) return false;
            handler = undefined;
            return true;
          },
          isBuiltin(scheme) {
            return builtin && scheme === "cosmos";
          },
          getHandler(scheme) {
            return scheme === "cosmos" ? handler : undefined;
          },
        };
      },
    },
    getHandler: () => handler,
    setHandler: (next) => {
      handler = next;
    },
    getRegisterCalls: () => registerCalls,
    getUnregisterCalls: () => unregisterCalls,
  };
}

function makeFakeUrl(href) {
  const url = new URL(href);
  return Object.assign(url, { rawHost: url.host, rawHref: href });
}

function makeLease(tag) {
  return {
    async resolve(url) {
      return { url: url.rawHref ?? url.href, content: tag, contentType: "text/plain" };
    },
    async readDirectory() {
      return [{ name: tag, fileType: "file" }];
    },
    async complete() {
      return [{ value: `${tag}/` }];
    },
  };
}

function createDeferred() {
  const { promise, resolve, reject } = Promise.withResolvers();
  return { promise, resolve, reject };
}

function createOwnerFixture(overrides = {}) {
  const ownListSessionsDefinition = { name: "cosmos_list_sessions" };
  const sessionManager = { getSessionId: () => overrides.sessionId ?? "sess-main-1" };
  const tools = [{ definition: ownListSessionsDefinition }];
  const extensionRunner = { getAllRegisteredTools: () => tools };
  const agentSession = { extensionRunner };
  const registryMap = new Map([["agent-main-1", { kind: "main", session: agentSession }]]);
  const agentRegistry = { get: (id) => registryMap.get(id) };

  let disposeCallbacks = [];
  let unsubCount = 0;
  let sessionEpoch = overrides.sessionEpoch ?? 1;
  let enableCosmosProtocol = overrides.enableCosmosProtocol ?? true;
  let ownerCtx = overrides.ownerCtx ?? {
    agent: { kind: "main", id: "agent-main-1" },
    sessionManager,
  };

  const fakeRouter = overrides.fakeRouter ?? createFakeRouter();
  const binding =
    overrides.binding ??
    createInternalUrlRouterBinding({
      loader: async () => fakeRouter,
    });

  const createdTransports = [];
  const resolveCredentials = overrides.resolveCredentials ?? (async () => SYNTH_CREDS_A);
  const createTransport =
    overrides.createTransport ??
    ((opts) => {
      const transport = { id: `transport-${createdTransports.length + 1}`, ...opts };
      createdTransports.push(transport);
      return transport;
    });

  const owner = createCosmosProtocolOwner({
    binding,
    getOwnerContext: () => ownerCtx,
    getSessionEpoch: () => sessionEpoch,
    loadSettings: () => ({ settings: { enableCosmosProtocol } }),
    ownListSessionsDefinition,
    resolveCredentials,
    createTransport,
    handlers: overrides.handlers ?? makeLease("fx"),
  });

  const makeContext = (extra = {}) => {
    const session = {
      advisor: false,
      taskDepth: 0,
      tanFork: false,
      workPoolWorker: false,
      isDisposed: () => false,
      registerDisposeCallback: (cb) => {
        disposeCallbacks.push(cb);
        return () => {
          unsubCount += 1;
          disposeCallbacks = disposeCallbacks.filter((item) => item !== cb);
        };
      },
      getSessionId: () => "sess-main-1",
      getAgentId: () => "agent-main-1",
      getAgentSession: () => agentSession,
      sessionManager,
      agentRegistry,
      ...extra.session,
    };
    return {
      sessionId: "sess-main-1",
      agentRegistry,
      ...extra,
      session,
    };
  };

  return {
    owner,
    binding,
    fakeRouter,
    ownListSessionsDefinition,
    sessionManager,
    agentSession,
    registryMap,
    agentRegistry,
    tools,
    createdTransports,
    makeContext,
    setEpoch: (next) => {
      sessionEpoch = next;
    },
    setEnabled: (next) => {
      enableCosmosProtocol = next;
    },
    setOwnerCtx: (next) => {
      ownerCtx = next;
    },
    getDisposeCallbacks: () => [...disposeCallbacks],
    getUnsubCount: () => unsubCount,
  };
}

function assertEacces(fn, msg) {
  assert.throws(
    fn,
    (err) => err instanceof CosmosProtocolError && err.code === "EACCES",
    msg ?? "expected CosmosProtocolError with code EACCES",
  );
}

function assertEio(err, msg) {
  assert.ok(
    err instanceof CosmosProtocolError && err.code === "EIO",
    msg ?? `expected CosmosProtocolError(EIO), got ${String(err)}`,
  );
}

async function flushMicrotasks(turns = 6) {
  for (let i = 0; i < turns; i++) {
    await Promise.resolve();
  }
}

// ---------------------------------------------------------------------------
// Router adapter: cross-reload coordination, foreign/builtin refusal, cleanup
// ---------------------------------------------------------------------------

test("protocol-router-adapter: two separately evaluated module instances join branded handler", async () => {
  const adapterPath = path.resolve(import.meta.dirname, "../../cosmos/protocol-router-adapter.ts");
  const baseUrl = pathToFileURL(adapterPath).href;
  const modA = await import(`${baseUrl}?mtime=1001`);
  const modB = await import(`${baseUrl}?mtime=1002`);
  assert.equal(modA.COSMOS_PROTOCOL_HANDLER_BRAND, modB.COSMOS_PROTOCOL_HANDLER_BRAND);

  const fakeRouter = createFakeRouter();
  const bindingA = modA.createInternalUrlRouterBinding({
    loader: async () => fakeRouter,
    staticDocs: {
      promptDoc: (host) => (host.subagent ? undefined : "doc-A"),
      promptReference: () => "ref-A",
    },
  });
  const bindingB = modB.createInternalUrlRouterBinding({
    loader: async () => fakeRouter,
    staticDocs: {
      promptDoc: (host) => (host.subagent ? undefined : "doc-B"),
      promptReference: () => "ref-B",
    },
  });

  assert.deepEqual(await bindingA.attach(), { status: "registered" });
  assert.deepEqual(await bindingB.attach(), { status: "joined" });
  assert.equal(fakeRouter.getRegisterCalls(), 1);

  const handler = fakeRouter.getHandler();
  assert.ok(handler[COSMOS_PROTOCOL_HANDLER_BRAND].bindings.size === 2);
  assert.equal(handler.promptDoc({ subagent: false }), "doc-A");
  assert.equal(handler.promptReference(), "ref-A");

  const leaseA = makeLease("A");
  const leaseB = makeLease("B");
  assert.equal(bindingA.setOwner("sess-a", leaseA), true);
  assert.equal(bindingB.setOwner("sess-b", leaseB), true);

  const resA = await handler.resolve(makeFakeUrl("cosmos://sessions"), { sessionId: "sess-a" });
  assert.equal(resA.content, "A");
  const resB = await handler.resolve(makeFakeUrl("cosmos://sessions"), { sessionId: "sess-b" });
  assert.equal(resB.content, "B");
  assert.deepEqual(await handler.readDirectory(makeFakeUrl("cosmos://"), { sessionId: "sess-b" }), [
    { name: "B", fileType: "file" },
  ]);
  assert.deepEqual(await handler.complete("", { sessionId: "sess-a" }), [{ value: "A/" }]);
  assert.deepEqual(await handler.complete("", { sessionId: "unknown" }), []);

  // Identity-checked removal: A cannot remove B's lease.
  assert.equal(bindingA.removeOwner("sess-b", leaseA), false);
  assert.equal(bindingB.getOwner("sess-b"), leaseB);

  // Unknown caller throws EACCES.
  await assert.rejects(
    handler.resolve(makeFakeUrl("cosmos://sessions"), { sessionId: "foreign" }),
    (err) => err instanceof CosmosProtocolError && err.code === "EACCES",
  );

  // Detaching A leaves B's handler and falls back to B's staticDocs.
  bindingA.detach();
  assert.equal(fakeRouter.getUnregisterCalls(), 0);
  assert.equal(handler.promptDoc({ subagent: false }), "doc-B");
  assert.equal(handler.promptReference(), "ref-B");

  // Detaching B unregisters because zero bindings remain and router still holds ours.
  bindingB.detach();
  assert.equal(fakeRouter.getUnregisterCalls(), 1);
  assert.equal(fakeRouter.getHandler(), undefined);
});

test("protocol-router-adapter: refuses foreign handler and never unregisters it", async () => {
  const foreignHandler = {
    scheme: "cosmos",
    spec: { backing: "remote", selectors: "none", immutable: true },
    resolve: async () => ({ url: "cosmos://x", content: "foreign", contentType: "text/plain" }),
  };
  const fakeRouter = createFakeRouter({ initialHandler: foreignHandler });
  const binding = createInternalUrlRouterBinding({ loader: async () => fakeRouter });

  assert.deepEqual(await binding.attach(), { status: "degraded", reason: "foreign" });
  assert.equal(binding.isAttached(), false);
  assert.equal(fakeRouter.getHandler(), foreignHandler);
  assert.equal(fakeRouter.getRegisterCalls(), 0);

  binding.detach();
  assert.equal(fakeRouter.getUnregisterCalls(), 0);
  assert.equal(fakeRouter.getHandler(), foreignHandler);
});

test("protocol-router-adapter: does not unregister if foreign handler replaced ours", async () => {
  const fakeRouter = createFakeRouter();
  const binding = createInternalUrlRouterBinding({ loader: async () => fakeRouter });
  assert.deepEqual(await binding.attach(), { status: "registered" });

  const replacement = { scheme: "cosmos", spec: {}, resolve: async () => ({}) };
  fakeRouter.setHandler(replacement);
  binding.detach();
  assert.equal(fakeRouter.getUnregisterCalls(), 0);
  assert.equal(fakeRouter.getHandler(), replacement);
});

test("protocol-router-adapter: delayed attach with out-of-order shutdown never registers", async () => {
  const deferred = createDeferred();
  const fakeRouter = createFakeRouter();
  const binding = createInternalUrlRouterBinding({ loader: () => deferred.promise });

  const pending = binding.attach();
  binding.detach();
  deferred.resolve(fakeRouter);

  assert.deepEqual(await pending, { status: "degraded", reason: "disposed" });
  assert.equal(fakeRouter.getRegisterCalls(), 0);
  assert.equal(binding.isAttached(), false);
});

test("protocol-router-adapter: A shutdown while B attached without lease keeps handler alive", async () => {
  const fakeRouter = createFakeRouter();
  const bindingA = createInternalUrlRouterBinding({ loader: async () => fakeRouter });
  const bindingB = createInternalUrlRouterBinding({ loader: async () => fakeRouter });

  assert.deepEqual(await bindingA.attach(), { status: "registered" });
  assert.deepEqual(await bindingB.attach(), { status: "joined" });

  bindingA.setOwner("sess-a", makeLease("A"));
  bindingA.detach();
  assert.equal(fakeRouter.getUnregisterCalls(), 0);
  assert.ok(fakeRouter.getHandler() !== undefined);

  // B starts later and registers its lease.
  bindingB.setOwner("sess-b", makeLease("B"));
  const res = await fakeRouter
    .getHandler()
    .resolve(makeFakeUrl("cosmos://sessions"), { sessionId: "sess-b" });
  assert.equal(res.content, "B");

  bindingB.detach();
  assert.equal(fakeRouter.getUnregisterCalls(), 1);
});

test("protocol-router-adapter: refuses builtin cosmos scheme and degrades cleanly on unmocked import", async () => {
  const builtinRouter = createFakeRouter({ builtin: true });
  const builtinBinding = createInternalUrlRouterBinding({ loader: async () => builtinRouter });
  assert.deepEqual(await builtinBinding.attach(), { status: "degraded", reason: "builtin" });
  assert.equal(builtinRouter.getRegisterCalls(), 0);

  // Unmocked dynamic import in Node degrades cleanly without throwing.
  const realBinding = createInternalUrlRouterBinding();
  assert.deepEqual(await realBinding.attach(), { status: "degraded", reason: "missing" });
  assert.equal(realBinding.isAttached(), false);

  // Invalid module shape degrades cleanly.
  const invalidBinding = createInternalUrlRouterBinding({ loader: async () => ({ nope: true }) });
  assert.deepEqual(await invalidBinding.attach(), { status: "degraded", reason: "invalid" });
});

// ---------------------------------------------------------------------------
// 8-step caller gate, disposal, resolveOmpSessionId & runnerOwnsToolDefinition
// ---------------------------------------------------------------------------

test("protocol-owner: 8-step caller gate accepts valid main session and registers dispose once", async () => {
  const fx = createOwnerFixture();
  await fx.binding.attach();
  assert.equal(fx.owner.refreshLease(fx.makeContext().session), false);
  assert.equal(
    fx.owner.refreshLease({
      agent: { kind: "main", id: "agent-main-1" },
      sessionManager: fx.sessionManager,
    }),
    true,
  );

  const ctx = fx.makeContext();
  fx.owner.authorizeCosmosProtocolCaller(ctx);
  fx.owner.authorizeCosmosProtocolCaller(ctx);
  assert.equal(fx.getDisposeCallbacks().length, 1);

  assert.equal(fx.owner.isCompletionAllowed({ sessionId: "sess-main-1" }), true);
  fx.setEnabled(false);
  assert.equal(fx.owner.isCompletionAllowed({ sessionId: "sess-main-1" }), false);
  fx.setEnabled(true);

  fx.owner.disposeOwner();
  assert.equal(fx.owner.isDisposed(), true);
  assert.equal(fx.getUnsubCount(), 1);
  // Idempotent second call.
  fx.owner.disposeOwner();
  assert.equal(fx.getUnsubCount(), 1);
});

test("protocol-owner: denies advisor, /btw, subagent, /tan fork, workPoolWorker, and suspended owners", async () => {
  const fx = createOwnerFixture();
  await fx.binding.attach();
  fx.owner.refreshLease({
    agent: { kind: "main", id: "agent-main-1" },
    sessionManager: fx.sessionManager,
  });

  // Advisor fixture: preserves taskDepth: 0 and valid lifecycle hooks, no registry entry.
  assertEacces(
    () =>
      fx.owner.authorizeCosmosProtocolCaller(
        fx.makeContext({
          sessionId: "sess-main-1-advisor",
          session: {
            advisor: true,
            taskDepth: 0,
            getSessionId: () => "sess-main-1-advisor",
            getAgentId: () => "advisor",
          },
        }),
      ),
    "advisor denied at step 2",
  );
  // Advisor without advisor flag still denied at step 7 (no registry ref).
  assertEacces(
    () =>
      fx.owner.authorizeCosmosProtocolCaller(
        fx.makeContext({
          session: {
            advisor: false,
            taskDepth: 0,
            getAgentId: () => "advisor",
          },
        }),
      ),
    "advisor without flag denied at step 7",
  );

  // /btw fixture: taskDepth: 0, sessionId `${id}-advisor`, agentId "btw", no registry entry.
  assertEacces(
    () =>
      fx.owner.authorizeCosmosProtocolCaller(
        fx.makeContext({
          sessionId: "sess-main-1",
          session: {
            taskDepth: 0,
            getSessionId: () => "sess-main-1-advisor",
            getAgentId: () => "btw",
          },
        }),
      ),
    "/btw denied at step 6",
  );
  assertEacces(
    () =>
      fx.owner.authorizeCosmosProtocolCaller(
        fx.makeContext({
          sessionId: "sess-main-1-advisor",
          session: {
            taskDepth: 0,
            getSessionId: () => "sess-main-1-advisor",
            getAgentId: () => "btw",
          },
        }),
      ),
    "/btw denied at step 7",
  );

  // Subagent: taskDepth >= 1 and ref.kind === "sub".
  assertEacces(() =>
    fx.owner.authorizeCosmosProtocolCaller(fx.makeContext({ session: { taskDepth: 1 } })),
  );
  fx.registryMap.set("agent-sub-1", { kind: "sub", session: fx.agentSession });
  assertEacces(() =>
    fx.owner.authorizeCosmosProtocolCaller(
      fx.makeContext({ session: { getAgentId: () => "agent-sub-1" } }),
    ),
  );

  // /tan fork & workPoolWorker.
  assertEacces(() =>
    fx.owner.authorizeCosmosProtocolCaller(fx.makeContext({ session: { tanFork: true } })),
  );
  assertEacces(() =>
    fx.owner.authorizeCosmosProtocolCaller(fx.makeContext({ session: { workPoolWorker: true } })),
  );

  // Suspended owner: same-name tool object does NOT satisfy exact identity; resume allows again.
  fx.tools.splice(0, fx.tools.length, { definition: { name: "cosmos_list_sessions" } });
  assertEacces(() => fx.owner.authorizeCosmosProtocolCaller(fx.makeContext()));
  fx.tools.splice(0, fx.tools.length, { definition: fx.ownListSessionsDefinition });
  fx.owner.authorizeCosmosProtocolCaller(fx.makeContext());
});

test("protocol-owner: denies missing hooks, bad refs, foreign sessions, synthetic callers, and disabled setting", async () => {
  const fx = createOwnerFixture();
  await fx.binding.attach();
  fx.owner.refreshLease({
    agent: { kind: "main", id: "agent-main-1" },
    sessionManager: fx.sessionManager,
  });

  // Synthetic caller & missing top-level context.
  assertEacces(() => fx.owner.authorizeCosmosProtocolCaller(undefined));
  assertEacces(() =>
    fx.owner.authorizeCosmosProtocolCaller({ session: {}, sessionId: "sess-main-1" }),
  );
  assertEacces(() => fx.owner.authorizeCosmosProtocolCaller(fx.makeContext({ sessionId: "" })));

  // Individually missing/invalid hooks (must be EACCES, never TypeError).
  const badSessions = [
    { taskDepth: undefined },
    { taskDepth: Number.NaN },
    { isDisposed: undefined },
    { isDisposed: () => true },
    { registerDisposeCallback: undefined },
    { getSessionId: undefined },
    { getSessionId: () => "other" },
    { getAgentId: undefined },
    { getAgentId: () => "" },
    { getAgentSession: undefined },
    { getAgentSession: () => "not-object" },
    { sessionManager: { getSessionId: () => "sess-main-1" } },
  ];
  for (const override of badSessions) {
    assertEacces(
      () => fx.owner.authorizeCosmosProtocolCaller(fx.makeContext({ session: override })),
      `expected EACCES for ${JSON.stringify(Object.keys(override))}`,
    );
  }

  // Missing agentRegistry or null/mismatched ref.session.
  assertEacces(() =>
    fx.owner.authorizeCosmosProtocolCaller(
      fx.makeContext({ agentRegistry: undefined, session: { agentRegistry: undefined } }),
    ),
  );
  fx.registryMap.set("agent-main-1", { kind: "main", session: null });
  assertEacces(() => fx.owner.authorizeCosmosProtocolCaller(fx.makeContext()));
  fx.registryMap.set("agent-main-1", { kind: "main", session: {} });
  assertEacces(() => fx.owner.authorizeCosmosProtocolCaller(fx.makeContext()));
  fx.registryMap.set("agent-main-1", { kind: "main", session: fx.agentSession });

  // Mismatched ownerCtx.agent.id.
  fx.setOwnerCtx({ agent: { kind: "main", id: "agent-other" }, sessionManager: fx.sessionManager });
  assertEacces(() => fx.owner.authorizeCosmosProtocolCaller(fx.makeContext()));
  fx.setOwnerCtx({
    agent: { kind: "main", id: "agent-main-1" },
    sessionManager: fx.sessionManager,
  });

  // Unregistered foreign session.
  assertEacces(() =>
    fx.owner.authorizeCosmosProtocolCaller(
      fx.makeContext({
        sessionId: "sess-foreign",
        session: { getSessionId: () => "sess-foreign" },
      }),
    ),
  );

  // Disabled setting.
  fx.setEnabled(false);
  assertEacces(() => fx.owner.authorizeCosmosProtocolCaller(fx.makeContext()));
  fx.setEnabled(true);

  // runnerOwnsToolDefinition edge cases.
  assert.equal(runnerOwnsToolDefinition(null, fx.ownListSessionsDefinition), false);
  assert.equal(runnerOwnsToolDefinition({}, fx.ownListSessionsDefinition), false);
  assert.equal(
    runnerOwnsToolDefinition({ extensionRunner: {} }, fx.ownListSessionsDefinition),
    false,
  );
  assert.equal(
    runnerOwnsToolDefinition(
      { extensionRunner: { getAllRegisteredTools: () => "bad" } },
      fx.ownListSessionsDefinition,
    ),
    false,
  );

  // resolveOmpSessionId trimming & invalid inputs.
  assert.equal(resolveOmpSessionId(undefined), undefined);
  assert.equal(resolveOmpSessionId({ sessionManager: {} }), undefined);
  assert.equal(resolveOmpSessionId({ sessionManager: { getSessionId: () => "   " } }), undefined);
  assert.equal(
    resolveOmpSessionId({ sessionManager: { getSessionId: () => "  sess-1  " } }),
    "sess-1",
  );
});

test("protocol-owner: suspended owner dispose callback cleans up without resume", async () => {
  const fx = createOwnerFixture();
  await fx.binding.attach();
  fx.owner.refreshLease({
    agent: { kind: "main", id: "agent-main-1" },
    sessionManager: fx.sessionManager,
  });
  fx.owner.authorizeCosmosProtocolCaller(fx.makeContext());
  const snapshot = await fx.owner.prepareRemoteCall();
  fx.owner.renderedCache.set("k", "val", snapshot.sessionEpoch, snapshot.authGeneration);

  // Simulate extension suspend (tool removed) and session dispose without resume.
  fx.tools.length = 0;
  const [disposeCb] = fx.getDisposeCallbacks();
  assert.equal(typeof disposeCb, "function");
  disposeCb();

  assert.equal(fx.owner.isDisposed(), true);
  assert.equal(snapshot.signal.aborted, true);
  assert.equal(fx.owner.renderedCache.size(), 0);
  assert.equal(fx.binding.getOwner("sess-main-1"), undefined);
  assert.equal(fx.fakeRouter.getUnregisterCalls(), 1);
});

// ---------------------------------------------------------------------------
// Attempt scheduler + real createCosmosTransport integration
// ---------------------------------------------------------------------------

test("protocol-owner + createCosmosTransport: 429 retry counts as 2 attempts and budget EIO is not retried", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  t.after(() => t.mock.timers.reset());

  const fx = createOwnerFixture();
  await fx.binding.attach();
  let fetchCalls = 0;

  const transport = createCosmosTransport({
    credentials: SYNTH_CREDS_A,
    retryBaseDelayMs: 0,
    acquireAttempt: fx.owner.acquireAttempt,
    fetchImpl: async () => {
      fetchCalls += 1;
      if (fetchCalls === 1) {
        return new Response("{}", { status: 429, headers: { "retry-after": "0" } });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });

  const res = await transport.postJson("/cloud-agents/test", {}, { maxRetries: 1 });
  assert.deepEqual(res, { ok: true });
  assert.equal(fetchCalls, 2);

  // Exhaust remaining 198 attempts in the rolling 60s window.
  for (let i = 2; i < MAX_PROTOCOL_HTTP_REQUESTS_PER_WINDOW; i++) {
    (await fx.owner.acquireAttempt())();
  }

  const callsBeforeBudget = fetchCalls;
  await assert.rejects(transport.postJson("/cloud-agents/test", {}, { maxRetries: 2 }), (err) => {
    assertEio(err);
    return true;
  });
  assert.equal(fetchCalls, callsBeforeBudget);

  // After rolling 60s window expires, attempts succeed again.
  t.mock.timers.tick(PROTOCOL_HTTP_WINDOW_MS);
  const releaseAfterWindow = await fx.owner.acquireAttempt();
  releaseAfterWindow();
});

test("protocol-owner + createCosmosTransport: slot held until body read; queue time excludes timeout", async () => {
  const fx = createOwnerFixture();
  await fx.binding.attach();

  const bodyGates = [];
  let maxConcurrent = 0;
  let activeBodies = 0;

  const fifthStarted = createDeferred();
  const transport = createCosmosTransport({
    credentials: SYNTH_CREDS_A,
    requestTimeoutMs: 5_000,
    retryBaseDelayMs: 0,
    acquireAttempt: fx.owner.acquireAttempt,
    fetchImpl: async () => {
      activeBodies += 1;
      maxConcurrent = Math.max(maxConcurrent, activeBodies);
      const gate = createDeferred();
      bodyGates.push(gate);
      if (bodyGates.length === MAX_PROTOCOL_CONCURRENCY + 1) {
        fifthStarted.resolve();
      }
      const stream = new ReadableStream({
        async start(controller) {
          await gate.promise;
          controller.enqueue(new TextEncoder().encode(JSON.stringify({ ok: true })));
          controller.close();
          activeBodies -= 1;
        },
      });
      return new Response(stream, { status: 200 });
    },
  });

  // First 4 hold their slots with a generous timeout; the 5th has a 50ms timeout.
  const requests = Array.from({ length: MAX_PROTOCOL_CONCURRENCY }, () =>
    transport.postJson("/cloud-agents/test", {}, { maxRetries: 0, timeoutMs: 5_000 }),
  );
  requests.push(transport.postJson("/cloud-agents/test", {}, { maxRetries: 0, timeoutMs: 50 }));
  await flushMicrotasks(20);
  assert.equal(bodyGates.length, MAX_PROTOCOL_CONCURRENCY);
  assert.equal(maxConcurrent, MAX_PROTOCOL_CONCURRENCY);

  // Hold all 4 unread bodies longer than the 5th request's 50ms timeout.
  await new Promise((resolve) => setTimeout(resolve, 90));
  assert.equal(bodyGates.length, MAX_PROTOCOL_CONCURRENCY);

  // Release the 4 bodies so the 5th acquires a slot with a fresh 50ms timeout and succeeds.
  for (const gate of bodyGates) gate.resolve();
  await fifthStarted.promise;
  bodyGates[MAX_PROTOCOL_CONCURRENCY].resolve();

  const results = await Promise.all(requests);
  assert.equal(results.length, MAX_PROTOCOL_CONCURRENCY + 1);
  assert.equal(maxConcurrent, MAX_PROTOCOL_CONCURRENCY);
});

test("protocol-owner: abort while queued releases waiter without consuming slot or budget", async () => {
  const fx = createOwnerFixture();
  await fx.binding.attach();
  const releases = [];
  for (let i = 0; i < MAX_PROTOCOL_CONCURRENCY; i++) {
    releases.push(await fx.owner.acquireAttempt());
  }
  const ac = new AbortController();
  const queued = fx.owner.acquireAttempt(ac.signal);
  ac.abort();
  await assert.rejects(queued, (err) => err instanceof Error && err.name === "AbortError");
  for (const release of releases) release();
  const next = await fx.owner.acquireAttempt();
  next();
});

// ---------------------------------------------------------------------------
// Single-flight cancellation, failed-entry eviction, LRU & TTL caches
// ---------------------------------------------------------------------------

test("protocol-owner: single-flight waiter cancellation, failed-entry eviction, and epoch isolation", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  t.after(() => t.mock.timers.reset());

  const fx = createOwnerFixture();
  await fx.binding.attach();
  const snapshot = await fx.owner.prepareRemoteCall();

  // Case 1: one waiter aborting does NOT kill sibling waiter.
  const d1 = createDeferred();
  let calls1 = 0;
  let sharedSignal1;
  const ac1 = new AbortController();
  const ac2 = new AbortController();
  const p1 = fx.owner.indexCache.getOrLoad(
    "scope-a",
    (sig) => {
      calls1 += 1;
      sharedSignal1 = sig;
      return d1.promise;
    },
    snapshot,
    ac1.signal,
  );
  const p2 = fx.owner.indexCache.getOrLoad("scope-a", () => d1.promise, snapshot, ac2.signal);
  assert.equal(calls1, 1);
  ac1.abort();
  await assert.rejects(p1, (err) => err instanceof Error && err.name === "AbortError");
  assert.equal(sharedSignal1.aborted, false);
  d1.resolve("loaded-a");
  assert.equal(await p2, "loaded-a");

  // Case 2: last waiter aborting aborts shared fetch and evicts in-flight entry.
  const d2 = createDeferred();
  let sharedSignal2;
  let calls2 = 0;
  const acLast = new AbortController();
  const pLast = fx.owner.indexCache.getOrLoad(
    "scope-b",
    (sig) => {
      calls2 += 1;
      sharedSignal2 = sig;
      return d2.promise;
    },
    snapshot,
    acLast.signal,
  );
  acLast.abort();
  await assert.rejects(pLast, (err) => err instanceof Error && err.name === "AbortError");
  assert.equal(sharedSignal2.aborted, true);
  d2.reject(new Error("late failure after abort"));
  const fresh = await fx.owner.indexCache.getOrLoad(
    "scope-b",
    async () => {
      calls2 += 1;
      return "fresh-b";
    },
    snapshot,
  );
  assert.equal(calls2, 2);
  assert.equal(fresh, "fresh-b");

  // Case 3: failed-entry eviction (error is never cached).
  let failAttempts = 0;
  await assert.rejects(
    fx.owner.indexCache.getOrLoad(
      "scope-fail",
      async () => {
        failAttempts += 1;
        throw new Error("boom");
      },
      snapshot,
    ),
    /boom/,
  );
  const recovered = await fx.owner.indexCache.getOrLoad(
    "scope-fail",
    async () => {
      failAttempts += 1;
      return "ok";
    },
    snapshot,
  );
  assert.equal(failAttempts, 2);
  assert.equal(recovered, "ok");

  // Case 4: epoch change mid-fetch rejects non-aborted waiter with EIO and never caches stale data.
  const dEpoch = createDeferred();
  const pEpoch = fx.owner.indexCache.getOrLoad("scope-epoch", () => dEpoch.promise, snapshot);
  fx.setEpoch(snapshot.sessionEpoch + 1);
  dEpoch.resolve("stale-value");
  await assert.rejects(pEpoch, (err) => {
    assertEio(err);
    return true;
  });
  assert.equal(
    fx.owner.indexCache.get("scope-epoch", snapshot.sessionEpoch, snapshot.authGeneration),
    undefined,
  );
  assert.equal(
    fx.owner.indexCache.get("scope-epoch", snapshot.sessionEpoch + 1, snapshot.authGeneration),
    undefined,
  );

  // Case 6: LRU caps & TTL expiry.
  const currentSnap = await fx.owner.prepareRemoteCall();
  for (let i = 0; i < MAX_PROTOCOL_INDEX_CACHE_ENTRIES + 5; i++) {
    fx.owner.indexCache.set(`idx-${i}`, i, currentSnap.sessionEpoch, currentSnap.authGeneration);
  }
  assert.equal(fx.owner.indexCache.size(), MAX_PROTOCOL_INDEX_CACHE_ENTRIES);
  assert.equal(
    fx.owner.indexCache.get("idx-0", currentSnap.sessionEpoch, currentSnap.authGeneration),
    undefined,
  );

  for (let i = 0; i < MAX_PROTOCOL_RENDERED_CACHE_ENTRIES + 5; i++) {
    fx.owner.renderedCache.set(`rnd-${i}`, i, currentSnap.sessionEpoch, currentSnap.authGeneration);
  }
  assert.equal(fx.owner.renderedCache.size(), MAX_PROTOCOL_RENDERED_CACHE_ENTRIES);
  t.mock.timers.tick(PROTOCOL_CACHE_TTL_MS);
  assert.equal(
    fx.owner.renderedCache.get(
      `rnd-${MAX_PROTOCOL_RENDERED_CACHE_ENTRIES + 4}`,
      currentSnap.sessionEpoch,
      currentSnap.authGeneration,
    ),
    undefined,
  );
});

// ---------------------------------------------------------------------------
// prepareRemoteCall() ticket ordering, timeouts, authGeneration & transitions
// ---------------------------------------------------------------------------

test("prepareRemoteCall: N10 hung lookup times out at 15s without delaying second call; late success and rejection ignored", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  t.after(() => t.mock.timers.reset());

  for (const mode of ["resolve", "reject"]) {
    const held = createDeferred();
    let callIndex = 0;
    const fx = createOwnerFixture({
      resolveCredentials: () => {
        callIndex += 1;
        if (callIndex === 1) return Promise.resolve(SYNTH_CREDS_A);
        return held.promise;
      },
    });
    await fx.binding.attach();

    const snapA = await fx.owner.prepareRemoteCall();
    assert.equal(snapA.authGeneration, 1);
    assert.equal(fx.createdTransports.length, 1);

    const pHung = fx.owner.prepareRemoteCall();
    t.mock.timers.tick(CREDENTIAL_LOOKUP_TIMEOUT_MS);
    await assert.rejects(pHung, (err) => {
      assertEio(err);
      assert.ok(!err.message.includes(SYNTH_CREDS_A.accessToken));
      return true;
    });

    fx.owner.indexCache.set("idx", "iv1", snapA.sessionEpoch, snapA.authGeneration);
    fx.owner.renderedCache.set("doc", "dv1", snapA.sessionEpoch, snapA.authGeneration);

    if (mode === "resolve") {
      held.resolve(SYNTH_CREDS_B);
    } else {
      held.reject(new Error("late boom"));
    }
    await flushMicrotasks();

    assert.equal(fx.owner.getAuthGeneration(), 1, `mode=${mode}`);
    assert.equal(snapA.signal.aborted, false, `mode=${mode}`);
    assert.equal(fx.createdTransports.length, 1, `mode=${mode}`);
    assert.equal(
      fx.owner.indexCache.get("idx", snapA.sessionEpoch, snapA.authGeneration),
      "iv1",
      `mode=${mode}`,
    );
    assert.equal(
      fx.owner.renderedCache.get("doc", snapA.sessionEpoch, snapA.authGeneration),
      "dv1",
      `mode=${mode}`,
    );
  }
});

test("prepareRemoteCall: earlier hung lookup does not delay second call and times out at 15s", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  t.after(() => t.mock.timers.reset());

  const held = createDeferred();
  let callIndex = 0;
  const fx = createOwnerFixture({
    resolveCredentials: () => {
      callIndex += 1;
      return callIndex === 1 ? held.promise : Promise.resolve(SYNTH_CREDS_A);
    },
  });
  await fx.binding.attach();

  const pHungFirst = fx.owner.prepareRemoteCall();
  const snapSecond = await fx.owner.prepareRemoteCall();
  assert.equal(snapSecond.authGeneration, 1);
  assert.equal(snapSecond.signal.aborted, false);

  t.mock.timers.tick(CREDENTIAL_LOOKUP_TIMEOUT_MS);
  await assert.rejects(pHungFirst, (err) => {
    assertEio(err);
    assert.ok(!err.message.includes(SYNTH_CREDS_A.accessToken));
    return true;
  });
  held.resolve(SYNTH_CREDS_B);
  await flushMicrotasks();
  assert.equal(fx.owner.getAuthGeneration(), 1);
  assert.equal(snapSecond.signal.aborted, false);
});

test("prepareRemoteCall: caller abort mid-lookup and pre-aborted caller change nothing", async () => {
  const held = createDeferred();
  let calls = 0;
  const fx = createOwnerFixture({
    resolveCredentials: () => {
      calls += 1;
      return held.promise;
    },
  });
  await fx.binding.attach();

  // Already-aborted caller starts no lookup.
  const preAborted = new AbortController();
  preAborted.abort();
  await assert.rejects(
    fx.owner.prepareRemoteCall(preAborted.signal),
    (err) => err instanceof Error && err.name === "AbortError",
  );
  assert.equal(calls, 0);

  // Aborted mid-lookup returns AbortError and leaves state untouched.
  const ac = new AbortController();
  const pending = fx.owner.prepareRemoteCall(ac.signal);
  assert.equal(calls, 1);
  ac.abort();
  await assert.rejects(pending, (err) => err instanceof Error && err.name === "AbortError");
  held.resolve(SYNTH_CREDS_A);
  await flushMicrotasks();
  assert.equal(fx.owner.getAuthGeneration(), 0);
  assert.equal(fx.createdTransports.length, 0);
});

test("prepareRemoteCall: ticket ordering handles A->B, older A settling last, logout, and re-login", async () => {
  const lookups = [];
  const fx = createOwnerFixture({
    resolveCredentials: () => {
      const d = createDeferred();
      lookups.push(d);
      return d.promise;
    },
  });
  await fx.binding.attach();

  // Start A (ticket 1), then B (ticket 2); settle B first, then A last.
  const pA = fx.owner.prepareRemoteCall();
  const pB = fx.owner.prepareRemoteCall();
  lookups[1].resolve(SYNTH_CREDS_B);
  const snapB = await pB;
  assert.equal(snapB.authGeneration, 1);
  assert.equal(snapB.transport.credentials.tenantURL, SYNTH_CREDS_B.tenantURL);

  lookups[0].resolve(SYNTH_CREDS_A);
  const snapAfterLateA = await pA;
  assert.equal(snapAfterLateA, snapB);
  assert.equal(fx.owner.getAuthGeneration(), 1);

  // Now switch cleanly from B -> A, verifying B's snapshot signal aborts.
  const pA2 = fx.owner.prepareRemoteCall();
  lookups[2].resolve(SYNTH_CREDS_A);
  const snapA2 = await pA2;
  assert.equal(snapB.signal.aborted, true);
  assert.equal(snapA2.authGeneration, 2);
  assert.equal(snapA2.transport.credentials.tenantURL, SYNTH_CREDS_A.tenantURL);

  // Older A lookup settling after logout does NOT restore A.
  const pOldA = fx.owner.prepareRemoteCall();
  const pLogout = fx.owner.prepareRemoteCall();
  lookups[4].reject(new Error("logged out"));
  await assert.rejects(pLogout, (err) => {
    assertEio(err);
    assert.ok(!err.message.includes(SYNTH_CREDS_A.accessToken));
    return true;
  });
  assert.equal(snapA2.signal.aborted, true);
  lookups[3].resolve(SYNTH_CREDS_A);
  await assert.rejects(pOldA, (err) => {
    assertEio(err);
    return true;
  });

  // Logout then login back to same account A works.
  const pRelogin = fx.owner.prepareRemoteCall();
  lookups[5].resolve(SYNTH_CREDS_A);
  const snapRelogin = await pRelogin;
  assert.equal(snapRelogin.signal.aborted, false);
  assert.ok(snapRelogin.authGeneration > snapA2.authGeneration);
  assert.equal(snapRelogin.transport.credentials.tenantURL, SYNTH_CREDS_A.tenantURL);
});

test("prepareRemoteCall: lifecycle rotation, epoch change, session_switch, and mid-lookup invalidation", async () => {
  let creds = SYNTH_CREDS_A;
  const fx = createOwnerFixture({ resolveCredentials: () => Promise.resolve(creds) });
  await fx.binding.attach();

  const snap1 = await fx.owner.prepareRemoteCall();
  assert.equal(snap1.sessionEpoch, 1);

  // Same account after lifecycle rotation with NO epoch change.
  fx.owner.rotateLifecycle();
  assert.equal(snap1.signal.aborted, true);
  const snap2 = await fx.owner.prepareRemoteCall();
  assert.equal(snap2.sessionEpoch, 1);
  assert.ok(snap2.authGeneration > snap1.authGeneration);
  assert.equal(snap2.signal.aborted, false);

  // Same account after epoch change with NO lifecycle rotation.
  fx.setEpoch(2);
  const snap3 = await fx.owner.prepareRemoteCall();
  assert.equal(snap2.signal.aborted, true);
  assert.equal(snap3.sessionEpoch, 2);
  assert.ok(snap3.authGeneration > snap2.authGeneration);

  // Same account after session_switch via refreshLease.
  fx.owner.refreshLease({
    agent: { kind: "main", id: "agent-main-1" },
    sessionManager: { getSessionId: () => "sess-main-1" },
  });
  fx.owner.refreshLease({
    agent: { kind: "main", id: "agent-main-1" },
    sessionManager: { getSessionId: () => "sess-main-2" },
  });
  assert.equal(snap3.signal.aborted, true);
  const snap4 = await fx.owner.prepareRemoteCall();
  assert.equal(snap4.signal.aborted, false);

  // Account switch A -> B aborts A's in-flight request snapshot signal.
  creds = SYNTH_CREDS_B;
  const snapB = await fx.owner.prepareRemoteCall();
  assert.equal(snap4.signal.aborted, true);
  assert.equal(snapB.transport.credentials.tenantURL, SYNTH_CREDS_B.tenantURL);

  // Lifecycle abort, epoch change, or disposal during a lookup gives EIO and builds no transport.
  const makeHeldFixture = () => {
    const held = createDeferred();
    const localFx = createOwnerFixture({ resolveCredentials: () => held.promise });
    return { held, localFx };
  };

  const cLifecycle = makeHeldFixture();
  await cLifecycle.localFx.binding.attach();
  const pLife = cLifecycle.localFx.owner.prepareRemoteCall();
  cLifecycle.localFx.owner.rotateLifecycle();
  await assert.rejects(pLife, (err) => {
    assertEio(err);
    return true;
  });
  cLifecycle.held.resolve(SYNTH_CREDS_A);
  await flushMicrotasks();
  assert.equal(cLifecycle.localFx.createdTransports.length, 0);

  const cEpoch = makeHeldFixture();
  await cEpoch.localFx.binding.attach();
  const pEp = cEpoch.localFx.owner.prepareRemoteCall();
  cEpoch.localFx.setEpoch(99);
  cEpoch.held.resolve(SYNTH_CREDS_A);
  await assert.rejects(pEp, (err) => {
    assertEio(err);
    return true;
  });
  assert.equal(cEpoch.localFx.createdTransports.length, 0);

  const cDispose = makeHeldFixture();
  await cDispose.localFx.binding.attach();
  const pDisp = cDispose.localFx.owner.prepareRemoteCall();
  cDispose.localFx.owner.disposeOwner();
  await assert.rejects(pDisp, (err) => {
    assertEio(err);
    return true;
  });
  cDispose.held.resolve(SYNTH_CREDS_A);
  await flushMicrotasks();
  assert.equal(cDispose.localFx.createdTransports.length, 0);
});

test("protocol-owner: in-flight A->B and logout reject non-aborted waiters with EIO and block later A requests", async () => {
  let creds = SYNTH_CREDS_A;
  let shouldLogout = false;
  let fetchCalls = 0;

  const fx = createOwnerFixture({
    resolveCredentials: () =>
      shouldLogout ? Promise.reject(new Error("logged out")) : Promise.resolve(creds),
    createTransport: ({ credentials, acquireAttempt }) =>
      createCosmosTransport({
        credentials,
        retryBaseDelayMs: 0,
        acquireAttempt,
        fetchImpl: async () => {
          fetchCalls += 1;
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        },
      }),
  });
  await fx.binding.attach();

  // 1. A->B where A's loader rejects with AbortError when its shared signal aborts.
  const snapA = await fx.owner.prepareRemoteCall();
  const heldAbort = createDeferred();
  let abortSharedSig;
  const callerAborted = new AbortController();
  const pNonAborted = fx.owner.indexCache.getOrLoad(
    "scope-ab",
    (sig) => {
      abortSharedSig = sig;
      sig.addEventListener(
        "abort",
        () => heldAbort.reject(new DOMException("Aborted", "AbortError")),
        { once: true },
      );
      return heldAbort.promise;
    },
    snapA,
  );
  const pCallerAborted = fx.owner.indexCache.getOrLoad(
    "scope-ab",
    () => heldAbort.promise,
    snapA,
    callerAborted.signal,
  );

  // Also hold a stale-resolving load (ignores signal) across the same A->B switch.
  const heldStale = createDeferred();
  const pStale = fx.owner.indexCache.getOrLoad("scope-stale", () => heldStale.promise, snapA);

  callerAborted.abort();
  await assert.rejects(pCallerAborted, (err) => err instanceof Error && err.name === "AbortError");

  creds = SYNTH_CREDS_B;
  const snapB = await fx.owner.prepareRemoteCall();
  assert.equal(snapA.signal.aborted, true);
  assert.equal(abortSharedSig.aborted, true);

  await assert.rejects(pNonAborted, (err) => {
    assertEio(err);
    return true;
  });
  heldStale.resolve("stale-from-a");
  await assert.rejects(pStale, (err) => {
    assertEio(err);
    return true;
  });
  assert.equal(
    fx.owner.indexCache.get("scope-stale", snapA.sessionEpoch, snapA.authGeneration),
    undefined,
  );
  assert.equal(
    fx.owner.indexCache.get("scope-stale", snapB.sessionEpoch, snapB.authGeneration),
    undefined,
  );

  // Subsequent request using overtaken snapA sends zero HTTP requests.
  const callsBeforeOvertaken = fetchCalls;
  await assert.rejects(
    snapA.transport.postJson("/cloud-agents/test", {}, { signal: snapA.signal, maxRetries: 1 }),
  );
  await assert.rejects(
    fx.owner.indexCache.getOrLoad(
      "scope-after-b",
      async () => {
        fetchCalls += 1;
        return "never";
      },
      snapA,
    ),
    (err) => {
      assertEio(err);
      return true;
    },
  );
  assert.equal(fetchCalls, callsBeforeOvertaken);

  // 2. B->logout while a load is in flight rejects non-aborted waiter with EIO and caches nothing.
  const heldLogout = createDeferred();
  let logoutSig;
  const pLogoutWait = fx.owner.renderedCache.getOrLoad(
    "doc-logout",
    (sig) => {
      logoutSig = sig;
      return heldLogout.promise;
    },
    snapB,
  );
  shouldLogout = true;
  await assert.rejects(fx.owner.prepareRemoteCall(), (err) => {
    assertEio(err);
    return true;
  });
  assert.equal(snapB.signal.aborted, true);
  assert.equal(logoutSig.aborted, true);
  heldLogout.resolve("stale-from-b");
  await assert.rejects(pLogoutWait, (err) => {
    assertEio(err);
    return true;
  });
  assert.equal(
    fx.owner.renderedCache.get("doc-logout", snapB.sessionEpoch, snapB.authGeneration),
    undefined,
  );

  // Subsequent transport request using logged-out snapB sends zero HTTP requests.
  await assert.rejects(
    snapB.transport.postJson("/cloud-agents/test", {}, { signal: snapB.signal, maxRetries: 1 }),
  );
  assert.equal(fetchCalls, callsBeforeOvertaken);
});

// ---------------------------------------------------------------------------
// Wave 1 Round 1 regression tests (N1-N9)
// ---------------------------------------------------------------------------

test("N1: dispose hook survives session switch and cleans up after suspend", async () => {
  const fx = createOwnerFixture();
  await fx.binding.attach();
  fx.owner.refreshLease({
    agent: { kind: "main", id: "agent-main-1" },
    sessionManager: fx.sessionManager,
  });

  fx.owner.authorizeCosmosProtocolCaller(fx.makeContext());
  const snap = await fx.owner.prepareRemoteCall();
  const prevGen = snap.authGeneration;
  fx.owner.renderedCache.set("doc", "v1", snap.sessionEpoch, prevGen);

  fx.owner.refreshLease(
    {
      agent: { kind: "main", id: "agent-main-1" },
      sessionManager: { getSessionId: () => "sess-main-2" },
    },
    { transition: true },
  );

  assert.ok(fx.owner.getAuthGeneration() > prevGen);
  assert.equal(snap.signal.aborted, true);
  assert.equal(fx.owner.renderedCache.size(), 0);
  assert.equal(fx.getDisposeCallbacks().length, 1);

  fx.tools.length = 0;
  const [disposeCb] = fx.getDisposeCallbacks();
  disposeCb();

  assert.equal(fx.owner.isDisposed(), true);
  assert.equal(fx.binding.getOwner("sess-main-2"), undefined);
  assert.equal(fx.fakeRouter.getUnregisterCalls(), 1);
});

test("N2: same-session transition aborts snapshot and rejects waiter with EIO", async () => {
  const fx = createOwnerFixture();
  await fx.binding.attach();
  const mainCtx = {
    agent: { kind: "main", id: "agent-main-1" },
    sessionManager: fx.sessionManager,
  };
  fx.owner.refreshLease(mainCtx);

  const snap1 = await fx.owner.prepareRemoteCall();
  const held = createDeferred();
  const pWait = fx.owner.indexCache.getOrLoad(
    "scope-t",
    (sig) => {
      sig.addEventListener("abort", () => held.reject(new DOMException("Aborted", "AbortError")), {
        once: true,
      });
      return held.promise;
    },
    snap1,
  );

  fx.owner.refreshLease(mainCtx, { transition: true });
  assert.equal(snap1.signal.aborted, true);
  await assert.rejects(pWait, (err) => {
    assertEio(err);
    return true;
  });

  const snap2 = await fx.owner.prepareRemoteCall();
  fx.owner.refreshLease(mainCtx);
  assert.equal(snap2.signal.aborted, false);
});

test("N3: expired cache entry is passed to loader for revalidation", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  t.after(() => t.mock.timers.reset());

  const fx = createOwnerFixture();
  await fx.binding.attach();
  const snap = await fx.owner.prepareRemoteCall();
  const first = { version: 1, sha256: "aaa" };
  const replacement = { version: 2, sha256: "bbb" };
  const seenExpired = [];
  let calls = 0;

  const r1 = await fx.owner.indexCache.getOrLoad(
    "kb",
    async (_sig, expired) => {
      calls += 1;
      seenExpired.push(expired);
      return first;
    },
    snap,
  );
  assert.equal(r1, first);
  assert.equal(seenExpired[0], undefined);

  t.mock.timers.tick(PROTOCOL_CACHE_TTL_MS);
  assert.equal(fx.owner.indexCache.get("kb", snap.sessionEpoch, snap.authGeneration), undefined);

  const r2 = await fx.owner.indexCache.getOrLoad(
    "kb",
    async (_sig, expired) => {
      calls += 1;
      seenExpired.push(expired);
      return expired ?? first;
    },
    snap,
  );
  assert.equal(r2, first);
  assert.equal(seenExpired[1], first);
  assert.equal(calls, 2);

  // Renewed entry hits cache without calling loader.
  const r3 = await fx.owner.indexCache.getOrLoad(
    "kb",
    async () => {
      calls += 1;
      return replacement;
    },
    snap,
  );
  assert.equal(r3, first);
  assert.equal(calls, 2);

  // Failed revalidation rejects and leaves get() undefined.
  t.mock.timers.tick(PROTOCOL_CACHE_TTL_MS);
  await assert.rejects(
    fx.owner.indexCache.getOrLoad(
      "kb",
      async (_sig, expired) => {
        seenExpired.push(expired);
        throw new Error("manifest failed");
      },
      snap,
    ),
    /manifest failed/,
  );
  assert.equal(seenExpired[2], first);
  assert.equal(fx.owner.indexCache.get("kb", snap.sessionEpoch, snap.authGeneration), undefined);

  // New object replaces the expired entry.
  const r4 = await fx.owner.indexCache.getOrLoad(
    "kb",
    async (_sig, expired) => {
      seenExpired.push(expired);
      return replacement;
    },
    snap,
  );
  assert.equal(r4, replacement);
  assert.equal(seenExpired[3], first);
  assert.equal(fx.owner.indexCache.get("kb", snap.sessionEpoch, snap.authGeneration), replacement);
});

test("N4: isolated single-field gate and completion denials register no dispose hook", async () => {
  const withValidFixture = async () => {
    const fx = createOwnerFixture();
    await fx.binding.attach();
    fx.owner.refreshLease({
      agent: { kind: "main", id: "agent-main-1" },
      sessionManager: fx.sessionManager,
    });
    return fx;
  };

  // advisor: true only (step 2)
  {
    const fx = await withValidFixture();
    assertEacces(() =>
      fx.owner.authorizeCosmosProtocolCaller(fx.makeContext({ session: { advisor: true } })),
    );
    assert.equal(fx.getDisposeCallbacks().length, 0);
  }

  // registry entry kind: "sub" with same session (step 7)
  {
    const fx = await withValidFixture();
    fx.registryMap.set("agent-main-1", { kind: "sub", session: fx.agentSession });
    assertEacces(() => fx.owner.authorizeCosmosProtocolCaller(fx.makeContext()));
    assert.equal(fx.getDisposeCallbacks().length, 0);
  }

  // ownerCtx kind: "sub" with matching IDs (step 8 + isCompletionAllowed)
  {
    const fx = await withValidFixture();
    fx.setOwnerCtx({
      agent: { kind: "sub", id: "agent-main-1" },
      sessionManager: fx.sessionManager,
    });
    assertEacces(() => fx.owner.authorizeCosmosProtocolCaller(fx.makeContext()));
    assert.equal(fx.owner.isCompletionAllowed({ sessionId: "sess-main-1" }), false);
    assert.equal(fx.getDisposeCallbacks().length, 0);
  }

  // isCompletionAllowed with unknown session ID
  {
    const fx = await withValidFixture();
    assert.equal(fx.owner.isCompletionAllowed({ sessionId: "sess-unknown" }), false);
  }

  // Malformed extensionRunner reaching step 8
  for (const runner of [undefined, {}, { getAllRegisteredTools: "nope" }]) {
    const fx = await withValidFixture();
    fx.agentSession.extensionRunner = runner;
    assertEacces(() => fx.owner.authorizeCosmosProtocolCaller(fx.makeContext()));
    assert.equal(fx.getDisposeCallbacks().length, 0);
  }
});

test("N5: credential token-only and tenant-only changes rotate snapshot", async () => {
  let creds = { accessToken: "synth-tok-1", tenantURL: "https://synth-1.augmentcode.com" };
  const fx = createOwnerFixture({ resolveCredentials: () => Promise.resolve(creds) });
  await fx.binding.attach();

  const snap1 = await fx.owner.prepareRemoteCall();
  assert.deepEqual(snap1.transport.credentials, creds);

  creds = { accessToken: "synth-tok-2", tenantURL: "https://synth-1.augmentcode.com" };
  const snap2 = await fx.owner.prepareRemoteCall();
  assert.equal(snap1.signal.aborted, true);
  assert.deepEqual(snap2.transport.credentials, creds);

  creds = { accessToken: "synth-tok-2", tenantURL: "https://synth-2.augmentcode.com" };
  const snap3 = await fx.owner.prepareRemoteCall();
  assert.equal(snap2.signal.aborted, true);
  assert.deepEqual(snap3.transport.credentials, creds);
});

test("N6: disposeOwner rejects queued attempt waiters with EIO", { timeout: 2_000 }, async () => {
  const fx = createOwnerFixture();
  await fx.binding.attach();
  const releases = [];
  for (let i = 0; i < MAX_PROTOCOL_CONCURRENCY; i++) {
    releases.push(await fx.owner.acquireAttempt());
  }
  const queued = fx.owner.acquireAttempt();
  fx.owner.disposeOwner();
  await assert.rejects(queued, (err) => {
    assertEio(err);
    return true;
  });
  for (const release of releases) release();
});

test(
  "N7: aborting queued real postJson rejects with AbortError and zero fetches",
  { timeout: 2_000 },
  async () => {
    const fx = createOwnerFixture();
    await fx.binding.attach();
    const releases = [];
    for (let i = 0; i < MAX_PROTOCOL_CONCURRENCY; i++) {
      releases.push(await fx.owner.acquireAttempt());
    }
    let fetchCalls = 0;
    const transport = createCosmosTransport({
      credentials: SYNTH_CREDS_A,
      retryBaseDelayMs: 0,
      acquireAttempt: fx.owner.acquireAttempt,
      fetchImpl: async () => {
        fetchCalls += 1;
        return new Response("{}", { status: 200 });
      },
    });
    const ac = new AbortController();
    const pending = transport.postJson(
      "/cloud-agents/test",
      {},
      { signal: ac.signal, maxRetries: 0 },
    );
    ac.abort();
    await assert.rejects(pending, (err) => err instanceof Error && err.name === "AbortError");
    for (const release of releases) release();
    await flushMicrotasks();
    assert.equal(fetchCalls, 0);
  },
);

test("N8: detaching binding A removes A's lease while B stays attached", async () => {
  const fakeRouter = createFakeRouter();
  const bindingA = createInternalUrlRouterBinding({ loader: async () => fakeRouter });
  const bindingB = createInternalUrlRouterBinding({ loader: async () => fakeRouter });
  assert.deepEqual(await bindingA.attach(), { status: "registered" });
  assert.deepEqual(await bindingB.attach(), { status: "joined" });

  bindingA.setOwner("sess-a", makeLease("A"));
  bindingA.detach();
  await assert.rejects(
    fakeRouter.getHandler().resolve(makeFakeUrl("cosmos://sessions"), { sessionId: "sess-a" }),
    (err) => err instanceof CosmosProtocolError && err.code === "EACCES",
  );
  bindingB.detach();
});

test("N9: queued postJson receives unaborted timeout signal after waiting past timeoutMs", async () => {
  const fx = createOwnerFixture();
  await fx.binding.attach();
  const releases = [];
  for (let i = 0; i < MAX_PROTOCOL_CONCURRENCY; i++) {
    releases.push(await fx.owner.acquireAttempt());
  }
  let recordedAborted;
  const transport = createCosmosTransport({
    credentials: SYNTH_CREDS_A,
    retryBaseDelayMs: 0,
    acquireAttempt: fx.owner.acquireAttempt,
    fetchImpl: async (_url, init) => {
      recordedAborted = init?.signal?.aborted;
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });

  const pending = transport.postJson("/cloud-agents/test", {}, { timeoutMs: 50, maxRetries: 0 });
  await new Promise((resolve) => setTimeout(resolve, 90));
  releases[0]();
  const res = await pending;
  assert.deepEqual(res, { ok: true });
  assert.equal(recordedAborted, false);
  for (const release of releases.slice(1)) release();
});

test("N11: refreshLease moves the lease on a switch and removes it for a non-main context", async () => {
  const handlers = makeLease("fx");
  const fx = createOwnerFixture({ handlers });
  await fx.binding.attach();
  const agent = { kind: "main", id: "agent-main-1" };
  fx.owner.refreshLease({ agent, sessionManager: fx.sessionManager });
  assert.equal(fx.binding.getOwner("sess-main-1"), handlers);

  const next = { getSessionId: () => "sess-main-2" };
  assert.equal(fx.owner.refreshLease({ agent, sessionManager: next }, { transition: true }), true);
  assert.equal(fx.binding.getOwner("sess-main-1"), undefined);
  assert.equal(fx.binding.getOwner("sess-main-2"), handlers);

  const sub = { agent: { kind: "sub", id: "agent-sub-1" }, sessionManager: next };
  assert.equal(fx.owner.refreshLease(sub), false);
  assert.equal(fx.binding.getOwner("sess-main-2"), undefined);
});

test("N12: a stale binding's detach keeps the lease that replaced its own", async () => {
  const fakeRouter = createFakeRouter();
  const bindingA = createInternalUrlRouterBinding({ loader: async () => fakeRouter });
  const bindingB = createInternalUrlRouterBinding({ loader: async () => fakeRouter });
  await bindingA.attach();
  await bindingB.attach();
  const leaseB = makeLease("B");
  bindingA.setOwner("sess-main-1", makeLease("A"));
  bindingB.setOwner("sess-main-1", leaseB);
  bindingA.detach();
  assert.equal(bindingB.getOwner("sess-main-1"), leaseB);
  bindingB.detach();
});

test("N13: unchanged credentials keep the snapshot, transport, caches and in-flight load", async () => {
  let lookups = 0;
  const fx = createOwnerFixture({
    resolveCredentials: async () => {
      lookups += 1;
      return { ...SYNTH_CREDS_A };
    },
  });
  await fx.binding.attach();
  const snap = await fx.owner.prepareRemoteCall();
  fx.owner.indexCache.set("idx", "iv", snap.sessionEpoch, snap.authGeneration);
  fx.owner.renderedCache.set("doc", "dv", snap.sessionEpoch, snap.authGeneration);
  const held = createDeferred();
  let loadSignal;
  const pending = fx.owner.indexCache.getOrLoad(
    "held",
    (signal) => {
      loadSignal = signal;
      return held.promise;
    },
    snap,
  );

  assert.equal(await fx.owner.prepareRemoteCall(), snap);
  assert.equal(lookups, 2);
  assert.equal(fx.createdTransports.length, 1);
  assert.equal(fx.owner.getAuthGeneration(), snap.authGeneration);
  assert.equal(snap.signal.aborted, false);
  assert.equal(loadSignal.aborted, false);
  assert.equal(fx.owner.indexCache.get("idx", snap.sessionEpoch, snap.authGeneration), "iv");
  assert.equal(fx.owner.renderedCache.get("doc", snap.sessionEpoch, snap.authGeneration), "dv");
  held.resolve("loaded");
  assert.equal(await pending, "loaded");
});

test("N14: a queued attempt over budget rejects with EIO", { timeout: 2_000 }, async () => {
  const fx = createOwnerFixture();
  for (let i = MAX_PROTOCOL_CONCURRENCY; i < MAX_PROTOCOL_HTTP_REQUESTS_PER_WINDOW; i++) {
    (await fx.owner.acquireAttempt())();
  }
  const releases = [];
  for (let i = 0; i < MAX_PROTOCOL_CONCURRENCY; i++) {
    releases.push(await fx.owner.acquireAttempt());
  }
  const queued = fx.owner.acquireAttempt();
  releases[0]();
  await assert.rejects(queued, (err) => {
    assertEio(err);
    return true;
  });
});

test("N15: releasing one slot twice admits only one waiter", { timeout: 2_000 }, async () => {
  const fx = createOwnerFixture();
  const releases = [];
  for (let i = 0; i < MAX_PROTOCOL_CONCURRENCY; i++) {
    releases.push(await fx.owner.acquireAttempt());
  }
  let admitted = 0;
  for (let i = 0; i < 2; i++) {
    void fx.owner.acquireAttempt().then(() => {
      admitted += 1;
    });
  }
  releases[0]();
  releases[0]();
  await flushMicrotasks();
  assert.equal(admitted, 1);
});

test("single-flight: a cancelled load that settles late keeps the load that replaced it", async () => {
  const fx = createOwnerFixture();
  await fx.binding.attach();
  const snap = await fx.owner.prepareRemoteCall();
  const loads = [];
  const load = (signal) => {
    const deferred = createDeferred();
    loads.push({ signal, deferred });
    return deferred.promise;
  };
  const cancelled = new AbortController();
  const first = fx.owner.indexCache.getOrLoad("scope", load, snap, cancelled.signal);
  cancelled.abort();
  await assert.rejects(first, { name: "AbortError" });

  const second = fx.owner.indexCache.getOrLoad("scope", load, snap);
  loads[0].deferred.reject(new Error("late"));
  await flushMicrotasks();
  const third = fx.owner.indexCache.getOrLoad("scope", load, snap);
  assert.equal(loads.length, 2);
  loads[1].deferred.resolve("fresh");
  assert.deepEqual(await Promise.all([second, third]), ["fresh", "fresh"]);
});
