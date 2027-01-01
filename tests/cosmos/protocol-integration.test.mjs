import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { createCosmosExtensionRuntime } from "../../cosmos/index.ts";
import { COSMOS_PROTOCOL_HANDLER_BRAND } from "../../cosmos/protocol-router-adapter.ts";
import {
  SYNTHETIC_CREDS,
  SYNTHETIC_IDS,
  makeFakeTransport,
  makeMockPi,
  makeSettings,
  makeSources,
} from "./helpers.mjs";

function makeFakeRouter() {
  let handler;
  let registerCount = 0;
  let unregisterCount = 0;
  const router = {
    register(next) {
      registerCount += 1;
      handler = next;
    },
    unregister(scheme) {
      if (scheme !== "cosmos" || handler === undefined) return false;
      unregisterCount += 1;
      handler = undefined;
      return true;
    },
    isBuiltin() {
      return false;
    },
    getHandler(scheme) {
      return scheme === "cosmos" ? handler : undefined;
    },
  };
  return {
    router,
    loader: async () => ({
      InternalUrlRouter: { instance: () => router },
    }),
    getHandler: () => handler,
    getRegisterCount: () => registerCount,
    getUnregisterCount: () => unregisterCount,
  };
}

function makeMainSessionHarness(mockPi, sessionId, agentId = "agent-main-1") {
  let disposed = false;
  const disposeCallbacks = [];
  const sessionManager = {
    getBranch: () => [],
    getSessionId: () => sessionId,
  };
  const agentSession = {
    extensionRunner: {
      getAllRegisteredTools: () =>
        [...mockPi.state.tools.values()].map((definition) => ({ definition })),
    },
  };
  const registry = new Map([[agentId, { kind: "main", session: agentSession }]]);
  const ctx = {
    hasUI: true,
    mode: "tui",
    cwd: "/tmp/synth-cwd",
    agent: { kind: "main", id: agentId },
    sessionManager,
    ui: {
      setStatus: () => {},
      notify: () => {},
      custom: async () => undefined,
    },
  };
  const resolveContext = {
    sessionId,
    cwd: ctx.cwd,
    agentRegistry: registry,
    session: {
      advisor: false,
      taskDepth: 0,
      tanFork: false,
      workPoolWorker: false,
      sessionManager,
      isDisposed: () => disposed,
      registerDisposeCallback: (cb) => {
        disposeCallbacks.push(cb);
        return () => {
          const idx = disposeCallbacks.indexOf(cb);
          if (idx !== -1) disposeCallbacks.splice(idx, 1);
        };
      },
      getSessionId: () => sessionId,
      getAgentId: () => agentId,
      getAgentSession: () => agentSession,
    },
  };
  return {
    ctx,
    resolveContext,
    disposeToolSession: () => {
      disposed = true;
      for (const cb of [...disposeCallbacks]) cb();
    },
  };
}

test("cosmos/protocol integration: full lifecycle, rotation, remote read with acquireAttempt, and last-binding-out unregister", async () => {
  const fakeRouter = makeFakeRouter();
  const mockA = makeMockPi(["read"]);
  const mockB = makeMockPi(["read"]);
  let acquireCalls = 0;
  let releaseCalls = 0;
  let credCalls = 0;

  const makeTransportWithGate = ({ acquireAttempt }) => {
    const fake = makeFakeTransport(async (endpoint, body, reqOpts) => {
      const release = await acquireAttempt(reqOpts?.signal);
      acquireCalls += 1;
      try {
        if (endpoint === "/cloud-agents/agents/get") {
          return {
            agent: {
              agent_id: body.agent_id,
              agent_name: "Synth Remote Session",
              status: "IDLE",
              expert_id: SYNTHETIC_IDS.expert,
              space_id: SYNTHETIC_IDS.space,
              execution_environment: "cloud VM",
              updated_at: "2026-12-31T12:00:00Z",
            },
          };
        }
        if (endpoint === "/cloud-agents/agents/get-messages") {
          return { messages: [] };
        }
        throw new Error(`Unexpected endpoint: ${endpoint}`);
      } finally {
        release();
        releaseCalls += 1;
      }
    });
    return fake.transport;
  };

  const rtA = createCosmosExtensionRuntime(mockA.pi, {
    loadSettings: () => ({ settings: makeSettings(), sources: makeSources() }),
    protocolRouterLoader: fakeRouter.loader,
    resolveCredentials: async () => {
      credCalls += 1;
      return SYNTHETIC_CREDS;
    },
    createProtocolTransport: makeTransportWithGate,
  });
  await rtA.protocolReady;

  const sharedHandler = fakeRouter.getHandler();
  assert.ok(sharedHandler, "expected handler to be registered");
  assert.ok(
    COSMOS_PROTOCOL_HANDLER_BRAND in sharedHandler,
    "registered handler must carry brand symbol",
  );
  assert.equal(fakeRouter.getRegisterCount(), 1);

  const sessionA1 = makeMainSessionHarness(mockA, "sess-a-1", "agent-a-1");
  await mockA.state.hooks.get("session_start")[0]({}, sessionA1.ctx);

  // Static root read succeeds with zero credential/transport calls.
  const rootRes = await sharedHandler.resolve(
    { href: "cosmos://", rawHref: "cosmos://" },
    sessionA1.resolveContext,
  );
  assert.equal(rootRes.isDirectory, true);
  assert.equal(credCalls, 0);

  // Remote single-resource read succeeds through injected credentials + acquireAttempt transport.
  const agentHref = `cosmos://sessions/${SYNTHETIC_IDS.agent}`;
  const agentRes = await sharedHandler.resolve(
    { href: agentHref, rawHref: agentHref },
    sessionA1.resolveContext,
  );
  assert.equal(agentRes.isDirectory, false);
  assert.match(agentRes.content, /Synth Remote Session/);
  assert.equal(credCalls, 1);
  assert.ok(acquireCalls >= 1, "expected acquireAttempt to guard HTTP calls");
  assert.equal(releaseCalls, acquireCalls, "every acquired slot must be released");

  // before_agent_start on the same session ID refreshes lease without rotating lifecycle signal.
  const beforeSig = rtA.getLifecycleSignal();
  await mockA.state.hooks.get("before_agent_start")[0]({}, sessionA1.ctx);
  assert.equal(beforeSig.aborted, false);
  assert.equal(rtA.getLifecycleSignal(), beforeSig);
  const attemptsBeforeRotation = acquireCalls;
  await sharedHandler.resolve({ href: agentHref, rawHref: agentHref }, sessionA1.resolveContext);
  assert.equal(
    acquireCalls,
    attemptsBeforeRotation,
    "unchanged session must serve the cached document",
  );

  // abortAndRotateLifecycle rotates the single shared signal and forces a fresh remote read.
  rtA.abortAndRotateLifecycle();
  assert.equal(beforeSig.aborted, true);
  assert.equal(rtA.getLifecycleSignal().aborted, false);
  await sharedHandler.resolve({ href: agentHref, rawHref: agentHref }, sessionA1.resolveContext);
  assert.ok(acquireCalls > attemptsBeforeRotation, "rotation must force a new remote read");

  // session_switch rotates lease, aborts previous lifecycle signal, and rejects old session ID.
  const sessionA2 = makeMainSessionHarness(mockA, "sess-a-2", "agent-a-2");
  const preSwitchSig = rtA.getLifecycleSignal();
  await mockA.state.hooks.get("session_switch")[0]({}, sessionA2.ctx);
  assert.equal(preSwitchSig.aborted, true);
  await assert.rejects(
    () =>
      sharedHandler.resolve({ href: "cosmos://", rawHref: "cosmos://" }, sessionA1.resolveContext),
    (err) => err?.code === "EACCES",
  );
  assert.deepEqual(await sharedHandler.complete("", sessionA1.resolveContext), []);
  assert.ok((await sharedHandler.complete("", sessionA2.resolveContext)).length > 0);
  const resA2 = await sharedHandler.resolve(
    { href: "cosmos://", rawHref: "cosmos://" },
    sessionA2.resolveContext,
  );
  assert.equal(resA2.isDirectory, true);

  // Join second runtime (simulating ?mtime= reload / sibling session).
  const rtB = createCosmosExtensionRuntime(mockB.pi, {
    loadSettings: () => ({ settings: makeSettings(), sources: makeSources() }),
    protocolRouterLoader: fakeRouter.loader,
    resolveCredentials: async () => SYNTHETIC_CREDS,
    createProtocolTransport: makeTransportWithGate,
  });
  await rtB.protocolReady;
  assert.equal(fakeRouter.getRegisterCount(), 1, "sibling runtime must join, not overwrite");
  assert.equal(fakeRouter.getHandler(), sharedHandler);

  const sessionB = makeMainSessionHarness(mockB, "sess-b-1", "agent-b-1");
  await mockB.state.hooks.get("session_start")[0]({}, sessionB.ctx);

  // Shutting down runtime A removes A's lease but keeps shared handler alive for runtime B.
  const sigA = rtA.getLifecycleSignal();
  mockA.state.hooks.get("session_shutdown")[0]({}, sessionA2.ctx);
  assert.equal(sigA.aborted, true);
  assert.equal(rtA.getLifecycleSignal().aborted, true);
  assert.equal(fakeRouter.getUnregisterCount(), 0);
  assert.equal(fakeRouter.getHandler(), sharedHandler);
  await assert.rejects(
    () =>
      sharedHandler.resolve({ href: "cosmos://", rawHref: "cosmos://" }, sessionA2.resolveContext),
    (err) => err?.code === "EACCES",
  );
  const resB = await sharedHandler.resolve(
    { href: "cosmos://", rawHref: "cosmos://" },
    sessionB.resolveContext,
  );
  assert.equal(resB.isDirectory, true);

  // ToolSession dispose callback also disposes owner and unifies runtime lifecycle signal.
  const sigB = rtB.getLifecycleSignal();
  sessionB.disposeToolSession();
  assert.equal(sigB.aborted, true);
  assert.equal(rtB.getLifecycleSignal().aborted, true);
  assert.equal(fakeRouter.getUnregisterCount(), 1);
  assert.equal(fakeRouter.getHandler(), undefined);
});

test("cosmos/protocol integration: session_shutdown before attach() settles prevents registration", async () => {
  const fakeRouter = makeFakeRouter();
  const { promise: loaderPromise, resolve: resolveLoader } = Promise.withResolvers();
  const mock = makeMockPi(["read"]);

  const rt = createCosmosExtensionRuntime(mock.pi, {
    loadSettings: () => ({ settings: makeSettings(), sources: makeSources() }),
    protocolRouterLoader: () => loaderPromise,
  });

  const sig = rt.getLifecycleSignal();
  mock.state.hooks.get("session_shutdown")[0]({}, makeMainSessionHarness(mock, "sess-early").ctx);
  assert.equal(sig.aborted, true);
  assert.equal(rt.getLifecycleSignal().aborted, true);

  resolveLoader({ InternalUrlRouter: { instance: () => fakeRouter.router } });
  await rt.protocolReady;

  assert.equal(fakeRouter.getRegisterCount(), 0);
  assert.equal(fakeRouter.getHandler(), undefined);
});

test("cosmos/protocol integration: unmocked Node dynamic import degrades cleanly without throwing", async () => {
  const mock = makeMockPi(["read"]);
  const rt = createCosmosExtensionRuntime(mock.pi, {
    loadSettings: () => ({ settings: makeSettings(), sources: makeSources() }),
  });
  await assert.doesNotReject(() => rt.protocolReady);
  const harness = makeMainSessionHarness(mock, "sess-degraded");
  await assert.doesNotReject(() => mock.state.hooks.get("session_start")[0]({}, harness.ctx));
  assert.doesNotThrow(() => mock.state.hooks.get("session_shutdown")[0]({}, harness.ctx));
});

test("cosmos/protocol integration: clickable cosmos:// links work when enableCosmosProtocol is false", async () => {
  const fakeRouter = makeFakeRouter();
  const mock = makeMockPi(["read"]);
  const transport = makeFakeTransport(async (endpoint, body) => {
    if (endpoint === "/cloud-agents/agents/get") {
      return {
        agent: {
          agent_id: body.agent_id,
          agent_name: "Link Inspector Session",
          status: "IDLE",
          expert_id: SYNTHETIC_IDS.expert,
          space_id: SYNTHETIC_IDS.space,
          execution_environment: "cloud VM",
          updated_at: "2026-12-31T12:00:00Z",
        },
      };
    }
    if (endpoint === "/cloud-agents/agents/get-messages") {
      return { messages: [] };
    }
    throw new Error(`Unexpected endpoint: ${endpoint}`);
  });

  const rt = createCosmosExtensionRuntime(mock.pi, {
    loadSettings: () => ({
      settings: makeSettings({ enableCosmosProtocol: false }),
      sources: makeSources(),
    }),
    protocolRouterLoader: fakeRouter.loader,
    transportFactory: transport.transportFactory,
  });
  await rt.protocolReady;

  const harness = makeMainSessionHarness(mock, "sess-links-only");
  const cardCalls = [];
  harness.ctx.ui.select = async (title, choices, opts) => {
    cardCalls.push({ title, choices, opts });
    return "Back";
  };
  await mock.state.hooks.get("session_start")[0]({}, harness.ctx);

  // Protocol reads must be denied when enableCosmosProtocol is false.
  await assert.rejects(
    () =>
      fakeRouter
        .getHandler()
        .resolve({ href: "cosmos://", rawHref: "cosmos://" }, harness.resolveContext),
    (err) => err?.code === "EACCES",
  );

  // Clickable cosmos:// link activation remains ungated by enableCosmosProtocol.
  const linkHook = mock.state.hooks.get("link_activate")[0];
  assert.equal(typeof linkHook, "function");
  await linkHook(
    { scheme: "cosmos", url: `cosmos://sessions/${SYNTHETIC_IDS.agent}` },
    harness.ctx,
  );
  assert.ok(transport.calls.some((call) => call.endpoint === "/cloud-agents/agents/get"));
  assert.equal(cardCalls.length, 1);
  assert.ok(
    JSON.stringify(cardCalls[0]).includes(SYNTHETIC_IDS.agent),
    "expected session link inspector detail card to include agent ID",
  );
});

test("cosmos/protocol integration: reserved registerLinkScheme error is caught without aborting startup", async () => {
  const fakeRouter = makeFakeRouter();
  const mock = makeMockPi(["read"]);
  const warnings = [];
  const origWarn = console.warn;
  console.warn = (...args) => warnings.push(args.join(" "));
  mock.pi.registerLinkScheme = () => {
    throw new Error('Link scheme "cosmos" is reserved');
  };

  try {
    const rt = createCosmosExtensionRuntime(mock.pi, {
      loadSettings: () => ({ settings: makeSettings(), sources: makeSources() }),
      protocolRouterLoader: fakeRouter.loader,
    });
    await rt.protocolReady;
    assert.ok(warnings.some((msg) => msg.includes("cosmos")));
    assert.ok(fakeRouter.getHandler(), "protocol handler must still attach");
    assert.equal(mock.state.commands.has("cosmos"), true);
    assert.ok(mock.state.tools.has("cosmos_list_sessions"));
  } finally {
    console.warn = origWarn;
  }
});

test("cosmos/protocol integration: before_agent_start with changed sessionId rotates unified lifecycle signal", async () => {
  const fakeRouter = makeFakeRouter();
  const mock = makeMockPi(["read"]);
  const rt = createCosmosExtensionRuntime(mock.pi, {
    loadSettings: () => ({ settings: makeSettings(), sources: makeSources() }),
    protocolRouterLoader: fakeRouter.loader,
  });
  await rt.protocolReady;

  const harness1 = makeMainSessionHarness(mock, "sess-1", "agent-1");
  const harness2 = makeMainSessionHarness(mock, "sess-2", "agent-2");
  await mock.state.hooks.get("session_start")[0]({}, harness1.ctx);
  const sig1 = rt.getLifecycleSignal();

  await mock.state.hooks.get("before_agent_start")[0]({}, harness2.ctx);
  assert.equal(sig1.aborted, true, "sessionId change on before_agent_start must abort old signal");
  assert.equal(rt.getLifecycleSignal().aborted, false);
  await assert.rejects(
    () =>
      fakeRouter
        .getHandler()
        .resolve({ href: "cosmos://", rawHref: "cosmos://" }, harness1.resolveContext),
    (err) => err?.code === "EACCES",
  );
  const res2 = await fakeRouter
    .getHandler()
    .resolve({ href: "cosmos://", rawHref: "cosmos://" }, harness2.resolveContext);
  assert.equal(res2.isDirectory, true);
});

test("cosmos/protocol integration: default wiring applies registry credentials, attempt limit, and request timeout", async () => {
  const fakeRouter = makeFakeRouter();
  const mock = makeMockPi(["read"]);
  const originalFetch = globalThis.fetch;
  const requests = new Set();
  let responseDelayMs = 5;
  let inFlight = 0;
  let peakInFlight = 0;
  globalThis.fetch = async (url, init) => {
    requests.add(`${new URL(url).origin} ${new Headers(init.headers).get("authorization")}`);
    inFlight += 1;
    peakInFlight = Math.max(peakInFlight, inFlight);
    try {
      await delay(responseDelayMs, undefined, { signal: init.signal });
      return String(url).endsWith("/get-messages")
        ? Response.json({ messages: [] })
        : Response.json({
            agent: {
              agent_id: JSON.parse(init.body).agent_id,
              agent_name: "Synth Wired Session",
              status: "IDLE",
            },
          });
    } finally {
      inFlight -= 1;
    }
  };
  try {
    const rt = createCosmosExtensionRuntime(mock.pi, {
      loadSettings: () => ({
        settings: makeSettings({ requestTimeoutMs: 100 }),
        sources: makeSources(),
      }),
      protocolRouterLoader: fakeRouter.loader,
    });
    await rt.protocolReady;
    const harness = makeMainSessionHarness(mock, "sess-wired");
    harness.ctx.modelRegistry = {
      authStorage: { keys: { get: async () => JSON.stringify(SYNTHETIC_CREDS) } },
    };
    await mock.state.hooks.get("session_start")[0]({}, harness.ctx);
    const read = (id) => {
      const href = `cosmos://sessions/${id}`;
      return fakeRouter.getHandler().resolve({ href, rawHref: href }, harness.resolveContext);
    };
    const results = await Promise.all(
      Array.from({ length: 8 }, (_, i) => read(`agent-wired-${i}`)),
    );
    for (const result of results) assert.match(result.content, /Synth Wired Session/);
    assert.equal(peakInFlight, 4);
    assert.deepEqual(
      [...requests],
      [`${SYNTHETIC_CREDS.tenantURL} Bearer ${SYNTHETIC_CREDS.accessToken}`],
    );
    // Each attempt must hit the configured 100 ms timeout before the 1 s response.
    responseDelayMs = 1_000;
    await assert.rejects(
      () => read("agent-wired-slow"),
      (err) => err?.code === "EIO",
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});
