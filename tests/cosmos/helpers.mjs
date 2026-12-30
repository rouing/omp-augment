import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { COSMOS_TOOL_TIERS } from "../../cosmos/guards.ts";
import { AttachedTurnLock } from "../../cosmos/turn-lock.ts";
import { COSMOS_SETTINGS_SCHEMA, DEFAULT_COSMOS_SETTINGS } from "../../cosmos/settings.ts";

function toolsForTier(tier) {
  return new Set(
    Object.entries(COSMOS_TOOL_TIERS)
      .filter(([, entryTier]) => entryTier === tier)
      .map(([name]) => name),
  );
}

export const READ_ONLY_COSMOS_TOOLS = toolsForTier("read");
export const STANDARD_MUTATING_COSMOS_TOOLS = toolsForTier("standard_mutating");
export const RESIDENT_LIFECYCLE_TOOLS = toolsForTier("resident_lifecycle");
export const DESTRUCTIVE_SESSION_TOOLS = toolsForTier("destructive_session");
export const MUTATING_COSMOS_TOOLS = new Set(
  Object.entries(COSMOS_TOOL_TIERS)
    .filter(([, entryTier]) => entryTier !== "read")
    .map(([name]) => name),
);
export const ALL_COSMOS_TOOLS = new Set(Object.keys(COSMOS_TOOL_TIERS));

// Strictly synthetic identifiers shared across Cosmos unit tests.
export const SYNTHETIC_TENANT = "https://tenant-one.augmentcode.com";
export const SYNTHETIC_TOKEN = "synth-token-0001";
export const SYNTHETIC_CREDS = Object.freeze({
  accessToken: SYNTHETIC_TOKEN,
  tenantURL: SYNTHETIC_TENANT,
});

export const SYNTHETIC_IDS = Object.freeze({
  space: "space-synth-01",
  expert: "expert-synth-01",
  agent: "agent-synth-01",
  resident: "resident-synth-01",
  pool: "pool-synth-01",
  daemon: "daemon-synth-01",
  user: "user-synth-01",
});

export function withTempDir(prefix, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

export function writeJson(filePath, value) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(value, null, 2), "utf8");
}

const DISALLOWED_JSON_LEAF_CTRL_RE = /(?![\n\t])[\p{Cc}\p{Cf}]/u;
const DISALLOWED_JSON_KEY_CTRL_RE = /[\p{Cc}\p{Cf}]/u;
const FORBIDDEN_UNTRUSTED_MARKERS = ["[END UNTRUSTED REMOTE DATA", "[UNTRUSTED REMOTE DATA]"];

export function collectJsonStrings(value) {
  const leaves = [];
  const keys = [];
  const walk = (node, currentPath) => {
    if (typeof node === "string") {
      leaves.push([currentPath, node]);
      return;
    }
    if (Array.isArray(node)) {
      for (const item of node) {
        walk(item, `${currentPath}[*]`);
      }
      return;
    }
    if (node !== null && typeof node === "object") {
      for (const [key, child] of Object.entries(node)) {
        keys.push(key);
        walk(child, currentPath ? `${currentPath}.${key}` : key);
      }
    }
  };
  walk(value, "");
  return { leaves, keys };
}

export function assertCleanJson(value, label) {
  const { leaves, keys } = collectJsonStrings(value);
  for (const key of keys) {
    assert.equal(
      DISALLOWED_JSON_KEY_CTRL_RE.test(key),
      false,
      `${label} key ${JSON.stringify(key)} leaked control/format character`,
    );
    for (const marker of FORBIDDEN_UNTRUSTED_MARKERS) {
      assert.equal(
        key.includes(marker),
        false,
        `${label} key ${JSON.stringify(key)} leaked raw marker ${JSON.stringify(marker)}`,
      );
    }
  }
  for (const [leafPath, text] of leaves) {
    assert.equal(
      DISALLOWED_JSON_LEAF_CTRL_RE.test(text),
      false,
      `${label} leaf ${leafPath || "<root>"} leaked disallowed control/format character: ${JSON.stringify(text.slice(0, 120))}`,
    );
    for (const marker of FORBIDDEN_UNTRUSTED_MARKERS) {
      assert.equal(
        text.includes(marker),
        false,
        `${label} leaf ${leafPath || "<root>"} leaked raw marker ${JSON.stringify(marker)}`,
      );
    }
  }
}

export function makeJsonResponse(body, status = 200) {
  return new Response(body === "" ? "" : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export function makeFakeTransport(routes, opts = {}) {
  const calls = [];
  const invoke = async (method, endpoint, body, reqOpts) => {
    const call = { method, endpoint, body, opts: reqOpts };
    calls.push(call);
    opts.onCall?.(call);
    if (method === "postRaw" && typeof opts.postRaw === "function") {
      return opts.postRaw(endpoint, body, reqOpts, call);
    }
    let result;
    if (typeof routes === "function") {
      result = await routes(endpoint, body, reqOpts, call);
    } else if (routes && typeof routes === "object" && Object.hasOwn(routes, endpoint)) {
      const entry = routes[endpoint];
      result = typeof entry === "function" ? await entry(body, reqOpts, call) : entry;
    } else {
      throw new Error(`Unmocked Cosmos endpoint: ${endpoint}`);
    }
    if (result instanceof Error) throw result;
    if (method === "postRaw") {
      if (result && typeof result === "object" && result.bytes instanceof Uint8Array) {
        return {
          status: typeof result.status === "number" ? result.status : 200,
          contentType:
            typeof result.contentType === "string"
              ? result.contentType
              : "application/octet-stream",
          bytes: result.bytes,
        };
      }
      if (result instanceof Response) {
        return {
          status: result.status,
          contentType: result.headers.get("content-type") ?? "",
          bytes: new Uint8Array(await result.arrayBuffer()),
        };
      }
      return {
        status: 200,
        contentType: "application/json",
        bytes: new TextEncoder().encode(
          typeof result === "string" ? result : JSON.stringify(result ?? {}),
        ),
      };
    }
    return result;
  };
  const transport = {
    tenantOrigin: opts.tenantOrigin ?? SYNTHETIC_TENANT,
    postJson: (endpoint, body, reqOpts) => invoke("postJson", endpoint, body, reqOpts),
    postUnknown: (endpoint, body, reqOpts) => invoke("postUnknown", endpoint, body, reqOpts),
    postRaw: (endpoint, body, reqOpts) => invoke("postRaw", endpoint, body, reqOpts),
  };
  return {
    transport,
    calls,
    transportFactory: async () => transport,
  };
}

export function makeSettings(overrides = {}) {
  return {
    ...DEFAULT_COSMOS_SETTINGS,
    pollIntervalSeconds: 1,
    pollTimeoutSeconds: 15,
    ...overrides,
  };
}

export function makeSources(defaultSource = "default") {
  return Object.fromEntries(Object.keys(COSMOS_SETTINGS_SCHEMA).map((k) => [k, defaultSource]));
}

const OPTIONAL_SCHEMA = Symbol("optional");

export function makeTypeBox() {
  return {
    Type: {
      Object: (props, opts) => {
        const required = Object.keys(props).filter((key) => !props[key]?.[OPTIONAL_SCHEMA]);
        return {
          type: "object",
          properties: props,
          ...(required.length > 0 ? { required } : {}),
          ...(opts ?? {}),
        };
      },
      String: (opts) => ({ type: "string", ...(opts ?? {}) }),
      Number: (opts) => ({ type: "number", ...(opts ?? {}) }),
      Integer: (opts) => ({ type: "integer", ...(opts ?? {}) }),
      Boolean: (opts) => ({ type: "boolean", ...(opts ?? {}) }),
      Null: (opts) => ({ type: "null", ...(opts ?? {}) }),
      Optional: (schema) => ({ ...schema, [OPTIONAL_SCHEMA]: true }),
      Nullable: (schema, opts) => ({ anyOf: [schema, { type: "null" }], ...(opts ?? {}) }),
      Union: (anyOf, opts) => ({ anyOf, ...(opts ?? {}) }),
      Literal: (value, opts) => ({ const: value, ...(opts ?? {}) }),
      Array: (items, opts) => ({ type: "array", items, ...(opts ?? {}) }),
      Record: (_key, value, opts) => ({
        type: "object",
        additionalProperties: value,
        ...(opts ?? {}),
      }),
    },
  };
}

export function makeMockPi(initialActive = ["read", "bash"]) {
  let activeTools = [...initialActive];
  const state = {
    label: undefined,
    sessionName: undefined,
    sessionNameCalls: [],
    tools: new Map(),
    commands: new Map(),
    hooks: new Map(),
    renderers: new Map(),
    entries: [],
    setActiveCalls: [],
  };
  const pi = {
    typebox: makeTypeBox(),
    setLabel: (label) => {
      state.label = label;
    },
    getSessionName: () => state.sessionName,
    setSessionName: async (name) => {
      state.sessionName = name;
      state.sessionNameCalls.push(name);
    },
    registerTool: (tool) => {
      state.tools.set(tool.name, tool);
    },
    registerCommand: (name, def) => {
      state.commands.set(name, def);
    },
    registerMessageRenderer: (customType, renderer) => {
      state.renderers.set(customType, renderer);
    },
    on: (event, handler) => {
      const list = state.hooks.get(event) ?? [];
      list.push(handler);
      state.hooks.set(event, list);
    },
    getActiveTools: () => [...activeTools],
    setActiveTools: (names) => {
      activeTools = [...names];
      state.setActiveCalls.push([...names]);
    },
    appendEntry: (customType, data) => {
      state.entries.push({ customType, data });
    },
  };
  return { pi, state, getActive: () => [...activeTools] };
}

export function makeTuiCtx(overrides = {}) {
  const { ui: uiOverrides, agent: agentOverrides, ...rest } = overrides;
  return {
    agent: { kind: "main", ...agentOverrides },
    hasUI: true,
    mode: "tui",
    ...rest,
    ui: {
      approve: async () => "once",
      notify: () => {},
      setStatus: () => {},
      ...uiOverrides,
    },
  };
}

export function makeRpcCtx(overrides = {}) {
  const { ui: uiOverrides, agent: agentOverrides, ...rest } = overrides;
  return {
    agent: { kind: "main", ...agentOverrides },
    hasUI: true,
    mode: "rpc",
    ...rest,
    ui: {
      approve: async () => "once",
      notify: () => {},
      setStatus: () => {},
      ...uiOverrides,
    },
  };
}

export function makeSubagentCtx(overrides = {}) {
  const { ui: uiOverrides, agent: agentOverrides, ...rest } = overrides;
  return {
    agent: { kind: "sub", id: "sub-synth-01", depth: 1, ...agentOverrides },
    hasUI: true,
    mode: "tui",
    ...rest,
    ui: {
      approve: async () => "once",
      notify: () => {},
      setStatus: () => {},
      ...uiOverrides,
    },
  };
}

export function makeToolsRuntime(overrides = {}) {
  const controller = new AbortController();
  const getAttachment = overrides.getAttachment ?? (() => null);
  const turnLock =
    overrides.turnLock ??
    new AttachedTurnLock({
      getAttachedAgentId: () => getAttachment()?.agentId ?? null,
    });
  return {
    getLifecycleSignal: () => controller.signal,
    turnLock,
    ...overrides,
  };
}

const GROWTH_SIZE_RATIO = 16;
const MAX_LINEAR_GROWTH = 4; // Midpoint (log scale) between linear (1) and quadratic (16).
const MIN_BATCH_CPU_MS = 10; // Keeps the 1 ms threadCpuUsage tick near 10% of a sample.
const MIN_ROUNDS = 3;
const MAX_ROUNDS = 9;

function threadCpuMs() {
  const { user, system } = process.threadCpuUsage();
  return (user + system) / 1000;
}

async function timeBatch(run, reps) {
  const start = threadCpuMs();
  for (let i = 0; i < reps; i += 1) await run();
  return threadCpuMs() - start;
}

/** Runs equal total input through both sizes: linear work gives ~1, quadratic gives ~16 or more. */
export async function assertLinearGrowth(label, makeRun, largeSize) {
  assert.equal(
    largeSize % GROWTH_SIZE_RATIO,
    0,
    `${label}: largeSize (${largeSize}) must be divisible by ${GROWTH_SIZE_RATIO}`,
  );
  const runSmall = makeRun(largeSize / GROWTH_SIZE_RATIO);
  const runLarge = makeRun(largeSize);
  await runSmall();
  await runLarge();
  let reps = 1;
  while (
    Math.min(await timeBatch(runLarge, reps), await timeBatch(runLarge, reps)) < MIN_BATCH_CPU_MS
  ) {
    reps *= 2;
  }
  let small = Infinity;
  let large = Infinity;
  let rounds = 0;
  do {
    small = Math.min(small, await timeBatch(runSmall, reps * GROWTH_SIZE_RATIO));
    large = Math.min(large, await timeBatch(runLarge, reps));
    rounds += 1;
  } while (rounds < MIN_ROUNDS || (large / small > MAX_LINEAR_GROWTH && rounds < MAX_ROUNDS));
  assert.ok(
    large / small <= MAX_LINEAR_GROWTH,
    `${label} scaled super-linearly: growth=${(large / small).toFixed(2)} (small=${small.toFixed(1)}ms, large=${large.toFixed(1)}ms CPU, ${rounds} rounds)`,
  );
}

/** Counts String.prototype.charCodeAt calls made by a synchronous function. */
export function countCharReads(run) {
  const original = String.prototype.charCodeAt;
  let reads = 0;
  String.prototype.charCodeAt = function countedCharCodeAt(index) {
    reads += 1;
    return original.call(this, index);
  };
  try {
    run();
  } finally {
    String.prototype.charCodeAt = original;
  }
  return reads;
}
