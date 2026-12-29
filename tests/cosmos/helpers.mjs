import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { COSMOS_TOOL_TIERS } from "../../cosmos/guards.ts";
import {
  COSMOS_SETTINGS_SCHEMA,
  DEFAULT_COSMOS_SETTINGS,
} from "../../cosmos/settings.ts";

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
          contentType: typeof result.contentType === "string" ? result.contentType : "application/octet-stream",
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
        bytes: new TextEncoder().encode(typeof result === "string" ? result : JSON.stringify(result ?? {})),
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
      Record: (_key, value, opts) => ({ type: "object", additionalProperties: value, ...(opts ?? {}) }),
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
    setLabel: (label) => { state.label = label; },
    getSessionName: () => state.sessionName,
    setSessionName: async (name) => {
      state.sessionName = name;
      state.sessionNameCalls.push(name);
    },
    registerTool: (tool) => { state.tools.set(tool.name, tool); },
    registerCommand: (name, def) => { state.commands.set(name, def); },
    registerMessageRenderer: (customType, renderer) => { state.renderers.set(customType, renderer); },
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
