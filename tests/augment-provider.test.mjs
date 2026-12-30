import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { registerHooks } from "node:module";
import { arch, platform, release, tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  AUGMENT_LOOPBACK_CLIENT_ID,
  AUGMENT_PASTE_CLIENT_ID,
  AUGMENT_USER_AGENT,
  MAX_PASTE_BYTES,
  buildAugmentUserAgent,
  computeCodeChallenge,
  createAuthorizationUrl,
  exchangeAuthorizationCode,
  generatePkcePair,
  parseAugmentAuth,
  runAugmentOAuthLogin,
  serializeAugmentAuth,
  validateTenantUrl,
} from "../shared/auth.ts";
import {
  DEFAULT_CONTEXT_WINDOW,
  DEFAULT_MAX_TOKENS,
  fetchAugmentModels,
  isDeprecatedInLA,
  parseModelRegistry,
  resolveLimits,
  resolveModelCost,
  resolveThinkingConfig,
} from "../provider/models.ts";
import {
  AugmentRequestError,
  IMAGE_VALIDATION_CACHE_LIMIT,
  MAX_IMAGE_BYTES,
  MAX_REQUEST_BYTES,
  OMP_ERROR_FLAG,
  SKIP_THOUGHT_SIGNATURE,
  buildChatStreamRequest,
  clearImageValidationCache,
  createErrorId,
  createToolCallIdNormalizer,
  getImageValidationCacheSnapshot,
  inspectImageDimensions,
  normalizeToolCallId,
  packThinkingSignature,
  sanitizeSurrogates,
  toUuidV5,
  unpackThinkingSignature,
  validateImageBlock,
} from "../provider/history.ts";
import { MAX_RETRY_AFTER_MS, parseRetryAfterMs } from "../shared/utils.ts";
import {
  classifyHttpFailure,
  mapStopReason,
  parseNdjsonStream,
  streamAugmentChat,
} from "../provider/stream.ts";

const SYNTHETIC_TENANT = "https://tenant-one.augmentcode.com";
const SYNTHETIC_TOKEN = "synth-access-token-123";

test("validateTenantUrl accepts valid subdomain and normalizes trailing slash and default port", () => {
  assert.equal(validateTenantUrl(SYNTHETIC_TENANT), SYNTHETIC_TENANT);
  assert.equal(validateTenantUrl(`${SYNTHETIC_TENANT}/`), SYNTHETIC_TENANT);
  assert.equal(validateTenantUrl(`${SYNTHETIC_TENANT}:443/`), SYNTHETIC_TENANT);
});

test("validateTenantUrl rejects insecure, credentialed, parameterized, subpath, and spoofed hosts", () => {
  const invalidUrls = [
    "",
    "not-a-url",
    "http://tenant-one.augmentcode.com",
    "https://user:pass@tenant-one.augmentcode.com",
    "https://tenant-one.augmentcode.com?foo=bar",
    "https://tenant-one.augmentcode.com?",
    "https://tenant-one.augmentcode.com#frag",
    "https://tenant-one.augmentcode.com#",
    "https://tenant-one.augmentcode.com/api",
    "https://tenant-one.augmentcode.com:8443",
    "https://evil-augmentcode.com",
    "https://augmentcode.com",
    "https://.augmentcode.com",
  ];
  for (const raw of invalidUrls) {
    assert.throws(() => validateTenantUrl(raw), `expected rejection for: ${raw}`);
  }
});

test("parseAugmentAuth and serializeAugmentAuth handle canonical JSON, alias, and invalid values", () => {
  const packed = serializeAugmentAuth({
    accessToken: SYNTHETIC_TOKEN,
    tenantURL: `${SYNTHETIC_TENANT}/`,
  });
  assert.equal(
    packed,
    JSON.stringify({ accessToken: SYNTHETIC_TOKEN, tenantURL: SYNTHETIC_TENANT }),
  );
  assert.deepEqual(parseAugmentAuth(packed), {
    accessToken: SYNTHETIC_TOKEN,
    tenantURL: SYNTHETIC_TENANT,
  });

  const aliasJson = JSON.stringify({
    accessToken: ` ${SYNTHETIC_TOKEN} `,
    tenantUrl: SYNTHETIC_TENANT,
  });
  assert.deepEqual(parseAugmentAuth(aliasJson), {
    accessToken: SYNTHETIC_TOKEN,
    tenantURL: SYNTHETIC_TENANT,
  });

  assert.equal(parseAugmentAuth(undefined), null);
  assert.equal(parseAugmentAuth("{bad-json"), null);
  assert.equal(
    parseAugmentAuth(JSON.stringify({ accessToken: "   ", tenantURL: SYNTHETIC_TENANT })),
    null,
  );
  assert.equal(
    parseAugmentAuth(
      JSON.stringify({ accessToken: SYNTHETIC_TOKEN, tenantURL: "https://evil-augmentcode.com" }),
    ),
    null,
  );
  assert.throws(() => serializeAugmentAuth({ accessToken: "", tenantURL: SYNTHETIC_TENANT }));
});

test("PKCE S256 challenge matches RFC 7636 vector and generatePkcePair is consistent", () => {
  assert.equal(
    computeCodeChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
  );
  const pair = generatePkcePair();
  assert.equal(computeCodeChallenge(pair.codeVerifier), pair.codeChallenge);
  assert.ok(pair.codeVerifier.length >= 43);
});

test("createAuthorizationUrl includes required params and optional redirect_uri", () => {
  const withoutRedirect = new URL(
    createAuthorizationUrl({
      codeChallenge: "chal",
      clientId: AUGMENT_PASTE_CLIENT_ID,
      state: "st",
    }),
  );
  assert.equal(
    withoutRedirect.origin + withoutRedirect.pathname,
    "https://auth.augmentcode.com/authorize",
  );
  assert.equal(withoutRedirect.searchParams.get("response_type"), "code");
  assert.equal(withoutRedirect.searchParams.get("code_challenge"), "chal");
  assert.equal(withoutRedirect.searchParams.get("client_id"), AUGMENT_PASTE_CLIENT_ID);
  assert.equal(withoutRedirect.searchParams.get("state"), "st");
  assert.equal(withoutRedirect.searchParams.get("prompt"), "login");
  assert.equal(withoutRedirect.searchParams.has("redirect_uri"), false);

  const withRedirect = new URL(
    createAuthorizationUrl({
      codeChallenge: "chal",
      clientId: AUGMENT_LOOPBACK_CLIENT_ID,
      state: "st",
      redirectUri: "http://127.0.0.1:12345/callback",
    }),
  );
  assert.equal(withRedirect.searchParams.get("redirect_uri"), "http://127.0.0.1:12345/callback");
});

test("exchangeAuthorizationCode sends redirect:error and returns access_token", async () => {
  let seenUrl = "";
  let seenInit;
  const token = await exchangeAuthorizationCode({
    tenantURL: `${SYNTHETIC_TENANT}/`,
    clientId: AUGMENT_PASTE_CLIENT_ID,
    codeVerifier: "verifier",
    redirectUri: "",
    code: "auth-code",
    fetchImpl: async (url, init) => {
      seenUrl = String(url);
      seenInit = init;
      return new Response(JSON.stringify({ access_token: SYNTHETIC_TOKEN }), { status: 200 });
    },
  });
  assert.equal(token, SYNTHETIC_TOKEN);
  assert.equal(seenUrl, `${SYNTHETIC_TENANT}/token`);
  assert.equal(seenInit.redirect, "error");
  assert.equal(seenInit.method, "POST");
  assert.ok(seenInit.headers["x-request-id"]);
  const body = JSON.parse(seenInit.body);
  assert.equal(body.grant_type, "authorization_code");
  assert.equal(body.client_id, AUGMENT_PASTE_CLIENT_ID);
  assert.equal(body.redirect_uri, "");
});

test("runAugmentOAuthLogin loopback mode succeeds, omits launchUrl, and closes server", async () => {
  let redirectUri = "";
  let exchangeBody;
  let redirectOption;

  const packed = await runAugmentOAuthLogin(
    {
      onAuth: (info) => {
        assert.equal("launchUrl" in info, false);
        const authUrl = new URL(info.url);
        assert.equal(authUrl.searchParams.get("client_id"), AUGMENT_LOOPBACK_CLIENT_ID);
        redirectUri = authUrl.searchParams.get("redirect_uri");
        const state = authUrl.searchParams.get("state");
        const cbUrl = new URL(redirectUri);
        cbUrl.searchParams.set("code", "loopback-code");
        cbUrl.searchParams.set("state", state);
        cbUrl.searchParams.set("tenant_url", SYNTHETIC_TENANT);
        void fetch(cbUrl);
      },
      onPrompt: async () => {
        throw new Error("onPrompt should not be called in loopback mode");
      },
    },
    {
      mode: "loopback",
      fetchImpl: async (_url, init) => {
        redirectOption = init.redirect;
        exchangeBody = JSON.parse(init.body);
        return new Response(JSON.stringify({ access_token: SYNTHETIC_TOKEN }), { status: 200 });
      },
    },
  );

  assert.equal(redirectOption, "error");
  assert.equal(exchangeBody.redirect_uri, redirectUri);
  assert.deepEqual(parseAugmentAuth(packed), {
    accessToken: SYNTHETIC_TOKEN,
    tenantURL: SYNTHETIC_TENANT,
  });
  await assert.rejects(() => fetch(redirectUri));
});

test("runAugmentOAuthLogin loopback mode rejects error query param when state matches", async () => {
  await assert.rejects(
    () =>
      runAugmentOAuthLogin(
        {
          onAuth: (info) => {
            const authUrl = new URL(info.url);
            const state = authUrl.searchParams.get("state");
            const cbUrl = new URL(authUrl.searchParams.get("redirect_uri"));
            cbUrl.searchParams.set("error", "access_denied");
            cbUrl.searchParams.set("error_description", "user cancelled");
            cbUrl.searchParams.set("state", state);
            void fetch(cbUrl);
          },
          onPrompt: async () => "",
        },
        { mode: "loopback" },
      ),
    /access_denied: user cancelled/,
  );
});

test("runAugmentOAuthLogin loopback mode ignores stray callbacks and malformed URLs until valid callback arrives", async () => {
  const statuses = [];
  /** @type {Promise<void> | undefined} */
  let clientDone;
  const packed = await runAugmentOAuthLogin(
    {
      onAuth: (info) => {
        const authUrl = new URL(info.url);
        const state = authUrl.searchParams.get("state");
        const redirectUri = authUrl.searchParams.get("redirect_uri");
        const port = Number(new URL(redirectUri).port);

        clientDone = (async () => {
          // Malformed URL triggering new URL("//", "http://127.0.0.1") failure
          const malformedStatus = await new Promise((resolve, reject) => {
            const req = http.request(
              { host: "127.0.0.1", port, path: "//", method: "GET" },
              (res) => {
                res.resume();
                res.on("end", () => resolve(res.statusCode));
              },
            );
            req.on("error", reject);
            req.end();
          });
          statuses.push(["malformed", malformedStatus]);

          const wrongStateUrl = new URL(redirectUri);
          wrongStateUrl.searchParams.set("code", "c");
          wrongStateUrl.searchParams.set("state", "wrong-state");
          wrongStateUrl.searchParams.set("tenant_url", SYNTHETIC_TENANT);
          const wrongStateRes = await fetch(wrongStateUrl);
          statuses.push(["wrong-state", wrongStateRes.status]);

          const strayErrorUrl = new URL(redirectUri);
          strayErrorUrl.searchParams.set("error", "access_denied");
          const strayErrorRes = await fetch(strayErrorUrl);
          statuses.push(["stray-error", strayErrorRes.status]);

          const validUrl = new URL(redirectUri);
          validUrl.searchParams.set("code", "good-code");
          validUrl.searchParams.set("state", state);
          validUrl.searchParams.set("tenant_url", SYNTHETIC_TENANT);
          const validRes = await fetch(validUrl);
          statuses.push(["valid", validRes.status]);
        })();
      },
      onPrompt: async () => "",
    },
    {
      mode: "loopback",
      fetchImpl: async () =>
        new Response(JSON.stringify({ access_token: SYNTHETIC_TOKEN }), { status: 200 }),
    },
  );
  await clientDone;

  assert.deepEqual(statuses, [
    ["malformed", 400],
    ["wrong-state", 400],
    ["stray-error", 400],
    ["valid", 200],
  ]);
  assert.deepEqual(parseAugmentAuth(packed), {
    accessToken: SYNTHETIC_TOKEN,
    tenantURL: SYNTHETIC_TENANT,
  });
});

test("runAugmentOAuthLogin paste mode omits secret, enforces size cap, surfaces error, and sends empty redirect_uri", async () => {
  let capturedState = "";
  let capturedPrompt;
  let capturedBody;

  const packed = await runAugmentOAuthLogin(
    {
      onAuth: (info) => {
        assert.equal("launchUrl" in info, false);
        const authUrl = new URL(info.url);
        assert.equal(authUrl.searchParams.get("client_id"), AUGMENT_PASTE_CLIENT_ID);
        capturedState = authUrl.searchParams.get("state");
      },
      onPrompt: async (prompt) => {
        capturedPrompt = prompt;
        return JSON.stringify({
          code: "paste-code",
          state: capturedState,
          tenant_url: SYNTHETIC_TENANT,
        });
      },
    },
    {
      mode: "paste",
      fetchImpl: async (_url, init) => {
        assert.equal(init.redirect, "error");
        capturedBody = JSON.parse(init.body);
        return new Response(JSON.stringify({ access_token: SYNTHETIC_TOKEN }), { status: 200 });
      },
    },
  );
  assert.equal("secret" in capturedPrompt, false);
  assert.equal(capturedBody.redirect_uri, "");
  assert.deepEqual(parseAugmentAuth(packed), {
    accessToken: SYNTHETIC_TOKEN,
    tenantURL: SYNTHETIC_TENANT,
  });

  await assert.rejects(
    () =>
      runAugmentOAuthLogin(
        {
          onAuth: () => {},
          onPrompt: async () => "x".repeat(MAX_PASTE_BYTES + 1),
        },
        { mode: "paste" },
      ),
    /exceeds 65536 bytes/,
  );

  await assert.rejects(
    () =>
      runAugmentOAuthLogin(
        {
          onAuth: () => {},
          onPrompt: async () =>
            JSON.stringify({ error: "invalid_grant", error_description: "expired" }),
        },
        { mode: "paste" },
      ),
    /invalid_grant: expired/,
  );

  await assert.rejects(
    () =>
      runAugmentOAuthLogin(
        {
          onAuth: () => {},
          onPrompt: async () =>
            JSON.stringify({
              code: "paste-code",
              state: "wrong-state",
              tenant_url: SYNTHETIC_TENANT,
            }),
        },
        { mode: "paste" },
      ),
    /state mismatch/i,
  );

  await assert.rejects(
    () =>
      runAugmentOAuthLogin(
        {
          onAuth: () => {},
          onPrompt: async () => "http://[bad/?code=SECRET_CODE_123",
        },
        { mode: "paste" },
      ),
    (err) => {
      assert.equal(err.message, "Augment OAuth paste input is not a valid callback URL");
      assert.equal(err.cause, undefined);
      assert.equal(err.message.includes("SECRET_CODE_123"), false);
      for (const key of Reflect.ownKeys(err)) {
        const value = err[key];
        assert.equal(
          String(value).includes("SECRET_CODE_123"),
          false,
          `property ${String(key)} leaked code`,
        );
      }
      return true;
    },
  );
});

test("isDeprecatedInLA respects America/Los_Angeles boundary and rejects invalid calendar dates", () => {
  assert.equal(isDeprecatedInLA("2026-06-15", new Date("2026-06-15T03:00:00Z")), false);
  assert.equal(isDeprecatedInLA("2026-06-15", new Date("2026-06-15T07:00:00Z")), true);
  assert.equal(isDeprecatedInLA("2026-02-30", new Date("2026-12-22T12:00:00Z")), false);
  assert.equal(isDeprecatedInLA("2026-13-01", new Date("2026-12-22T12:00:00Z")), false);
  assert.equal(isDeprecatedInLA(undefined, new Date("2026-12-22T12:00:00Z")), false);
});

test("resolveLimits and resolveThinkingConfig apply strict fallback and Effort intersection", () => {
  assert.deepEqual(resolveLimits({ maxContextTokens: 100_000, maxOutputTokens: 16_000 }), {
    contextWindow: 100_000,
    maxTokens: 16_000,
  });
  assert.deepEqual(resolveLimits({ maxContextTokens: 64_000, maxOutputTokens: 64_000 }), {
    contextWindow: DEFAULT_CONTEXT_WINDOW,
    maxTokens: DEFAULT_MAX_TOKENS,
  });
  assert.deepEqual(resolveLimits({ maxContextTokens: 100_000 }), {
    contextWindow: DEFAULT_CONTEXT_WINDOW,
    maxTokens: DEFAULT_MAX_TOKENS,
  });
  assert.deepEqual(resolveLimits({ maxContextTokens: 100_000.5, maxOutputTokens: 10_000 }), {
    contextWindow: DEFAULT_CONTEXT_WINDOW,
    maxTokens: DEFAULT_MAX_TOKENS,
  });
  assert.deepEqual(resolveLimits({ maxContextTokens: -100, maxOutputTokens: 10 }), {
    contextWindow: DEFAULT_CONTEXT_WINDOW,
    maxTokens: DEFAULT_MAX_TOKENS,
  });

  assert.deepEqual(resolveThinkingConfig(["high", "bogus", "low", "high"], "high"), {
    mode: "effort",
    efforts: ["low", "high"],
    defaultLevel: "high",
  });
  assert.deepEqual(resolveThinkingConfig(["medium", "max"], "bogus"), {
    mode: "effort",
    efforts: ["medium", "max"],
  });
  assert.equal(resolveThinkingConfig(["bogus", "unknown"], "bogus"), undefined);
});

test("parseModelRegistry filters disabled/deprecated models, tracks upgrades, and sorts by priority", () => {
  const raw = JSON.stringify({
    "z-model": {
      displayName: "Z Model",
      priority: 20,
      effortLevels: ["low", "invalid", "high"],
      defaultEffortLevel: "low",
      maxContextTokens: 300_000,
      maxOutputTokens: 32_000,
    },
    "a-model": {
      shortName: "A Model",
      priority: 10,
      effortLevels: ["unsupported"],
    },
    "disabled-model": {
      displayName: "Disabled",
      disabled: true,
      priority: 1,
    },
    "old-model": {
      displayName: "Old",
      deprecationDate: "2026-06-15",
      recommendedUpgradeModel: "z-model",
      priority: 2,
    },
  });

  const parsed = parseModelRegistry(raw, `${SYNTHETIC_TENANT}/`, new Date("2026-06-15T07:00:00Z"));
  assert.deepEqual(
    parsed.models.map((m) => m.id),
    ["a-model", "z-model"],
  );
  assert.equal(parsed.models[0].name, "A Model");
  assert.equal(parsed.models[0].reasoning, false);
  assert.equal(parsed.models[0].thinking, undefined);
  assert.equal(parsed.models[0].contextWindow, DEFAULT_CONTEXT_WINDOW);
  assert.equal(parsed.models[0].maxTokens, DEFAULT_MAX_TOKENS);
  assert.equal(parsed.models[1].baseUrl, SYNTHETIC_TENANT);
  assert.equal(parsed.models[1].reasoning, true);
  assert.deepEqual(parsed.models[1].thinking, {
    mode: "effort",
    efforts: ["low", "high"],
    defaultLevel: "low",
  });
  assert.equal(parsed.models[1].contextWindow, 300_000);
  assert.equal(parsed.models[1].maxTokens, 32_000);
  assert.deepEqual(parsed.upgrades, { "old-model": "z-model" });
});

test("resolveModelCost maps published Augment rates by id and displayName and returns fresh copies", () => {
  assert.deepEqual(resolveModelCost("claude-haiku-5-5"), {
    input: 0.1,
    output: 0.5,
    cacheRead: 0.01,
    cacheWrite: 0.125,
  });
  assert.deepEqual(resolveModelCost("claude-sonnet-5-6"), {
    input: 2,
    output: 10,
    cacheRead: 0.1,
    cacheWrite: 2.5,
  });
  assert.deepEqual(resolveModelCost("gpt-6-3-astra"), {
    input: 8,
    output: 40,
    cacheRead: 0.4,
    cacheWrite: 10,
  });
  assert.deepEqual(resolveModelCost("kimi-k3p1-pro"), {
    input: 2,
    output: 10,
    cacheRead: 0.2,
    cacheWrite: 2,
  });
  // Display-name fallback for renamed or aliased model IDs
  assert.deepEqual(resolveModelCost("custom-hydrogen-alias", "Gemini 4 Hydrogen"), {
    input: 1.5,
    output: 7.5,
    cacheRead: 0.075,
    cacheWrite: 1.5,
  });
  // Variable routed Prism and unknown models stay zero
  assert.deepEqual(resolveModelCost("butler_a", "Prism (Claude)"), {
    input: 0,
    output: 0,
    cacheRead: 0,
    cacheWrite: 0,
  });
  assert.deepEqual(resolveModelCost("unknown-model"), {
    input: 0,
    output: 0,
    cacheRead: 0,
    cacheWrite: 0,
  });

  // Mutating returned object must not affect subsequent lookups
  const first = resolveModelCost("gemini-helium");
  first.input = 999;
  assert.equal(resolveModelCost("gemini-helium").input, 1.5);

  const parsed = parseModelRegistry(
    {
      "claude-opus-5-6": { displayName: "Claude Opus 5.6", priority: 1 },
      butler_b: { displayName: "Prism (GPT)", priority: 2 },
    },
    SYNTHETIC_TENANT,
  );
  assert.deepEqual(parsed.models[0].cost, { input: 4, output: 20, cacheRead: 0.2, cacheWrite: 5 });
  assert.deepEqual(parsed.models[1].cost, { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 });
});

test("fetchAugmentModels sends redirect:error and bearer auth to /get-models", async () => {
  let seenUrl = "";
  let seenInit;
  const result = await fetchAugmentModels(
    { accessToken: SYNTHETIC_TOKEN, tenantURL: SYNTHETIC_TENANT },
    {
      requestSessionId: "session-uuid",
      fetchImpl: async (url, init) => {
        seenUrl = String(url);
        seenInit = init;
        return new Response(
          JSON.stringify({
            feature_flags: {
              model_info_registry: JSON.stringify({
                "claude-test": { displayName: "Claude Test", effortLevels: ["medium"] },
              }),
            },
          }),
          { status: 200 },
        );
      },
    },
  );
  assert.equal(seenUrl, `${SYNTHETIC_TENANT}/get-models`);
  assert.equal(seenInit.redirect, "error");
  assert.equal(seenInit.headers.Authorization, `Bearer ${SYNTHETIC_TOKEN}`);
  assert.equal(seenInit.headers["x-request-session-id"], "session-uuid");
  assert.equal(seenInit.body, "{}");
  assert.equal(result.models.length, 1);
  assert.equal(result.models[0].id, "claude-test");
});

test("fetchAugmentModels throws when model_info_registry is missing", async () => {
  await assert.rejects(
    () =>
      fetchAugmentModels(
        { accessToken: SYNTHETIC_TOKEN, tenantURL: SYNTHETIC_TENANT },
        {
          fetchImpl: async () =>
            new Response(JSON.stringify({ feature_flags: {} }), { status: 200 }),
        },
      ),
    /Augment \/get-models response is missing model_info_registry/,
  );
});

test("response.json non-SyntaxError is rethrown unchanged in /token and /get-models", async () => {
  const abortError = new DOMException("aborted", "AbortError");
  const fakeResponse = {
    ok: true,
    status: 200,
    json: async () => {
      throw abortError;
    },
  };

  await assert.rejects(
    () =>
      exchangeAuthorizationCode({
        tenantURL: SYNTHETIC_TENANT,
        clientId: AUGMENT_PASTE_CLIENT_ID,
        codeVerifier: "verifier",
        redirectUri: "",
        code: "auth-code",
        fetchImpl: async () => fakeResponse,
      }),
    (err) => err === abortError,
  );

  await assert.rejects(
    () =>
      fetchAugmentModels(
        { accessToken: SYNTHETIC_TOKEN, tenantURL: SYNTHETIC_TENANT },
        { fetchImpl: async () => fakeResponse },
      ),
    (err) => err === abortError,
  );
});

// ---- Wave 2 helpers ----

const BASE_MODEL = { id: "claude-test" };
const DEFAULT_CREDS = { accessToken: SYNTHETIC_TOKEN, tenantURL: SYNTHETIC_TENANT };
const SYNTHETIC_CONFIG = (overrides = {}) => {
  let seq = 0;
  return {
    toolSchemaConverter: (tool) => tool.parameters ?? { type: "object", properties: {} },
    idGenerator: () => `req-${++seq}`,
    ...overrides,
  };
};

function makePng(width, height) {
  const buf = Buffer.alloc(29);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  return buf;
}

function makeGif(width, height, version = "GIF89a") {
  const buf = Buffer.alloc(10);
  buf.write(version, 0, "ascii");
  buf.writeUInt16LE(width, 6);
  buf.writeUInt16LE(height, 8);
  return buf;
}

function makeJpeg(width, height) {
  const buf = Buffer.from([
    0xff,
    0xd8, // SOI
    0xff,
    0xd0, // RST0 (standalone)
    0xff,
    0xe0,
    0x00,
    0x04,
    0x00,
    0x00, // APP0
    0xff,
    0xc0,
    0x00,
    0x0b,
    0x08, // SOF0
    0x00,
    0x00, // height placeholder
    0x00,
    0x00, // width placeholder
    0x01,
    0x01,
    0x11,
    0x00,
  ]);
  buf.writeUInt16BE(height, 15);
  buf.writeUInt16BE(width, 17);
  return buf;
}

function makeWebpVp8x(width, height) {
  const buf = Buffer.alloc(30);
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(22, 4);
  buf.write("WEBP", 8, "ascii");
  buf.write("VP8X", 12, "ascii");
  buf.writeUInt32LE(10, 16);
  const w = width - 1;
  const h = height - 1;
  buf[24] = w & 0xff;
  buf[25] = (w >> 8) & 0xff;
  buf[26] = (w >> 16) & 0xff;
  buf[27] = h & 0xff;
  buf[28] = (h >> 8) & 0xff;
  buf[29] = (h >> 16) & 0xff;
  return buf;
}

function makeWebpVp8l(width, height) {
  const buf = Buffer.alloc(25);
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(17, 4);
  buf.write("WEBP", 8, "ascii");
  buf.write("VP8L", 12, "ascii");
  buf.writeUInt32LE(5, 16);
  buf[20] = 0x2f;
  const bits = ((width - 1) & 0x3fff) | (((height - 1) & 0x3fff) << 14);
  buf.writeUInt32LE(bits >>> 0, 21);
  return buf;
}

function makeWebpVp8(width, height) {
  const buf = Buffer.alloc(30);
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(22, 4);
  buf.write("WEBP", 8, "ascii");
  buf.write("VP8 ", 12, "ascii");
  buf.writeUInt32LE(10, 16);
  buf[20] = 0x00; // keyframe
  buf[23] = 0x9d;
  buf[24] = 0x01;
  buf[25] = 0x2a;
  buf.writeUInt16LE(width, 26);
  buf.writeUInt16LE(height, 28);
  return buf;
}

function makeStream(parts) {
  const encoder = new TextEncoder();
  return new ReadableStream({
    start(controller) {
      for (const part of parts) {
        const chunk = typeof part === "string" ? part : `${JSON.stringify(part)}\n`;
        controller.enqueue(encoder.encode(chunk));
      }
      controller.close();
    },
  });
}

function makeNdjsonResponse(parts, init = {}) {
  return new Response(makeStream(parts), {
    status: init.status ?? 200,
    headers: init.headers,
  });
}

const trackedSinks = [];

function makeSink() {
  const events = [];
  let terminalCount = 0;
  let endCount = 0;
  const sink = {
    events,
    get ended() {
      return endCount > 0;
    },
    get terminalCount() {
      return terminalCount;
    },
    get endCount() {
      return endCount;
    },
    push(event) {
      if (event.type === "done" || event.type === "error") {
        terminalCount += 1;
      }
      events.push(event);
    },
    end() {
      endCount += 1;
    },
  };
  trackedSinks.push(sink);
  return sink;
}

function assertSinkInvariant(sink) {
  assert.equal(sink.terminalCount, 1, `expected 1 terminal event, got ${sink.terminalCount}`);
  assert.equal(sink.endCount, 1, `expected 1 end() call, got ${sink.endCount}`);
}

test.afterEach(() => {
  const sinks = trackedSinks.splice(0);
  for (const sink of sinks) {
    assertSinkInvariant(sink);
  }
});

function makePayload(options = {}, context = { messages: [{ role: "user", content: "hi" }] }) {
  return buildChatStreamRequest(BASE_MODEL, context, options, SYNTHETIC_CONFIG());
}

function makeStreamParams(fetchImpl, overrides = {}) {
  let reqSeq = 0;
  let clock = 1000;
  const sink = overrides.sink ?? makeSink();
  return {
    sink,
    params: {
      creds: DEFAULT_CREDS,
      modelId: BASE_MODEL.id,
      payload: overrides.payload ?? makePayload(),
      sink,
      requestSessionId: "sess-1",
      fetchImpl,
      sleepImpl: async () => {},
      requestIdGenerator: overrides.requestIdGenerator ?? (() => `req-${++reqSeq}`),
      now:
        overrides.now ??
        (() => {
          clock += 5;
          return clock;
        }),
      ...overrides,
    },
  };
}

// ---- auth.ts User-Agent ----

test("buildAugmentUserAgent and AUGMENT_USER_AGENT match Auggie CLI format", () => {
  const expected = `augment.cli/1.3.0/cli (${platform()}; ${arch()}; ${release()}; node ${process.versions.node})`;
  assert.equal(buildAugmentUserAgent(), expected);
  assert.equal(AUGMENT_USER_AGENT, expected);
  assert.ok(AUGMENT_USER_AGENT.startsWith("augment.cli/1.3.0/cli"));
});

// ---- history.ts ----

test("createErrorId always sets Class flag including zero args and high-bit PayloadRejected", () => {
  assert.equal(createErrorId(), OMP_ERROR_FLAG.Class);
  const high = createErrorId(OMP_ERROR_FLAG.PayloadRejected);
  assert.notEqual(high & OMP_ERROR_FLAG.Class, 0);
  assert.notEqual(high & OMP_ERROR_FLAG.PayloadRejected, 0);
  assert.equal(high >>> 0, (OMP_ERROR_FLAG.Class | OMP_ERROR_FLAG.PayloadRejected) >>> 0);
});

test("buildChatStreamRequest serializes injected toolSchemaConverter with tool_safety 0 and sanitizes lone surrogates", () => {
  const calls = [];
  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [{ role: "user", content: "use tool" }],
      tools: [{ name: "echo", description: "Echo", parameters: { description: "bad\uD800key" } }],
    },
    {},
    SYNTHETIC_CONFIG({
      toolSchemaConverter: (tool) => {
        calls.push(tool.name);
        return {
          type: "object",
          properties: { msg: { type: "string", title: "hi\uD800there\uDC00!" } },
        };
      },
    }),
  );
  assert.deepEqual(calls, ["echo"]);
  assert.equal(built.request.tool_definitions.length, 1);
  const def = built.request.tool_definitions[0];
  assert.equal(def.tool_safety, 0);
  assert.equal(
    def.input_schema_json,
    JSON.stringify({
      type: "object",
      properties: { msg: { type: "string", title: "hi\uFFFDthere\uFFFD!" } },
    }),
  );
});

test("systemPrompt array joins into user_guidelines with no brace escaping and no system_prompt fields", () => {
  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      systemPrompt: ["Use {curly_braces}", 'Return {"json": true}'],
      messages: [{ role: "user", content: "ok" }],
    },
    {},
    SYNTHETIC_CONFIG(),
  );
  assert.equal(built.request.user_guidelines, 'Use {curly_braces}\n\nReturn {"json": true}');
  assert.equal("system_prompt" in built.request, false);
  assert.equal("system_prompt_append" in built.request, false);
});

test("developer messages map string and content-block arrays (text + valid image)", () => {
  const pngB64 = makePng(10, 20).toString("base64");
  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [
        { role: "developer", content: "dev text" },
        {
          role: "developer",
          content: [
            { type: "text", text: "block text" },
            { type: "image", data: pngB64, mimeType: "image/png" },
          ],
        },
        { role: "user", content: "final" },
      ],
    },
    {},
    SYNTHETIC_CONFIG(),
  );
  assert.equal(built.request.message, "dev text\n\nblock text\n\nfinal");
  assert.equal(built.request.nodes.length, 1);
  assert.equal(built.request.nodes[0].type, 2);
  assert.deepEqual(built.request.nodes[0].image_node, { image_data: pngB64, format: 1 });
});

test("tool-call ID normalization preserves valid IDs, resolves collisions/special/over-length, and pairs OpenAI Responses IDs by prefix", () => {
  const used = new Set();
  assert.equal(normalizeToolCallId("valid_id-09", used), "valid_id-09");
  const dup = normalizeToolCallId("valid_id-09", used);
  assert.match(dup, /^[a-zA-Z0-9_-]{1,64}$/);
  assert.notEqual(dup, "valid_id-09");
  assert.equal(normalizeToolCallId("valid_id-09", new Set(["valid_id-09"])), dup);

  const over = "a".repeat(90);
  const normOver = normalizeToolCallId(over);
  assert.match(normOver, /^[a-zA-Z0-9_-]{1,64}$/);
  assert.equal(normOver, normalizeToolCallId(over));

  const special = normalizeToolCallId("call:foo/bar baz!");
  assert.match(special, /^[a-zA-Z0-9_-]{1,64}$/);
  assert.equal(special, normalizeToolCallId("call:foo/bar baz!"));

  for (const api of ["openai-responses", "openai-codex-responses", "azure-openai-responses"]) {
    const norm = createToolCallIdNormalizer();
    const id = norm.registerToolCall("call_123|fc_first_half", api);
    assert.equal(id, "call_123");
    assert.equal(norm.resolveToolResult("call_123|fc_different_half"), "call_123");
  }
});

test("R-3 skips stopReason error assistant turns and drops matching placeholder toolResult", () => {
  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [
        { role: "user", content: "hi" },
        {
          role: "assistant",
          api: "openai-responses",
          stopReason: "error",
          content: [
            { type: "text", text: "broken" },
            { type: "toolCall", id: "call_err|item_1", name: "run", arguments: {} },
          ],
        },
        {
          role: "toolResult",
          toolCallId: "call_err|item_2",
          content: "error placeholder",
          isError: true,
        },
        { role: "user", content: "retry" },
      ],
    },
    {},
    SYNTHETIC_CONFIG(),
  );
  assert.equal(built.request.chat_history.length, 0);
  assert.equal(built.request.nodes.length, 0);
  assert.equal(built.request.message, "hi\n\nretry");
});

test("R-4 strips toolCall on aborted turns, drops placeholder toolResult, and preserves pending TOOL_RESULT nodes", () => {
  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [
        { role: "user", content: "step 1" },
        {
          role: "assistant",
          stopReason: "toolUse",
          content: [{ type: "toolCall", id: "call_ok", name: "read", arguments: { path: "a" } }],
        },
        { role: "toolResult", toolCallId: "call_ok", content: "file body" },
        { role: "assistant", stopReason: "aborted", content: [] },
      ],
    },
    {},
    SYNTHETIC_CONFIG(),
  );
  assert.equal(built.request.chat_history.length, 1);
  assert.equal(built.request.nodes.length, 1);
  assert.equal(built.request.nodes[0].type, 1);
  assert.equal(built.request.nodes[0].tool_result_node.tool_use_id, "call_ok");
  assert.equal(built.request.nodes[0].tool_result_node.content, "file body");

  const withPartial = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [
        { role: "user", content: "go" },
        {
          role: "assistant",
          stopReason: "aborted",
          content: [
            { type: "text", text: "partial answer" },
            { type: "toolCall", id: "call_abort", name: "write", arguments: {} },
          ],
        },
        {
          role: "toolResult",
          toolCallId: "call_abort",
          content: "aborted placeholder",
          isError: true,
        },
        { role: "user", content: "continue" },
      ],
    },
    {},
    SYNTHETIC_CONFIG(),
  );
  assert.equal(withPartial.request.chat_history.length, 1);
  assert.equal(withPartial.request.chat_history[0].response_text, "partial answer");
  assert.equal(
    withPartial.request.chat_history[0].response_nodes.some((n) => n.type === 5),
    false,
  );
  assert.equal(withPartial.request.nodes.length, 0);

  for (const tc of [
    { name: "thinking only", content: [{ type: "thinking", thinking: "partial thought" }] },
    {
      name: "thinking + toolCall",
      content: [
        { type: "thinking", thinking: "partial thought" },
        { type: "toolCall", id: "call_abort_2", name: "write", arguments: {} },
      ],
    },
  ]) {
    const abortedWithThinking = buildChatStreamRequest(
      BASE_MODEL,
      {
        messages: [
          { role: "user", content: "step 1" },
          {
            role: "assistant",
            stopReason: "toolUse",
            content: [{ type: "toolCall", id: "call_ok", name: "read", arguments: { path: "a" } }],
          },
          { role: "toolResult", toolCallId: "call_ok", content: "file body" },
          { role: "assistant", stopReason: "aborted", content: tc.content },
        ],
      },
      {},
      SYNTHETIC_CONFIG(),
    );
    assert.equal(abortedWithThinking.request.chat_history.length, 1, tc.name);
    assert.equal(abortedWithThinking.request.nodes.length, 1, tc.name);
    assert.equal(abortedWithThinking.request.nodes[0].type, 1, tc.name);
    assert.equal(
      abortedWithThinking.request.nodes[0].tool_result_node.tool_use_id,
      "call_ok",
      tc.name,
    );
    assert.equal(
      abortedWithThinking.request.nodes[0].tool_result_node.content,
      "file body",
      tc.name,
    );
  }
});

test("reused tool-call ID in error or aborted turn does not shadow unanswered turn-1 call", () => {
  for (const stopReason of ["error", "aborted"]) {
    const placeholder = `${stopReason} placeholder`;
    const built = buildChatStreamRequest(
      BASE_MODEL,
      {
        messages: [
          { role: "user", content: "turn 1" },
          {
            role: "assistant",
            stopReason: "toolUse",
            content: [{ type: "toolCall", id: "c1", name: "run", arguments: {} }],
          },
          {
            role: "assistant",
            stopReason,
            content: [{ type: "toolCall", id: "c1", name: "run", arguments: {} }],
          },
          { role: "toolResult", toolCallId: "c1", content: placeholder, isError: true },
        ],
      },
      {},
      SYNTHETIC_CONFIG(),
    );
    assert.equal(built.request.chat_history.length, 1, stopReason);
    assert.equal(built.request.nodes.length, 1, stopReason);
    const resultNode = built.request.nodes[0].tool_result_node;
    assert.equal(resultNode.tool_use_id, "c1", stopReason);
    assert.equal(resultNode.is_error, true, stopReason);
    assert.equal(resultNode.content, "[Tool execution was interrupted or unavailable]", stopReason);
    assert.notEqual(resultNode.content, placeholder, stopReason);
  }
});

test("injects synthetic error TOOL_RESULT into exchange i+1 and into top-level nodes for last exchange", () => {
  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [
        { role: "user", content: "first" },
        {
          role: "assistant",
          stopReason: "toolUse",
          content: [{ type: "toolCall", id: "open_1", name: "t1", arguments: {} }],
        },
        { role: "user", content: "second" },
        {
          role: "assistant",
          stopReason: "toolUse",
          content: [{ type: "toolCall", id: "open_2", name: "t2", arguments: {} }],
        },
        { role: "user", content: "third" },
      ],
    },
    {},
    SYNTHETIC_CONFIG(),
  );
  assert.equal(built.request.chat_history.length, 2);
  const midNodes = built.request.chat_history[1].request_nodes;
  assert.equal(midNodes.length, 1);
  assert.equal(midNodes[0].type, 1);
  assert.equal(midNodes[0].tool_result_node.tool_use_id, "open_1");
  assert.equal(midNodes[0].tool_result_node.is_error, true);

  const topNodes = built.request.nodes;
  assert.equal(topNodes.length, 1);
  assert.equal(topNodes[0].type, 1);
  assert.equal(topNodes[0].tool_result_node.tool_use_id, "open_2");
  assert.equal(topNodes[0].tool_result_node.is_error, true);
});

test("thinking signatures strip cross-provider/redactedThinking and round-trip Augment {v:1,p,s} envelope", () => {
  const packed = packThinkingSignature("anthropic", "enc-blob");
  assert.deepEqual(unpackThinkingSignature(packed), {
    provider: "anthropic",
    encryptedContent: "enc-blob",
  });
  assert.equal(unpackThinkingSignature("foreign-sig"), null);
  assert.equal(unpackThinkingSignature(JSON.stringify({ v: 2, p: "anthropic", s: "x" })), null);

  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [
        { role: "user", content: "q1" },
        {
          role: "assistant",
          provider: "anthropic",
          api: "anthropic-messages",
          content: [
            { type: "redactedThinking", data: "secret" },
            { type: "thinking", thinking: "foreign", thinkingSignature: packed },
            { type: "text", text: "a1" },
          ],
        },
        { role: "user", content: "q2" },
        {
          role: "assistant",
          provider: "augment",
          api: "augment-chat-stream",
          content: [
            { type: "thinking", thinking: "", thinkingSignature: packed },
            { type: "thinking", thinking: "visible", thinkingSignature: packed },
            { type: "text", text: "a2" },
          ],
        },
        { role: "user", content: "q3" },
      ],
    },
    {},
    SYNTHETIC_CONFIG(),
  );

  const foreignNodes = built.request.chat_history[0].response_nodes;
  assert.equal(foreignNodes.length, 2);
  assert.equal(foreignNodes[0].type, 8);
  assert.equal(foreignNodes[0].thinking.encrypted_content, undefined);
  assert.equal(foreignNodes[0].thinking.content, "foreign");
  assert.equal(foreignNodes[0].thinking.summary, "foreign");

  const augNodes = built.request.chat_history[1].response_nodes;
  assert.equal(augNodes[0].type, 8);
  assert.equal(augNodes[0].thinking.content, "");
  assert.equal("summary" in augNodes[0].thinking, false);
  assert.equal(augNodes[0].thinking.encrypted_content, "enc-blob");
  assert.deepEqual(augNodes[0].metadata, { provider: "anthropic" });

  assert.equal(augNodes[1].type, 8);
  assert.equal(augNodes[1].thinking.content, "visible");
  assert.equal(augNodes[1].thinking.summary, "visible");
  assert.equal(augNodes[1].thinking.encrypted_content, "enc-blob");
});

test("TOOL_USE replay preserves google_ts and falls back to skip_thought_signature_validator", () => {
  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [
        { role: "user", content: "call" },
        {
          role: "assistant",
          provider: "augment",
          api: "augment-chat-stream",
          content: [
            { type: "toolCall", id: "t1", name: "a", arguments: {}, thoughtSignature: "real-sig" },
            { type: "toolCall", id: "t2", name: "b", arguments: {} },
          ],
        },
        { role: "toolResult", toolCallId: "t1", content: "ok" },
        { role: "toolResult", toolCallId: "t2", content: "ok" },
        { role: "user", content: "foreign" },
        {
          role: "assistant",
          provider: "google",
          content: [
            { type: "toolCall", id: "t3", name: "c", arguments: {}, thoughtSignature: "FOREIGN" },
          ],
        },
        { role: "toolResult", toolCallId: "t3", content: "ok" },
      ],
    },
    {},
    SYNTHETIC_CONFIG(),
  );
  const resp = built.request.chat_history[0].response_nodes;
  assert.equal(resp[0].metadata.google_ts, "real-sig");
  assert.equal(resp[1].metadata.google_ts, SKIP_THOUGHT_SIGNATURE);
  const foreignResp = built.request.chat_history[1].response_nodes;
  assert.equal(foreignResp[0].metadata.google_ts, SKIP_THOUGHT_SIGNATURE);
});

test("sanitizeSurrogates replaces lone surrogates across text, tool args, schemas, and history while preserving emoji pairs", () => {
  assert.equal(sanitizeSurrogates("ok 😀 \uD800 mid \uDC00 end"), "ok 😀 \uFFFD mid \uFFFD end");
  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [
        { role: "user", content: "hi \uD800 😀" },
        {
          role: "assistant",
          content: [
            { type: "text", text: "hist \uDC00" },
            { type: "toolCall", id: "c1", name: "t", arguments: { a: "arg \uD800" } },
          ],
        },
        { role: "toolResult", toolCallId: "c1", content: "res \uDC00" },
        { role: "user", content: "next \uD800" },
      ],
      tools: [{ name: "t", description: "desc", parameters: { note: "schema \uD800" } }],
    },
    {},
    SYNTHETIC_CONFIG(),
  );
  assert.doesNotMatch(built.bodyJson, /\\ud[89a-f][0-9a-f]{2}/i);
  const parsed = JSON.parse(built.bodyJson);
  assert.equal(parsed.message.isWellFormed(), true);
  assert.ok(built.bodyJson.includes("😀"));
  assert.ok(built.request.tool_definitions[0].input_schema_json.includes("schema \uFFFD"));
  assert.ok(
    built.request.chat_history[0].response_nodes[1].tool_use.input_json.includes("arg \uFFFD"),
  );
});

test("sanitizeSurrogates replaces lone surrogates in tool-call argument object keys", () => {
  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [
        { role: "user", content: "call" },
        {
          role: "assistant",
          content: [{ type: "toolCall", id: "c1", name: "t", arguments: { ["k\uD800"]: 1 } }],
        },
        { role: "toolResult", toolCallId: "c1", content: "ok" },
      ],
    },
    {},
    SYNTHETIC_CONFIG(),
  );
  assert.doesNotMatch(built.bodyJson, /\\ud[89a-f][0-9a-f]{2}/i);
  const inputJson = built.request.chat_history[0].response_nodes[0].tool_use.input_json;
  assert.doesNotMatch(inputJson, /\\ud[89a-f][0-9a-f]{2}/i);
  const parsedArgs = JSON.parse(inputJson);
  for (const key of Object.keys(parsedArgs)) {
    assert.equal(key.isWellFormed(), true);
  }
  assert.deepEqual(parsedArgs, { "k\uFFFD": 1 });
});

test("malformed-key sanitization keeps an own __proto__ argument", () => {
  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [
        { role: "user", content: "call" },
        {
          role: "assistant",
          content: [
            {
              type: "toolCall",
              id: "c1",
              name: "t",
              arguments: JSON.parse('{"__proto__":{"x":1},"k\\ud800":1}'),
            },
          ],
        },
        { role: "toolResult", toolCallId: "c1", content: "ok" },
      ],
    },
    {},
    SYNTHETIC_CONFIG(),
  );
  assert.equal(
    built.request.chat_history[0].response_nodes[0].tool_use.input_json,
    '{"__proto__":{"x":1},"k\uFFFD":1}',
  );
});

test("buildChatStreamRequest enforces 14_680_064-byte UTF-8 payload cap with ContextOverflow and PayloadRejected", () => {
  // 5_000_000 3-byte chars => 5M chars (< cap) but > 15M UTF-8 bytes (> MAX_REQUEST_BYTES)
  const text = "\u2603".repeat(5_000_000);
  assert.ok(text.length < MAX_REQUEST_BYTES);
  assert.throws(
    () =>
      buildChatStreamRequest(
        BASE_MODEL,
        { messages: [{ role: "user", content: text }] },
        {},
        SYNTHETIC_CONFIG(),
      ),
    (err) => {
      assert.ok(err instanceof AugmentRequestError);
      assert.notEqual(err.errorId & OMP_ERROR_FLAG.Class, 0);
      assert.notEqual(err.errorId & OMP_ERROR_FLAG.ContextOverflow, 0);
      assert.notEqual(err.errorId & OMP_ERROR_FLAG.PayloadRejected, 0);
      return true;
    },
  );
});

test("inspectImageDimensions parses PNG, JPEG, GIF, WebP (VP8X/VP8L/VP8) and rejects corrupt headers", () => {
  assert.deepEqual(inspectImageDimensions(makePng(320, 240), "image/png"), {
    width: 320,
    height: 240,
  });
  assert.deepEqual(inspectImageDimensions(makeJpeg(640, 480), "image/jpeg"), {
    width: 640,
    height: 480,
  });
  assert.deepEqual(inspectImageDimensions(makeGif(100, 50, "GIF87a"), "image/gif"), {
    width: 100,
    height: 50,
  });
  assert.deepEqual(inspectImageDimensions(makeGif(120, 60, "GIF89a"), "image/gif"), {
    width: 120,
    height: 60,
  });
  assert.deepEqual(inspectImageDimensions(makeWebpVp8x(800, 600), "image/webp"), {
    width: 800,
    height: 600,
  });
  assert.deepEqual(inspectImageDimensions(makeWebpVp8l(400, 300), "image/webp"), {
    width: 400,
    height: 300,
  });
  assert.deepEqual(inspectImageDimensions(makeWebpVp8(256, 128), "image/webp"), {
    width: 256,
    height: 128,
  });
  assert.equal(inspectImageDimensions(Buffer.from("not-an-image"), "image/png"), null);
  assert.equal(inspectImageDimensions(makePng(10, 10), "image/svg+xml"), null);
  assert.equal(
    inspectImageDimensions(
      Buffer.from([
        0xff, 0xd8, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x05, 0x00, 0x06, 0x01, 0x01, 0x11, 0x00,
      ]),
      "image/jpeg",
    ),
    null,
  );
  assert.equal(
    inspectImageDimensions(
      Buffer.from([
        0xff, 0xd8, 0xff, 0x00, 0x00, 0x02, 0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x05, 0x00, 0x06,
        0x01, 0x01, 0x11, 0x00,
      ]),
      "image/jpeg",
    ),
    null,
  );
});

test("strict image validation tracks last user message even with trailing developer image", () => {
  const goodPng = {
    type: "image",
    data: makePng(10, 10).toString("base64"),
    mimeType: "image/png",
  };
  const badPng = {
    type: "image",
    data: Buffer.from("bad").toString("base64"),
    mimeType: "image/png",
  };

  assert.throws(
    () =>
      buildChatStreamRequest(
        BASE_MODEL,
        {
          messages: [
            { role: "user", content: [badPng] },
            { role: "developer", content: [goodPng] },
          ],
        },
        {},
        SYNTHETIC_CONFIG(),
      ),
    (err) =>
      err instanceof AugmentRequestError && (err.errorId & OMP_ERROR_FLAG.PayloadRejected) !== 0,
  );

  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [
        { role: "user", content: [goodPng] },
        { role: "developer", content: [badPng] },
      ],
    },
    {},
    SYNTHETIC_CONFIG(),
  );
  assert.equal(built.request.nodes.length, 2);
  assert.equal(built.request.nodes[0].type, 2);
  assert.equal(built.request.nodes[1].type, 0);
  assert.match(built.request.nodes[1].text_node.content, /^\[Image omitted:/);
});

test("two-turn user image throws PayloadRejected on last user message and degrades to placeholder next turn", () => {
  const cases = [
    {
      name: "unsupported MIME",
      block: { type: "image", data: makePng(10, 10).toString("base64"), mimeType: "image/svg+xml" },
    },
    {
      name: "corrupt header",
      block: { type: "image", data: Buffer.from("bad").toString("base64"), mimeType: "image/png" },
    },
    {
      name: "over 2000px",
      block: { type: "image", data: makePng(2001, 10).toString("base64"), mimeType: "image/png" },
    },
    {
      name: "oversized bytes",
      block: {
        type: "image",
        data: Buffer.alloc(MAX_IMAGE_BYTES + 1).toString("base64"),
        mimeType: "image/png",
      },
    },
  ];

  for (const tc of cases) {
    assert.throws(
      () =>
        buildChatStreamRequest(
          BASE_MODEL,
          { messages: [{ role: "user", content: [tc.block] }] },
          {},
          SYNTHETIC_CONFIG(),
        ),
      (err) => {
        assert.ok(err instanceof AugmentRequestError, tc.name);
        assert.notEqual(err.errorId & OMP_ERROR_FLAG.Class, 0, tc.name);
        assert.notEqual(err.errorId & OMP_ERROR_FLAG.PayloadRejected, 0, tc.name);
        return true;
      },
      tc.name,
    );

    const nextTurn = buildChatStreamRequest(
      BASE_MODEL,
      {
        messages: [
          { role: "user", content: [tc.block] },
          { role: "assistant", content: [{ type: "text", text: "noted" }] },
          { role: "user", content: "follow up" },
        ],
      },
      {},
      SYNTHETIC_CONFIG(),
    );
    const histNode = nextTurn.request.chat_history[0].request_nodes[0];
    assert.equal(histNode.type, 0, tc.name);
    assert.match(histNode.text_node.content, /^\[Image omitted:/, tc.name);
  }
});

test("toolResult image filtering keeps supported images in content_nodes and drops unsupported MIME", () => {
  const pngB64 = makePng(16, 16).toString("base64");
  const built = buildChatStreamRequest(
    BASE_MODEL,
    {
      messages: [
        { role: "user", content: "go" },
        {
          role: "assistant",
          content: [{ type: "toolCall", id: "t1", name: "shot", arguments: {} }],
        },
        {
          role: "toolResult",
          toolCallId: "t1",
          content: [
            { type: "text", text: "captured" },
            { type: "image", data: pngB64, mimeType: "image/png" },
            { type: "image", data: pngB64, mimeType: "image/bmp" },
          ],
        },
      ],
    },
    {},
    SYNTHETIC_CONFIG(),
  );
  const node = built.request.nodes[0].tool_result_node;
  assert.equal(node.content_nodes.length, 2);
  assert.equal(node.content_nodes[0].type, 1);
  assert.equal(node.content_nodes[1].type, 2);
  assert.deepEqual(node.content_nodes[1].image_content, { image_data: pngB64, format: 1 });
  assert.match(node.content, /unsupported MIME/);
});

test("toUuidV5 is deterministic for non-UUID input and lowercases canonical UUIDv4/v7", () => {
  const v5a = toUuidV5("my-session-key");
  const v5b = toUuidV5("my-session-key");
  assert.equal(v5a, v5b);
  assert.match(v5a, /^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.notEqual(v5a, toUuidV5("other-session-key"));

  const v4 = "550E8400-E29B-41D4-A716-446655440000";
  const v7 = "018F4D2A-7B3C-7DEF-8123-456789ABCDEF";
  assert.equal(toUuidV5(v4), v4.toLowerCase());
  assert.equal(toUuidV5(v7), v7.toLowerCase());
});

test("toolChoice covers none, any, required, forced shapes with historical retention, missing tool, and unsupported computer", () => {
  const context = {
    tools: [{ name: "alpha" }, { name: "beta" }, { name: "gamma" }],
    messages: [
      { role: "user", content: "use beta" },
      { role: "assistant", content: [{ type: "toolCall", id: "b1", name: "beta", arguments: {} }] },
      { role: "toolResult", toolCallId: "b1", content: "done" },
      { role: "user", content: "now" },
    ],
  };

  const none = buildChatStreamRequest(
    BASE_MODEL,
    context,
    { toolChoice: "none" },
    SYNTHETIC_CONFIG(),
  );
  assert.equal(none.forbidToolCalls, true);
  assert.equal(none.request.tool_definitions.length, 3);
  assert.match(none.request.user_guidelines, /Do not call any tools/i);

  for (const mode of ["any", "required"]) {
    const req = buildChatStreamRequest(
      BASE_MODEL,
      context,
      { toolChoice: mode },
      SYNTHETIC_CONFIG(),
    );
    assert.equal(req.forbidToolCalls, false);
    assert.equal(req.request.tool_definitions.length, 3);
    assert.match(req.request.user_guidelines, /must invoke at least one tool/i);
  }

  for (const choice of [
    { type: "function", name: "alpha" },
    { type: "function", function: { name: "alpha" } },
    { type: "tool", name: "alpha" },
  ]) {
    const forced = buildChatStreamRequest(
      BASE_MODEL,
      context,
      { toolChoice: choice },
      SYNTHETIC_CONFIG(),
    );
    assert.deepEqual(
      forced.request.tool_definitions.map((d) => d.name),
      ["alpha", "beta"],
    );
    assert.match(forced.request.user_guidelines, /alpha/);
  }

  assert.throws(
    () =>
      buildChatStreamRequest(
        BASE_MODEL,
        context,
        { toolChoice: { type: "function", name: "missing" } },
        SYNTHETIC_CONFIG(),
      ),
    (err) => err instanceof AugmentRequestError && err.errorId === createErrorId(),
  );
  assert.throws(
    () =>
      buildChatStreamRequest(
        BASE_MODEL,
        context,
        { toolChoice: { type: "computer" } },
        SYNTHETIC_CONFIG(),
      ),
    (err) => err instanceof AugmentRequestError && err.errorId === createErrorId(),
  );
});

test("disableReasoning selects lowest effort and omits reasoning_effort when efforts empty", () => {
  const withEfforts = buildChatStreamRequest(
    { id: "m1", thinking: { efforts: ["low", "medium", "high"], defaultLevel: "high" } },
    { messages: [{ role: "user", content: "hi" }] },
    { disableReasoning: true, reasoning: "high" },
    SYNTHETIC_CONFIG(),
  );
  assert.equal(withEfforts.request.reasoning_effort, "low");

  const emptyEfforts = buildChatStreamRequest(
    { id: "m2", thinking: { efforts: [] } },
    { messages: [{ role: "user", content: "hi" }] },
    { disableReasoning: true },
    SYNTHETIC_CONFIG(),
  );
  assert.equal("reasoning_effort" in emptyEfforts.request, false);
});

// ---- stream.ts ----

test("streamAugmentChat sends redirect:error to creds.tenantURL/chat-stream and streams text + parallel tool calls", async () => {
  let seenUrl = "";
  let seenInit;
  const { sink, params } = makeStreamParams(async (url, init) => {
    seenUrl = String(url);
    seenInit = init;
    return makeNdjsonResponse([
      { text: "Hello ", effective_model_name: "claude-real-1" },
      { text: "world" },
      {
        nodes: [
          { type: 5, tool_use: { tool_use_id: "tu-1", tool_name: "first", input_json: '{"a":1}' } },
          { type: 5, tool_use: { tool_use_id: "tu-2", tool_name: "second", input_json: "" } },
        ],
        stop_reason: 3,
      },
    ]);
  });

  const result = await streamAugmentChat(params);
  assert.equal(seenUrl, `${SYNTHETIC_TENANT}/chat-stream`);
  assert.equal(seenInit.redirect, "error");
  assert.equal(result.stopReason, "toolUse");
  assert.equal(result.upstreamModel, "claude-real-1");
  assert.ok(result.duration >= 0);
  assert.ok(result.ttft !== undefined && result.ttft >= 0);
  assert.equal(sink.ended, true);

  const types = sink.events.map((e) => e.type);
  assert.deepEqual(types, [
    "start",
    "text_start",
    "text_delta",
    "text_delta",
    "text_end",
    "toolcall_start",
    "toolcall_end",
    "toolcall_start",
    "toolcall_end",
    "done",
  ]);
  const doneMsg = sink.events.at(-1).message;
  assert.equal(doneMsg.content[0].text, "Hello world");
  assert.deepEqual(doneMsg.content[1].arguments, { a: 1 });
  assert.deepEqual(doneMsg.content[2].arguments, {});
});

test("TOOL_USE handles empty input_json, malformed/non-object JSON, duplicates, and google_ts stripping", async () => {
  const { sink, params } = makeStreamParams(async () =>
    makeNdjsonResponse([
      {
        nodes: [
          {
            type: 5,
            tool_use: { tool_use_id: "t1", tool_name: "a" },
            metadata: { google_ts: SKIP_THOUGHT_SIGNATURE },
          },
          {
            type: 5,
            tool_use: { tool_use_id: "t1", tool_name: "a", input_json: '{"dup":true}' },
          },
          {
            type: 5,
            tool_use: { tool_use_id: "t2", tool_name: "b", input_json: "   " },
            metadata: { google_ts: "real-google-ts" },
          },
        ],
        stop_reason: 3,
      },
    ]),
  );
  const okRes = await streamAugmentChat(params);
  assert.equal(okRes.stopReason, "toolUse");
  const calls = sink.events.at(-1).message.content;
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[0].arguments, {});
  assert.equal("thoughtSignature" in calls[0], false);
  assert.deepEqual(calls[1].arguments, {});
  assert.equal(calls[1].thoughtSignature, "real-google-ts");

  for (const bad of ["{bad", "[]", '"str"', "123"]) {
    const run = makeStreamParams(async () =>
      makeNdjsonResponse([
        {
          nodes: [{ type: 5, tool_use: { tool_use_id: "bad", tool_name: "x", input_json: bad } }],
          stop_reason: 3,
        },
      ]),
    );
    const res = await streamAugmentChat(run.params);
    assert.equal(res.stopReason, "error", bad);
    assert.notEqual(res.errorId & OMP_ERROR_FLAG.MalformedFunctionCall, 0, bad);
  }
});

test("mapStopReason supports numeric and enum-name strings and non-terminal values", () => {
  assert.deepEqual(mapStopReason(null), { terminal: false });
  assert.deepEqual(mapStopReason(0), { terminal: false });
  assert.deepEqual(mapStopReason("REASON_UNSPECIFIED"), { terminal: false });
  assert.deepEqual(mapStopReason(1), { terminal: true, stopReason: "stop" });
  assert.deepEqual(mapStopReason("END_TURN"), { terminal: true, stopReason: "stop" });
  assert.deepEqual(mapStopReason(2), { terminal: true, stopReason: "length" });
  assert.deepEqual(mapStopReason("MAX_TOKENS"), { terminal: true, stopReason: "length" });
  assert.deepEqual(mapStopReason(3), { terminal: true, stopReason: "toolUse" });
  assert.deepEqual(mapStopReason("TOOL_USE_REQUESTED"), { terminal: true, stopReason: "toolUse" });

  assert.notEqual(mapStopReason(4).errorId & OMP_ERROR_FLAG.ContentBlocked, 0);
  assert.notEqual(mapStopReason(5).errorId & OMP_ERROR_FLAG.ContentBlocked, 0);
  assert.notEqual(mapStopReason(6).errorId & OMP_ERROR_FLAG.MalformedFunctionCall, 0);
  assert.notEqual(mapStopReason(7).errorId & OMP_ERROR_FLAG.ProviderFinishError, 0);
  assert.notEqual(mapStopReason(99).errorId & OMP_ERROR_FLAG.ProviderFinishError, 0);
});

test("draining to EOF across repeated terminal stop_reason preserves late BILLING_METADATA and TOKEN_USAGE", async () => {
  const { sink, params } = makeStreamParams(async () =>
    makeNdjsonResponse([
      { text: "ok", stop_reason: null },
      { stop_reason: 1 },
      {
        stop_reason: 1,
        nodes: [
          { type: 9, billing_metadata: { cost_usd: "0.042", effective_model_name: "late-model" } },
          {
            type: 10,
            token_usage: {
              input_tokens: 10,
              output_tokens: 20,
              cache_read_input_tokens: 3,
              cache_creation_input_tokens: 4,
            },
          },
        ],
      },
    ]),
  );
  const res = await streamAugmentChat(params);
  assert.equal(res.stopReason, "stop");
  assert.equal(res.upstreamModel, "late-model");
  const usage = sink.events.at(-1).message.usage;
  assert.equal(usage.cost.total, 0.042);
  assert.equal(usage.input, 10);
  assert.equal(usage.output, 20);
  assert.equal(usage.cacheRead, 3);
  assert.equal(usage.cacheWrite, 4);
  assert.equal(usage.totalTokens, 37);
});

test("WORKSPACE_FILE_CHUNKS and TOOL_USE_START ignored; MAIN_TEXT_FINISHED used only when chunk.text absent", async () => {
  const fallbackRun = makeStreamParams(async () =>
    makeNdjsonResponse([
      { nodes: [{ type: 3 }, { type: 7 }, { type: 2, content: "finished text" }], stop_reason: 1 },
    ]),
  );
  const res1 = await streamAugmentChat(fallbackRun.params);
  assert.equal(res1.stopReason, "stop");
  assert.deepEqual(
    fallbackRun.sink.events.map((e) => e.type),
    ["start", "text_start", "text_delta", "text_end", "done"],
  );
  assert.equal(fallbackRun.sink.events.at(-1).message.content[0].text, "finished text");

  const streamedRun = makeStreamParams(async () =>
    makeNdjsonResponse([
      { text: "streamed", nodes: [{ type: 2, content: "duplicate" }], stop_reason: 1 },
    ]),
  );
  const res2 = await streamAugmentChat(streamedRun.params);
  assert.equal(res2.stopReason, "stop");
  assert.equal(streamedRun.sink.events.at(-1).message.content[0].text, "streamed");
});

test("EOF without terminal stop_reason and malformed NDJSON lines emit Transient error", async () => {
  const noStop = makeStreamParams(async () => makeNdjsonResponse([{ text: "partial" }]));
  const resNoStop = await streamAugmentChat(noStop.params);
  assert.equal(resNoStop.stopReason, "error");
  assert.notEqual(resNoStop.errorId & OMP_ERROR_FLAG.Transient, 0);

  const badLine = makeStreamParams(async () => makeNdjsonResponse(["{not-json\n"]));
  const resBadLine = await streamAugmentChat(badLine.params);
  assert.equal(resBadLine.stopReason, "error");
  assert.notEqual(resBadLine.errorId & OMP_ERROR_FLAG.Transient, 0);

  await assert.rejects(
    async () => {
      for await (const _ of parseNdjsonStream(makeStream(['{"ok":true}\n', "{trailing"]))) {
        // drain
      }
    },
    (err) => (err.errorId & OMP_ERROR_FLAG.Transient) !== 0,
  );
});

test("toolChoice none forbids TOOL_USE chunks with ProviderFinishError", async () => {
  const payload = makePayload({ toolChoice: "none" });
  const { params } = makeStreamParams(
    async () =>
      makeNdjsonResponse([
        {
          nodes: [
            { type: 5, tool_use: { tool_use_id: "t1", tool_name: "nope", input_json: "{}" } },
          ],
          stop_reason: 3,
        },
      ]),
    { payload },
  );
  const res = await streamAugmentChat(params);
  assert.equal(res.stopReason, "error");
  assert.notEqual(res.errorId & OMP_ERROR_FLAG.ProviderFinishError, 0);
});

test("chunk.error covers codes 12/13/14, retriable object retry, and unclassified Class-only errors", async () => {
  for (const code of [12, 13, 14]) {
    let attempts = 0;
    const { params } = makeStreamParams(async () => {
      attempts += 1;
      return makeNdjsonResponse([{ error: "denied", error_details: { code } }]);
    });
    const res = await streamAugmentChat(params);
    assert.equal(attempts, 1);
    assert.equal(res.errorId, createErrorId());
    assert.ok(res.errorMessage.includes(String(code)));
  }

  let retriableAttempts = 0;
  const retriableRun = makeStreamParams(async () => {
    retriableAttempts += 1;
    if (retriableAttempts === 1) {
      return makeNdjsonResponse([{ error: { display_error_message: "temp", is_retriable: true } }]);
    }
    return makeNdjsonResponse([{ text: "recovered", stop_reason: 1 }]);
  });
  const recovered = await streamAugmentChat(retriableRun.params);
  assert.equal(retriableAttempts, 2);
  assert.equal(recovered.stopReason, "stop");

  let backoffAttempts = 0;
  const backoffRun = makeStreamParams(async () => {
    backoffAttempts += 1;
    return makeNdjsonResponse([{ error: { display_error_message: "slow", should_backoff: true } }]);
  });
  const exhausted = await streamAugmentChat(backoffRun.params);
  assert.equal(backoffAttempts, 2);
  assert.notEqual(exhausted.errorId & OMP_ERROR_FLAG.Transient, 0);
  assert.notEqual(exhausted.errorId & OMP_ERROR_FLAG.RetriesExhausted, 0);

  const unclassifiedCases = [
    { error: "plain server failure" },
    { error: "unknown code failure", error_details: { code: 99 } },
    { error: { display_error_message: "hard stop", is_retriable: false, should_backoff: false } },
  ];
  for (const chunk of unclassifiedCases) {
    let attempts = 0;
    const { params } = makeStreamParams(async () => {
      attempts += 1;
      return makeNdjsonResponse([chunk]);
    });
    const res = await streamAugmentChat(params);
    assert.equal(attempts, 1);
    assert.equal(res.errorId, createErrorId());
    const expected =
      typeof chunk.error === "string" ? chunk.error : chunk.error.display_error_message;
    assert.ok(res.errorMessage.includes(expected));
  }
});

test("stream chunk error_details.code=7 closes open blocks and emits ContextOverflow with zero retries", async () => {
  // Block closing: partial text followed by code=7 error closes text before terminal error
  {
    let attempts = 0;
    const { sink, params } = makeStreamParams(async () => {
      attempts += 1;
      return makeNdjsonResponse([
        { text: "partial" },
        { error: "Request rejected", error_details: { code: 7 } },
      ]);
    });
    const res = await streamAugmentChat(params);
    assert.equal(attempts, 1);
    assert.equal(res.stopReason, "error");
    assert.equal(res.errorId, createErrorId(OMP_ERROR_FLAG.ContextOverflow));
    assert.deepEqual(
      sink.events.map((e) => e.type),
      ["start", "text_start", "text_delta", "text_end", "error"],
    );
  }

  // No retry on first chunk even when object error sets is_retriable or should_backoff
  for (const flag of [{ is_retriable: true }, { should_backoff: true }]) {
    let attempts = 0;
    const { params } = makeStreamParams(async () => {
      attempts += 1;
      return makeNdjsonResponse([
        {
          error: { display_error_message: "Request rejected", ...flag },
          error_details: { code: 7 },
        },
      ]);
    });
    const res = await streamAugmentChat(params);
    assert.equal(attempts, 1);
    assert.equal(res.stopReason, "error");
    assert.equal(res.errorId, createErrorId(OMP_ERROR_FLAG.ContextOverflow));
  }
});

test("summarize_and_retry emits ContextOverflow with zero local retries", async () => {
  let attempts = 0;
  const { params } = makeStreamParams(async () => {
    attempts += 1;
    return makeNdjsonResponse([{ summarize_and_retry: true }]);
  });
  const res = await streamAugmentChat(params);
  assert.equal(attempts, 1);
  assert.equal(res.stopReason, "error");
  assert.notEqual(res.errorId & OMP_ERROR_FLAG.ContextOverflow, 0);
});

test("classifyHttpFailure parses error_details, error_reason, string error, message, and maps 401/402/403/413/request_too_large", () => {
  assert.equal(
    classifyHttpFailure(
      400,
      JSON.stringify({ error_details: { code: 12, message: "Blocked", detail: "policy" } }),
    ).message,
    "Blocked: policy (code 12)",
  );
  assert.equal(
    classifyHttpFailure(400, JSON.stringify({ error: "string err" })).message,
    "string err",
  );
  assert.equal(classifyHttpFailure(400, JSON.stringify({ message: "msg err" })).message, "msg err");
  assert.equal(
    classifyHttpFailure(400, JSON.stringify({ errorReason: "too_bad" })).message,
    "too_bad",
  );

  for (const body of [
    JSON.stringify({ error_reason: "request_too_large" }),
    JSON.stringify({ error: "request_too_large" }),
    JSON.stringify({ message: "request_too_large" }),
    "request_too_large",
  ]) {
    const tooLarge = classifyHttpFailure(400, body);
    assert.notEqual(tooLarge.errorId & OMP_ERROR_FLAG.PayloadRejected, 0, body);
    assert.notEqual(tooLarge.errorId & OMP_ERROR_FLAG.ContextOverflow, 0, body);
    assert.equal(tooLarge.retryable, false, body);
  }

  const c413 = classifyHttpFailure(413, "payload too large");
  assert.notEqual(c413.errorId & OMP_ERROR_FLAG.PayloadRejected, 0);
  assert.notEqual(c413.errorId & OMP_ERROR_FLAG.ContextOverflow, 0);
  assert.equal(c413.retryable, false);

  const c413Context = classifyHttpFailure(
    413,
    JSON.stringify({
      error_details: {
        code: 7,
        message: "Conversation context too large for model",
        detail: "Your conversation is too large for the model's context window.",
      },
    }),
  );
  assert.notEqual(c413Context.errorId & OMP_ERROR_FLAG.ContextOverflow, 0);
  assert.equal(c413Context.errorId & OMP_ERROR_FLAG.PayloadRejected, 0);
  assert.equal(c413Context.retryable, false);

  const c413NeutralCode7 = classifyHttpFailure(
    413,
    JSON.stringify({ error_details: { code: 7, message: "Request rejected" } }),
  );
  assert.equal(c413NeutralCode7.errorId, createErrorId(OMP_ERROR_FLAG.ContextOverflow));
  assert.equal(c413NeutralCode7.retryable, false);

  const c413WindowMsg = classifyHttpFailure(
    413,
    JSON.stringify({ error: "Exceeds model context window" }),
  );
  assert.notEqual(c413WindowMsg.errorId & OMP_ERROR_FLAG.ContextOverflow, 0);
  assert.equal(c413WindowMsg.errorId & OMP_ERROR_FLAG.PayloadRejected, 0);
  assert.equal(c413WindowMsg.retryable, false);

  const c401 = classifyHttpFailure(401, "unauthorized");
  assert.notEqual(c401.errorId & OMP_ERROR_FLAG.AuthFailed, 0);
  assert.ok(c401.message.includes("Run `omp login augment` to re-authenticate."));
  assert.equal(c401.retryable, false);

  for (const status of [402, 403]) {
    const c = classifyHttpFailure(status, "forbidden");
    assert.equal(c.errorId, createErrorId());
    assert.equal(c.retryable, false);
  }

  assert.equal(classifyHttpFailure(429, "", "-5").retryAfterMs, undefined);
  assert.ok((classifyHttpFailure(429, "", "9".repeat(309)).retryAfterMs ?? 0) > MAX_RETRY_AFTER_MS);
});

test("streamAugmentChat does zero retries for HTTP 401, 402, and 403", async () => {
  for (const tc of [
    {
      status: 401,
      expectedErrorId: createErrorId(OMP_ERROR_FLAG.AuthFailed),
      mustInclude: "Run `omp login augment` to re-authenticate.",
    },
    { status: 402, expectedErrorId: createErrorId() },
    { status: 403, expectedErrorId: createErrorId() },
  ]) {
    let attempts = 0;
    const { params } = makeStreamParams(async () => {
      attempts += 1;
      return new Response("denied", { status: tc.status });
    });
    const res = await streamAugmentChat(params);
    assert.equal(attempts, 1, String(tc.status));
    assert.equal(res.stopReason, "error", String(tc.status));
    assert.equal(res.errorStatus, tc.status, String(tc.status));
    assert.equal(res.errorId, tc.expectedErrorId, String(tc.status));
    if (tc.mustInclude) {
      assert.ok(res.errorMessage.includes(tc.mustInclude), String(tc.status));
    }
  }
});

test("HTTP 429 retries once rotating x-request-id when Retry-After <= 10s and skips retry when > 10s", async () => {
  const seenIds = [];
  const delays1 = [];
  const retried = makeStreamParams(
    async (_url, init) => {
      seenIds.push(init.headers["x-request-id"]);
      return new Response(JSON.stringify({ message: "rate limit" }), {
        status: 429,
        headers: { "Retry-After": "2" },
      });
    },
    {
      sleepImpl: async (ms) => {
        delays1.push(ms);
      },
    },
  );
  const res1 = await streamAugmentChat(retried.params);
  assert.equal(seenIds.length, 2);
  assert.notEqual(seenIds[0], seenIds[1]);
  assert.equal(res1.requestId, seenIds[1]);
  assert.deepEqual(delays1, [2000]);
  assert.notEqual(res1.errorId & OMP_ERROR_FLAG.UsageLimit, 0);
  assert.notEqual(res1.errorId & OMP_ERROR_FLAG.RetriesExhausted, 0);

  let noRetryAttempts = 0;
  const delays2 = [];
  const noRetry = makeStreamParams(
    async () => {
      noRetryAttempts += 1;
      return new Response(JSON.stringify({ message: "rate limit" }), {
        status: 429,
        headers: { "Retry-After": "11" },
      });
    },
    {
      sleepImpl: async (ms) => {
        delays2.push(ms);
      },
    },
  );
  const res2 = await streamAugmentChat(noRetry.params);
  assert.equal(noRetryAttempts, 1);
  assert.deepEqual(delays2, []);
  assert.notEqual(res2.errorId & OMP_ERROR_FLAG.UsageLimit, 0);
  assert.equal(res2.errorId & OMP_ERROR_FLAG.RetriesExhausted, 0);
  assert.match(res2.errorMessage, / retry-after-ms=11000$/);
});

test("empty completion retries once with fresh x-request-id then emits EmptyResponse", async () => {
  const seenIds = [];
  const delays = [];
  const { params } = makeStreamParams(
    async (_url, init) => {
      seenIds.push(init.headers["x-request-id"]);
      return makeNdjsonResponse([{ stop_reason: 1 }]);
    },
    {
      sleepImpl: async (ms) => {
        delays.push(ms);
      },
    },
  );
  const res = await streamAugmentChat(params);
  assert.equal(seenIds.length, 2);
  assert.notEqual(seenIds[0], seenIds[1]);
  assert.deepEqual(delays, [500]);
  assert.equal(res.stopReason, "error");
  assert.notEqual(res.errorId & OMP_ERROR_FLAG.EmptyResponse, 0);
});

test("THINKING coalesces Claude wire shape, supports encrypted-only, and ignores OpenAI delta/extra fields", async () => {
  const { sink, params } = makeStreamParams(async () =>
    makeNdjsonResponse([
      {
        nodes: [
          {
            type: 8,
            thinking: {
              content: null,
              summary: "Step 1. ",
              content_delta: "DUP1",
              summary_delta: "DUP2",
              openai_responses_api_item_id: "rs_1",
            },
            metadata: { provider: "anthropic", openai_id: "oid_1", phase: "reasoning" },
          },
          {
            type: 8,
            thinking: { content: null, summary: "Step 2.", encrypted_content: "sig-claude" },
            metadata: { provider: "anthropic" },
          },
          {
            type: 8,
            thinking: { content: "", summary: "", encrypted_content: "sig-only" },
            metadata: { provider: "openai" },
          },
        ],
        stop_reason: 1,
      },
    ]),
  );
  const res = await streamAugmentChat(params);
  assert.equal(res.stopReason, "stop");
  const content = sink.events.at(-1).message.content;
  assert.equal(content.length, 2);
  assert.equal(content[0].type, "thinking");
  assert.equal(content[0].thinking, "Step 1. Step 2.");
  assert.deepEqual(unpackThinkingSignature(content[0].thinkingSignature), {
    provider: "anthropic",
    encryptedContent: "sig-claude",
  });
  assert.equal(content[1].type, "thinking");
  assert.equal(content[1].thinking, "");
  assert.deepEqual(unpackThinkingSignature(content[1].thinkingSignature), {
    provider: "openai",
    encryptedContent: "sig-only",
  });
});

test("idle timeout emits Timeout and Transient flags on hanging stream", async () => {
  const { params } = makeStreamParams(
    async () => new Response(new ReadableStream({ start() {} }), { status: 200 }),
    { idleTimeoutMs: 25 },
  );
  const res = await streamAugmentChat(params);
  assert.equal(res.stopReason, "error");
  assert.notEqual(res.errorId & OMP_ERROR_FLAG.Timeout, 0);
  assert.notEqual(res.errorId & OMP_ERROR_FLAG.Transient, 0);
});

test("total timeout emits Timeout and Transient flags", async () => {
  const { params } = makeStreamParams(
    async (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener(
          "abort",
          () => reject(init.signal.reason ?? new Error("aborted")),
          { once: true },
        );
      }),
    { idleTimeoutMs: 5000, totalTimeoutMs: 25 },
  );
  const res = await streamAugmentChat(params);
  assert.equal(res.stopReason, "error");
  assert.notEqual(res.errorId & OMP_ERROR_FLAG.Timeout, 0);
  assert.notEqual(res.errorId & OMP_ERROR_FLAG.Transient, 0);
});

test("stalled-headers idle timeout retries once and emits timeout flags", async () => {
  let attempts = 0;
  const { params } = makeStreamParams(
    async (_url, init) => {
      attempts += 1;
      return new Promise((_resolve, reject) => {
        init.signal.addEventListener(
          "abort",
          () => reject(init.signal.reason ?? new Error("aborted")),
          { once: true },
        );
      });
    },
    { idleTimeoutMs: 25, totalTimeoutMs: 5000 },
  );
  const res = await streamAugmentChat(params);
  assert.equal(attempts, 2);
  assert.equal(res.stopReason, "error");
  assert.notEqual(res.errorId & OMP_ERROR_FLAG.Timeout, 0);
  assert.notEqual(res.errorId & OMP_ERROR_FLAG.Transient, 0);
  assert.notEqual(res.errorId & OMP_ERROR_FLAG.RetriesExhausted, 0);
  assert.match(res.errorMessage, /waiting for response headers/);
});

test("stalled non-2xx error bodies classify by HTTP status instead of timeout", async () => {
  let attempts503 = 0;
  const run503 = makeStreamParams(
    async () => {
      attempts503 += 1;
      return new Response(new ReadableStream({ start() {} }), { status: 503 });
    },
    { idleTimeoutMs: 25, totalTimeoutMs: 5000 },
  );
  const res503 = await streamAugmentChat(run503.params);
  assert.equal(attempts503, 2);
  assert.equal(res503.stopReason, "error");
  assert.equal(res503.errorStatus, 503);
  assert.notEqual(res503.errorId & OMP_ERROR_FLAG.Transient, 0);
  assert.equal(res503.errorId & OMP_ERROR_FLAG.Timeout, 0);

  let attempts401 = 0;
  const run401 = makeStreamParams(
    async () => {
      attempts401 += 1;
      return new Response(new ReadableStream({ start() {} }), { status: 401 });
    },
    { idleTimeoutMs: 25, totalTimeoutMs: 5000 },
  );
  const res401 = await streamAugmentChat(run401.params);
  assert.equal(attempts401, 1);
  assert.equal(res401.stopReason, "error");
  assert.equal(res401.errorStatus, 401);
  assert.notEqual(res401.errorId & OMP_ERROR_FLAG.AuthFailed, 0);
  assert.equal(res401.errorId & OMP_ERROR_FLAG.Timeout, 0);
  assert.equal(res401.errorId & OMP_ERROR_FLAG.Transient, 0);
  assert.equal(res401.errorId & OMP_ERROR_FLAG.RetriesExhausted, 0);
});

test("RetriesExhausted is stamped only for pre-content retriable second-attempt failures within retry-after cap", async () => {
  const stampedCases = [
    {
      name: "503 then pre-first-byte connection reset",
      second: () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.error(new TypeError("ECONNRESET"));
            },
          }),
          { status: 200 },
        ),
    },
    {
      name: "503 then EOF without stop reason",
      second: () => makeNdjsonResponse([]),
    },
    {
      name: "503 then malformed NDJSON line",
      second: () => makeNdjsonResponse(["{not-json\n"]),
    },
  ];
  for (const tc of stampedCases) {
    let attempts = 0;
    const { params } = makeStreamParams(async () => {
      attempts += 1;
      if (attempts === 1) {
        return new Response("busy", { status: 503 });
      }
      return tc.second();
    });
    const res = await streamAugmentChat(params);
    assert.equal(attempts, 2, tc.name);
    assert.equal(res.stopReason, "error", tc.name);
    assert.notEqual(res.errorId & OMP_ERROR_FLAG.RetriesExhausted, 0, tc.name);
  }

  let midStreamAttempts = 0;
  const midStream = makeStreamParams(async () => {
    midStreamAttempts += 1;
    if (midStreamAttempts === 1) {
      return new Response("busy", { status: 503 });
    }
    return makeNdjsonResponse([{ text: "partial" }]);
  });
  const resMid = await streamAugmentChat(midStream.params);
  assert.equal(midStreamAttempts, 2);
  assert.equal(resMid.stopReason, "error");
  assert.notEqual(resMid.errorId & OMP_ERROR_FLAG.Transient, 0);
  assert.equal(resMid.errorId & OMP_ERROR_FLAG.RetriesExhausted, 0);

  let capAttempts = 0;
  const overCap = makeStreamParams(async () => {
    capAttempts += 1;
    if (capAttempts === 1) {
      return new Response("busy", { status: 503 });
    }
    return new Response("rate limit", { status: 429, headers: { "Retry-After": "30" } });
  });
  const resCap = await streamAugmentChat(overCap.params);
  assert.equal(capAttempts, 2);
  assert.equal(resCap.stopReason, "error");
  assert.notEqual(resCap.errorId & OMP_ERROR_FLAG.UsageLimit, 0);
  assert.equal(resCap.errorId & OMP_ERROR_FLAG.RetriesExhausted, 0);
});

test("pre-first-byte reset and rejected fetch each retry once rotating x-request-id", async () => {
  const resetIds = [];
  const resetRun = makeStreamParams(async (_url, init) => {
    resetIds.push(init.headers["x-request-id"]);
    if (resetIds.length === 1) {
      return new Response(
        new ReadableStream({
          start(controller) {
            controller.error(new TypeError("socket hang up"));
          },
        }),
        { status: 200 },
      );
    }
    return makeNdjsonResponse([{ text: "recovered", stop_reason: 1 }]);
  });
  const resetRes = await streamAugmentChat(resetRun.params);
  assert.equal(resetIds.length, 2);
  assert.notEqual(resetIds[0], resetIds[1]);
  assert.equal(resetRes.requestId, resetIds[1]);
  assert.equal(resetRes.stopReason, "stop");

  const netIds = [];
  const netRun = makeStreamParams(async (_url, init) => {
    netIds.push(init.headers["x-request-id"]);
    if (netIds.length === 1) {
      throw new TypeError("fetch failed");
    }
    return makeNdjsonResponse([{ text: "recovered", stop_reason: 1 }]);
  });
  const netRes = await streamAugmentChat(netRun.params);
  assert.equal(netIds.length, 2);
  assert.notEqual(netIds[0], netIds[1]);
  assert.equal(netRes.requestId, netIds[1]);
  assert.equal(netRes.stopReason, "stop");
});

test("missing tool_use_id, missing tool_name, and bare stop_reason 3 fail with MalformedFunctionCall", async () => {
  const cases = [
    {
      name: "missing tool_use_id",
      chunks: [
        {
          nodes: [{ type: 5, tool_use: { tool_use_id: "", tool_name: "a", input_json: "{}" } }],
          stop_reason: 3,
        },
      ],
    },
    {
      name: "missing tool_name",
      chunks: [
        {
          nodes: [{ type: 5, tool_use: { tool_use_id: "t1", tool_name: "", input_json: "{}" } }],
          stop_reason: 3,
        },
      ],
    },
    { name: "bare stop_reason 3", chunks: [{ stop_reason: 3 }] },
  ];
  for (const tc of cases) {
    const { params } = makeStreamParams(async () => makeNdjsonResponse(tc.chunks));
    const res = await streamAugmentChat(params);
    assert.equal(res.stopReason, "error", tc.name);
    assert.notEqual(res.errorId & OMP_ERROR_FLAG.MalformedFunctionCall, 0, tc.name);
  }
});

test("stop_reason precedence preserves error and length across later chunks", async () => {
  const s41 = makeStreamParams(async () =>
    makeNdjsonResponse([{ text: "a", stop_reason: 4 }, { stop_reason: 1 }]),
  );
  const r41 = await streamAugmentChat(s41.params);
  assert.equal(r41.stopReason, "error");
  assert.notEqual(r41.errorId & OMP_ERROR_FLAG.ContentBlocked, 0);

  const s21 = makeStreamParams(async () =>
    makeNdjsonResponse([{ text: "a", stop_reason: 2 }, { stop_reason: 1 }]),
  );
  const r21 = await streamAugmentChat(s21.params);
  assert.equal(r21.stopReason, "length");

  const s12 = makeStreamParams(async () =>
    makeNdjsonResponse([{ text: "a", stop_reason: 1 }, { stop_reason: 2 }]),
  );
  const r12 = await streamAugmentChat(s12.params);
  assert.equal(r12.stopReason, "length");
});

test("THINKING node emits thinking events before text events in the same chunk", async () => {
  const { sink, params } = makeStreamParams(async () =>
    makeNdjsonResponse([
      {
        text: "answer",
        nodes: [{ type: 8, thinking: { content: "hmm" }, metadata: { provider: "anthropic" } }],
        stop_reason: 1,
      },
    ]),
  );
  const res = await streamAugmentChat(params);
  assert.equal(res.stopReason, "stop");
  assert.deepEqual(
    sink.events.map((e) => e.type),
    [
      "start",
      "thinking_start",
      "thinking_delta",
      "thinking_end",
      "text_start",
      "text_delta",
      "text_end",
      "done",
    ],
  );
});

test("chunk text is emitted before a same-chunk TOOL_USE and kept when the tool call is rejected", async () => {
  const run = async (toolUse, overrides) => {
    const { sink, params } = makeStreamParams(
      async () =>
        makeNdjsonResponse([
          {
            text: "hi",
            nodes: [
              {
                type: 5,
                tool_use: { tool_use_id: "t1", tool_name: "a", input_json: "{}", ...toolUse },
              },
            ],
            stop_reason: 3,
          },
        ]),
      overrides,
    );
    await streamAugmentChat(params);
    return sink.events;
  };

  assert.deepEqual(
    (await run({})).map((e) => e.type),
    ["start", "text_start", "text_delta", "text_end", "toolcall_start", "toolcall_end", "done"],
  );

  const rejected = [
    await run({ input_json: "{bad" }),
    await run({ tool_use_id: "" }),
    await run({}, { payload: makePayload({ toolChoice: "none" }) }),
  ];
  for (const events of rejected) {
    assert.deepEqual(
      events.map((e) => e.type),
      ["start", "text_start", "text_delta", "text_end", "error"],
    );
    assert.deepEqual(events.at(-1).error.content, [{ type: "text", text: "hi" }]);
  }
});

test("header idle timer is cleared once 200 headers arrive before response chunks are delivered", async () => {
  const origSetTimeout = globalThis.setTimeout;
  const origClearTimeout = globalThis.clearTimeout;
  const scheduledHeaderTimers = [];
  const clearedTimers = new Set();
  const headerCleared = Promise.withResolvers();
  let headerTimerId;
  globalThis.setTimeout = function patchedSetTimeout(fn, delay, ...args) {
    const id = origSetTimeout.call(this, fn, delay, ...args);
    if (delay === 30) {
      scheduledHeaderTimers.push(id);
    }
    return id;
  };
  globalThis.clearTimeout = function patchedClearTimeout(id) {
    clearedTimers.add(id);
    if (headerTimerId !== undefined && id === headerTimerId) {
      headerCleared.resolve();
    }
    return origClearTimeout.call(this, id);
  };
  try {
    const { sink, params } = makeStreamParams(
      async (_url, init) => {
        headerTimerId = scheduledHeaderTimers.at(-1);
        if (init?.signal) {
          const onAbort = () => headerCleared.reject(init.signal.reason ?? new Error("aborted"));
          if (init.signal.aborted) onAbort();
          else init.signal.addEventListener("abort", onAbort, { once: true });
        }
        const encoder = new TextEncoder();
        let sent = 0;
        const chunks = [
          `${JSON.stringify({ text: "part1 " })}\n`,
          `${JSON.stringify({ text: "part2", stop_reason: 1 })}\n`,
        ];
        const body = new ReadableStream({
          async pull(controller) {
            if (init?.signal?.aborted) {
              controller.error(new Error("header idle timer leaked"));
              return;
            }
            if (sent >= chunks.length) {
              controller.close();
              return;
            }
            await headerCleared.promise;
            if (init?.signal?.aborted) {
              controller.error(new Error("header idle timer leaked"));
              return;
            }
            controller.enqueue(encoder.encode(chunks[sent]));
            sent += 1;
          },
        });
        return new Response(body, { status: 200 });
      },
      { idleTimeoutMs: 30, totalTimeoutMs: 1_000 },
    );
    const res = await streamAugmentChat(params);
    assert.equal(res.stopReason, "stop");
    assert.equal(sink.events.at(-1).message.content[0].text, "part1 part2");
    assert.ok(headerTimerId !== undefined, "expected header idle timer to be scheduled");
    assert.equal(clearedTimers.has(headerTimerId), true);
  } finally {
    globalThis.setTimeout = origSetTimeout;
    globalThis.clearTimeout = origClearTimeout;
  }
});

test("RAW_RESPONSE fallback emits text when chunk.text and MAIN_TEXT_FINISHED are absent", async () => {
  const { sink, params } = makeStreamParams(async () =>
    makeNdjsonResponse([
      {
        nodes: [
          { type: 0, content: "raw " },
          { type: 0, content: "fallback" },
        ],
        stop_reason: 1,
      },
    ]),
  );
  const res = await streamAugmentChat(params);
  assert.equal(res.stopReason, "stop");
  assert.equal(sink.events.at(-1).message.content[0].text, "raw fallback");
});

test("byte-by-byte stream delivery preserves split multi-byte UTF-8 emoji and NDJSON lines", async () => {
  const bytes = new TextEncoder().encode(`${JSON.stringify({ text: "Hi 🚀", stop_reason: 1 })}\n`);
  const stream = new ReadableStream({
    start(controller) {
      for (const byte of bytes) {
        controller.enqueue(new Uint8Array([byte]));
      }
      controller.close();
    },
  });
  const { sink, params } = makeStreamParams(async () => new Response(stream, { status: 200 }));
  const res = await streamAugmentChat(params);
  assert.equal(res.stopReason, "stop");
  assert.equal(sink.events.at(-1).message.content[0].text, "Hi 🚀");
});

test("sink invariant holds across done, error, abort, and retry completions", async () => {
  const ok = makeStreamParams(async () => makeNdjsonResponse([{ text: "ok", stop_reason: 1 }]));
  await streamAugmentChat(ok.params);
  assertSinkInvariant(ok.sink);

  const err = makeStreamParams(async () => new Response("nope", { status: 403 }));
  await streamAugmentChat(err.params);
  assertSinkInvariant(err.sink);

  const controller = new AbortController();
  controller.abort();
  const aborted = makeStreamParams(
    async () => makeNdjsonResponse([{ text: "never", stop_reason: 1 }]),
    { signal: controller.signal },
  );
  await streamAugmentChat(aborted.params);
  assertSinkInvariant(aborted.sink);

  let attempts = 0;
  const retried = makeStreamParams(async () => {
    attempts += 1;
    return attempts === 1
      ? new Response("busy", { status: 503 })
      : makeNdjsonResponse([{ text: "recovered", stop_reason: 1 }]);
  });
  await streamAugmentChat(retried.params);
  assertSinkInvariant(retried.sink);
});

test("caller AbortSignal returns aborted stopReason with Abort flag", async () => {
  const controller = new AbortController();
  const { params } = makeStreamParams(
    async () =>
      new Response(
        new ReadableStream({
          start() {
            controller.abort();
          },
        }),
        { status: 200 },
      ),
    { signal: controller.signal },
  );
  const res = await streamAugmentChat(params);
  assert.equal(res.stopReason, "aborted");
  assert.notEqual(res.errorId & OMP_ERROR_FLAG.Abort, 0);
});

test("pre-first-byte retries rotate x-request-id on HTTP 503, network error, and retriable chunk error", async () => {
  const cases = [
    {
      name: "http 503",
      handler: (attempt) =>
        attempt === 1
          ? new Response("temporary", { status: 503 })
          : makeNdjsonResponse([{ text: "ok", stop_reason: 1 }]),
    },
    {
      name: "network error",
      handler: (attempt) => {
        if (attempt === 1) {
          throw new TypeError("socket hang up");
        }
        return makeNdjsonResponse([{ text: "ok", stop_reason: 1 }]);
      },
    },
    {
      name: "retriable chunk error",
      handler: (attempt) =>
        attempt === 1
          ? makeNdjsonResponse([
              { error: { display_error_message: "retry me", is_retriable: true } },
            ])
          : makeNdjsonResponse([{ text: "ok", stop_reason: 1 }]),
    },
  ];

  for (const tc of cases) {
    const seenIds = [];
    const { params } = makeStreamParams(async (_url, init) => {
      seenIds.push(init.headers["x-request-id"]);
      return tc.handler(seenIds.length);
    });
    const res = await streamAugmentChat(params);
    assert.equal(res.stopReason, "stop", tc.name);
    assert.equal(seenIds.length, 2, tc.name);
    assert.notEqual(seenIds[0], seenIds[1], tc.name);
    assert.equal(res.requestId, seenIds[1], tc.name);
  }
});

test("retriable chunk whose stream cancel aborts caller keeps original requestId across header, result, and error event", async () => {
  const controller = new AbortController();
  const seenIds = [];
  const encoder = new TextEncoder();
  const { sink, params } = makeStreamParams(
    async (_url, init) => {
      seenIds.push(init.headers["x-request-id"]);
      const body = new ReadableStream({
        start(streamController) {
          streamController.enqueue(
            encoder.encode(
              `${JSON.stringify({ error: { display_error_message: "retry me", is_retriable: true } })}\n`,
            ),
          );
        },
        cancel() {
          controller.abort();
        },
      });
      return new Response(body, { status: 200 });
    },
    { signal: controller.signal },
  );

  const res = await streamAugmentChat(params);
  assert.equal(seenIds.length, 1);
  assert.equal(res.stopReason, "aborted");
  assert.equal(res.requestId, seenIds[0]);
  const errorEvent = sink.events.find((e) => e.type === "error");
  assert.ok(errorEvent);
  assert.equal(errorEvent.error.requestId, seenIds[0]);
});

test("unsupported MIME type is rejected before data check and never enters image validation cache", () => {
  clearImageValidationCache();
  try {
    const missingData = validateImageBlock({ type: "image", mimeType: "image/bmp" });
    assert.equal(missingData.ok, false);
    assert.match(missingData.reason, /unsupported MIME type "image\/bmp"/);

    const nonStringData = validateImageBlock({ type: "image", mimeType: "image/bmp", data: 123 });
    assert.equal(nonStringData.ok, false);
    assert.match(nonStringData.reason, /unsupported MIME type "image\/bmp"/);

    const withData = validateImageBlock({
      type: "image",
      mimeType: "image/bmp",
      data: makePng(4, 4).toString("base64"),
    });
    assert.equal(withData.ok, false);
    assert.match(withData.reason, /unsupported MIME type "image\/bmp"/);

    assert.deepEqual(getImageValidationCacheSnapshot(), { size: 0, keys: [], outcomes: [] });
  } finally {
    clearImageValidationCache();
  }
});

test("image validation uses a bounded 64-entry LRU cache without retaining raw base64 data", () => {
  assert.equal(IMAGE_VALIDATION_CACHE_LIMIT, 64);
  clearImageValidationCache();

  const origBufferFrom = Buffer.from;
  let base64Decodes = 0;
  Buffer.from = function patchedBufferFrom(value, encoding, ...rest) {
    if (encoding === "base64") {
      base64Decodes += 1;
    }
    return origBufferFrom.call(Buffer, value, encoding, ...rest);
  };

  try {
    const validPngB64 = makePng(12, 12).toString("base64");
    const firstValid = validateImageBlock({
      type: "image",
      mimeType: "image/png",
      data: validPngB64,
    });
    assert.equal(firstValid.ok, true);
    assert.equal(base64Decodes, 1);

    const secondValid = validateImageBlock({
      type: "image",
      mimeType: "image/png",
      data: validPngB64,
    });
    assert.deepEqual(secondValid, firstValid);
    assert.equal(base64Decodes, 1);

    const invalidPngB64 = Buffer.from("not-a-real-png").toString("base64");
    const firstInvalid = validateImageBlock({
      type: "image",
      mimeType: "image/png",
      data: invalidPngB64,
    });
    assert.equal(firstInvalid.ok, false);
    assert.equal(base64Decodes, 2);

    const secondInvalid = validateImageBlock({
      type: "image",
      mimeType: "image/png",
      data: invalidPngB64,
    });
    assert.deepEqual(secondInvalid, firstInvalid);
    assert.equal(base64Decodes, 2);

    const snapAfterTwo = getImageValidationCacheSnapshot();
    assert.equal(snapAfterTwo.size, 2);
    for (const key of snapAfterTwo.keys) {
      assert.match(key, /^image\/png\0[0-9a-f]{64}$/);
      assert.equal(key.includes(validPngB64), false);
      assert.equal(key.includes(invalidPngB64), false);
    }
    const serializedOutcomes = JSON.stringify(snapAfterTwo.outcomes);
    assert.equal(serializedOutcomes.includes(validPngB64), false);
    assert.equal(serializedOutcomes.includes(invalidPngB64), false);

    // Fill cache to exactly 64 entries, touch entry 0 to make it MRU, then add entry 64 so entry 1 is evicted.
    clearImageValidationCache();
    const images = [];
    for (let i = 1; i <= 65; i += 1) {
      images.push(makePng(i, 10).toString("base64"));
    }
    for (let i = 0; i < 64; i += 1) {
      const res = validateImageBlock({ type: "image", mimeType: "image/png", data: images[i] });
      assert.equal(res.ok, true);
    }
    const beforeTouch = getImageValidationCacheSnapshot();
    assert.equal(beforeTouch.size, 64);
    const key0 = beforeTouch.keys[0];
    const key1 = beforeTouch.keys[1];

    // Touch entry 0 so it moves from LRU to MRU.
    validateImageBlock({ type: "image", mimeType: "image/png", data: images[0] });
    // Insert 65th distinct image, which must evict entry 1 (now LRU).
    validateImageBlock({ type: "image", mimeType: "image/png", data: images[64] });

    const afterEvict = getImageValidationCacheSnapshot();
    assert.equal(afterEvict.size, 64);
    assert.equal(afterEvict.keys.includes(key0), true);
    assert.equal(afterEvict.keys.includes(key1), false);
    assert.equal(
      afterEvict.outcomes.every((o) => o.ok && !("image_data" in o)),
      true,
    );
  } finally {
    Buffer.from = origBufferFrom;
    clearImageValidationCache();
  }
});

test("parseRetryAfterMs accepts RFC 9110 HTTP-dates in UTC and rejects malformed dates", () => {
  const now = Date.UTC(1994, 10, 6, 8, 49, 32);
  assert.equal(parseRetryAfterMs("Sun, 06 Nov 1994 08:49:37 GMT", now), 5000);
  assert.equal(parseRetryAfterMs("Sunday, 06-Nov-94 08:49:37 GMT", now), 5000);
  assert.equal(parseRetryAfterMs("Sun Nov  6 08:49:37 1994", now), 5000);

  const nowTwoDigit = Date.UTC(1994, 10, 16, 8, 49, 32);
  assert.equal(parseRetryAfterMs("Sun Nov 16 08:49:37 1994", nowTwoDigit), 5000);

  assert.equal(parseRetryAfterMs("Sundayish, 06 Nov 1994 08:49:37 GMT", now), undefined);
  assert.equal(parseRetryAfterMs("Sun, 06 Nov 1994 08:49:37 GMT (bogus)", now), undefined);
  assert.equal(parseRetryAfterMs("Sun, 06 Nov 1994 08:49:37", now), undefined);
});

test("runAugmentOAuthLogin loopback mode rejects on pre-aborted signal, in-flight abort, and timeout and closes server", async () => {
  // Pre-aborted signal rejects before onAuth and leaves no listener behind.
  const preAborted = new AbortController();
  preAborted.abort();
  let preAbortAuthCalled = false;
  await assert.rejects(
    () =>
      runAugmentOAuthLogin(
        {
          signal: preAborted.signal,
          onAuth: () => {
            preAbortAuthCalled = true;
          },
          onPrompt: async () => "",
        },
        { mode: "loopback" },
      ),
    /Augment OAuth login aborted/,
  );
  assert.equal(preAbortAuthCalled, false);

  // Abort while listening rejects cleanly and closes the loopback server.
  const inFlight = new AbortController();
  let abortRedirectUri = "";
  const listeningGate = Promise.withResolvers();
  const abortPromise = runAugmentOAuthLogin(
    {
      signal: inFlight.signal,
      onAuth: (info) => {
        abortRedirectUri = new URL(info.url).searchParams.get("redirect_uri") ?? "";
        listeningGate.resolve();
      },
      onPrompt: async () => "",
    },
    { mode: "loopback", callbackTimeoutMs: 5_000 },
  );
  await listeningGate.promise;
  assert.match(abortRedirectUri, /^http:\/\/127\.0\.0\.1:\d+\/callback$/);
  inFlight.abort();
  await assert.rejects(() => abortPromise, /Augment OAuth login aborted/);
  await assert.rejects(() => fetch(abortRedirectUri));

  // Loopback timeout rejects cleanly and closes the loopback server.
  let timeoutRedirectUri = "";
  await assert.rejects(
    () =>
      runAugmentOAuthLogin(
        {
          onAuth: (info) => {
            timeoutRedirectUri = new URL(info.url).searchParams.get("redirect_uri") ?? "";
          },
          onPrompt: async () => "",
        },
        { mode: "loopback", callbackTimeoutMs: 10 },
      ),
    /Augment OAuth login timed out/,
  );
  assert.match(timeoutRedirectUri, /^http:\/\/127\.0\.0\.1:\d+\/callback$/);
  await assert.rejects(() => fetch(timeoutRedirectUri));
});

test("runAugmentOAuthLogin auto mode detects SSH and headless Linux and respects AUGMENT_OAUTH_MODE overrides", async () => {
  const detectMode = async (opts) => {
    const controller = new AbortController();
    let seenClientId = "";
    await assert.rejects(
      () =>
        runAugmentOAuthLogin(
          {
            signal: controller.signal,
            onAuth: (info) => {
              seenClientId = new URL(info.url).searchParams.get("client_id") ?? "";
              controller.abort();
            },
            onPrompt: async () => {
              throw new Error("paste prompt sentinel");
            },
          },
          opts,
        ),
      /Augment OAuth login aborted|paste prompt sentinel/,
    );
    return seenClientId === AUGMENT_PASTE_CLIENT_ID
      ? "paste"
      : seenClientId === AUGMENT_LOOPBACK_CLIENT_ID
        ? "loopback"
        : `unknown:${seenClientId}`;
  };

  assert.equal(
    await detectMode({ env: { SSH_CLIENT: "1.2.3.4 1234 22" }, platform: "darwin" }),
    "paste",
  );
  assert.equal(await detectMode({ env: { SSH_TTY: "/dev/pts/0" }, platform: "darwin" }), "paste");
  assert.equal(
    await detectMode({ env: { SSH_CONNECTION: "1.2.3.4 1234 5.6.7.8 22" }, platform: "darwin" }),
    "paste",
  );
  assert.equal(await detectMode({ env: {}, platform: "linux" }), "paste");
  assert.equal(await detectMode({ env: { DISPLAY: ":0" }, platform: "linux" }), "loopback");
  assert.equal(
    await detectMode({ env: { WAYLAND_DISPLAY: "wayland-0" }, platform: "linux" }),
    "loopback",
  );
  assert.equal(
    await detectMode({ env: { AUGMENT_OAUTH_MODE: "paste", DISPLAY: ":0" }, platform: "linux" }),
    "paste",
  );
  assert.equal(
    await detectMode({
      env: { AUGMENT_OAUTH_MODE: "loopback", SSH_CONNECTION: "1" },
      platform: "linux",
    }),
    "loopback",
  );
  assert.equal(
    await detectMode({
      env: { AUGMENT_OAUTH_MODE: "auto", SSH_TTY: "/dev/pts/0" },
      platform: "darwin",
    }),
    "paste",
  );
  assert.equal(
    await detectMode({
      env: { AUGMENT_OAUTH_MODE: "browser", SSH_TTY: "/dev/pts/0" },
      platform: "darwin",
    }),
    "paste",
  );
  assert.equal(
    await detectMode({ env: { AUGMENT_OAUTH_MODE: "invalid", DISPLAY: ":0" }, platform: "linux" }),
    "loopback",
  );
  assert.equal(
    await detectMode({ mode: "loopback", env: { AUGMENT_OAUTH_MODE: "paste" }, platform: "linux" }),
    "loopback",
  );

  // Default process.env path with clean save/restore.
  const keys = [
    "AUGMENT_OAUTH_MODE",
    "SSH_CLIENT",
    "SSH_TTY",
    "SSH_CONNECTION",
    "DISPLAY",
    "WAYLAND_DISPLAY",
  ];
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  try {
    for (const k of keys) delete process.env[k];
    process.env.SSH_CLIENT = "127.0.0.1 2222 22";
    assert.equal(await detectMode({ platform: "darwin" }), "paste");
    delete process.env.SSH_CLIENT;
    process.env.AUGMENT_OAUTH_MODE = "loopback";
    assert.equal(await detectMode({ platform: "linux" }), "loopback");
  } finally {
    for (const k of keys) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  }
});

test("provider/index.ts streamSimple emits immediate 401 AuthFailed error without fetch when credentials are missing or invalid", async () => {
  const savedAuth = process.env.AUGMENT_SESSION_AUTH;
  const savedHome = process.env.HOME;
  const tempHome = mkdtempSync(join(tmpdir(), "omp-augment-home-"));
  const origFetch = globalThis.fetch;
  let fetchCalls = 0;
  const streamStubSrc = [
    "export const createAssistantMessageEventStream = () => {",
    "  const events = [];",
    "  const stream = { events, ended: false, push(ev) { events.push(ev); }, end() { stream.ended = true; } };",
    "  return stream;",
    "};",
    "export const toolWireSchema = (t) => t;",
  ].join("\n");
  const errorStubSrc = `export const Flag = ${JSON.stringify(OMP_ERROR_FLAG)}; export const create = (...flags) => flags.reduce((id, f) => id | f, Flag.Class);`;
  const hooks = registerHooks({
    resolve(specifier, context, nextResolve) {
      if (specifier === "@oh-my-pi/pi-ai") {
        return {
          url: `data:text/javascript,${encodeURIComponent(streamStubSrc)}`,
          shortCircuit: true,
        };
      }
      if (specifier === "@oh-my-pi/pi-ai/error") {
        return {
          url: `data:text/javascript,${encodeURIComponent(errorStubSrc)}`,
          shortCircuit: true,
        };
      }
      return nextResolve(specifier, context);
    },
  });
  try {
    delete process.env.AUGMENT_SESSION_AUTH;
    process.env.HOME = tempHome;
    globalThis.fetch = async () => {
      fetchCalls += 1;
      throw new Error("unexpected fetch call");
    };
    const mod = await import("../provider/index.ts?test=missing-creds");
    const providers = [];
    mod.default({
      setLabel: () => {},
      registerProvider: (name, config) => providers.push({ name, config }),
    });
    assert.equal(providers.length, 1);
    const { config } = providers[0];
    assert.equal("apiKey" in config, false);

    for (const options of [{}, { apiKey: "not-valid-json" }]) {
      const stream = config.streamSimple({ id: "synth-model" }, { messages: [] }, options);
      assert.equal(stream.ended, true);
      assert.deepEqual(
        stream.events.map((e) => e.type),
        ["start", "error"],
      );
      assert.equal(stream.events[1].reason, "error");
      assert.equal(
        stream.events[1].error.errorMessage,
        "Missing or invalid Augment credentials. Run `omp login augment` or set AUGMENT_SESSION_AUTH.",
      );
      assert.equal(stream.events[1].error.errorStatus, 401);
      assert.equal(stream.events[1].error.errorId, createErrorId(OMP_ERROR_FLAG.AuthFailed));
    }
    assert.equal(fetchCalls, 0);
  } finally {
    hooks.deregister();
    globalThis.fetch = origFetch;
    if (savedAuth === undefined) delete process.env.AUGMENT_SESSION_AUTH;
    else process.env.AUGMENT_SESSION_AUTH = savedAuth;
    if (savedHome === undefined) delete process.env.HOME;
    else process.env.HOME = savedHome;
    rmSync(tempHome, { recursive: true, force: true });
  }
});
