import assert from "node:assert/strict";
import test from "node:test";
import {
  REDACTED_VALUE,
  canonicalizeSecurityKey,
  isPlainObject,
  isRedactedOutputKey,
  isSecretLikeKey,
  redactCosmosSecretObject,
  redactSecretLeaves,
  sanitizeCosmosErrorMessage,
  sanitizeErrorSnippet,
  sanitizeForDisplay,
  scrubPemBlocks,
  scrubSecretStrings,
  stripControlChars,
} from "../../cosmos/client-core.ts";
import { patchEventSource } from "../../cosmos/client/skills-triggers.ts";

// Dynamically assemble synthetic canaries so secret scanners stay clean.
function synth(tag) {
  return ["SYNTH", "REDACT", tag].join("_");
}

function synthJwt(tag) {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ sub: tag })).toString("base64url");
  const sig = ["SIG", tag, "0001"].join("_");
  return [header, payload, sig].join(".");
}

function synthJwe(tag) {
  const p1 = Buffer.from(JSON.stringify({ alg: "RSA-OAEP", enc: "A256GCM" })).toString("base64url");
  const p2 = ["ENC", "KEY", tag].join("_");
  const p3 = ["IV", tag, "1234"].join("_");
  const p4 = ["CIPHER", tag, "5678"].join("_");
  const p5 = ["TAG", tag, "9012"].join("_");
  return [p1, p2, p3, p4, p5].join(".");
}

function synthPem(label, body) {
  return `${"-----"}BEGIN ${label}${"-----"}\n${body}\n${"-----"}END ${label}${"-----"}`;
}

function escapeJsonDepth(str, depth) {
  let out = str;
  for (let i = 0; i < depth; i += 1) {
    out = JSON.stringify(out);
  }
  return out;
}

function makeMulberry32(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function medianMs(fn) {
  fn();
  const samples = [];
  for (let i = 0; i < 3; i += 1) {
    const t0 = performance.now();
    fn();
    samples.push(performance.now() - t0);
  }
  samples.sort((a, b) => a - b);
  return samples[1];
}

function repeatToLength(chunk, targetLen) {
  return chunk.repeat(Math.ceil(targetLen / chunk.length)).slice(0, targetLen);
}

test("redaction: differential parity table — must redact", () => {
  const X = synth("PARITY");
  const esc6 = escapeJsonDepth(JSON.stringify({ secret: X }), 6);
  const slash63 = `"secret": "${"\\".repeat(63)}"${X}"`;
  const longPrefix = `${"a".repeat(130)}_token=${X}`;

  const cases = [
    ["token-bearer", `token: Bearer ${X}`, []],
    ["access-token-bearer", `access_token=Bearer ${X}`, []],
    ["invalid-token-password", `Invalid token: password: ${X}`, []],
    ["empty-token-api-key", `token= api_key= ${X}`, []],
    ["secret-auth-basic", `secret: Authorization: Basic ${X}`, []],
    ["secret-x-api-key", `secret: x-api-key: a ${X}`, []],
    ["password-quoted-colon-invalid", `password: "a ${X}": invalid`, []],
    ["token-quoted-colon-expired", `token="a ${X}": expired`, []],
    ["quoted-auth-basic", `"Authorization": Basic ${X}`, []],
    ["quoted-cookie-comma-session", `"Cookie": a=b, session=${X}`, []],
    ["quoted-cookie-semi-session", `"Cookie": a=b; session=${X}`, []],
    ["err-cookie-quoted-sid", `[ERR] Cookie: "a", sid=${X}`, []],
    ["auth-newline-basic", `Authorization:\nBasic ${X}`, []],
    ["cookie-newline-sid", `Cookie:\na=b; sid=${X}`, []],
    ["cookie-u2028-api-key-newline", `Cookie: a=b;\u2028api_key=\n${X}`, []],
    ["cookie-multiline-quote-session", `Cookie: "a\nb"; session=${X}`, []],
    ["password-glued-token-eq-newline-status", `password=${X}token=\nstatus=ok`, ["status=ok"]],
    ["password-glued-token-colon-newline-status", `password: ${X}token:\nstatus: ok`, ["status: ok"]],
    ["json-db-dot-password", `{"db.password":"a ${X}"}`, []],
    ["json-user-space-password", `{"user password":"a ${X}"}`, []],
    ["x-token-escaped-quote", `x_token":"a ${X}`, []],
    ["x-forwarded-authorization", `X-Forwarded-Authorization: Basic ${X}`, []],
    ["json-secret-newline-value", `{"secret":\n  "a ${X}"}`, []],
    ["json-secret-newline-colon-value", `{"secret"\n:"a ${X}"}`, []],
    ["password-capital-newline", `Password:\n${X}`, []],
    ["api-token-eq-newline", `API_TOKEN=\n${X}`, []],
    ["x-api-key-newline", `X-Api-Key:\n${X}`, []],
    ["x-api-key-newline-seq", `x-api-key:\n- ${X}`, []],
    ["escaped-json-secret", `"secret":\\"a ${X}\\"`, []],
    ["password-nbsp-colon", `password\u00A0: ${X}`, []],
    ["bearer-nbsp", `Bearer\u00A0${X}`, []],
    ["long-130-char-prefix-token", longPrefix, []],
    ["escape-depth-6", esc6, []],
    ["backslashes-63", slash63, []],
    ["csi-9b-bearer", `\x9bBearer ${X}`, []],
    ["esc-lparen-bearer", `\x1b(Bearer ${X}`, []],
  ];

  for (const [label, input, keep] of cases) {
    const out = scrubSecretStrings(input);
    assert.equal(out.includes(X), false, `scrubSecretStrings leaked canary in ${label}: ${out}`);
    const objOut = redactCosmosSecretObject({ payload: input });
    assert.equal(objOut.payload.includes(X), false, `redactCosmosSecretObject leaked canary in ${label}`);
    for (const k of keep) {
      assert.ok(out.includes(k), `scrubSecretStrings dropped "${k}" in ${label}: ${out}`);
    }
  }
});

test("redaction: differential parity table — must preserve benign controls", () => {
  const X = synth("PRESERVE");
  const preserveExact = [
    ["max-tokens-exceeds", "max_tokens: 4096 exceeds the limit", ["4096", "exceeds the limit"]],
    ["max-tokens-nested-note", "max_tokens: 4096\n  note: keep", ["4096", "note: keep"]],
    ["token-seq-sibling", "token: x\n- note: keep", ["note: keep"]],
    ["secret-empty-comment-status", "secret:\n# c\nstatus: ok", ["# c", "status: ok"]],
    ["json-max-tokens", '{"max_tokens": 4096}', ["4096"]],
    ["max-tokens-field-required", "max_tokens: Field required", ["Field required"]],
    ["has-jwks-true", "has_jwks: true", ["true"]],
    ["user-secrets-unknown", "User Secrets: unknown", ["unknown"]],
    ["requires-authorization-true", "requires_authorization: true", ["true"]],
    ["webhook-id", "Webhook ID: wh-1", ["wh-1"]],
    ["token-id-ident", "tokenId", ["tokenId"]],
    ["has-jwks-ident", "hasJwks", ["hasJwks"]],
  ];

  for (const [label, input, expected] of preserveExact) {
    const out = scrubSecretStrings(input);
    for (const token of expected) {
      assert.ok(out.includes(token), `scrubSecretStrings dropped "${token}" in ${label}: ${out}`);
    }
  }

  const crOut = sanitizeErrorSnippet(`wh-1\rapi_key: ${X}`);
  assert.ok(crOut.includes("wh-1"), `expected wh-1 preserved in ${crOut}`);
  assert.equal(crOut.includes(X), false, `expected api_key canary redacted in ${crOut}`);

  const flowCookie = scrubSecretStrings(`{cookie: "sid=${X}", status: "ok"}`);
  assert.equal(flowCookie.includes(X), false, `expected cookie sid redacted in ${flowCookie}`);
  assert.ok(flowCookie.includes("status") && flowCookie.includes("ok"), `expected status preserved in ${flowCookie}`);

  const objKeep = redactCosmosSecretObject({ X_Forwarded_Cookie: "benign-val" });
  assert.equal(objKeep.X_Forwarded_Cookie, "benign-val");
});

test("redaction: Gap 1 — JSON, single-quoted containers, escaped depth 0..6, and fail-closed nesting", () => {
  const X = synth("CONTAINER");

  const singleQuoted = scrubSecretStrings(`secret: {'a': 'x} ${X}'}`);
  assert.equal(singleQuoted.includes(X), false, `single-quoted container leaked: ${singleQuoted}`);

  for (let depth = 0; depth <= 6; depth += 1) {
    const base = JSON.stringify({ status: "ok", secret: X, trailing_safe: `alive_${depth}` });
    const payload = depth === 0 ? base : escapeJsonDepth(base, depth);
    const out = scrubSecretStrings(payload);
    assert.equal(out.includes(X), false, `escaped depth ${depth} leaked: ${out}`);
    assert.ok(out.includes(`alive_${depth}`), `escaped depth ${depth} dropped trailing safe field: ${out}`);
    assert.ok(out.includes("ok"), `escaped depth ${depth} dropped status field: ${out}`);
  }

  const deep64 = `{"secret": ${"[".repeat(64)}"a"${"]".repeat(64)}, "trailing": "${X}"}`;
  const deep64Out = scrubSecretStrings(deep64);
  assert.ok(deep64Out.includes(X), `depth 64 must keep trailing sibling: ${deep64Out}`);

  const deep65 = `{"secret": ${"[".repeat(65)}"a"${"]".repeat(65)}, "trailing": "${X}"}`;
  const deep65Out = scrubSecretStrings(deep65);
  assert.equal(deep65Out.includes(X), false, `depth 65 must fail closed and swallow trailing sibling: ${deep65Out}`);

  const deepUnclosed = `${'{"nested":'.repeat(80)}"secret":"${X}`;
  const deepOut = scrubSecretStrings(deepUnclosed);
  assert.equal(deepOut.includes(X), false, "deep unclosed container (>64) must fail closed");

  const malformed = `{"secret": {"a": "${X}`;
  assert.equal(scrubSecretStrings(malformed).includes(X), false, "malformed unclosed secret object must fail closed");
});

test("redaction: Gap 2 — YAML block scalars, sequences, mappings, comments, tags, anchors, dual quotes", () => {
  const X = synth("YAML");

  const yamlCases = [
    ["block-comment-secret", `password: | # c\n  ${X}`, []],
    ["seq-with-comment", `secrets: # note\n  - ${X}`, []],
    ["block-indented-hash-and-sibling", `password: |\n  first\n  # ${X}\nstatus: ok`, ["status: ok"]],
    ["nested-credentials-note-block", `credentials:\n  note: |\n    # ${X}`, []],
    ["yaml-tag-vault", `password: !vault "a ${X}"`, []],
    ["yaml-anchor-mapping", `password: &pw\n  value: ${X}\nstatus: ok`, ["status: ok"]],
    ["yaml-dual-single-quote", `password: 'it''s ${X}'\nstatus: ok`, ["status: ok"]],
    ["yaml-multiline-plain-scalar", `password: first line\n  second ${X}\nstatus: ok`, ["status: ok"]],
    ["yaml-multiline-plain-bridged-indented-hash", `password: first line\n  second\n# bridge\n  # ${X}\nstatus: ok`, ["status: ok"]],
    ["yaml-folded-block", `api_key: >-\n  ${X}\nhealthy: true`, ["healthy: true"]],
  ];

  for (const [label, input, keep] of yamlCases) {
    const out = scrubSecretStrings(input);
    assert.equal(out.includes(X), false, `YAML case ${label} leaked canary: ${out}`);
    for (const k of keep) {
      assert.ok(out.includes(k), `YAML case ${label} dropped sibling "${k}": ${out}`);
    }
  }
});

test("redaction: Gap 3 — HTTP headers through both sanitizeErrorSnippet and redactCosmosSecretObject", () => {
  const X = synth("HDR");
  const headerCases = [
    ["cookie-quoted-pair", `Cookie: "a"="b"; session=${X}`],
    ["cookie-after-redacted", `Cookie: [REDACTED]; sid=${X}`],
    ["err-cookie-folded", `[ERR] Cookie: a=b;\n  sid=${X}`],
    ["auth-folded-cont", `Authorization: Basic\n  ${X}`],
    ["x-auth-bom-token", `x-auth-\uFEFFtoken: a ${X}`],
    ["auth-newline-basic", `Authorization:\nBasic ${X}`],
    ["cookie-newline-sid", `Cookie:\na=b; sid=${X}`],
    ["cookie-u2028-api-key", `Cookie: a=b;\u2028api_key=\n${X}`],
    ["cookie-multiline-quote", `Cookie: "a\nb"; session=${X}`],
    ["quoted-cookie-comma", `"Cookie": a=b, session=${X}`],
    ["quoted-cookie-semi", `"Cookie": a=b; session=${X}`],
    ["err-cookie-quoted", `[ERR] Cookie: "a", sid=${X}`],
    ["x-forwarded-auth", `X-Forwarded-Authorization: Basic ${X}`],
    ["x-api-key-newline", `X-Api-Key:\n${X}`],
    ["x-api-key-seq", `x-api-key:\n- ${X}`],
  ];

  for (const [label, sample] of headerCases) {
    const sn = sanitizeErrorSnippet(sample);
    const obj = redactCosmosSecretObject({ header: sample });
    assert.equal(sn.includes(X), false, `sanitizeErrorSnippet leaked ${label}: ${sn}`);
    assert.equal(obj.header.includes(X), false, `redactCosmosSecretObject leaked ${label}: ${obj.header}`);
  }
});

test("redaction: Gap 4 — ANSI, control chars, invisible boundaries, JWT/JWE, Bearer collapse", () => {
  const X = synth("ANSI");
  const jwt = synthJwt("JWT4");
  const jwe = synthJwe("JWE5");
  const tokParts = ["TOK", "SPLIT", "SECRET"];
  const accessToken = tokParts.join("_");
  const ansiSplitToken = `${tokParts[0]}_${tokParts[1]}\x1b[31m_${tokParts[2]}`;

  const cases = [
    ["password-charset-csi", `password\x1b(B\x1b[m=${X}`],
    ["api-key-9b-csi", `api_\x9b31mkey: ${X}`],
    ["failed-csi-bearer", `failed\x1b[0mBearer ${X}`],
    ["bearer-csi-value", `Bearer\x1b[0m${X}`],
    ["failed-nul-bearer", `failed\x00Bearer ${X}`],
    ["bearer-nul-value", `Bearer\x00${X}`],
    ["password-u2028-nul-json", `password=q\u2028\x00"secret": "a ${X}"`],
    ["password-bearer-zwsp-bang", `password=Bearer\u200Babc!${X}`],
    ["token-bearer-bang", `token: Bearer abc!${X}`],
    ["jwe-under-token", `token: ${jwe}`],
    ["jwt-zwsp-api-key", `${jwt}\u200Bapi_key=${X}`],
    ["esc-bracket-zwsp-bearer", `\x1b[\u200bBearer ${X}`],
    ["nested-esc-bracket-bearer", `\x1b[\x1b[0m31mBearer ${X}`],
    ["double-bearer-zwsp", `Bearer \u200BBearer ${X}`],
  ];

  for (const [label, sample] of cases) {
    const out = sanitizeErrorSnippet(sample);
    assert.equal(out.includes(X), false, `sanitizeErrorSnippet leaked X in ${label}: ${out}`);
    assert.equal(out.includes(jwe), false, `sanitizeErrorSnippet leaked JWE in ${label}: ${out}`);
    assert.equal(out.includes(jwt), false, `sanitizeErrorSnippet leaked JWT in ${label}: ${out}`);
    assert.equal(scrubSecretStrings(scrubSecretStrings(sample)), scrubSecretStrings(sample), `idempotency failed on ${label}`);
  }

  const splitOut = sanitizeErrorSnippet(`err=${ansiSplitToken} done`, accessToken);
  assert.equal(splitOut.includes(accessToken), false, "ANSI-split accessToken must be redacted");
  assert.equal(splitOut.includes(tokParts[2]), false, "ANSI-split accessToken tail must be redacted");

  const canonicalized = canonicalizeSecurityKey("api_\u200Bkey");
  assert.equal(canonicalized, "apikey");
  assert.equal(canonicalizeSecurityKey("api_\x9b31mkey"), "apikey");

  const ls = "a\u2028b\u2029c\x00d";
  assert.ok(stripControlChars(ls).includes("\u2028") && stripControlChars(ls).includes("\u2029"));
  assert.equal(stripControlChars(ls).includes("\x00"), false);
  const disp = sanitizeForDisplay(ls);
  assert.equal(disp.includes("\u2028"), false);
  assert.equal(disp.includes("\u2029"), false);
  assert.equal(disp.includes("\x00"), false);
});

test("redaction: Gap 5 — expanded vocabulary, object-tree redaction, key scrubbing, reserved names, __proto__", () => {
  const X = synth("VOCAB");

  for (const key of ["AWS_SECRET_ACCESS_KEY", "SECRET_KEY", "API_KEY_2", "passphrase"]) {
    assert.equal(isSecretLikeKey(key), true, `expected isSecretLikeKey(${key}) === true`);
    assert.equal(scrubSecretStrings(`${key}=${X}`).includes(X), false, `expected ${key} redacted`);
  }

  // Header classification on object keys vs underscore non-header name.
  const hdrObj = redactCosmosSecretObject({
    "X-Forwarded-Cookie": `sid=${X}`,
    "set-cookie": `sid=${X}`,
    [`prefix\u200BCookie`]: `sid=${X}`,
    X_Forwarded_Cookie: "keep-underscore",
  });
  assert.equal(hdrObj["X-Forwarded-Cookie"], REDACTED_VALUE);
  assert.equal(hdrObj["set-cookie"], REDACTED_VALUE);
  assert.equal(Object.values(hdrObj).some((v) => String(v).includes(X)), false);
  assert.equal(hdrObj.X_Forwarded_Cookie, "keep-underscore");

  // Key scrubbing & reserved genuine names + #2 suffix cursor.
  const dirtyKey = `Bearer\u200B${X}`;
  const scrubbedObj = redactCosmosSecretObject({ [dirtyKey]: "val" });
  const scrubbedKeys = Object.keys(scrubbedObj);
  assert.equal(scrubbedKeys.some((k) => k.includes(X)), false, `object key leaked canary: ${scrubbedKeys.join(",")}`);

  const leafScrubbed = redactSecretLeaves({ [dirtyKey]: "val" });
  assert.equal(Object.keys(leafScrubbed).some((k) => k.includes(X)), false);

  const dirty1 = `Bearer\u200B${synth("K1")}`;
  const dirty2 = `Bearer\u200B${synth("K2")}`;
  const collisionBase = scrubSecretStrings(dirty1);
  assert.equal(collisionBase, scrubSecretStrings(dirty2), "dirty keys must scrub to same collision base");
  const colliding = redactCosmosSecretObject({
    [dirty1]: "scrub-1",
    [dirty2]: "scrub-2",
    [collisionBase]: "genuine-reserved",
  });
  assert.equal(colliding[collisionBase], "genuine-reserved", "reserved genuine key name must keep its own value even when listed after dirty keys");
  assert.equal(colliding[`${collisionBase}#2`], "scrub-1", "first colliding scrubbed key must get #2 suffix");
  assert.equal(colliding[`${collisionBase}#3`], "scrub-2", "second colliding scrubbed key must get #3 suffix");

  // Prototype pollution safety (Object.fromEntries keeps __proto__ as an own data property without mutating Object.prototype).
  const polluted = JSON.parse(`{"__proto__":{"polluted":true},"constructor":"bad","safe":"ok","token":"${X}"}`);
  const safeOut = redactCosmosSecretObject(polluted);
  assert.equal(isPlainObject(safeOut), true);
  assert.equal(Object.getPrototypeOf(safeOut), Object.prototype);
  assert.equal(({}).polluted, undefined);
  assert.equal(Object.hasOwn(safeOut, "__proto__"), true);
  assert.deepEqual(safeOut["__proto__"], { polluted: true });
  assert.equal(safeOut.safe, "ok");
  assert.equal(safeOut.token, REDACTED_VALUE);

  // Structural-only number/boolean pass-through (value-level exemption; isRedactedOutputKey itself remains true).
  const structural = redactCosmosSecretObject({ max_tokens: 4096, has_jwks: true, secret_token: X });
  assert.equal(structural.max_tokens, 4096);
  assert.equal(structural.has_jwks, true);
  assert.equal(structural.secret_token, REDACTED_VALUE);

  assert.equal(isRedactedOutputKey("api_key"), true);
  assert.equal(isRedactedOutputKey("max_tokens"), true);

  const errMsg = sanitizeCosmosErrorMessage(new Error(`boom token=${X}`));
  assert.equal(errMsg.includes(X), false);
});

test("redaction: patchEventSource preserves wire identity for distinct channel keys and keeps hidden secrets intact", async () => {
  const hiddenSecret = synth("SLACKSEC");
  const baseSource = {
    event_source_id: "es-wire-1",
    name: "wire-test",
    event_source_type: 1,
    active: true,
    resource_version: "7",
    slack_config: {
      channel: "C_ORIGINAL",
      signing_secret: hiddenSecret,
    },
  };

  let capturedUpdate = null;
  const transport = {
    postJson: async (endpoint, body) => {
      if (endpoint === "/cloud-triggers/event-sources/get") {
        return { event_source_json: JSON.stringify(baseSource) };
      }
      if (endpoint === "/cloud-triggers/event-sources/update") {
        capturedUpdate = JSON.parse(body.event_source_json);
        return {
          event_source_json: JSON.stringify({
            ...capturedUpdate,
            resource_version: "8",
          }),
        };
      }
      throw new Error(`Unexpected endpoint: ${endpoint}`);
    },
  };

  await patchEventSource(transport, {
    eventSourceId: "es-wire-1",
    expectedResourceVersion: 7,
    configPatch: {
      slack_config: {
        "cha\u200Bnnel": "C_ZWSP",
        " channel ": "C_PADDED",
      },
    },
  });

  assert.ok(capturedUpdate, "expected update payload captured");
  assert.equal(capturedUpdate.slack_config.channel, "C_ORIGINAL");
  assert.equal(capturedUpdate.slack_config["cha\u200Bnnel"], "C_ZWSP");
  assert.equal(capturedUpdate.slack_config[" channel "], "C_PADDED");
  assert.equal(capturedUpdate.slack_config.signing_secret, hiddenSecret);
});

test("redaction: PEM scrubbing handles complete and truncated blocks without leaking body", () => {
  const body = synth("PEMBODY");
  assert.equal(scrubPemBlocks(synthPem("PRIVATE KEY", body)).includes(body), false);
  const truncated = `${"-----"}BEGIN PRIVATE KEY${"-----"}\n${body}\ntruncated`;
  assert.equal(scrubPemBlocks(truncated).includes(body), false);
});

test("redaction: seeded idempotency and leak fuzz (~2,100 fragments)", () => {
  const rng = makeMulberry32(0x5eed1234);
  const canary = synth("FUZZ");
  const headerKeys = ["Authorization", "Cookie", "x-api-key"];
  const scalarKeys = ["token", "password", "secret", "api_key"];
  const allKeys = [...scalarKeys, "secrets", ...headerKeys];
  const seps = [": ", "=", ":\n", "=\n", "\u00A0: ", "\n  :\n"];
  const scalarIntros = ["", "Bearer ", "Bearer\u200B", "-bearer ", "!vault ", "&tag "];
  const headerIntros = ["", "Bearer ", "Basic ", "Bearer\u200B", "-bearer "];
  const allIntros = ["", "Bearer ", "Basic ", "Bearer\u200B", "-bearer ", "!vault ", "&tag "];
  const commonWrappers = [
    (k, s, i, v) => `${k}${s}${i}${v}`,
    (k, s, i, v) => `{"${k}": "${i}${v}", "status": "ok"}`,
    (k, s, i, v) => `${k}: | # c\n  ${v}\nstatus: ok`,
    (k, s, i, v) => `${k}: |\n# c\n  ${v}\nstatus: ok`,
    (k, s, i, v) => `${k}:\n  "first\n${i}${v}"\nstatus: ok`,
    (k, s, i, v) => `${k}: |\r  ${v}\rstatus: ok`,
    (k, s, i, v) => `{${k}: !${i}${v} }`,
    (k, s, i, v) => `secrets: ${k}${s}${i}${v}`,
    (k, s, i, v) => `${k}: {'a': '${v}'}`,
    (k, s, i, v) => `${k}${s}\x1b[31m${i}${v}`,
  ];
  const headerOnlyWrappers = [
    (k, _s, i, v) => `${k}: a=b;\u2028${i}session=${v}`,
  ];
  const allWrappers = [...commonWrappers, ...headerOnlyWrappers];
  const structuralWrappers = [
    (_s, i, v) => `{"secrets": "${i}${v}", "status": "ok"}`,
    (_s, _i, v) => `secrets: | # c\n  ${v}\nstatus: ok`,
    (_s, _i, v) => `secrets: |\n# c\n  ${v}\nstatus: ok`,
    (_s, _i, v) => `secrets:\u2028  - ${v}`,
    (_s, _i, v) => `secrets: {'a': '${v}'}`,
    (_s, _i, v) => `secrets: token=${v}`,
    (_s, _i, v) => `secrets: secrets: token=${v}`,
  ];

  // Explicit nested-introducer idempotency probe.
  const nested = `secrets: secrets: token=${canary}`;
  const nestedOnce = scrubSecretStrings(nested);
  assert.equal(nestedOnce.includes(canary), false, `nested canary leaked: ${nestedOnce}`);
  assert.equal(scrubSecretStrings(nestedOnce), nestedOnce, "nested secrets idempotency failed");

  const pick = (arr) => arr[Math.floor(rng() * arr.length)];
  const count = 2100;
  for (let idx = 0; idx < count; idx += 1) {
    const bucket = idx % 3;
    let sample;
    if (bucket === 0) {
      sample = pick(allWrappers)(pick(headerKeys), pick(seps), pick(headerIntros), canary);
    } else if (bucket === 1) {
      const sep = pick(seps);
      const intros = sep.includes("=")
        ? scalarIntros.filter((s) => !s.startsWith("!") && !s.startsWith("&"))
        : scalarIntros;
      sample = pick(commonWrappers)(pick(scalarKeys), sep, pick(intros), canary);
    } else {
      sample = pick(structuralWrappers)(pick(seps), pick(scalarIntros), canary);
    }
    const once = scrubSecretStrings(sample);
    const twice = scrubSecretStrings(once);
    assert.equal(once.includes(canary), false, `fuzz #${idx} leaked canary: ${sample} -> ${once}`);
    assert.equal(twice, once, `fuzz #${idx} not idempotent: ${sample} -> ${once} -> ${twice}`);
  }

  // Unconstrained mixed fuzz: assert idempotency across arbitrary key/wrapper/intro combinations.
  for (let idx = 0; idx < 500; idx += 1) {
    const sample = pick(allWrappers)(pick(allKeys), pick(seps), pick(allIntros), canary);
    const once = scrubSecretStrings(sample);
    const twice = scrubSecretStrings(once);
    assert.equal(twice, once, `mixed fuzz #${idx} not idempotent: ${sample} -> ${once} -> ${twice}`);
  }
});

test("redaction: B-14 differential fuzz regressions (idempotency, HARD boundaries, headers, Bearer)", () => {
  const X = synth("B14");
  const cases = [
    ["bug1-bearer-redacted-secret-colon", `type: bearer\ncredentials:="a ${X}": invalid`, [": invalid"]],
    ["bug2a-auth-u2028-cookie", `ok \u200BAuthorization=\u2028a=b; session=${X}\nstatus=ok`, ["status=ok"]],
    ["bug2b-api-key-cr-u2028", `\napi_\u200Bkey=\ra=b;\u2028api_key=\n${X}: invalid`, ["invalid"]],
    ["bug2c-tokens-nbsp-u2028-quoted", `ok \ntokens\u00A0: \u2028"${X}": invalid`, [": invalid"]],
    ["bug2d-secrets-u2028-quoted", `ok \u2028secrets\u00A0: \u2028"a ${X}": invalid`, [": invalid"]],
    ["bug3-yaml-indent-u2028", `failed, password:\n  \u2028'${X}': invalid`, []],
    ["bug4a-x-api-key-semi", `X-Api-Key=;${X}token=\nstatus=ok`, ["status=ok"]],
    ["bug4b-auth-comma-array", `-  Authorization : , ["x","${X}"] token=`, []],
    ["bug4c-x-forwarded-auth-crlf-semi", `{\rX-Forwarded-Authorization=\r\n;"${X}"\nstatus: ok`, ["status: ok"]],
    ["bug4d-cookie-newline-semi", `failed;Cookie=\na=b; session=${X}\nstatus=ok`, ["status=ok"]],
    ["bug4e-proxy-auth-newline-comma", `[ERR] \x9b31mProxy-Authorization=\r\na=b, session=${X}: invalid`, []],
    ["bug5-signing-secret-bom-bearer-zwsp", `signing_secret:\n\uFEFFBearer\u200B${X}: invalid`, ["invalid"]],
    ["bug6-bearer-esc-lparen-signing-secret", `type: bearer\n\x1b(Bsigning_secret:\n  \r"a ${X}"`, []],
    ["fuzz-bearer-hard-trimmed-key", `type: bearer\n\u00A0signi\u2029ng_secret='${X}'\n`, []],
    ["fuzz-yaml-dangling-child-key", `failed, \uFEFFcredentials:\n\n  api_key=\n${X}; status=ok`, ["; status=ok"]],
    ["fuzz-yaml-dangling-child-esc-lparen", `failed;\u00A0secrets:\n  \x1b(Btoken=\n${X} token=`, [" token="]],
    ["quoted-space-not-rule4-sibling", `secret:\n"a ${X}": invalid`, [": invalid"]],
    ["yaml-dash-quoted-space-not-rule4-sibling", `- secret\n  :\n"a ${X}": invalid`, [": invalid"]],
    ["yaml-tag-before-bare-stop", `secret:\n!${X} , status=ok`, [", status=ok"]],
  ];

  for (const [label, sample, keep] of cases) {
    const once = scrubSecretStrings(sample);
    const twice = scrubSecretStrings(once);
    assert.equal(once.includes(X), false, `scrubSecretStrings leaked canary in ${label}: ${once}`);
    assert.equal(twice, once, `idempotency failed in ${label}: ${once} -> ${twice}`);
    assert.equal(once.includes("[REDACTED]]"), false, `corrupted marker in ${label}: ${once}`);
    for (const k of keep) {
      assert.ok(once.includes(k), `dropped "${k}" in ${label}: ${once}`);
    }
    const errOut = sanitizeErrorSnippet(sample);
    assert.equal(errOut.includes(X), false, `sanitizeErrorSnippet leaked canary in ${label}: ${errOut}`);
  }

  // Exact marker preservation on bug 1 & bug 5.
  assert.equal(
    scrubSecretStrings(`type: bearer\ncredentials:="a ${X}": invalid`),
    "type: Bearer [REDACTED_SECRET]: invalid",
  );
  assert.equal(
    scrubSecretStrings(`signing_secret:\n\uFEFFBearer\u200B${X}: invalid`),
    "[REDACTED_SECRET] invalid",
  );
});

test("redaction: M-5..M-13 and M-15 parity cases and negative controls", () => {
  const X = synth("MFIX");
  const redactCases = [
    ["m5-password-multiline-dquote", `password:\n  "first\n${X}"\nstatus: ok`, ["status: ok"]],
    ["m5-json-secret-multiline-dquote", `{"secret":\n  "first\n${X}"}`, []],
    ["m5-password-multiline-squote", `password:\n  'first\n${X}'\nstatus: ok`, ["status: ok"]],
    ["m5-auth-multiline-dquote", `Authorization:\n  "first\n${X}"`, []],
    ["m5-credentials-multiline-obj", `credentials:\n  {\n"value": "${X}"\n}`, []],
    ["m5-json-secret-multiline-status", `{"secret":\n  "a ${X}", "status":"ok"}`, ["status", "ok"]],
    ["m6-credentials-nested-password-multiline", `credentials:\n  password: "first\n${X}"`, []],
    ["m7-password-bang-comma-status", `password: !${X}, status: ok`, ["status: ok"]],
    ["m7-flow-password-bang", `{password: !${X} }`, []],
    ["m7-password-amp-semi-status", `password: &${X}; status: ok`, ["status: ok"]],
    ["m8-oauth2-bearer-flag", `curl --oauth2-bearer ${X} https://example.invalid`, ["https://example.invalid"]],
    ["m8-x-bearer", `x-bearer ${X}`, []],
    ["m8-api-bearer", `api-Bearer ${X}`, []],
    ["m9-password-comment-then-value", `password:\n# explanation\n${X}`, []],
    ["m12-password-pipe-comment-then-indented-value", `password: |\n# c\n  ${X}\nstatus: ok`, ["status: ok"]],
    ["m10-token-later-line-colon", `token\n  :\n${X}`, []],
    ["m10-json-secret-later-line-colon", `{"secret"\n  :\n"${X}"}`, []],
    ["m10-json-secret-later-line-multiline", `{"secret"\n  : "first\n${X}"}`, []],
    ["m11-password-pipe-cr", `password: |\r  ${X}\rstatus: ok`, ["status: ok"]],
    ["m11-secrets-u2028-seq", `secrets:\u2028  - ${X}`, []],
    ["m11-credentials-cr-note", `credentials:\r  note: ${X}`, []],
    ["m11-api-key-cr-a-cr", `api_key:\r  a\r${X}`, []],
    ["m13-token-redacted-dot-cont", `token: [REDACTED].${X}`, []],
    // Wave 1 Round 2 aligned fixes (N-1..N-7, M-13).
    ["n1-password-multiline-dquote-colon", `password:\n  "first\n${X}": invalid`, [": invalid"]],
    ["n1-password-multiline-squote-colon", `password:\n  'first\n${X}': invalid`, [": invalid"]],
    ["n1-signing-secret-u2028-dquote-colon", `signing_secret: \u2028  "first\n${X}": invalid`, [": invalid"]],
    ["n1-auth-multiline-dquote-colon", `Authorization:\n  "first\n${X}": invalid`, []],
    ["n1-json-secret-multiline-dquote-colon", `{"secret":\n  "first\n${X}": "ignored"}`, ["ignored"]],
    ["n1-password-multiline-key-more-sibling", `password:\n  "a\n  b": x\n  more: ${X}\nstatus: ok`, ["status: ok"]],
    ["n2-password-cr-status", `password:\n${X}\rstatus: ok`, []],
    ["n2-token-eq-cr-status", `token=\n${X}\rstatus=ok`, []],
    ["n2-auth-u2028-status", `Authorization:\n${X}\u2028status: ok`, []],
    ["n2-password-cr-max-tokens", `password:\n${X}\rmax_tokens: 4096`, []],
    ["n2-password-quoted-cr-status", `password:\n"${X}\rstatus": ok`, [": ok"]],
    ["n2-password-quoted-dot-cr-status", `password:\n"${X}.\rstatus": ok`, [": ok"]],
    ["n2-password-space-cr-colon-ok", `password:\n${X} \r: ok`, [": ok"]],
    ["n2-password-nl-colon-ok", `password:\n${X}\n: ok`, [": ok"]],
    ["n2-password-quoted-bearer-zwsp", `password:\n"Bearer\u200B${X}": ok`, []],
    ["n3-password-pipe-comment-quoted", `password: | # c\n  "abc"\n  ${X}\nstatus: ok`, ["status: ok"]],
    ["n3-secrets-folded-comment-bracket", `secrets: >- # f\n  [dev]\n  ${X}\nstatus: ok`, ["status: ok"]],
    ["n3-password-pipe-comment-braces", `password: | # c\n  {a: b}\n  ${X}\nstatus: ok`, ["status: ok"]],
    ["n5-bearer-zwsp-token-eq", `Bearer\u200B${X}_token=`, []],
    ["n5-bearer-zwsp-secret-eq", `Bearer\u200B${X}_secret==`, []],
    ["n5-oauth2-bearer-zwsp-token-eq", `--oauth2-bearer\u200B${X}_token=`, []],
    ["n6-password-tag-chain", `password:\n!a !${X} \nq`, ["q"]],
    ["n7-password-x-token-pipe-seq", `password: x token: |\n  child\n- ${X}`, []],
    ["n7-token-x-token-pipe-seq", `token: x token: |\n  child\n- ${X}`, []],
    ["n7-auth-x-token-pipe-seq", `Authorization: x token: |\n  child\n- ${X}`, []],
    ["m13-bearer-redacted-dot-cont", `Bearer [REDACTED].${X}`, []],
    ["m13-token-bearer-redacted-dot-cont", `token: Bearer [REDACTED].${X}`, []],
  ];

  for (const [label, sample, keep] of redactCases) {
    const once = scrubSecretStrings(sample);
    const twice = scrubSecretStrings(once);
    assert.equal(once.includes(X), false, `scrubSecretStrings leaked canary in ${label}: ${once}`);
    assert.equal(twice, once, `idempotency failed in ${label}: ${once} -> ${twice}`);
    for (const k of keep) {
      assert.ok(once.includes(k), `dropped "${k}" in ${label}: ${once}`);
    }
  }

  // M-15: trailing boundary-recognized bearer introducer (comma and end-of-input).
  for (const [label, sample] of [
    ["m15-bearer-zwsp-comma", "Bearer bearer\u200b,"],
    ["m15-bearer-zwsp-eof", "Bearer bearer\u200b"],
  ]) {
    const once = scrubSecretStrings(sample);
    const twice = scrubSecretStrings(once);
    assert.equal(twice, once, `idempotency failed in ${label}: ${once} -> ${twice}`);
  }

  // Negative controls.
  const commentOnly = scrubSecretStrings("password:\n# explanation\nstatus: ok");
  assert.ok(commentOnly.includes("# explanation"), `expected comment preserved: ${commentOnly}`);
  assert.ok(commentOnly.includes("status: ok"), `expected status preserved: ${commentOnly}`);

  const plainCommentSibling = scrubSecretStrings("password: v\n  # note\nstatus: ok");
  assert.ok(plainCommentSibling.includes("status: ok"), `expected status preserved: ${plainCommentSibling}`);

  const underscoreBearer = scrubSecretStrings(`x_bearer ${X}`);
  assert.ok(underscoreBearer.includes(X), `x_bearer must NOT trigger Bearer redaction: ${underscoreBearer}`);

  const redactedMarker = "type: Bearer [REDACTED_SECRET]: invalid";
  assert.equal(scrubSecretStrings(redactedMarker), redactedMarker, "already-redacted Bearer marker must be idempotent");

  // N-2: quoted JWT key must not act as a sibling (check JWT absence directly).
  const sibJwt = synthJwt("SIB");
  const sibJwtSample = `password:\n"${sibJwt}": x`;
  const sibJwtOnce = scrubSecretStrings(sibJwtSample);
  assert.equal(sibJwtOnce.includes(sibJwt), false, `scrubSecretStrings leaked JWT in n2-password-quoted-jwt-sib: ${sibJwtOnce}`);
  assert.equal(scrubSecretStrings(sibJwtOnce), sibJwtOnce, "idempotency failed in n2-password-quoted-jwt-sib");

  // N-4: exact JWE redaction outputs (Bearer consumes trailing JWT/JWE whole).
  const jwe = synthJwe("N4");
  for (const [label, sample, expected] of [
    ["n4-bearer-jwe", `Bearer ${jwe}`, "Bearer [REDACTED]"],
    ["n4-bearer-zwsp-jwe", `Bearer\u200B${jwe}`, "Bearer [REDACTED]"],
    ["n4-bearer-prefix-jwe", `Bearer abc.${jwe}`, "Bearer [REDACTED]"],
    ["n4-oauth2-bearer-jwe", `curl --oauth2-bearer ${jwe} u`, "curl --oauth2-Bearer [REDACTED] u"],
    ["n4-token-prefix-jwe", `token: abc.${jwe}`, "[REDACTED_SECRET]"],
  ]) {
    assert.equal(scrubSecretStrings(sample), expected, `unexpected output for ${label}`);
  }

  // Additional Wave 1 Round 2 unchanged negative controls.
  for (const [label, sample, expected] of [
    ["ctrl-password-status", "password:\nstatus: ok", "password:\nstatus: ok"],
    ["ctrl-password-quoted-host", 'password:\n"db.host": x', 'password:\n"db.host": x'],
    ["ctrl-password-cr-status", "password:\n\rstatus: ok", "password:\nstatus: ok"],
    ["ctrl-password-cr-quoted-status", 'password:\n\r"status": ok', 'password:\n"status": ok'],
  ]) {
    assert.equal(scrubSecretStrings(sample), expected, `unexpected control output for ${label}`);
  }

  const underscoreZwspBearer = scrubSecretStrings(`x_bearer\u200B${X}_token=`);
  assert.ok(underscoreZwspBearer.includes(X), `x_bearer\\u200B must NOT trigger Bearer redaction: ${underscoreZwspBearer}`);
});

test("redaction: Wave 1 Round 3 aligned fixes (P-1..P-4) and controls", () => {
  const X = synth("R3X");
  const Y = synth("R3Y");
  const jwt = synthJwt("R3");

  const exactCases = [
    // P-1: whitespace-only child lines (\u00a0, \u3000) match runEndWs
    ["p1-pipe-nbsp-line", `password: |\n  \u00a0\n  ${X}\nstatus: ok`, "[REDACTED_SECRET]\nstatus: ok"],
    ["p1-pipe-ideographic-space-line", `password: |\n  a\n\u3000\n  ${X}\nstatus: ok`, "[REDACTED_SECRET]\nstatus: ok"],
    ["p1-token-space-nl-nbsp-unchanged", "token: \n  \u00a0", "token: \n  \u00a0"],
    ["p1-token-nl-nbsp-status-unchanged", "token:\n\u00a0\nstatus: ok", "token:\n\u00a0\nstatus: ok"],
    // P-2: HARD-split quoted keys on nested multiline values
    ["p2-split-pass-cr-word", `credentials:\n  "pass\rword": "first\n${X}"\nstatus: ok`, "[REDACTED_SECRET]\nstatus: ok"],
    ["p2-split-api-u2028-key", `credentials:\n  "api_\u2028key": "first\n${X}"\nstatus: ok`, "[REDACTED_SECRET]\nstatus: ok"],
    ["p2-split-multiline-pass-cr-word", `credentials:\n  "a\n  pass\rword": "first\n${X}"\nstatus: ok`, "[REDACTED_SECRET]\nstatus: ok"],
    ["p2-split-password-cr-space", `credentials:\n  "password\r ": "first\n${X}"\nstatus: ok`, "[REDACTED_SECRET]\nstatus: ok"],
    ["p2-split-multiline-password-cr-colon", `credentials:\n  "a\n  password"\r: "first\n${X}"\nstatus: ok`, "[REDACTED_SECRET]\nstatus: ok"],
    // P-3: credential before a HARD-split key is redacted first
    ["p3-bearer-zwsp-cr-api-key", `Bearer\u200b${X}\rapi_key=${Y}`, "Bearer [REDACTED][REDACTED_SECRET]"],
    ["p3-bearer-zwsp-u2028-auth-basic", `Bearer\u200b${X}\u2028Authorization: Basic ${Y}`, "Bearer [REDACTED][REDACTED_HEADER]"],
    ["p3-x-bearer-zwsp-cr-api-key", `x-bearer\u200b${X}\rapi_key=${Y}`, "x-Bearer [REDACTED][REDACTED_SECRET]"],
    ["p3-quoted-bearer-cr-api-key", `"Bearer ${X}\rapi_key": ${Y}`, `"Bearer [REDACTED][REDACTED_SECRET]`],
    ["p3-quoted-jwt-cr-api-key", `"${jwt}\rapi_key": ${Y}`, `"[REDACTED_JWT][REDACTED_SECRET]`],
    // P-4: unquoted sibling with embedded Bearer
    ["p4-password-nl-x-bearer", `password:\nx-bearer\u200b${X}: invalid`, "[REDACTED_SECRET]Bearer [REDACTED] invalid"],
    ["p4-password-nl-oauth2-bearer", `password:\n--oauth2-bearer\u200b${X}: invalid`, "[REDACTED_SECRET]Bearer [REDACTED] invalid"],
    ["p4-token-eq-nl-x-bearer", `token=\nx-bearer\u200b${X}=ok`, "[REDACTED_SECRET]Bearer [REDACTED]"],
    // Controls
    ["ctrl-foo-api-key", `foo_api_key=${Y}`, "[REDACTED_SECRET]"],
    ["ctrl-wh-1-cr-api-key", `wh-1\rapi_key: ${Y}`, "wh-1[REDACTED_SECRET]"],
    ["ctrl-quoted-wh-1-cr-api-key-space", `"wh-1\rapi_key ": ${Y}`, `"wh-1[REDACTED_SECRET]`],
    ["ctrl-x-underscore-bearer-zwsp-cr-api-key", `x_bearer\u200bZ\rapi_key=${Y}`, "x_bearerZ[REDACTED_SECRET]"],
  ];

  for (const [label, input, expected] of exactCases) {
    const once = scrubSecretStrings(input);
    assert.equal(once, expected, `unexpected output for ${label}`);
    assert.equal(scrubSecretStrings(expected), expected, `idempotency failed for ${label}`);
  }

  // Object path checks (first two P-3 rows)
  const p3ObjCases = [
    ["p3-obj-api-key", `Bearer\u200b${X}\rapi_key=${Y}`, "Bearer [REDACTED][REDACTED_SECRET]"],
    ["p3-obj-auth-basic", `Bearer\u200b${X}\u2028Authorization: Basic ${Y}`, "Bearer [REDACTED][REDACTED_HEADER]"],
  ];
  for (const [label, input, expected] of p3ObjCases) {
    const objOut = redactCosmosSecretObject({ note: input });
    assert.equal(objOut.note, expected, `unexpected object output for ${label}`);
  }

  // Snippet path checks (first two P-3 rows)
  for (const [label, input, expected] of p3ObjCases) {
    const snipOut = sanitizeErrorSnippet(input);
    assert.equal(snipOut.includes(X), false, `sanitizeErrorSnippet leaked X in ${label}: ${snipOut}`);
    assert.equal(snipOut.includes(Y), false, `sanitizeErrorSnippet leaked Y in ${label}: ${snipOut}`);
    assert.equal(snipOut, expected, `unexpected snippet output for ${label}`);
  }
});

test("redaction: adversarial O(N) timing suite (64 KB < 10 ms, 256 KB linear scaling)", () => {
  const X = synth("TIME");
  const repeatIntact = (chunk, targetLen, tail = "") => {
    const avail = Math.max(0, targetLen - tail.length);
    return chunk.repeat(Math.floor(avail / chunk.length)) + tail;
  };
  const cases = [
    ["eyJ-zwsp-bang", (n) => `${"eyJ\u200B".repeat(Math.floor((n - 4) / 4))}.x!`],
    ["eyJ-zwsp-dot-xx", (n) => `${"eyJ\u200B".repeat(Math.floor((n - 12) / 4))}.aaaaaaaa.xx`],
    ["repeated-eyJ-zwsp", (n) => repeatToLength("eyJaaaaaaaa.bbbbbbbb.cccc\u200B", n)],
    ["a-zwsp-runs", (n) => repeatToLength("a\u200B", n)],
    ["password-eq-a-zwsp-colon", (n) => `password=${repeatToLength("a\u200Bbbbb:", n - 9)}`],
    ["password-eq-slash-zwsp", (n) => `password=${repeatToLength("\\\u200B", n - 9)}`],
    ["repeated-token-status", (n) => repeatIntact("token: ", n, "\nstatus: ok")],
    ["repeated-secrets-4096", (n) => repeatIntact("secrets: ", n, "4096")],
    ["repeated-secrets-quoted", (n) => repeatIntact("secrets: ", n, `"a ${X}"`)],
    ["repeated-secrets-token-eq", (n) => repeatIntact("secrets: ", n, `token=${X}`)],
    ["mixed-depth-quotes-colon", (n) => repeatToLength(`"a'b\\":c"':`, n)],
    ["repeated-cookie-semi", (n) => repeatIntact("Cookie: a; ", n)],
    ["repeated-hash-token-pipe", (n) => repeatIntact("#token: |\n", n)],
    ["a-token-pipe-hash", (n) => `a ${repeatIntact("token:| #", n - 2)}`],
    ["a-token-hash", (n) => `a ${repeatIntact("token:#", n - 2)}`],
    ["long-indent-token-comma", (n) => `${" ".repeat(1024)}${repeatIntact("token:,", n - 1024)}`],
    ["repeated-ansi-esc-osc", (n) => repeatToLength("\x1b[\x1b]\x9d", n)],
    ["deep-unclosed-containers", (n) => repeatToLength('{"secret":[', n)],
    ["pem-blocks", (n) => repeatToLength(`${synthPem("PRIVATE KEY", X)}\n`, n)],
    // Fix 3 / M-14: 11 new adversarial shapes.
    ["backslash-quote-a", (n) => `${"\\".repeat(Math.floor(n / 2))}"${"a".repeat(Math.floor(n / 2))}`],
    ["tokens-bang-lparen", (n) => repeatIntact("tokens:!(", n)],
    ["m3-tag-chain", (n) => {
      const k = Math.floor((n - 1) / 11);
      return `${"!tokens:".repeat(k)} ${"!a ".repeat(k)}`;
    }],
    ["x-token-chain-indent-y", (n) => {
      const k = Math.floor((n - 4) / 11);
      return `x ${"token: ".repeat(k)}a\n${"  y\n".repeat(k)}`;
    }],
    ["x-token-chain-hash-c", (n) => {
      const k = Math.floor((n - 4) / 11);
      return `x ${"token: ".repeat(k)}a\n${"# c\n".repeat(k)}`;
    }],
    ["cookie-token-chain-hash-c", (n) => {
      const k = Math.floor((n - 9) / 14);
      return `Cookie: ${"token: a; ".repeat(k)}\n${"# c\n".repeat(k)}`;
    }],
    ["bearer-lbracket", (n) => repeatIntact("Bearer [ ", n)],
    ["token-tokens-newline", (n) => repeatIntact("token:\ntokens:\n", n)],
    ["secrets-token-newline", (n) => repeatIntact("secrets: token:\n", n)],
    ["token-indent-token-newline", (n) => repeatIntact("token:\n  token:\n", n)],
    ["secrets-dash-a-token", (n) => `secrets:\n${repeatIntact("- f a_token:\n", n - 9)}`],
    ["nested-a-token-hash", (n) => {
      const half = Math.floor(n / 2);
      const lines = [];
      let used = 0;
      for (let d = 0; ; d += 1) {
        const line = `${" ".repeat(d)}a_token:\n`;
        if (used + line.length > half) break;
        lines.push(line);
        used += line.length;
      }
      return `${lines.join("")}${repeatIntact("#\n", n - used)}`;
    }],
    // Wave 1 Round 2 (N-6): 6 additional adversarial child-rescan shapes.
    ["r2-tokens-pipe-ones", (n) => {
      const k = Math.floor(n / 16);
      return `${"!tokens:".repeat(k)} |${"1".repeat(Math.max(0, n - 8 * k - 3))}x`;
    }],
    ["r2-tokens-nl-quoted-a", (n) => {
      const k = Math.floor(n / 16);
      return `${"!tokens:".repeat(k)}\n"${"a".repeat(Math.max(0, n - 8 * k - 6))}": x`;
    }],
    ["r2-tokens-nl-space-tag-a", (n) => {
      const k = Math.floor(n / 16);
      return `${"!tokens:".repeat(k)}\n ${repeatIntact("!a ", Math.max(1, n - 8 * k - 2), "x")}`;
    }],
    ["r2-tokens-nl-space-quoted-a", (n) => {
      const k = Math.floor(n / 16);
      return `${"!tokens:".repeat(k)}\n "${"a".repeat(Math.max(0, n - 8 * k - 7))}": x`;
    }],
    ["r2-hash-token-quoted-a", (n) => {
      const k = Math.floor(n / 16);
      return `${"#token:\n".repeat(k)}  "${"a".repeat(Math.min(8 * k, Math.max(0, n - 8 * k - 8)))}": ok`;
    }],
    ["r2-hash-token-tag-t", (n) => {
      const k = Math.floor(n / 16);
      return `${"#token:\n".repeat(k)}  ${repeatIntact("!t ", Math.max(2, n - 8 * k - 2), "ok")}`;
    }],
    // Wave 1 Round 3 (P-1 / P-4): whitespace-only child and x-bearer\u200b shapes.
    ["r3-token-chain-nbsp", (n) => {
      const k = Math.floor((n - 6) / 7);
      return `x ${"token: ".repeat(k)}\n  \u00a0`;
    }],
    ["r3-token-chain-ideographic-space", (n) => {
      const k = Math.floor((n - 6) / 7);
      return `x ${"token: ".repeat(k)}\n  \u3000`;
    }],
    ["r3-tokens-x-bearer-zwsp", (n) => {
      const k = Math.floor(n / 16);
      return `${"!tokens:".repeat(k)}\n${repeatIntact("x-bearer\u200b", Math.max(0, n - 8 * k - 6), "X: ok")}`;
    }],
  ];

  for (const [label, build] of cases) {
    const s64 = build(65_536);
    const s256 = build(262_144);
    const ms64 = medianMs(() => scrubSecretStrings(s64));
    const ms256 = medianMs(() => scrubSecretStrings(s256));
    // Uncontended 64 KB median is < 10 ms; allow 30 ms catastrophe ceiling under parallel `node --test` CPU load,
    // with the 256 KB / 64 KB ratio strictly enforcing O(N) linear scaling.
    assert.ok(ms64 < 30, `adversarial "${label}" took ${ms64.toFixed(2)}ms at 64 KB (expected < 30ms)`);
    const ratio = ms256 / Math.max(ms64, 0.5);
    assert.ok(ratio <= 8, `adversarial "${label}" scaled non-linearly: 64KB=${ms64.toFixed(2)}ms, 256KB=${ms256.toFixed(2)}ms (ratio ${ratio.toFixed(2)}x)`);
  }

  // Colliding object keys scaling gate: 6,000 keys < 100 ms and 1,500 -> 6,000 ratio <= 8x.
  const makeColliding = (count) => {
    const obj = {};
    for (let i = 0; i < count; i += 1) {
      obj[`Bearer\u200B${synth(`C${i}`)}`] = `v${i}`;
    }
    return obj;
  };
  const colliding1500 = makeColliding(1_500);
  const colliding6000 = makeColliding(6_000);
  const ms1500 = medianMs(() => redactCosmosSecretObject(colliding1500));
  const ms6000 = medianMs(() => redactCosmosSecretObject(colliding6000));
  assert.ok(ms6000 < 100, `6,000 colliding object keys took ${ms6000.toFixed(2)}ms (expected < 100ms)`);
  const objRatio = ms6000 / Math.max(ms1500, 0.5);
  assert.ok(objRatio <= 8, `colliding object keys scaled non-linearly: 1500=${ms1500.toFixed(2)}ms, 6000=${ms6000.toFixed(2)}ms (ratio ${objRatio.toFixed(2)}x)`);

  // Wider 64 KB -> 1 MB linearity gate (ratio <= 30) for N-7 / N-8 superlinear shapes.
  const wideCases = [
    ["r2-decreasing-indent", (n) => {
      const d = Math.floor(Math.sqrt(n));
      const parts = [];
      let used = 0;
      for (let i = d; i >= 1; i -= 1) {
        const line = `${" ".repeat(i)}#token:\n`;
        parts.push(line);
        used += line.length;
      }
      const tail = `${" ".repeat(d + 1)}a\n`;
      parts.push(tail);
      used += tail.length;
      return `${parts.join("")}${repeatIntact("#\n", Math.max(0, n - used))}`;
    }],
    ["r2-nested-quotes", (n) => {
      const K = Math.floor(Math.sqrt(n / 8));
      const parts = [];
      let used = 0;
      for (let i = 0; i < K; i += 1) {
        const line = `${" ".repeat(i)}token:\n${" ".repeat(i + 1)}${"\\".repeat(K - i)}"\n`;
        parts.push(line);
        used += line.length;
      }
      const filler = `${" ".repeat(K + 2)}${"f".repeat(200)}\n`;
      const half = Math.floor(n / 2);
      while (used + filler.length <= half) {
        parts.push(filler);
        used += filler.length;
      }
      for (let i = K; i >= 1; i -= 1) {
        parts.push(`${" ".repeat(K + 2)}${"\\".repeat(i)}": x\n`);
      }
      return parts.join("");
    }],
  ];

  for (const [label, build] of wideCases) {
    const s64 = build(65_536);
    const s1m = build(1_048_576);
    const ms64 = medianMs(() => scrubSecretStrings(s64));
    const ms1m = medianMs(() => scrubSecretStrings(s1m));
    const wideRatio = ms1m / Math.max(ms64, 0.5);
    assert.ok(wideRatio <= 30, `adversarial "${label}" scaled non-linearly: 64KB=${ms64.toFixed(2)}ms, 1MB=${ms1m.toFixed(2)}ms (ratio ${wideRatio.toFixed(2)}x)`);
  }
});

test("sanitizeForDisplay strips unpaired UTF-16 surrogates so split invisible tags cannot coalesce and remains idempotent", () => {
  // High surrogate + ZWSP + low surrogate would assemble U+E0061 (invisible tag 'a') if lone surrogates survived.
  assert.equal(sanitizeForDisplay("prefix\uDB40\u200B\uDC61suffix"), "prefixsuffix");
  assert.equal(sanitizeForDisplay("\uDB40\uDC61"), "");
  assert.equal(sanitizeForDisplay("a\uD800b\uDC00c"), "abc");
  // Valid supplementary pairs (e.g. emoji) survive even when adjacent to an unpaired surrogate.
  assert.equal(sanitizeForDisplay("ok \uD83D\uDD11 \uDB40\uD83D\uDD11 end"), "ok \uD83D\uDD11 \uD83D\uDD11 end");
  const samples = [
    "prefix\uDB40\u200B\uDC61suffix",
    "\uDB40\x1b[31m\uDC61",
    "\uD800\uD83D\uDD11\uDC00",
    "token=\uDB40\u200B\uDC61value",
  ];
  for (const sample of samples) {
    const once = sanitizeForDisplay(sample);
    assert.equal(sanitizeForDisplay(once), once, `sanitizeForDisplay not idempotent for ${JSON.stringify(sample)}`);
    assert.equal(/[\uD800-\uDFFF]/.test(once.replace(/\uD83D\uDD11/g, "")), false);
  }
});

// ---------- Wave 0 Regression Tests (S1A-1, P1-1) ----------

test("wave0 S1A-1: eq/semi/comma/bracket/cookie secret assignments redact canaries through text and object entry points", () => {
  const X = synth("W0EQ");
  const cases = [
    ["json-comma-canary", `{"error":"token=a,${X}","x":1}`, ['"x":1']],
    ["json-empty-comma-canary", `{"error":"token=,${X}","x":1}`, ['"x":1']],
    ["json-bracket-canary", `{"error":"password=p]${X}","x":1}`, ['"x":1']],
    ["bracket-list-canary", `[token=abc,${X}]`, []],
    ["semi-canary-rest", `token=;${X} rest`, []],
    ["obj-comma-status-kept", `{token=abc,status=ok}`, ["status=ok"]],
    ["bare-semi-fully-redacted", `token=abc;status=ok`, []],
    ["cookie-header-canary", `Cookie: session=${X}; theme=dark`, []],
    ["cookie-assign-canary", `cookie=sid=${X};status=ok`, []],
    ["empty-comma-next-not-swallowed", `token=, next=ok`, ["next=ok"]],
  ];

  for (const [label, sample, keep] of cases) {
    const textOut = scrubSecretStrings(sample);
    assert.equal(textOut.includes(X), false, `scrubSecretStrings leaked canary in ${label}: ${textOut}`);
    assert.equal(scrubSecretStrings(textOut), textOut, `scrubSecretStrings not idempotent in ${label}: ${textOut}`);
    for (const k of keep) {
      assert.ok(textOut.includes(k), `scrubSecretStrings dropped "${k}" in ${label}: ${textOut}`);
    }

    const errOut = sanitizeErrorSnippet(sample);
    assert.equal(errOut.includes(X), false, `sanitizeErrorSnippet leaked canary in ${label}: ${errOut}`);

    const objOut = redactCosmosSecretObject({ error: sample, ok: true });
    const serialized = JSON.stringify(objOut);
    assert.equal(serialized.includes(X), false, `redactCosmosSecretObject leaked canary in ${label}: ${serialized}`);
    assert.equal(objOut.ok, true, `redactCosmosSecretObject dropped sibling field in ${label}`);
    for (const k of keep) {
      assert.ok(objOut.error.includes(k), `redactCosmosSecretObject dropped "${k}" in ${label}: ${objOut.error}`);
    }
  }
  // bare token=abc;status=ok must NOT keep status=ok.
  assert.equal(scrubSecretStrings("token=abc;status=ok").includes("status=ok"), false);
  assert.equal(redactCosmosSecretObject({ error: "token=abc;status=ok" }).error.includes("status=ok"), false);
});

test("wave0 P1-1: URL userinfo scrubbing covers http(s)/user:pass/clipped authority while exempting plain git@ SSH", () => {
  const X = synth("W0URL");
  const redactedCases = [
    ["glpat-https", `https://glpat-${X}@gitlab.example/a/b.git`],
    ["user-pass-https", `https://user:${X}@host.example/path`],
    ["user-pass-amqp", `amqp://user:${X}@broker.example`],
    ["clipped-authority", `https://user:${X}`],
  ];
  for (const [label, sample] of redactedCases) {
    const textOut = scrubSecretStrings(sample);
    assert.equal(textOut.includes(X), false, `scrubSecretStrings leaked URL canary in ${label}: ${textOut}`);
    assert.equal(scrubSecretStrings(textOut), textOut, `URL scrubbing not idempotent in ${label}: ${textOut}`);

    const errOut = sanitizeErrorSnippet(sample);
    assert.equal(errOut.includes(X), false, `sanitizeErrorSnippet leaked URL canary in ${label}: ${errOut}`);

    const objOut = JSON.stringify(redactCosmosSecretObject({ url: sample }));
    assert.equal(objOut.includes(X), false, `redactCosmosSecretObject leaked URL canary in ${label}: ${objOut}`);
  }

  // Plain SSH git@ URLs stay intact (no secret userinfo).
  for (const allowed of ["ssh://git@git.synth.example/org/repo.git", "git@git.synth.example:org/repo.git"]) {
    assert.equal(scrubSecretStrings(allowed), allowed);
    assert.equal(redactCosmosSecretObject({ url: allowed }).url, allowed);
  }
});

test("wave0 round1 A-1/A-2/A-3: URL resume, eq bracket/comma values, authority policy, and preservations", () => {
  const X = synth("W0R1");
  const jwt = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJzeW50aC11c2VyIn0", "c3ludGgtdGVzdC1zaWduYXR1cmU"].join(".");

  const leakCases = [
    // A-1: scanner must resume at @ or authStart so trailing/authority secrets still redact.
    ["a1-https-comma-token", `https://example.com,token=${X}`, X],
    ["a1-jdbc-semi-password", `jdbc:sqlserver://db.example.com:1433;password=${X};user=sa`, X],
    ["a1-userinfo-comma-token", `https://u:p@h,token=${X}`, X],
    ["a1-https-comma-bearer", `https://example.com,Bearer ${X}`, X],
    ["a1-wss-jwt", `wss://${jwt}`, jwt],
    ["a1-ssh-exempt-comma-token", `ssh://host,token=${X}@h`, X],
    // A-2: quoted and bare bracket/comma values must redact without recursion.
    ["a2-json-password-bracket", `{"error":"password=]${X}","x":1}`, X],
    ["a2-json-token-brace", `{"error":"token=}${X}","x":1}`, X],
    ["a2-json-token-comma-kv", `{"error":"token=,a=${X}","x":1}`, X],
    ["a2-bare-password-bracket", `password=]${X}`, X],
    ["a2-bare-token-brace", `token=}${X}`, X],
    // A-3: non-HTTP user:pass, clipped token-only HTTP, scheme prefix variants, literal \n, apostrophe, ellipsis port.
    ["a3-postgres-user-pass", `postgres://admin:${X}`, X],
    ["a3-clipped-http-eol", `https://glpat-${X}`, X],
    ["a3-clipped-http-ellipsis", `https://glpat-${X}...`, X],
    ["a3-clipped-http-unicode-ellipsis", `https://glpat-${X}\u2026`, X],
    ["a3-plus-https-userinfo", `+https://u:${X}@h`, X],
    ["a3-minus-https-userinfo", `-https://u:${X}@h`, X],
    ["a3-literal-newline-https", `failed\\nhttps://glpat-${X}@h`, X],
    ["a3-apostrophe-in-userinfo", `https://us'er:${X}@h`, X],
    ["a3-ellipsis-port", `https://api:12345...`, "12345"],
    // R-1 / R3-1: overlapping credential spans must extend past URL authority.
    ["r1-jdbc-password-at", `jdbc:sqlserver://db.example:1433;user=sa;password=P@${X}`, X],
    ["r1-amqp-password-at", `amqp://mq.example:5672,password=P@${X}`, X],
    ["r1-https-semi-token-at", `https://db.example;token=ab@${X}`, X],
    ["r1-https-comma-token-at", `https://example.com,token=p@${X}`, X],
    ["r1-https-x-access-token-slash", `https://x-access-token:ab/${X}@h.example/r.git`, X],
    ["r1-redis-password-slash", `redis://password:ab/${X}`, X],
    ["r1-https-token-colon-space", `https://token: ${X}`, X],
    // Round 3 span-union: URL authority + Bearer credential overlaps must never leak.
    ["r3-https-colon-bearer", `https://api.example.com:Bearer ${X}`, X],
    ["r3-https-user-bearer-at", `https://user:Bearer ${X}@h.example/x`, X],
    ["r3-https-auth-eq-bearer", `https://h.example:auth=Bearer ${X}`, X],
    // Round 4: narrowed plain-userinfo exemption never drops headers, containers, quotes, or multi-'@' credentials.
    ["r4-userinfo-slash-second-at", `https://x-access-token:p@ss/${X}@h.example/r.git`, X],
    ["r4-userinfo-query-second-at", `https://x-access-token:p@ss?q=${X}@h.example`, X],
    ["r4-userinfo-hash-second-at", `https://x-access-token:p@ss#${X}@h.example`, X],
    ["r4-cookie-header-url", `https://Cookie:user=alice@host.example; sid=${X}`, X],
    ["r4-auth-header-url", `https://authorization:Basic@h.example ${X}`, X],
    ["r4-tokens-array-url", `https://tokens:[a@b,${X}]`, X],
    ["r4-token-single-quoted-url", `https://token:'a@h.example ${X}'`, X],
    ["r4-token-object-url", `https://token:{a@h.example,b:${X}}`, X],
    ["r4-bearer-tie-ansi", `https://Bearer\x1b[31m'token'=${X}@h.example ok`, X],
    // Round 5: YAML tag/anchor prefixes and whitespace-spanning credential values never use plain-userinfo exemption.
    ["r5-yaml-tag-array", `https://token:!vault@v1 [${X}]`, X],
    ["r5-yaml-anchor-quoted", `https://token:&anc@v1 '${X}'`, X],
    ["r5-yaml-tag-bare", `https://token:!x@h ${X}`, X],
    // Round 6: shell-escaped / attached closing-quote suffixes must continue redacting like HEAD.
    ["r6-shell-escaped-quote", `curl -d 'password=ab'\\''${X}' https://h.example`, X],
    ["r6-shell-double-quote-escape", `curl -d 'password=ab'"'"'${X}' https://h.example`, X],
    ["r6-malformed-json-quote-suffix", `{"error":"password=ab"${X}"}`, X],
  ];

  for (const [label, sample, secret] of leakCases) {
    const textOut = scrubSecretStrings(sample);
    assert.equal(textOut.includes(secret), false, `scrubSecretStrings leaked in ${label}: ${textOut}`);
    assert.equal(scrubSecretStrings(textOut), textOut, `not idempotent in ${label}: ${textOut}`);

    const errOut = sanitizeErrorSnippet(sample);
    assert.equal(errOut.includes(secret), false, `sanitizeErrorSnippet leaked in ${label}: ${errOut}`);

    const objOut = JSON.stringify(redactCosmosSecretObject({ v: sample }));
    assert.equal(objOut.includes(secret), false, `redactCosmosSecretObject leaked in ${label}: ${objOut}`);
  }

  // Exact preservation controls.
  const preserved = [
    "[token=]",
    "{token=}",
    "token=] next",
    "{a:[token=],b:1}",
    "token=;status=ok",
    "postgres://host:5432",
    "http://api:8080",
    "[http://localhost:3000](http://localhost:3000)",
    '{"url":https://example.com,status:ok}',
    "See https://example.com: 404 returned",
    "https://api.example.com:443: refused",
  ];
  for (const sample of preserved) {
    assert.equal(scrubSecretStrings(sample), sample, `expected preservation for: ${sample}`);
    assert.equal(redactCosmosSecretObject({ v: sample }).v, sample, `expected object preservation for: ${sample}`);
  }

  // Plain userinfo user:pass@host keeps the host visible; secret-key username fails closed like HEAD.
  const userHostOut = scrubSecretStrings(`https://alice:${X}@h.example/r.git`);
  assert.equal(userHostOut.includes(X), false, `user:pass canary leaked: ${userHostOut}`);
  assert.equal(userHostOut.includes("@h.example/r.git"), true, `expected host preserved: ${userHostOut}`);
  const patOut = scrubSecretStrings(`https://x-access-token:${X}@h.example/r.git`);
  assert.equal(patOut.includes(X), false, `PAT canary leaked: ${patOut}`);
});

test("wave0 round1: linear scaling for repeated a://, a://[, https://u:, token=], and token=,", () => {
  const patterns = [
    ["a://", "a://"],
    ["a://[ ", "a://[ "],
    ["https://u:", "https://u:"],
    ["https://token:a@b/", "https://token:a@b/"],
    ["token=]", "token=]"],
    ["token=,", "token=,"],
  ];
  for (const [label, unit] of patterns) {
    const small = unit.repeat(2_000);
    const large = unit.repeat(16_000);
    // Warm up JIT once.
    scrubSecretStrings(unit.repeat(200));

    const t0 = performance.now();
    scrubSecretStrings(small);
    const dtSmall = performance.now() - t0;

    const t1 = performance.now();
    scrubSecretStrings(large);
    const dtLarge = performance.now() - t1;

    const ratio = dtLarge / Math.max(dtSmall, 0.05);
    assert.ok(
      dtLarge < 500 && ratio < 20,
      `non-linear scaling for ${label}: small=${dtSmall.toFixed(2)}ms large=${dtLarge.toFixed(2)}ms ratio=${ratio.toFixed(2)}`,
    );
  }
});
