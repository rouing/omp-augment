import assert from "node:assert/strict";
import test from "node:test";
import {
  REDACTED_VALUE,
  REDACTION_MARKER_RE,
  SINGLE_LINE_DISALLOWED_RE,
  canonicalizeSecurityKey,
  hasDisallowedDisplayNameChars,
  isPlainObject,
  isRedactedOutputKey,
  isSecretLikeKey,
  redactCosmosSecretObject,
  redactSecretLeaves,
  sanitizeCosmosErrorMessage,
  sanitizeErrorSnippet,
  sanitizeForDisplay,
  scrubSecretStrings,
  sliceSafeUtf16,
  stripControlChars,
} from "../../cosmos/client-core.ts";
import { patchEventSource } from "../../cosmos/client/skills-triggers.ts";
import { assertLinearGrowth, countCharReads } from "./helpers.mjs";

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
    [
      "password-glued-token-colon-newline-status",
      `password: ${X}token:\nstatus: ok`,
      ["status: ok"],
    ],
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
    assert.equal(
      objOut.payload.includes(X),
      false,
      `redactCosmosSecretObject leaked canary in ${label}`,
    );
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
  assert.ok(
    flowCookie.includes("status") && flowCookie.includes("ok"),
    `expected status preserved in ${flowCookie}`,
  );

  const objKeep = redactCosmosSecretObject({
    X_Forwarded_Cookie: "benign-val",
    X_Forwarded_For: "benign-val",
  });
  assert.equal(objKeep.X_Forwarded_Cookie, REDACTED_VALUE);
  assert.equal(objKeep.X_Forwarded_For, "benign-val");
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
    assert.ok(
      out.includes(`alive_${depth}`),
      `escaped depth ${depth} dropped trailing safe field: ${out}`,
    );
    assert.ok(out.includes("ok"), `escaped depth ${depth} dropped status field: ${out}`);
  }

  // Strictly valid JSON: the whole container is redacted at any depth and siblings survive.
  for (const depth of [64, 65, 500]) {
    const deep = `{"secret": ${"[".repeat(depth)}"${X}"${"]".repeat(depth)}, "trailing": "alive"}`;
    const deepOut = scrubSecretStrings(deep);
    assert.deepEqual(
      JSON.parse(deepOut),
      { secret: "[REDACTED]", trailing: "alive" },
      `depth ${depth}`,
    );
  }

  // Not JSON: past the heuristic scanner's nesting limit the rest of the text is swallowed.
  const loose65 = `{'secret': ${"[".repeat(65)}'a'${"]".repeat(65)}, 'trailing': '${X}'}`;
  const loose65Out = scrubSecretStrings(loose65);
  assert.equal(loose65Out.includes(X), false, `non-JSON depth 65 must fail closed: ${loose65Out}`);

  const deepUnclosed = `${'{"nested":'.repeat(80)}"secret":"${X}`;
  const deepOut = scrubSecretStrings(deepUnclosed);
  assert.equal(deepOut.includes(X), false, "deep unclosed container (>64) must fail closed");

  const malformed = `{"secret": {"a": "${X}`;
  assert.equal(
    scrubSecretStrings(malformed).includes(X),
    false,
    "malformed unclosed secret object must fail closed",
  );
});

test("redaction: text joined directly to a quoted secret is part of the secret", () => {
  const X = synth("ADJOINED");
  for (const input of [
    `password="a"${X} ok=1`,
    `password: 'a'${X}`,
    `password="a"'${X} tail'`,
    `password='it'"'"'s${X}'`,
    `password="""${X}"""`,
    `password="a":${X}`,
    `{"password":"["${X}"],"ok":1}`,
  ]) {
    const out = scrubSecretStrings(input);
    assert.equal(out.includes(X), false, `leaked: ${out}`);
    assert.equal(scrubSecretStrings(out), out, `non-idempotent: ${out}`);
  }
  for (const [input, expected] of [
    [`curl 'password="a"' -H 'Accept: x'`, `curl '[REDACTED_SECRET]' -H 'Accept: x'`],
    [`<x password="a">text</x>`, `<x [REDACTED_SECRET]>text</x>`],
    [`<x password="a"/>`, `<x [REDACTED_SECRET]/>`],
    [`f(password="a") ok`, `f([REDACTED_SECRET]) ok`],
    [`password="a"&&run ok`, `[REDACTED_SECRET]&&run ok`],
    [`password="a": invalid`, `[REDACTED_SECRET]: invalid`],
    [`password="a". Next`, `[REDACTED_SECRET]. Next`],
  ]) {
    assert.equal(scrubSecretStrings(input), expected);
  }
});

test("redaction: Gap 2 — YAML block scalars, sequences, mappings, comments, tags, anchors, dual quotes", () => {
  const X = synth("YAML");

  const yamlCases = [
    ["block-comment-secret", `password: | # c\n  ${X}`, []],
    ["seq-with-comment", `secrets: # note\n  - ${X}`, []],
    [
      "block-indented-hash-and-sibling",
      `password: |\n  first\n  # ${X}\nstatus: ok`,
      ["status: ok"],
    ],
    ["nested-credentials-note-block", `credentials:\n  note: |\n    # ${X}`, []],
    ["yaml-tag-vault", `password: !vault "a ${X}"`, []],
    ["yaml-anchor-mapping", `password: &pw\n  value: ${X}\nstatus: ok`, ["status: ok"]],
    ["yaml-dual-single-quote", `password: 'it''s ${X}'\nstatus: ok`, ["status: ok"]],
    [
      "yaml-multiline-plain-scalar",
      `password: first line\n  second ${X}\nstatus: ok`,
      ["status: ok"],
    ],
    [
      "yaml-multiline-plain-bridged-indented-hash",
      `password: first line\n  second\n# bridge\n  # ${X}\nstatus: ok`,
      ["status: ok"],
    ],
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
    assert.equal(
      obj.header.includes(X),
      false,
      `redactCosmosSecretObject leaked ${label}: ${obj.header}`,
    );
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
    assert.equal(
      scrubSecretStrings(scrubSecretStrings(sample)),
      scrubSecretStrings(sample),
      `idempotency failed on ${label}`,
    );
  }

  const splitOut = sanitizeErrorSnippet(`err=${ansiSplitToken} done`, accessToken);
  assert.equal(splitOut.includes(accessToken), false, "ANSI-split accessToken must be redacted");
  assert.equal(
    splitOut.includes(tokParts[2]),
    false,
    "ANSI-split accessToken tail must be redacted",
  );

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

  // Header classification on object keys including underscore boundaries (S1A-3) vs non-secret control.
  const hdrObj = redactCosmosSecretObject({
    "X-Forwarded-Cookie": `sid=${X}`,
    "set-cookie": `sid=${X}`,
    [`prefix\u200BCookie`]: `sid=${X}`,
    X_Forwarded_Cookie: `sid=${X}`,
    X_Forwarded_For: "keep-underscore",
  });
  assert.equal(hdrObj["X-Forwarded-Cookie"], REDACTED_VALUE);
  assert.equal(hdrObj["set-cookie"], REDACTED_VALUE);
  assert.equal(hdrObj.X_Forwarded_Cookie, REDACTED_VALUE);
  assert.equal(
    Object.values(hdrObj).some((v) => String(v).includes(X)),
    false,
  );
  assert.equal(hdrObj.X_Forwarded_For, "keep-underscore");

  // Key scrubbing & reserved genuine names + #2 suffix cursor.
  const dirtyKey = `Bearer\u200B${X}`;
  const scrubbedObj = redactCosmosSecretObject({ [dirtyKey]: "val" });
  const scrubbedKeys = Object.keys(scrubbedObj);
  assert.equal(
    scrubbedKeys.some((k) => k.includes(X)),
    false,
    `object key leaked canary: ${scrubbedKeys.join(",")}`,
  );

  const leafScrubbed = redactSecretLeaves({ [dirtyKey]: "val" });
  assert.equal(
    Object.keys(leafScrubbed).some((k) => k.includes(X)),
    false,
  );

  const dirty1 = `Bearer\u200B${synth("K1")}`;
  const dirty2 = `Bearer\u200B${synth("K2")}`;
  const collisionBase = scrubSecretStrings(dirty1);
  assert.equal(
    collisionBase,
    scrubSecretStrings(dirty2),
    "dirty keys must scrub to same collision base",
  );
  // Use redactSecretLeaves to verify exact slot assignment without key-name redaction masking values.
  const colliding = redactSecretLeaves({
    [dirty1]: "scrub-1",
    [dirty2]: "scrub-2",
    [collisionBase]: "genuine-reserved",
  });
  assert.equal(
    colliding[collisionBase],
    "genuine-reserved",
    "reserved genuine key name must keep its own value even when listed after dirty keys",
  );
  assert.equal(
    colliding[`${collisionBase}#2`],
    "scrub-1",
    "first colliding scrubbed key must get #2 suffix",
  );
  assert.equal(
    colliding[`${collisionBase}#3`],
    "scrub-2",
    "second colliding scrubbed key must get #3 suffix",
  );

  // Prototype pollution safety (Object.fromEntries keeps __proto__ as an own data property without mutating Object.prototype).
  const polluted = JSON.parse(
    `{"__proto__":{"polluted":true},"constructor":"bad","safe":"ok","token":"${X}"}`,
  );
  const safeOut = redactCosmosSecretObject(polluted);
  assert.equal(isPlainObject(safeOut), true);
  assert.equal(Object.getPrototypeOf(safeOut), Object.prototype);
  assert.equal({}.polluted, undefined);
  assert.equal(Object.hasOwn(safeOut, "__proto__"), true);
  assert.deepEqual(safeOut["__proto__"], { polluted: true });
  assert.equal(safeOut.safe, "ok");
  assert.equal(safeOut.token, REDACTED_VALUE);

  // Structural-only number/boolean pass-through (value-level exemption; isRedactedOutputKey itself remains true).
  const structural = redactCosmosSecretObject({
    max_tokens: 4096,
    has_jwks: true,
    secret_token: X,
  });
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
  assert.equal(scrubSecretStrings(synthPem("PRIVATE KEY", body)).includes(body), false);
  const truncated = `${"-----"}BEGIN PRIVATE KEY${"-----"}\n${body}\ntruncated`;
  assert.equal(scrubSecretStrings(truncated).includes(body), false);
});

test("redaction: seeded idempotency and leak fuzz (100,000+ unique two-marker fragments)", () => {
  const rng = makeMulberry32(0x5eed1234);
  const canary = synth("FUZZ");
  const randTok = (tag, idx) =>
    `${tag}_${idx.toString(36)}_${Math.floor(rng() * 0x100000000).toString(36)}`;
  const pick = (arr) => arr[Math.floor(rng() * arr.length)];

  const delims = [",", ";", "]", "}"];
  const headerKeys = [
    "Authorization",
    "HTTP_AUTHORIZATION",
    "Cookie",
    "Set-Cookie",
    "HTTP_COOKIE",
    "cookies",
    "x-api-key",
  ];
  const legacyHeaderKeys = ["Authorization", "Cookie", "x-api-key"];
  const scalarKeys = ["token", "password", "secret", "api_key"];
  const allKeys = [...scalarKeys, "secrets", ...headerKeys];
  const seps = [": ", "=", ":\n", "=\n", "\u00A0: ", "\n  :\n"];
  const scalarIntros = ["", "Bearer ", "Bearer\u200B", "-bearer ", "!vault ", "&tag "];
  const headerIntros = ["", "Bearer ", "Basic ", "Bearer\u200B", "-bearer "];
  const allIntros = ["", "Bearer ", "Basic ", "Bearer\u200B", "-bearer ", "!vault ", "&tag "];
  const pairPropKeys = ["name", "key"];
  const pairSecretNames = [
    "API_TOKEN",
    "DB_PASSWORD",
    "SECRET_KEY",
    "AUTHORIZATION",
    "ACCESS_TOKEN",
  ];

  const eqTemplates = [
    (k, s, c) => `${c}\n${k}=${s}\nstatus: ok`,
    (k, s, c) => `${c} ${k}=${s} status=ok`,
    (k, s, c) => `{"ctrl":"${c}","msg":"${k}=${s}"}`,
    (k, s, c) => `[${c}, ${k}=${s}]`,
    (k, s, c) => `["${c}","${k}=${s}"]`,
  ];
  const jsonTemplates = [
    (k, s, c) => `{"${k}":"${s}","ctrl":"${c}"}`,
    (k, s, c) => `{"ctrl":"${c}","${k}":"${s}"}`,
    (k, s, c) => `{"outer":{"${k}":"${s}"},"ctrl":"${c}"}`,
    (k, s, c) => `{\\"${k}\\":\\"${s}\\",\\"ctrl\\":\\"${c}\\"}`,
  ];
  const urlTemplates = [
    (s, c, u, h) => `https://u${u}:${s}@host-${h}.example/p?c=${c}`,
    (s, c, u, h) => `${c} https://u${u}:${s}@host-${h}.example/p`,
    (s, c, u, h) => `amqp://u${u}:${s}@broker-${h}.example/${c}`,
  ];
  const pairTemplates = [
    (nk, sn, s, c) => `{"${nk}":"${sn}","value":"${s}","ctrl":"${c}"}`,
    (nk, sn, s, c) => `{"value":"${s}","${nk}":"${sn}","ctrl":"${c}"}`,
    (nk, sn, s, c) => `{"outer":{"${nk}":"${sn}","value":"${s}"},"ctrl":"${c}"}`,
    (nk, sn, s, c) => `{"outer":{"value":"${s}","${nk}":"${sn}"},"ctrl":"${c}"}`,
    (nk, sn, s, c) => `{"body":"{\\"${nk}\\":\\"${sn}\\",\\"value\\":\\"${s}\\"}","ctrl":"${c}"}`,
    (nk, sn, s, c) => `{"body":"{\\"value\\":\\"${s}\\",\\"${nk}\\":\\"${sn}\\"}","ctrl":"${c}"}`,
  ];
  const httpAuthTemplates = [
    (s, c) => `HTTP_AUTHORIZATION: Basic ${s}\n${c}`,
    (s, c) => `HTTP_AUTHORIZATION: Bearer ${s}\n${c}`,
    (s, c) => `HTTP_AUTHORIZATION=${s}\n${c}`,
    (s, c) => `{"HTTP_AUTHORIZATION":"${s}","ctrl":"${c}"}`,
    (s, c) => `{"headers":{"HTTP_AUTHORIZATION":"Bearer ${s}"},"ctrl":"${c}"}`,
  ];
  const cookieTemplates = [
    (s, c) => `Cookie: sid=1; session=${s}\n${c}`,
    (s, c) => `Set-Cookie: session=${s}; HttpOnly; Path=/\n${c}`,
    (s, c) => `cookies: a=1; session=${s}\n${c}`,
    (s, c) => `cookies=${s}\n${c}`,
    (s, c) => `{"cookies":"${s}","ctrl":"${c}"}`,
    (s, c) =>
      `{"headers":{"Cookie":"sid=1; session=${s}","Set-Cookie":"session=${s}; Path=/"},"ctrl":"${c}"}`,
  ];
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
  const headerOnlyWrappers = [(k, _s, i, v) => `${k}: a=b;\u2028${i}session=${v}`];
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
  const benignControls = [
    "ssh://git@git.synth.example/org/repo.git",
    "git@git.synth.example:org/repo.git",
    '{"name":"LOG_LEVEL","value":"info"}',
    "https://example.com/status",
    "status: ok\nregion: us-east-1",
  ];

  // Explicit nested-introducer idempotency probe and benign controls.
  const nested = `secrets: secrets: token=${canary}`;
  const nestedOnce = scrubSecretStrings(nested);
  assert.equal(nestedOnce.includes(canary), false, `nested canary leaked: ${nestedOnce}`);
  assert.equal(scrubSecretStrings(nestedOnce), nestedOnce, "nested secrets idempotency failed");
  for (const control of benignControls) {
    assert.equal(scrubSecretStrings(control), control, `benign control altered: ${control}`);
  }

  const targetedCount = 100_000;
  const mixedCount = 20_000;
  const uniqueInputs = new Set();

  // Do not add `key: a,b` or `key=Bearer a,b` here: those intentionally keep `,b` today.
  for (let idx = 0; idx < targetedCount; idx += 1) {
    const prefix = randTok("p", idx);
    const suffix = randTok("s", idx);
    const control = randTok("ctrl", idx);
    const secret = `${prefix}${pick(delims)}${suffix}`;
    const bucket = idx % 6;
    let sample;
    if (bucket === 0) {
      sample = pick(eqTemplates)(pick(scalarKeys), secret, control);
    } else if (bucket === 1) {
      sample = pick(jsonTemplates)(pick(scalarKeys), secret, control);
    } else if (bucket === 2) {
      sample = pick(urlTemplates)(secret, control, randTok("u", idx), randTok("h", idx));
    } else if (bucket === 3) {
      sample = pick(pairTemplates)(pick(pairPropKeys), pick(pairSecretNames), secret, control);
    } else if (bucket === 4) {
      sample = pick(httpAuthTemplates)(secret, control);
    } else {
      sample = pick(cookieTemplates)(secret, control);
    }
    uniqueInputs.add(sample);
    const once = scrubSecretStrings(sample);
    const twice = scrubSecretStrings(once);
    assert.equal(once.includes(prefix), false, `fuzz #${idx} leaked prefix: ${sample} -> ${once}`);
    assert.equal(once.includes(suffix), false, `fuzz #${idx} leaked suffix: ${sample} -> ${once}`);
    assert.equal(
      once.includes(control),
      true,
      `fuzz #${idx} dropped control: ${sample} -> ${once}`,
    );
    assert.equal(twice, once, `fuzz #${idx} not idempotent: ${sample} -> ${once} -> ${twice}`);
  }

  assert.ok(
    uniqueInputs.size >= 100_000,
    `expected >= 100,000 unique fuzz inputs, got ${uniqueInputs.size}`,
  );

  // Restored structural/YAML/ANSI/u2028/tag leak + idempotency loop (2,100 fragments).
  const legacyCount = 2100;
  for (let idx = 0; idx < legacyCount; idx += 1) {
    const bucket = idx % 3;
    let sample;
    if (bucket === 0) {
      sample = pick(allWrappers)(pick(legacyHeaderKeys), pick(seps), pick(headerIntros), canary);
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
    assert.equal(
      once.includes(canary),
      false,
      `legacy fuzz #${idx} leaked canary: ${sample} -> ${once}`,
    );
    assert.equal(
      twice,
      once,
      `legacy fuzz #${idx} not idempotent: ${sample} -> ${once} -> ${twice}`,
    );
  }

  // Unconstrained mixed fuzz: assert idempotency across arbitrary key/wrapper/intro combinations.
  for (let idx = 0; idx < mixedCount; idx += 1) {
    const value = `${randTok("mp", idx)}${pick(delims)}${randTok("ms", idx)}`;
    const sample = pick(allWrappers)(pick(allKeys), pick(seps), pick(allIntros), value);
    const once = scrubSecretStrings(sample);
    const twice = scrubSecretStrings(once);
    assert.equal(
      twice,
      once,
      `mixed fuzz #${idx} not idempotent: ${sample} -> ${once} -> ${twice}`,
    );
  }
});

test("redaction: B-14 differential fuzz regressions (idempotency, HARD boundaries, headers, Bearer)", () => {
  const X = synth("B14");
  const cases = [
    [
      "bug1-bearer-redacted-secret-colon",
      `type: bearer\ncredentials:="a ${X}": invalid`,
      [": invalid"],
    ],
    [
      "bug2a-auth-u2028-cookie",
      `ok \u200BAuthorization=\u2028a=b; session=${X}\nstatus=ok`,
      ["status=ok"],
    ],
    ["bug2b-api-key-cr-u2028", `\napi_\u200Bkey=\ra=b;\u2028api_key=\n${X}: invalid`, ["invalid"]],
    ["bug2c-tokens-nbsp-u2028-quoted", `ok \ntokens\u00A0: \u2028"${X}": invalid`, [": invalid"]],
    [
      "bug2d-secrets-u2028-quoted",
      `ok \u2028secrets\u00A0: \u2028"a ${X}": invalid`,
      [": invalid"],
    ],
    ["bug3-yaml-indent-u2028", `failed, password:\n  \u2028'${X}': invalid`, []],
    ["bug4a-x-api-key-semi", `X-Api-Key=;${X}token=\nstatus=ok`, ["status=ok"]],
    ["bug4b-auth-comma-array", `-  Authorization : , ["x","${X}"] token=`, []],
    [
      "bug4c-x-forwarded-auth-crlf-semi",
      `{\rX-Forwarded-Authorization=\r\n;"${X}"\nstatus: ok`,
      ["status: ok"],
    ],
    ["bug4d-cookie-newline-semi", `failed;Cookie=\na=b; session=${X}\nstatus=ok`, ["status=ok"]],
    [
      "bug4e-proxy-auth-newline-comma",
      `[ERR] \x9b31mProxy-Authorization=\r\na=b, session=${X}: invalid`,
      [],
    ],
    [
      "bug5-signing-secret-bom-bearer-zwsp",
      `signing_secret:\n\uFEFFBearer\u200B${X}: invalid`,
      ["invalid"],
    ],
    [
      "bug6-bearer-esc-lparen-signing-secret",
      `type: bearer\n\x1b(Bsigning_secret:\n  \r"a ${X}"`,
      [],
    ],
    ["fuzz-bearer-hard-trimmed-key", `type: bearer\n\u00A0signi\u2029ng_secret='${X}'\n`, []],
    [
      "fuzz-yaml-dangling-child-key",
      `failed, \uFEFFcredentials:\n\n  api_key=\n${X}; status=ok`,
      ["; status=ok"],
    ],
    [
      "fuzz-yaml-dangling-child-esc-lparen",
      `failed;\u00A0secrets:\n  \x1b(Btoken=\n${X} token=`,
      [" token="],
    ],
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
    assert.equal(
      errOut.includes(X),
      false,
      `sanitizeErrorSnippet leaked canary in ${label}: ${errOut}`,
    );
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
    [
      "m8-oauth2-bearer-flag",
      `curl --oauth2-bearer ${X} https://example.invalid`,
      ["https://example.invalid"],
    ],
    ["m8-x-bearer", `x-bearer ${X}`, []],
    ["m8-api-bearer", `api-Bearer ${X}`, []],
    ["m9-password-comment-then-value", `password:\n# explanation\n${X}`, []],
    [
      "m12-password-pipe-comment-then-indented-value",
      `password: |\n# c\n  ${X}\nstatus: ok`,
      ["status: ok"],
    ],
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
    [
      "n1-signing-secret-u2028-dquote-colon",
      `signing_secret: \u2028  "first\n${X}": invalid`,
      [": invalid"],
    ],
    ["n1-auth-multiline-dquote-colon", `Authorization:\n  "first\n${X}": invalid`, []],
    // Under simple_small_coarse, malformed JSON containing a secret intentionally fails closed coarsely (`{[REDACTED_SECRET]`).
    ["n1-json-secret-multiline-dquote-colon", `{"secret":\n  "first\n${X}": "ignored"}`, []],
    [
      "n1-password-multiline-key-more-sibling",
      `password:\n  "a\n  b": x\n  more: ${X}\nstatus: ok`,
      ["status: ok"],
    ],
    ["n2-password-cr-status", `password:\n${X}\rstatus: ok`, []],
    ["n2-token-eq-cr-status", `token=\n${X}\rstatus=ok`, []],
    ["n2-auth-u2028-status", `Authorization:\n${X}\u2028status: ok`, []],
    ["n2-password-cr-max-tokens", `password:\n${X}\rmax_tokens: 4096`, []],
    ["n2-password-quoted-cr-status", `password:\n"${X}\rstatus": ok`, [": ok"]],
    ["n2-password-quoted-dot-cr-status", `password:\n"${X}.\rstatus": ok`, [": ok"]],
    ["n2-password-space-cr-colon-ok", `password:\n${X} \r: ok`, [": ok"]],
    ["n2-password-nl-colon-ok", `password:\n${X}\n: ok`, [": ok"]],
    ["n2-password-quoted-bearer-zwsp", `password:\n"Bearer\u200B${X}": ok`, []],
    [
      "n3-password-pipe-comment-quoted",
      `password: | # c\n  "abc"\n  ${X}\nstatus: ok`,
      ["status: ok"],
    ],
    [
      "n3-secrets-folded-comment-bracket",
      `secrets: >- # f\n  [dev]\n  ${X}\nstatus: ok`,
      ["status: ok"],
    ],
    [
      "n3-password-pipe-comment-braces",
      `password: | # c\n  {a: b}\n  ${X}\nstatus: ok`,
      ["status: ok"],
    ],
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
  assert.ok(
    plainCommentSibling.includes("status: ok"),
    `expected status preserved: ${plainCommentSibling}`,
  );

  const underscoreBearer = scrubSecretStrings(`x_bearer ${X}`);
  assert.ok(
    underscoreBearer.includes(X),
    `x_bearer must NOT trigger Bearer redaction: ${underscoreBearer}`,
  );

  const redactedMarker = "type: Bearer [REDACTED_SECRET]: invalid";
  assert.equal(
    scrubSecretStrings(redactedMarker),
    redactedMarker,
    "already-redacted Bearer marker must be idempotent",
  );

  // N-2: quoted JWT key must not act as a sibling (check JWT absence directly).
  const sibJwt = synthJwt("SIB");
  const sibJwtSample = `password:\n"${sibJwt}": x`;
  const sibJwtOnce = scrubSecretStrings(sibJwtSample);
  assert.equal(
    sibJwtOnce.includes(sibJwt),
    false,
    `scrubSecretStrings leaked JWT in n2-password-quoted-jwt-sib: ${sibJwtOnce}`,
  );
  assert.equal(
    scrubSecretStrings(sibJwtOnce),
    sibJwtOnce,
    "idempotency failed in n2-password-quoted-jwt-sib",
  );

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
  assert.ok(
    underscoreZwspBearer.includes(X),
    `x_bearer\\u200B must NOT trigger Bearer redaction: ${underscoreZwspBearer}`,
  );
});

test("redaction: Wave 1 Round 3 aligned fixes (P-1..P-4) and controls", () => {
  const X = synth("R3X");
  const Y = synth("R3Y");
  const jwt = synthJwt("R3");

  const exactCases = [
    // P-1: whitespace-only child lines (\u00a0, \u3000) match runEndWs
    [
      "p1-pipe-nbsp-line",
      `password: |\n  \u00a0\n  ${X}\nstatus: ok`,
      "[REDACTED_SECRET]\nstatus: ok",
    ],
    [
      "p1-pipe-ideographic-space-line",
      `password: |\n  a\n\u3000\n  ${X}\nstatus: ok`,
      "[REDACTED_SECRET]\nstatus: ok",
    ],
    ["p1-token-space-nl-nbsp-unchanged", "token: \n  \u00a0", "token: \n  \u00a0"],
    [
      "p1-token-nl-nbsp-status-unchanged",
      "token:\n\u00a0\nstatus: ok",
      "token:\n\u00a0\nstatus: ok",
    ],
    // P-2: HARD-split quoted keys on nested multiline values
    [
      "p2-split-pass-cr-word",
      `credentials:\n  "pass\rword": "first\n${X}"\nstatus: ok`,
      "[REDACTED_SECRET]\nstatus: ok",
    ],
    [
      "p2-split-api-u2028-key",
      `credentials:\n  "api_\u2028key": "first\n${X}"\nstatus: ok`,
      "[REDACTED_SECRET]\nstatus: ok",
    ],
    [
      "p2-split-multiline-pass-cr-word",
      `credentials:\n  "a\n  pass\rword": "first\n${X}"\nstatus: ok`,
      "[REDACTED_SECRET]\nstatus: ok",
    ],
    [
      "p2-split-password-cr-space",
      `credentials:\n  "password\r ": "first\n${X}"\nstatus: ok`,
      "[REDACTED_SECRET]\nstatus: ok",
    ],
    [
      "p2-split-multiline-password-cr-colon",
      `credentials:\n  "a\n  password"\r: "first\n${X}"\nstatus: ok`,
      "[REDACTED_SECRET]\nstatus: ok",
    ],
    // P-3: credential before a HARD-split key is redacted first
    [
      "p3-bearer-zwsp-cr-api-key",
      `Bearer\u200b${X}\rapi_key=${Y}`,
      "Bearer [REDACTED][REDACTED_SECRET]",
    ],
    [
      "p3-bearer-zwsp-u2028-auth-basic",
      `Bearer\u200b${X}\u2028Authorization: Basic ${Y}`,
      "Bearer [REDACTED][REDACTED_HEADER]",
    ],
    [
      "p3-x-bearer-zwsp-cr-api-key",
      `x-bearer\u200b${X}\rapi_key=${Y}`,
      "x-Bearer [REDACTED][REDACTED_SECRET]",
    ],
    [
      "p3-quoted-bearer-cr-api-key",
      `"Bearer ${X}\rapi_key": ${Y}`,
      `"Bearer [REDACTED][REDACTED_SECRET]`,
    ],
    ["p3-quoted-jwt-cr-api-key", `"${jwt}\rapi_key": ${Y}`, `"[REDACTED_JWT][REDACTED_SECRET]`],
    // P-4: unquoted sibling with embedded Bearer
    [
      "p4-password-nl-x-bearer",
      `password:\nx-bearer\u200b${X}: invalid`,
      "[REDACTED_SECRET]Bearer [REDACTED] invalid",
    ],
    [
      "p4-password-nl-oauth2-bearer",
      `password:\n--oauth2-bearer\u200b${X}: invalid`,
      "[REDACTED_SECRET]Bearer [REDACTED] invalid",
    ],
    [
      "p4-token-eq-nl-x-bearer",
      `token=\nx-bearer\u200b${X}=ok`,
      "[REDACTED_SECRET]Bearer [REDACTED]",
    ],
    // Controls
    ["ctrl-foo-api-key", `foo_api_key=${Y}`, "[REDACTED_SECRET]"],
    ["ctrl-wh-1-cr-api-key", `wh-1\rapi_key: ${Y}`, "wh-1[REDACTED_SECRET]"],
    ["ctrl-quoted-wh-1-cr-api-key-space", `"wh-1\rapi_key ": ${Y}`, `"wh-1[REDACTED_SECRET]`],
    [
      "ctrl-x-underscore-bearer-zwsp-cr-api-key",
      `x_bearer\u200bZ\rapi_key=${Y}`,
      "x_bearerZ[REDACTED_SECRET]",
    ],
  ];

  for (const [label, input, expected] of exactCases) {
    const once = scrubSecretStrings(input);
    assert.equal(once, expected, `unexpected output for ${label}`);
    assert.equal(scrubSecretStrings(expected), expected, `idempotency failed for ${label}`);
  }

  // Object path checks (first two P-3 rows)
  const p3ObjCases = [
    ["p3-obj-api-key", `Bearer\u200b${X}\rapi_key=${Y}`, "Bearer [REDACTED][REDACTED_SECRET]"],
    [
      "p3-obj-auth-basic",
      `Bearer\u200b${X}\u2028Authorization: Basic ${Y}`,
      "Bearer [REDACTED][REDACTED_HEADER]",
    ],
  ];
  for (const [label, input, expected] of p3ObjCases) {
    const objOut = redactCosmosSecretObject({ note: input });
    assert.equal(objOut.note, expected, `unexpected object output for ${label}`);
  }

  // Snippet path checks (first two P-3 rows)
  for (const [label, input, expected] of p3ObjCases) {
    const snipOut = sanitizeErrorSnippet(input);
    assert.equal(
      snipOut.includes(X),
      false,
      `sanitizeErrorSnippet leaked X in ${label}: ${snipOut}`,
    );
    assert.equal(
      snipOut.includes(Y),
      false,
      `sanitizeErrorSnippet leaked Y in ${label}: ${snipOut}`,
    );
    assert.equal(snipOut, expected, `unexpected snippet output for ${label}`);
  }
});

test("redaction: adversarial O(N) scaling suite (16x equal-work CPU scaling)", async () => {
  const X = synth("TIME");
  const repeatIntact = (chunk, targetLen, tail = "") => {
    const avail = Math.max(0, targetLen - tail.length);
    return chunk.repeat(Math.floor(avail / chunk.length)) + tail;
  };
  const buildR20Adjoined = (n) => {
    const lines = [];
    let used = 0;
    for (let k = 1; used < Math.floor(n / 2); k += 1) {
      const bs = "\\".repeat(2 * k - 1);
      const line = `password=${bs}"a${bs}"x${bs}"y\n`;
      lines.push(line);
      used += line.length;
    }
    return `${lines.join("")}${"a".repeat(Math.max(0, n - used))}`;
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
    [
      "backslash-quote-a",
      (n) => `${"\\".repeat(Math.floor(n / 2))}"${"a".repeat(Math.floor(n / 2))}`,
    ],
    ["tokens-bang-lparen", (n) => repeatIntact("tokens:!(", n)],
    [
      "m3-tag-chain",
      (n) => {
        const k = Math.floor((n - 1) / 11);
        return `${"!tokens:".repeat(k)} ${"!a ".repeat(k)}`;
      },
    ],
    [
      "x-token-chain-indent-y",
      (n) => {
        const k = Math.floor((n - 4) / 11);
        return `x ${"token: ".repeat(k)}a\n${"  y\n".repeat(k)}`;
      },
    ],
    [
      "x-token-chain-hash-c",
      (n) => {
        const k = Math.floor((n - 4) / 11);
        return `x ${"token: ".repeat(k)}a\n${"# c\n".repeat(k)}`;
      },
    ],
    [
      "cookie-token-chain-hash-c",
      (n) => {
        const k = Math.floor((n - 9) / 14);
        return `Cookie: ${"token: a; ".repeat(k)}\n${"# c\n".repeat(k)}`;
      },
    ],
    ["bearer-lbracket", (n) => repeatIntact("Bearer [ ", n)],
    ["token-tokens-newline", (n) => repeatIntact("token:\ntokens:\n", n)],
    ["secrets-token-newline", (n) => repeatIntact("secrets: token:\n", n)],
    ["token-indent-token-newline", (n) => repeatIntact("token:\n  token:\n", n)],
    ["secrets-dash-a-token", (n) => `secrets:\n${repeatIntact("- f a_token:\n", n - 9)}`],
    [
      "nested-a-token-hash",
      (n) => {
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
      },
    ],
    // Wave 1 Round 2 (N-6): 6 additional adversarial child-rescan shapes.
    [
      "r2-tokens-pipe-ones",
      (n) => {
        const k = Math.floor(n / 16);
        return `${"!tokens:".repeat(k)} |${"1".repeat(Math.max(0, n - 8 * k - 3))}x`;
      },
    ],
    [
      "r2-tokens-nl-quoted-a",
      (n) => {
        const k = Math.floor(n / 16);
        return `${"!tokens:".repeat(k)}\n"${"a".repeat(Math.max(0, n - 8 * k - 6))}": x`;
      },
    ],
    [
      "r2-tokens-nl-space-tag-a",
      (n) => {
        const k = Math.floor(n / 16);
        return `${"!tokens:".repeat(k)}\n ${repeatIntact("!a ", Math.max(1, n - 8 * k - 2), "x")}`;
      },
    ],
    [
      "r2-tokens-nl-space-quoted-a",
      (n) => {
        const k = Math.floor(n / 16);
        return `${"!tokens:".repeat(k)}\n "${"a".repeat(Math.max(0, n - 8 * k - 7))}": x`;
      },
    ],
    [
      "r2-hash-token-quoted-a",
      (n) => {
        const k = Math.floor(n / 16);
        return `${"#token:\n".repeat(k)}  "${"a".repeat(Math.min(8 * k, Math.max(0, n - 8 * k - 8)))}": ok`;
      },
    ],
    [
      "r2-hash-token-tag-t",
      (n) => {
        const k = Math.floor(n / 16);
        return `${"#token:\n".repeat(k)}  ${repeatIntact("!t ", Math.max(2, n - 8 * k - 2), "ok")}`;
      },
    ],
    // Wave 1 Round 3 (P-1 / P-4): whitespace-only child and x-bearer\u200b shapes.
    [
      "r3-token-chain-nbsp",
      (n) => {
        const k = Math.floor((n - 6) / 7);
        return `x ${"token: ".repeat(k)}\n  \u00a0`;
      },
    ],
    [
      "r3-token-chain-ideographic-space",
      (n) => {
        const k = Math.floor((n - 6) / 7);
        return `x ${"token: ".repeat(k)}\n  \u3000`;
      },
    ],
    [
      "r3-tokens-x-bearer-zwsp",
      (n) => {
        const k = Math.floor(n / 16);
        return `${"!tokens:".repeat(k)}\n${repeatIntact("x-bearer\u200b", Math.max(0, n - 8 * k - 6), "X: ok")}`;
      },
    ],
    ["adjoined-escaped-dquotes", (n) => `password="a"x${repeatIntact('\\"', n - 13)}`],
    ["adjoined-single-quote-runs", (n) => `password="a"x${"'".repeat(Math.max(0, n - 13))}`],
    ["adjoined-single-quote-spaced", (n) => `password="a"x${repeatIntact("'a ", n - 13)}`],
    ["adjoined-single-quote-commas", (n) => repeatIntact(`password="a"x'y, `, n)],
    ["adjoined-escaped-single-unclosed", (n) => repeatIntact(`password=\\"a\\"x'y, `, n)],
    [
      "adjoined-varying-open-bs",
      (n) => {
        let s = "";
        for (let k = 1; s.length < n; k += 1) {
          const bs = "\\".repeat(2 * k - 1);
          s += `password=${bs}"a${bs}"x${bs}"y, `;
        }
        return s.slice(0, n);
      },
    ],
    [
      "r18-nested-token-value-name",
      (n) => {
        const open = '{"token":"t","value":';
        const close = ',"name":"DB_PASSWORD"}';
        const k = Math.max(1, Math.floor((n - 2) / (open.length + close.length)));
        return `${open.repeat(k)}1${close.repeat(k)}`;
      },
    ],
    // Wave 2 Round 20 (A-2 / R3-2): varying-width backslash-quote multiline + common suffix.
    ["r20-adjoined-varying-bs-multiline", (n) => buildR20Adjoined(n)],
  ];

  for (const [label, build] of cases) {
    await assertLinearGrowth(
      `adversarial "${label}"`,
      (size) => {
        const input = build(size);
        return () => scrubSecretStrings(input);
      },
      262_144,
    );
  }

  const makeColliding = (count) => {
    const obj = {};
    for (let i = 0; i < count; i += 1) {
      obj[`Bearer\u200B${synth(`C${i}`)}`] = `v${i}`;
    }
    return obj;
  };
  await assertLinearGrowth(
    "colliding object keys",
    (count) => {
      const obj = makeColliding(count);
      return () => redactCosmosSecretObject(obj);
    },
    8_000,
  );

  // Wider 1 MB assertLinearGrowth (16x equal-work) + deterministic 64 KB -> 1 MB char-read gate for N-7 / N-8 superlinear shapes.
  const wideCases = [
    [
      "r2-decreasing-indent",
      (n) => {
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
      },
    ],
    [
      "r2-nested-quotes",
      (n) => {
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
      },
    ],
  ];

  for (const [label, build] of wideCases) {
    await assertLinearGrowth(
      `adversarial "${label}"`,
      (size) => {
        const input = build(size);
        return () => scrubSecretStrings(input);
      },
      1_048_576,
    );
    const rates = [64 * 1024, 1024 * 1024].map((n) => {
      const input = build(n);
      return countCharReads(() => scrubSecretStrings(input)) / input.length;
    });
    const minRate = rates[0];
    const maxRate = Math.max(...rates);
    assert.ok(
      maxRate <= minRate * 1.25,
      `${label} non-linear charCodeAt reads/char (64 KB -> 1 MB): ${rates.map((r) => r.toFixed(2)).join(" / ")}`,
    );
  }

  // Deterministic character-read linearity gate for R3-2 (A-2) across both modes; rejects O(N^1.5).
  for (const truncatedTail of [false, true]) {
    const rates = [16_384, 32_768, 65_536, 131_072].map((n) => {
      const input = buildR20Adjoined(n);
      return countCharReads(() => scrubSecretStrings(input, { truncatedTail })) / input.length;
    });
    const minRate = rates[0];
    const maxRate = Math.max(...rates);
    assert.ok(
      maxRate <= 20 && maxRate <= minRate * 1.25,
      `r20-adjoined-varying-bs-multiline (trunc=${truncatedTail}) non-linear charCodeAt reads/char: ${rates.map((r) => r.toFixed(2)).join(" / ")}`,
    );
  }
});

test("sanitizeForDisplay strips unpaired UTF-16 surrogates so split invisible tags cannot coalesce and remains idempotent", () => {
  // High surrogate + ZWSP + low surrogate would assemble U+E0061 (invisible tag 'a') if lone surrogates survived.
  assert.equal(sanitizeForDisplay("prefix\uDB40\u200B\uDC61suffix"), "prefixsuffix");
  assert.equal(sanitizeForDisplay("\uDB40\uDC61"), "");
  assert.equal(sanitizeForDisplay("a\uD800b\uDC00c"), "abc");
  // Valid supplementary pairs (e.g. emoji) survive even when adjacent to an unpaired surrogate.
  assert.equal(
    sanitizeForDisplay("ok \uD83D\uDD11 \uDB40\uD83D\uDD11 end"),
    "ok \uD83D\uDD11 \uD83D\uDD11 end",
  );
  const samples = [
    "prefix\uDB40\u200B\uDC61suffix",
    "\uDB40\x1b[31m\uDC61",
    "\uD800\uD83D\uDD11\uDC00",
    "token=\uDB40\u200B\uDC61value",
  ];
  for (const sample of samples) {
    const once = sanitizeForDisplay(sample);
    assert.equal(
      sanitizeForDisplay(once),
      once,
      `sanitizeForDisplay not idempotent for ${JSON.stringify(sample)}`,
    );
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
    assert.equal(
      textOut.includes(X),
      false,
      `scrubSecretStrings leaked canary in ${label}: ${textOut}`,
    );
    assert.equal(
      scrubSecretStrings(textOut),
      textOut,
      `scrubSecretStrings not idempotent in ${label}: ${textOut}`,
    );
    for (const k of keep) {
      assert.ok(textOut.includes(k), `scrubSecretStrings dropped "${k}" in ${label}: ${textOut}`);
    }

    const errOut = sanitizeErrorSnippet(sample);
    assert.equal(
      errOut.includes(X),
      false,
      `sanitizeErrorSnippet leaked canary in ${label}: ${errOut}`,
    );

    const objOut = redactCosmosSecretObject({ error: sample, ok: true });
    const serialized = JSON.stringify(objOut);
    assert.equal(
      serialized.includes(X),
      false,
      `redactCosmosSecretObject leaked canary in ${label}: ${serialized}`,
    );
    assert.equal(objOut.ok, true, `redactCosmosSecretObject dropped sibling field in ${label}`);
    for (const k of keep) {
      assert.ok(
        objOut.error.includes(k),
        `redactCosmosSecretObject dropped "${k}" in ${label}: ${objOut.error}`,
      );
    }
  }
  // bare token=abc;status=ok must NOT keep status=ok.
  assert.equal(scrubSecretStrings("token=abc;status=ok").includes("status=ok"), false);
  assert.equal(
    redactCosmosSecretObject({ error: "token=abc;status=ok" }).error.includes("status=ok"),
    false,
  );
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
    assert.equal(
      textOut.includes(X),
      false,
      `scrubSecretStrings leaked URL canary in ${label}: ${textOut}`,
    );
    assert.equal(
      scrubSecretStrings(textOut),
      textOut,
      `URL scrubbing not idempotent in ${label}: ${textOut}`,
    );

    const errOut = sanitizeErrorSnippet(sample);
    assert.equal(
      errOut.includes(X),
      false,
      `sanitizeErrorSnippet leaked URL canary in ${label}: ${errOut}`,
    );

    const objOut = JSON.stringify(redactCosmosSecretObject({ url: sample }));
    assert.equal(
      objOut.includes(X),
      false,
      `redactCosmosSecretObject leaked URL canary in ${label}: ${objOut}`,
    );
  }

  // Plain SSH git@ URLs stay intact (no secret userinfo).
  for (const allowed of [
    "ssh://git@git.synth.example/org/repo.git",
    "git@git.synth.example:org/repo.git",
  ]) {
    assert.equal(scrubSecretStrings(allowed), allowed);
    assert.equal(redactCosmosSecretObject({ url: allowed }).url, allowed);
  }
});

test("wave0 round1 A-1/A-2/A-3: URL resume, eq bracket/comma values, authority policy, and preservations", () => {
  const X = synth("W0R1");
  const jwt = [
    "eyJhbGciOiJIUzI1NiJ9",
    "eyJzdWIiOiJzeW50aC11c2VyIn0",
    "c3ludGgtdGVzdC1zaWduYXR1cmU",
  ].join(".");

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
    assert.equal(
      textOut.includes(secret),
      false,
      `scrubSecretStrings leaked in ${label}: ${textOut}`,
    );
    assert.equal(scrubSecretStrings(textOut), textOut, `not idempotent in ${label}: ${textOut}`);

    const errOut = sanitizeErrorSnippet(sample);
    assert.equal(
      errOut.includes(secret),
      false,
      `sanitizeErrorSnippet leaked in ${label}: ${errOut}`,
    );

    const objOut = JSON.stringify(redactCosmosSecretObject({ v: sample }));
    assert.equal(
      objOut.includes(secret),
      false,
      `redactCosmosSecretObject leaked in ${label}: ${objOut}`,
    );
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
    assert.equal(
      redactCosmosSecretObject({ v: sample }).v,
      sample,
      `expected object preservation for: ${sample}`,
    );
  }

  // Plain userinfo user:pass@host keeps the host visible; secret-key username fails closed like HEAD.
  const userHostOut = scrubSecretStrings(`https://alice:${X}@h.example/r.git`);
  assert.equal(userHostOut.includes(X), false, `user:pass canary leaked: ${userHostOut}`);
  assert.equal(
    userHostOut.includes("@h.example/r.git"),
    true,
    `expected host preserved: ${userHostOut}`,
  );
  const patOut = scrubSecretStrings(`https://x-access-token:${X}@h.example/r.git`);
  assert.equal(patOut.includes(X), false, `PAT canary leaked: ${patOut}`);
});

test("wave0 round1: linear scaling for repeated a://, a://[, https://u:, token=], and token=,", async () => {
  const patterns = [
    ["a://", "a://"],
    ["a://[ ", "a://[ "],
    ["https://u:", "https://u:"],
    ["https://token:a@b/", "https://token:a@b/"],
    ["token=]", "token=]"],
    ["token=,", "token=,"],
  ];
  for (const [label, unit] of patterns) {
    await assertLinearGrowth(
      `wave0 ${label}`,
      (count) => {
        const input = unit.repeat(count);
        return () => scrubSecretStrings(input);
      },
      16_000,
    );
  }
});

test("wave2 S1A-2: sibling name/key secret pairs redacted in objects and flat/nested JSON text", () => {
  const secretA = synth("ENV_API_TOK");
  const secretB = synth("ENV_DB_PASS");
  const secretC = synth("JSON_VAL_FIRST");
  const secretD = synth("JSON_NESTED");

  const objOut = redactCosmosSecretObject([
    { name: "API_TOKEN", value: secretA },
    { key: "db_password", value: secretB },
    { name: "LOG_LEVEL", value: "info" },
  ]);
  assert.equal(objOut[0].value, REDACTED_VALUE);
  assert.equal(objOut[1].value, REDACTED_VALUE);
  assert.equal(objOut[2].value, "info");

  const leavesOut = redactSecretLeaves([
    { name: "API_TOKEN", value: secretA },
    { key: "db_password", value: secretB },
    { name: "LOG_LEVEL", value: "info" },
  ]);
  assert.equal(leavesOut[0].value, REDACTED_VALUE);
  assert.equal(leavesOut[1].value, REDACTED_VALUE);
  assert.equal(leavesOut[2].value, "info");

  const textCases = [
    [`{"name":"API_TOKEN","value":"${secretA}"}`, secretA],
    [`{"value":"${secretC}","name":"API_TOKEN"}`, secretC],
    [`{"env":{"key":"db_password","value":"${secretB}","nested":"ok"}}`, secretB],
    [`{"outer":{"value":"${secretD}","key":"API_SECRET"}}`, secretD],
  ];
  for (const [input, canary] of textCases) {
    const out = scrubSecretStrings(input);
    assert.equal(out.includes(canary), false, `expected canary redacted in: ${out}`);
  }
  const safeText = scrubSecretStrings('{"name":"LOG_LEVEL","value":"info"}');
  assert.equal(safeText.includes("info"), true);
});

test("wave2 S1A-3: auth and cookie key variants redacted consistently across all classifiers", () => {
  const keys = [
    "HTTP_AUTHORIZATION",
    "proxyAuthorization",
    "HTTP_COOKIE",
    "setCookie",
    "sessionCookie",
    "cookie",
    "cookies",
    "authorization",
  ];
  for (const key of keys) {
    const canary = synth(`HDR_${key.toUpperCase()}`);
    assert.equal(isSecretLikeKey(key), true, `isSecretLikeKey(${key})`);
    assert.equal(isRedactedOutputKey(key), true, `isRedactedOutputKey(${key})`);
    const obj = redactCosmosSecretObject({ [key]: canary, status: "ok" });
    assert.equal(obj[key], REDACTED_VALUE, `redactCosmosSecretObject(${key})`);
    assert.equal(obj.status, "ok");
    const textOut = scrubSecretStrings(`${key}: ${canary}`);
    assert.equal(textOut.includes(canary), false, `scrubSecretStrings(${key}): ${textOut}`);
  }
});

test("wave2 S1A-13: redactSecretLeaves redacts non-plain objects instead of passing them through", () => {
  class CustomBox {
    constructor(secret) {
      this.secret = secret;
    }
  }
  const canary = synth("NONPLAIN");
  const samples = [
    new Map([["k", canary]]),
    new Set([canary]),
    new Error(canary),
    new Date("2026-01-01T00:00:00Z"),
    new CustomBox(canary),
  ];
  for (const sample of samples) {
    const out = redactSecretLeaves(sample);
    assert.equal(out, "[REDACTED_NON_PLAIN_OBJECT]");
  }
});

test("wave2 S1A-4 & S1A-10: surrogate-safe truncation and display-name format char rules", () => {
  const emojis = "😀".repeat(200);
  const sliced = sliceSafeUtf16(emojis, 5);
  assert.equal(sliced.isWellFormed(), true);
  assert.equal(sliced.length, 4);

  const longErr = `${"a".repeat(250)}${"😀".repeat(50)}`;
  const snippet = sanitizeErrorSnippet(longErr);
  assert.equal(snippet.isWellFormed(), true);

  assert.equal(hasDisallowedDisplayNameChars("Deploy ❤️"), false);
  assert.equal(hasDisallowedDisplayNameChars("👨‍👩‍👧"), false);
  assert.equal(SINGLE_LINE_DISALLOWED_RE.test("api\u200Dkey"), true);
  assert.equal(SINGLE_LINE_DISALLOWED_RE.test("Deploy ❤️"), true);
  assert.equal(hasDisallowedDisplayNameChars("bad\u202Ename"), true);
  assert.equal(hasDisallowedDisplayNameChars("api\u200Dkey"), true);
  assert.equal(hasDisallowedDisplayNameChars("a\uFE0F"), true);
});

test("wave2 round1 A-1: online pushdown JSON pair lexer handles brackets, escapes, truncation, junk, nesting, stray quotes, and both key orders", () => {
  const C = synth("JSON_A1");
  const nestedArrays = `${"[".repeat(90)}1${"]".repeat(90)}`;
  const innerObj = JSON.stringify({ name: "DB_PASSWORD", value: C });
  const level1Body = JSON.stringify({ body: innerObj });
  const level2Body = JSON.stringify({ body: JSON.stringify({ inner: innerObj }) });
  const level3Body = JSON.stringify({
    body: JSON.stringify({ mid: JSON.stringify({ inner: innerObj }) }),
  });

  const mustRedact = [
    ["array-string-close-bracket", `{"tags":["]"],"name":"API_TOKEN","value":"${C}"}`],
    ["array-string-open-brace", `{"tags":["{"],"name":"API_TOKEN","value":"${C}"}`],
    ["array-string-close-brace", `{"tags":["}"],"name":"API_TOKEN","value":"${C}"}`],
    ["escaped-name-key", `{"n\\u0061me":"API_TOKEN","value":"${C}"}`],
    ["escaped-value-key", `{"name":"API_TOKEN","v\\u0061lue":"${C}"}`],
    ["escaped-secret-name", `{"name":"API_TOK\\u0045N","value":"${C}"}`],
    ["escaped-all", `{"n\\u0061me":"API_TOK\\u0045N","v\\u0061lue":"${C}"}`],
    ["truncated-mid-value", `{"name":"DB_PASSWORD","value":"hunter2${C}`],
    ["truncated-post-value", `{"name":"DB_PASSWORD","value":"hunter2${C}","scope":"us`],
    ["ellipsis-in-object", `{"name":"API_TOKEN",...,"value":"${C}"}`],
    ["undefined-in-object", `{"name":"API_TOKEN","x":undefined,"value":"${C}"}`],
    ["stringified-level-1", level1Body],
    ["stringified-level-2", level2Body],
    ["stringified-level-3", level3Body],
    [
      "stringified-escaped-newline",
      JSON.stringify({ body: `{"name":"DB_PASSWORD","value":\n"${C}"}` }),
    ],
    [
      "stringified-escaped-crlf-tab",
      JSON.stringify({ body: `{"name":"DB_PASSWORD",\r\n\t"value":\t"${C}"}` }),
    ],
    [
      "stringified-escaped-ws-value-first",
      JSON.stringify({ body: `{"value":\n"${C}",\t"key":\r\n"API_TOKEN"}` }),
    ],
    [
      "stringified-escaped-ws-level-2",
      JSON.stringify({
        outer: JSON.stringify({ body: `{"name":"DB_PASSWORD","value":\n"${C}"}` }),
      }),
    ],
    ["standalone-escaped-level-1", escapeJsonDepth(innerObj, 1)],
    ["standalone-escaped-level-2", escapeJsonDepth(innerObj, 2)],
    ["standalone-escaped-level-3", escapeJsonDepth(innerObj, 3)],
    ["standalone-ws-level-1", JSON.stringify(`{"name":"DB_PASSWORD","value":\n"${C}"}`)],
    [
      "standalone-ws-level-1-crlf-tab",
      JSON.stringify(`{"name":"DB_PASSWORD",\r\n\t"value":\t"${C}"}`),
    ],
    [
      "standalone-ws-level-1-value-first",
      JSON.stringify(`{"value":\n"${C}",\r\n"key":\t"API_TOKEN"}`),
    ],
    [
      "standalone-ws-level-2",
      JSON.stringify(JSON.stringify(`{"name":"DB_PASSWORD","value":\n"${C}"}`)),
    ],
    [
      "standalone-ws-level-2-value-first",
      JSON.stringify(JSON.stringify(`{"value":\r\n"${C}",\t"name":\n"DB_PASSWORD"}`)),
    ],
    [
      "standalone-ws-level-3",
      JSON.stringify(JSON.stringify(JSON.stringify(`{"name":"DB_PASSWORD","value":\n"${C}"}`))),
    ],
    [
      "standalone-ws-level-3-value-first",
      JSON.stringify(JSON.stringify(JSON.stringify(`{"value":\t"${C}",\r\n"key":\n"API_TOKEN"}`))),
    ],
    [
      "level-6-embedded-quote-name-first",
      (() => {
        let s = JSON.stringify({ name: "DB_PASSWORD", value: `a" ${C}` });
        for (let i = 0; i < 6; i += 1) s = JSON.stringify(s);
        return s;
      })(),
    ],
    [
      "level-6-embedded-quote-value-first",
      (() => {
        let s = JSON.stringify({ value: `a" ${C}`, name: "DB_PASSWORD" });
        for (let i = 0; i < 6; i += 1) s = JSON.stringify(s);
        return s;
      })(),
    ],
    [
      "level-6-wrapped-embedded-quote",
      (() => {
        let s = JSON.stringify({ value: `a"; ${C}`, key: "API_TOKEN" });
        for (let i = 0; i < 5; i += 1) s = JSON.stringify({ body: s });
        return JSON.stringify({ body: s });
      })(),
    ],
    ["200-unmatched-brackets", `${"[".repeat(200)}{"name":"DB_PASSWORD","value":"${C}"}`],
    ["90-nested-arrays", `{"name":"DB_PASSWORD","x":${nestedArrays},"value":"${C}"}`],
    ["stray-quote-resync", `log [ "oops\n{"name":"DB_PASSWORD","value":"${C}"}`],
    ["stray-quote-dollar-secret", `log [ "oops\n{"name":"DB_PASSWORD","value":"$${C}!"}`],
    ["stray-quote-slash-secret", `log [ "oops\n{"name":"DB_PASSWORD","value":"/${C}"}`],
    ["stray-quote-plus-secret", `log [ "oops\n{"name":"DB_PASSWORD","value":"+${C}"}`],
    ["stray-quote-paren-secret", `log [ "oops\n{"name":"DB_PASSWORD","value":"(${C})"}`],
    ["stray-quote-space-secret", `log [ "oops\n{"name":"DB_PASSWORD","value":" ${C}"}`],
    ["stray-quote-comma-secret", `log [ "oops\n{"name":"DB_PASSWORD","value":",${C}"}`],
    ["stray-quote-brace-secret", `log [ "oops\n{"name":"DB_PASSWORD","value":"}${C}"}`],
    ["stray-quote-bracket-secret", `log [ "oops\n{"name":"DB_PASSWORD","value":"]${C}"}`],
    ["stray-quote-source-literal", `{ q: '"', env: [{"name":"DB_PASSWORD","value":"$${C}!pw"}] }`],
    ["valid-json-brace-in-note", `{"note":"{a","name":"DB_PASSWORD","value":"$${C}"}`],
    ["unterminated-value-then-record", `{"value":"oops\n{"name":"DB_PASSWORD","value":"${C}"}`],
    ["value-first-order", `{"value":"${C}","name":"DB_PASSWORD"}`],
    ["value-first-with-ellipsis", `{"value":"${C}",...,"key":"API_TOKEN"}`],
    ["name-first-order", `{"name":"DB_PASSWORD","value":"${C}"}`],
    ["value-string-with-ident-quote", `{"name":"DB_PASSWORD","value":"pre"mid${C}"}`],
  ];

  for (const [label, input] of mustRedact) {
    const out = scrubSecretStrings(input);
    assert.equal(out.includes(C), false, `A-1 leaked canary in ${label}: ${out}`);
  }

  // R3-7: stronger secret sibling must override structural-only sibling in both orders (text & object).
  for (const numInput of [
    '{"name":"tokens","key":"DB_PASSWORD","value":987654321}',
    '{"key":"DB_PASSWORD","name":"tokens","value":987654321}',
    '{"value":987654321,"name":"tokens","key":"DB_PASSWORD"}',
    '{"name":"tokens","value":987654321,"key":"DB_PASSWORD"}',
  ]) {
    const out = scrubSecretStrings(numInput);
    assert.equal(out.includes("987654321"), false, `R3-7 text leaked numeric secret: ${out}`);
  }
  for (const obj of [
    { name: "tokens", key: "DB_PASSWORD", value: 987654321 },
    { key: "DB_PASSWORD", name: "tokens", value: 987654321 },
  ]) {
    const out = redactSecretLeaves(obj);
    assert.equal(
      out.value,
      REDACTED_VALUE,
      `R3-7 object leaked numeric secret: ${JSON.stringify(out)}`,
    );
  }

  const mustPreserve = [
    ['{"name":"region","value":"us-east-1"}', "us-east-1"],
    ['{"name":"tokens","value":4096}', "4096"],
  ];
  for (const [input, expected] of mustPreserve) {
    const out = scrubSecretStrings(input);
    assert.equal(out.includes(expected), true, `A-1 dropped "${expected}" in: ${out}`);
  }
});

test("wave2 round1 A-1 & A-2: linear 16x equal-work scaling for predicate-prefix, descending backslashes, and repeated '{'", async () => {
  const scaleCanary = synth("SCALE_A1");
  const makeDescendingBs = (totalLen) => {
    const parts = [];
    let len = 0;
    let run = 64;
    while (len < totalLen) {
      parts.push(`${"\\".repeat(run)}"x`);
      len += run + 2;
      run = run > 1 ? run - 1 : 64;
    }
    return `{"a":"${parts.join("").slice(0, totalLen)}","name":"API_TOKEN","value":"${scaleCanary}"}`;
  };

  const cases = [
    ["predicate-prefix-zwsp", (n) => `${"a\u200B".repeat(Math.floor(n / 2))}token:}`, 4_000],
    ["descending-backslashes", makeDescendingBs, 16_000],
    [
      "repeated-open-braces",
      (n) => `${"{".repeat(n)}{"name":"API_TOKEN","value":"${scaleCanary}"}`,
      16_000,
    ],
    ["nested-unclosed-name-val", (n) => '{"name":"a'.repeat(Math.floor(n / 10)), 16_000],
    [
      "nested-unclosed-name-val-quotes",
      (n) => `${'{"name":"a'.repeat(Math.floor(n / 12))}${'" '.repeat(Math.floor(n / 12))}`,
      16_000,
    ],
    [
      "eq-bool-delim-run-zwsp",
      (n) => `${"\u200Buse_".repeat(Math.floor(n / 8))}token=true${",".repeat(Math.floor(n / 2))}`,
      16_000,
    ],
    [
      "eq-bool-delim-run-zwsp-quoted",
      (n) =>
        `"${"\u200Buse_".repeat(Math.floor(n / 8))}token=true${",".repeat(Math.floor(n / 2))}"`,
      16_000,
    ],
    ["eq-chain-marker-tail", (n) => `[${"token=".repeat(Math.floor(n / 6))},[REDACTED]`, 16_000],
    ["eq-chain-quote-tail", (n) => `[${"token=".repeat(Math.floor(n / 6))},'`, 16_000],
    [
      "quoted-escaped-key-zwsp",
      (n) => {
        const k = Math.max(10, Math.floor(n / 12));
        return JSON.stringify({
          body: JSON.stringify({
            [`${"\u200buse_".repeat(k)}authorization`]: true,
            ["x".repeat(5 * k)]: 2,
          }),
        });
      },
      16_000,
    ],
    [
      "quoted-marker-chain-zwsp",
      (n) => {
        const k = Math.max(10, Math.floor(n / 26));
        return `"${"\u200buse_".repeat(k)}authorization\\":true${"},[REDACTED_SECRET]".repeat(k)}"`;
      },
      16_000,
    ],
    [
      "malformed-array-commas-with-bool",
      (n) => `${"[,".repeat(Math.floor(n / 2))}{"requires_authorization":true,"x":1}`,
      16_000,
    ],
    [
      "malformed-array-escaped-nl-with-bool",
      (n) => `${"[\\n".repeat(Math.floor(n / 3))}{"requires_authorization":true,"x":1}`,
      16_000,
    ],
    [
      "cookie-false-dirty",
      (n) => `${'{"cookie":false} '.repeat(Math.floor(n / 18))}${scaleCanary}`,
      64_000,
      true,
    ],
    [
      "block-bool-delim-tail-zwsp",
      (n) => {
        const k = Math.max(10, Math.floor(n / 12));
        return `"${"\u200buse_".repeat(k)}authorization":\n  true${"}".repeat(5 * k)}`;
      },
      16_000,
      false,
    ],
    [
      "nested-val-trunc-brackets",
      (n) => {
        const k = Math.max(20, Math.floor(n / 15));
        return `${'{"value":'.repeat(k)}0${"]".repeat(6 * k)}`;
      },
      16_000,
      true,
    ],
    [
      "nested-val-trunc-spaces",
      (n) => {
        const k = Math.max(20, Math.floor(n / 18));
        return `${'{"value":'.repeat(k)}0${" ".repeat(9 * k)}`;
      },
      16_000,
      true,
    ],
    [
      "many-inline-cookies-one-line",
      (n) => {
        const k = Math.max(20, Math.floor(n / 17));
        return `{${Array.from({ length: k }, () => '"a":"Cookie: x"').join(",")}}`;
      },
      16_000,
      false,
    ],
    [
      "many-unclosed-braces-in-json-strings",
      (n) => {
        const k = Math.max(20, Math.floor(n / 19));
        return `{${Array.from({ length: k }, () => '"a":"password: {"').join(",")}}`;
      },
      16_000,
      false,
    ],
    [
      "varying-escape-unclosed-quotes-in-json-array",
      (n) => {
        const items = [];
        let len = 2;
        for (let k = 0; len < n / 2; k += 1) {
          const el = JSON.stringify(`api_key: ${"\\".repeat(2 * k + 1)}"a`);
          items.push(el);
          len += el.length + 1;
        }
        items.push(JSON.stringify("x".repeat(Math.max(100, n - len))));
        return `[${items.join(",")}]`;
      },
      16_000,
      false,
    ],
    [
      "varying-escape-unclosed-container-quotes-in-json-array",
      (n) => {
        const items = [];
        let len = 2;
        for (let k = 0; len < n / 2; k += 1) {
          const el = JSON.stringify(`api_key: {${"\\".repeat(2 * k + 1)}"a`);
          items.push(el);
          len += el.length + 1;
        }
        items.push(JSON.stringify("x".repeat(Math.max(100, n - len))));
        return `[${items.join(",")}]`;
      },
      16_000,
      false,
    ],
    // R-1/R3-1: same-level permissive recovery string chain + trailing control chars / invalid escapes.
    [
      "unclosed-str-chain-ctrl-tail",
      (n) => `${'{"a":"'.repeat(Math.floor(n / 12))}${"\n".repeat(Math.floor(n / 2))}`,
      16_000,
      false,
    ],
    [
      "unclosed-str-chain-invalid-esc-tail",
      (n) => `${'{"a":"'.repeat(Math.floor(n / 12))}${"\\q".repeat(Math.floor(n / 4))}`,
      16_000,
      false,
    ],
  ];

  for (const [label, build, smallN, truncatedTail = false] of cases) {
    const opts = truncatedTail ? { truncatedTail: true } : undefined;
    const largeN = 8 * smallN;
    if (label === "repeated-open-braces") {
      const out = scrubSecretStrings(build(largeN), opts);
      assert.equal(out.includes(scaleCanary), false, `${label} leaked canary`);
    }
    await assertLinearGrowth(
      `wave2 ${label}`,
      (size) => {
        const input = build(size);
        return () => scrubSecretStrings(input, opts);
      },
      largeN,
    );
  }
});

test("wave2 round1 A-3: boolean exemption refuses trailing secrets and preserves bare booleans", () => {
  const X = synth("BOOL_A3");
  const mustRedact = [
    `use_token=true,${X}`,
    `has_password=true;${X}`,
    `use_token=true]${X}`,
    `use_token=true}${X}`,
    `requires_authorization=false;${X}`,
    `requires_authorization: true${X}`,
    `requires_authorization: "${X}"`,
    `requires_authorization: Bearer ${X}`,
    `use-authorization: true, ${X}`,
    `use-cookie: true]${X}`,
    `use-authorization: false}${X}`,
    `requires_\u200cuse-cookie=>false;${X}`,
    `use-authorization=true; ${X}; done`,
    `use-authorization=true, ${X}; done`,
    `{"log": "use-authorization: true} ${X}"}`,
    `{"log": "use-authorization: true}, ${X}"}`,
    `{"log": "use-authorization=true} ${X}"}`,
    `["use-cookie: true] ${X}"]`,
    `{"body": "{\\"use-authorization\\": true} ${X}"}`,
    `{"log":"use-cookie=true,sid=${X}"}`,
    `{"log":"use-authorization: true, realm=${X}"}`,
    `{"body":"{\\"use-authorization\\": true, realm=${X}}"}`,
    `[token=abc,[REDACTED_SECRET]&${X}]`,
    `[token=abc,[REDACTED_SECRET])${X}]`,
    `{use_token=false,[REDACTED_SECRET]&${X}}`,
    `use-cookie: true, [REDACTED_SECRET]]${X}`,
    `use-authorization: true, [REDACTED_SECRET]}${X}`,
    `use-cookie: true, [REDACTED_SECRET],${X}`,
    `use-cookie: true, [REDACTED_SECRET] ${X}`,
    `use-cookie: true, [REDACTED_SECRET];${X}`,
    `use-cookie: true, [REDACTED_SECRET], [REDACTED_SECRET], ${X}`,
    `{"body":"{\\"use-cookie\\":true,[REDACTED_SECRET]}${X}"}`,
    `{"body":"{\\"use-cookie\\":true,[REDACTED_SECRET],${X}}"}`,
    `use-cookie: true,[REDACTED_SECRET]; sid=${X}`,
    `use-cookie: true,[REDACTED_SECRET],[REDACTED_SECRET]; sid=${X}`,
    `use-cookie: true, password=foo; sid=${X}`,
    `{use-cookie: true,[REDACTED_SECRET]}${X}`,
    `[use-cookie: true,[REDACTED_SECRET]]${X}`,
    `{"body":"{\\"use-cookie\\":true} ${X}"}`,
    JSON.stringify({ log: `[{"use-cookie":true},"\\q; sid=${X}"]` }),
    `{"use-cookie":true,"pass\\u0077ord":"${X}"}`,
    `{"authorization":null,"\\u0063ookie":"${X}"}`,
    JSON.stringify({ log: `{"use-cookie":true,"pass\\u0077ord":"${X}"}` }),
    JSON.stringify({ log: `{"authorization":null,"\\u0063ookie":"${X}"}` }),
    JSON.stringify({ log: `"use-cookie":true],[1234; sid=${X}]` }),
    JSON.stringify({ log: `"use-cookie":true,[REDACTED_SECRET]],[-; sid=${X}]` }),
    `{"body":"{\\"use-authorization\\":true}, [1${X}"}`,
    `{"body":"{\\"use-authorization\\":true}, [-${X}"}`,
    `{"body":"{\\"use-authorization\\":true}, [[${X}"}`,
    `{"body":"{\\"use-authorization\\":true}, 1, -${X}"}`,
    `{"body":"{\\"use-authorization\\":true}, 1, 2${X}"}`,
    `{"body":"{\\"use-authorization\\":true}, [true ${X}"}`,
    `{"body":"{\\"use-authorization\\":true}, [[REDACTED_SECRET] ${X}"}`,
    `{"body":"{\\"use-authorization\\":true}, 1] ${X}"}`,
    `'{"use-authorization":true}, [1${X}'`,
    `{"log":"{\\"use-cookie\\":true,\\"password\\":\\"${X}\\"} x"}`,
    `"use-cookie":true,"name":"DB_PASSWORD","value":"${X}"}`,
    JSON.stringify({ body: `{"password"\n:"${X}"}` }),
    JSON.stringify({ body: `{"password":\n"${X}"}` }),
    `use_set-cookie: true; sid=${X}`,
    `useSet-cookie: true; sid=${X}`,
    `use_proxy-authorization: true; ${X}`,
    `useProxy-authorization: true; ${X}`,
    `use_set-c\u200bookie: true; sid=${X}`,
    `use_x-auth-token: true\r  ${X}`,
    `use_x-auth-token: true\u2028  ${X}`,
    `"allow_password": true\n  ${X}`,
    `"allow_password":\n  true\n  ${X}`,
    `"use_token":\n  true\n  - ${X}`,
    `"allow_password":\n  true,\n  ${X}`,
    `"allow_password":\n  true ${X}`,
    `{\n  "allow_password":\n    true ${X}\n}`,
    `"allow_password": !!str\n  true\n  ${X}`,
    `"allow_password": &anc\n  true\n  ${X}`,
    `"allow_password": # comment\n  true\n  ${X}`,
    `"allow_password":\n  # ${X}\n  true`,
    `"use_token":\n  # ${X}\n  true`,
    `{\n  "allow_password":\n    # ${X}\n    true\n}`,
    `allow_password:\n# ${X}\ntrue`,
    `"allow_password":\n# ${X}\ntrue`,
    `allow_password=\n# ${X}\ntrue`,
    `has_secret:\n  # ${X}\nfalse`,
    `"allow_password":\r  true\r  ${X}`,
    `"allow_password":\u2028  true\u2028  ${X}`,
    `"use_\u200bpassword": true\n  ${X}`,
    `allow_password: true)${X}`,
    `use_token: false)${X}`,
    `"allow_password":true\\n${X}`,
    `{\\"allow_password\\":true\\n${X}}`,
    `{"name":"token","value":"Cookie: ${X}","secret":"${X}"}`,
    `{"error":"use_token=true"${X}"}`,
    `"use_token=false"${X}`,
    `[false\u200bauthorization=},=,[REDACTED_HEADER]passwordsecret${X}`,
  ];
  for (const input of mustRedact) {
    const out = scrubSecretStrings(input);
    assert.equal(out.includes(X), false, `A-3 leaked canary in "${input}": ${out}`);
  }

  const httpAuthOut = scrubSecretStrings("HTTP_AUTHORIZATION: true");
  assert.equal(
    httpAuthOut.includes("true"),
    false,
    `HTTP_AUTHORIZATION: true not redacted: ${httpAuthOut}`,
  );

  const mustPreserve = [
    "use_token=true",
    "{use_token=true,status=ok}",
    '{"requires_authorization": true}',
    '{"body":"{\\"requires_authorization\\":true}","status":"ok","id":"abc"}',
    '{"error":{"message":"upstream failed","body":"{\\"policy\\":{\\"requires_authorization\\":true}}"},"status":502,"detail":"keep me"}',
    '{"body":"{\\"cfg\\":{\\"use_cookie\\":false}}","ok":1}',
    '{"body":"[{\\"requires_authorization\\":true}]","ok":1}',
    '{"body":"{\\"a\\":{\\"requires_authorization\\":true},\\"b\\":2}","ok":1}',
    '{"body":"{\\n  \\"requires_authorization\\": true\\n}","ok":1}',
    '{\n  "requires_authorization": true,\n  "other": "ok"\n}',
    JSON.stringify({
      body: JSON.stringify([{ requires_authorization: true }, { id: 1 }]),
      status: 200,
    }),
    JSON.stringify({
      body: JSON.stringify([{ requires_authorization: true }, 1]),
      status: 200,
    }),
    JSON.stringify({
      outer: JSON.stringify({
        body: JSON.stringify({ requires_authorization: true }),
        status: 200,
      }),
    }),
    JSON.stringify({
      outer: JSON.stringify({
        body: JSON.stringify({ requires_authorization: true }, null, 2),
        status: 200,
      }),
    }),
    'body: {\\n  \\"requires_authorization\\": true\\n}',
    'body: {\\n  \\"requires_authorization\\": true,\\n  \\"other\\": 1\\n}',
    JSON.stringify({
      body: JSON.stringify([JSON.stringify({ requires_authorization: true }), 1]),
      status: 200,
    }),
    JSON.stringify({
      outer: JSON.stringify([JSON.stringify({ requires_authorization: true }), "next"]),
    }),
    JSON.stringify({ body: '{"requires_authorization":\ntrue}', status: 200 }),
    '{\n  "requires_authorization":\n    true\n}',
    JSON.stringify({
      body: JSON.stringify(JSON.stringify({ requires_authorization: true })),
      status: 200,
    }),
    `[null,{\\"requires_authorization\\":true}]`,
    `[[],{\\"requires_authorization\\":true}]`,
    '{"message":"requires_authorization: true","status":200}',
    "error: 'requires_authorization: true' from upstream",
    "requires_authorization: true. Retry",
    '{"message":"use_cookie: false\\tnext","status":200}',
    "requires_authorization:\n  true",
  ];
  for (const input of mustPreserve) {
    const out = scrubSecretStrings(input);
    assert.equal(out, input, `A-3 over-redacted "${input}": ${out}`);
  }

  // Idempotency when a preserved boolean predicate sits next to a redacted secret.
  const idempotentPairs = [
    `{use_token=false,api_key=${X}}`,
    `{requires_authorization=true,password=${X}}`,
    `requires_authorization: true, password: ${X}`,
    `requires_authorization: true, credential: '${X}'&ok=1`,
    `requires_authorization: true, credential: '${X}'&password=${X}`,
    `api_key: ${X}:{"log":"]\\"requires_authorization\\":true\\n`,
    `{"requires_authorization":true,"token":"${X}"}err: [1,2,3]`,
    `{"log":"{\\"use-cookie\\":true,\\"password\\":\\"${X}\\"} x"}`,
    `"use-cookie":true,"token":"${X}"}`,
    JSON.stringify({
      body: JSON.stringify([{ requires_authorization: true }, { password: X }]),
      status: 200,
    }),
    JSON.stringify({
      body: JSON.stringify([{ requires_authorization: true }, { api_key: X, token: X }]),
      status: 200,
    }),
    JSON.stringify({
      body: JSON.stringify([{ use_cookie: true }, { password: X, cookie: X }]),
      status: 200,
    }),
    JSON.stringify({
      body: JSON.stringify([{ use_cookie: true }, { password: X, cookie: X }], null, 2),
      status: 200,
    }),
    JSON.stringify({
      body: `{"requires_authorization":true,\n"password":"${X}"}`,
      status: 200,
    }),
    JSON.stringify({
      body: JSON.stringify({ requires_authorization: true, password: X }, null, "\t"),
      status: 200,
    }),
    `{\\"secret\\":\\"${X}\\",\\t\\"use_cookie\\"\\t:\\tfalse}`,
    `{\t"secret"\t:\n  "Bearer ${X}",\t"requires_authorization"\t:\n  true\t}`,
    `[{"apiKey"\t :\n  "${X}",\t "allow_password"\t :\n  false}]`,
    `{"requires_authorization":true,"log":"Cookie: ${X}"}`,
    `{"requires_authorization":true,"log":"Bearer ${X}","status":200}`,
    `{\n  "nested": {\n    "authorization": "${X}"\n  },\n  "requires_authorization": true,\n  "ok": 1\n}`,
    JSON.stringify(
      {
        requires_authorization: true,
        body: JSON.stringify({ authorization: `Basic ${X}` }, null, 2),
        status: 200,
      },
      null,
      2,
    ),
    JSON.stringify(
      {
        request: JSON.stringify({ authorization: `Basic ${X}` }, null, 2),
        meta: { cache: [{ useCookie: true, x: 1 }] },
      },
      null,
      2,
    ),
    `[{\\"token\\":\\"${X}\\"},{\\"requires_authorization\\":true}]`,
    `{"cfg":"\\"use_cookie\\": false\\npassword=${X}"}`,
    `{"cfg":"\\"requires_authorization\\": true\\napi_key: ${X}","status":200}`,
    `{"cfg":"\\"requires_authorization\\": true\\nCookie: ${X}"}`,
    `{"cfg":"\\"has_token\\": true\\npassword=${X}"}`,
    JSON.stringify({ name: "token", value: `Cookie: ${X}`, status: 200 }, null, 2),
    JSON.stringify({
      body: JSON.stringify({ name: "token", value: `password=${X}`, status: 200 }),
    }),
    JSON.stringify({
      body: JSON.stringify({ name: "token", value: `password=${X}`, status: "a b" }),
    }),
    JSON.stringify({
      body: JSON.stringify({ name: "token", value: `password=${X}`, status: 200 }, null, "\t"),
    }),
    `{\n  "a": {"name":"token","value":"Cookie: ${X}","x":1},\n  "b": 200,\n  "c": "ok"\n}`,
    JSON.stringify(
      [JSON.stringify({ name: "token", value: `Cookie: ${X}` }), 200, { ok: 1 }],
      null,
      2,
    ),
    JSON.stringify(
      {
        body: JSON.stringify({ name: "token", value: `Cookie: ${X}` }, null, 2),
        requires_authorization: true,
      },
      null,
      2,
    ),
    JSON.stringify(
      JSON.stringify(
        [{ name: "token", value: `Bearer ${X}` }, { requires_authorization: true }],
        null,
        2,
      ),
    ),
    `[false\u200bauthorization=},=,[REDACTED_HEADER]passwordsecret${X}`,
  ];
  for (const [input, expectedSibling] of [
    [
      JSON.stringify({ name: "token", value: `Cookie: ${X}`, status: 200 }, null, 2),
      '"status": 200',
    ],
    [
      JSON.stringify({
        body: JSON.stringify({ name: "token", value: `password=${X}`, status: "a b" }),
      }),
      '\\"status\\":\\"a b\\"',
    ],
    [
      JSON.stringify({
        body: JSON.stringify({ name: "token", value: `password=${X}`, status: 200 }, null, "\t"),
      }),
      '\\"status\\": 200',
    ],
    [
      JSON.stringify(
        JSON.stringify(
          [{ name: "token", value: `Bearer ${X}` }, { requires_authorization: true }],
          null,
          2,
        ),
      ),
      "requires_authorization",
    ],
  ]) {
    const out = scrubSecretStrings(input);
    assert.equal(out.includes(X), false, `R3-2/R3-3 leaked canary: ${out}`);
    assert.equal(
      out.includes(expectedSibling),
      true,
      `R3-2/R3-3 lost sibling ${expectedSibling}: ${out}`,
    );
    assert.equal(scrubSecretStrings(out), out, `R3-2/R3-3 non-idempotent: ${out}`);
  }
  // Option B JSON value-string boundary preservation: inline headers/Bearer/scalars inside valid
  // JSON strings preserve closing quotes & siblings across both normal and truncatedTail modes.
  for (const [input, expectedSibling] of [
    [JSON.stringify({ value: `Cookie: ${X}` }, null, 2), "}"],
    [JSON.stringify({ value: `prefix Cookie: ${X}` }, null, 2), "}"],
    [JSON.stringify({ value: `prefix Cookie: ${X}` }), "}"],
    [JSON.stringify({ value: `Bearer ${X}`, log: `Bearer ${X}` }, null, 2), '"log"'],
    [JSON.stringify({ value: { inner: `Bearer ${X}` }, status: 200 }), '"status":200'],
    [JSON.stringify({ value: { inner: `prefix Bearer ${X}` }, status: 200 }), '"status":200'],
    [JSON.stringify({ value: { inner: `api_key: ${X}` }, status: 200 }), '"status":200'],
    [
      JSON.stringify({ first: { value: `Bearer ${X}` }, other: 2, name: "token", value: "text" }),
      '"other":2',
    ],
    [JSON.stringify({ value: "example", log: `Cookie: ${X}` }), '"value":"example"'],
    [JSON.stringify({ value: "hello", cookie: null, status: 200 }), '"status":200'],
    [JSON.stringify({ value: "hello", cookie: false, status: 200 }), '"status":200'],
    [JSON.stringify({ value: "hello", cookie: 200, status: 200 }), '"status":200'],
    [JSON.stringify({ value: "hello", authorization: null, status: 200 }), '"status":200'],
    [JSON.stringify({ value: "hello", authorization: 123, status: 200 }), '"status":200'],
    [JSON.stringify({ value: "hello", requires_authorization: null, status: 200 }), '"status":200'],
    [JSON.stringify({ log: '[{"use-cookie":true},"ok"]' }), '\\"ok\\"'],
    [
      JSON.stringify({ value: "benign", name: `https://u:${X}@host.example/p` }),
      '"value":"benign"',
    ],
    [JSON.stringify({ key: `https://u:${X}@host.example/p`, value: false }), '"value":false'],
    // R-2 / R3-4: standalone & nested compact/pretty stringified JSON across escape levels 1..3.
    [
      JSON.stringify(JSON.stringify({ value: "benign", cookie: null, status: 200 })),
      '\\"status\\":200',
    ],
    [
      JSON.stringify(JSON.stringify({ value: "benign", cookie: false, status: 200 })),
      '\\"value\\":\\"benign\\"',
    ],
    [
      JSON.stringify(JSON.stringify({ value: "benign", authorization: 123, status: 200 })),
      '\\"status\\":200',
    ],
    [
      JSON.stringify(JSON.stringify({ value: "benign", authorization: X }, null, 2)),
      '\\"value\\": \\"benign\\"',
    ],
    [
      JSON.stringify(JSON.stringify({ value: "benign", cookie: 1 }, null, 2)),
      '\\"value\\": \\"benign\\"',
    ],
    [
      JSON.stringify({ body: JSON.stringify({ a: { authorization: X }, status: 200 }, null, 2) }),
      '\\"status\\": 200',
    ],
    [
      JSON.stringify({ body: JSON.stringify({ a: { cookie: null }, status: 200 }, null, 2) }),
      '\\"status\\": 200',
    ],
    [
      JSON.stringify(
        JSON.stringify(JSON.stringify({ value: "benign", cookie: null, status: 200 })),
      ),
      "status",
    ],
    // R3-1: escaped structural/predicate preservation alongside escaped secret redaction.
    [`{"\\u0074okens":4096,"pass\\u0077ord":"${X}"}`, "4096"],
    [`{"use_\\u0074oken":true,"pass\\u0077ord":"${X}"}`, "true"],
    // R-3: Pass 1 must not corrupt the closing quote of valid escaped JSON secret keys.
    [`{"my_token\\u002dpassword":"${X}","status":"benign"}`, '"status":"benign"'],
    [`{"my_token\\u002dpassword":"${X}","status":200}`, '"status":200'],
    [`{"use\\u002dcookie":"${X}","has_\\u0070assword":true}`, '"has_\\u0070assword":true'],
    [`{"value":"benign","use\\u002dcookie":"${X}"}`, '"value":"benign"'],
    // R3-1: pretty-printed stringified JSON container-valued headers preserve siblings across escape levels.
    [
      JSON.stringify(
        JSON.stringify({ value: "benign", a: { HTTP_AUTHORIZATION: [X] }, status: 200 }, null, 2),
      ),
      '\\"status\\": 200',
    ],
    [
      JSON.stringify({
        body: JSON.stringify(
          { value: "benign", a: { HTTP_AUTHORIZATION: { token: X } }, status: 200 },
          null,
          2,
        ),
      }),
      '\\"status\\": 200',
    ],
    [
      JSON.stringify(
        JSON.stringify(
          JSON.stringify({ value: "benign", a: { HTTP_AUTHORIZATION: [X] }, status: 200 }, null, 2),
        ),
      ),
      "status",
    ],
    // R-1 / R3-1 / R3-2: ordinary compound/credential/Bearer JSON keys redact BOTH key & associated value.
    [`{"value":"ok","HTTP_COOKIE: ${X}":"${X}","status":200}`, '"status":200'],
    [`{"value":"ok","Cookie: ${X}":"${X}","status":200}`, '"status":200'],
    [`{"value":"ok","X-Auth-Token: ${X}":"${X}","status":200}`, '"status":200'],
    [`{"Cookie: test":{"nested":"${X}"},"status":200}`, '"status":200'],
    [`{"Cookie: test":["${X}"],"status":200}`, '"status":200'],
    [`{"Authorization: Basic abc":"${X}","status":200}`, '"status":200'],
    [`{"password=foo":"${X}","status":200}`, '"status":200'],
    [`{"api_key=bar":"${X}","status":200}`, '"status":200'],
    [`{"access_key=foo":"${X}","status":200}`, '"status":200'],
    [`{"Bearer tok123":"${X}","status":200}`, '"status":200'],
    [`{"token:password":"${X}","status":200}`, '"status":200'],
    [`{"password=token":"${X}","status":200}`, '"status":200'],
    [`{"Cookie: password":"${X}","status":200}`, '"status":200'],
    [JSON.stringify({ body: `{"Cookie: test":"${X}","status":200}` }), '\\"status\\":200'],
    [JSON.stringify({ body: `{"password=foo":"${X}","status":200}` }), '\\"status\\":200'],
    [JSON.stringify({ body: `{"Bearer tok123":"${X}","status":200}` }), '\\"status\\":200'],
    // R-2: delimiter-prefixed secret keys preserve balanced quotes, siblings, and following escaped keys.
    [`{"a:password":"${X}","use\\u002dcookie":true,"status":200}`, '"status":200'],
    [
      `{"a:password":"${X}","my_token\\u002dpassword":null,"status":200}`,
      '"my_token\\u002dpassword":null',
    ],
    [`{"value":"benign","a:password":"${X}"}`, '"value":"benign"'],
    [`{"value":"benign","a/password":"${X}"}`, '"value":"benign"'],
    [`{"value":"benign","a$token":"${X}"}`, '"value":"benign"'],
    [`{"value":"benign","a@cookie":"${X}"}`, '"value":"benign"'],
    [`{"value":"benign","a:cookie":false}`, '"value":"benign"'],
    [`{"value":"benign","x password=${X} token":"1"}`, '"value":"benign"'],
    [`{"value":"benign","Bearer ${X}:password":"1"}`, '"value":"benign"'],
    [`{"name":"region","value":"benign","a:password":"${X}"}`, '"value":"benign"'],
    // R-1: embedded credentials & Bearer inside escaped JSON keys redact cleanly and stay idempotent.
    [`{"x\\u0020password=${X}":"1","ok":"2"}`, '"ok":"2"'],
    [`{"\\u0061 token=${X}":"1","ok":"2"}`, '"ok":"2"'],
    [`{"\\npassword=${X}":"1","ok":"2"}`, '"ok":"2"'],
    [`{"a\\\\token=${X}":"1","ok":"2"}`, '"ok":"2"'],
    [`{"a\\\\cookie: ${X}":"1","ok":"2"}`, '"ok":"2"'],
    [`{"password:${X}\\u002dtoken":"1","ok":"2"}`, '"ok":"2"'],
    [`{"value":"ok","password=${X}\\\\token":"1","status":200}`, '"status":200'],
    [
      JSON.stringify({ body: `{"value":"ok","password=${X}\\u002dtoken":"1","status":200}` }),
      '\\"status\\":200',
    ],
    [JSON.stringify({ body: `{"x\\u0020password=${X}":"1","ok":"2"}` }), '\\"ok\\":\\"2\\"'],
    [`{"a\\\\password=${X}":null,"ok":"2"}`, '"ok":"2"'],
    [`{"use_a\\\\token=${X}":true,"ok":"2"}`, '"ok":"2"'],
    [`{"Bearer ${X}\\u002dtoken":"1","ok":"2"}`, '"ok":"2"'],
    [`{"Bearer ${X}\\\\token":"1","ok":"2"}`, '"ok":"2"'],
    [JSON.stringify({ body: `{"Bearer ${X}\\u002dtoken":"1","ok":"2"}` }), '\\"ok\\":\\"2\\"'],
  ]) {
    for (const truncatedTail of [false, true]) {
      const p1 = scrubSecretStrings(input, { truncatedTail });
      assert.equal(
        p1.includes(X),
        false,
        `JSON-bound leaked canary (trunc=${truncatedTail}): ${p1}`,
      );
      assert.doesNotThrow(
        () => JSON.parse(p1),
        `JSON-bound output is no longer valid JSON (trunc=${truncatedTail}): ${p1}`,
      );
      assert.equal(
        p1.includes(expectedSibling),
        true,
        `JSON-bound lost ${expectedSibling} (trunc=${truncatedTail}): ${p1}`,
      );
      assert.equal(
        scrubSecretStrings(p1, { truncatedTail }),
        p1,
        `JSON-bound non-idempotent (trunc=${truncatedTail}): ${p1}`,
      );
    }
  }
  // Raw multiline strings with fake markers (including blank lines & leading digits) and spoofed
  // JSON closers MUST fail closed in both member orders and both modes.
  for (const rawMustRedact of [
    `{"name":"DB_PASSWORD","value":"x [REDACTED]\n${X}"}`,
    `{"name":"DB_PASSWORD","value":"x [REDACTED_HEADER]\n${X}"}`,
    `{"value":"x [REDACTED_HEADER]\n${X}","name":"DB_PASSWORD"}`,
    `{"name":"DB_PASSWORD","value":"x [REDACTED_HEADER]\n\n  ${X}"}`,
    `{"name":"DB_PASSWORD","value":"[REDACTED_SECRET]\n1234_${X}"}`,
    `{"value":"x [REDACTED_HEADER]\n1234_${X}","name":"DB_PASSWORD"}`,
    `{"outer":"{\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"x [REDACTED_HEADER]\n1234_${X}\\"}"}`,
    `{"log":"Cookie: x"}${X}`,
    `{"log":"Cookie: x", ${X}}`,
    `["Cookie: x", ${X}]`,
    `{"log":"Cookie: x"}\\${X}`,
    `{"log":"Cookie: x"}"${X}"`,
    `["Cookie: x"]\\${X}`,
    `["Cookie: x"]"${X}"`,
    `"cookie": 123, ${X}`,
    `{"cookie": 123}${X}`,
    `{"body":"{\\"log\\":\\"Cookie: x\\",[REDACTED_SECRET]}${X}"}`,
    // R-3 / R3-2 / R3-3: malformed containers, parent-comma suffixes, and level > 0 spoofed closers.
    `{"cookie":123,"ok"; sid=${X}}`,
    `{"cookie":null,"abc":true; sid=${X}}`,
    `[{"use-cookie":true},"\\q; sid=${X}"]`,
    `{"a":{"cookie": false}, ${X}}`,
    `[{"cookie": false}, ${X}]`,
    `[{"cookie": false}, ${X}`,
    `{"a":{"cookie": null}, ${X}}`,
    `{"a":{"authorization": 123}, ${X}}`,
    `{"log": "{\\"a\\":{\\"cookie\\": false}, ${X}}"}`,
    `{"log":"Cookie: x"}, sid=${X}`,
    `["Cookie: x"]}; sid=${X}`,
    `{"a":"{\\"log\\":\\"Cookie: x\\"}"${X}}`,
    `{"a":"{\\"log\\":\\"Cookie: x\\"}, ${X}"}`,
    `{"a":"[\\"Cookie: x\\"], ${X}"}`,
    `{"a":"{\\"b\\":\\"{\\\\\\"log\\\\\\":\\\\\\"Cookie: x\\\\\\"}\\"}${X}"}`,
    `{"cookie": 123} ${X}`,
    `{"pass\\u0077ord":{"nested":"${X}"}}`,
    `{"pass\\u0077ord":["${X}"]}`,
    `{"pass\\u0077ord":987654321${X}`,
    `{"body":"{\\"pass\\\\u0077ord\\":987654321${X}`,
    `{"key":"API_KEY","value":["${X}"]\rstatus: ok`,
    `{"key":"API_KEY","value":{"nested":"${X}"}\rstatus: ok`,
    // R-2: extra backslashes on opening JSON quotes fail closed.
    `{"cookie":false,"a":\\\\"sid=${X}"}`,
    `{"cookie":false,\\\\"a":"sid=${X}"}`,
    `[{"cookie":false},\\\\"sid=${X}"]`,
    `{"log":\\\\"Cookie: x","b":"sid=${X}"}`,
    `{"outer":"{\\"cookie\\":false,\\"a\\":\\\\\\\\\\"sid=${X}\\"}"}`,
    `\\\\"{\\"cookie\\":false,\\"b\\":\\"sid=${X}\\"}"`,
    // R-5: malformed/unclosed prefixes before root JSON openers fail closed.
    `"junk {"cookie":false,"b":"sid=${X}"}`,
    `,{"cookie":false,"b":"sid=${X}"}`,
    `foo{"cookie":false,"b":"sid=${X}"}`,
    `junk"{\\"cookie\\":false,\\"b\\":\\"sid=${X}\\"}"`,
    // Malformed escaped keys must not suppress Pass-1 secret scanning or corrupt later siblings.
    `ERR:{{{"my_token\\u002dpassword\\" :"${X}\r"]},"ok":"1"}`,
    `{\\"my_token\\u002dpassword: ${X},"ok":"1"}`,
    `["{"api_key\\\\\\"= "${X}\\\\\\"},"ok":"1"}`,
    `[[{\\"token\\\\": \\"${X}\r"${X}"]`,
    `{"use-cookie":true,"\\\\secret":"${X}","status":"benign"}\r`,
    `{"use-cookie":true,"\\"my_token\\u002dpassword\\"\\\\":"${X}","status":"benign"}`,
    `"{\\"my_token\\u002dpassword\\" :"prefix } ] ${X}",count:benign}}}\\"`,
    `"{\\"msg\\":42,\\"access\\u005ftoken\\" :"${X}\rnext"\\\\\\`,
    `{"my_token\\u002dpassword"{"to\\u006ben":"${X}"}: "Z"}`,
    `{"a:password":"${X}","status":200}`,
    // Malformed objects with quote-destroying replacements must not leak or flip parity on later siblings.
    `{"a\\:password":987654321,"a:password":987654321,"my_token\\u002dpassword":"${X}","log":200}`,
    `{"msg":"{\\"encryption_key\\":\\"${X}\\",\\"a\\\\:password\\":{\\"nested\\":\\"${X}\\"},\\"a:HTTP_COOKIE\\":{\\"nested\\":\\"${X}\\"}}","status":200}`,
    `{"Bearer tok123":https://u:${X},"a@cookie":987654321,"a$token":{"nested":"${X}"}}`,
    `ERR: {"password=token":https://u:${X},"x password=${X} token":["${X}"],"access_key":{"nested":"${X}"},"value":200}`,
    `{"a$token":{"x":"${X}"},"a:HTTP_COOKIE":"${X}","cookie":false}`,
    `{"x password=${X} token":"${X}","a/password":{"x":"${X}"},"Bearer tok123":["${X}"],"cookie":false}`,
    `{"msg":"{\\"a$token\\":{\\"x\\":\\"${X}\\"},\\"name\\":\\"hello\\",\\"access_key\\":{\\"x\\":\\"${X}\\"},\\"encryption_key\\":[\\"${X}\\"]}"}`,
    // Malformed containers & spoofed markers must fail closed and stay idempotent.
    `{"encryption_key:"x password=${X} token","a/password":"Bear\\\\er tok123"}`,
    `ERR: {"a$token:"${X}","a:password":"password=token","value":"benign"}`,
    `{"password:{"nested":"${X}"},"encryption_key":"${X}","my_token\\u002dpassword":"${X}","encryption_key":"password=token"`,
    `{"a@cookie":{}"nested":"${X}"}}`,
    `{"msg":"{\\"a$token\\": \\"[\\"${X}\\"],\\"access_key\\":\\"${X}\\",\\"a\\\\:password\\":\\"${X}\\",\\"a:HTTP_COOKIE\\":\\"${X}\\""}`,
    `ERR: {"a$token":[}"${X}"],"key":"benign"}`,
    `{[REDACTED_SECRET],"cookie":false,"b":"${X}"}`,
  ]) {
    for (const truncatedTail of [false, true]) {
      const out = scrubSecretStrings(rawMustRedact, { truncatedTail });
      assert.equal(
        out.includes(X),
        false,
        `raw multiline/spoofed-closer leaked (trunc=${truncatedTail}): ${out}`,
      );
      assert.equal(
        scrubSecretStrings(out, { truncatedTail }),
        out,
        `raw multiline/spoofed-closer non-idempotent (trunc=${truncatedTail}): ${out}`,
      );
    }
  }
  for (const input of idempotentPairs) {
    const pass1 = scrubSecretStrings(input);
    const pass2 = scrubSecretStrings(pass1);
    assert.equal(pass1.includes(X), false, `A-3 leaked canary in "${input}": ${pass1}`);
    assert.equal(
      pass2,
      pass1,
      `A-3 non-idempotent on "${input}": pass1="${pass1}" pass2="${pass2}"`,
    );
  }

  // R-1 / R-3 / R3-5: marker-stripping idempotency in text & object redaction (URL keys, JWT fusion, pat).
  const synthJwt = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJzeW50aCJ9", "c3ludGhfc2lnXzEyMzQ1"].join(
    ".",
  );
  for (const [textCase, expectedVal] of [
    [JSON.stringify({ name: `pass ${synthJwt} word`, value: "benign" }), '"value":"benign"'],
    [JSON.stringify({ name: `pat ${synthJwt}`, value: "benign" }), '"value":"benign"'],
    [JSON.stringify({ name: `api ${synthJwt} key`, value: "benign" }), '"value":"benign"'],
    [JSON.stringify({ key: `pass ${synthJwt} word`, value: 12345 }), '"value":12345'],
  ]) {
    for (const truncatedTail of [false, true]) {
      const p1 = scrubSecretStrings(textCase, { truncatedTail });
      assert.equal(p1.includes(synthJwt), false, `R-1 leaked JWT (trunc=${truncatedTail}): ${p1}`);
      assert.equal(
        p1.includes(expectedVal),
        true,
        `R-1 lost benign value (trunc=${truncatedTail}): ${p1}`,
      );
      assert.equal(
        scrubSecretStrings(p1, { truncatedTail }),
        p1,
        `R-1 text non-idempotent (trunc=${truncatedTail}): ${p1}`,
      );
    }
  }
  for (const base of ["DB_PASSWORD", "signing_key", "secret_key", "access_key", "encryption_key"]) {
    for (const suffix of [
      synthJwt,
      "[REDACTED]",
      "[REDACTED_SECRET]",
      "[REDACTED_JWT] [REDACTED]",
    ]) {
      const secretName = `${base} ${suffix}`;
      for (const obj of [
        { name: secretName, value: X },
        { value: X, key: secretName },
        { [secretName]: X },
      ]) {
        const text = scrubSecretStrings(JSON.stringify(obj));
        assert.equal(
          text.includes(X),
          false,
          `R-1 failed to redact real secret (${secretName}): ${text}`,
        );
        assert.equal(scrubSecretStrings(text), text);
        const tree = redactCosmosSecretObject(obj);
        assert.equal(JSON.stringify(tree).includes(X), false, `object leaked (${secretName})`);
        assert.deepEqual(redactCosmosSecretObject(tree), tree);
      }
    }
  }
  for (const truncatedTail of [false, true]) {
    const numEscOut = scrubSecretStrings('{"pass\\u0077ord":987654321,"ok":"safe"}', {
      truncatedTail,
    });
    assert.equal(
      numEscOut.includes("987654321"),
      false,
      `R3-1 leaked numeric escaped secret: ${numEscOut}`,
    );
    assert.equal(
      numEscOut.includes('"ok":"safe"'),
      true,
      `R3-1 dropped safe sibling: ${numEscOut}`,
    );
    assert.equal(scrubSecretStrings(numEscOut, { truncatedTail }), numEscOut);
  }

  for (const objCase of [
    { name: `https://u:${X}@host.example/p`, value: "benign" },
    { name: `pass ${synthJwt} word`, value: "benign" },
    { name: `pat ${synthJwt}`, value: "benign" },
  ]) {
    const objP1 = redactCosmosSecretObject(objCase);
    assert.equal(JSON.stringify(objP1).includes(X), false, "object redactor leaked canary");
    assert.equal(JSON.stringify(objP1).includes(synthJwt), false, "object redactor leaked JWT");
    assert.equal(
      objP1.value,
      "benign",
      `benign sibling unexpectedly redacted: ${JSON.stringify(objP1)}`,
    );
    assert.deepEqual(
      redactCosmosSecretObject(objP1),
      objP1,
      `object redactor non-idempotent: ${JSON.stringify(objP1)}`,
    );
  }

  // R3-5: URL property name whose Pass 1 marker contains "SECRET" must stay idempotent on Pass 2.
  const urlPropObj = { [`https://u:${X}@host.example/p`]: { status: 200 } };
  const urlPropP1 = redactCosmosSecretObject(urlPropObj);
  assert.equal(
    JSON.stringify(urlPropP1).includes(X),
    false,
    "R3-5 leaked canary in URL property name",
  );
  const urlPropEntries = Object.entries(urlPropP1);
  assert.equal(urlPropEntries.length, 1);
  assert.deepEqual(
    urlPropEntries[0]?.[1],
    { status: 200 },
    `R3-5 lost structured value on Pass 1: ${JSON.stringify(urlPropP1)}`,
  );
  assert.deepEqual(
    redactCosmosSecretObject(urlPropP1),
    urlPropP1,
    `R3-5 non-idempotent on URL property name: ${JSON.stringify(urlPropP1)}`,
  );

  // R-2: trailing literal backslashes on closing stringified-wrapper quotes invalidate inner bounds.
  for (const [malformedWrap, forbiddenSuffix] of [
    [`{"outer":"{\\"cookie\\":false}\\\\", "b":"ok"}`, "}\\\\"],
    [`{"outer":"\\"{\\\\\\"cookie\\\\\\":false}\\\\\\\\\\"", "b":"ok"}`, '}\\\\\\\\\\"'],
  ]) {
    for (const truncatedTail of [false, true]) {
      const p1 = scrubSecretStrings(malformedWrap, { truncatedTail });
      assert.equal(
        p1.includes(forbiddenSuffix),
        false,
        `R-2 preserved malformed wrapper tail: ${p1}`,
      );
      assert.equal(p1.includes('"b":"ok"'), true, `R-2 dropped valid outer sibling: ${p1}`);
      assert.equal(scrubSecretStrings(p1, { truncatedTail }), p1);
    }
  }

  // R-4: pre-clipped valid JSON mid-token EOF prefixes and mismatched close stay idempotent under truncatedTail.
  for (const preClipped of [
    '{"a":{"value":"benign","cookie":false},"b":tr',
    '{"a":{"value":"benign","cookie":false},"b":1.',
    '{"a":{"value":"benign","cookie":false},"b":1e+',
    '{"a":{"value":"benign","cookie":false},"b":"x\\',
    '[{"value":"benign","cookie":false},"\\u00',
    '"[{\\"value\\":\\"benign\\",\\"cookie\\":false,\\"ok\\":1},\\"tail\\',
    '[{"value":"benign","cookie":false,"ok":1]',
    // R-2 / R3-3: closed objects whose closing brace is swallowed by Pass-1 header escalation stay idempotent.
    'INFO {"value":"benign","cookie":false}',
    'INFO {"name":"region","value":"benign","cookie":false}\nnext',
    'INFO {"value":"benign","authorization":false}',
    'INFO {"a":1,"value":"benign","set-cookie":false}',
    '{"value":"benign","cookie":false} trailing',
    '{"a":{"value":"benign","cookie":false},"b":1} trailing',
    '{"a":[{"value":"benign","cookie":false,"ok":1}}',
    '{"a":{"value":"benign","cookie":false],"b":1}',
    '{"a":{"value":"benign","cookie":false},"b":tr]',
    '{"a":{"value":"benign","cookie":false},"b":1.]',
    `{"body":"INFO {\\"value\\":\\"ok\\",\\"cookie\\":false} ${"a".repeat(200)}`,
    // R-3 / R3-2: URL-swallowed brace and non-root quote-destroying spans stay idempotent under truncatedTail.
    `{"value":"benign",https://u:${X}}`,
    `INFO {"value":"benign","u":https://u:${X}}`,
    `INFO {"value":"benign","Bearer ${X}":"1"}`,
    `INFO {"value":"benign","a password=${X}":"1"}`,
    `INFO {"value":"benign","a:password":"${X}"}`,
    `{"value":"benign","a\\:password":"${X}"}`,
    `INFO {"value":"benign","log":"password=${X}"}`,
    `INFO {"value":"benign","a":"password=${X}","b":"token=${X}"}`,
    `{"body":"INFO {\\"value\\":\\"benign\\",\\"Bearer ${X}\\":\\"1\\"} ${"a".repeat(200)}`,
    `{"body":"INFO {\\"value\\":\\"ok\\",\\"log\\":\\"password=${X}\\"} ${"a".repeat(200)}`,
  ]) {
    const p1 = scrubSecretStrings(preClipped, { truncatedTail: true });
    assert.equal(
      scrubSecretStrings(p1, { truncatedTail: true }),
      p1,
      `R-4 non-idempotent under truncatedTail on ${preClipped}: p1=${p1}`,
    );
  }

  // R3-2: marker expansion across the 512-char candidate key cutoff stays idempotent at 498/499/511/512/513.
  const urlSuffix = ` https://u:${X}@host.example/p`;
  for (const targetLen of [498, 499, 511, 512, 513]) {
    const padLen = Math.max(0, targetLen - urlSuffix.length);
    const nameStr = `${"a".repeat(padLen)}${urlSuffix}`;
    for (const field of ["name", "key"]) {
      const jsonText = JSON.stringify({ [field]: nameStr, value: "benign" });
      for (const truncatedTail of [false, true]) {
        const p1 = scrubSecretStrings(jsonText, { truncatedTail });
        assert.equal(p1.includes(X), false, `R3-2 leaked canary at len=${targetLen}`);
        assert.equal(
          scrubSecretStrings(p1, { truncatedTail }),
          p1,
          `R3-2 non-idempotent at len=${targetLen} (${field}, trunc=${truncatedTail})`,
        );
      }
      const nestedObjP1 = redactCosmosSecretObject({ payload: jsonText });
      assert.deepEqual(
        redactCosmosSecretObject(nestedObjP1),
        nestedObjP1,
        `R3-2 nested string leaf non-idempotent at len=${targetLen}`,
      );
    }
  }

  // R3-3: stronger scalar prefix ("Bearer ...") overrides trailing structural suffix ("credentials"/"tokens").
  for (const val of [123, true, false]) {
    for (const keyLabel of ["Bearer test.credentials", "Bearer test.tokens"]) {
      for (const pairObj of [
        { name: keyLabel, value: val },
        { value: val, name: keyLabel },
        { key: keyLabel, value: val },
        { [keyLabel]: val },
      ]) {
        const objP1 = redactCosmosSecretObject(pairObj);
        assert.deepEqual(
          redactCosmosSecretObject(objP1),
          objP1,
          `R3-3 object non-idempotent on ${JSON.stringify(pairObj)} -> ${JSON.stringify(objP1)}`,
        );
        const text = JSON.stringify(pairObj);
        for (const truncatedTail of [false, true]) {
          const t1 = scrubSecretStrings(text, { truncatedTail });
          assert.equal(
            scrubSecretStrings(t1, { truncatedTail }),
            t1,
            `R3-3 text non-idempotent (trunc=${truncatedTail}): ${text} -> ${t1}`,
          );
        }
      }
    }
  }
  // Ordinary structural counts stay preserved.
  assert.deepEqual(redactCosmosSecretObject({ tokens: 4096 }), { tokens: 4096 });
  assert.deepEqual(redactCosmosSecretObject({ name: "tokens", value: 4096 }), {
    name: "tokens",
    value: 4096,
  });

  // Fail closed when trailing text is attached directly to a redaction marker after comma.
  const attachedAfterMarker = scrubSecretStrings(`{use_token=false,[REDACTED_SECRET]${X}}`);
  assert.equal(
    attachedAfterMarker.includes(X),
    false,
    `attached text after marker leaked: ${attachedAfterMarker}`,
  );
});

test("wave2 round1 A-4: REDACTION_MARKER_RE matches every emitted marker alone and embedded", () => {
  const markers = [
    REDACTED_VALUE,
    "[REDACTED_SECRET]",
    "[REDACTED_HEADER]",
    "[REDACTED_JWT]",
    "[REDACTED_NON_PLAIN_OBJECT]",
    "[TRUNCATED_DEPTH]",
  ];
  for (const marker of markers) {
    assert.equal(REDACTION_MARKER_RE.test(marker), true, `missing standalone marker: ${marker}`);
    assert.equal(
      REDACTION_MARKER_RE.test(`prefix ${marker} suffix`),
      true,
      `missing embedded marker: ${marker}`,
    );
  }
});

test("wave2 round1 B-1: truncatedTail fails closed on incomplete URL authority, JWT, and JSON pairs", () => {
  const secret = synth("TAIL_B1");
  const jwtHeader = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const jwtPayload = Buffer.from(JSON.stringify({ sub: secret })).toString("base64url");

  const urlCut = `https://user.${secret}`;
  assert.equal(scrubSecretStrings(urlCut, { truncatedTail: true }).includes(secret), false);
  assert.equal(
    scrubSecretStrings("https://example.com/", { truncatedTail: true }),
    "https://example.com/",
  );
  for (const sep of [";", ",", ")", "*"]) {
    const punctCut = `https://user.${secret}${sep}trailing`;
    const out = scrubSecretStrings(punctCut, { truncatedTail: true });
    assert.equal(out.includes(secret), false, `R3-3 leaked truncated URL with "${sep}": ${out}`);
    assert.equal(
      scrubSecretStrings(out, { truncatedTail: true }),
      out,
      `R3-3 non-idempotent for "${sep}"`,
    );
  }
  for (const atUrl of [
    `postgres://app:p@ss${secret}`,
    `https://alice:p@${secret}padding`,
    `https://@${secret}padding`,
  ]) {
    const out = scrubSecretStrings(atUrl, { truncatedTail: true });
    assert.equal(out.includes(secret), false, `R-2/R3-2 leaked truncated '@' URL: ${out}`);
    assert.equal(
      scrubSecretStrings(out, { truncatedTail: true }),
      out,
      `R-2/R3-2 non-idempotent: ${out}`,
    );
  }
  // Completed host with '/' keeps host visible even under truncatedTail.
  assert.equal(
    scrubSecretStrings(`https://alice:p@${secret}@host.example/path`, { truncatedTail: true }),
    "https://[REDACTED_SECRET]@host.example/path",
  );

  const jwtHeaderCut = jwtHeader.slice(0, 16);
  assert.equal(scrubSecretStrings(jwtHeaderCut, { truncatedTail: true }), "[REDACTED_JWT]");
  const jwtPayloadCut = `${jwtHeader}.${jwtPayload.slice(0, 12)}`;
  assert.equal(scrubSecretStrings(jwtPayloadCut, { truncatedTail: true }), "[REDACTED_JWT]");
  assert.equal(scrubSecretStrings(jwtPayloadCut), jwtPayloadCut);

  const nameFirstCut = `{"name":"API_TOKEN","value":"${secret}","pad":"abc`;
  assert.equal(scrubSecretStrings(nameFirstCut, { truncatedTail: true }).includes(secret), false);

  const valueFirstCut = `{"value":"${secret}","padding":"abc`;
  assert.equal(scrubSecretStrings(valueFirstCut, { truncatedTail: true }).includes(secret), false);
  assert.equal(scrubSecretStrings(valueFirstCut).includes(secret), true);

  // R2/R3-4: every cut position from value to end of name/key must redact under truncatedTail (plain & stringified).
  const fullPairs = [
    `{"value":"${secret}","name":"DB_PASSWORD"}`,
    `{"value":"${secret}","key":"API_TOKEN"}`,
    JSON.stringify({ body: `{"value":"${secret}","name":"DB_PASSWORD"}` }),
  ];
  for (const full of fullPairs) {
    const startCut = full.indexOf(secret) + secret.length + 2;
    for (let cut = startCut; cut < full.length; cut += 1) {
      const prefix = full.slice(0, cut);
      const out = scrubSecretStrings(prefix, { truncatedTail: true });
      assert.equal(
        out.includes(secret),
        false,
        `R2/R3-4 leaked at cut=${cut} on ${prefix}: ${out}`,
      );
    }
  }

  // R3-3: still-open pre-clipped objects fail closed even after an earlier benign/structural sibling
  // because a stronger secret sibling ("key":"DB_PASSWORD") may lie past the cut.
  const openBenignThenKeyCut = `{"name":"region","value":"${secret}","pad":"abc`;
  assert.equal(
    scrubSecretStrings(openBenignThenKeyCut, { truncatedTail: true }).includes(secret),
    false,
  );
  const openStructuralNumCut = '{"name":"tokens","value":987654321,"pad":"abc';
  assert.equal(
    scrubSecretStrings(openStructuralNumCut, { truncatedTail: true }).includes("987654321"),
    false,
  );

  // Closed benign objects before EOF MUST NOT be over-redacted under truncatedTail.
  const closedBenignPrefix =
    '{"name":"region","value":"us-east-1"}\n{"name":"tokens","value":4096}\n{"id":1,"value":"benign-label"}\n{"value":"' +
    secret;
  const closedBenignOut = scrubSecretStrings(closedBenignPrefix, { truncatedTail: true });
  assert.equal(
    closedBenignOut.includes("us-east-1"),
    true,
    `closed benign name/value over-redacted: ${closedBenignOut}`,
  );
  assert.equal(
    closedBenignOut.includes("4096"),
    true,
    `closed structural numeric over-redacted: ${closedBenignOut}`,
  );
  assert.equal(
    closedBenignOut.includes("benign-label"),
    true,
    `closed benign object over-redacted: ${closedBenignOut}`,
  );
  assert.equal(
    closedBenignOut.includes(secret),
    false,
    `open EOF value-only object leaked: ${closedBenignOut}`,
  );
});

test("wave2: adjoinedValueEnd preserves enclosing quotes and trailingRunBehindMarkers skips recursive scrubbing", () => {
  const c1 = synth("ADJ1");
  const c2 = synth("ADJ2");
  const c3 = synth("ADJ3");
  const c4 = synth("ADJ4");
  const c5 = synth("ADJ5");

  const idemMal = `{"a:password":{"x":"${c1}"},"q\\uote":["C:\\\\password=${c2}","line\\npassword: ${c3}\\nstatus: ok"],"Authorization":"${c4}","value":"password=\\"a\\"${c5}"}`;
  for (const truncatedTail of [false, true]) {
    const pass1 = scrubSecretStrings(idemMal, { truncatedTail });
    for (const c of [c1, c2, c3, c4, c5]) {
      assert.equal(
        pass1.includes(c),
        false,
        `idemMal (trunc=${truncatedTail}) leaked ${c}: ${pass1}`,
      );
    }
    // Under simple_small_coarse, malformed JSON with an invalid escape (`\uote`) intentionally fails closed coarsely (`{[REDACTED_SECRET]`).
    assert.equal(
      pass1,
      "{[REDACTED_SECRET]",
      `idemMal (trunc=${truncatedTail}) unexpected output: ${pass1}`,
    );
    assert.equal(
      scrubSecretStrings(pass1, { truncatedTail }),
      pass1,
      `idemMal (trunc=${truncatedTail}) non-idempotent: ${pass1}`,
    );
  }

  const wrapped = [
    [`'password="a"${c1}'`, `'`, [c1]],
    [`{"value":"'password=\\"a\\"${c1}'"}`, `'"}`, [c1]],
    [`{"value":"password=\\"a\\"${c1}\\nstatus: ok"}`, `\\nstatus: ok"}`, [c1]],
    [`{"value":"password=\\"a\\"x\\"b c\\"y"}`, `"}`, ["b c"]],
    [`password="a"x"b c"y`, "", ["b c"]],
  ];
  for (const [input, suffix, leaks] of wrapped) {
    for (const truncatedTail of [false, true]) {
      const out = scrubSecretStrings(input, { truncatedTail });
      for (const leak of leaks) {
        assert.equal(
          out.includes(leak),
          false,
          `wrapped (trunc=${truncatedTail}) leaked "${leak}": ${out}`,
        );
      }
      if (suffix !== "") {
        assert.equal(
          out.endsWith(suffix),
          true,
          `wrapped (trunc=${truncatedTail}) lost suffix "${suffix}": ${out}`,
        );
      }
      assert.equal(
        scrubSecretStrings(out, { truncatedTail }),
        out,
        `wrapped (trunc=${truncatedTail}) non-idempotent: ${out}`,
      );
    }
  }

  // Non-JWT `eyJ` in a key must not strip trailing text or reveal `access_key`.
  const nestedNonJwtKey = `{"key":"access_key eyJ foo=bar","value":"${c1}"}`;
  const nonJwtOut = scrubSecretStrings(nestedNonJwtKey);
  assert.equal(nonJwtOut.includes(c1), true, `non-JWT eyJ key over-redacted value: ${nonJwtOut}`);

  // Nested JSON-like key containing non-JWT `eyJ password=foo` stays idempotent without recursive scrubbing.
  const nestedKeyWithPassword = `{"{\\"k\\":\\"eyJ password=foo\\"}":"${c1}"}`;
  const nestedPwOut = scrubSecretStrings(nestedKeyWithPassword);
  assert.equal(
    scrubSecretStrings(nestedPwOut),
    nestedPwOut,
    `nested eyJ key non-idempotent: ${nestedPwOut}`,
  );

  // Real JWT after `access_key` in a key is stripped to whitespace so `access_key` still triggers redaction.
  const jwt = synthJwt("KEY");
  const nestedJwtKey = `{"key":"access_key ${jwt}","value":"${c2}"}`;
  const jwtOut = scrubSecretStrings(nestedJwtKey);
  assert.equal(jwtOut.includes(c2), false, `JWT key leaked value: ${jwtOut}`);
});

test("wave2: EOF value strings and destroyed deferred quotes stay leak-free and idempotent", () => {
  const c1 = synth("FZ1");
  const c2 = synth("FZ2");
  const c3 = synth("FZ3");

  const cases = [
    [
      "truncated \\npassword",
      `{"status":"password=\\"a\\"${c1}","api_key":["${c2}"],"msg":"line\\npassword: ${c3}`,
      [c1, c2, c3],
    ],
    [
      "truncated \\bearer",
      `{"api_key":"${c1}","q\\"uote":{"count":"DB_PASSWORD","msg":"\\bearer ${c2}`,
      [c1, c2],
    ],
    [
      "destroyed deferred value quote",
      `{\n  "msg": "Bearer ${c1}",\n  "status"@: "{\\n  \\"value\\": \\"Cookie: sid=${c2}\\",\\n  \\"log\\": \\"ok\\"\\n}"\n}`,
      [c1, c2],
    ],
    [
      "destroyed deferred value quote (raw inner newline)",
      `{\n  "msg": "Bearer ${c1}",\n  "status"@: "{\n  \\"value\\": \\"Cookie: sid=${c2}\\",\n  \\"log\\": \\"ok\\"\n}"\n}`,
      [c1, c2],
    ],
  ];

  for (const [label, input, leaks] of cases) {
    for (const truncatedTail of [false, true]) {
      const pass1 = scrubSecretStrings(input, { truncatedTail });
      for (const leak of leaks) {
        assert.equal(
          pass1.includes(leak),
          false,
          `${label} (trunc=${truncatedTail}) leaked ${leak}: ${pass1}`,
        );
      }
      assert.equal(
        scrubSecretStrings(pass1, { truncatedTail }),
        pass1,
        `${label} (trunc=${truncatedTail}) non-idempotent: ${pass1}`,
      );
    }
  }
});

test("wave2 simple_small_coarse: strict valid JSON, coarse fail-closed on broken JSON, and Round 16 regressions", () => {
  const c1 = synth("SC1");
  const c2 = synth("SC2");
  const c3 = synth("SC3");
  const jwt = synthJwt("SC_MASK");

  // A-1 missing quotes in malformed JSON fail closed coarsely without leaking.
  for (const [sample, leaks] of [
    [`{"client\\u002dsecret":"${c1},"api_key":"${c2}","status":401}`, [c1, c2]],
    [`{"name":"DB_PASSWORD,"value":"${c1}"}`, [c1]],
  ]) {
    const out = scrubSecretStrings(sample);
    for (const secret of leaks) assert.equal(out.includes(secret), false, `A-1 leaked: ${out}`);
    assert.equal(scrubSecretStrings(out), out, `A-1 non-idempotent: ${out}`);
  }

  // A-2 escape-letter valid JSON keys remain valid JSON, verbatim, and idempotent.
  for (const sample of [
    `{"my_\\token":"${c1}","Authorization":"${c2}","ok":1}`,
    `{"my_\\\\token":"${c1}","ok":1}`,
    `{"\\token":"${c1}","ok":1}`,
    `{"\\bearer":"${c1}","ok":1}`,
    `{"\\routing_key":"${c1}","ok":1}`,
  ]) {
    const out = scrubSecretStrings(sample);
    assert.equal(out.includes(c1), false, `A-2 leaked c1: ${out}`);
    assert.equal(out.includes(c2), false, `A-2 leaked c2: ${out}`);
    assert.deepEqual(
      Object.keys(JSON.parse(out)),
      Object.keys(JSON.parse(sample)),
      `A-2 mutated keys: ${out}`,
    );
    assert.equal(scrubSecretStrings(out), out, `A-2 non-idempotent: ${out}`);
  }
  assert.equal(scrubSecretStrings(`{"my_\\token":"${c1}","ok":1}`).includes("my_\\token"), true);

  // A-3 ZWSP inside `eyJ` in marker-masked key must still classify the trailing key.
  const zwspJwt = `ey\u200bJ${jwt.slice(3)}`;
  const maskedObj = redactCosmosSecretObject({ key: `access_key ${zwspJwt}`, value: c3 });
  assert.equal(
    JSON.stringify(maskedObj).includes(c3),
    false,
    `A-3 ZWSP JWT bypassed key: ${JSON.stringify(maskedObj)}`,
  );

  // A-5 multi-record log isolation preserves valid later record under truncatedTail.
  const multi = `INFO "Bearer one" "Bearer two"\n{"name":"region","value":"west"}`;
  const multiOut = scrubSecretStrings(multi, { truncatedTail: true });
  assert.equal(
    multiOut.includes('"west"'),
    true,
    `A-5 over-redacted later valid record: ${multiOut}`,
  );
  assert.equal(scrubSecretStrings(multiOut, { truncatedTail: true }), multiOut);

  // Coarse fail-closed on broken multiline / value-before-name JSON.
  for (const broken of [
    `{"value":"${c1}", oops "name":"DB_PASSWORD"}`,
    `{\n  "password": \n  "${c1}",\n  oops\n}`,
    `{\n  "encryption_key": [REDACTED_SECRET]{\n    "x": "${c1}"\n  }\n}`,
  ]) {
    const out = scrubSecretStrings(broken);
    assert.equal(out.includes(c1), false, `coarse broken JSON leaked: ${out}`);
    assert.equal(scrubSecretStrings(out), out, `coarse broken JSON non-idempotent: ${out}`);
  }

  // Truncated FIELD_VALUE containers/numbers/booleans fail closed; partial null & closed benign stay preserved.
  for (const truncSecret of [
    `{"name":"DB_PASSWORD","value":["${c1}"`,
    `{"name":"DB_PASSWORD","value":123e`,
    `{"name":"DB_PASSWORD","value":tr`,
  ]) {
    const out = scrubSecretStrings(truncSecret, { truncatedTail: true });
    assert.equal(
      out,
      `{"name":"DB_PASSWORD","value":"[REDACTED]"`,
      `truncated FIELD_VALUE leaked: ${out}`,
    );
    assert.equal(scrubSecretStrings(out, { truncatedTail: true }), out);
  }
  assert.equal(
    scrubSecretStrings(`{"name":"DB_PASSWORD","value":nu`, { truncatedTail: true }),
    `{"name":"DB_PASSWORD","value":nu`,
  );
  assert.equal(
    scrubSecretStrings(`{"name":"region","value":["us-east-1"]}`, { truncatedTail: true }),
    `{"name":"region","value":["us-east-1"]}`,
  );
});

test("wave2 round18: A-1..A-8 regressions across truncatedTail false/true", () => {
  const s = synth("R18S");
  const t = synth("R18T");
  const wrap = (inner, count) => {
    let cur = inner;
    for (let k = 0; k < count; k += 1) cur = JSON.stringify(cur);
    return cur;
  };
  const check = (label, input, leaks = [], { validJson = false, keep = [] } = {}) => {
    for (const truncatedTail of [false, true]) {
      const out = scrubSecretStrings(input, { truncatedTail });
      for (const secret of leaks) {
        assert.equal(
          out.includes(secret),
          false,
          `${label} (trunc=${truncatedTail}) leaked: ${out}`,
        );
      }
      for (const needle of keep) {
        assert.equal(
          out.includes(needle),
          true,
          `${label} (trunc=${truncatedTail}) dropped ${needle}: ${out}`,
        );
      }
      if (validJson) {
        assert.doesNotThrow(
          () => JSON.parse(out),
          `${label} (trunc=${truncatedTail}) invalid JSON: ${out}`,
        );
      }
      assert.equal(
        scrubSecretStrings(out, { truncatedTail }),
        out,
        `${label} (trunc=${truncatedTail}) non-idempotent: ${out}`,
      );
    }
  };

  // A-1: broken JSON prefixes before pair, embedded unclosed pair, \u0074oken, name >300 chars away.
  const pad320 = "x".repeat(320);
  check("A-1 None prefix", `{"a":None,"name":"DB_PASSWORD","value":"${s}"}`, [s]);
  check("A-1 undefined prefix", `{"a":undefined,"name":"DB_PASSWORD","value":"${s}"}`, [s]);
  check("A-1 raw newline", `{"a":"line1\nline2","name":"DB_PASSWORD","value":"${s}"}`, [s]);
  check("A-1 C:\\Users", `{"p":"C:\\Users\\a","name":"DB_PASSWORD","value":"${s}"}`, [s]);
  check("A-1 // comment", `{\n// comment\n"name":"DB_PASSWORD","value":"${s}"}`, [s]);
  check("A-1 embedded pair", `{"msg":"received {\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"${s}`, [
    s,
  ]);
  check("A-1 embedded \\u0074oken", `{"msg":"received {\\"\\u0074oken\\":\\"${s}`, [s]);
  check("A-1 raw unescaped pair", `{"msg":"received {"name":"DB_PASSWORD","value":"${s}"}"}`, [s]);
  check("A-1 raw unescaped \\u0074oken", String.raw`{"msg":"received {"\u0074oken":"${s}"}"}`, [s]);
  check(
    "A-1 name >300 chars away",
    `{"value":"${s}","pad":"${pad320}","a":None,"name":"DB_PASSWORD"}`,
    [s],
  );

  // A-1 negative: secret name alone must NOT wipe.
  for (const truncatedTail of [false, true]) {
    const solo = `{"a":None,"name":"DB_PASSWORD","status":"ok"}`;
    const soloOut = scrubSecretStrings(solo, { truncatedTail });
    assert.equal(
      soloOut.includes('"status":"ok"'),
      true,
      `A-1 solo name wiped (trunc=${truncatedTail}): ${soloOut}`,
    );
    assert.equal(scrubSecretStrings(soloOut, { truncatedTail }), soloOut);
  }

  // A-2: value-first broken JSON variants including token-then-BROKEN.
  check("A-2 trailing comma", `{"value":"${s}","name":"DB_PASSWORD",}`, [s]);
  check("A-2 missing brace", `{"value":"${s}","name":"DB_PASSWORD"`, [s]);
  check("A-2 inside array", `[{"value":"${s}","name":"DB_PASSWORD",]`, [s]);
  check("A-2 object value", `{"value":{"k":"${s}"},"name":"DB_PASSWORD"`, [s]);
  check("A-2 token-then-BROKEN", `{"value":"${s}","token":"${t}",BROKEN,"name":"DB_PASSWORD"}`, [
    s,
    t,
  ]);

  // A-3: top-level strings with leading space/prefix (with inner prefix text), Docker log line, logfmt survival.
  check("A-3 leading space", `  ${JSON.stringify(`{"name":"DB_PASSWORD","value":"${s}"}`)}`, [s], {
    validJson: true,
  });
  check(
    "A-3 leading space inner text",
    `  ${JSON.stringify(`prefix {"name":"DB_PASSWORD","value":"${s}"}`)}`,
    [s],
    { validJson: true },
  );
  check(
    "A-3 prefix text",
    `INFO ${JSON.stringify(`prefix {"name":"DB_PASSWORD","value":"${s}"}`)}`,
    [s],
  );
  const dockerInner = `level=error msg="req body: {\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"${s}\\"}"\n`;
  check("A-3 docker log line", JSON.stringify({ log: dockerInner, stream: "stderr" }), [s], {
    validJson: true,
  });
  check(
    "A-3 logfmt tail survives",
    `INFO "req body: {\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"${s}\\"}" status=200\nnext line ok`,
    [s],
    { keep: ["status=200\nnext line ok"] },
  );

  // Round 18 fuzz-v3 regressions: vetted non-lead string idempotency, glued quote boundary, backslash-escaped broken-JSON keys.
  const idemTok = synth("IDEM1");
  const idemLine = `level=error msg="req body: {\\"token\\":\\"${idemTok}\\",\\"ok\\":true}" status=200\n`;
  check("R18 vetted logfmt idempotency", idemLine, [idemTok], {
    keep: ['\\"ok\\":true', "status=200\n"],
  });
  check(
    "R18 vetted docker logfmt idempotency",
    JSON.stringify({ log: idemLine, stream: "stderr" }),
    [idemTok],
    { validJson: true, keep: ['\\\\\\"ok\\\\\\":true', "status=200\\n"] },
  );
  const unclosedPair = synth("UNCL1");
  check(
    "R18 unclosed glued quote before name",
    `msg="unclosed {\\"a\\":1} "name":"DB_PASSWORD","value":"${unclosedPair}"`,
    [unclosedPair],
  );
  const bsBearer = synth("BSBR1");
  const bsBearerObj = synth("BSBR2");
  check("R18 broken JSON \\\\bearer scalar", `{"note",:"x","\\\\bearer":"${bsBearer}"}`, [
    bsBearer,
  ]);
  check("R18 broken JSON \\\\bearer object", `{name":"ok","\\\\bearer":{"x":"${bsBearerObj}"}}`, [
    bsBearerObj,
  ]);

  // A-4 & A-5: JSON escape bytes for invisible chars in name/value keys; trailing JSON whitespace preserves valid JSON.
  check(
    "A-4 na\\u200bme/va\\u200blue",
    String.raw`{"na\u200bme":"DB_PASSWORD","va\u200blue":"${s}"}`,
    [s],
    { validJson: true },
  );
  for (const [label, ws] of [
    ["space", " "],
    ["tab", "\t"],
    ["LF", "\n"],
    ["CRLF", "\r\n"],
  ]) {
    check(`A-5 trailing ${label}`, `${JSON.stringify("[] password=x")}${ws}`, ["password=x"], {
      validJson: true,
    });
  }

  // A-7: benign escapes stay byte-identical; \u0009oken\u200b idempotent; \u0009oken=... redacted.
  for (const truncatedTail of [false, true]) {
    const benignTok = `{"msg":"a\\token ok"}`;
    assert.equal(scrubSecretStrings(benignTok, { truncatedTail }), benignTok);
    const benignRk = `{"msg":"a\\routing_key ok"}`;
    assert.equal(scrubSecretStrings(benignRk, { truncatedTail }), benignRk);
    const zwspEsc = `{"msg":"\\u0009oken\\u200b"}`;
    assert.equal(scrubSecretStrings(zwspEsc, { truncatedTail }), zwspEsc);
    assert.equal(
      scrubSecretStrings(scrubSecretStrings(zwspEsc, { truncatedTail }), { truncatedTail }),
      zwspEsc,
    );
  }
  check("A-7 \\u0009oken=... redacted", `{"msg":"\\u0009oken=${s}"}`, [s], { validJson: true });

  // A-8: 6 wrappers keep JSON structure; 7 wrappers return [REDACTED_SECRET] marker.
  const basePayload = JSON.stringify({ password: s });
  for (const truncatedTail of [false, true]) {
    const w6 = wrap(basePayload, 6);
    const out6 = scrubSecretStrings(w6, { truncatedTail });
    assert.equal(out6.includes(s), false, `A-8 6-wrap leaked (trunc=${truncatedTail})`);
    let parsed6 = out6;
    for (let k = 0; k < 7; k += 1) parsed6 = JSON.parse(parsed6);
    assert.equal(
      parsed6.password,
      "[REDACTED]",
      `A-8 6-wrap lost JSON structure (trunc=${truncatedTail}): ${out6}`,
    );
    assert.equal(scrubSecretStrings(out6, { truncatedTail }), out6);

    const w7 = wrap(basePayload, 7);
    const out7 = scrubSecretStrings(w7, { truncatedTail });
    assert.equal(out7.includes(s), false, `A-8 7-wrap leaked (trunc=${truncatedTail})`);
    assert.equal(
      out7.includes("[REDACTED_SECRET]"),
      true,
      `A-8 7-wrap missing marker (trunc=${truncatedTail}): ${out7}`,
    );
    assert.doesNotThrow(
      () => JSON.parse(out7),
      `A-8 7-wrap invalid JSON (trunc=${truncatedTail}): ${out7}`,
    );
    assert.equal(scrubSecretStrings(out7, { truncatedTail }), out7);
  }
});

test("wave2 round19: A-1..A-14 regressions across truncatedTail false/true", () => {
  const wrap = (inner, count) => {
    let cur = inner;
    for (let k = 0; k < count; k += 1) cur = JSON.stringify(cur);
    return cur;
  };
  const check = (label, input, leaks = [], { validJson = false, keep = [] } = {}) => {
    for (const truncatedTail of [false, true]) {
      const out = scrubSecretStrings(input, { truncatedTail });
      for (const secret of leaks) {
        assert.equal(
          out.includes(secret),
          false,
          `${label} (trunc=${truncatedTail}) leaked: ${out}`,
        );
      }
      for (const needle of keep) {
        assert.equal(
          out.includes(needle),
          true,
          `${label} (trunc=${truncatedTail}) dropped ${needle}: ${out}`,
        );
      }
      if (validJson) {
        assert.doesNotThrow(
          () => JSON.parse(out),
          `${label} (trunc=${truncatedTail}) invalid JSON: ${out}`,
        );
      }
      assert.equal(
        scrubSecretStrings(out, { truncatedTail }),
        out,
        `${label} (trunc=${truncatedTail}) non-idempotent: ${out}`,
      );
    }
  };

  // A-1: literal U+200B boundary inside JSON strings, truncated prefix, and before JWT.
  const a1 = synth("A1B1");
  const a1Jwt = synthJwt("A1JWT");
  check("A-1 literal zwsp bearer", JSON.stringify({ msg: `Bearer\u200b${a1}` }), [a1], {
    validJson: true,
  });
  check("A-1 truncated zwsp bearer", JSON.stringify({ msg: `Bearer\u200b${a1}` }).slice(0, -2), [
    a1,
  ]);
  check("A-1 literal zwsp jwt", JSON.stringify({ msg: `\u200b${a1Jwt}` }), [a1Jwt], {
    validJson: true,
  });

  // A-2: closing quotes before `{`/`[`/`\n`/`,`, embedded `\uXXXX` with logfmt tail, unescaped value-first quote.
  const a2_1 = synth("A2_1");
  const a2_2 = synth("A2_2");
  const a2_3 = synth("A2_3");
  const a2_4 = synth("A2_4");
  const a2_5 = synth("A2_5");
  const a2_5b = synth("A2_5B");
  const a2_5c = synth("A2_5C");
  const a2_6 = synth("A2_6");
  check(
    "A-2 ok. before obj",
    `{"log":"status \\"ok.\\"{\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"${a2_1}\\"}"}`,
    [a2_1],
    { validJson: true },
  );
  check(
    "A-2 url quote before arr",
    `HTTP 502 from "https://x.example/"[{"name":"DB_PASSWORD","value":"${a2_2}"}]`,
    [a2_2],
  );
  check("A-2 done. newline obj", `"done."\n{"name":"DB_PASSWORD","value":"${a2_3}"}`, [a2_3]);
  check(
    "A-2 broken missing comma",
    `{"a":None,"p":"/tmp/""name":"DB_PASSWORD","value":"${a2_4}"}`,
    [a2_4],
  );
  check(
    "A-2 logfmt \\u0074oken",
    `{"log":"msg=\\"prefix {\\\\\\"a\\\\\\":1} \\\\u0074oken=${a2_5}\\" status=200\\n","stream":"stdout"}`,
    [a2_5],
    { validJson: true },
  );
  check(
    "A-2 logfmt api_\\u006bey",
    `{"log":"msg=\\"prefix {\\\\\\"a\\\\\\":1} api_\\\\u006bey: ${a2_5b}\\" status=200\\n","stream":"stdout"}`,
    [a2_5b],
    { validJson: true },
  );
  check(
    "A-2 logfmt broken \\u0022 pair",
    `{"log":"msg=\\"prefix {\\\\\\"a\\\\\\":1} {\\\\u0022name\\\\u0022:\\\\u0022DB_PASSWORD\\\\u0022,\\\\u0022value\\\\u0022:\\\\u0022${a2_5c}\\\\u0022,BROKEN\\" status=200\\n"}`,
    [a2_5c],
    { validJson: true },
  );
  check(
    "A-2 unescaped value-first",
    `msg="received {\\"a\\":1, \\"value\\": "${a2_6}", \\"name\\": \\"DB_PASSWORD\\"}"`,
    [a2_6],
  );

  // A-3 & A-4: \u0022 embedded JSON and raw whole-doc \uXXXX escapes.
  const a3_1 = synth("A3_1");
  const a3_1b = synth("A3_1B");
  const a3_2 = synth("A3_2");
  const a4_1 = synth("A4_1");
  const a4_2 = synth("A4_2");
  check(
    "A-3 payload \\u0022",
    `INFO payload="sent {\\u0022api_key\\u0022:\\u0022${a3_1}\\u0022}" status=500`,
    [a3_1],
  );
  check("A-3 broken \\u0022", `{"a":None,"msg":"x {\\u0022token\\u0022:\\u0022${a3_1b}\\u0022}"}`, [
    a3_1b,
  ]);
  check(
    "A-3 log \\u0022 pair",
    `{"log":"msg=\\"received {\\\\u0022name\\\\u0022:\\\\u0022DB_PASSWORD\\\\u0022,\\\\u0022value\\\\u0022:\\\\u0022${a3_2}\\\\u0022}\\" status=200\\n"}`,
    [a3_2],
    { validJson: true },
  );
  check("A-4 raw whole-doc \\u003d", `"token\\u003d${a4_1}"`, [a4_1], { validJson: true });
  check("A-4 raw whole-doc \\u0042earer", `"\\u0042earer ${a4_2}"`, [a4_2], { validJson: true });

  // A-5: header aliases with _ / camelCase boundaries + negative hyphen control.
  const a5_1 = synth("A5_1");
  const a5_2 = synth("A5_2");
  const a5_3 = synth("A5_3");
  const a5_4 = synth("A5_4");
  const a5Keep = synth("A5HC");
  check("A-5 HTTP_AUTHORIZATION", `HTTP_AUTHORIZATION: Basic ${a5_1}`, [a5_1]);
  check("A-5 HTTP_COOKIE", `HTTP_COOKIE: id=123; session=${a5_2}`, [a5_2]);
  check("A-5 setCookie", `setCookie: a=1; session=${a5_3}`, [a5_3]);
  check("A-5 cookies", `cookies: a=1; session=${a5_4}`, [a5_4]);
  check("A-5 use_set-cookie preserved", `use_set-cookie: true; sid=${a5Keep}`, [a5Keep], {
    keep: ["use_set-cookie: true"],
  });

  // A-6: original pair name classification before rewrite + truncated open marker.
  const a6_1 = synth("A6_1");
  const a6_2 = synth("A6_2");
  const a6_3 = synth("A6_3");
  check("A-6 name=placeholder", `{"name":"DB_PASSWORD=placeholder","value":"${a6_1}"}`, [a6_1], {
    validJson: true,
  });
  check(
    "A-6 reversed key:placeholder",
    `{"value":"${a6_2}","key":"authorization:placeholder"}`,
    [a6_2],
    { validJson: true },
  );
  check("A-6 truncated name=placeholder", `{"name":"DB_PASSWORD=placeholder","value":"${a6_3}`, [
    a6_3,
  ]);

  // A-7: loose member probe with escaped inner quotes and leading backslash-equals.
  const a7_1 = synth("A7_1");
  const a7_2 = synth("A7_2");
  const a7_3 = synth("A7_3");
  check(
    "A-7 broken key embedded \\u0074oken",
    `{ BROKEN, "prefix {\\"a\\":1} \\u0074oken": "${a7_1}" }`,
    [a7_1],
  );
  check('A-7 broken name with \\"', `{ BROKEN, "name": "DB_\\"PASSWORD", "value": "${a7_2}" }`, [
    a7_2,
  ]);
  check(
    "A-7 broken \\= escaped pair",
    `{\\="name\\":\\"DB_PASSWORD\\",\\"value\\":\\"${a7_3}\\"}`,
    [a7_3],
  );

  // A-8: Bearer followed by newline (and optional quote) and JSON object.
  const a8_1 = synth("A8_1");
  const a8_2 = synth("A8_2");
  const a8_3 = synth("A8_3");
  const a8_4 = synth("A8_4");
  check("A-8 standalone Bearer \\n json", `Bearer \n{"name":"DB_PASSWORD","value":"${a8_1}"}`, [
    a8_1,
  ]);
  check(
    "A-8 inside json Bearer \\n json",
    JSON.stringify({ msg: `Bearer \n{"name":"DB_PASSWORD","value":"${a8_2}"}` }),
    [a8_2],
    { validJson: true },
  );
  check(
    "A-8 standalone Bearer \\n quoted json",
    `Bearer \n"{"name":"DB_PASSWORD","value":"${a8_3}"}"`,
    [a8_3],
  );
  check(
    "A-8 inside json Bearer \\n quoted json",
    JSON.stringify({ msg: `Bearer \n"{"name":"DB_PASSWORD","value":"${a8_4}"}"` }),
    [a8_4],
    { validJson: true },
  );

  // A-9: 6-wrapped prose with \u0022 stays idempotent; 7-wrapped \u0022-encoded JSON is capped.
  const a9_1 = synth("A9_1");
  const a9_2 = synth("A9_2");
  const a9Inner = `{"msg":"say \\u0022hello\\u0022 token=${a9_1}"}`;
  const a9w6 = wrap(a9Inner, 6);
  const a9w7 = wrap(JSON.stringify({ password: a9_2 }), 7).replaceAll('\\"', "\\u0022");
  for (const truncatedTail of [false, true]) {
    const out6 = scrubSecretStrings(a9w6, { truncatedTail });
    assert.equal(out6.includes(a9_1), false, `A-9 6-wrap leaked (trunc=${truncatedTail}): ${out6}`);
    let p6 = out6;
    for (let k = 0; k < 7; k += 1) p6 = JSON.parse(p6);
    assert.equal(
      p6.msg,
      'say "hello" [REDACTED_SECRET]',
      `A-9 6-wrap altered (trunc=${truncatedTail}): ${out6}`,
    );
    assert.equal(
      scrubSecretStrings(out6, { truncatedTail }),
      out6,
      `A-9 6-wrap non-idempotent (trunc=${truncatedTail})`,
    );

    const out7 = scrubSecretStrings(a9w7, { truncatedTail });
    assert.equal(out7.includes(a9_2), false, `A-9 7-wrap leaked (trunc=${truncatedTail}): ${out7}`);
    assert.equal(
      out7.includes("[REDACTED_SECRET]"),
      true,
      `A-9 7-wrap missing marker (trunc=${truncatedTail}): ${out7}`,
    );
    assert.doesNotThrow(
      () => JSON.parse(out7),
      `A-9 7-wrap invalid JSON (trunc=${truncatedTail}): ${out7}`,
    );
    assert.equal(
      scrubSecretStrings(out7, { truncatedTail }),
      out7,
      `A-9 7-wrap non-idempotent (trunc=${truncatedTail})`,
    );
  }

  // A-10: benign Windows paths with structural/bool-pred keys keep trailing log lines.
  check("A-10 Windows tokens count", `Metric "C:\\app\\tokens": 42\nnext line must survive`, [], {
    keep: ["next line must survive"],
  });
  check(
    "A-10 Windows is_token_valid bool",
    `Check "C:\\app\\is_token_valid": true\nnext line must survive`,
    [],
    { keep: ["next line must survive"] },
  );
  check(
    "A-10 JSON log Windows tokens",
    `{"log":"Metric \\"C:\\\\app\\\\tokens\\": 42\nstatus=200\n"}`,
    [],
    { keep: ["status=200"] },
  );

  // A-11: mixed benign \t/\r escapes and real secret preserve exact decoded benign prefix.
  const a11_1 = synth("A11_1");
  const a11_2 = synth("A11_2");
  for (const truncatedTail of [false, true]) {
    const out1 = scrubSecretStrings(`{"msg":"a\\token ok password=${a11_1}"}`, { truncatedTail });
    assert.equal(out1.includes(a11_1), false);
    assert.equal(JSON.parse(out1).msg, "a\token ok [REDACTED_SECRET]");
    assert.equal(scrubSecretStrings(out1, { truncatedTail }), out1);

    const out2 = scrubSecretStrings(`{"msg":"a\\routing_key ok password=${a11_2}"}`, {
      truncatedTail,
    });
    assert.equal(out2.includes(a11_2), false);
    assert.equal(JSON.parse(out2).msg, "a\routing_key ok [REDACTED_SECRET]");
    assert.equal(scrubSecretStrings(out2, { truncatedTail }), out2);
  }

  // A-13 & A-14: idempotency on awkward valid JSON and object redactor with embedded JSON in name.
  const a13_1 = synth("A13_1");
  const a13_2 = synth("A13_2");
  check(
    "A-13 sticky marker valid JSON",
    `{"log":"x\\"{\\" {\\"token\\":\\"${a13_1}\\"},{\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"${a13_2}\\"}"}`,
    [a13_1, a13_2],
    { validJson: true },
  );
  const a14_1 = synth("A14_1");
  const a14_2 = synth("A14_2");
  const objOut = redactCosmosSecretObject({ name: `prefix {"token":"${a14_1}"}`, value: a14_2 });
  assert.equal(
    JSON.stringify(objOut).includes(a14_1),
    false,
    `A-14 leaked name token: ${JSON.stringify(objOut)}`,
  );
  assert.equal(
    JSON.stringify(objOut).includes(a14_2),
    false,
    `A-14 leaked value: ${JSON.stringify(objOut)}`,
  );
  assert.deepEqual(redactCosmosSecretObject(objOut), objOut, "A-14 object redactor non-idempotent");
});

test("wave2 round20: A-1..A-12 regressions across truncatedTail false/true", () => {
  const check = (
    label,
    input,
    leaks = [],
    { validJson = false, keep = [], onlyTruncated = false } = {},
  ) => {
    const modes = onlyTruncated ? [true] : [false, true];
    for (const truncatedTail of modes) {
      const out = scrubSecretStrings(input, { truncatedTail });
      for (const secret of leaks) {
        assert.equal(
          out.includes(secret),
          false,
          `${label} (trunc=${truncatedTail}) leaked: ${out}`,
        );
      }
      for (const needle of keep) {
        assert.equal(
          out.includes(needle),
          true,
          `${label} (trunc=${truncatedTail}) dropped ${needle}: ${out}`,
        );
      }
      if (validJson) {
        assert.doesNotThrow(
          () => JSON.parse(out),
          `${label} (trunc=${truncatedTail}) invalid JSON: ${out}`,
        );
      }
      assert.equal(
        scrubSecretStrings(out, { truncatedTail }),
        out,
        `${label} (trunc=${truncatedTail}) non-idempotent: ${out}`,
      );
    }
  };

  // A-1 & A-6: split keywords and invisible/ANSI boundaries at every offset inside keywords/PEM/JWT.
  const a1 = synth("R20A1");
  const a1Other = synth("R20OT");
  const a1Header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const a1NonEyjPayload = Buffer.from(" payload-non-eyj").toString("base64url");
  const a1Sig = ["SIG", "R20J", "0001"].join("_");
  const a1Jwt = [a1Header, a1NonEyjPayload, a1Sig].join(".");
  const boundaries = [
    ["lit-zwsp", "\u200b", false],
    ["lit-shy", "\u00ad", false],
    ["lit-ls", "\u2028", false],
    ["lit-nel", "\u0085", false],
    ["lit-ansi", "\u001b[31m", false],
    ["esc-zwsp", "\\u200b", true],
    ["esc-shy", "\\u00ad", true],
    ["esc-ls", "\\u2028", true],
    ["esc-nel", "\\u0085", true],
    ["esc-ansi", "\\u001b[31m", true],
  ];
  const insertAt = (word, offset, sep) => word.slice(0, offset) + sep + word.slice(offset);
  for (const [bName, bVal, isRawEsc] of boundaries) {
    for (const [kw, sep] of isRawEsc
      ? [
          ["\\bearer", " "],
          ["\\token", "="],
          ["\\token_2", "="],
          ["\\routing_key", "="],
          ["bearer", " "],
          ["token", "="],
        ]
      : [
          ["\bearer", " "],
          ["\token", "="],
          ["\token_2", "="],
          ["\routing_key", "="],
          ["bearer", " "],
          ["token", "="],
        ]) {
      for (let off = 1; off < kw.length; off += 1) {
        if (isRawEsc && off === 1 && kw.startsWith("\\")) {
          // Literal backslash before escape boundary (in JSON, `\b` cannot be split by `\uXXXX`).
          const piece = `\\\\${bVal}${kw.slice(1)}${sep}${a1}`;
          check(`A-1 key ${bName} ${kw}@${off}`, `{"${piece}":"${a1Other}","ok":1}`, [a1], {
            validJson: true,
          });
          check(`A-1 val ${bName} ${kw}@${off}`, `{"msg":"${piece}"}`, [a1], { validJson: true });
          continue;
        }
        const piece = `${insertAt(kw, off, bVal)}${sep}${a1}`;
        const rawKeyJson = isRawEsc
          ? `{"${piece}":"${a1Other}","ok":1}`
          : JSON.stringify({ [piece]: a1Other, ok: 1 });
        const rawValJson = isRawEsc ? `{"msg":"${piece}"}` : JSON.stringify({ msg: piece });
        check(`A-1 key ${bName} ${kw}@${off}`, rawKeyJson, [a1], { validJson: true });
        check(`A-1 val ${bName} ${kw}@${off}`, rawValJson, [a1], { validJson: true });
      }
    }
    const pemWord = `${"-----"}BEGIN`;
    const pemTail = ` PRIVATE KEY${"-----"}\n${a1}\n${"-----"}END PRIVATE KEY${"-----"}`;
    for (let off = 1; off < pemWord.length; off += 1) {
      const piece = insertAt(pemWord, off, bVal) + pemTail;
      const valJson = isRawEsc
        ? `{"msg":"${piece.replace(/\n/g, "\\n")}"}`
        : JSON.stringify({ msg: piece });
      check(`A-1 pem val ${bName}@${off}`, valJson, [a1], { validJson: true });
      const keyJson = isRawEsc
        ? `{"${piece.replace(/\n/g, "\\n")}":"ok"}`
        : JSON.stringify({ [piece]: "ok" });
      check(`A-1 pem key ${bName}@${off}`, keyJson, [a1], { validJson: true });
    }
    for (let off = 1; off < 4; off += 1) {
      const jwtPiece = insertAt(a1Jwt, off, bVal);
      const valJson = isRawEsc ? `{"msg":"${jwtPiece}"}` : JSON.stringify({ msg: jwtPiece });
      check(`A-1 jwt val ${bName}@${off}`, valJson, [a1Sig], { validJson: true });
      const keyJson = isRawEsc ? `{"${jwtPiece}":"ok"}` : JSON.stringify({ [jwtPiece]: "ok" });
      check(`A-1 jwt key ${bName}@${off}`, keyJson, [a1Sig], { validJson: true });
    }
  }
  check("A-1 key \\token=", `{"\\token=${a1}":"${a1Other}","ok":1}`, [a1], { validJson: true });
  check("A-1 key \\bearer ", `{"\\bearer ${a1}":"${a1Other}"}`, [a1], { validJson: true });
  check("A-1 key \\routing_key=", `{"\\routing_key=${a1}":"${a1Other}"}`, [a1], {
    validJson: true,
  });
  check("A-1 val \\token_2=", `{"msg":"\\token_2=${a1}"}`, [a1], { validJson: true });
  check("A-1 val \\routing_key_2=", `{"msg":"\\routing_key_2=${a1}"}`, [a1], { validJson: true });
  check("A-6 \\bearer\\token=", `{"msg":"\\bearer\\token=${a1}"}`, [a1], { validJson: true });
  for (const truncatedTail of [false, true]) {
    const outE000 = scrubSecretStrings(`{"msg":"\ue000a\\token ok password=${a1}"}`, {
      truncatedTail,
    });
    assert.equal(
      outE000.includes(a1),
      false,
      `A-6 uE000 leaked (trunc=${truncatedTail}): ${outE000}`,
    );
    assert.equal(
      JSON.parse(outE000).msg,
      "\ue000a\token ok [REDACTED_SECRET]",
      `A-6 uE000 altered (trunc=${truncatedTail}): ${outE000}`,
    );
    assert.equal(
      scrubSecretStrings(outE000, { truncatedTail }),
      outE000,
      `A-6 uE000 non-idempotent (trunc=${truncatedTail})`,
    );
  }

  // A-3: valid JSON with quote followed by punctuation (', .).
  const a3 = synth("R20A3");
  check(
    "A-3 trailing squote",
    `{"log":"\\"{\\\\\\"password\\\\\\":\\\\\\"${a3}\\\\\\",\\\\\\"ok\\\\\\":true}\\""}`.replace(
      `\\"}"`,
      `\\"'}"`,
    ),
    [a3],
    { validJson: true },
  );
  check(
    "A-3 trailing dot preserves null",
    `{"log":"body \\"{\\\\\\"password\\\\\\":null,\\\\\\"ok\\\\\\":1}\\"."}`,
    [],
    { validJson: true, keep: ["null"] },
  );

  // A-4: container jump across prefixes, wrappers, and suffixes.
  const a4 = synth("R20A4");
  const a4b = synth("R20A4B");
  const a4Pair = `{"name":"DB_PASSWORD","value":"${a4}"}`;
  const a4EscPair = `{\\u0022name\\u0022:"DB_PASSWORD",\\u0022value\\u0022:"${a4}"}`;
  check("A-4 Bearer \\n [[pair]]", `Bearer \n[[${a4Pair}]]`, [a4]);
  check("A-4 Bearer \\n escaped pair", `Bearer \n${a4EscPair}`, [a4]);
  check("A-4 Bearer trn benign", `Bearer trn {"safe":"hello"}`, [], { keep: ['{"safe":"hello"}'] });
  check("A-4 Bearer json tail", JSON.stringify({ msg: 'Bearer {"a":1}tail' }), [], {
    validJson: true,
  });
  for (const prefix of [
    "password=x,",
    "Bearer abc",
    "Bearer `",
    "password='x'",
    "token: x|",
    "is_token=true,",
  ]) {
    for (const [wName, wrapped] of [
      ["obj", a4Pair],
      ["arr", `[${a4Pair}]`],
      ["arr2", `[[${a4Pair}]]`],
    ]) {
      for (const suffix of ["", "tail", "`", "."]) {
        check(
          `A-4 ${prefix} ${wName} + ${JSON.stringify(suffix)}`,
          `${prefix}${wrapped}${suffix}`,
          [a4],
        );
      }
    }
  }
  check(
    "A-4 url quote container",
    `"token":"${a4}"{"a":1}"https://u:p@host.example/{"name": "DB_PASSWORD", "value": "${a4b}"}"`,
    [a4, a4b],
  );
  check(
    "A-4 squote is_token pair Bearer",
    `'is_token=true{'name':'DB_PASSWORD','value':'${a4}'}Bearer ${a4b}`,
    [a4, a4b],
  );

  // A-5 & A-9: PEM end boundary and container end boundary before credential.
  const a5 = synth("R20A5");
  const a9 = synth("R20A9");
  check("A-5 PEM END directly before password=", `${synthPem("PRIVATE KEY", a5)}password=${a5}`, [
    a5,
  ]);
  check("A-9 password container before Bearer", `password: {"a":1}Bearer ${a9}`, [a9]);

  // A-7: stronger key class between original and shown key (object redactor + JSON text).
  const a7 = synth("R20A7");
  const a7ObjIn = { [JSON.stringify({ access_key: "alpha" })]: a7 };
  const a7ObjOut = redactCosmosSecretObject(a7ObjIn);
  assert.equal(
    JSON.stringify(a7ObjOut).includes(a7),
    false,
    `A-7 obj leaked: ${JSON.stringify(a7ObjOut)}`,
  );
  assert.deepEqual(redactCosmosSecretObject(a7ObjOut), a7ObjOut, "A-7 obj non-idempotent");
  check("A-7 JSON text embedded access_key key", JSON.stringify(a7ObjIn), [a7], {
    validJson: true,
  });
  check("A-7 \\bearer X\\\\tokens: 5", `{"\\bearer X\\\\tokens": 5}`, [], { validJson: true });

  // A-8: loose marker followed by trailing secret.
  const a8_1 = synth("R20A81");
  const a8_2 = synth("R20A82");
  check(
    "A-8 broken pair value [REDACTED] secret",
    `{ BROKEN, "name": "DB_PASSWORD", "value": [REDACTED] ${a8_1} }`,
    [a8_1],
  );
  check(
    "A-8 broken \\u0070assword marker secret",
    `{ BROKEN, "\\u0070assword": "[REDACTED]" ${a8_2} }`,
    [a8_2],
  );

  // A-11: truncated quoted JSON with value field.
  const a11 = synth("R20A11");
  check("A-11 truncated quoted JSON value", `INFO "{\n "value": "${a11}",\n `, [a11], {
    onlyTruncated: true,
  });

  // fuzz-v3: split control escape + Unicode invisible escape in same JSON key.
  const f1 = synth("R20F1");
  const f2 = synth("R20F2");
  const f3 = synth("R20F3");
  const f4 = synth("R20F4");
  check("fuzz-v3 key \\beare\\u200br", `{"\\beare\\u200br":"${f1}"}`, [f1], { validJson: true });
  check("fuzz-v3 key \\routin\\u200bg_key", `{"\\routin\\u200bg_key":"${f2}"}`, [f2], {
    validJson: true,
  });
  check("fuzz-v3 key \\toke\\u200bn", `{"\\toke\\u200bn":"${f3}"}`, [f3], { validJson: true });
  check(
    "fuzz-v3 nested key \\beare\\u200br",
    JSON.stringify({ k: `{"\\beare\\u200br":"${f4}"}` }),
    [f4],
    { validJson: true },
  );
});
