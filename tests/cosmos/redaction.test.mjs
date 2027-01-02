import assert from "node:assert/strict";
import { test } from "node:test";
import * as redaction from "../../cosmos/redaction.ts";
import {
  UNTRUSTED_EVENT_FOOTER,
  UNTRUSTED_EVENT_HEADER,
  UNTRUSTED_KB_PREVIEW_FOOTER,
  UNTRUSTED_KB_PREVIEW_HEADER,
  UNTRUSTED_SKILL_FOOTER,
  UNTRUSTED_SKILL_HEADER,
  UNTRUSTED_TRANSCRIPT_FOOTER,
  UNTRUSTED_TRANSCRIPT_HEADER,
  UNTRUSTED_TRIGGER_FOOTER,
  UNTRUSTED_TRIGGER_HEADER,
  UNTRUSTED_VFS_COMMENTS_FOOTER,
  UNTRUSTED_VFS_COMMENTS_HEADER,
  UNTRUSTED_VFS_TEXT_FOOTER,
  UNTRUSTED_VFS_TEXT_HEADER,
  formatSessionTranscript,
  formatUntrustedCardLines,
  formatUntrustedEventPayload,
  formatUntrustedKbPreview,
  formatUntrustedSkillFiles,
  formatUntrustedTriggerConfig,
  formatUntrustedVfsComments,
  formatUntrustedVfsText,
} from "../../cosmos/format.ts";

const {
  CONTROL_CHAR_RE,
  MAX_ERROR_SNIPPET_CHARS,
  MAX_REDACT_DEPTH,
  REDACTED_SECRET_KEYS,
  REDACTED_VALUE,
  REDACTION_MARKER_RE,
  SINGLE_LINE_DISALLOWED_RE,
  canonicalizeKey,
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
} = redaction;

const j = (...parts) => parts.join("");
const b64u = (obj) => Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
const rep = (ch, n) => ch.repeat(n);

// Runtime-assembled synthetic tokens for every Section 3.4 family (no literal keys in source).
const TOKEN_FAMILIES = [
  ["github-classic", j("ghp", "_", rep("a", 36))],
  ["github-oauth", j("gho", "_", rep("b", 36))],
  ["github-user", j("ghu", "_", rep("c", 36))],
  ["github-server", j("ghs", "_", rep("d", 36))],
  ["github-refresh", j("ghr", "_", rep("e", 36))],
  ["github-fine-grained", j("github", "_pat_", rep("A", 40), "_", rep("z", 41))],
  ["gitlab-pat", j("glpat", "-", rep("x", 22), ".", rep("a", 9))],
  ["gitlab-runner-routable", j("glrt", "-t1_", rep("y", 22))],
  ["gitlab-legacy-rrt", j("GR1348941", rep("z", 22))],
  ["openai-proj", j("sk", "-proj-", rep("a", 42))],
  ["openai-svcacct", j("sk", "-svcacct-", rep("b", 42))],
  ["openai-admin", j("sk", "-admin-", rep("c", 42))],
  ["openai-legacy", j("sk", "-", rep("A", 20), "T3BlbkFJ", rep("B", 20))],
  ["anthropic-api", j("sk", "-ant-api03-", rep("a", 82))],
  ["anthropic-admin", j("sk", "-ant-admin01-", rep("b", 82))],
  ["anthropic-oauth", j("sk", "-ant-oat01-", rep("c", 82))],
  ["aws-access-key-id", j("AKIA", rep("A", 16))],
  ["aws-temp-key-id", j("ASIA", rep("B", 16))],
  ["google-api-key", j("AIza", rep("a", 35))],
  ["google-oauth-secret", j("GOCSPX", "-", rep("a", 30))],
  ["slack-bot", j("xoxb", "-", "1234567890", "-", rep("a", 12))],
  ["slack-xoxe", j("xoxe.xoxp", "-", "1234567890", "-", rep("b", 12))],
  ["slack-app", j("xapp", "-1-A12345-987654321-", rep("c", 20))],
  ["stripe-secret", j("sk", "_live_", rep("a", 24))],
  ["stripe-restricted", j("rk", "_test_", rep("b", 24))],
  ["npm-token", j("npm", "_", rep("a", 36))],
  ["pypi-token", j("pypi", "-AgEIcHlwaS5vcmc", rep("a", 52))],
  ["huggingface", j("hf", "_", rep("a", 34))],
  ["sendgrid", j("SG", ".", rep("a", 22), ".", rep("b", 41), "==")],
  ["supabase-pat", j("sbp", "_", rep("a", 40))],
  ["digitalocean-pat", j("dop", "_v1_", rep("b", 64))],
  ["age-secret-key", j("AGE", "-SECRET-KEY-1", rep("Q", 58))],
  ["doorking-api", j("dks", "_", rep("a", 64))],
  ["doorking-mcp", j("dkm", "_", rep("b", 64))],
  ["doorking-session", j("dkg", "_", rep("c", 12), "_", rep("d", 43))],
  ["doorking-refresh-short", j("dkr", "_", rep("e", 64))],
  ["doorking-refresh-long", j("dkr", "_", rep("f", 16), "_", rep("a", 64), "_", rep("b", 64))],
];

test("exports: all 21 public symbols exist and behave as specified", () => {
  const expected = [
    "MAX_REDACT_DEPTH",
    "MAX_ERROR_SNIPPET_CHARS",
    "REDACTED_VALUE",
    "REDACTION_MARKER_RE",
    "CONTROL_CHAR_RE",
    "SINGLE_LINE_DISALLOWED_RE",
    "REDACTED_SECRET_KEYS",
    "sliceSafeUtf16",
    "hasDisallowedDisplayNameChars",
    "stripControlChars",
    "sanitizeForDisplay",
    "canonicalizeKey",
    "canonicalizeSecurityKey",
    "isSecretLikeKey",
    "isRedactedOutputKey",
    "isPlainObject",
    "redactCosmosSecretObject",
    "redactSecretLeaves",
    "sanitizeErrorSnippet",
    "sanitizeCosmosErrorMessage",
    "scrubSecretStrings",
  ];
  assert.equal(expected.length, 21);
  for (const name of expected) {
    assert.ok(name in redaction, `missing export ${name}`);
  }
  assert.equal(MAX_REDACT_DEPTH, 32);
  assert.equal(MAX_ERROR_SNIPPET_CHARS, 300);
  assert.equal(REDACTED_VALUE, "[REDACTED]");
  assert.equal(REDACTION_MARKER_RE.test("[REDACTED_SECRET]"), true);
  assert.equal(REDACTION_MARKER_RE.test("[REDACTED_JWT]"), true);
  assert.equal(REDACTION_MARKER_RE.test("[REDACTED_HEADER]"), true);
  assert.equal(CONTROL_CHAR_RE.test("\x07"), true);
  assert.equal(SINGLE_LINE_DISALLOWED_RE.test("\u200B"), true);
  assert.equal(REDACTED_SECRET_KEYS.installtoken, true);
  assert.equal(REDACTED_SECRET_KEYS.certificatepem, true);
  assert.equal(REDACTED_SECRET_KEYS.jwksjson, true);
  assert.equal("serviceaccount" in REDACTED_SECRET_KEYS, false);
  assert.equal(sliceSafeUtf16("a😀b", 2), "a");
  assert.equal(hasDisallowedDisplayNameChars("ok\u200Bname"), true);
  assert.equal(hasDisallowedDisplayNameChars("😀"), false);
  assert.equal(stripControlChars("a\x1b[31mb\x07c"), "abc");
  assert.equal(sanitizeForDisplay("a\u200B\u2028b"), "ab");
  assert.equal(canonicalizeKey("API_Key-1"), "apikey1");
  assert.equal(canonicalizeSecurityKey("api_\u200Bkey"), "apikey");
  assert.equal(isSecretLikeKey("client_secret"), true);
  assert.equal(isSecretLikeKey("path"), false);
  assert.equal(isRedactedOutputKey("webhook_id"), true);
  assert.equal(isRedactedOutputKey("status"), false);
  assert.equal(isPlainObject({}), true);
  assert.equal(isPlainObject(Object.create(null)), true);
  assert.equal(isPlainObject([]), false);
  assert.equal(isPlainObject(new Date()), false);
  assert.equal(sanitizeCosmosErrorMessage(new Error("")), "Unknown Cosmos error.");
});

test("token families: exact output at plain, escaped, percent-encoded, and removed-character boundaries", () => {
  const S = "[REDACTED_SECRET]";
  for (const [label, tok] of TOKEN_FAMILIES) {
    for (const [input, expected] of [
      [`found ${tok} here`, `found ${S} here`],
      [`line\\n${tok}"`, `line\\n${S}"`],
      [`line\\u000a${tok}`, `line\\u000a${S}`],
      [`line%0a${tok}`, `line%0a${S}`],
      [`done\r${tok}`, `done${S}`],
      [`token\x1b[32m${tok}\x1b[0mdone`, `token${S}`],
      [`abc\0${tok}`, `abc${S}`],
    ]) {
      assert.equal(scrubSecretStrings(input), expected, `${label}: ${JSON.stringify(input)}`);
    }
    // Out of scope: glued to a plain letter. xoxe has an inner "." boundary, so its tail still matches.
    const glued = label === "slack-xoxe" ? `abcxoxe.${S}` : `abc${tok}`;
    assert.equal(scrubSecretStrings(`abc${tok}`), glued, `${label}: glued`);
  }
});

test("negative controls: benign IDs, URIs, UUIDs, git SHAs, and tool IDs stay visible", () => {
  const controls = [
    "sk-1",
    "sk-new",
    "sk-existing-99",
    "cosmos://skills/sk-1",
    "550e8400-e29b-41d4-a716-446655440000",
    "83d9cd684c876f2a90123456789abcdef0123456",
    "toolu_0123456789abcdef01234567",
    "call_0123456789abcdef01234567",
  ];
  for (const item of controls) {
    assert.equal(scrubSecretStrings(item), item, `over-redacted benign control ${item}`);
  }
});

test("JWT: non-eyJ second segment, escaped-newline, and truncatedTail EOF-clipped JWT", () => {
  const hdr = b64u({ alg: "HS256", typ: "JWT" });
  const nonEyjPayload = Buffer.from("user=synth-123456", "utf8").toString("base64url");
  assert.equal(nonEyjPayload.startsWith("eyJ"), false);
  const jwt = j(hdr, ".", nonEyjPayload, ".", "sig12345");

  assert.equal(scrubSecretStrings(`tok=${jwt}`), "tok=[REDACTED_JWT]");
  assert.equal(scrubSecretStrings(`msg\\n${jwt}`), "msg\\n[REDACTED_JWT]");
  assert.equal(scrubSecretStrings(`msg%0a${jwt}`), "msg%0a[REDACTED_JWT]");
  assert.equal(scrubSecretStrings(`abc${jwt}`), `abc${jwt}`);

  const clipped = j(hdr, ".", nonEyjPayload.slice(0, 12));
  assert.equal(scrubSecretStrings(clipped, { truncatedTail: true }), "[REDACTED_JWT]");
  assert.equal(scrubSecretStrings(clipped, { truncatedTail: false }), clipped);
});

test("URL userinfo, git@ SSH exemption, and truncatedTail unclosed authority", () => {
  const pass = j("SYNTH", "_URLPASS_42");
  const out = scrubSecretStrings(`https://alice:${pass}@example.test/api`);
  assert.equal(out, "https://[REDACTED_SECRET]@example.test/api");

  const multiAt = scrubSecretStrings(`https://alice:p@${pass}@example.test/api`);
  assert.equal(multiAt.includes(pass), false);

  const sshGit = "ssh://git@example.test/org/repo.git";
  assert.equal(scrubSecretStrings(sshGit), sshGit);
  const scpGit = "git@example.test:org/repo.git";
  assert.equal(scrubSecretStrings(scpGit), scpGit);

  const cutUrl = scrubSecretStrings(`https://alice:${pass}`, { truncatedTail: true });
  assert.equal(cutUrl, "https://[REDACTED_SECRET]");
});

test("PEM private keys: complete block and unclosed truncated block", () => {
  const body = j("MIIE", rep("A", 40));
  const pem = j(
    "-----BEGIN ",
    "RSA PRIVATE KEY-----\n",
    body,
    "\n-----END ",
    "RSA PRIVATE KEY-----",
  );
  assert.equal(scrubSecretStrings(`k=${pem} ok`), "k=[REDACTED_SECRET] ok");

  const unclosed = `prefix -----BEGIN RSA PRIVATE KEY-----\n${body} trailing`;
  const out = scrubSecretStrings(unclosed);
  assert.equal(out.includes(body), false);
  assert.equal(out.includes("trailing"), false);
  assert.equal(out, "prefix [REDACTED_SECRET]");

  const cert = "-----BEGIN CERTIFICATE-----\nPUBLICDATA\n-----END CERTIFICATE-----";
  assert.equal(scrubSecretStrings(cert), "[REDACTED_SECRET]");
});

test("object helpers redact sibling name/key+value objects and preserve non-secret keys", () => {
  const sec = j("SYNTH", "_OBJ_99");
  for (const fn of [redactCosmosSecretObject, redactSecretLeaves]) {
    const r1 = fn({ name: "API_TOKEN", value: sec, safe: "ok" });
    assert.equal(r1.value, REDACTED_VALUE);
    assert.equal(r1.safe, "ok");
    const r2 = fn({ key: "SECRET", value: sec, count: 1 });
    assert.equal(r2.value, REDACTED_VALUE);
    assert.equal(r2.count, 1);
  }
  const pred = redactCosmosSecretObject({ hasToken: true, max_tokens: 4096, apiKey: sec });
  assert.equal(pred.hasToken, true);
  assert.equal(pred.max_tokens, 4096);
  assert.equal(pred.apiKey, REDACTED_VALUE);
});

test("labelled values hide to a clean quote, a clean bracket, or the whole line, never to a guess", () => {
  const s = j("SYNTH", "_LBL_99");
  const gh = TOKEN_FAMILIES[0][1];
  const jwt = j(b64u({ alg: "HS256" }), ".", b64u({ sub: "synth-user" }), ".", "sig12345");
  const H = "[REDACTED_HEADER]";
  const R = "[REDACTED_SECRET]";
  const next = "\nok: 1";
  const rows = [
    [`Authorization: Basic ${s}${next}`, `Authorization: ${H}${next}`],
    [`Cookie: ${jwt}; sid=${s}${next}`, `Cookie: ${H}${next}`],
    [`Cookie: "a"=1; sid=${s}${next}`, `Cookie: ${H}${next}`],
    [`Authorization: Bearer ${jwt}${next}`, `Authorization: ${H}${next}`],
    [`Authorization: Basic a\r\n\t${s}${next}`, `Authorization: ${H}${next}`],
    [`X-Api-Key: ${gh}.${s}${next}`, `X-Api-Key: ${H}${next}`],
    [`X-Forwarded-Authorization: Basic ${s}${next}`, `X-Forwarded-Authorization: ${H}${next}`],
    [`HTTP_AUTHORIZATION=Basic ${s}${next}`, `HTTP_AUTHORIZATION=${H}${next}`],
    [`{"h":"a\\nAuthorization: Basic ${s}"}`, `{"h":"a\\nAuthorization: ${H}`],
    [`password=[REDACTED]${s}${next}`, `password=${R}${next}`],
    [`api_key=${gh}:${s} x${next}`, `api_key=${R}${next}`],
    [`token: ${jwt}; b=${s}${next}`, `token: ${R}${next}`],
    [`password=abc]${s} x${next}`, `password=${R}${next}`],
    [`password="abc"+${s}${next}`, `password=${R}${next}`],
    [`password: abc\n  ${s}${next}`, `password: ${R}${next}`],
    [`password: |\n  a\n\n  ${s}${next}`, `password: ${R}${next}`],
    [`password: "a\n${s}"${next}`, `password: "${R}"${next}`],
    [`password: "${s}\nhidden`, `password: ${R}`],
    [`api_key=a cert_token="a\n${s}"${next}`, `api_key=${R}${next}`],
    [`"password"\n: "${s}"${next}`, `"password"\n: "${R}"${next}`],
    [`{"api_key":"${s}\\"x","ok":1}`, `{"api_key":"${R}","ok":1}`],
    [`{\\"api_key\\":\\"${s}\\",\\"ok\\":1}`, `{\\"api_key\\":\\"${R}\\",\\"ok\\":1}`],
    [`{"api_key":{"a":"${s}"},"ok":1}`, `{"api_key":"${R}","ok":1}`],
    [`{"token":12345,"ok":1}`, `{"token":"${R}","ok":1}`],
    [`{"pat":"${s}","api key":"${s}"}`, `{"pat":"${R}","api key":"${R}"}`],
    [
      JSON.stringify({ name: "API_TOKEN", type: "x", value: s }),
      `{"name":"API_TOKEN","type":"x","value":"${R}"}`,
    ],
    [`{"value":"value","name":"API_TOKEN"}`, `{"value":"${R}","name":"API_TOKEN"}`],
    [`- name: API_TOKEN\n  value: ${s}${next}`, `- name: API_TOKEN\n  value: ${R}${next}`],
    [`Bearer ${s})x ok`, "Bearer [REDACTED] ok"],
    [`Bearer Bearer ${s}`, "Bearer Bearer [REDACTED]"],
    [`Bearer ${gh}:${s} ok`, "Bearer [REDACTED] ok"],
    [`Be\u200Barer\u200B${s}`, "Bearer [REDACTED]"],
  ];
  for (const [input, expected] of rows) {
    const out = scrubSecretStrings(input);
    assert.equal(out, expected, JSON.stringify(input));
    assert.equal(scrubSecretStrings(out), out, `not idempotent: ${JSON.stringify(input)}`);
  }
  const pretty = scrubSecretStrings(
    JSON.stringify({ env: [{ name: "API_TOKEN", value: s }] }, null, 2),
  );
  assert.equal(pretty.includes(s), false);
  for (const clipped of [`{"value":"${s}","na`, `{"value":"${s}","password":"${s}`]) {
    assert.equal(scrubSecretStrings(clipped, { truncatedTail: true }).includes(s), false, clipped);
  }
  const snippet = sanitizeErrorSnippet(`done\r${jwt} Cookie: ${jwt}; sid=${s}`);
  assert.equal(snippet, `done[REDACTED_JWT] Cookie: ${H}`);
});

test("ordinary paths, code, counts, and types stay visible", () => {
  for (const text of [
    "at scrub (/tmp/tokenizer.ts:42:7)",
    "const tokenCount = tokens.length;\nrender();",
    "const tokens = lexer.run(src);",
    "tokens_used=87 elapsed=7ms",
    "input tokens: 1,234 max_tokens=4096 token_count=42",
    "oauth_provider=github oauth://example.test/cb",
    "function login(user: string, password: string) {}",
    "hasToken=true secrets=0",
    '{"usage":{"input_tokens":5,"output_tokens":9}}',
    '{"value":"visible","name":"size"}',
  ]) {
    assert.equal(scrubSecretStrings(text), text);
  }
});

test("URL passwords: punctuation, lists, and JSON-escaped slashes", () => {
  const s = j("SYNTH", "_URL_7");
  const R = "[REDACTED_SECRET]";
  for (const [input, expected] of [
    [`https://u:a)${s}@h.test/x`, `https://${R}@h.test/x`],
    [`https://u:a'#${s}@h.test/x`, `https://${R}@h.test/x`],
    [`https://a.test,https://u:${s}@b.test/x`, `https://a.test,https://${R}@b.test/x`],
    [`https:\\/\\/u:${s}@h.test`, `https:\\/\\/${R}@h.test`],
  ]) {
    assert.equal(scrubSecretStrings(input), expected);
  }
});

test("ANSI and ZWSP-split tokens/Bearer are scrubbed before scanning", () => {
  const gh = j("ghp", "_", rep("a", 10), "\u200B", rep("b", 26));
  assert.equal(scrubSecretStrings(gh), "[REDACTED_SECRET]");
  const ansi = j("ghp", "_", rep("a", 10), "\x1b[31m", rep("b", 26));
  assert.equal(scrubSecretStrings(ansi), "[REDACTED_SECRET]");
  const zwspBearer = j("Bearer", "\u200B", "SYNTH_BRR_ZWSP");
  assert.equal(scrubSecretStrings(zwspBearer), "Bearer [REDACTED]");
  const snippet = sanitizeErrorSnippet(j("fail ", "SYNTH_LIT_TOK"), "SYNTH_LIT_TOK");
  assert.equal(snippet, "fail [REDACTED]");
});

test("idempotency and __proto__ prototype safety", () => {
  const hdr = b64u({ alg: "HS256", typ: "JWT" });
  const jwt = j(hdr, ".", "payload12345", ".", "sig12345");
  const samples = [
    `Authorization: Bearer ${jwt}\nHost: example.test`,
    `{"api_key":"synth-secret","name":"API_TOKEN","value":"synth-val"}`,
    `{"name":"API_TOKEN","value":"synth-val"}`,
    `https://user:pass@example.test/path`,
    `ghp_${rep("a", 36)}`,
    `password: "${j("a", "\\", "b")}" trail`,
  ];
  for (const s of samples) {
    const once = scrubSecretStrings(s);
    const twice = scrubSecretStrings(once);
    assert.equal(twice, once, `not idempotent on ${s}: ${once} -> ${twice}`);
  }
  const polluted = JSON.parse('{"__proto__":{"polluted":true},"api_key":"secret"}');
  const clean = redactCosmosSecretObject(polluted);
  assert.equal({}.polluted, undefined);
  assert.equal(Object.hasOwn(clean, "__proto__"), true);
  assert.equal(clean.api_key, REDACTED_VALUE);
});

test("scrubbing is linear on adversarial and coloured input, and survives one 8 MB token", () => {
  const best = (text) => {
    let ms = Infinity;
    for (let i = 0; i < 3; i += 1) {
      const t0 = performance.now();
      scrubSecretStrings(text, { truncatedTail: true });
      ms = Math.min(ms, performance.now() - t0);
    }
    return ms;
  };
  for (const unit of [
    "2026-01-01 info \x1b[32mok\x1b[0m request done\n",
    "word\x1b[0m ",
    "\x1b]0;abc",
    "a\u200B",
    "eyJ",
    '"',
    "\\",
    '"token":"a",',
    'token="a"b ',
    "token=a\n",
    "token: a\n\n\n",
    "Bearer ",
    "://a@",
    "-----BEGIN ",
  ]) {
    const small = best(unit.repeat(Math.ceil(131_072 / unit.length)));
    const large = best(unit.repeat(Math.ceil(1_048_576 / unit.length)));
    // 8x the input: linear is 8x, quadratic is 64x. The constant absorbs timer noise.
    assert.ok(large < small * 24 + 50, `${JSON.stringify(unit)}: ${small} ms -> ${large} ms`);
  }
  const huge = "a".repeat(8 * 1_048_576);
  assert.equal(scrubSecretStrings(j("glpat", "-", huge)), "[REDACTED_SECRET]");
  assert.doesNotThrow(() => scrubSecretStrings(`eyJ${huge}`));
});

test("framing survival: unclosed trailing secret never eats UNTRUSTED_* header or footer", () => {
  const secret = j("SYNTH", "_UNCLOSED_BOUNDARY_99");
  const unclosed = `ok line\npassword: "${secret}`;
  const count = (text, needle) => text.split(needle).length - 1;
  const rows = [
    [
      "transcript",
      formatSessionTranscript(
        redactSecretLeaves([
          {
            id: "m1",
            role: "assistant",
            text: unclosed,
            blocks: [{ kind: "text", text: unclosed }],
          },
        ]),
      ).formatted,
      UNTRUSTED_TRANSCRIPT_HEADER,
      UNTRUSTED_TRANSCRIPT_FOOTER,
    ],
    [
      "skill",
      formatUntrustedSkillFiles(redactSecretLeaves([{ path: "a.md", content: unclosed }])),
      UNTRUSTED_SKILL_HEADER,
      UNTRUSTED_SKILL_FOOTER,
    ],
    [
      "event",
      formatUntrustedEventPayload(JSON.stringify({ password: secret, note: unclosed })),
      UNTRUSTED_EVENT_HEADER,
      UNTRUSTED_EVENT_FOOTER,
    ],
    [
      "trigger",
      formatUntrustedTriggerConfig({ password: secret, note: unclosed }),
      UNTRUSTED_TRIGGER_HEADER,
      UNTRUSTED_TRIGGER_FOOTER,
    ],
    [
      "vfs-text",
      formatUntrustedVfsText(Buffer.from(unclosed, "utf8"), {
        path: "a.txt",
        redactSecrets: true,
      }).text,
      UNTRUSTED_VFS_TEXT_HEADER,
      UNTRUSTED_VFS_TEXT_FOOTER,
    ],
    [
      "vfs-comment",
      formatUntrustedVfsComments(redactSecretLeaves([{ kind: "comment", body: unclosed }])),
      UNTRUSTED_VFS_COMMENTS_HEADER,
      UNTRUSTED_VFS_COMMENTS_FOOTER,
    ],
    [
      "kb-preview",
      formatUntrustedKbPreview(
        redactSecretLeaves({
          version: "v1",
          nonDeletedCount: 1,
          totalBytes: 10,
          files: [{ path: unclosed, deleted: false, sizeBytes: 10 }],
        }),
      ).text,
      UNTRUSTED_KB_PREVIEW_HEADER,
      UNTRUSTED_KB_PREVIEW_FOOTER,
    ],
  ];
  for (const [kind, rendered, header, footer] of rows) {
    assert.equal(rendered.includes(secret), false, `${kind}: leaked unclosed secret`);
    assert.equal(count(rendered, header), 1, `${kind}: expected exactly 1 header`);
    assert.equal(count(rendered, footer), 1, `${kind}: expected exactly 1 footer`);
  }
  // Inspector card framing appends framed body after metadata lines; unclosed metadata cannot eat framed footer.
  const card = [
    ...formatUntrustedCardLines(UNTRUSTED_VFS_TEXT_HEADER, [unclosed]),
    formatUntrustedVfsText(Buffer.from(unclosed, "utf8"), {
      path: "b.txt",
      redactSecrets: true,
    }).text,
  ].join("\n");
  assert.equal(card.includes(secret), false, "card: leaked unclosed secret");
  assert.equal(count(card, UNTRUSTED_VFS_TEXT_FOOTER), 1, "card: expected exactly 1 footer");
});

test("escaped whitespace and control characters inside JSON act like the real ones at any depth", () => {
  const s = j("SYNTH", "_ESC_5");
  const R = "[REDACTED_SECRET]";
  for (const [text, expected] of [
    [`api_key\t=\t${s}`, `api_key\t=\t${R}`],
    [`password\t: ${s}`, `password\t: ${R}`],
    [`api_key\n: ["${s}"]`, `api_key\n: "${R}"`],
    [`\x1b[32mapi_key\x1b[0m: ${s}`, `api_key: ${R}`],
    [`Bearer\r\n ${s}`, "Bearer\n [REDACTED]"],
    [`pa\rssword=${s}`, `password=${R}`],
    [`api_key\t=\t${s}\n`, `api_key\t=\t${R}\n`],
  ]) {
    let input = text;
    let output = expected;
    for (let depth = 1; depth <= 3; depth += 1) {
      input = JSON.stringify({ t: input });
      output = JSON.stringify({ t: output });
      const out = scrubSecretStrings(input);
      if (text.endsWith("\n")) assert.equal(out.includes(s), false, `depth ${depth}: ${input}`);
      else assert.equal(out, output, `depth ${depth}: ${input}`);
      assert.equal(scrubSecretStrings(out), out, `not idempotent at depth ${depth}`);
    }
  }
  const clipped = JSON.stringify({ t: `api_key\t=\t${s}` }).slice(0, -2);
  assert.equal(scrubSecretStrings(clipped, { truncatedTail: true }).includes(s), false);
  for (const text of [
    "C:\\new\\token",
    '{"p":"C:\\new\\token\\readme.txt"}',
    '{"p":"C:\\\\new\\\\token\\\\bin","ok":1}',
    '{"log":"\\u001b[32mok\\u001b[0m\\tdone\\r\\n","n":1}',
  ]) {
    assert.equal(scrubSecretStrings(text), text);
  }
});

test("labels with repeated operators, level continuation lines, and angle brackets in Bearer", () => {
  const s = j("SYNTH", "_OP_6");
  for (const [input, expected] of [
    [`password ==\n"${s}"\nok: 1`, 'password ==\n"[REDACTED_SECRET]"\nok: 1'],
    [`Cookie:=\na[${s}\nok: 1`, "Cookie:=\n[REDACTED_HEADER]\nok: 1"],
    [`  secret:\n  a\n  ${s}\nok: 1`, "  secret:\n  [REDACTED_SECRET]\nok: 1"],
    [`Bearer a>${s} ok`, "Bearer [REDACTED] ok"],
  ]) {
    assert.equal(scrubSecretStrings(input), expected);
  }
});

test("secret names and keys may hold spaces, punctuation, other-kind quotes, and many characters", () => {
  const s = j("SYNTH", "_NAME_8");
  const R = "[REDACTED_SECRET]";
  for (const name of [
    "API TOKEN",
    "api key",
    " private key",
    "api/key",
    "api:key",
    "$API_TOKEN",
    "clé_token",
    "password (user's)",
    `${rep("a", 130)}_TOKEN`,
    `${rep("a", 72)}tokenHint`,
  ]) {
    for (const obj of [
      { name, value: s, ok: 1 },
      { value: s, key: name, ok: 1 },
      { [name]: s, ok: 1 },
    ]) {
      const input = JSON.stringify(obj);
      assert.equal(scrubSecretStrings(input), input.replace(s, R), input);
      const wrapped = JSON.stringify({ log: input });
      assert.equal(scrubSecretStrings(wrapped).includes(s), false, wrapped);
    }
  }
  assert.equal(
    scrubSecretStrings(`- name: /prod/db/password\n  value: ${s}\nok: 1`),
    `- name: /prod/db/password\n  value: ${R}\nok: 1`,
  );
  const repr = `'{"password (user\\'s)": "${s}", "ok": 1}'`;
  assert.equal(scrubSecretStrings(repr), repr.replace(s, R));
});

test("numbers under secret keys keep the JSON valid, and trailing text is hidden with them", () => {
  const R = "[REDACTED_SECRET]";
  for (const [input, expected] of [
    ['{"token":123, "ok":1}', `{"token":"${R}", "ok":1}`],
    ['{"token":-1.5e3,"ok":1}', `{"token":"${R}","ok":1}`],
    ['{\n  "token": 123,\n  "ok": 1\n}', `{\n  "token": "${R}",\n  "ok": 1\n}`],
    ['{"name":"API_TOKEN","value":123, "ok":1}', `{"name":"API_TOKEN","value":"${R}", "ok":1}`],
    ['{"password": 2024 SYNTH_NUM_9}', `{"password": ${R}`],
  ]) {
    const out = scrubSecretStrings(input);
    assert.equal(out, expected);
    assert.equal(scrubSecretStrings(out), out);
  }
});

test("escaped quotes in single-quoted wrappers, a second @ after git@, and crafted escape chains", () => {
  const s = j("SYNTH", "_WRAP_3");
  const repr = `'{"password": "a\\\\",${s}", "ok": 1}'`;
  assert.equal(scrubSecretStrings(repr), `'{"password": "[REDACTED_SECRET]", "ok": 1}'`);
  assert.equal(scrubSecretStrings(`https://git@${s}@h.test/`), "https://[REDACTED_SECRET]@h.test/");
  assert.equal(scrubSecretStrings("ssh://git@h.test/o/r.git"), "ssh://git@h.test/o/r.git");

  let chain = '"';
  for (let i = 0; i < 200; i += 1) chain += `\\${rep("u005c", i)}u0022`;
  for (const text of [`Bearer ${rep("\\", 1_048_576)}`, `${chain}${rep("x", 1_048_576)}`]) {
    const t0 = performance.now();
    scrubSecretStrings(text);
    const ms = performance.now() - t0;
    assert.ok(ms < 2_000, `${JSON.stringify(text.slice(0, 20))}: ${ms} ms`);
  }
  let nested = `api_key\t=\t${s}`;
  for (let depth = 0; depth < 12; depth += 1) nested = JSON.stringify(nested);
  assert.equal(scrubSecretStrings(nested).includes(s), false);
});
