import assert from "node:assert/strict";
import test from "node:test";
import {
  COSMOS_LINK_SCHEME,
  createCosmosLinkActivateHandler,
  parseCosmosLinkUrl,
} from "../../cosmos/ux.ts";

const ID_TARGET_CASES = [
  ["session", "sessions", "agent-synth-1", "inspectSession"],
  ["expert", "experts", "expert-synth-1", "inspectExpert"],
  ["skill", "skills", "skill-synth-1", "inspectSkill"],
  ["trigger", "triggers", "trig-synth-1", "inspectEventSource"],
  ["workflow", "workflows", "wf-synth-1", "inspectWorkflow"],
  ["webhook", "webhooks", "wh-synth-1", "inspectWebhook"],
  ["project", "projects", "proj-synth-1", "inspectProject"],
  ["group", "groups", "grp-synth-1", "inspectGroup"],
  ["network", "networks", "net-synth-1", "inspectNetwork"],
  ["env", "envs", "env-synth-1", "inspectEnvironment"],
];

function createRecordingInspectors() {
  const calls = [];
  const inspectors = Object.fromEntries(
    ID_TARGET_CASES.map(([kind, , , inspector]) => [
      inspector,
      async (id) => {
        calls.push([kind, id]);
      },
    ]),
  );
  inspectors.inspectVfsFile = async (target) => {
    calls.push(["vfs", target]);
  };
  return { calls, inspectors };
}

test("parseCosmosLinkUrl maps all 11 single-resource targets for both cosmos: and cosmos://", () => {
  for (const [kind, collection, id] of ID_TARGET_CASES) {
    const expected = { kind, id };
    assert.deepEqual(parseCosmosLinkUrl(`cosmos:${kind}/${id}`), expected);
    assert.deepEqual(parseCosmosLinkUrl(`cosmos://${collection}/${id}`), expected);
  }

  assert.deepEqual(parseCosmosLinkUrl("cosmos:vfs/user/-/docs/guide.md"), {
    kind: "vfs",
    scope: "user",
    path: "docs/guide.md",
  });
  assert.deepEqual(parseCosmosLinkUrl("cosmos://vfs/user/docs/guide.md"), {
    kind: "vfs",
    scope: "user",
    path: "docs/guide.md",
  });
  assert.deepEqual(parseCosmosLinkUrl("cosmos:vfs/org/-/notes/plan.txt"), {
    kind: "vfs",
    scope: "org",
    path: "notes/plan.txt",
  });
  assert.deepEqual(parseCosmosLinkUrl("cosmos://vfs/org/notes/plan.txt"), {
    kind: "vfs",
    scope: "org",
    path: "notes/plan.txt",
  });
  assert.deepEqual(parseCosmosLinkUrl("cosmos:vfs/space/sp-synth-1/dir/file.md"), {
    kind: "vfs",
    scope: "space",
    spaceId: "sp-synth-1",
    path: "dir/file.md",
  });
  assert.deepEqual(parseCosmosLinkUrl("cosmos://vfs/space/sp-synth-1/dir/file.md"), {
    kind: "vfs",
    scope: "space",
    spaceId: "sp-synth-1",
    path: "dir/file.md",
  });
  assert.deepEqual(parseCosmosLinkUrl("COSMOS://sessions/agent-1"), {
    kind: "session",
    id: "agent-1",
  });
});

test("parseCosmosLinkUrl decodes percent-encoded VFS paths once without double decoding", () => {
  assert.deepEqual(parseCosmosLinkUrl("cosmos:vfs/user/-/docs%2Fguide%20v1.md"), {
    kind: "vfs",
    scope: "user",
    path: "docs/guide v1.md",
  });
  assert.deepEqual(parseCosmosLinkUrl("cosmos://vfs/user/docs/guide%20v1.md"), {
    kind: "vfs",
    scope: "user",
    path: "docs/guide v1.md",
  });
  assert.deepEqual(parseCosmosLinkUrl("cosmos://vfs/org/reports/q1%3Asummary.md"), {
    kind: "vfs",
    scope: "org",
    path: "reports/q1:summary.md",
  });
  assert.deepEqual(parseCosmosLinkUrl("cosmos://vfs/space/sp-1/dir/%252e%252e"), {
    kind: "vfs",
    scope: "space",
    spaceId: "sp-1",
    path: "dir/%2e%2e",
  });
  assert.deepEqual(parseCosmosLinkUrl("cosmos://vfs/user/notes/caf%C3%A9.txt"), {
    kind: "vfs",
    scope: "user",
    path: "notes/café.txt",
  });
  // Encoded slash inside a single cosmos:// segment is rejected by parseCosmosProtocolHref.
  assert.equal(parseCosmosLinkUrl("cosmos://vfs/user/docs%2Fguide.md"), null);
});

test("parseCosmosLinkUrl rejects collections, index docs, sub-resources, queries, and malformed/ENOENT URLs", () => {
  const rejected = [
    // Collections & roots
    "cosmos://",
    "cosmos:///",
    "cosmos://sessions",
    "cosmos://experts",
    "cosmos://residents",
    "cosmos://vfs",
    "cosmos://vfs/user",
    "cosmos://vfs/org",
    "cosmos://vfs/space",
    "cosmos://vfs/space/sp-1",
    "cosmos://kb",
    "cosmos://kb/docs/guide.md",
    "cosmos://skills",
    "cosmos://triggers",
    "cosmos://workflows",
    "cosmos://webhooks",
    "cosmos://envs",
    "cosmos://networks",
    "cosmos://projects",
    "cosmos://groups",
    // Index documents
    "cosmos://events",
    "cosmos://integrations",
    "cosmos://spaces",
    // Sub-resources & unsupported resource kinds
    "cosmos://sessions/agent-1/transcript",
    "cosmos://sessions/agent-1/workers",
    "cosmos://sessions/agent-1/tunnels",
    "cosmos://experts/exp-1/versions",
    "cosmos://experts/exp-1/versions/1",
    "cosmos://residents/res-1",
    "cosmos://residents/res-1/sessions",
    "cosmos://residents/res-1/versions",
    "cosmos://residents/res-1/versions/2",
    "cosmos://vfs/file/file-1",
    "cosmos://vfs/file/file-1/comments",
    "cosmos://vfs/file/file-1/versions",
    "cosmos://envs/env-1/builds",
    "cosmos://envs/env-1/versions",
    "cosmos://envs/env-1/daemons",
    "cosmos://networks/net-1/routes",
    "cosmos://networks/net-1/replicas",
    "cosmos://networks/net-1/activity",
    "cosmos://groups/grp-1/members",
    // Queries (including bare trailing '?')
    "cosmos://sessions/agent-1?limit=10",
    "cosmos://sessions/agent-1?",
    "cosmos://vfs/user/docs/a.md?version=v1",
    "cosmos://vfs/user/docs/a.md?version=v1&seq=2",
    "cosmos://vfs/user/docs/a.md?comments=true",
    "cosmos://vfs/user/docs/a.md?comments=true&pageToken=tok",
    "cosmos://sessions?limit=5",
    "cosmos://events?source=src-1",
    // Unknown collections (ENOENT from parseCosmosProtocolHref)
    "cosmos://unknown",
    "cosmos://unknown/id-1",
    "cosmos://session/agent-1",
    // Malformed URLs
    "cosmos://sessions/../etc",
    "cosmos://vfs/user/%2e%2e/secret",
    "cosmos://vfs/user/a\\b",
    "cosmos://vfs/user/a//b",
    "cosmos://vfs/user/C:foo",
    "cosmos://sessions/agent-1#frag",
    "cosmos://sessions/agent-1\n",
    "cosmos://vfs/user/a\x00b",
    "cosmos://vfs/user/a\u202eb",
    "cosmos://vfs/user/%ZZ",
    "https://example.invalid/sessions/agent-1",
  ];
  for (const url of rejected) {
    assert.equal(parseCosmosLinkUrl(url), null, `expected null for ${JSON.stringify(url)}`);
  }
});

test("createCosmosLinkActivateHandler activates cosmos:// and cosmos: links even with enableCosmosProtocol off", async () => {
  const { calls, inspectors } = createRecordingInspectors();
  const warnings = [];
  const handler = createCosmosLinkActivateHandler(inspectors);
  const tuiCtx = {
    agent: { kind: "main" },
    hasUI: true,
    mode: "tui",
    settings: { enableCosmosProtocol: false },
    ui: {
      notify: (message, level) => {
        warnings.push([level, message]);
      },
    },
  };

  for (const [kind, collection, id] of ID_TARGET_CASES) {
    await handler(
      { type: "link_activate", scheme: COSMOS_LINK_SCHEME, url: `cosmos://${collection}/${id}` },
      tuiCtx,
    );
    await handler(
      { type: "link_activate", scheme: COSMOS_LINK_SCHEME, url: `cosmos:${kind}/${id}` },
      tuiCtx,
    );
  }
  await handler(
    {
      type: "link_activate",
      scheme: COSMOS_LINK_SCHEME,
      url: "cosmos://vfs/space/sp-synth-1/docs/guide%20v1.md",
    },
    tuiCtx,
  );
  await handler(
    {
      type: "link_activate",
      scheme: COSMOS_LINK_SCHEME,
      url: "cosmos:vfs/space/sp-synth-1/docs/guide%20v1.md",
    },
    tuiCtx,
  );
  await handler(
    { type: "link_activate", scheme: COSMOS_LINK_SCHEME, url: "cosmos://sessions" },
    tuiCtx,
  );
  await handler(
    { type: "link_activate", scheme: COSMOS_LINK_SCHEME, url: "cosmos://unknown/id-1" },
    tuiCtx,
  );

  const expected = [];
  for (const [kind, , id] of ID_TARGET_CASES) {
    expected.push([kind, id], [kind, id]);
  }
  const expectedVfs = ["vfs", { scope: "space", spaceId: "sp-synth-1", path: "docs/guide v1.md" }];
  expected.push(expectedVfs, expectedVfs);

  assert.deepEqual(calls, expected);
  assert.equal(warnings.length, 2);
  assert.equal(warnings[0][0], "warning");
  assert.equal(warnings[1][0], "warning");
});
