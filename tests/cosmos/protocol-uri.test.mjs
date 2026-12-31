import assert from "node:assert/strict";
import test from "node:test";
import { CosmosProtocolError } from "../../cosmos/protocol-contract.ts";
import { COSMOS_PROTOCOL_COLLECTIONS, parseCosmosProtocolHref } from "../../cosmos/protocol-uri.ts";

function assertEinval(rawHref, description) {
  assert.throws(
    () => parseCosmosProtocolHref(rawHref),
    (err) => {
      assert.ok(err instanceof CosmosProtocolError, `${description}: expected CosmosProtocolError`);
      assert.equal(err.code, "EINVAL", `${description}: expected EINVAL, got ${err.code}`);
      assert.match(err.message, /^Invalid cosmos:\/\/ URL:/, description);
      return true;
    },
    description,
  );
}

test("COSMOS_PROTOCOL_COLLECTIONS exposes the 16 canonical top-level collections", () => {
  assert.deepEqual(COSMOS_PROTOCOL_COLLECTIONS, [
    "sessions",
    "experts",
    "residents",
    "vfs",
    "kb",
    "skills",
    "triggers",
    "events",
    "workflows",
    "webhooks",
    "integrations",
    "envs",
    "networks",
    "spaces",
    "projects",
    "groups",
  ]);
});

test("parseCosmosProtocolHref accepts every row of the canonical URI table", () => {
  const cases = [
    ["cosmos://", { kind: "root", href: "cosmos://", isDirectory: true }],
    ["COSMOS://", { kind: "root", href: "cosmos://", isDirectory: true }],
    ["cosmos:///", { kind: "root", href: "cosmos://", isDirectory: true }],
    [
      "cosmos://sessions",
      { kind: "sessions", href: "cosmos://sessions", isDirectory: true, query: {} },
    ],
    [
      "cosmos://sessions/",
      { kind: "sessions", href: "cosmos://sessions", isDirectory: true, query: {} },
    ],
    [
      "cosmos://sessions?space=sp-1&limit=25&includeArchived=true&pageToken=tok1",
      {
        kind: "sessions",
        href: "cosmos://sessions?space=sp-1&limit=25&includeArchived=true&pageToken=tok1",
        isDirectory: false,
        query: { space: "sp-1", limit: 25, includeArchived: true, pageToken: "tok1" },
      },
    ],
    [
      "cosmos://sessions?includeArchived=false",
      {
        kind: "sessions",
        href: "cosmos://sessions?includeArchived=false",
        isDirectory: false,
        query: { includeArchived: false },
      },
    ],
    [
      "cosmos://sessions/sess-1",
      {
        kind: "session",
        href: "cosmos://sessions/sess-1",
        id: "sess-1",
        isDirectory: false,
        query: {},
      },
    ],
    [
      "cosmos://sessions/sess-1?limit=10",
      {
        kind: "session",
        href: "cosmos://sessions/sess-1?limit=10",
        id: "sess-1",
        isDirectory: false,
        query: { limit: 10 },
      },
    ],
    [
      "cosmos://sessions/sess-1/transcript?limit=5",
      {
        kind: "session_transcript",
        href: "cosmos://sessions/sess-1/transcript?limit=5",
        id: "sess-1",
        isDirectory: false,
        query: { limit: 5 },
      },
    ],
    [
      "cosmos://sessions/sess-1/workers?limit=50",
      {
        kind: "session_workers",
        href: "cosmos://sessions/sess-1/workers?limit=50",
        id: "sess-1",
        isDirectory: false,
        query: { limit: 50 },
      },
    ],
    [
      "cosmos://sessions/sess-1/tunnels",
      {
        kind: "session_tunnels",
        href: "cosmos://sessions/sess-1/tunnels",
        id: "sess-1",
        isDirectory: false,
      },
    ],
    [
      "cosmos://experts",
      { kind: "experts", href: "cosmos://experts", isDirectory: true, query: {} },
    ],
    [
      "cosmos://experts?space=sp-1&pageToken=next",
      {
        kind: "experts",
        href: "cosmos://experts?space=sp-1&pageToken=next",
        isDirectory: false,
        query: { space: "sp-1", pageToken: "next" },
      },
    ],
    [
      "cosmos://experts/exp-1",
      { kind: "expert", href: "cosmos://experts/exp-1", id: "exp-1", isDirectory: false },
    ],
    [
      "cosmos://experts/exp-1/versions?limit=2",
      {
        kind: "expert_versions",
        href: "cosmos://experts/exp-1/versions?limit=2",
        id: "exp-1",
        isDirectory: false,
        query: { limit: 2 },
      },
    ],
    [
      "cosmos://experts/exp-1/versions/0",
      {
        kind: "expert_version",
        href: "cosmos://experts/exp-1/versions/0",
        id: "exp-1",
        version: 0,
        isDirectory: false,
      },
    ],
    [
      "cosmos://residents",
      { kind: "residents", href: "cosmos://residents", isDirectory: true, query: {} },
    ],
    [
      "cosmos://residents?space=sp-2",
      {
        kind: "residents",
        href: "cosmos://residents?space=sp-2",
        isDirectory: false,
        query: { space: "sp-2" },
      },
    ],
    [
      "cosmos://residents/res-1",
      { kind: "resident", href: "cosmos://residents/res-1", id: "res-1", isDirectory: false },
    ],
    [
      "cosmos://residents/res-1/sessions",
      {
        kind: "resident_sessions",
        href: "cosmos://residents/res-1/sessions",
        id: "res-1",
        isDirectory: false,
      },
    ],
    [
      "cosmos://residents/res-1/versions?limit=9007199254740991",
      {
        kind: "resident_versions",
        href: "cosmos://residents/res-1/versions?limit=9007199254740991",
        id: "res-1",
        isDirectory: false,
        query: { limit: Number.MAX_SAFE_INTEGER },
      },
    ],
    [
      "cosmos://residents/res-1/versions/42",
      {
        kind: "resident_version",
        href: "cosmos://residents/res-1/versions/42",
        id: "res-1",
        version: 42,
        isDirectory: false,
      },
    ],
    ["cosmos://vfs", { kind: "vfs_root", href: "cosmos://vfs", isDirectory: true }],
    ["cosmos://vfs/space", { kind: "vfs_spaces", href: "cosmos://vfs/space", isDirectory: true }],
    [
      "cosmos://vfs/user",
      {
        kind: "vfs_scope",
        href: "cosmos://vfs/user",
        scope: { filesystemId: "user", spaceId: "" },
        isDirectory: true,
      },
    ],
    [
      "cosmos://vfs/org/",
      {
        kind: "vfs_scope",
        href: "cosmos://vfs/org",
        scope: { filesystemId: "org", spaceId: "" },
        isDirectory: true,
      },
    ],
    [
      "cosmos://vfs/space/sp-1",
      {
        kind: "vfs_scope",
        href: "cosmos://vfs/space/sp-1",
        scope: { filesystemId: "space", spaceId: "sp-1" },
        isDirectory: true,
      },
    ],
    [
      "cosmos://vfs/user/docs/readme.md",
      {
        kind: "vfs_path",
        href: "cosmos://vfs/user/docs/readme.md",
        scope: { filesystemId: "user", spaceId: "" },
        path: "docs/readme.md",
        isDirectory: "lookup",
        query: {},
      },
    ],
    [
      "cosmos://vfs/org/notes/a%3Ab.md",
      {
        kind: "vfs_path",
        href: "cosmos://vfs/org/notes/a%3Ab.md",
        scope: { filesystemId: "org", spaceId: "" },
        path: "notes/a:b.md",
        isDirectory: "lookup",
        query: {},
      },
    ],
    [
      "cosmos://vfs/space/sp-1/a.md?version=2026-12-31T12%3A30%3A00Z&seq=2",
      {
        kind: "vfs_path",
        href: "cosmos://vfs/space/sp-1/a.md?version=2026-12-31T12%3A30%3A00Z&seq=2",
        scope: { filesystemId: "space", spaceId: "sp-1" },
        path: "a.md",
        isDirectory: false,
        query: { version: "2026-12-31T12:30:00Z", seq: 2 },
      },
    ],
    [
      "cosmos://vfs/user/a.md?version=2026-12-31T12:30:00-05:00",
      {
        kind: "vfs_path",
        href: "cosmos://vfs/user/a.md?version=2026-12-31T12%3A30%3A00-05%3A00",
        scope: { filesystemId: "user", spaceId: "" },
        path: "a.md",
        isDirectory: false,
        query: { version: "2026-12-31T12:30:00-05:00" },
      },
    ],
    [
      "cosmos://vfs/user/a.md?comments=true&pageToken=abc==",
      {
        kind: "vfs_path",
        href: "cosmos://vfs/user/a.md?comments=true&pageToken=abc%3D%3D",
        scope: { filesystemId: "user", spaceId: "" },
        path: "a.md",
        isDirectory: false,
        query: { comments: true, pageToken: "abc==" },
      },
    ],
    [
      "cosmos://vfs/file/file-1",
      { kind: "vfs_file", href: "cosmos://vfs/file/file-1", fileId: "file-1", isDirectory: false },
    ],
    [
      "cosmos://vfs/file/file-1/comments?pageToken=p1",
      {
        kind: "vfs_file_comments",
        href: "cosmos://vfs/file/file-1/comments?pageToken=p1",
        fileId: "file-1",
        isDirectory: false,
        query: { pageToken: "p1" },
      },
    ],
    [
      "cosmos://vfs/file/file-1/versions?pageToken=p2",
      {
        kind: "vfs_file_versions",
        href: "cosmos://vfs/file/file-1/versions?pageToken=p2",
        fileId: "file-1",
        isDirectory: false,
        query: { pageToken: "p2" },
      },
    ],
    ["cosmos://kb", { kind: "kb_root", href: "cosmos://kb", isDirectory: true }],
    [
      "cosmos://kb/guides/intro.md",
      {
        kind: "kb_path",
        href: "cosmos://kb/guides/intro.md",
        path: "guides/intro.md",
        isDirectory: "lookup",
      },
    ],
    ["cosmos://skills", { kind: "skills", href: "cosmos://skills", isDirectory: true, query: {} }],
    [
      "cosmos://skills?space=sp-1",
      {
        kind: "skills",
        href: "cosmos://skills?space=sp-1",
        isDirectory: false,
        query: { space: "sp-1" },
      },
    ],
    [
      "cosmos://skills/sk-1",
      { kind: "skill", href: "cosmos://skills/sk-1", id: "sk-1", isDirectory: false },
    ],
    ["cosmos://triggers", { kind: "triggers", href: "cosmos://triggers", isDirectory: true }],
    [
      "cosmos://triggers/tr-1",
      { kind: "trigger", href: "cosmos://triggers/tr-1", id: "tr-1", isDirectory: false },
    ],
    ["cosmos://events", { kind: "events", href: "cosmos://events", isDirectory: false, query: {} }],
    [
      "cosmos://events?source=src-1&limit=10&pageToken=ev-2",
      {
        kind: "events",
        href: "cosmos://events?source=src-1&limit=10&pageToken=ev-2",
        isDirectory: false,
        query: { source: "src-1", limit: 10, pageToken: "ev-2" },
      },
    ],
    ["cosmos://workflows", { kind: "workflows", href: "cosmos://workflows", isDirectory: true }],
    [
      "cosmos://workflows/wf-1",
      { kind: "workflow", href: "cosmos://workflows/wf-1", id: "wf-1", isDirectory: false },
    ],
    ["cosmos://webhooks", { kind: "webhooks", href: "cosmos://webhooks", isDirectory: true }],
    [
      "cosmos://webhooks/wh-1",
      { kind: "webhook", href: "cosmos://webhooks/wh-1", id: "wh-1", isDirectory: false },
    ],
    [
      "cosmos://integrations",
      { kind: "integrations", href: "cosmos://integrations", isDirectory: false },
    ],
    ["cosmos://envs", { kind: "envs", href: "cosmos://envs", isDirectory: true, query: {} }],
    [
      "cosmos://envs?space=sp-1",
      {
        kind: "envs",
        href: "cosmos://envs?space=sp-1",
        isDirectory: false,
        query: { space: "sp-1" },
      },
    ],
    [
      "cosmos://envs/env-1",
      { kind: "env", href: "cosmos://envs/env-1", id: "env-1", isDirectory: false },
    ],
    [
      "cosmos://envs/env-1/builds",
      { kind: "env_builds", href: "cosmos://envs/env-1/builds", id: "env-1", isDirectory: false },
    ],
    [
      "cosmos://envs/env-1/versions",
      {
        kind: "env_versions",
        href: "cosmos://envs/env-1/versions",
        id: "env-1",
        isDirectory: false,
      },
    ],
    [
      "cosmos://envs/env-1/daemons",
      { kind: "env_daemons", href: "cosmos://envs/env-1/daemons", id: "env-1", isDirectory: false },
    ],
    ["cosmos://networks", { kind: "networks", href: "cosmos://networks", isDirectory: true }],
    [
      "cosmos://networks/net-1",
      { kind: "network", href: "cosmos://networks/net-1", id: "net-1", isDirectory: false },
    ],
    [
      "cosmos://networks/net-1/routes",
      {
        kind: "network_routes",
        href: "cosmos://networks/net-1/routes",
        id: "net-1",
        isDirectory: false,
      },
    ],
    [
      "cosmos://networks/net-1/replicas",
      {
        kind: "network_replicas",
        href: "cosmos://networks/net-1/replicas",
        id: "net-1",
        isDirectory: false,
      },
    ],
    [
      "cosmos://networks/net-1/activity",
      {
        kind: "network_activity",
        href: "cosmos://networks/net-1/activity",
        id: "net-1",
        isDirectory: false,
      },
    ],
    ["cosmos://spaces", { kind: "spaces", href: "cosmos://spaces", isDirectory: false }],
    ["cosmos://projects", { kind: "projects", href: "cosmos://projects", isDirectory: true }],
    [
      "cosmos://projects/pr-1",
      { kind: "project", href: "cosmos://projects/pr-1", id: "pr-1", isDirectory: false },
    ],
    ["cosmos://groups", { kind: "groups", href: "cosmos://groups", isDirectory: true }],
    [
      "cosmos://groups/gr-1",
      { kind: "group", href: "cosmos://groups/gr-1", id: "gr-1", isDirectory: false },
    ],
    [
      "cosmos://groups/gr-1/members",
      {
        kind: "group_members",
        href: "cosmos://groups/gr-1/members",
        id: "gr-1",
        isDirectory: false,
      },
    ],
  ];

  for (const [raw, expected] of cases) {
    assert.deepEqual(parseCosmosProtocolHref(raw), expected, `Failed for ${raw}`);
  }
});

test("parseCosmosProtocolHref rejects invalid schemes, separators, fragments, escapes, and control chars", () => {
  const invalid = [
    ["", "empty string"],
    ["cosmos:sessions", "single-colon link scheme"],
    ["http://sessions", "wrong scheme"],
    ["cosmos://vfs/user/C#/x.md", "raw fragment"],
    ["cosmos://sessions#top", "trailing fragment"],
    ["cosmos://vfs/user/a\\b.md", "raw backslash"],
    ["cosmos://vfs/user/a%5Cb.md", "encoded backslash"],
    ["cosmos://vfs/user/a%2Fb.md", "encoded slash"],
    ["cosmos://vfs/user/..", "raw parent traversal"],
    ["cosmos://vfs/user/%2e%2e", "encoded parent traversal"],
    ["cosmos://vfs/user/.", "raw dot segment"],
    ["cosmos://vfs/user/%2e", "encoded dot segment"],
    ["cosmos://C:/Windows/System32", "Windows drive prefix at root"],
    ["cosmos://C%3A/Windows", "encoded Windows drive prefix at root"],
    ["cosmos://vfs/user/C:/foo.md", "Windows drive prefix in VFS path"],
    ["cosmos://kb/C%3A/foo.md", "encoded Windows drive prefix in KB path"],
    ["cosmos://sessions//sess-1", "double slash empty segment"],
    ["cosmos://sessions//", "two trailing slashes"],
    ["cosmos:////", "root with extra slashes"],
    ["cosmos://vfs/user/%ZZ", "malformed percent escape"],
    ["cosmos://sessions?limit=%E0%A4%A", "malformed UTF-8 percent escape in query"],
    ["cosmos://sessions/a\nb", "newline in URL"],
    ["cosmos://sessions/a\tb", "tab in URL"],
    ["cosmos://sessions/a\u2028b", "Unicode line separator in URL"],
    ["cosmos://sessions/%00", "encoded null control char"],
    ["cosmos://sessions/%0a", "encoded newline control char"],
    ["cosmos://sessions/\uD800", "lone high surrogate in path segment"],
    ["cosmos://events?source=\uDC00", "lone low surrogate in query value"],
    ["cosmos://unknown/..", "traversal under unknown collection"],
    ["cosmos://vfs/file", "vfs/file missing id"],
    ["cosmos://vfs/other/foo", "unknown vfs scope"],
    ["cosmos://events/ev-1", "events child segment"],
    ["cosmos://integrations/int-1", "integrations child segment"],
    ["cosmos://spaces/sp-1", "spaces child segment"],
    ["cosmos://kb/doc.md?version=1", "query on kb path"],
    ["cosmos://sessions/s1/extra", "unknown session sub-resource"],
    ["cosmos://experts/e1/versions/1/extra", "extra segment on expert version"],
    ["cosmos://envs/env-1/unknown", "unknown env sub-resource"],
    ["cosmos://networks/n1/unknown", "unknown network sub-resource"],
    ["cosmos://groups/g1/unknown", "unknown group sub-resource"],
  ];

  for (const [href, desc] of invalid) {
    assertEinval(href, desc);
  }
});

test("parseCosmosProtocolHref enforces strict query syntax, types, combinations, and size limits", () => {
  const invalid = [
    ["cosmos://sessions?", "empty query string"],
    ["cosmos://sessions?limit=5&", "trailing ampersand"],
    ["cosmos://sessions?=5", "empty query key"],
    ["cosmos://sessions?limit", "missing equals"],
    ["cosmos://sessions?unknown=1", "unknown query key"],
    ["cosmos://sessions?limit=1&limit=2", "duplicate query key"],
    ["cosmos://sessions?space=", "empty space value"],
    ["cosmos://sessions?limit=0", "zero limit"],
    ["cosmos://sessions?limit=-1", "negative limit"],
    ["cosmos://sessions?limit=01", "leading-zero limit"],
    ["cosmos://sessions?limit=1.5", "fractional limit"],
    ["cosmos://sessions?limit=9007199254740992", "unsafe integer limit"],
    ["cosmos://sessions?includeArchived=yes", "invalid boolean includeArchived"],
    ["cosmos://experts?limit=5", "route-incompatible limit on experts"],
    ["cosmos://experts/e1/versions/-1", "negative version segment"],
    ["cosmos://experts/e1/versions/01", "leading-zero version segment"],
    ["cosmos://experts/e1/versions/9007199254740992", "unsafe integer version segment"],
    ["cosmos://residents/r1/versions/00", "double-zero version segment"],
    ["cosmos://vfs/user/a.md?seq=1", "seq without version"],
    ["cosmos://vfs/user/a.md?version=v1&seq=0", "zero seq"],
    ["cosmos://vfs/user/a.md?version=v1&seq=-2", "negative seq"],
    ["cosmos://vfs/user/a.md?version=v1&seq=01", "leading-zero seq"],
    ["cosmos://vfs/user/a.md?version=v1&seq=9007199254740992", "unsafe integer seq"],
    ["cosmos://vfs/user/a.md?comments=false", "comments must be true"],
    ["cosmos://vfs/user/a.md?comments=true&version=v1", "comments with version"],
    ["cosmos://vfs/user/a.md?comments=true&seq=1", "comments with seq"],
    ["cosmos://vfs/user/a.md?pageToken=tok", "pageToken without comments=true"],
    ["cosmos://vfs/user?version=v1", "document query on bare user scope root"],
    ["cosmos://vfs/org?comments=true", "document query on bare org scope root"],
    ["cosmos://vfs/space/sp-1?pageToken=tok", "document query on bare space scope root"],
    ["cosmos://vfs/space/sp-1?seq=1", "seq query on bare space scope root"],
    ["cosmos://sessions/" + "a".repeat(2049), "oversized session id"],
    ["cosmos://vfs/space/" + "s".repeat(2049), "oversized space id"],
    ["cosmos://vfs/file/" + "f".repeat(2049), "oversized file id"],
    ["cosmos://vfs/user/" + "a".repeat(1025), "oversized VFS path"],
    ["cosmos://kb/" + "b".repeat(1025), "oversized KB path"],
  ];

  for (const [href, desc] of invalid) {
    assertEinval(href, desc);
  }
});

test("parseCosmosProtocolHref rejects unknown top-level collections with ENOENT", () => {
  for (const href of ["cosmos://unknown", "cosmos://unknown/child"]) {
    assert.throws(
      () => parseCosmosProtocolHref(href),
      (err) => {
        assert.ok(err instanceof CosmosProtocolError);
        assert.equal(err.code, "ENOENT");
        assert.equal(err.message, 'Unknown cosmos:// collection "unknown".');
        return true;
      },
    );
  }
});

test("parseCosmosProtocolHref canonicalizes query key order", () => {
  const cases = [
    [
      "cosmos://sessions?pageToken=tok1&includeArchived=false&limit=25&space=sp-1",
      "cosmos://sessions?space=sp-1&limit=25&includeArchived=false&pageToken=tok1",
    ],
    ["cosmos://vfs/user/a.md?seq=2&version=v1", "cosmos://vfs/user/a.md?version=v1&seq=2"],
  ];
  for (const [shuffled, canonical] of cases) {
    const target = parseCosmosProtocolHref(shuffled);
    assert.equal(target.href, canonical);
    assert.deepEqual(target, parseCosmosProtocolHref(canonical));
  }
});

test("parseCosmosProtocolHref preserves encoded colons and decodes segments exactly once", () => {
  const doubleEncoded = parseCosmosProtocolHref("cosmos://vfs/user/%252e%252e");
  assert.equal(doubleEncoded.kind, "vfs_path");
  assert.equal(doubleEncoded.path, "%2e%2e");
  assert.equal(doubleEncoded.href, "cosmos://vfs/user/%252e%252e");

  const withTimestamp = parseCosmosProtocolHref(
    "cosmos://vfs/user/log.txt?version=2026-12-31T12%3A30%3A00Z",
  );
  assert.equal(withTimestamp.kind, "vfs_path");
  assert.equal(withTimestamp.isDirectory, false);
  assert.equal(withTimestamp.query.version, "2026-12-31T12:30:00Z");
  assert.equal(withTimestamp.href, "cosmos://vfs/user/log.txt?version=2026-12-31T12%3A30%3A00Z");
});
